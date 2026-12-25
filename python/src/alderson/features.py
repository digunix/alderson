"""Online O(1) streaming entity context, rate, and behavioral feature extractor."""

from __future__ import annotations

import math
import re
from collections import OrderedDict, deque
from dataclasses import dataclass, field

import numpy as np

from alderson.calibration import extract_log_template
from alderson.syntax_verifier import is_sql_in_prose_context, verify_http_syntax

CONTEXT_FEATURE_DIM = 40

_PRIV_OR_SECRET_RE = re.compile(
    r"(?i)(?:secretsmanager:|kms:(?:Decrypt|ScheduleKeyDeletion|DisableKey)|sts:AssumeRole|iam:(?:Create|Attach|Put|Add|Update|PassRole|Consent)|"
    r"cloudtrail:(?:DeleteTrail|StopLogging|UpdateTrail|PutEventSelectors)|guardduty:(?:DeleteDetector|DisassociateFromMasterAccount|UpdateDetector)|"
    r"config:(?:StopConfigurationRecorder|DeleteConfigurationRecorder)|"
    r"keyvault|SecretGet|SecretList|AddServicePrincipalCredentials|exec_shell|chmod\s+\+x|sudo\b|"
    r"/etc/shadow|lsass|mimikatz|export_db|dump_secrets|grant_role|modify_policy)"
)
_EXTERNAL_EGRESS_RE = re.compile(
    r"(?i)(?:webhook|pastebin|oast\.|interact\.sh|ngrok|burpcollaborator|discord\.com/api/webhooks|"
    r"transfer\.sh|curl\s+.*https?://|wget\s+.*https?://|http_post|send_email|upload_external|exfil|"
    r"169\.254\.169\.254|metadata\.google\.internal)"
)
_ACCESS_DENIED_RE = re.compile(
    r"(?i)(?:err=(?:AccessDenied|Unauthorized|Forbidden|Client\.UnauthorizedOperation|InvalidClientTokenId)|"
    r"status=Failure|code=403|code=401)"
)
_AUTOMATION_ROLE_RE = re.compile(
    r"(?i)(?:ir_automation|responder|backup_verified|datadog|prometheus|healthcheck)"
)


@dataclass
class EventContextMeta:
    """Optional event metadata attached to incoming telemetry."""

    entity_id: str = "anon"
    ts: float = 0.0
    surface: str = "auto"
    tenant_id: str = "default"
    target_id: str | None = None
    http_status: int | None = None
    entity_role: str = "unknown"
    asset_criticality: float = 0.5
    route_expected_prose: bool = False
    prior_global_op_count: int | None = None
    prior_entity_op_seen: int | None = None
    prior_entity_age_days: float | None = None
    mcp_untrusted_arg_sink: bool = False
    mcp_secret_exfil_sink: bool = False
    mcp_schema_or_priv_drift: bool = False


_TARGET_POD_RE = re.compile(r"\bpod=([^\s|]+)")
_TARGET_HOST_RE = re.compile(r"\bhost=([^\s|]+)")
_TARGET_RES_RE = re.compile(r"\b(?:target|res|resource|vault|role)=([^\s|]+)")
_TARGET_PATH_RE = re.compile(r"\bpath=([^\s|?]+)")
_TARGET_MCP_RE = re.compile(r"\bop=mcp:([^:\s|]+)")
_TARGET_OP_RE = re.compile(r"\bop=([^\s|]+)")


def extract_target_id(canonical_text: str, surface: str, explicit_target: str | None = None) -> str:
    """Extract a stable target resource or route identifier for asset correlation."""
    if explicit_target and explicit_target.strip():
        return explicit_target.strip()
    if surface == "http_waf":
        m = _TARGET_PATH_RE.search(canonical_text)
        return f"route:{m.group(1)[:80]}" if m else "route:/"
    if surface == "mcp_agent":
        m = _TARGET_MCP_RE.search(canonical_text)
        return f"mcp:{m.group(1)}" if m else "mcp:default"
    if surface == "host_ebpf":
        m = _TARGET_POD_RE.search(canonical_text)
        if m:
            return f"pod:{m.group(1)[:80]}"
        m2 = _TARGET_HOST_RE.search(canonical_text)
        if m2:
            return f"host:{m2.group(1)[:80]}"
    m_res = _TARGET_RES_RE.search(canonical_text)
    if m_res:
        return f"res:{m_res.group(1)[:80]}"
    m_op = _TARGET_OP_RE.search(canonical_text)
    if m_op:
        return f"svc:{m_op.group(1).split(':')[0]}"
    return f"surface:{surface}"


def detect_surface(canonical_text: str, hint: str = "auto") -> str:
    if hint in {"http_waf", "cloud_iam", "host_ebpf", "mcp_agent"}:
        return hint
    if canonical_text.startswith("op=mcp:") or " op=mcp:" in canonical_text:
        return "mcp_agent"
    if canonical_text.startswith("method=") or " method=" in canonical_text:
        return "http_waf"
    if any(k in canonical_text for k in ("op=ebpf_", "op=process_", "op=file_", "op=registry_", "op=dns_query", "bin=", "cmd=")):
        return "host_ebpf"
    return "cloud_iam"


def _extract_op_key(canonical_text: str, surface: str) -> str:
    m = _TARGET_OP_RE.search(canonical_text)
    if m:
        return m.group(1)[:64]
    if surface == "http_waf":
        m2 = _TARGET_PATH_RE.search(canonical_text)
        return f"http:{m2.group(1)[:48]}" if m2 else "http:/"
    return ""


@dataclass
class _TrackedEntity:
    first_ts: float
    last_ts: float
    last_was_err: bool = False
    last_op: str = ""
    ewma_rate_1m: float = 0.0
    op_counts: dict[str, int] = field(default_factory=dict)
    win_events: deque[tuple[float, str, str, bool, bool]] = field(default_factory=lambda: deque(maxlen=64))


class OnlineBaselineTracker:
    """Bounded O(1) per-tenant streaming baseline and rate feature tracker."""

    def __init__(self, max_entities: int = 50_000, max_templates: int = 100_000) -> None:
        self.max_entities = max_entities
        self.max_templates = max_templates
        self._entities: OrderedDict[str, _TrackedEntity] = OrderedDict()
        self._global_templates: OrderedDict[str, int] = OrderedDict()
        self._op_transitions: OrderedDict[str, int] = OrderedDict()

    def export_state(self) -> dict[str, object]:
        return {
            "entities": [
                (
                    eid,
                    ent.first_ts,
                    ent.last_ts,
                    ent.last_was_err,
                    dict(ent.op_counts),
                    ent.last_op,
                    ent.ewma_rate_1m,
                    list(ent.win_events),
                )
                for eid, ent in self._entities.items()
            ],
            "global_templates": list(self._global_templates.items()),
            "op_transitions": list(self._op_transitions.items()),
        }

    def load_state(self, state: dict[str, object]) -> None:
        self._entities.clear()
        self._global_templates.clear()
        self._op_transitions.clear()
        for row in state.get("entities", []):  # type: ignore[union-attr]
            eid, f_ts, l_ts, l_err, op_cnts = row[:5]
            l_op = str(row[5]) if len(row) > 5 else ""
            ewma_r = float(row[6]) if len(row) > 6 else 0.0
            win_raw = row[7] if len(row) > 7 else []
            win_q: deque[tuple[float, str, str, bool, bool]] = deque(
                [(float(t), str(o), str(tg), bool(er), bool(pr)) for t, o, tg, er, pr in win_raw],
                maxlen=64,
            )
            self._entities[str(eid)] = _TrackedEntity(
                first_ts=float(f_ts),
                last_ts=float(l_ts),
                last_was_err=bool(l_err),
                last_op=l_op,
                ewma_rate_1m=ewma_r,
                op_counts={str(k): int(v) for k, v in dict(op_cnts).items()},
                win_events=win_q,
            )
        for tk, cnt in state.get("global_templates", []):  # type: ignore[union-attr]
            self._global_templates[str(tk)] = int(cnt)
        for bg, cnt in state.get("op_transitions", []):  # type: ignore[union-attr]
            self._op_transitions[str(bg)] = int(cnt)

    def extract_and_update(
        self,
        canonical_text: str,
        meta: EventContextMeta,
        *,
        raw_text: str = "",
    ) -> tuple[np.ndarray, float]:
        vec = np.zeros(CONTEXT_FEATURE_DIM, dtype=np.float32)
        surface = detect_surface(canonical_text, meta.surface)
        tmpl = extract_log_template(canonical_text)
        sql_in_prose = is_sql_in_prose_context(
            canonical_text,
            raw_text=raw_text,
            route_expected_prose=meta.route_expected_prose,
        )

        if surface in {"http_waf", "mcp_agent"}:
            v = verify_http_syntax(
                canonical_text,
                raw_text=raw_text,
                route_expected_prose=meta.route_expected_prose,
            )
            if v.is_exploit:
                joined = v.evidence
                if "sqli:" in joined:
                    vec[0] = 1.0
                if "xss:" in joined:
                    vec[1] = 1.0
                if "cmdi:" in joined:
                    vec[2] = 1.0
                if "lfi:" in joined:
                    vec[3] = 1.0
                if "ssti_jndi:" in joined or "xxe:" in joined:
                    vec[4] = 1.0
                if "ssrf:" in joined:
                    vec[5] = 1.0
                if "nosql:" in joined or "ldap:" in joined or "proto:" in joined:
                    vec[6] = 1.0
                if "crlf:" in joined or "evasion:" in joined:
                    vec[7] = 1.0

        ent = self._entities.get(meta.entity_id)
        if ent is None:
            if len(self._entities) >= self.max_entities:
                self._entities.popitem(last=False)
            age_sec = (meta.prior_entity_age_days * 86400.0) if meta.prior_entity_age_days is not None else 0.0
            ent = _TrackedEntity(first_ts=meta.ts - age_sec, last_ts=meta.ts)
            self._entities[meta.entity_id] = ent
            dt_sec = 0.0
            prev_err = False
        else:
            self._entities.move_to_end(meta.entity_id)
            dt_sec = max(0.0, float(meta.ts - ent.last_ts))
            prev_err = ent.last_was_err
            ent.last_ts = meta.ts

        st_code = meta.http_status
        is_denied = bool(_ACCESS_DENIED_RE.search(canonical_text)) or (st_code in (401, 403))
        is_4xx = (st_code is not None and 400 <= st_code < 500) or is_denied
        is_5xx = st_code is not None and st_code >= 500
        is_2xx = (st_code is not None and 200 <= st_code < 300) or ("status=Success" in canonical_text and not is_denied)

        vec[8] = 1.0 if is_2xx else 0.0
        vec[9] = 1.0 if is_4xx else 0.0
        vec[10] = 1.0 if is_5xx else 0.0
        vec[11] = 1.0 if is_denied else 0.0
        vec[12] = 1.0 if _PRIV_OR_SECRET_RE.search(canonical_text) else 0.0
        vec[13] = 1.0 if (prev_err and is_2xx) else 0.0
        ent.last_was_err = bool(is_4xx or is_5xx or is_denied)

        surf_idx = {"http_waf": 14, "cloud_iam": 15, "host_ebpf": 16, "mcp_agent": 17}.get(surface, 15)
        vec[surf_idx] = 1.0

        g_cnt = meta.prior_global_op_count if meta.prior_global_op_count is not None else self._global_templates.get(tmpl, 0)
        e_op_cnt = meta.prior_entity_op_seen if meta.prior_entity_op_seen is not None else ent.op_counts.get(tmpl, 0)
        age_days = meta.prior_entity_age_days if meta.prior_entity_age_days is not None else max(0.0, (meta.ts - ent.first_ts) / 86400.0)

        if len(self._global_templates) >= self.max_templates and tmpl not in self._global_templates:
            self._global_templates.popitem(last=False)
        self._global_templates[tmpl] = self._global_templates.get(tmpl, 0) + 1
        ent.op_counts[tmpl] = ent.op_counts.get(tmpl, 0) + 1

        vec[18] = float(min(1.0, math.log1p(g_cnt) / 10.0))
        vec[19] = float(1.0 / (1.0 + 0.5 * e_op_cnt))
        vec[20] = float(min(1.0, math.log1p(age_days) / 5.5))
        vec[21] = 1.0 if (bool(_AUTOMATION_ROLE_RE.search(meta.entity_role)) or meta.route_expected_prose or sql_in_prose) else 0.0
        vec[22] = float(np.clip(meta.asset_criticality, 0.0, 1.0))

        vec[23] = float(min(1.0, math.log1p(dt_sec) / 8.0))
        vec[24] = 1.0 if (0.0 < dt_sec < 2.0) else 0.0
        vec[25] = 1.0 if (10.0 <= dt_sec <= 60.0) else 0.0
        vec[26] = 1.0 if (dt_sec > 300.0) else 0.0
        vec[27] = 1.0 if _EXTERNAL_EGRESS_RE.search(canonical_text) else 0.0

        cur_op = _extract_op_key(canonical_text, surface)
        cur_target = extract_target_id(canonical_text, surface, explicit_target=meta.target_id)
        is_priv = bool(vec[12] >= 0.5)
        is_err_ev = bool(is_denied)

        cutoff_15m = meta.ts - 900.0
        cutoff_1m = meta.ts - 60.0
        while ent.win_events and ent.win_events[0][0] < cutoff_15m:
            ent.win_events.popleft()

        prior_err_ops_15m = {op_k for _, op_k, _, er, _ in ent.win_events if er and op_k}
        prior_err_15m = sum(1 for _, _, _, er, _ in ent.win_events if er)
        ent.win_events.append((meta.ts, cur_op, cur_target, is_err_ev, is_priv))

        cnt_15m = len(ent.win_events)
        cnt_1m = sum(1 for t_ev, _, _, _, _ in ent.win_events if t_ev >= cutoff_1m)
        uniq_ops_15m = len({op_k for _, op_k, _, _, _ in ent.win_events if op_k})
        uniq_tgts_15m = len({tg_k for _, _, tg_k, _, _ in ent.win_events if tg_k and not tg_k.startswith("surface:")})
        err_15m = sum(1 for _, _, _, er, _ in ent.win_events if er)
        priv_15m = sum(1 for _, _, _, _, pr in ent.win_events if pr)

        burst_ratio = max(0.0, (float(cnt_1m) - ent.ewma_rate_1m) / (1.0 + ent.ewma_rate_1m))
        ent.ewma_rate_1m = (0.85 * ent.ewma_rate_1m + 0.15 * float(cnt_1m)) if ent.ewma_rate_1m > 0.0 else float(cnt_1m)

        trans_rarity = 0.0
        if ent.last_op and cur_op and cur_op != ent.last_op:
            bg_key = f"{ent.last_op}->{cur_op}"
            bg_cnt = self._op_transitions.get(bg_key, 0)
            trans_rarity = float(1.0 / math.sqrt(1.0 + bg_cnt))
            if len(self._op_transitions) >= self.max_templates and bg_key not in self._op_transitions:
                self._op_transitions.popitem(last=False)
            self._op_transitions[bg_key] = bg_cnt + 1
        if cur_op:
            ent.last_op = cur_op

        vec[28] = float(min(1.0, math.log1p(cnt_1m) / 4.5))
        vec[29] = float(min(1.0, math.log1p(cnt_15m) / 5.5))
        vec[30] = float(min(1.0, burst_ratio / 5.0))
        vec[31] = float(min(1.0, math.log1p(uniq_ops_15m) / 3.2))
        vec[32] = float(min(1.0, math.log1p(uniq_tgts_15m) / 3.5))
        vec[33] = float(err_15m / max(1, cnt_15m))
        vec[34] = 1.0 if (prior_err_15m >= 2 and len(prior_err_ops_15m) >= 2 and is_priv and is_2xx) else 0.0
        vec[35] = trans_rarity
        vec[36] = float(min(1.0, math.log1p(priv_15m) / 3.2))

        vec[37] = 1.0 if meta.mcp_untrusted_arg_sink else 0.0
        vec[38] = 1.0 if meta.mcp_secret_exfil_sink else 0.0
        vec[39] = 1.0 if meta.mcp_schema_or_priv_drift else 0.0

        return vec, dt_sec

    def recent_denied_1m(self, entity_id: str, ts: float) -> int:
        ent = self._entities.get(entity_id)
        if ent is None:
            return 0
        cutoff_1m = ts - 60.0
        return sum(1 for t_ev, _, _, er, _ in ent.win_events if er and t_ev >= cutoff_1m)
