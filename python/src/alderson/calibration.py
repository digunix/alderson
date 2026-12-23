"""Per-tenant baseline threshold calibration, feedback control, and entity alerting."""

from __future__ import annotations

import math
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Sequence

import numpy as np


class AlertTier(str, Enum):
    ALLOW = "allow"
    ALLOWLISTED = "allowlisted"
    WATCH = "watch"
    VERIFY = "verify"
    INCIDENT_PAGE = "incident_page"
    AUTO_BLOCK = "auto_block"


_HTTP_METHOD_RE = re.compile(r"\bmethod=([A-Z]+)")
_HTTP_CT_RE = re.compile(r"\bct=([^\s|]+)")
_HTTP_PATH_RE = re.compile(r"\bpath=([^\s|?]+)")
_OP_RE = re.compile(r"\bop=([^\s|]+)")
_NUM_SEG_RE = re.compile(r"/[0-9a-fA-F\-]{4,}(?=/|$)|\b\d{2,}\b")


def cadence_band(dt_sec: float) -> str:
    if dt_sec <= 0.0:
        return "cold"
    if dt_sec < 2.0:
        return "burst"
    if dt_sec <= 60.0:
        return "interactive"
    return "slow"


def extract_http_stratum(canonical_text: str) -> str:
    m = _HTTP_METHOD_RE.search(canonical_text)
    if not m:
        return "other"
    method = m.group(1)
    ct_m = _HTTP_CT_RE.search(canonical_text)
    ct_raw = ct_m.group(1).lower() if ct_m else "none"
    if "json" in ct_raw:
        ct = "json"
    elif "xml" in ct_raw or "soap" in ct_raw:
        ct = "xml"
    elif "multipart" in ct_raw:
        ct = "multipart"
    elif "form" in ct_raw:
        ct = "form"
    elif ct_raw == "none":
        ct = "none"
    else:
        ct = "other"
    return f"http:{method}:{ct}"


def extract_log_template(canonical_text: str) -> str:
    m_meth = _HTTP_METHOD_RE.search(canonical_text)
    if m_meth:
        m_path = _HTTP_PATH_RE.search(canonical_text)
        raw_path = m_path.group(1) if m_path else "/"
        norm_path = _NUM_SEG_RE.sub("/<id>", raw_path)[:80]
        ct = extract_http_stratum(canonical_text).split(":")[-1]
        return f"http:{m_meth.group(1)}:{norm_path}:{ct}"
    m_op = _OP_RE.search(canonical_text)
    if m_op:
        return f"op:{m_op.group(1)}"
    return "generic:" + _NUM_SEG_RE.sub("<id>", canonical_text[:64])


class StratumCalibrator:
    """Per-stratum quantile and tail-probability calibrator fitted from shadow traffic."""

    def __init__(
        self,
        min_stratum_size: int = 25,
        min_cadence_stratum_size: int = 100,
        trim_frac: float = 0.01,
        decay_rho: float = 0.999,
        max_weight: float = 1000.0,
    ) -> None:
        self.min_stratum_size = max(10, int(min_stratum_size))
        self.min_cadence_stratum_size = max(self.min_stratum_size, int(min_cadence_stratum_size))
        self.trim_frac = float(np.clip(trim_frac, 0.0, 0.10))
        self.decay_rho = float(np.clip(decay_rho, 0.90, 1.0))
        self.max_weight = float(max_weight)
        self._kappas = (0.3, 0.5, 0.7)
        self._global_sorted: np.ndarray = np.array([], dtype=np.float64)
        self._global_w_suffix: np.ndarray = np.array([], dtype=np.float64)
        self._strata_sorted: dict[str, np.ndarray] = {}
        self._strata_w_suffix: dict[str, np.ndarray] = {}
        self.n_shadow_raw: int = 0
        self.n_shadow_clean: int = 0

    def _clean_sort_weighted(self, arr: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        vals = np.asarray(arr, dtype=np.float64)
        n = len(vals)
        if n == 0:
            return np.array([], dtype=np.float64), np.array([], dtype=np.float64)
        weights = np.power(self.decay_rho, np.arange(n - 1, -1, -1, dtype=np.float64)) if self.decay_rho < 1.0 else np.ones(n, dtype=np.float64)
        order = np.argsort(vals, kind="mergesort")
        s = vals[order]
        w = weights[order]
        if self.trim_frac > 0.0 and len(s) >= 20:
            n_trim = int(math.floor(len(s) * self.trim_frac))
            if 0 < n_trim < len(s) - 5:
                s = s[:-n_trim]
                w = w[:-n_trim]
        w_suffix = np.cumsum(w[::-1])[::-1].copy()
        return s, w_suffix

    def _stratum_hierarchy(self, stratum: str) -> list[str]:
        keys: list[str] = [stratum]
        if "@" in stratum:
            base, band = stratum.split("@", 1)
            keys.append(base)
            if ":" in base:
                parent = base.split(":", 1)[0]
                keys.append(f"{parent}@{band}")
                keys.append(parent)
        elif ":" in stratum:
            keys.append(stratum.split(":", 1)[0])
        return keys

    def fit_shadow(
        self,
        scores: Sequence[float] | np.ndarray,
        strata: Sequence[str] | None = None,
        is_syntax_hit: Sequence[bool] | np.ndarray | None = None,
    ) -> "StratumCalibrator":
        sc = np.asarray(scores, dtype=np.float64)
        self.n_shadow_raw = len(sc)
        if is_syntax_hit is not None:
            keep = ~np.asarray(is_syntax_hit, dtype=bool)
        else:
            keep = np.ones(len(sc), dtype=bool)
        sc_clean = sc[keep]
        self.n_shadow_clean = len(sc_clean)
        self._global_sorted, self._global_w_suffix = self._clean_sort_weighted(sc_clean)
        self._strata_sorted.clear()
        self._strata_w_suffix.clear()
        if strata is not None:
            st_clean = [str(s) for s, k in zip(strata, keep) if k]
            buckets: dict[str, list[float]] = {}
            for s_val, st in zip(sc_clean, st_clean):
                for key in self._stratum_hierarchy(st):
                    buckets.setdefault(key, []).append(float(s_val))
            for st, vals in buckets.items():
                req_n = self.min_cadence_stratum_size if "@" in st else self.min_stratum_size
                if len(vals) >= req_n:
                    s_arr, w_suf = self._clean_sort_weighted(np.asarray(vals, dtype=np.float64))
                    self._strata_sorted[st] = s_arr
                    self._strata_w_suffix[st] = w_suf
        return self

    def _get_ref_weighted(self, stratum: str | None) -> tuple[np.ndarray, np.ndarray]:
        if stratum is not None:
            for key in self._stratum_hierarchy(stratum):
                if key in self._strata_sorted:
                    return self._strata_sorted[key], self._strata_w_suffix[key]
        return self._global_sorted, self._global_w_suffix

    def ref_size(self, stratum: str | None = None) -> int:
        ref, _ = self._get_ref_weighted(stratum)
        return len(ref)

    def threshold(self, alpha: float, stratum: str | None = None) -> float:
        ref, w_suf = self._get_ref_weighted(stratum)
        n = len(ref)
        if n == 0:
            return float("inf")
        total_w = float(w_suf[0])
        target = (1.0 - alpha) * (total_w + 1.0)
        if target > total_w:
            return float(ref[-1])
        w_after = np.empty(n, dtype=np.float64)
        w_after[:-1] = w_suf[1:]
        w_after[-1] = 0.0
        w_prefix = total_w - w_after
        idx = int(np.searchsorted(w_prefix, target, side="left"))
        return float(ref[min(idx, n - 1)])

    def min_achievable_p(self, stratum: str | None = None) -> float:
        ref, w_suf = self._get_ref_weighted(stratum)
        if len(ref) == 0:
            return 1.0
        return float(1.0 / (float(w_suf[0]) + 1.0))

    def tail_probability(self, score: float, stratum: str | None = None) -> float:
        ref, w_suf = self._get_ref_weighted(stratum)
        n = len(ref)
        if n == 0:
            return 1.0
        idx = int(np.searchsorted(ref, float(score), side="left"))
        w_ge = float(w_suf[idx]) if idx < n else 0.0
        return float((1.0 + w_ge) / (float(w_suf[0]) + 1.0))

    def evidence_factor(self, score: float, stratum: str | None = None) -> float:
        p = max(self.tail_probability(score, stratum=stratum), 1e-9)
        val = sum(k * (p ** (k - 1.0)) for k in self._kappas) / len(self._kappas)
        return float(min(max(val, 0.0), self.max_weight))

    def export_state(self) -> dict[str, object]:
        return {
            "min_stratum_size": self.min_stratum_size,
            "min_cadence_stratum_size": self.min_cadence_stratum_size,
            "trim_frac": self.trim_frac,
            "decay_rho": self.decay_rho,
            "max_weight": self.max_weight,
            "n_shadow_raw": self.n_shadow_raw,
            "n_shadow_clean": self.n_shadow_clean,
            "global_sorted": self._global_sorted.tolist(),
            "global_w_suffix": self._global_w_suffix.tolist(),
            "strata_sorted": {k: v.tolist() for k, v in self._strata_sorted.items()},
            "strata_w_suffix": {k: v.tolist() for k, v in self._strata_w_suffix.items()},
        }

    def load_state(self, state: dict[str, object]) -> None:
        self.min_stratum_size = int(state.get("min_stratum_size", 25))
        self.min_cadence_stratum_size = int(state.get("min_cadence_stratum_size", 100))
        self.trim_frac = float(state.get("trim_frac", 0.01))
        self.decay_rho = float(state.get("decay_rho", 0.999))
        self.max_weight = float(state.get("max_weight", 1000.0))
        self.n_shadow_raw = int(state.get("n_shadow_raw", 0))
        self.n_shadow_clean = int(state.get("n_shadow_clean", 0))
        self._global_sorted = np.asarray(state.get("global_sorted", []), dtype=np.float64)
        self._global_w_suffix = np.asarray(state.get("global_w_suffix", []), dtype=np.float64)
        self._strata_sorted = {str(k): np.asarray(v, dtype=np.float64) for k, v in dict(state.get("strata_sorted", {})).items()}  # type: ignore[arg-type]
        self._strata_w_suffix = {str(k): np.asarray(v, dtype=np.float64) for k, v in dict(state.get("strata_w_suffix", {})).items()}  # type: ignore[arg-type]


@dataclass
class _StratumOffsetState:
    integral: float = 0.0
    prev_err: float = 0.0
    delta_thr: float = 0.0
    alert_ewma: float = 0.0
    n_obs: int = 0


class ThresholdController:
    """Bounded per-stratum feedback threshold adjuster with attack-wave clamping."""

    def __init__(self, target_rate: float = 0.01, max_shift: float = 0.75) -> None:
        self.target_rate = float(target_rate)
        self.max_shift = float(max_shift)
        self._strata: dict[str, _StratumOffsetState] = {}
        self._syntax_ewma: float = 0.0
        self.frozen: bool = False

    def get_offset(self, stratum: str) -> float:
        st = self._strata.get(stratum)
        return float(st.delta_thr) if st is not None else 0.0

    def observe(self, stratum: str, *, is_false_positive_alert: bool, is_syntax_hit: bool) -> float:
        self._syntax_ewma = 0.95 * self._syntax_ewma + 0.05 * (1.0 if is_syntax_hit else 0.0)
        self.frozen = self._syntax_ewma >= 0.05
        st = self._strata.setdefault(stratum, _StratumOffsetState())
        st.n_obs += 1
        if self.frozen:
            return float(st.delta_thr)
        y = 1.0 if is_false_positive_alert else 0.0
        st.alert_ewma = 0.92 * st.alert_ewma + 0.08 * y
        err = st.alert_ewma - self.target_rate
        st.integral = float(np.clip(st.integral + err, -0.5, 5.0))
        deriv = err - st.prev_err
        st.prev_err = err
        shift = 0.45 * err + 0.12 * st.integral + 0.08 * deriv
        st.delta_thr = float(np.clip(st.delta_thr + shift, 0.0, self.max_shift))
        return float(st.delta_thr)

    def export_state(self) -> dict[str, object]:
        return {
            "target_rate": self.target_rate,
            "max_shift": self.max_shift,
            "syntax_ewma": self._syntax_ewma,
            "frozen": self.frozen,
            "strata": {
                k: {
                    "integral": s.integral,
                    "prev_err": s.prev_err,
                    "delta_thr": s.delta_thr,
                    "alert_ewma": s.alert_ewma,
                    "n_obs": s.n_obs,
                }
                for k, s in self._strata.items()
            },
        }

    def load_state(self, state: dict[str, object]) -> None:
        self.target_rate = float(state.get("target_rate", 0.01))
        self.max_shift = float(state.get("max_shift", 0.75))
        self._syntax_ewma = float(state.get("syntax_ewma", 0.0))
        self.frozen = bool(state.get("frozen", False))
        self._strata.clear()
        for k, sd in dict(state.get("strata", {})).items():  # type: ignore[arg-type]
            self._strata[str(k)] = _StratumOffsetState(
                integral=float(sd["integral"]),
                prev_err=float(sd["prev_err"]),
                delta_thr=float(sd["delta_thr"]),
                alert_ewma=float(sd["alert_ewma"]),
                n_obs=int(sd["n_obs"]),
            )


@dataclass
class _EntityRiskState:
    risk_score: float = 1.0
    last_ts: float = 0.0
    n_events: int = 0
    seen_templates: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class EntityRiskDecision:
    entity_id: str
    tier: AlertTier
    tail_p: float
    evidence_factor: float
    entity_risk: float
    distinct_templates: int
    template_key: str


class EntityRiskAccumulator:
    """Bounded per-entity streaming risk accumulator with template deduplication and allowlisting."""

    def __init__(
        self,
        alpha_block: float = 1e-3,
        alpha_entity: float = 1e-3,
        half_life_sec: float = 900.0,
        max_entities: int = 50_000,
        min_distinct_templates_for_page: int = 2,
        allowlisted_entities: Sequence[str] = (),
        allowlisted_templates: Sequence[str] = (),
    ) -> None:
        self.alpha_block = float(alpha_block)
        self.alpha_entity = float(alpha_entity)
        self.half_life_sec = max(60.0, float(half_life_sec))
        self.max_entities = max(100, int(max_entities))
        self.min_distinct_templates_for_page = max(1, int(min_distinct_templates_for_page))
        self.al_entities: set[str] = set(allowlisted_entities)
        self.al_templates: set[str] = set(allowlisted_templates)
        self._states: OrderedDict[str, _EntityRiskState] = OrderedDict()

    def register_allowlist(self, entity_id: str | None = None, template_key: str | None = None) -> None:
        if entity_id:
            self.al_entities.add(entity_id)
        if template_key:
            self.al_templates.add(template_key)

    def _get_state(self, entity_id: str, ts: float) -> _EntityRiskState:
        st = self._states.get(entity_id)
        if st is None:
            if len(self._states) >= self.max_entities:
                self._states.popitem(last=False)
            st = _EntityRiskState(risk_score=1.0, last_ts=ts)
            self._states[entity_id] = st
        else:
            self._states.move_to_end(entity_id)
        return st

    def update(
        self,
        entity_id: str,
        ts: float,
        canonical_text: str,
        tail_p: float,
        evidence_factor: float,
        is_syntax_auto_block: bool = False,
    ) -> EntityRiskDecision:
        tmpl = extract_log_template(canonical_text)
        if entity_id in self.al_entities or tmpl in self.al_templates:
            return EntityRiskDecision(
                entity_id=entity_id,
                tier=AlertTier.ALLOWLISTED,
                tail_p=tail_p,
                evidence_factor=1.0,
                entity_risk=1.0,
                distinct_templates=0,
                template_key=tmpl,
            )

        st = self._get_state(entity_id, ts)
        dt = max(0.0, float(ts - st.last_ts)) if st.n_events > 0 else 0.0
        st.last_ts = float(ts)
        st.n_events += 1

        decay = math.exp(-(math.log(2.0) / self.half_life_sec) * min(dt, 86400.0))
        prev_cnt = st.seen_templates.get(tmpl, 0)
        st.seen_templates[tmpl] = prev_cnt + 1
        eff_e = float(evidence_factor) if prev_cnt == 0 else max(1.0, float(evidence_factor) ** (1.0 / (1.0 + prev_cnt)))
        st.risk_score = min(1e9, max(1.0, (1.0 + decay * (st.risk_score - 1.0)) * eff_e))
        distinct_t = len(st.seen_templates)

        page_thr = 1.0 / max(self.alpha_entity, 1e-6)
        if is_syntax_auto_block:
            tier = AlertTier.AUTO_BLOCK
        elif st.risk_score >= page_thr and distinct_t >= self.min_distinct_templates_for_page:
            tier = AlertTier.INCIDENT_PAGE
        elif st.risk_score >= math.sqrt(page_thr):
            tier = AlertTier.VERIFY
        elif tail_p <= 0.05:
            tier = AlertTier.WATCH
        else:
            tier = AlertTier.ALLOW

        return EntityRiskDecision(
            entity_id=entity_id,
            tier=tier,
            tail_p=float(tail_p),
            evidence_factor=float(eff_e),
            entity_risk=float(st.risk_score),
            distinct_templates=distinct_t,
            template_key=tmpl,
        )
