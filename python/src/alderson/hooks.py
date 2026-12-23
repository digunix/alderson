"""Non-blocking alert hooks and webhook dispatcher for the Alderson Python sidecar.

Uses the Python standard library only (zero extra dependencies):
- Webhook sink (`type="webhook"`): HTTP/HTTPS POST with OCSF, raw decision, Slack,
  or PagerDuty payloads, HMAC-SHA256 signing, custom headers, retries, and cooldowns.
- JSONL sink (`type="jsonl"`): newline-delimited JSON appended to a file, stdout, or stderr.
- Programmatic hooks via `AlertHook` or `sidecar.add_hook(callback)`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from alderson.runtime import AldersonDecision

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_VALID_FORMATS = {"ocsf", "decision", "slack", "pagerduty"}


def expand_env_vars(value: str) -> str:
    """Expand ${ENV_VAR} placeholders using the current process environment."""

    def _repl(match: re.Match[str]) -> str:
        name = match.group(1)
        return os.environ.get(name, match.group(0))

    return _ENV_VAR_RE.sub(_repl, value)


def hmac_sha256_hex(secret: bytes, message: bytes) -> str:
    """Compute RFC 2104 HMAC-SHA256 hex digest."""
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _normalize_format(fmt: str) -> str:
    clean = (fmt or "ocsf").strip().lower()
    if clean == "json":
        clean = "decision"
    elif clean == "pd":
        clean = "pagerduty"
    if clean not in _VALID_FORMATS:
        raise ValueError(f"Unsupported hook format '{fmt}': expected one of {sorted(_VALID_FORMATS)}")
    return clean


@dataclass
class HookConfig:
    name: str = "hook"
    kind: str = "webhook"  # "webhook" | "jsonl"
    url: str | None = None
    path: str | None = None
    format: str = "ocsf"  # "ocsf" | "decision" | "slack" | "pagerduty"
    tiers: tuple[str, ...] = ("auto_block", "incident_page")
    surfaces: tuple[str, ...] = ()
    tenants: tuple[str, ...] = ()
    headers: dict[str, str] = field(default_factory=dict)
    secret: str | None = None
    routing_key: str | None = None
    timeout_sec: float = 3.0
    max_retries: int = 2
    cooldown_sec: float = 0.0

    @classmethod
    def from_dict(cls, obj: dict[str, Any]) -> HookConfig:
        kind = str(obj.get("type") or obj.get("kind") or "webhook").strip().lower()
        if kind not in {"webhook", "jsonl"}:
            raise ValueError(f"Unsupported hook type '{kind}': expected 'webhook' or 'jsonl'")
        timeout_sec = float(obj["timeout_sec"]) if "timeout_sec" in obj else float(obj.get("timeout_ms", 3000)) / 1000.0
        tiers_raw = obj.get("tiers", ["auto_block", "incident_page"])
        surfaces_raw = obj.get("surfaces", [])
        tenants_raw = obj.get("tenants", [])
        return cls(
            name=str(obj.get("name", "hook")),
            kind=kind,
            url=str(obj["url"]) if obj.get("url") else None,
            path=str(obj["path"]) if obj.get("path") else None,
            format=_normalize_format(str(obj.get("format", "ocsf"))),
            tiers=tuple(str(x) for x in tiers_raw),
            surfaces=tuple(str(x) for x in surfaces_raw),
            tenants=tuple(str(x) for x in tenants_raw),
            headers={str(k): str(v) for k, v in dict(obj.get("headers", {})).items()},
            secret=str(obj["secret"]) if obj.get("secret") else None,
            routing_key=str(obj["routing_key"]) if obj.get("routing_key") else None,
            timeout_sec=max(0.1, timeout_sec),
            max_retries=max(0, int(obj.get("max_retries", 2))),
            cooldown_sec=max(0.0, float(obj.get("cooldown_sec", 0.0))),
        )


def matches_filters(cfg: HookConfig, decision: AldersonDecision) -> bool:
    if cfg.tiers and "*" not in cfg.tiers and decision.tier not in cfg.tiers:
        return False
    if cfg.surfaces and "*" not in cfg.surfaces and decision.surface not in cfg.surfaces:
        return False
    if cfg.tenants and "*" not in cfg.tenants and decision.tenant_id not in cfg.tenants:
        return False
    return True


def format_payload(
    decision: AldersonDecision,
    fmt: str,
    routing_key: str | None = None,
) -> dict[str, object]:
    norm = _normalize_format(fmt)
    if norm == "ocsf":
        return decision.to_ocsf_finding()
    if norm == "decision":
        return decision.to_dict()
    if norm == "slack":
        evidence = decision.syntax_evidence or "none"
        return {
            "text": f"[Alderson] {decision.tier} on {decision.surface} (entity={decision.entity_id}, tenant={decision.tenant_id})",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"Alderson Alert: {decision.tier}"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Tenant:*\n{decision.tenant_id}"},
                        {"type": "mrkdwn", "text": f"*Entity:*\n{decision.entity_id}"},
                        {"type": "mrkdwn", "text": f"*Surface:*\n{decision.surface}"},
                        {"type": "mrkdwn", "text": f"*Target:*\n{decision.target_id}"},
                        {"type": "mrkdwn", "text": f"*Score:*\n{decision.entity_score:.3f} ({decision.latency_ms:.2f} ms)"},
                        {"type": "mrkdwn", "text": f"*Evidence:*\n{evidence}"},
                    ],
                },
            ],
        }
    pd_sev = {
        "auto_block": "critical",
        "incident_page": "error",
        "verify": "warning",
    }.get(decision.tier, "info")
    payload: dict[str, object] = {
        "event_action": "trigger",
        "dedup_key": f"alderson:{decision.tenant_id}:{decision.entity_id}:{decision.surface}",
        "payload": {
            "summary": f"Alderson {decision.tier} on {decision.surface} ({decision.entity_id})",
            "source": decision.target_id,
            "severity": pd_sev,
            "component": decision.surface,
            "group": decision.tenant_id,
            "custom_details": decision.to_ocsf_finding(),
        },
    }
    if routing_key:
        payload["routing_key"] = routing_key
    return payload


class AlertHook:
    """Base class for custom in-process alert hooks."""

    name: str = "custom"
    kind: str = "custom"

    def matches(self, decision: AldersonDecision) -> bool:
        return decision.tier in {"auto_block", "incident_page"}

    def handle(self, decision: AldersonDecision) -> None:
        raise NotImplementedError


class CallbackHook(AlertHook):
    """Wraps a plain Python callable as a filtered alert hook."""

    def __init__(
        self,
        fn: Callable[[AldersonDecision], None],
        *,
        name: str = "callback",
        tiers: tuple[str, ...] = ("auto_block", "incident_page"),
        surfaces: tuple[str, ...] = (),
        tenants: tuple[str, ...] = (),
    ) -> None:
        self._fn = fn
        self.name = name
        self.kind = "callback"
        self.tiers = tiers
        self.surfaces = surfaces
        self.tenants = tenants

    def matches(self, decision: AldersonDecision) -> bool:
        if self.tiers and "*" not in self.tiers and decision.tier not in self.tiers:
            return False
        if self.surfaces and "*" not in self.surfaces and decision.surface not in self.surfaces:
            return False
        if self.tenants and "*" not in self.tenants and decision.tenant_id not in self.tenants:
            return False
        return True

    def handle(self, decision: AldersonDecision) -> None:
        self._fn(decision)


@dataclass
class _HookStats:
    enqueued: int = 0
    delivered: int = 0
    failed: int = 0
    dropped: int = 0
    deduped: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "enqueued": self.enqueued,
            "delivered": self.delivered,
            "failed": self.failed,
            "dropped": self.dropped,
            "deduped": self.deduped,
        }


class _BuiltinWorkerSlot:
    def __init__(self, cfg: HookConfig, queue_capacity: int) -> None:
        self.cfg = cfg
        self.stats = _HookStats()
        self._lock = threading.Lock()
        self._cooldowns: dict[tuple[str, str, str], float] = {}
        self._q: queue.Queue[AldersonDecision | None] = queue.Queue(maxsize=queue_capacity)
        self._thread = threading.Thread(
            target=self._run,
            name=f"alderson-hook-{cfg.name}",
            daemon=True,
        )
        self._thread.start()

    def try_enqueue(self, decision: AldersonDecision, *, bypass_filters: bool = False) -> bool:
        if not bypass_filters and not matches_filters(self.cfg, decision):
            return False
        if not bypass_filters and self.cfg.cooldown_sec > 0.0:
            key = (decision.tenant_id, decision.entity_id, decision.tier)
            with self._lock:
                prev = self._cooldowns.get(key)
                if prev is not None and (decision.ts - prev) < self.cfg.cooldown_sec:
                    self.stats.deduped += 1
                    return False
                if len(self._cooldowns) >= 10_000:
                    self._cooldowns.clear()
                self._cooldowns[key] = decision.ts
        try:
            self._q.put_nowait(decision)
            with self._lock:
                self.stats.enqueued += 1
            return True
        except queue.Full:
            with self._lock:
                self.stats.dropped += 1
            return False

    def flush(self, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + max(0.0, timeout)
        while self._q.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.01)

    def close(self, timeout: float = 2.0) -> None:
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(timeout=timeout)

    def _run(self) -> None:
        while True:
            item = self._q.get()
            try:
                if item is None:
                    return
                ok = self._deliver_webhook(item) if self.cfg.kind == "webhook" else self._deliver_jsonl(item)
                with self._lock:
                    if ok:
                        self.stats.delivered += 1
                    else:
                        self.stats.failed += 1
            except Exception:
                with self._lock:
                    self.stats.failed += 1
            finally:
                self._q.task_done()

    def _deliver_webhook(self, decision: AldersonDecision) -> bool:
        assert self.cfg.url is not None
        payload = format_payload(decision, self.cfg.format, routing_key=self.cfg.routing_key)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ts_str = str(int(time.time()))

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": "alderson-python/1.0.0",
            "X-Alderson-Event": "alert",
            "X-Alderson-Tier": decision.tier,
            "X-Alderson-Timestamp": ts_str,
        }
        if self.cfg.secret:
            signed = f"{ts_str}.".encode("ascii") + body
            headers["X-Alderson-Signature-256"] = f"sha256={hmac_sha256_hex(self.cfg.secret.encode('utf-8'), signed)}"
        headers.update(self.cfg.headers)

        attempts = self.cfg.max_retries + 1
        for attempt in range(attempts):
            req = urllib.request.Request(self.cfg.url, data=body, headers=headers, method="POST")
            retryable = False
            try:
                with urllib.request.urlopen(req, timeout=self.cfg.timeout_sec) as resp:
                    if 200 <= resp.status < 300:
                        return True
                    retryable = resp.status == 429 or resp.status >= 500
            except urllib.error.HTTPError as exc:
                retryable = exc.code == 429 or exc.code >= 500
            except Exception:
                retryable = True

            if not retryable or attempt + 1 >= attempts:
                break
            time.sleep(0.15 * (1 << min(attempt, 4)))
        return False

    def _deliver_jsonl(self, decision: AldersonDecision) -> bool:
        assert self.cfg.path is not None
        payload = format_payload(decision, self.cfg.format, routing_key=self.cfg.routing_key)
        line = json.dumps(payload, separators=(",", ":")) + "\n"
        if self.cfg.path == "stdout":
            sys.stdout.write(line)
            sys.stdout.flush()
            return True
        if self.cfg.path == "stderr":
            sys.stderr.write(line)
            sys.stderr.flush()
            return True
        with open(self.cfg.path, "a", encoding="utf-8") as fh:
            fh.write(line)
        return True


class _CustomHookSlot:
    def __init__(self, hook: AlertHook) -> None:
        self.hook = hook
        self.stats = _HookStats()
        self._lock = threading.Lock()


class HookDispatcher:
    """Non-blocking fan-out dispatcher for built-in and custom alert hooks."""

    def __init__(
        self,
        configs: list[HookConfig] | None = None,
        *,
        queue_capacity: int = 1024,
    ) -> None:
        self._lock = threading.RLock()
        self._queue_capacity = max(16, int(queue_capacity))
        self._builtin: list[_BuiltinWorkerSlot] = []
        self._custom: list[_CustomHookSlot] = []
        for cfg in configs or []:
            self.add_config(cfg)

    @classmethod
    def from_file(cls, path: str | Path) -> HookDispatcher:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        configs = [HookConfig.from_dict(item) for item in raw.get("hooks", [])]
        cap = int(raw.get("queue_capacity", 1024))
        return cls(configs, queue_capacity=cap)

    def add_config(self, cfg: HookConfig) -> None:
        resolved = HookConfig(
            name=cfg.name if (cfg.name and cfg.name != "hook") else f"{cfg.kind}-{len(self._builtin) + 1}",
            kind=cfg.kind,
            url=expand_env_vars(cfg.url) if cfg.url else None,
            path=expand_env_vars(cfg.path) if cfg.path else None,
            format=_normalize_format(cfg.format),
            tiers=tuple(cfg.tiers),
            surfaces=tuple(cfg.surfaces),
            tenants=tuple(cfg.tenants),
            headers={k: expand_env_vars(v) for k, v in cfg.headers.items()},
            secret=expand_env_vars(cfg.secret) if cfg.secret else None,
            routing_key=expand_env_vars(cfg.routing_key) if cfg.routing_key else None,
            timeout_sec=max(0.1, float(cfg.timeout_sec)),
            max_retries=max(0, int(cfg.max_retries)),
            cooldown_sec=max(0.0, float(cfg.cooldown_sec)),
        )
        if resolved.kind == "webhook":
            if not resolved.url or not resolved.url.startswith(("http://", "https://")):
                raise ValueError(f"Webhook hook '{resolved.name}' requires an http:// or https:// url")
        elif resolved.kind == "jsonl":
            if not resolved.path:
                raise ValueError(f"JSONL hook '{resolved.name}' requires a non-empty path")
            if resolved.path not in {"stdout", "stderr"}:
                Path(resolved.path).parent.mkdir(parents=True, exist_ok=True)
        else:
            raise ValueError(f"Unsupported hook kind '{resolved.kind}'")

        with self._lock:
            self._builtin.append(_BuiltinWorkerSlot(resolved, self._queue_capacity))

    def add_hook(self, hook: AlertHook | Callable[[AldersonDecision], None]) -> None:
        wrapped = hook if isinstance(hook, AlertHook) else CallbackHook(hook)
        with self._lock:
            self._custom.append(_CustomHookSlot(wrapped))

    def emit(self, decision: AldersonDecision) -> int:
        return self._emit_filtered(decision, only_hook=None, bypass_filters=False)

    def emit_test(self, hook_name: str | None = None, tenant_id: str = "default") -> dict[str, object]:
        from alderson.runtime import AldersonDecision

        now_ts = time.time()
        synthetic = AldersonDecision(
            entity_id="alderson-hook-test",
            target_id="route:/v1/hooks/test",
            ts=now_ts,
            dt_sec=0.0,
            surface="http_waf",
            stratum="http:POST:test@cold",
            template_key="POST /v1/hooks/test",
            tier="auto_block",
            event_score=4.2,
            entity_score=4.2,
            target_entity_score=0.0,
            base_score=4.2,
            tail_p=1e-4,
            evidence_factor=50.0,
            entity_risk=50.0,
            distinct_templates=1,
            target_suspicious_actors=0,
            distributed_fanin_alert=False,
            syntax_hit=True,
            syntax_evidence="hook_connectivity_test",
            active_stages=[("initial_access", 0.99)],
            baseline_distance=0.0,
            shadow_mode=False,
            latency_ms=0.0,
            tenant_id=tenant_id,
        )
        n = self._emit_filtered(synthetic, only_hook=hook_name, bypass_filters=True)
        return {"status": "dispatched", "dispatched_hooks": n, "tenant_id": tenant_id, "ts": now_ts}

    def _emit_filtered(
        self,
        decision: AldersonDecision,
        *,
        only_hook: str | None,
        bypass_filters: bool,
    ) -> int:
        dispatched = 0
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)

        for slot in builtin:
            if only_hook and slot.cfg.name != only_hook:
                continue
            if slot.try_enqueue(decision, bypass_filters=bypass_filters):
                dispatched += 1

        for cslot in custom:
            if only_hook and cslot.hook.name != only_hook:
                continue
            if not bypass_filters and not cslot.hook.matches(decision):
                continue
            with cslot._lock:
                cslot.stats.enqueued += 1
            try:
                cslot.hook.handle(decision)
                with cslot._lock:
                    cslot.stats.delivered += 1
                dispatched += 1
            except Exception:
                with cslot._lock:
                    cslot.stats.failed += 1

        return dispatched

    def flush(self, timeout: float = 5.0) -> None:
        with self._lock:
            builtin = list(self._builtin)
        for slot in builtin:
            slot.flush(timeout=timeout)

    def close(self, timeout: float = 2.0) -> None:
        with self._lock:
            builtin = list(self._builtin)
        for slot in builtin:
            slot.close(timeout=timeout)

    def summary_counts(self) -> dict[str, int]:
        delivered = failed = dropped = deduped = 0
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)
        for slot in builtin:
            with slot._lock:
                delivered += slot.stats.delivered
                failed += slot.stats.failed
                dropped += slot.stats.dropped
                deduped += slot.stats.deduped
        for cslot in custom:
            with cslot._lock:
                delivered += cslot.stats.delivered
                failed += cslot.stats.failed
                dropped += cslot.stats.dropped
                deduped += cslot.stats.deduped
        return {
            "configured": len(builtin) + len(custom),
            "delivered": delivered,
            "failed": failed,
            "dropped": dropped,
            "deduped": deduped,
        }

    def status(self) -> dict[str, object]:
        hooks_out: list[dict[str, object]] = []
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)

        for slot in builtin:
            safe_headers = {
                k: ("***" if any(tok in k.lower() for tok in ("auth", "token", "key", "secret")) else v)
                for k, v in slot.cfg.headers.items()
            }
            with slot._lock:
                stats_dict = slot.stats.to_dict()
            hooks_out.append(
                {
                    "name": slot.cfg.name,
                    "type": slot.cfg.kind,
                    "target": slot.cfg.url or slot.cfg.path or "",
                    "format": slot.cfg.format,
                    "tiers": list(slot.cfg.tiers),
                    "surfaces": list(slot.cfg.surfaces),
                    "tenants": list(slot.cfg.tenants),
                    "signed": bool(slot.cfg.secret),
                    "headers": safe_headers,
                    "timeout_sec": slot.cfg.timeout_sec,
                    "max_retries": slot.cfg.max_retries,
                    "cooldown_sec": slot.cfg.cooldown_sec,
                    "stats": stats_dict,
                }
            )
        for cslot in custom:
            with cslot._lock:
                stats_dict = cslot.stats.to_dict()
            hooks_out.append({"name": cslot.hook.name, "type": cslot.hook.kind, "stats": stats_dict})

        totals = self.summary_counts()
        return {
            "configured": totals["configured"],
            "totals": {k: totals[k] for k in ("delivered", "failed", "dropped", "deduped")},
            "hooks": hooks_out,
        }

    def prometheus_lines(self) -> list[str]:
        totals = self.summary_counts()
        lines = [
            "# HELP alderson_hooks_configured Configured alert hooks",
            "# TYPE alderson_hooks_configured gauge",
            f"alderson_hooks_configured {totals['configured']}",
            "# HELP alderson_hook_deliveries_total Hook delivery outcomes",
            "# TYPE alderson_hook_deliveries_total counter",
        ]
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)
        for slot in builtin:
            name = slot.cfg.name.replace("\\", "\\\\").replace('"', '\\"')
            with slot._lock:
                st = slot.stats.to_dict()
            for status in ("delivered", "failed", "dropped", "deduped"):
                lines.append(f'alderson_hook_deliveries_total{{hook="{name}",status="{status}"}} {st[status]}')
        for cslot in custom:
            name = cslot.hook.name.replace("\\", "\\\\").replace('"', '\\"')
            with cslot._lock:
                st = cslot.stats.to_dict()
            for status in ("delivered", "failed"):
                lines.append(f'alderson_hook_deliveries_total{{hook="{name}",status="{status}"}} {st[status]}')
        return lines
