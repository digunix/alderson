"""Alderson zero-PyTorch ONNX Runtime streaming security sidecar."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import re
import threading
import time
import zlib
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from alderson.calibration import (
    AlertTier,
    EntityRiskAccumulator,
    StratumCalibrator,
    ThresholdController,
    _EntityRiskState,
    cadence_band,
    extract_http_stratum,
    extract_log_template,
)
from alderson.canonicalizer import canonicalize_log
from alderson.features import (
    EventContextMeta,
    OnlineBaselineTracker,
    detect_surface,
    extract_target_id,
)
from alderson.hooks import AlertHook, CallbackHook, HookConfig, HookDispatcher
from alderson.syntax_verifier import is_sql_in_prose_context, verify_http_syntax

STAGE_NAMES: tuple[str, ...] = (
    "recon",
    "initial_access",
    "execution",
    "persistence",
    "priv_esc",
    "credential_access",
    "lateral_movement",
    "exfiltration",
)

_READONLY_METADATA_OP_RE = re.compile(
    r"(?i)op=(?:sts:GetCallerIdentity|iam:ListRoles|iam:GetRole|s3:ListBuckets|ec2:DescribeInstances|"
    r"kms:ListKeys|keyvault:SecretList|vault:list|healthcheck)"
)
_CLOUD_AUDIT_TAMPER_RE = re.compile(
    r"(?i)\bop=(?:cloudtrail:(?:DeleteTrail|StopLogging)|guardduty:(?:DeleteDetector|DisassociateFromMasterAccount)|"
    r"config:(?:StopConfigurationRecorder|DeleteConfigurationRecorder))\b"
)


@dataclass
class AldersonConfig:
    bundle_dir: str = "models/alderson/onnx"
    precision: str = "default"  # "default" | "int8"
    verify_sha256: bool = True
    intra_op_threads: int = 4
    inter_op_threads: int = 1
    providers: tuple[str, ...] = ("CPUExecutionProvider",)
    max_entities: int = 100_000
    max_targets: int = 50_000
    state_fp16: bool = True
    enable_target_correlation: bool = True
    target_fanin_window_sec: float = 300.0
    distributed_fanin_min_actors: int = 8
    alpha_block: float = 1e-3
    alpha_entity: float = 1e-3
    min_distinct_templates_for_page: int = 2
    direct_page_margin: float = 0.85
    shadow_warmup_events: int = 0
    allowlisted_entities: list[str] = field(default_factory=list)
    entity_page_threshold: float | None = None
    inline_threshold: float | None = None
    stage_prob_thr: float = 0.45
    load_snapshot_path: str | None = None
    enable_rate_normalization: bool = True
    calibration_decay_rho: float = 0.999
    enable_feedback_controller: bool = True
    feedback_max_shift: float = 0.75
    max_tenants: int = 1_024
    hooks: list[HookConfig] = field(default_factory=list)
    hooks_config_path: str | None = None
    hook_queue_capacity: int = 1024


@dataclass
class AldersonDecision:
    entity_id: str
    target_id: str
    ts: float
    dt_sec: float
    surface: str
    stratum: str
    template_key: str
    tier: str
    event_score: float
    entity_score: float
    target_entity_score: float
    base_score: float
    tail_p: float
    evidence_factor: float
    entity_risk: float
    distinct_templates: int
    target_suspicious_actors: int
    distributed_fanin_alert: bool
    syntax_hit: bool
    syntax_evidence: str
    active_stages: list[tuple[str, float]]
    baseline_distance: float
    shadow_mode: bool
    latency_ms: float
    tenant_id: str = "default"
    calibration_score: float = 0.0
    threshold_offset: float = 0.0
    top_evidence: list[dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "tenant_id": self.tenant_id,
            "entity_id": self.entity_id,
            "target_id": self.target_id,
            "ts": self.ts,
            "dt_sec": round(self.dt_sec, 3),
            "surface": self.surface,
            "stratum": self.stratum,
            "template_key": self.template_key,
            "tier": self.tier,
            "event_score": round(self.event_score, 4),
            "entity_score": round(self.entity_score, 4),
            "target_entity_score": round(self.target_entity_score, 4),
            "base_score": round(self.base_score, 4),
            "calibration_score": round(self.calibration_score, 4),
            "threshold_offset": round(self.threshold_offset, 4),
            "tail_p": round(self.tail_p, 6),
            "evidence_factor": round(self.evidence_factor, 3),
            "entity_risk": round(self.entity_risk, 3),
            "distinct_templates": self.distinct_templates,
            "target_suspicious_actors": self.target_suspicious_actors,
            "distributed_fanin_alert": self.distributed_fanin_alert,
            "syntax_hit": self.syntax_hit,
            "syntax_evidence": self.syntax_evidence,
            "active_stages": self.active_stages,
            "baseline_distance": round(self.baseline_distance, 4),
            "shadow_mode": self.shadow_mode,
            "latency_ms": round(self.latency_ms, 3),
            "top_evidence": self.top_evidence,
        }

    def to_ocsf_finding(self) -> dict[str, object]:
        sev_map = {
            "allow": (1, "Informational"),
            "allowlisted": (1, "Informational"),
            "watch": (2, "Low"),
            "verify": (3, "Medium"),
            "incident_page": (4, "High"),
            "auto_block": (5, "Critical"),
        }
        sev_id, sev_label = sev_map.get(self.tier, (1, "Informational"))
        act_id = 2 if self.tier == "auto_block" else (1 if self.tier in {"allow", "allowlisted"} else 99)
        return {
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "type_uid": 200401,
            "time": int(self.ts * 1000.0),
            "severity_id": sev_id,
            "severity": sev_label,
            "action_id": act_id,
            "action": self.tier,
            "status_id": 1,
            "confidence_score": int(round(max(0.0, min(100.0, (1.0 - self.tail_p) * 100.0)))),
            "metadata": {
                "version": "1.3.0",
                "product": {"name": "Alderson", "vendor_name": "alderson", "version": "1.0.0"},
                "tenant_uid": self.tenant_id,
            },
            "finding_info": {
                "uid": f"{self.tenant_id}:{self.entity_id}:{int(self.ts * 1000)}",
                "title": f"Alderson {self.tier} on {self.surface} ({self.entity_id})",
                "analytic": {"name": "Alderson", "type": "Inline Streaming Sensor"},
                "attacks": [{"tactic": {"name": st}, "confidence": prob} for st, prob in self.active_stages],
            },
            "actor": {"user": {"uid": self.entity_id}},
            "resources": [{"uid": self.target_id, "type": self.surface}],
            "evidences": self.top_evidence,
            "unmapped": {
                "stratum": self.stratum,
                "template_key": self.template_key,
                "entity_score": round(self.entity_score, 4),
                "event_score": round(self.event_score, 4),
                "tail_p": round(self.tail_p, 6),
                "syntax_hit": self.syntax_hit,
                "syntax_evidence": self.syntax_evidence,
                "latency_ms": round(self.latency_ms, 3),
            },
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class AldersonEngine:
    """Zero-PyTorch ONNX Runtime inference engine."""

    def __init__(
        self,
        bundle_dir: str | Path,
        *,
        precision: str = "default",
        verify_sha256: bool = True,
        intra_op_threads: int = 4,
        inter_op_threads: int = 1,
        providers: tuple[str, ...] = ("CPUExecutionProvider",),
    ) -> None:
        self.bundle_dir = Path(bundle_dir)
        manifest_p = self.bundle_dir / "manifest.json"
        if not manifest_p.exists():
            raise FileNotFoundError(f"ONNX bundle manifest not found: {manifest_p}")
        self.manifest: dict[str, Any] = json.loads(manifest_p.read_text(encoding="utf-8"))

        enc_file = self.manifest["int8_encoder"] if precision == "int8" else self.manifest["default_encoder"]
        step_file = self.manifest["state_step"]
        tok_file = self.manifest["tokenizer"]

        self.encoder_path = self.bundle_dir / enc_file
        self.step_path = self.bundle_dir / step_file
        self.tokenizer_path = self.bundle_dir / tok_file
        self.precision = precision

        if verify_sha256:
            digests = self.manifest.get("sha256", {})
            for fname, fpath in ((enc_file, self.encoder_path), (step_file, self.step_path), (tok_file, self.tokenizer_path)):
                expected = digests.get(fname)
                if expected and _sha256_file(fpath) != expected:
                    raise ValueError(f"SHA-256 integrity mismatch for {fpath}")

        self.embed_dim = int(self.manifest["embed_dim"])
        self.ctx_dim = int(self.manifest["ctx_dim"])
        self.num_heads = int(self.manifest["num_heads"])
        self.head_state_dim = int(self.manifest["head_state_dim"])
        self.max_length = int(self.manifest["max_length"])
        self.fixed_buckets = sorted(int(b) for b in self.manifest.get("fixed_buckets", [64, 128, 256]))
        self.default_threshold = float(self.manifest.get("default_threshold", -1.5))
        self.inline_threshold = float(self.manifest.get("inline_threshold", -0.063))

        self.tokenizer = Tokenizer.from_file(str(self.tokenizer_path))
        self.tokenizer.enable_truncation(max_length=self.max_length)
        pad_id = self.tokenizer.token_to_id("[PAD]")
        if pad_id is None:
            pad_id = self.tokenizer.token_to_id("<pad>") or 0
        self.pad_id = int(pad_id)

        so_enc = ort.SessionOptions()
        so_enc.intra_op_num_threads = int(intra_op_threads)
        so_enc.inter_op_num_threads = int(inter_op_threads)
        so_enc.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        so_step = ort.SessionOptions()
        so_step.intra_op_num_threads = 1
        so_step.inter_op_num_threads = 1
        so_step.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        self.enc_sess = ort.InferenceSession(str(self.encoder_path), sess_options=so_enc, providers=list(providers))
        self.step_sess = ort.InferenceSession(str(self.step_path), sess_options=so_step, providers=list(providers))

    def _pick_bucket(self, max_tok_len: int) -> int:
        for b in self.fixed_buckets:
            if max_tok_len <= b:
                return b
        return self.max_length

    def encode_texts(self, texts: list[str]) -> tuple[np.ndarray, np.ndarray]:
        encs = self.tokenizer.encode_batch(texts)
        max_len = max((len(e.ids) for e in encs), default=1)
        bucket = self._pick_bucket(max_len)
        B = len(encs)
        ids = np.full((B, bucket), self.pad_id, dtype=np.int64)
        mask = np.zeros((B, bucket), dtype=np.int64)
        for i, e in enumerate(encs):
            n = min(len(e.ids), bucket)
            if n > 0:
                ids[i, :n] = e.ids[:n]
                mask[i, :n] = e.attention_mask[:n]
        u, zb = self.enc_sess.run(None, {"input_ids": ids, "attention_mask": mask})
        return np.asarray(u, dtype=np.float32), np.asarray(zb, dtype=np.float32).reshape(-1)

    def step_state(
        self,
        u_t: np.ndarray,
        f_t: np.ndarray,
        dt_t: np.ndarray,
        state_prev: np.ndarray,
        z_base_t: np.ndarray,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        f_in = np.asarray(f_t, dtype=np.float32)
        if f_in.shape[-1] > self.ctx_dim:
            f_in = f_in[:, : self.ctx_dim]
        elif f_in.shape[-1] < self.ctx_dim:
            pad = np.zeros((f_in.shape[0], self.ctx_dim - f_in.shape[-1]), dtype=np.float32)
            f_in = np.concatenate([f_in, pad], axis=-1)
        ev_l, ent_l, stg_l, surp, st_next = self.step_sess.run(
            None,
            {
                "u_t": np.asarray(u_t, dtype=np.float32),
                "f_t": np.ascontiguousarray(f_in, dtype=np.float32),
                "dt_t": np.asarray(dt_t, dtype=np.float32).reshape(-1),
                "state_prev": np.asarray(state_prev, dtype=np.float32),
                "z_base_t": np.asarray(z_base_t, dtype=np.float32).reshape(-1),
            },
        )
        return (
            np.asarray(ev_l, dtype=np.float32).reshape(-1),
            np.asarray(ent_l, dtype=np.float32).reshape(-1),
            np.asarray(stg_l, dtype=np.float32),
            np.asarray(surp, dtype=np.float32),
            np.asarray(st_next, dtype=np.float32),
        )


class _EntityStateStore:
    """Bounded LRU store holding fixed 2.0 KB FP16 states and top-evidence history."""

    def __init__(self, shape: tuple[int, int] = (4, 256), max_entities: int = 100_000, use_fp16: bool = True) -> None:
        self.shape = shape
        self.max_entities = max_entities
        self.use_fp16 = use_fp16
        self._states: OrderedDict[str, np.ndarray] = OrderedDict()
        self._last_ts: dict[str, float] = {}
        self._last_esc: dict[str, float] = {}
        self._high_hits: dict[str, int] = {}
        self._last_ent_score: dict[str, float] = {}
        self._evidence: dict[str, list[dict[str, object]]] = {}
        self.evictions: int = 0

    def bytes_per_entity(self) -> int:
        return self.shape[0] * self.shape[1] * (2 if self.use_fp16 else 4)

    def get_state(self, key: str) -> np.ndarray:
        st = self._states.get(key)
        if st is None:
            return np.zeros(self.shape, dtype=np.float32)
        self._states.move_to_end(key)
        return st.astype(np.float32, copy=False)

    def put_state(self, key: str, state: np.ndarray, ts: float | None = None) -> None:
        arr = state.astype(np.float16 if self.use_fp16 else np.float32, copy=True)
        if key in self._states:
            self._states[key] = arr
            self._states.move_to_end(key)
        else:
            if len(self._states) >= self.max_entities:
                old_k, _ = self._states.popitem(last=False)
                self._last_ts.pop(old_k, None)
                self._last_esc.pop(old_k, None)
                self._high_hits.pop(old_k, None)
                self._last_ent_score.pop(old_k, None)
                self._evidence.pop(old_k, None)
                self.evictions += 1
            self._states[key] = arr
        if ts is not None:
            self._last_ts[key] = float(ts)

    def get_dt_and_touch(self, key: str, ts: float) -> float:
        prev = self._last_ts.get(key)
        self._last_ts[key] = float(ts)
        return 0.0 if prev is None else max(0.0, float(ts - prev))

    def get_last_esc(self, key: str) -> float:
        return self._last_esc.get(key, 0.0)

    def set_last_esc(self, key: str, val: float) -> None:
        self._last_esc[key] = float(val)

    def get_prior_hi(self, key: str) -> int:
        return self._high_hits.get(key, 0)

    def get_last_ent_score(self, key: str) -> float:
        return self._last_ent_score.get(key, -3.0)

    def update_summary(self, key: str, ent_score: float, is_high_risk: bool) -> None:
        self._last_ent_score[key] = float(ent_score)
        if is_high_risk:
            self._high_hits[key] = self._high_hits.get(key, 0) + 1

    def record_evidence(self, key: str, entry: dict[str, object], max_slots: int = 5) -> None:
        ring = self._evidence.get(key)
        if ring is None:
            ring = []
            self._evidence[key] = ring
        ring.append(entry)
        ring.sort(key=lambda r: (float(r["delta_score"]), float(r["event_score"])), reverse=True)
        if len(ring) > max_slots:
            del ring[max_slots:]

    def get_top_evidence(self, key: str, k: int = 3) -> list[dict[str, object]]:
        return list(self._evidence.get(key, [])[:k])

    @property
    def active_entities(self) -> int:
        return len(self._states)

    def state_ram_bytes(self) -> int:
        return len(self._states) * self.bytes_per_entity()


class _TargetFanInTracker:
    def __init__(self, window_sec: float = 300.0, max_targets: int = 50_000) -> None:
        self.window_sec = window_sec
        self.max_targets = max_targets
        self._hits: OrderedDict[str, deque[tuple[float, str, bool]]] = OrderedDict()

    def record_and_count(self, target_id: str, actor_id: str, ts: float, is_suspicious: bool) -> tuple[int, int]:
        dq = self._hits.get(target_id)
        if dq is None:
            if len(self._hits) >= self.max_targets:
                self._hits.popitem(last=False)
            dq = deque(maxlen=512)
            self._hits[target_id] = dq
        else:
            self._hits.move_to_end(target_id)
        cutoff = ts - self.window_sec
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        dq.append((ts, actor_id, bool(is_suspicious)))
        susp = {aid for _, aid, s in dq if s}
        all_a = {aid for _, aid, _ in dq}
        return len(susp), len(all_a)

    def export_state(self) -> dict[str, list[tuple[float, str, bool]]]:
        return {k: list(v) for k, v in self._hits.items()}

    def load_state(self, state: dict[str, Any]) -> None:
        self._hits.clear()
        for k, rows in state.items():
            self._hits[str(k)] = deque([(float(t), str(a), bool(s)) for t, a, s in rows], maxlen=512)


class _BaselineCentroids:
    def __init__(self, dim: int = 256, k: int = 32, ema: float = 0.05) -> None:
        self.dim = dim
        self.k = k
        self.ema = ema
        self.centroids = np.zeros((k, dim), dtype=np.float32)
        self.filled = np.zeros(k, dtype=bool)
        self.counts = np.zeros(k, dtype=np.int64)

    def distance(self, u: np.ndarray) -> np.ndarray:
        if not self.filled.any():
            return np.zeros(u.shape[0], dtype=np.float32)
        u_n = u / np.maximum(np.linalg.norm(u, axis=-1, keepdims=True), 1e-6)
        p = self.centroids[self.filled]
        p_n = p / np.maximum(np.linalg.norm(p, axis=-1, keepdims=True), 1e-6)
        return (1.0 - np.max(u_n @ p_n.T, axis=-1)).astype(np.float32)

    def update(self, u: np.ndarray, benign_mask: np.ndarray) -> None:
        for row in u[np.where(benign_mask)[0]]:
            norm = float(np.linalg.norm(row))
            if norm < 1e-6:
                continue
            vec = row / norm
            if not self.filled.all():
                slot = int(np.where(~self.filled)[0][0])
                self.centroids[slot] = vec
                self.filled[slot] = True
                self.counts[slot] = 1
            else:
                p_n = self.centroids / np.maximum(np.linalg.norm(self.centroids, axis=-1, keepdims=True), 1e-6)
                slot = int(np.argmax(p_n @ vec))
                self.centroids[slot] = (1.0 - self.ema) * self.centroids[slot] + self.ema * vec
                self.counts[slot] += 1


@dataclass
class _TenantRuntimeState:
    tenant_id: str
    state_store: _EntityStateStore
    target_state_store: _EntityStateStore
    target_fanin: _TargetFanInTracker
    baseline_tracker: OnlineBaselineTracker
    centroids: _BaselineCentroids
    calibrator: StratumCalibrator
    controller: ThresholdController
    entity_risk: EntityRiskAccumulator
    shadow_scores: list[float] = field(default_factory=list)
    shadow_strata: list[str] = field(default_factory=list)
    shadow_syntax: list[bool] = field(default_factory=list)
    shadow_fitted: bool = False


def _extract_stratum(canonical_text: str, surface: str, dt_sec: float = 0.0) -> str:
    band = cadence_band(dt_sec)
    if surface == "http_waf":
        return f"{extract_http_stratum(canonical_text)}@{band}"
    return f"{surface}@{band}"


class AldersonSidecar:
    """Zero-PyTorch multi-tenant ONNX streaming security sidecar."""

    def __init__(self, cfg: AldersonConfig) -> None:
        self.cfg = cfg
        self.engine = AldersonEngine(
            cfg.bundle_dir,
            precision=cfg.precision,
            verify_sha256=cfg.verify_sha256,
            intra_op_threads=cfg.intra_op_threads,
            inter_op_threads=cfg.inter_op_threads,
            providers=cfg.providers,
        )
        if cfg.entity_page_threshold is None:
            cfg.entity_page_threshold = float(self.engine.default_threshold)
        if cfg.inline_threshold is None:
            cfg.inline_threshold = float(self.engine.inline_threshold)

        self._lock = threading.RLock()
        self._tenants: OrderedDict[str, _TenantRuntimeState] = OrderedDict()
        self._get_tenant("default")

        self.total_events: int = 0
        self.total_time_sec: float = 0.0
        self.distributed_fanin_alerts: int = 0
        self.tier_counts: dict[str, int] = {t.value: 0 for t in AlertTier}
        self.feedback_fp_total: int = 0
        self.feedback_tp_total: int = 0
        self._latency_ring: deque[float] = deque(maxlen=1024)

        if cfg.hooks_config_path:
            self.hooks = HookDispatcher.from_file(cfg.hooks_config_path)
            for hcfg in cfg.hooks:
                self.hooks.add_config(hcfg)
        else:
            self.hooks = HookDispatcher(cfg.hooks, queue_capacity=cfg.hook_queue_capacity)

        if cfg.load_snapshot_path and Path(cfg.load_snapshot_path).exists():
            self.load_snapshot(cfg.load_snapshot_path)

    def add_hook(self, hook: AlertHook | Any) -> None:
        """Register a custom AlertHook instance or callable(decision) hook."""
        self.hooks.add_hook(hook)

    def add_hook_config(self, cfg: HookConfig) -> None:
        """Register an additional built-in webhook or JSONL sink at runtime."""
        self.hooks.add_config(cfg)

    def hooks_status(self) -> dict[str, object]:
        return self.hooks.status()

    def emit_test_hook(self, hook_name: str | None = None, tenant_id: str = "default") -> dict[str, object]:
        return self.hooks.emit_test(hook_name=hook_name, tenant_id=tenant_id)

    def flush_hooks(self, timeout: float = 5.0) -> None:
        self.hooks.flush(timeout=timeout)

    def close(self) -> None:
        self.hooks.close()

    def _create_tenant(self, tenant_id: str) -> _TenantRuntimeState:
        head_shape = (self.engine.num_heads, self.engine.head_state_dim)
        return _TenantRuntimeState(
            tenant_id=tenant_id,
            state_store=_EntityStateStore(head_shape, max_entities=self.cfg.max_entities, use_fp16=self.cfg.state_fp16),
            target_state_store=_EntityStateStore(head_shape, max_entities=self.cfg.max_targets, use_fp16=self.cfg.state_fp16),
            target_fanin=_TargetFanInTracker(window_sec=self.cfg.target_fanin_window_sec, max_targets=self.cfg.max_targets),
            baseline_tracker=OnlineBaselineTracker(max_entities=self.cfg.max_entities),
            centroids=_BaselineCentroids(dim=self.engine.embed_dim, k=32),
            calibrator=StratumCalibrator(
                min_stratum_size=25,
                min_cadence_stratum_size=100,
                trim_frac=0.01,
                decay_rho=self.cfg.calibration_decay_rho,
            ),
            controller=ThresholdController(max_shift=self.cfg.feedback_max_shift),
            entity_risk=EntityRiskAccumulator(
                alpha_block=self.cfg.alpha_block,
                alpha_entity=self.cfg.alpha_entity,
                min_distinct_templates_for_page=self.cfg.min_distinct_templates_for_page,
                allowlisted_entities=self.cfg.allowlisted_entities,
            ),
        )

    def _get_tenant(self, tenant_id: str | None) -> _TenantRuntimeState:
        tid = (tenant_id or "default").strip() or "default"
        ctx = self._tenants.get(tid)
        if ctx is not None:
            self._tenants.move_to_end(tid)
            return ctx
        if len(self._tenants) >= self.cfg.max_tenants:
            self._tenants.popitem(last=False)
        ctx = self._create_tenant(tid)
        self._tenants[tid] = ctx
        return ctx

    def fit_shadow_calibration(
        self,
        scores: np.ndarray | list[float],
        strata: list[str] | None = None,
        is_syntax_hit: np.ndarray | list[bool] | None = None,
        tenant_id: str = "default",
    ) -> dict[str, int]:
        with self._lock:
            t_ctx = self._get_tenant(tenant_id)
            sc_arr = np.asarray(scores, dtype=np.float64)
            syn_arr = np.asarray(is_syntax_hit, dtype=bool) if is_syntax_hit is not None else None
            t_ctx.calibrator.fit_shadow(sc_arr, strata=strata, is_syntax_hit=syn_arr)
            t_ctx.shadow_fitted = True
            return {
                "n_shadow_total": len(sc_arr),
                "n_shadow_clean": t_ctx.calibrator.n_shadow_clean,
                "n_strata": len(t_ctx.calibrator._strata_sorted),
            }

    def finalize_shadow_warmup(self, tenant_id: str = "default") -> dict[str, int]:
        with self._lock:
            t_ctx = self._get_tenant(tenant_id)
            if not t_ctx.shadow_scores:
                return {"n_shadow_total": 0, "n_shadow_clean": 0, "n_strata": 0}
            return self.fit_shadow_calibration(
                t_ctx.shadow_scores, t_ctx.shadow_strata, t_ctx.shadow_syntax, tenant_id=tenant_id
            )

    def _fallback_p_e(self, score: float, thr: float) -> tuple[float, float]:
        margin = score - thr
        p_val = float(1.0 / (1.0 + math.exp(max(-20.0, min(20.0, margin * 1.4)))))
        p_val = max(1e-6, min(1.0, p_val))
        return p_val, float(0.5 * (p_val ** -0.5))

    def _stratum_threshold(self, t_ctx: _TenantRuntimeState, stratum: str) -> tuple[float, float]:
        base_thr = max(0.0, float(self.cfg.entity_page_threshold))  # type: ignore[arg-type]
        if not t_ctx.shadow_fitted:
            return base_thr, 0.0
        q99 = t_ctx.calibrator.threshold(alpha=0.01, stratum=stratum)
        if not np.isfinite(q99):
            return base_thr, 0.0
        thr_off = t_ctx.controller.get_offset(stratum) if self.cfg.enable_feedback_controller else 0.0
        if t_ctx.calibrator.ref_size(stratum) >= 100:
            thr = float(max(-2.0, q99))
        else:
            thr = float(max(min(base_thr, 0.50), q99))
        return float(thr + thr_off), float(thr_off)

    def _resolve_decision(
        self,
        t_ctx: _TenantRuntimeState,
        canon: str,
        meta: EventContextMeta,
        target_id: str,
        surface: str,
        dt_sec: float,
        is_known_automation: bool,
        syntax_hit: bool,
        syntax_evidence: str,
        ev_score: float,
        actor_ent_score: float,
        target_ent_score: float,
        base_score: float,
        stage_logits_row: np.ndarray,
        baseline_dist: float,
        latency_ms: float,
        sql_in_prose: bool = False,
    ) -> AldersonDecision:
        stratum = _extract_stratum(canon, surface, dt_sec=dt_sec)
        tmpl = extract_log_template(canon)

        is_specific_asset = target_id.startswith(("pod:", "host:", "res:"))
        if self.cfg.enable_target_correlation and is_specific_asset and (syntax_hit or ev_score >= 0.0):
            eff_ent_score = max(actor_ent_score, target_ent_score)
        else:
            eff_ent_score = actor_ent_score

        esc_t = max(0.0, eff_ent_score - ev_score)
        prev_esc = t_ctx.state_store.get_last_esc(meta.entity_id)
        dec_esc = prev_esc * math.exp(-(math.log(2.0) / 10.0) * min(dt_sec, 600.0)) if dt_sec > 0.0 else 0.0
        delta_esc = max(0.0, esc_t - dec_esc)
        t_ctx.state_store.set_last_esc(meta.entity_id, esc_t)
        cal_score = float(ev_score + delta_esc) if self.cfg.enable_rate_normalization else float(eff_ent_score)

        in_shadow = self.cfg.shadow_warmup_events > 0 and not t_ctx.shadow_fitted
        if in_shadow:
            t_ctx.shadow_scores.append(cal_score)
            t_ctx.shadow_strata.append(stratum)
            t_ctx.shadow_syntax.append(syntax_hit)
            if len(t_ctx.shadow_scores) >= self.cfg.shadow_warmup_events:
                self.finalize_shadow_warmup(tenant_id=t_ctx.tenant_id)
                in_shadow = False

        ent_thr, thr_off = self._stratum_threshold(t_ctx, stratum)
        decision_score = cal_score if (t_ctx.shadow_fitted and self.cfg.enable_rate_normalization) else eff_ent_score

        if t_ctx.shadow_fitted:
            p_val = t_ctx.calibrator.tail_probability(cal_score - thr_off, stratum=stratum)
            e_val = t_ctx.calibrator.evidence_factor(cal_score - thr_off, stratum=stratum)
        else:
            p_val, e_val = self._fallback_p_e(decision_score, ent_thr)

        is_benign_sql_prose = bool(sql_in_prose and not syntax_hit)
        is_fanin_target = target_id.startswith(("route:", "pod:", "host:", "res:"))
        is_suspicious_ev = bool(
            (not is_benign_sql_prose)
            and (
                syntax_hit
                or (meta.http_status is not None and meta.http_status in (401, 403))
                or (decision_score >= max(1.0, ent_thr) and (not t_ctx.shadow_fitted or p_val <= 0.015))
            )
        )
        if self.cfg.enable_target_correlation and is_fanin_target and not in_shadow:
            n_susp_actors, n_all_actors = t_ctx.target_fanin.record_and_count(
                target_id, meta.entity_id, meta.ts, is_suspicious=is_suspicious_ev
            )
        else:
            n_susp_actors, n_all_actors = 0, 0
        dist_fanin_alert = bool(
            self.cfg.enable_target_correlation
            and is_fanin_target
            and not in_shadow
            and is_suspicious_ev
            and n_susp_actors >= self.cfg.distributed_fanin_min_actors
            and (n_susp_actors / max(1, n_all_actors)) >= 0.15
        )
        if dist_fanin_alert:
            self.distributed_fanin_alerts += 1

        if is_benign_sql_prose or (not syntax_hit and decision_score < ent_thr - 1.2):
            e_val = min(e_val, 1.0)

        risk_dec = t_ctx.entity_risk.update(
            entity_id=meta.entity_id,
            ts=meta.ts,
            canonical_text=canon,
            tail_p=p_val,
            evidence_factor=e_val,
            is_syntax_auto_block=syntax_hit,
        )

        probs = 1.0 / (1.0 + np.exp(-np.clip(stage_logits_row, -20.0, 20.0)))
        active_stages = sorted(
            [(STAGE_NAMES[i], round(float(probs[i]), 3)) for i in range(len(STAGE_NAMES)) if probs[i] >= self.cfg.stage_prob_thr],
            key=lambda kv: kv[1],
            reverse=True,
        )[:4]

        prior_hi = t_ctx.state_store.get_prior_hi(meta.entity_id)
        is_borderline_hi = decision_score >= ent_thr
        strong_direct_page = decision_score >= (ent_thr + self.cfg.direct_page_margin)
        persistent_page = (
            is_borderline_hi
            and (prior_hi >= 1)
            and (risk_dec.distinct_templates >= self.cfg.min_distinct_templates_for_page)
        )
        is_readonly_automation = (
            is_known_automation
            and not syntax_hit
            and "status=Success" in canon
            and bool(_READONLY_METADATA_OP_RE.search(canon))
        )
        http_needs_corroboration = surface == "http_waf" and not syntax_hit and t_ctx.shadow_fitted
        allow_direct_page = (not is_readonly_automation) and (not http_needs_corroboration)
        allow_persistent_page = not is_readonly_automation

        min_p_stratum = t_ctx.calibrator.min_achievable_p(stratum=stratum) if t_ctx.shadow_fitted else 0.0
        p_gate_direct = max(self.cfg.alpha_entity * 10.0, 0.015, min_p_stratum * 1.05)
        p_gate_persist = max(self.cfg.alpha_entity * 15.0, 0.02, min_p_stratum * 1.05)

        is_cloud_audit_tamper = (
            surface == "cloud_iam"
            and "status=Failure" not in canon
            and bool(_CLOUD_AUDIT_TAMPER_RE.search(canon))
        )
        is_http_auth_bruteforce = (
            surface == "http_waf"
            and meta.http_status in (401, 403)
            and t_ctx.baseline_tracker.recent_denied_1m(meta.entity_id, meta.ts) >= 10
        )

        if risk_dec.tier == AlertTier.ALLOWLISTED:
            tier = AlertTier.ALLOWLISTED
        elif in_shadow:
            tier = AlertTier.WATCH
        elif sql_in_prose and not syntax_hit:
            tier = AlertTier.ALLOW
        elif syntax_hit:
            tier = AlertTier.AUTO_BLOCK
        elif (
            dist_fanin_alert
            or is_cloud_audit_tamper
            or is_http_auth_bruteforce
            or risk_dec.tier == AlertTier.INCIDENT_PAGE
            or (allow_direct_page and strong_direct_page and (not t_ctx.shadow_fitted or p_val <= p_gate_direct))
            or (allow_persistent_page and persistent_page and (not t_ctx.shadow_fitted or p_val <= p_gate_persist))
        ):
            tier = AlertTier.INCIDENT_PAGE
        elif (
            (is_borderline_hi or ev_score >= ent_thr - 1.0 or decision_score >= ent_thr - 0.8 or risk_dec.tier == AlertTier.VERIFY)
            and (not t_ctx.shadow_fitted or p_val <= 0.05)
        ):
            tier = AlertTier.VERIFY
        elif (ev_score >= ent_thr - 2.0 or risk_dec.tier == AlertTier.WATCH) and (not t_ctx.shadow_fitted or p_val <= 0.12):
            tier = AlertTier.WATCH
        else:
            tier = AlertTier.ALLOW

        if self.cfg.enable_feedback_controller and t_ctx.shadow_fitted and not in_shadow:
            t_ctx.controller.observe(stratum, is_false_positive_alert=False, is_syntax_hit=syntax_hit)

        prev_ent_s = t_ctx.state_store.get_last_ent_score(meta.entity_id)
        delta_ent_s = float(eff_ent_score - prev_ent_s)
        top_stage = active_stages[0][0] if active_stages else "none"
        if not (sql_in_prose and not syntax_hit) and (
            syntax_hit or is_borderline_hi or delta_ent_s >= 0.5 or ev_score >= ent_thr - 1.5
        ):
            t_ctx.state_store.record_evidence(
                meta.entity_id,
                {
                    "ts": float(meta.ts),
                    "surface": surface,
                    "template_key": tmpl,
                    "event_score": round(float(ev_score), 4),
                    "entity_score": round(float(eff_ent_score), 4),
                    "delta_score": round(float(delta_ent_s), 4),
                    "top_stage": top_stage,
                    "syntax_evidence": syntax_evidence,
                },
            )
        top_ev_out = (
            t_ctx.state_store.get_top_evidence(meta.entity_id, k=3)
            if tier in {AlertTier.AUTO_BLOCK, AlertTier.INCIDENT_PAGE, AlertTier.VERIFY}
            else []
        )

        dec = AldersonDecision(
            entity_id=meta.entity_id,
            target_id=target_id,
            ts=float(meta.ts),
            dt_sec=float(dt_sec),
            surface=surface,
            stratum=stratum,
            template_key=tmpl,
            tier=tier.value,
            event_score=float(ev_score),
            entity_score=float(eff_ent_score),
            target_entity_score=float(target_ent_score),
            base_score=float(base_score),
            tail_p=float(p_val),
            evidence_factor=float(e_val),
            entity_risk=float(risk_dec.entity_risk),
            distinct_templates=int(risk_dec.distinct_templates),
            target_suspicious_actors=int(n_susp_actors),
            distributed_fanin_alert=dist_fanin_alert,
            syntax_hit=bool(syntax_hit),
            syntax_evidence=syntax_evidence,
            active_stages=active_stages,
            baseline_distance=float(baseline_dist),
            shadow_mode=bool(in_shadow),
            latency_ms=float(latency_ms),
            tenant_id=t_ctx.tenant_id,
            calibration_score=float(cal_score),
            threshold_offset=float(thr_off),
            top_evidence=top_ev_out,
        )
        t_ctx.state_store.update_summary(
            meta.entity_id,
            eff_ent_score,
            is_high_risk=bool(is_borderline_hi and not (sql_in_prose and not syntax_hit)),
        )
        return dec

    def score_batch(self, events: list[tuple[str, EventContextMeta]]) -> list[AldersonDecision]:
        if not events:
            return []
        t0 = time.perf_counter()
        N = len(events)
        with self._lock:
            canons: list[str] = []
            surfaces: list[str] = []
            targets: list[str] = []
            tenants: list[_TenantRuntimeState] = []
            f_list: list[np.ndarray] = []
            dt_list: list[float] = []
            syntax_hits: list[bool] = []
            syntax_evs: list[str] = []
            sql_prose_flags: list[bool] = []

            for raw_text, meta in events:
                t_ctx = self._get_tenant(meta.tenant_id)
                tenants.append(t_ctx)
                canon = canonicalize_log(raw_text)
                surf = detect_surface(canon, meta.surface)
                tgt = extract_target_id(canon, surf, explicit_target=meta.target_id)
                f_vec, dt_sec = t_ctx.baseline_tracker.extract_and_update(canon, meta, raw_text=raw_text)
                sql_prose = is_sql_in_prose_context(
                    canon,
                    raw_text=raw_text,
                    route_expected_prose=meta.route_expected_prose,
                )
                canons.append(canon)
                surfaces.append(surf)
                targets.append(tgt)
                f_list.append(f_vec)
                dt_list.append(dt_sec)
                sql_prose_flags.append(sql_prose)
                if surf in {"http_waf", "mcp_agent"}:
                    v = verify_http_syntax(
                        canon,
                        raw_text=raw_text,
                        route_expected_prose=meta.route_expected_prose,
                    )
                    syntax_hits.append(bool(v.is_auto_blockable))
                    syntax_evs.append(v.evidence if v.is_auto_blockable else "")
                else:
                    syntax_hits.append(False)
                    syntax_evs.append("")

            uniq_texts: list[str] = []
            text_to_uid: dict[str, int] = {}
            scatter = np.empty(N, dtype=np.int64)
            for i, c in enumerate(canons):
                uid = text_to_uid.get(c)
                if uid is None:
                    uid = len(uniq_texts)
                    text_to_uid[c] = uid
                    uniq_texts.append(c)
                scatter[i] = uid

            u_uniq, zb_uniq = self.engine.encode_texts(uniq_texts)
            u_all = u_uniq[scatter]
            zb_all = zb_uniq[scatter]
            f_all = np.stack(f_list, axis=0)
            dt_all = np.asarray(dt_list, dtype=np.float32)

            base_dists = np.zeros(N, dtype=np.float32)
            by_tid: dict[str, list[int]] = {}
            for i, tc in enumerate(tenants):
                by_tid.setdefault(tc.tenant_id, []).append(i)
            for tid, idxs in by_tid.items():
                base_dists[idxs] = self._tenants[tid].centroids.distance(u_all[idxs])

            ev_scores = np.zeros(N, dtype=np.float32)
            actor_ent_scores = np.zeros(N, dtype=np.float32)
            target_ent_scores = np.full(N, -4.0, dtype=np.float32)
            stage_logits_all = np.zeros((N, len(STAGE_NAMES)), dtype=np.float32)

            actor_waves: list[list[int]] = []
            seen_per_actor: dict[tuple[str, str], int] = {}
            for i, (_, meta) in enumerate(events):
                ak = (tenants[i].tenant_id, meta.entity_id)
                w = seen_per_actor.get(ak, 0)
                seen_per_actor[ak] = w + 1
                while len(actor_waves) <= w:
                    actor_waves.append([])
                actor_waves[w].append(i)

            for wave in actor_waves:
                w_idx = np.asarray(wave, dtype=np.int64)
                st_prev_list = []
                for idx in wave:
                    tc = tenants[idx]
                    aid = events[idx][1].entity_id
                    a_st = tc.state_store.get_state(aid)
                    tgt = targets[idx]
                    if self.cfg.enable_target_correlation and tgt.startswith(("pod:", "host:", "res:")):
                        t_st = tc.target_state_store.get_state(tgt)
                        if float(np.abs(t_st).max()) > 1e-4:
                            a_st = a_st.copy()
                            a_st[:, 208:] = np.maximum(a_st[:, 208:], t_st[:, 208:])
                    st_prev_list.append(a_st)
                st_prev = np.stack(st_prev_list, axis=0)
                ev_w, ent_w, stg_w, _, st_next = self.engine.step_state(
                    u_all[w_idx], f_all[w_idx], dt_all[w_idx], st_prev, zb_all[w_idx]
                )
                for j, idx in enumerate(wave):
                    ev_scores[idx] = ev_w[j]
                    actor_ent_scores[idx] = ent_w[j]
                    stage_logits_all[idx] = stg_w[j]
                    if not (sql_prose_flags[idx] and not syntax_hits[idx]):
                        tenants[idx].state_store.put_state(events[idx][1].entity_id, st_next[j], ts=events[idx][1].ts)

            if self.cfg.enable_target_correlation:
                target_waves: list[list[int]] = []
                seen_per_tgt: dict[tuple[str, str], int] = {}
                for i in range(N):
                    tk = (tenants[i].tenant_id, targets[i])
                    w = seen_per_tgt.get(tk, 0)
                    seen_per_tgt[tk] = w + 1
                    while len(target_waves) <= w:
                        target_waves.append([])
                    target_waves[w].append(i)

                for wave in target_waves:
                    w_idx = np.asarray(wave, dtype=np.int64)
                    t_prev = np.stack([tenants[idx].target_state_store.get_state(targets[idx]) for idx in wave], axis=0)
                    t_dt = np.asarray(
                        [tenants[idx].target_state_store.get_dt_and_touch(targets[idx], events[idx][1].ts) for idx in wave],
                        dtype=np.float32,
                    )
                    _, t_ent_w, _, _, t_next = self.engine.step_state(
                        u_all[w_idx], f_all[w_idx], t_dt, t_prev, zb_all[w_idx]
                    )
                    for j, idx in enumerate(wave):
                        target_ent_scores[idx] = t_ent_w[j]
                        if not (sql_prose_flags[idx] and not syntax_hits[idx]):
                            tenants[idx].target_state_store.put_state(targets[idx], t_next[j], ts=events[idx][1].ts)

            elapsed_sec = time.perf_counter() - t0
            per_ev_ms = (elapsed_sec * 1000.0) / max(1, N)
            self._latency_ring.append(per_ev_ms)

            decisions: list[AldersonDecision] = []
            for i, (_, meta) in enumerate(events):
                dec = self._resolve_decision(
                    t_ctx=tenants[i],
                    canon=canons[i],
                    meta=meta,
                    target_id=targets[i],
                    surface=surfaces[i],
                    dt_sec=dt_list[i],
                    is_known_automation=bool(f_list[i][21] >= 0.5),
                    syntax_hit=syntax_hits[i],
                    syntax_evidence=syntax_evs[i],
                    ev_score=float(ev_scores[i]),
                    actor_ent_score=float(actor_ent_scores[i]),
                    target_ent_score=float(target_ent_scores[i]),
                    base_score=float(zb_all[i]),
                    stage_logits_row=stage_logits_all[i],
                    baseline_dist=float(base_dists[i]),
                    latency_ms=per_ev_ms,
                    sql_in_prose=sql_prose_flags[i],
                )
                decisions.append(dec)
                self.tier_counts[dec.tier] = self.tier_counts.get(dec.tier, 0) + 1

            for tid, idxs in by_tid.items():
                tc = self._tenants[tid]
                b_mask = np.asarray(
                    [not syntax_hits[i] and decisions[i].tier in {"allow", "allowlisted"} for i in idxs],
                    dtype=bool,
                )
                tc.centroids.update(u_all[idxs], b_mask)

            self.total_events += N
            self.total_time_sec += elapsed_sec

        for dec in decisions:
            self.hooks.emit(dec)
        return decisions

    def score_event(self, raw_text: str, meta: EventContextMeta | None = None) -> AldersonDecision:
        return self.score_batch([(raw_text, meta or EventContextMeta())])[0]

    def record_feedback(
        self,
        stratum: str,
        *,
        is_false_positive: bool,
        tenant_id: str = "default",
        entity_id: str | None = None,
        template_key: str | None = None,
    ) -> dict[str, object]:
        with self._lock:
            t_ctx = self._get_tenant(tenant_id)
            if is_false_positive:
                self.feedback_fp_total += 1
                if self.cfg.enable_feedback_controller:
                    t_ctx.controller.observe(stratum, is_false_positive_alert=True, is_syntax_hit=False)
                if entity_id or template_key:
                    t_ctx.entity_risk.register_allowlist(entity_id=entity_id, template_key=template_key)
            else:
                self.feedback_tp_total += 1
                if self.cfg.enable_feedback_controller:
                    t_ctx.controller.observe(stratum, is_false_positive_alert=False, is_syntax_hit=True)
            return {
                "status": "recorded",
                "tenant_id": t_ctx.tenant_id,
                "stratum": stratum,
                "is_false_positive": bool(is_false_positive),
                "threshold_offset": round(t_ctx.controller.get_offset(stratum), 4),
            }

    def save_snapshot(self, path: str | Path) -> dict[str, object]:
        """Atomically save a zero-pickle `.safetensors` state snapshot."""
        from safetensors.numpy import save_file

        t0 = time.perf_counter()
        out_p = Path(path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = out_p.with_name(f".{out_p.name}.tmp.{os.getpid()}")

        with self._lock:
            tensors: dict[str, np.ndarray] = {}
            tenants_meta: list[dict[str, object]] = []
            total_actors = 0
            total_targets = 0
            for t_idx, (tid, tc) in enumerate(self._tenants.items()):
                a_keys = list(tc.state_store._states.keys())
                g_keys = list(tc.target_state_store._states.keys())
                total_actors += len(a_keys)
                total_targets += len(g_keys)
                dtype = np.float16 if self.cfg.state_fp16 else np.float32
                shape = (self.engine.num_heads, self.engine.head_state_dim)
                tensors[f"t{t_idx}.actor_states"] = (
                    np.stack([tc.state_store._states[k] for k in a_keys], axis=0).astype(dtype, copy=False)
                    if a_keys
                    else np.zeros((0, *shape), dtype=dtype)
                )
                tensors[f"t{t_idx}.target_states"] = (
                    np.stack([tc.target_state_store._states[k] for k in g_keys], axis=0).astype(dtype, copy=False)
                    if g_keys
                    else np.zeros((0, *shape), dtype=dtype)
                )
                tensors[f"t{t_idx}.cb.centroids"] = tc.centroids.centroids.astype(np.float32, copy=False)
                tensors[f"t{t_idx}.cb.filled"] = tc.centroids.filled.astype(np.uint8, copy=False)
                tensors[f"t{t_idx}.cb.counts"] = tc.centroids.counts.astype(np.int64, copy=False)

                tenants_meta.append(
                    {
                        "tenant_id": tid,
                        "actor_keys": a_keys,
                        "target_keys": g_keys,
                        "actor_last_ts": tc.state_store._last_ts,
                        "actor_last_esc": tc.state_store._last_esc,
                        "actor_high_hits": tc.state_store._high_hits,
                        "actor_last_ent_score": tc.state_store._last_ent_score,
                        "actor_evidence": tc.state_store._evidence,
                        "target_last_ts": tc.target_state_store._last_ts,
                        "target_fanin": tc.target_fanin.export_state(),
                        "baseline_tracker": tc.baseline_tracker.export_state(),
                        "calibrator": tc.calibrator.export_state(),
                        "controller": tc.controller.export_state(),
                        "shadow": {
                            "fitted": tc.shadow_fitted,
                            "scores": tc.shadow_scores,
                            "strata": tc.shadow_strata,
                            "syntax": tc.shadow_syntax,
                        },
                        "risk_states": {
                            eid: [s.risk_score, s.last_ts, s.n_events, dict(s.seen_templates)]
                            for eid, s in tc.entity_risk._states.items()
                        },
                    }
                )
            manifest = {
                "schema_version": "alderson.snapshot.v1",
                "total_events": self.total_events,
                "tenants": tenants_meta,
            }
            meta_b64 = base64.b64encode(zlib.compress(json.dumps(manifest).encode("utf-8"), level=6)).decode("ascii")
            save_file(tensors, str(tmp_p), metadata={"manifest_z": meta_b64})
            os.replace(tmp_p, out_p)

        return {
            "path": str(out_p),
            "format": "safetensors",
            "tenants": len(self._tenants),
            "actors": total_actors,
            "targets": total_targets,
            "size_kb": round(out_p.stat().st_size / 1024.0, 2),
            "save_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def load_snapshot(self, path: str | Path) -> dict[str, object]:
        """Restore a zero-pickle `.safetensors` state snapshot."""
        from safetensors import safe_open

        in_p = Path(path)
        with self._lock:
            with safe_open(str(in_p), framework="numpy") as sf:
                raw_meta = sf.metadata() or {}
                manifest = json.loads(zlib.decompress(base64.b64decode(raw_meta["manifest_z"])).decode("utf-8"))
                self._tenants.clear()
                tot_a = 0
                tot_t = 0
                for t_idx, tm in enumerate(manifest.get("tenants", [])):
                    tid = str(tm["tenant_id"])
                    tc = self._create_tenant(tid)
                    self._tenants[tid] = tc

                    a_arr = sf.get_tensor(f"t{t_idx}.actor_states")
                    for i, k in enumerate(tm["actor_keys"]):
                        tc.state_store.put_state(str(k), a_arr[i])
                    tc.state_store._last_ts = {str(k): float(v) for k, v in tm.get("actor_last_ts", {}).items()}
                    tc.state_store._last_esc = {str(k): float(v) for k, v in tm.get("actor_last_esc", {}).items()}
                    tc.state_store._high_hits = {str(k): int(v) for k, v in tm.get("actor_high_hits", {}).items()}
                    tc.state_store._last_ent_score = {str(k): float(v) for k, v in tm.get("actor_last_ent_score", {}).items()}
                    tc.state_store._evidence = {str(k): list(v) for k, v in tm.get("actor_evidence", {}).items()}

                    g_arr = sf.get_tensor(f"t{t_idx}.target_states")
                    for i, k in enumerate(tm["target_keys"]):
                        tc.target_state_store.put_state(str(k), g_arr[i])
                    tc.target_state_store._last_ts = {str(k): float(v) for k, v in tm.get("target_last_ts", {}).items()}
                    tc.target_fanin.load_state(tm.get("target_fanin", {}))
                    tc.baseline_tracker.load_state(tm.get("baseline_tracker", {}))

                    tc.centroids.centroids[:] = sf.get_tensor(f"t{t_idx}.cb.centroids")
                    tc.centroids.filled[:] = sf.get_tensor(f"t{t_idx}.cb.filled").astype(bool)
                    tc.centroids.counts[:] = sf.get_tensor(f"t{t_idx}.cb.counts")

                    sh = tm.get("shadow", {})
                    tc.shadow_fitted = bool(sh.get("fitted", False))
                    tc.shadow_scores = [float(x) for x in sh.get("scores", [])]
                    tc.shadow_strata = [str(x) for x in sh.get("strata", [])]
                    tc.shadow_syntax = [bool(x) for x in sh.get("syntax", [])]
                    if tm.get("calibrator"):
                        tc.calibrator.load_state(tm["calibrator"])
                    if tm.get("controller"):
                        tc.controller.load_state(tm["controller"])

                    tc.entity_risk._states.clear()
                    for eid, tup in tm.get("risk_states", {}).items():
                        rs, l_ts, n_ev, tmpls = tup
                        tc.entity_risk._states[str(eid)] = _EntityRiskState(
                            risk_score=float(rs),
                            last_ts=float(l_ts),
                            n_events=int(n_ev),
                            seen_templates={str(k): int(v) for k, v in dict(tmpls).items()},
                        )
                    tot_a += tc.state_store.active_entities
                    tot_t += tc.target_state_store.active_entities
                if "default" not in self._tenants:
                    self._get_tenant("default")
                self.total_events = int(manifest.get("total_events", 0))
                return {"restored_tenants": len(self._tenants), "restored_actors": tot_a, "restored_targets": tot_t}

    def health(self) -> dict[str, object]:
        with self._lock:
            n_ent = sum(tc.state_store.active_entities for tc in self._tenants.values())
            n_tgt = sum(tc.target_state_store.active_entities for tc in self._tenants.values())
            ram_kb = sum(tc.state_store.state_ram_bytes() + tc.target_state_store.state_ram_bytes() for tc in self._tenants.values()) / 1024.0
            lats = list(self._latency_ring)
            return {
                "status": "ok",
                "backend": f"onnxruntime-{self.cfg.precision}",
                "precision": self.cfg.precision,
                "ctx_dim": self.engine.ctx_dim,
                "fixed_buckets": self.engine.fixed_buckets,
                "active_tenants": len(self._tenants),
                "active_entities": n_ent,
                "active_targets": n_tgt,
                "bytes_per_entity": self.engine.num_heads * self.engine.head_state_dim * (2 if self.cfg.state_fp16 else 4),
                "entity_state_ram_kb": round(ram_kb, 1),
                "total_events_scored": self.total_events,
                "avg_events_per_sec": round(self.total_events / max(self.total_time_sec, 1e-6), 1),
                "p50_latency_ms": round(float(np.median(lats)), 3) if lats else 0.0,
                "p99_latency_ms": round(float(np.percentile(lats, 99)), 3) if lats else 0.0,
                "tier_counts": dict(self.tier_counts),
                "hooks": self.hooks.summary_counts(),
            }

    def prometheus_metrics(self) -> str:
        h = self.health()
        lines = [
            "# HELP alderson_events_total Total telemetry events scored",
            "# TYPE alderson_events_total counter",
            f"alderson_events_total {h['total_events_scored']}",
            "# HELP alderson_active_entities Active entities held in 2 KB FP16 state store",
            "# TYPE alderson_active_entities gauge",
            f"alderson_active_entities {h['active_entities']}",
            "# HELP alderson_latency_p50_ms Median per-event scoring latency in milliseconds",
            "# TYPE alderson_latency_p50_ms gauge",
            f"alderson_latency_p50_ms {h['p50_latency_ms']}",
            "# HELP alderson_latency_p99_ms 99th-percentile per-event scoring latency in milliseconds",
            "# TYPE alderson_latency_p99_ms gauge",
            f"alderson_latency_p99_ms {h['p99_latency_ms']}",
            "# HELP alderson_feedback_total Analyst feedback records",
            "# TYPE alderson_feedback_total counter",
            f'alderson_feedback_total{{label="false_positive"}} {self.feedback_fp_total}',
            f'alderson_feedback_total{{label="true_positive"}} {self.feedback_tp_total}',
        ]
        for tier, cnt in self.tier_counts.items():
            lines.append(f'alderson_decisions_total{{tier="{tier}"}} {cnt}')
        lines.extend(self.hooks.prometheus_lines())
        return "\n".join(lines) + "\n"


def _parse_event_dict(obj: dict[str, Any]) -> tuple[str, EventContextMeta]:
    raw = str(obj.get("raw") or obj.get("text") or obj.get("log") or "")
    meta = EventContextMeta(
        entity_id=str(obj.get("entity_id", "anon")),
        ts=float(obj.get("ts", time.time())),
        surface=str(obj.get("surface", "auto")),
        tenant_id=str(obj.get("tenant_id", "default")),
        target_id=str(obj["target_id"]) if obj.get("target_id") else None,
        http_status=int(obj["http_status"]) if obj.get("http_status") is not None else None,
        entity_role=str(obj.get("entity_role", "unknown")),
        asset_criticality=float(obj.get("asset_criticality", 0.5)),
        route_expected_prose=bool(obj.get("route_expected_prose", False)),
        mcp_untrusted_arg_sink=bool(obj.get("mcp_untrusted_arg_sink", False)),
        mcp_secret_exfil_sink=bool(obj.get("mcp_secret_exfil_sink", False)),
        mcp_schema_or_priv_drift=bool(obj.get("mcp_schema_or_priv_drift", False)),
    )
    return raw, meta


def create_http_server(
    sidecar: AldersonSidecar,
    host: str = "127.0.0.1",
    port: int = 8080,
) -> ThreadingHTTPServer:
    """Zero-PyTorch HTTP sidecar supporting /v1/score, /v1/score/batch, /v1/envoy/ext_authz, /v1/feedback, /metrics, /healthz."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, code: int, payload: object) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, sidecar.health())
            elif self.path == "/v1/hooks":
                self._send_json(200, sidecar.hooks_status())
            elif self.path == "/metrics":
                body = sidecar.prometheus_metrics().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            n_bytes = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(n_bytes) if n_bytes > 0 else b"{}"
            if self.path.startswith("/v1/envoy/ext_authz"):
                method = self.headers.get("X-Original-Method", "POST")
                orig_path = self.headers.get("X-Original-Uri", self.path)
                actor = self.headers.get("X-Forwarded-For", self.headers.get("X-Actor-Id", "envoy-client"))
                tenant = self.headers.get("X-Tenant-Id", "default")
                body_str = raw_body.decode("utf-8", errors="replace")[:1024]
                http_line = f"{method} {orig_path} HTTP/1.1\n{body_str}"
                dec = sidecar.score_event(http_line, EventContextMeta(entity_id=actor, tenant_id=tenant, ts=time.time(), surface="http_waf"))
                code = 403 if dec.tier == "auto_block" else 200
                self._send_json(code, dec.to_dict())
                return

            try:
                obj = json.loads(raw_body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": f"invalid_json: {exc}"})
                return

            if self.path == "/v1/score":
                raw, meta = _parse_event_dict(obj)
                dec = sidecar.score_event(raw, meta)
                out = dec.to_ocsf_finding() if obj.get("format") == "ocsf" else dec.to_dict()
                self._send_json(200, out)
            elif self.path == "/v1/score/batch":
                items = obj.get("events", [])
                parsed = [_parse_event_dict(x) for x in items]
                decs = sidecar.score_batch(parsed)
                fmt = obj.get("format")
                self._send_json(200, {"decisions": [d.to_ocsf_finding() if fmt == "ocsf" else d.to_dict() for d in decs]})
            elif self.path == "/v1/feedback":
                res = sidecar.record_feedback(
                    str(obj.get("stratum", "default")),
                    is_false_positive=bool(obj.get("is_false_positive", True)),
                    tenant_id=str(obj.get("tenant_id", "default")),
                    entity_id=str(obj["entity_id"]) if obj.get("entity_id") else None,
                    template_key=str(obj["template_key"]) if obj.get("template_key") else None,
                )
                self._send_json(200, res)
            elif self.path == "/v1/hooks/test":
                res = sidecar.emit_test_hook(
                    hook_name=str(obj["hook"]) if obj.get("hook") else None,
                    tenant_id=str(obj.get("tenant_id", "default")),
                )
                self._send_json(200, res)
            else:
                self._send_json(404, {"error": "not_found"})

    return ThreadingHTTPServer((host, port), _Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Alderson Zero-PyTorch ONNX Sidecar")
    parser.add_argument("--bundle", default="models/alderson/onnx")
    parser.add_argument("--precision", default="default", choices=["default", "int8"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--shadow-warmup", type=int, default=0)
    parser.add_argument("--hooks-config", default=None, help="JSON file configuring alert hooks")
    parser.add_argument("--webhook-url", action="append", default=[], help="Webhook URL for alert dispatch (repeatable)")
    parser.add_argument("--webhook-secret", default=None, help="HMAC-SHA256 signing secret for --webhook-url")
    parser.add_argument("--webhook-format", default="ocsf", choices=["ocsf", "decision", "slack", "pagerduty"])
    parser.add_argument("--webhook-tiers", default="auto_block,incident_page")
    parser.add_argument("--webhook-cooldown-sec", type=float, default=0.0)
    parser.add_argument("--jsonl-output", default=None, help="Append JSONL alerts to a file path, stdout, or stderr")
    args = parser.parse_args()

    cli_tiers = tuple(t.strip() for t in args.webhook_tiers.split(",") if t.strip())
    cli_hooks: list[HookConfig] = []
    for idx, url in enumerate(args.webhook_url, 1):
        cli_hooks.append(
            HookConfig(
                name=f"cli-webhook-{idx}",
                kind="webhook",
                url=url,
                format=args.webhook_format,
                tiers=cli_tiers,
                secret=args.webhook_secret,
                cooldown_sec=args.webhook_cooldown_sec,
            )
        )
    if args.jsonl_output:
        cli_hooks.append(
            HookConfig(
                name="cli-jsonl",
                kind="jsonl",
                path=args.jsonl_output,
                format=args.webhook_format,
                tiers=cli_tiers,
            )
        )

    sc = AldersonSidecar(
        AldersonConfig(
            bundle_dir=args.bundle,
            precision=args.precision,
            intra_op_threads=args.threads,
            shadow_warmup_events=args.shadow_warmup,
            hooks=cli_hooks,
            hooks_config_path=args.hooks_config,
        )
    )
    srv = create_http_server(sc, host=args.host, port=args.port)
    print(
        f"Alderson ONNX Sidecar ({args.precision}, hooks={sc.hooks.summary_counts()['configured']}) "
        f"listening on http://{args.host}:{args.port}"
    )
    srv.serve_forever()


if __name__ == "__main__":
    main()
