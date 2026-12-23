# Alderson

> **Research Preview:** Alderson is an early open-source preview provided as-is under the Apache-2.0 license. Validate in shadow or monitoring mode before enabling inline blocking (`auto_block`) on production traffic, and deploy as one layer within a defense-in-depth security stack. Interfaces, alert schemas, and model artifacts may change between preview releases.

**Alderson** is an open-source, self-hosted streaming telemetry classifier and inline Envoy authorization sidecar built in **Rust** (`aldersond`) and **ONNX Runtime** — engineered for high **Balanced Accuracy `(TPR + TNR) / 2`**, **near-zero False Positive Rate (FPR)**, and **high CPU throughput** with zero GPU requirement.

- **High Balanced Accuracy `(TPR + TNR) / 2`:** **`99.6%`** on the 1,205-unit [SOCBench Detection](https://socbench.org) benchmark (`0.996` Verdict F1, `0.994` Per-Flow F1) and **`91.4%`** aggregate Balanced Accuracy across live multi-surface telemetry (`92.0%–100.0%` HTTP/WAF, `91.0%` Host/OS, `82.5%` Cloud/IAM).
- **Near-Zero False Positive Rate (FPR):** **`0.00%` FPR** (`100.0%` TNR) across SOCBench benign units (`0 / 543`), **`0.00%` FPR** across live multi-surface benign entities (`0 / 210`), and **`0.000%` inline auto-block FPR** across `31,645` held-out benign HTTP and Cloud audit events (`0 / 21,645` HTTP, `0 / 10,000` Cloud).
- **High CPU Throughput & Sub-2ms Inline Latency:** **`1.61 ms` p50 / `3.20 ms` p99** single-event end-to-end latency (`1w×4t`, CPU only), scaling to **`1,897 ev/s`** (`default`) and **`2,189 ev/s`** (`int8`) across 8 CPU workers — zero GPU, zero PyTorch.
- **Compact, Constant-Memory Runtime:** `5.5 MB` stripped Rust binary, `~36 MB` ONNX bundle, fixed **`2.0 KB` FP16 state per tracked entity** (`100,000` concurrent entities in `~200 MB` RAM), SHA-256 verified manifests, and zero `pickle` artifacts.
- **Drop-In Proxy & SIEM Interfaces:** Native Envoy v3 gRPC `ext_authz` (`envoy.service.auth.v3.Authorization/Check`), HTTP `ext_authz`, OCSF v1.x Detection Findings (`class_uid=2004`), Prometheus `/metrics`, multi-tenant isolation (`tenant_id`), PII/secret redaction, and closed-loop `/v1/feedback`.

---

## Benchmark Highlights

![SOCBench Detection Benchmark](./assets/socbench_benchmark.png)

### Classification Quality (Balanced Accuracy & FPR)

All telemetry evaluations below use the shipped zero-PyTorch ONNX CPU runtime (`encoder.onnx` + `state_step.onnx`).

| Benchmark / Surface | Balanced Accuracy `(TPR + TNR) / 2` | TPR (Recall) | TNR (Specificity) | False Positive Rate (FPR) | Notes |
|---|---:|---:|---:|---:|---|
| **SOCBench Detection** (`1,205` units) | **99.6%** | 99.2% (`657/662`) | 100.0% (`543/543`) | **0.00%** | `0.996` Verdict F1 · `0.994` Per-Flow F1 · `33.3 ms/unit` |
| **HTTP / WAF — Live Stream** | **100.0%** | 100.0% (`30/30`) | 100.0% (`60/60`) | **0.00%** | Inline entity-level classification |
| **HTTP / WAF — Held-Out Traffic** | **92.0%** | 84.0% (`84/100`) | 100.0% (`500/500`) | **0.00%** | `0 / 21,645` (`0.000%`) single-request auto-block FP |
| **Host / OS Telemetry — Live Stream** | **91.0%** | 82.0% (`41/50`) | 100.0% (`50/50`) | **0.00%** | Multi-event host log stream |
| **Cloud / IAM Telemetry — Live Stream** | **82.5%** | 65.0% (`39/60`) | 100.0% (`50/50`) | **0.00%** | `0 / 10,000` (`0.000%`) held-out benign Cloud audit FP |
| **Multi-Surface Aggregate** (`385` entities) | **91.4%** | 82.9% (`145/175`) | 100.0% (`210/210`) | **0.00%** | `5,904` live events scored end-to-end on CPU |

### CPU Throughput & Latency (`aldersond`, Zero GPU)

| Runtime Profile (`aldersond`) | Precision | Encoder `B=1, L=64` p50 | End-to-End `B=1, L=64` p50 / p99 | Sustained Throughput (`B=32`) | Binary / Bundle Size |
|---|---|---:|---:|---:|---|
| **Low-Latency Inline** (`1w × 4t`) | `default` (`encoder.onnx`) | `1.47 ms` | **`1.61 ms` / `3.20 ms`** | `1,087 ev/s` | `5.5 MB` bin / `35.9 MB` ONNX |
| **Multi-Worker Balanced** (`8w × 1t`) | `default` (`encoder.onnx`) | `2.15 ms` | `2.61 ms` / `4.26 ms` | **`1,897 ev/s`** | `5.5 MB` bin / `35.9 MB` ONNX |
| **High-Throughput CPU** (`8w × 1t`) | `int8` (`encoder_int8.onnx`) | `2.20 ms` | `2.53 ms` / `4.51 ms` | **`2,189 ev/s`** | `5.5 MB` bin / `34.6 MB` ONNX |

---

## System Pipeline

```text
  Envoy Proxy (gRPC :50051) ──┐
  HTTP / SIEM / Agents (:8080)┼──► aldersond (5.5 MB Rust + ONNX Runtime)
                              │      ├─ 1. Log Normalization & PII/Secret Redaction
                              │      ├─ 2. Deterministic Inline Syntax Verification
                              │      ├─ 3. Event Encoder (encoder.onnx / encoder_int8.onnx)
                              │      ├─ 4. Stateful Entity Step (state_step.onnx, 2 KB FP16/entity)
                              │      └─ 5. Tenant Calibration, Evidence Extraction & OCSF/Prometheus
                              ▼
             200 OK / 403 Block  +  OCSF JSON (class_uid=2004)  +  /metrics
```

---

## Quickstart (60 Seconds)

### 1. Download Model Weights from Hugging Face

```bash
pip install huggingface-hub
hf download divergentlabs/alderson --include "onnx/*" --local-dir ./models/alderson
```

Or using the included Python helper:

```bash
pip install ./python
alderson-pull --repo divergentlabs/alderson --out ./models/alderson
```

### 2. Run the Native Rust Sidecar (`aldersond`)

```bash
cargo build --release --manifest-path rust/aldersond/Cargo.toml

./rust/aldersond/target/release/aldersond \
  --bundle ./models/alderson/onnx \
  --precision default \
  --threads 4 \
  --workers 1 \
  --http-port 8080 \
  --grpc-port 50051
```

### 3. Score Events via HTTP or OCSF

```bash
# Benign request -> allow
curl -s http://127.0.0.1:8080/v1/score \
  -H "Content-Type: application/json" \
  -d '{"raw": "GET /api/v1/catalog?page=2 HTTP/1.1", "entity_id": "203.0.113.10", "tenant_id": "acme"}'

# SQLi test payload -> auto_block in OCSF v1.x Detection Finding format (class_uid=2004)
curl -s http://127.0.0.1:8080/v1/score \
  -H "Content-Type: application/json" \
  -d '{"raw": "GET /search?q=1'\'' UNION SELECT * FROM users-- HTTP/1.1", "entity_id": "203.0.113.99", "tenant_id": "acme", "format": "ocsf"}'

# Envoy HTTP ext_authz check (returns HTTP 200 or HTTP 403)
curl -i -X POST http://127.0.0.1:8080/v1/envoy/ext_authz \
  -H "X-Original-Method: GET" \
  -H "X-Original-Uri: /search?q=1'+UNION+SELECT+*+FROM+users--" \
  -H "X-Forwarded-For: 203.0.113.99"
```

### 4. Run with Envoy Proxy (Docker Compose)

```bash
docker compose -f deploy/docker-compose.yml up --build
./deploy/demo.sh
```

---

## HTTP & gRPC API Reference

| Endpoint / Service | Method / Protocol | Description |
|---|---|---|
| `/v1/score` | `POST` HTTP/JSON | Score a single raw or structured event (`format: "ocsf"` returns OCSF `class_uid=2004`) |
| `/v1/score/batch` | `POST` HTTP/JSON | Score a micro-batch of events while preserving per-entity ordering |
| `/v1/envoy/ext_authz` | `POST` HTTP | Envoy HTTP External Authorization (`200 OK` / `403 Forbidden`) |
| `envoy.service.auth.v3.Authorization/Check` | gRPC `:50051` | Native Envoy v3 External Authorization filter over HTTP/2 gRPC |
| `/v1/feedback` | `POST` HTTP/JSON | Submit analyst `false_positive` / `true_positive` feedback per tenant & surface |
| `/healthz` | `GET` HTTP/JSON | Health status, active tenants/entities, FP16 state RAM, p50/p99 latency |
| `/metrics` | `GET` Prometheus | Decision counts, entity gauge, p50/p99 latency, and feedback counters |

---

## Zero-PyTorch Python Runtime

For environments that prefer Python without PyTorch or Transformers (`onnxruntime`, `tokenizers`, `numpy`, and `safetensors` only):

```bash
pip install ./python
python -m alderson.runtime --bundle ./models/alderson/onnx --host 0.0.0.0 --port 8080
```

```python
from alderson import AldersonConfig, AldersonSidecar, EventContextMeta

sidecar = AldersonSidecar(AldersonConfig(bundle_dir="./models/alderson/onnx"))
dec = sidecar.score_event(
    "op=iam:CreateAccessKey actor=IAMUser/ops status=Success",
    EventContextMeta(tenant_id="prod", entity_id="IAMUser/ops", surface="cloud_iam"),
)
print(dec.tier, dec.top_evidence)

# Zero-pickle atomic state snapshot save & restore
sidecar.save_snapshot("state.snapshot.safetensors")
```

---

## Container Images

- **Native Rust Sidecar (`deploy/Dockerfile.rust`):** Multi-stage build shipping the `5.5 MB` `aldersond` binary, `libonnxruntime`, and ONNX bundle (`~70 MB` image footprint).
- **Zero-PyTorch Python ONNX (`deploy/Dockerfile.onnx`):** Slim `python:3.12-slim` container with zero PyTorch/Transformers (`~150 MB` image footprint).

---

## Security & Privacy

- **Zero Pickle:** Model bundles use `.onnx` + `.safetensors` + JSON manifests verified via SHA-256 checksums on load.
- **PII & Secret Redaction:** Bearer tokens, JWTs, API keys, SSNs, and Luhn-valid payment card numbers are redacted prior to scoring, snapshotting, and OCSF alert emission.
- **Strict Multi-Tenancy:** All entity states, target windows, calibration tables, and feedback adjustments are isolated by `tenant_id`.

See [SECURITY.md](./SECURITY.md) for reporting vulnerabilities.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
