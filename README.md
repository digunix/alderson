# Alderson

> **Research Preview:** Alderson is an early open-source preview provided as-is under the Apache-2.0 license. Validate in shadow or monitoring mode before enabling inline blocking (`auto_block`) on production traffic, and deploy as one layer within a defense-in-depth security stack. Interfaces, alert schemas, and model artifacts may change between preview releases.

**Alderson** is an open-source, self-hosted streaming security sidecar built in **Rust** (`aldersond`) and **ONNX Runtime** for inline HTTP/WAF inspection, Cloud/IAM audit triage, Host/OS event correlation, and AI-agent tool telemetry.

- **Fast on CPU (Zero GPU):** `~1.6 ms` p50 / `~3.2 ms` p99 end-to-end latency per event (`B=1`), scaling to `2,000+ events/sec` on 8 CPU workers.
- **Tiny Footprint:** `5.5 MB` stripped Rust binary, `~36 MB` ONNX model bundle, and a fixed **`2.0 KB` FP16 state per tracked entity** (`100,000` active actors in `~200 MB` RAM).
- **Drop-In Envoy & SIEM Integrations:** Native Envoy v3 gRPC External Authorization (`envoy.service.auth.v3.Authorization/Check`), HTTP `ext_authz`, OCSF v1.x Detection Findings (`class_uid=2004`), Prometheus `/metrics`, and closed-loop `/v1/feedback`.
- **Safe by Design:** Zero `pickle` / unsafe deserialization (`safetensors` + SHA-256 verified ONNX manifests), built-in multi-tenant isolation (`tenant_id`), and automatic PII/secret redaction before scoring or alert emission.

---

## Architecture Overview

```text
  Envoy Proxy (gRPC :50051) ──┐
  HTTP / SIEM / Agents (:8080)┼──► aldersond (5.5 MB Rust + ONNX Runtime)
                              │      ├─ 1. Log Normalization & PII/Secret Redaction
                              │      ├─ 2. Deterministic Inline Syntax Verification
                              │      ├─ 3. Event Encoder (encoder.onnx / encoder_int8.onnx)
                              │      ├─ 4. Stateful Entity Step (state_step.onnx, 2 KB FP16/entity)
                              │      └─ 5. Tenant Calibration, Root-Cause Evidence & OCSF/Prometheus
                              ▼
             200 OK / 403 Block  +  OCSF JSON (class_uid=2004)  +  /metrics
```

---

## Quickstart (60 Seconds)

### 1. Download Model Weights from Hugging Face

```bash
pip install huggingface-hub
hf download divergentlabsxyz/alderson --include "onnx/*" --local-dir ./models/alderson
```

Or using the included Python helper:

```bash
pip install ./python
alderson-pull --repo divergentlabsxyz/alderson --out ./models/alderson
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

# Malicious payload -> auto_block in OCSF v1.x Detection Finding format (class_uid=2004)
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
| `/v1/score` | `POST` HTTP/JSON | Score a single raw or structured log event (`format: "ocsf"` returns OCSF `class_uid=2004`) |
| `/v1/score/batch` | `POST` HTTP/JSON | Score a micro-batch of events while preserving causal per-entity ordering |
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
- **Strict Multi-Tenancy:** All entity states, target correlation windows, calibration tables, and feedback adjustments are isolated by `tenant_id`.

See [SECURITY.md](./SECURITY.md) for reporting vulnerabilities.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
