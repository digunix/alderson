# Alderson

> Research preview. Alderson is released as-is under the Apache-2.0 license. Run it in shadow mode before enabling inline blocking on production traffic, and deploy it alongside your existing security controls. Interfaces, alert schemas, and model artifacts may change between preview releases.

Alderson is a self-hosted streaming telemetry classifier and Envoy authorization sidecar written in Rust. It runs on CPU through ONNX Runtime, so it needs no GPU or PyTorch install.

On the [SOCBench Detection](https://socbench.org) NetFlow split benchmark, the Alderson encoder reaches 99.6% balanced accuracy, defined as (TPR + TNR) / 2, with 0% false positives on benign units. The shipped multi-surface ONNX bundle focuses on HTTP/WAF, Cloud/IAM, and Host/OS telemetry rather than NetFlow, where it reaches 91.4% balanced accuracy across live multi-surface traffic. See [evals/SOCBENCH.md](./evals/SOCBENCH.md) for the exact SOCBench methodology and scope distinction.

Single requests finish in 1.61 ms at p50 on an Apple M5 Pro CPU. With multi-worker CPU execution, `aldersond` sustains 2,189 events per second. The stripped Rust binary is 7.9 MB. Each tracked entity takes 2 KB of memory.

Alderson connects to Envoy over v3 gRPC or HTTP external authorization. It exports OCSF v1.x Detection Findings and Prometheus metrics.

## Benchmarks

![SOCBench Detection benchmark](./assets/socbench_benchmark.png)

### Classification quality

The multi-surface rows below evaluate the shipped CPU ONNX bundle (`encoder.onnx` and `state_step.onnx`). The SOCBench rows evaluate a NetFlow split checkpoint of the same encoder architecture trained on disjoint SOCBench units; full protocols, canonical schema, and non-neural baselines are published in [evals/SOCBENCH.md](./evals/SOCBENCH.md).

| Benchmark / Surface | Balanced Accuracy | TPR | TNR | FPR |
|---|---:|---:|---:|---:|
| SOCBench Detection Protocol A (1,205 NetFlow units, split-trained) | 99.6% | 99.2% | 100.0% | 0.00% |
| SOCBench Detection Protocol B (1,079 unseen-capture OOD units) | 75.3% | 50.6% | 100.0% | 0.00% |
| HTTP / WAF live stream (shipped ONNX bundle) | 100.0% | 100.0% | 100.0% | 0.00% |
| HTTP / WAF held-out traffic (shipped ONNX bundle) | 92.0% | 84.0% | 100.0% | 0.00% |
| Host / OS live stream (shipped ONNX bundle) | 91.0% | 82.0% | 100.0% | 0.00% |
| Cloud / IAM live stream (shipped ONNX bundle) | 82.5% | 65.0% | 100.0% | 0.00% |
| Multi-surface aggregate (385 entities, shipped ONNX bundle) | 91.4% | 82.9% | 100.0% | 0.00% |

In single-event auto-block checks, Alderson produced zero false positives across 21,645 held-out HTTP requests. It also produced zero false positives across 10,000 held-out Cloud audit events.

### CPU throughput and latency

Measured on an Apple M5 Pro CPU using `aldersond --bench`:

| Profile | Precision | End-to-End p50 | End-to-End p99 | Throughput |
|---|---|---:|---:|---:|
| 1 worker, 4 threads | default | 1.61 ms | 3.20 ms | 1,087 ev/s |
| 8 workers, 1 thread | default | 2.61 ms | 4.26 ms | 1,897 ev/s |
| 8 workers, 1 thread | int8 | 2.53 ms | 4.51 ms | 2,189 ev/s |

## Pipeline

```text
  Envoy Proxy (gRPC :50051) ──┐
  HTTP / SIEM / Agents (:8080)┼──► aldersond (Rust + ONNX Runtime)
                              │      ├─ 1. Normalization & PII/secret redaction
                              │      ├─ 2. Inline syntax verification
                              │      ├─ 3. Event encoder (encoder.onnx / encoder_int8.onnx)
                              │      ├─ 4. Entity state step (state_step.onnx, 2 KB/entity)
                              │      └─ 5. Tenant calibration, evidence & OCSF/Prometheus
                              ▼
             200 OK / 403 Block  +  OCSF JSON  +  Webhooks / JSONL  +  /metrics
```

## Quickstart

### 1. Download model weights

```bash
pip install huggingface-hub
hf download divergentlabs/alderson --include "onnx/*" --local-dir ./models/alderson
```

You can also pull the bundle with the included Python helper:

```bash
pip install ./python
alderson-pull --repo divergentlabs/alderson --out ./models/alderson
```

### 2. Run the Rust sidecar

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

### 3. Score events

```bash
# Benign request -> allow
curl -s http://127.0.0.1:8080/v1/score \
  -H "Content-Type: application/json" \
  -d '{"raw": "GET /api/v1/catalog?page=2 HTTP/1.1", "entity_id": "203.0.113.10", "tenant_id": "acme"}'

# SQLi test payload -> auto_block in OCSF v1.x Detection Finding format
curl -s http://127.0.0.1:8080/v1/score \
  -H "Content-Type: application/json" \
  -d '{"raw": "GET /search?q=1'\'' UNION SELECT * FROM users-- HTTP/1.1", "entity_id": "203.0.113.99", "tenant_id": "acme", "format": "ocsf"}'

# Envoy HTTP ext_authz check (returns HTTP 200 or HTTP 403)
curl -i -X POST http://127.0.0.1:8080/v1/envoy/ext_authz \
  -H "X-Original-Method: GET" \
  -H "X-Original-Uri: /search?q=1'+UNION+SELECT+*+FROM+users--" \
  -H "X-Forwarded-For: 203.0.113.99"
```

### 4. Run with Envoy

```bash
docker compose -f deploy/docker-compose.yml up --build
./deploy/demo.sh
```

## API

| Endpoint / Service | Protocol | Description |
|---|---|---|
| `/v1/score` | POST HTTP/JSON | Score one event (`format: "ocsf"` returns OCSF class 2004) |
| `/v1/score/batch` | POST HTTP/JSON | Score a batch while preserving per-entity order |
| `/v1/envoy/ext_authz` | POST HTTP | Envoy HTTP external authorization (200 or 403) |
| `envoy.service.auth.v3.Authorization/Check` | gRPC :50051 | Native Envoy v3 external authorization over HTTP/2 |
| `/v1/feedback` | POST HTTP/JSON | Record analyst false-positive or true-positive feedback |
| `/v1/hooks` | GET HTTP/JSON | List configured hooks (secrets redacted) and delivery counts |
| `/v1/hooks/test` | POST HTTP/JSON | Send a synthetic test alert through configured hooks |
| `/healthz` | GET HTTP/JSON | Health status, active entities, state memory, and latency |
| `/metrics` | GET Prometheus | Decision counters, hook delivery stats, latency, and feedback |

## Alert hooks

Decisions flow through a bounded async dispatcher so slow receivers never stall inline proxy checks. Built-in sinks support HTTP webhooks and newline-delimited JSON files for log shippers such as Fluent Bit or Vector.

Webhook payloads can be formatted as OCSF Detection Findings, raw decisions, Slack messages, or PagerDuty Events v2 triggers. When a signing secret is set, each delivery includes an HMAC-SHA256 signature header over the timestamp and body. Transient network errors and 5xx responses retry with exponential backoff, and per-entity cooldowns suppress repeat floods.

Start the Rust or Python sidecar with a webhook or JSONL sink from the command line:

```bash
./rust/aldersond/target/release/aldersond \
  --bundle ./models/alderson/onnx \
  --webhook-url https://hooks.slack.com/services/T000/B000/XXXX \
  --webhook-format slack \
  --webhook-cooldown-sec 60 \
  --jsonl-output /var/log/alderson/alerts.jsonl
```

For multiple sinks with custom headers, environment variable substitution, and per-tenant or per-surface filters, pass a JSON config file modeled on `deploy/hooks.example.json`:

```bash
./rust/aldersond/target/release/aldersond \
  --bundle ./models/alderson/onnx \
  --hooks-config ./deploy/hooks.example.json
```

Verify connectivity at any time without triggering real traffic:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/hooks/test \
  -H "Content-Type: application/json" \
  -d '{"tenant_id": "acme"}'
```

In Python, you can also attach an in-process callback directly to the sidecar:

```python
sidecar.add_hook(lambda dec: print(dec.tier, dec.entity_id, dec.surface))
```

## Python runtime

If you prefer Python, the included runtime depends only on ONNX Runtime, Tokenizers, NumPy, and SafeTensors. It does not require PyTorch or Transformers.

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

# Atomic SafeTensors state snapshot save & restore
sidecar.save_snapshot("state.snapshot.safetensors")
```

## Evals

The `evals/` directory ships reproducible evaluation suites covering SQL-in-text false positives, Envoy UTF-8 safety, exposed-file and query-parameter regressions, visitor behavior, CloudTrail tampering, and SOCBench Detection methodology.

Run the deterministic verifier gates without model weights:

```bash
python evals/sql_in_text.py --mode syntax --strict
python evals/web_and_envoy.py --mode syntax --strict
```

Run the full Python ONNX sidecar against a downloaded bundle:

```bash
python evals/sql_in_text.py --mode python --bundle ./models/alderson/onnx --strict
python evals/web_and_envoy.py --mode python --bundle ./models/alderson/onnx --strict
```

Run both suites over HTTP (including live `/v1/envoy/ext_authz` UTF-8 boundary tests) against a running `aldersond` server:

```bash
python evals/sql_in_text.py --mode http --url http://127.0.0.1:8080 --strict
python evals/web_and_envoy.py --mode http --url http://127.0.0.1:8080 --strict
```

Reproduce SOCBench unit splits, flow-count baselines, or ONNX scoring using [evals/SOCBENCH.md](./evals/SOCBENCH.md) and `evals/socbench_eval.py`:

```bash
python evals/socbench_eval.py --parquet /path/to/benchmark-v0.parquet --mode heuristic --protocol A
```

## Containers

The Rust runtime image in `deploy/Dockerfile.rust` packages `aldersond` and ONNX Runtime in roughly 61 MB. Mounting or bundling the ONNX weights adds roughly 39 MB for a combined footprint near 100 MB. The Python ONNX container in `deploy/Dockerfile.onnx` builds to roughly 150 MB with no PyTorch or Transformers.

## Security

Model bundles ship as ONNX and SafeTensors files with no pickle artifacts. The sidecar verifies SHA-256 checksums on startup. Bearer tokens, JWTs, API keys, SSNs, and payment card numbers are redacted before scoring or alert output. Entity state, calibration tables, and feedback counters stay isolated per tenant.

Keep the sidecar HTTP and gRPC ports on a private network because `aldersond` does not implement built-in endpoint authentication. Envoy external authorization runs before your upstream responds, so keep separate rate limits on login routes and size the Envoy `timeout` and worker count for your peak traffic.

See [SECURITY.md](./SECURITY.md) to report a vulnerability.

## License

Apache License 2.0. See [LICENSE](./LICENSE).
