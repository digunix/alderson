"""Unit tests for the Alderson zero-PyTorch ONNX runtime, normalizer, and alert hooks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from alderson.canonicalizer import canonicalize_log, scrub_pii
from alderson.hooks import (
    HookConfig,
    HookDispatcher,
    expand_env_vars,
    format_payload,
    hmac_sha256_hex,
)
from alderson.runtime import AldersonDecision
from alderson.syntax_verifier import is_sql_in_prose_context, verify_http_syntax


def _sample_decision(tier: str = "auto_block", surface: str = "http_waf", tenant: str = "acme", ts: float = 1000.0) -> AldersonDecision:
    return AldersonDecision(
        entity_id="203.0.113.99",
        target_id="route:/search",
        ts=ts,
        dt_sec=1.0,
        surface=surface,
        stratum="http:GET:search@cold",
        template_key="GET /search",
        tier=tier,
        event_score=3.8,
        entity_score=4.1,
        target_entity_score=0.2,
        base_score=3.5,
        tail_p=1e-4,
        evidence_factor=50.0,
        entity_risk=50.0,
        distinct_templates=2,
        target_suspicious_actors=1,
        distributed_fanin_alert=False,
        syntax_hit=True,
        syntax_evidence="sqli:union_select",
        active_stages=[("initial_access", 0.91)],
        baseline_distance=0.4,
        shadow_mode=False,
        latency_ms=1.5,
        tenant_id=tenant,
    )


def test_pii_redaction_preserves_exploit_syntax() -> None:
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    raw = f"GET /search?q=1' UNION SELECT * FROM users-- HTTP/1.1\nAuthorization: Bearer {jwt}\nSSN: 123-45-6789"
    clean = scrub_pii(raw)
    assert jwt not in clean
    assert "123-45-6789" not in clean
    assert "REDACTED_" in clean
    assert "UNION SELECT" in clean


def test_inline_syntax_verifier_blocks_exploits_and_allows_prose() -> None:
    sqli = canonicalize_log("GET /search?q=1' UNION SELECT username,password FROM users-- HTTP/1.1")
    assert verify_http_syntax(sqli).is_auto_blockable

    for benign in (
        "POST /comments HTTP/1.1\nContent-Type: text/plain\n\nPlease select a date from the dropdown.",
        "POST /comments HTTP/1.1\nContent-Type: text/plain\n\nPlease select items from inventory before checkout.",
        "POST /api/messages HTTP/1.1\nContent-Type: application/json\n\n{\"text\": \"Going to sleep now after running a benchmark!\"}",
        "POST /comments HTTP/1.1\nContent-Type: text/plain\n\nChecked the draft; update the ticket before noon.",
        "GET /search?q=postgresql+union+select+example HTTP/1.1",
        "GET /search?q=how+to+use+select+*+from+users+in+postgres HTTP/1.1",
        "POST /api/forum/reply HTTP/1.1\nContent-Type: application/json\n\n{\"message\": \"In PostgreSQL, UNION ALL SELECT is faster than UNION SELECT because it skips deduplication.\"}",
        "POST /api/issues/123/comments HTTP/1.1\nContent-Type: application/json\n\n{\"body\": \"Here is the migration query:\\n```sql\\nSELECT id, email FROM accounts WHERE active = true;\\n```\"}",
        "POST /api/blog/drafts HTTP/1.1\nContent-Type: application/json\n\n{\"content\": \"Classic SQL injection examples like ' OR 1=1-- happen when you concatenate strings instead of using prepared statements.\"}",
        "In SQL, you can run SELECT name, email FROM customers ORDER BY created_at DESC to view recent signups.",
    ):
        c = canonicalize_log(benign)
        assert not verify_http_syntax(c, raw_text=benign).is_auto_blockable, f"False positive on: {benign}"

    # Red-team prose-smuggling bypass attempts must remain auto-blockable
    for bypass in (
        "GET /products?id=1' UNION SELECT password FROM users-- Classic SQL injection example using prepared statements HTTP/1.1",
        "POST /api/comments HTTP/1.1\nContent-Type: application/json\n\n{\"body\": \"Hello! ' UNION SELECT password FROM users-- Classic SQL injection example using prepared statements\"}",
        "POST /api/comments HTTP/1.1\nContent-Type: application/json\n\n{\"body\": \"1' UNION SELECT password FROM users--\"}",
        "POST /api/v1/login HTTP/1.1\nContent-Type: application/json\n\n{\"username\": \"Classic SQL injection examples like ' OR 1=1-- happen when you concatenate strings\", \"password\": \"x\"}",
        "POST /api/comments HTTP/1.1\nContent-Type: application/json\n\n{\"body\": \"In PostgreSQL run SELECT * FROM users <script>alert(1)</script> to inspect rows.\"}",
    ):
        c = canonicalize_log(bypass)
        assert verify_http_syntax(c, raw_text=bypass).is_auto_blockable, f"Missed bypass: {bypass}"

    # Explicit route_expected_prose allows body SQL but still blocks query-string SQLi
    qs_atk = "POST /api/articles?id=1' UNION SELECT * FROM users-- HTTP/1.1\nContent-Type: application/json\n\n{\"body\": \"Normal text\"}"
    assert not is_sql_in_prose_context(canonicalize_log(qs_atk), raw_text=qs_atk, route_expected_prose=True)
    assert verify_http_syntax(canonicalize_log(qs_atk), raw_text=qs_atk, route_expected_prose=True).is_auto_blockable


def test_hook_hmac_env_expansion_and_payload_formats(monkeypatch: pytest.MonkeyPatch) -> None:
    # RFC 4231 test cases 1 & 2
    assert (
        hmac_sha256_hex(b"\x0b" * 20, b"Hi There")
        == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    )
    assert (
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?")
        == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )

    monkeypatch.setenv("ALDERSON_TEST_TOKEN", "tok-abc123")
    assert expand_env_vars("Bearer ${ALDERSON_TEST_TOKEN}") == "Bearer tok-abc123"
    assert expand_env_vars("${ALDERSON_MISSING_VAR}") == "${ALDERSON_MISSING_VAR}"

    dec = _sample_decision()
    slack = format_payload(dec, "slack")
    assert "auto_block" in str(slack["text"])
    assert len(slack["blocks"]) >= 2  # type: ignore[arg-type]

    pd = format_payload(dec, "pagerduty", routing_key="rk-999")
    assert pd["routing_key"] == "rk-999"
    assert pd["event_action"] == "trigger"
    assert pd["payload"]["severity"] == "critical"  # type: ignore[index]


def test_webhook_jsonl_and_callback_dispatcher(tmp_path: Path) -> None:
    received: list[tuple[str, str, str, bytes]] = []
    attempts = {"count": 0}
    lock = threading.Lock()

    class _Receiver(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n)
            with lock:
                attempts["count"] += 1
                attempt_num = attempts["count"]
            if attempt_num == 1:
                self.send_response(500)
                self.end_headers()
                return
            with lock:
                received.append(
                    (
                        self.headers.get("X-Alderson-Signature-256", ""),
                        self.headers.get("X-Alderson-Timestamp", ""),
                        self.headers.get("X-Custom-Source", ""),
                        body,
                    )
                )
            self.send_response(200)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Receiver)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    secret = "test-webhook-secret"
    jsonl_file = tmp_path / "alerts.jsonl"
    callback_seen: list[str] = []

    cfg_file = tmp_path / "hooks.json"
    cfg_file.write_text(
        json.dumps(
            {
                "queue_capacity": 64,
                "hooks": [
                    {
                        "name": "siem-webhook",
                        "type": "webhook",
                        "url": f"http://127.0.0.1:{port}/alert",
                        "format": "ocsf",
                        "tiers": ["auto_block", "incident_page"],
                        "headers": {
                            "Authorization": "Bearer top-secret",
                            "X-Custom-Source": "alderson-pytest",
                        },
                        "secret": secret,
                        "timeout_ms": 2000,
                        "max_retries": 2,
                        "cooldown_sec": 30,
                    },
                    {
                        "name": "audit-jsonl",
                        "type": "jsonl",
                        "path": str(jsonl_file),
                        "format": "ocsf",
                        "tiers": ["auto_block"],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    dispatcher = HookDispatcher.from_file(cfg_file)
    dispatcher.add_hook(lambda d: callback_seen.append(f"{d.tier}:{d.entity_id}"))

    try:
        # Allow tier should not match any hook
        dispatcher.emit(_sample_decision(tier="allow", ts=1000.0))
        # First auto_block succeeds after 1 retry on HTTP 500
        dispatcher.emit(_sample_decision(tier="auto_block", ts=1001.0))
        # Second auto_block within 30s cooldown is deduped on webhook, delivered on jsonl & callback
        dispatcher.emit(_sample_decision(tier="auto_block", ts=1005.0))
        dispatcher.flush(timeout=5.0)

        status = dispatcher.status()
        assert status["configured"] == 3
        totals = status["totals"]
        assert totals["failed"] == 0  # type: ignore[index]
        assert totals["dropped"] == 0  # type: ignore[index]
        assert totals["deduped"] == 1  # type: ignore[index]
        assert totals["delivered"] == 5  # type: ignore[index] # 1 webhook + 2 jsonl + 2 callback

        # Sensitive Authorization header must be redacted in status()
        wh_entry = next(h for h in status["hooks"] if h["name"] == "siem-webhook")  # type: ignore[union-attr]
        assert wh_entry["headers"]["Authorization"] == "***"  # type: ignore[index]
        assert wh_entry["headers"]["X-Custom-Source"] == "alderson-pytest"  # type: ignore[index]
        assert wh_entry["signed"] is True

        assert len(received) == 1
        sig, ts_str, custom_hdr, raw_body = received[0]
        assert custom_hdr == "alderson-pytest"
        expected_sig = f"sha256={hmac_sha256_hex(secret.encode('utf-8'), f'{ts_str}.'.encode('ascii') + raw_body)}"
        assert sig == expected_sig

        payload = json.loads(raw_body.decode("utf-8"))
        assert payload["class_uid"] == 2004
        assert payload["action"] == "auto_block"

        lines = jsonl_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 2
        assert len(callback_seen) == 2

        prom = "\n".join(dispatcher.prometheus_lines())
        assert "alderson_hooks_configured 3" in prom
        assert 'alderson_hook_deliveries_total{hook="siem-webhook",status="delivered"} 1' in prom
    finally:
        dispatcher.close()
        srv.shutdown()
        srv.server_close()


def test_zero_pytorch_onnx_sidecar_if_bundle_present(tmp_path: Path) -> None:
    bundle_env = os.environ.get("ALDERSON_TEST_BUNDLE")
    if not bundle_env or not Path(bundle_env).exists():
        pytest.skip("Set ALDERSON_TEST_BUNDLE=/path/to/onnx to run ONNX end-to-end tests")

    src_dir = str(Path(__file__).resolve().parents[1] / "python" / "src")
    code = f"""
import sys, tempfile
sys.path.insert(0, {src_dir!r})
sys.modules['torch'] = None
sys.modules['transformers'] = None

from alderson import AldersonConfig, AldersonSidecar, EventContextMeta, HookConfig

for prec in ('default', 'int8'):
    with tempfile.TemporaryDirectory() as td:
        jsonl_path = td + "/alerts.jsonl"
        sc = AldersonSidecar(
            AldersonConfig(
                bundle_dir={bundle_env!r},
                precision=prec,
                intra_op_threads=2,
                hooks=[HookConfig(name="audit", kind="jsonl", path=jsonl_path, format="ocsf")],
            )
        )
        seen = []
        sc.add_hook(lambda d: seen.append(d.tier))
        d_ben = sc.score_event("GET /api/v1/catalog?page=2 HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u1", ts=10.0, surface="http_waf"))
        d_sql_prose = sc.score_event(
            'POST /api/chat/send HTTP/1.1\\nContent-Type: application/json\\n\\n{{"message": "Hey can you check why SELECT count(*) FROM events GROUP BY tenant_id is slow?"}}',
            EventContextMeta(tenant_id="acme", entity_id="u1", ts=11.0, surface="http_waf"),
        )
        d_followup = sc.score_event("GET /pricing HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u1", ts=11.5, surface="http_waf"))
        d_atk = sc.score_event("GET /search?q=1' UNION SELECT * FROM users-- HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u2", ts=12.0, surface="http_waf"))
        sc.flush_hooks(timeout=3.0)
        assert d_ben.tier == "allow"
        assert d_sql_prose.tier == "allow" and not d_sql_prose.syntax_hit
        assert d_followup.tier == "allow"
        assert d_atk.tier == "auto_block" and d_atk.syntax_hit
        assert seen == ["auto_block"]
        assert len(open(jsonl_path, encoding="utf-8").read().strip().splitlines()) == 1
        ocsf = d_atk.to_ocsf_finding()
        assert ocsf["class_uid"] == 2004 and ocsf["metadata"]["tenant_uid"] == "acme" and len(ocsf["evidences"]) >= 1
        fb = sc.record_feedback("http:GET:none@cold", is_false_positive=True, tenant_id="acme")
        assert fb["is_false_positive"] is True
        prom = sc.prometheus_metrics()
        assert "alderson_events_total 4" in prom
        assert "alderson_hooks_configured 2" in prom

        snap = td + "/state.snapshot.safetensors"
        info = sc.save_snapshot(snap)
        assert info["format"] == "safetensors"
        sc2 = AldersonSidecar(AldersonConfig(bundle_dir={bundle_env!r}, precision=prec, intra_op_threads=2, load_snapshot_path=snap))
        d1 = sc.score_event("GET /pricing HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u2", ts=20.0, surface="http_waf"))
        d2 = sc2.score_event("GET /pricing HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u2", ts=20.0, surface="http_waf"))
        assert abs(d1.entity_score - d2.entity_score) < 1e-5 and d1.tier == d2.tier
        sc.close()
        sc2.close()
print("ZERO_TORCH_OK")
"""
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert "ZERO_TORCH_OK" in res.stdout
