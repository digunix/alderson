"""Unit tests for the Alderson zero-PyTorch ONNX runtime and log normalizer."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from alderson.canonicalizer import canonicalize_log, scrub_pii
from alderson.syntax_verifier import verify_http_syntax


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

    prose = canonicalize_log("POST /comments HTTP/1.1\nContent-Type: text/plain\n\nPlease select a date from the dropdown.")
    assert not verify_http_syntax(prose).is_auto_blockable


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

from alderson import AldersonConfig, AldersonSidecar, EventContextMeta

for prec in ('default', 'int8'):
    sc = AldersonSidecar(AldersonConfig(bundle_dir={bundle_env!r}, precision=prec, intra_op_threads=2))
    d_ben = sc.score_event("GET /api/v1/catalog?page=2 HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u1", ts=10.0, surface="http_waf"))
    d_atk = sc.score_event("GET /search?q=1' UNION SELECT * FROM users-- HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u2", ts=12.0, surface="http_waf"))
    assert d_ben.tier == "allow"
    assert d_atk.tier == "auto_block" and d_atk.syntax_hit
    ocsf = d_atk.to_ocsf_finding()
    assert ocsf["class_uid"] == 2004 and ocsf["metadata"]["tenant_uid"] == "acme" and len(ocsf["evidences"]) >= 1
    fb = sc.record_feedback("http:GET:none@cold", is_false_positive=True, tenant_id="acme")
    assert fb["is_false_positive"] is True
    assert "alderson_events_total 2" in sc.prometheus_metrics()

    with tempfile.TemporaryDirectory() as td:
        snap = td + "/state.snapshot.safetensors"
        info = sc.save_snapshot(snap)
        assert info["format"] == "safetensors"
        sc2 = AldersonSidecar(AldersonConfig(bundle_dir={bundle_env!r}, precision=prec, intra_op_threads=2, load_snapshot_path=snap))
        d1 = sc.score_event("GET /pricing HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u2", ts=20.0, surface="http_waf"))
        d2 = sc2.score_event("GET /pricing HTTP/1.1", EventContextMeta(tenant_id="acme", entity_id="u2", ts=20.0, surface="http_waf"))
        assert abs(d1.entity_score - d2.entity_score) < 1e-5 and d1.tier == d2.tier
print("ZERO_TORCH_OK")
"""
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert "ZERO_TORCH_OK" in res.stdout
