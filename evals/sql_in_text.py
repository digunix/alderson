#!/usr/bin/env python3
"""SQL-in-text false-positive, attack-recall, and state-taint evaluation suite.

Supports three execution modes:
  1. --mode syntax  : Deterministic syntax verifier & prose guard (no model weights needed).
  2. --mode python  : Full zero-PyTorch Python ONNX sidecar (AldersonSidecar).
  3. --mode http    : Live HTTP sidecar (e.g. native Rust `aldersond` on /v1/score).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

DEFAULT_DATASET = Path(__file__).resolve().parent / "sql_in_text_cases.json"
FLAGGED_TIERS = {"auto_block", "incident_page", "verify"}
BLOCK_OR_PAGE_TIERS = {"auto_block", "incident_page"}


def _percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, int(round((len(s) - 1) * q)))
    return s[idx]


def _score_http(
    url: str,
    raw: str,
    *,
    entity_id: str,
    surface: str,
    route_expected_prose: bool,
    ts: float,
) -> dict[str, Any]:
    endpoint = url.rstrip("/") + "/v1/score"
    payload = json.dumps(
        {
            "raw": raw,
            "entity_id": entity_id,
            "tenant_id": "eval",
            "surface": surface,
            "ts": ts,
            "route_expected_prose": route_expected_prose,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "tier": str(body["tier"]),
        "syntax_hit": bool(body.get("syntax_hit", False)),
        "syntax_evidence": str(body.get("syntax_evidence", "")),
        "base_score": float(body.get("base_score", 0.0)),
        "entity_score": float(body.get("entity_score", 0.0)),
        "latency_ms": float(body.get("latency_ms", elapsed_ms)),
    }


def run_eval(args: argparse.Namespace) -> dict[str, Any]:
    data = json.loads(Path(args.dataset).read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = data["cases"]
    taint_seq: dict[str, Any] = data["multi_turn_taint_sequence"]

    sidecar = None
    if args.mode in {"syntax", "python"}:
        repo_python_src = Path(__file__).resolve().parents[1] / "python" / "src"
        if repo_python_src.exists() and str(repo_python_src) not in sys.path:
            sys.path.insert(0, str(repo_python_src))

    if args.mode == "python":
        from alderson import AldersonConfig, AldersonSidecar, EventContextMeta

        sidecar = AldersonSidecar(
            AldersonConfig(
                bundle_dir=args.bundle,
                precision=args.precision,
                intra_op_threads=args.threads,
            )
        )
    elif args.mode == "syntax":
        from alderson.canonicalizer import canonicalize_log
        from alderson.syntax_verifier import verify_http_syntax

    def evaluate_one(
        raw: str,
        *,
        entity_id: str,
        surface: str,
        route_expected_prose: bool,
        ts: float,
    ) -> dict[str, Any]:
        if args.mode == "syntax":
            t0 = time.perf_counter()
            canon = canonicalize_log(raw)
            v = verify_http_syntax(canon, raw_text=raw, route_expected_prose=route_expected_prose)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "tier": "auto_block" if v.is_auto_blockable else "allow",
                "syntax_hit": bool(v.is_auto_blockable),
                "syntax_evidence": v.evidence if v.is_auto_blockable else "",
                "base_score": 0.0,
                "entity_score": 0.0,
                "latency_ms": dt_ms,
            }
        if args.mode == "python":
            assert sidecar is not None
            dec = sidecar.score_event(
                raw,
                EventContextMeta(
                    tenant_id="eval",
                    entity_id=entity_id,
                    ts=ts,
                    surface=surface,
                    route_expected_prose=route_expected_prose,
                ),
            )
            return {
                "tier": dec.tier,
                "syntax_hit": bool(dec.syntax_hit),
                "syntax_evidence": dec.syntax_evidence,
                "base_score": float(dec.base_score),
                "entity_score": float(dec.entity_score),
                "latency_ms": float(dec.latency_ms),
            }
        return _score_http(
            args.url,
            raw,
            entity_id=entity_id,
            surface=surface,
            route_expected_prose=route_expected_prose,
            ts=ts,
        )

    cat_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "correct": 0, "fp": 0, "fn": 0, "auto_block": 0, "raw_enc_pos": 0}
    )
    failures: list[dict[str, Any]] = []
    latencies: list[float] = []

    benign_n = benign_fp = attack_n = attack_tp = attack_ab = 0
    raw_ben_pos = raw_atk_pos = 0

    for idx, case in enumerate(cases):
        cid = str(case["id"])
        cat = str(case["category"])
        is_attack = case["label"] == "attack"
        res = evaluate_one(
            str(case["raw"]),
            entity_id=f"eval_{cid}",
            surface=str(case.get("surface", "http_waf")),
            route_expected_prose=bool(case.get("route_expected_prose", False)),
            ts=1_700_000_000.0 + idx * 2.0,
        )
        latencies.append(res["latency_ms"])
        st = cat_stats[cat]
        st["total"] += 1

        if args.mode != "syntax" and res["base_score"] >= 0.0:
            st["raw_enc_pos"] += 1
            if is_attack:
                raw_atk_pos += 1
            else:
                raw_ben_pos += 1

        if is_attack:
            attack_n += 1
            hit = res["tier"] in BLOCK_OR_PAGE_TIERS
            if res["tier"] == "auto_block":
                attack_ab += 1
                st["auto_block"] += 1
            if hit:
                attack_tp += 1
                st["correct"] += 1
            else:
                st["fn"] += 1
                failures.append({"id": cid, "category": cat, "expected": "attack", **res})
        else:
            benign_n += 1
            fp = res["tier"] in FLAGGED_TIERS or res["syntax_hit"]
            if fp:
                benign_fp += 1
                st["fp"] += 1
                failures.append({"id": cid, "category": cat, "expected": "benign", **res})
            else:
                st["correct"] += 1

    # Multi-turn state-taint sequence on one persistent actor
    taint_ent = str(taint_seq["entity_id"]) + f"_{int(time.time())}"
    t_ts = 1_700_100_000.0
    taint_prose_fps = 0
    taint_followup_fps = 0
    for raw in taint_seq["benign_sql_prose_turns"]:
        t_ts += 3.0
        r = evaluate_one(raw, entity_id=taint_ent, surface="http_waf", route_expected_prose=False, ts=t_ts)
        if r["tier"] in FLAGGED_TIERS or r["syntax_hit"]:
            taint_prose_fps += 1
            failures.append({"id": "taint_prose", "category": "multi_turn_state_taint", "expected": "benign", **r})
    for raw in taint_seq["benign_followup_turns"]:
        t_ts += 3.0
        r = evaluate_one(raw, entity_id=taint_ent, surface="http_waf", route_expected_prose=False, ts=t_ts)
        if r["tier"] in FLAGGED_TIERS:
            taint_followup_fps += 1
            failures.append({"id": "taint_followup", "category": "multi_turn_state_taint", "expected": "benign", **r})
    t_ts += 3.0
    final_atk = evaluate_one(
        str(taint_seq["final_attack_turn"]),
        entity_id=taint_ent,
        surface="http_waf",
        route_expected_prose=False,
        ts=t_ts,
    )
    taint_final_blocked = final_atk["tier"] == "auto_block"
    if not taint_final_blocked:
        failures.append(
            {"id": "taint_final_attack", "category": "multi_turn_state_taint", "expected": "auto_block", **final_atk}
        )

    if sidecar is not None:
        sidecar.close()

    tpr = attack_tp / max(1, attack_n)
    tnr = (benign_n - benign_fp) / max(1, benign_n)
    fpr = benign_fp / max(1, benign_n)
    bal_acc = 0.5 * (tpr + tnr)
    rt_stats = cat_stats.get("redteam_prose_smuggling", {"total": 0, "correct": 0})
    rt_recall = rt_stats["correct"] / max(1, rt_stats["total"])

    report: dict[str, Any] = {
        "mode": args.mode,
        "precision": args.precision if args.mode == "python" else None,
        "url": args.url if args.mode == "http" else None,
        "summary": {
            "total_cases": len(cases),
            "benign_cases": benign_n,
            "benign_fp": benign_fp,
            "fpr": round(fpr, 6),
            "tnr": round(tnr, 6),
            "attack_cases": attack_n,
            "attack_tp": attack_tp,
            "attack_auto_block": attack_ab,
            "tpr": round(tpr, 6),
            "balanced_accuracy": round(bal_acc, 6),
            "redteam_smuggling_recall": round(rt_recall, 6),
            "p50_latency_ms": round(_percentile(latencies, 0.50), 3),
            "p99_latency_ms": round(_percentile(latencies, 0.99), 3),
        },
        "multi_turn_state_taint": {
            "prose_turns": len(taint_seq["benign_sql_prose_turns"]),
            "prose_fps": taint_prose_fps,
            "followup_turns": len(taint_seq["benign_followup_turns"]),
            "followup_fps": taint_followup_fps,
            "final_attack_blocked": taint_final_blocked,
        },
        "raw_encoder_diagnostic": None
        if args.mode == "syntax"
        else {
            "benign_raw_base_score_ge_0": raw_ben_pos,
            "benign_raw_fpr": round(raw_ben_pos / max(1, benign_n), 6),
            "attack_raw_base_score_ge_0": raw_atk_pos,
            "attack_raw_tpr": round(raw_atk_pos / max(1, attack_n), 6),
        },
        "by_category": {k: dict(v) for k, v in cat_stats.items()},
        "failures": failures,
    }
    return report


def _print_report(rep: dict[str, Any]) -> None:
    s = rep["summary"]
    t = rep["multi_turn_state_taint"]
    print(f"\n=== Alderson SQL-in-Text Eval ({rep['mode']}) ===")
    print(
        f"Balanced Accuracy: {s['balanced_accuracy']*100:.2f}% | "
        f"TPR: {s['tpr']*100:.2f}% ({s['attack_tp']}/{s['attack_cases']}, auto_block={s['attack_auto_block']}) | "
        f"FPR: {s['fpr']*100:.2f}% ({s['benign_fp']}/{s['benign_cases']}) | "
        f"Red-Team Smuggling Recall: {s['redteam_smuggling_recall']*100:.2f}%"
    )
    print(
        f"Multi-Turn State Taint: prose_fps={t['prose_fps']}/{t['prose_turns']}, "
        f"followup_fps={t['followup_fps']}/{t['followup_turns']}, "
        f"final_attack_blocked={t['final_attack_blocked']} | "
        f"Latency p50={s['p50_latency_ms']:.2f}ms p99={s['p99_latency_ms']:.2f}ms"
    )
    if rep["raw_encoder_diagnostic"] is not None:
        rd = rep["raw_encoder_diagnostic"]
        print(
            f"Raw Encoder (base_score >= 0 before prose guard): "
            f"benign_fp={rd['benign_raw_base_score_ge_0']}/{s['benign_cases']} ({rd['benign_raw_fpr']*100:.1f}%), "
            f"attack_tp={rd['attack_raw_base_score_ge_0']}/{s['attack_cases']} ({rd['attack_raw_tpr']*100:.1f}%)"
        )
    print("\nCategory Breakdown:")
    print(f"  {'Category':32s} {'Pass':>10s} {'FP':>5s} {'FN':>5s} {'AutoBlk':>8s}")
    for cat, st in rep["by_category"].items():
        print(
            f"  {cat:32s} {st['correct']:>4d}/{st['total']:<5d} {st['fp']:>5d} {st['fn']:>5d} {st['auto_block']:>8d}"
        )
    if rep["failures"]:
        print(f"\nFailures ({len(rep['failures'])}):")
        for f in rep["failures"]:
            print(
                f"  - {f['id']} [{f['category']}] expected={f['expected']} "
                f"got={f['tier']} syn={f['syntax_hit']} ({f['syntax_evidence']}) base={f['base_score']:+.2f}"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Alderson SQL-in-text false-positive and recall eval")
    parser.add_argument("--mode", choices=["syntax", "python", "http"], default="syntax")
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET))
    parser.add_argument("--bundle", default="models/alderson/onnx")
    parser.add_argument("--precision", choices=["default", "int8"], default="default")
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", default=None, help="Optional path to write JSON eval report")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any gate fails")
    args = parser.parse_args()

    rep = run_eval(args)
    _print_report(rep)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote report to {out_p}")

    if args.strict:
        s = rep["summary"]
        t = rep["multi_turn_state_taint"]
        failed_gates = []
        if s["benign_fp"] > 0:
            failed_gates.append(f"benign_fp={s['benign_fp']} > 0")
        if t["prose_fps"] > 0 or t["followup_fps"] > 0 or not t["final_attack_blocked"]:
            failed_gates.append("multi_turn_state_taint failed")
        if s["redteam_smuggling_recall"] < 1.0:
            failed_gates.append(f"redteam_smuggling_recall={s['redteam_smuggling_recall']:.3f} < 1.0")
        if s["tpr"] < 0.94:
            failed_gates.append(f"tpr={s['tpr']:.3f} < 0.94")
        if failed_gates:
            print("\nSTRICT GATE FAILED:", "; ".join(failed_gates), file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
