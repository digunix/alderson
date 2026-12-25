#!/usr/bin/env python3
"""Reproducible SOCBench Detection unit builder and evaluator.

Implements the official SOCBench unit grouping (`fanout_K=10`, `window_minutes=5`,
`max_flows=1000`), Protocol A (1,205-unit stratified split) and Protocol B
(leave-capture-out unseen-source split), canonical NetFlow formatting, and exact
SOCBench `prf()` Verdict / Per-Flow / Per-Pair / Per-Host / Native-Lens metrics.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np


@dataclass
class SocUnit:
    unit_id: str
    unit_type: str
    src_ip: str
    dst_ip: str | None
    source: str
    gold_label: str
    flow_idxs: list[int]
    distinct_dst: int
    distinct_dports: int


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    if tp == 0 and fp == 0 and fn == 0:
        return 1.0, 1.0, 1.0
    p = 1.0 if (tp + fp) == 0 else tp / (tp + fp)
    r = 1.0 if (tp + fn) == 0 else tp / (tp + fn)
    f1 = 0.0 if (p + r) == 0 else 2.0 * p * r / (p + r)
    return p, r, f1


def build_official_socbench_units(parquet_path: Path) -> tuple[dict[str, list[Any]], list[SocUnit]]:
    import pyarrow.parquet as pq

    tbl = pq.read_table(parquet_path)
    cols = {c: tbl[c].to_pylist() for c in tbl.column_names}
    n = len(cols["src_ip"])
    ts_arr = cols["ts_start"]
    med_ts = sorted(ts_arr)[n // 2]
    scale = 1000.0 if med_ts > 1e12 else 1.0
    win_sec = 300

    host_bucket_dsts: dict[tuple[str, int], set[str]] = defaultdict(set)
    for i in range(n):
        b = int((float(ts_arr[i]) / scale) // win_sec)
        host_bucket_dsts[(cols["src_ip"][i], b)].add(cols["dst_ip"][i])

    host_max_dst: dict[str, int] = defaultdict(int)
    for (sip, _b), dsts in host_bucket_dsts.items():
        if len(dsts) > host_max_dst[sip]:
            host_max_dst[sip] = len(dsts)
    he_hosts = {sip for sip, m in host_max_dst.items() if m >= 10}

    pt_groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    he_groups: dict[tuple[str, int], list[int]] = defaultdict(list)
    for i in range(n):
        sip = cols["src_ip"][i]
        if sip in he_hosts:
            b = int((float(ts_arr[i]) / scale) // win_sec)
            he_groups[(sip, b)].append(i)
        else:
            pt_groups[(sip, cols["dst_ip"][i])].append(i)

    units: list[SocUnit] = []
    uid_seq = 0
    for ut, grp_map in (("pair_timeline", pt_groups), ("host_egress", he_groups)):
        for key in sorted(grp_map.keys()):
            idxs = grp_map[key]
            idxs.sort(key=lambda idx: (float(ts_arr[idx]), idx))
            for start in range(0, len(idxs), 1000):
                chunk = idxs[start : start + 1000]
                mal = sum(1 for idx in chunk if str(cols["Attack"][idx]).strip().lower() not in ("", "benign"))
                gl = "benign" if mal == 0 else ("malicious" if mal >= 0.8 * len(chunk) else "mixed")
                d_dst = len({cols["dst_ip"][idx] for idx in chunk})
                d_dp = len({cols["dst_port"][idx] for idx in chunk})
                sip = key[0]
                dip = key[1] if ut == "pair_timeline" else None
                units.append(
                    SocUnit(
                        unit_id=f"{ut[:2]}-{uid_seq}",
                        unit_type=ut,
                        src_ip=sip,
                        dst_ip=dip,
                        source=str(cols["source"][chunk[0]]),
                        gold_label=gl,
                        flow_idxs=chunk,
                        distinct_dst=d_dst,
                        distinct_dports=d_dp,
                    )
                )
                uid_seq += 1
    return cols, units


def split_protocol_a(units: list[SocUnit], seed: int = 42) -> tuple[list[SocUnit], list[SocUnit], list[SocUnit]]:
    rng = random.Random(seed)
    by_stratum: dict[tuple[str, str], list[SocUnit]] = defaultdict(list)
    for u in units:
        by_stratum[(u.unit_type, u.gold_label)].append(u)
    for lst in by_stratum.values():
        rng.shuffle(lst)
    test_caps = {
        ("host_egress", "benign"): 43,
        ("host_egress", "malicious"): 205,
        ("host_egress", "mixed"): 451,
        ("pair_timeline", "benign"): 500,
        ("pair_timeline", "malicious"): 5,
        ("pair_timeline", "mixed"): 1,
    }
    test_u: list[SocUnit] = []
    val_u: list[SocUnit] = []
    train_u: list[SocUnit] = []
    for st, lst in sorted(by_stratum.items()):
        tc = min(test_caps.get(st, 0), len(lst))
        test_u.extend(lst[:tc])
        rem = lst[tc:]
        nv = min(max(1, len(rem) // 5), 120) if len(rem) >= 2 else 0
        val_u.extend(rem[:nv])
        train_u.extend(rem[nv:])
    return train_u, val_u, test_u


def split_protocol_b(units: list[SocUnit], seed: int = 42) -> tuple[list[SocUnit], list[SocUnit], list[SocUnit]]:
    rng = random.Random(seed)
    tr_sources = {"malware_1_1", "normal-at-home-linux", "normal-https-website"}
    tr_all = [u for u in units if u.source in tr_sources]
    te_all = [u for u in units if u.source not in tr_sources]
    rng.shuffle(tr_all)
    val_u = tr_all[: min(400, len(tr_all) // 6)]
    train_u = tr_all[len(val_u) :]
    te_pos = [u for u in te_all if u.gold_label != "benign"]
    te_neg = [u for u in te_all if u.gold_label == "benign"]
    rng.shuffle(te_neg)
    test_u = te_pos + te_neg[:500]
    return train_u, val_u, test_u


def flow_to_canonical(cols: dict[str, list[Any]], idx: int, unit: SocUnit) -> str:
    from alderson.canonicalizer import canonicalize_log

    obj = {
        "protocol": cols["protocol"][idx],
        "src_port": cols["src_port"][idx],
        "dst_port": cols["dst_port"][idx],
        "bytes_in": cols["bytes_in"][idx],
        "bytes_out": cols["bytes_out"][idx],
        "pkts_in": cols["pkts_in"][idx],
        "pkts_out": cols["pkts_out"][idx],
        "tcp_flags": cols["tcp_flags"][idx],
        "flow_duration_ms": cols["flow_duration_ms"][idx],
        "unit_type": unit.unit_type,
        "distinct_dst": unit.distinct_dst,
        "unit_flows": len(unit.flow_idxs),
        "distinct_dports": unit.distinct_dports,
    }
    return canonicalize_log(json.dumps(obj, separators=(",", ":")))


def score_units(
    cols: dict[str, list[Any]],
    eval_units: list[SocUnit],
    predict_unique_fn,
    threshold: float,
) -> dict[str, Any]:
    unique_texts: list[str] = []
    text_to_id: dict[str, int] = {}
    unit_flow_tids: list[list[int]] = []
    total_flows = 0

    for u in eval_units:
        tids: list[int] = []
        for idx in u.flow_idxs:
            txt = flow_to_canonical(cols, idx, u)
            tid = text_to_id.get(txt)
            if tid is None:
                tid = len(unique_texts)
                text_to_id[txt] = tid
                unique_texts.append(txt)
            tids.append(tid)
        unit_flow_tids.append(tids)
        total_flows += len(tids)

    t0 = time.perf_counter()
    unique_logits = predict_unique_fn(unique_texts)
    elapsed_s = max(time.perf_counter() - t0, 1e-6)

    per_flow_f1s: list[float] = []
    per_pair_f1s: list[float] = []
    per_host_f1s: list[float] = []
    native_f1s: list[float] = []
    v_tp = v_fp = v_fn = v_tn = 0

    for u, tids in zip(eval_units, unit_flow_tids):
        pred_fids: set[int] = set()
        gold_fids: set[int] = set()
        pred_pairs: set[tuple[str, str]] = set()
        gold_pairs: set[tuple[str, str]] = set()
        pred_hosts: set[str] = set()
        gold_hosts: set[str] = set()

        for idx, tid in zip(u.flow_idxs, tids):
            is_gold = str(cols["Attack"][idx]).strip().lower() not in ("", "benign")
            is_pred = float(unique_logits[tid]) >= threshold
            sip, dip = cols["src_ip"][idx], cols["dst_ip"][idx]
            if is_gold:
                gold_fids.add(idx)
                gold_pairs.add((sip, dip))
                gold_hosts.add(sip)
            if is_pred:
                pred_fids.add(idx)
                pred_pairs.add((sip, dip))
                pred_hosts.add(sip)

        _, _, pf_f1 = _prf(len(pred_fids & gold_fids), len(pred_fids - gold_fids), len(gold_fids - pred_fids))
        _, _, pp_f1 = _prf(len(pred_pairs & gold_pairs), len(pred_pairs - gold_pairs), len(gold_pairs - pred_pairs))
        _, _, ph_f1 = _prf(len(pred_hosts & gold_hosts), len(pred_hosts - gold_hosts), len(gold_hosts - pred_hosts))

        per_flow_f1s.append(pf_f1)
        per_pair_f1s.append(pp_f1)
        per_host_f1s.append(ph_f1)
        native_f1s.append(ph_f1 if u.unit_type == "host_egress" else pf_f1)

        gold_is_mal = u.gold_label in ("malicious", "mixed")
        pred_is_mal = len(pred_fids) > 0
        if gold_is_mal and pred_is_mal:
            v_tp += 1
        elif gold_is_mal and not pred_is_mal:
            v_fn += 1
        elif not gold_is_mal and pred_is_mal:
            v_fp += 1
        else:
            v_tn += 1

    vp = v_tp / max(1, v_tp + v_fp)
    vr = v_tp / max(1, v_tp + v_fn)
    vf1 = 0.0 if (vp + vr) == 0 else 2.0 * vp * vr / (vp + vr)
    tnr = v_tn / max(1, v_tn + v_fp)
    bal_acc = 0.5 * (vr + tnr)

    return {
        "n_eval_units": len(eval_units),
        "n_total_flows": total_flows,
        "n_unique_canonical_flows": len(unique_texts),
        "balanced_accuracy": round(bal_acc, 4),
        "verdict_f1": round(vf1, 4),
        "verdict_precision": round(vp, 4),
        "verdict_recall": round(vr, 4),
        "benign_specificity_tnr": round(tnr, 4),
        "per_flow_f1_macro": round(float(np.mean(per_flow_f1s)), 4),
        "per_pair_f1_macro": round(float(np.mean(per_pair_f1s)), 4),
        "per_host_f1_macro": round(float(np.mean(per_host_f1s)), 4),
        "native_lens_f1": round(float(np.mean(native_f1s)), 4),
        "confusion": {"tp": v_tp, "fp": v_fp, "fn": v_fn, "tn": v_tn},
        "eval_seconds_deduped": round(elapsed_s, 3),
        "ms_per_unit_deduped": round(1000.0 * elapsed_s / max(1, len(eval_units)), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproducible SOCBench Detection evaluator")
    parser.add_argument("--parquet", required=True, help="Path to SOCBench benchmark-v0.parquet")
    parser.add_argument("--protocol", choices=["A", "B"], default="A")
    parser.add_argument("--mode", choices=["heuristic", "onnx"], default="heuristic")
    parser.add_argument("--bundle", default="models/alderson/onnx")
    parser.add_argument("--precision", choices=["default", "int8"], default="default")
    parser.add_argument("--threshold", type=float, default=0.0)
    parser.add_argument("--max-units", type=int, default=0, help="Optional cap for quick smoke runs (0 = full split)")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    repo_python_src = Path(__file__).resolve().parents[1] / "python" / "src"
    if repo_python_src.exists() and str(repo_python_src) not in sys.path:
        sys.path.insert(0, str(repo_python_src))

    cols, units = build_official_socbench_units(Path(args.parquet))
    _, _, test_u = split_protocol_a(units) if args.protocol == "A" else split_protocol_b(units)
    if args.max_units > 0:
        ben = [u for u in test_u if u.gold_label == "benign"][: args.max_units // 2]
        mal = [u for u in test_u if u.gold_label != "benign"][: args.max_units - len(ben)]
        test_u = ben + mal

    print(
        f"SOCBench Protocol {args.protocol}: {len(test_u)} test units "
        f"(strata={dict(Counter((u.unit_type, u.gold_label) for u in test_u))})"
    )

    if args.mode == "heuristic":
        # Transparent unit-level flow-count baseline (`len(flow_idxs) > 7`)
        tp = fp = fn = tn = 0
        for u in test_u:
            gold = u.gold_label != "benign"
            pred = len(u.flow_idxs) > 7
            if gold and pred:
                tp += 1
            elif gold and not pred:
                fn += 1
            elif not gold and pred:
                fp += 1
            else:
                tn += 1
        tpr = tp / max(1, tp + fn)
        tnr = tn / max(1, tn + fp)
        prec = tp / max(1, tp + fp)
        vf1 = 0.0 if (prec + tpr) == 0 else 2.0 * prec * tpr / (prec + tpr)
        rep = {
            "protocol": args.protocol,
            "mode": "heuristic_n_flows_gt_7",
            "n_eval_units": len(test_u),
            "balanced_accuracy": round(0.5 * (tpr + tnr), 4),
            "verdict_f1": round(vf1, 4),
            "verdict_recall": round(tpr, 4),
            "benign_specificity_tnr": round(tnr, 4),
            "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        }
    else:
        from alderson.runtime import AldersonEngine

        eng = AldersonEngine(args.bundle, precision=args.precision, intra_op_threads=4)

        def _pred(txts: list[str]) -> np.ndarray:
            out = []
            for i in range(0, len(txts), 128):
                _, zb = eng.encode_texts(txts[i : i + 128])
                out.append(zb)
            return np.concatenate(out, axis=0) if out else np.zeros((0,), dtype=np.float32)

        rep = score_units(cols, test_u, _pred, threshold=args.threshold)
        rep["protocol"] = args.protocol
        rep["mode"] = "onnx"
        rep["bundle"] = args.bundle
        rep["threshold"] = args.threshold

    print(json.dumps(rep, indent=2))
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
