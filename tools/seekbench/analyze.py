#!/usr/bin/env python3
"""
Analyze raw JSONL outputs from tools/seekbench and evaluate strict per-profile promotion criteria.
Pools raw latency samples across matched-seed repetitions (never averaging percentiles) and checks
every single criterion individually per (profile, loss, transport) cell.
"""

import json
import math
import sys
from collections import defaultdict


def pct(xs, p):
    if not xs:
        return 0
    s = sorted(xs)
    idx = (len(s) * p + 99) // 100 - 1
    idx = max(0, min(len(s) - 1, idx))
    return s[idx]


def mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def aggregate(records):
    groups = defaultdict(list)
    for r in records:
        key = (r["profile"], r["loss_pct"], r["transport"], r["cell"])
        groups[key].append(r)

    agg = {}
    for key, rs in groups.items():
        s256_t = [x for r in rs for x in (r.get("seek256_ttfb_ms") or [])]
        s256_d = [x for r in rs for x in (r.get("seek256_done_ms") or [])]
        s1m_t = [x for r in rs for x in (r.get("seek1m_ttfb_ms") or [])]
        s1m_d = [x for r in rs for x in (r.get("seek1m_done_ms") or [])]
        sim4_t = [x for r in rs for x in (r.get("sim4_ttfb_ms") or [])]
        dl_rpc = [x for r in rs for x in (r.get("dl_rpc_ms") or [])]
        ul_rpc = [x for r in rs for x in (r.get("ul_rpc_ms") or [])]
        ul_st = [x for r in rs for x in (r.get("ul_startup_ms") or [])]

        total_errs = sum(
            r.get("dl_rpc_open_errs", 0)
            + r.get("dl_rpc_errs", 0)
            + r.get("seek256_open_errs", 0)
            + r.get("seek256_read_errs", 0)
            + r.get("seek1m_open_errs", 0)
            + r.get("seek1m_read_errs", 0)
            + r.get("sim4_errs", 0)
            + r.get("ul_startup_errs", 0)
            + r.get("ul_rpc_open_errs", 0)
            + r.get("ul_rpc_errs", 0)
            + r.get("img36_errs", 0)
            for r in rs
        )

        agg[key] = {
            "runs": len(rs),
            "lowat_cfg": rs[0].get("lowat_configured_bytes", 0),
            "lowat_eff": rs[0].get("lowat_effective_bytes", -1),
            "lowat_err": sum(r.get("lowat_set_errors", 0) for r in rs),
            "dl_mbps": mean([r["dl_mbps"] for r in rs]),
            "ul_mbps": mean([r["ul_mbps"] for r in rs]),
            "dl_rpc_p50": pct(dl_rpc, 50),
            "dl_rpc_p95": pct(dl_rpc, 95),
            "ul_rpc_p50": pct(ul_rpc, 50),
            "ul_rpc_p95": pct(ul_rpc, 95),
            "ul_start_p95": pct(ul_st, 95),
            "s256_n": len(s256_t),
            "s256_p50": pct(s256_t, 50),
            "s256_p95": pct(s256_t, 95),
            "s256_max": pct(s256_t, 100),
            "s256_done95": pct(s256_d, 95),
            "s1m_n": len(s1m_t),
            "s1m_p50": pct(s1m_t, 50),
            "s1m_p95": pct(s1m_t, 95),
            "s1m_max": pct(s1m_t, 100),
            "s1m_done95": pct(s1m_d, 95),
            "sim4_p95": pct(sim4_t, 95),
            "img10": int(round(mean([r["img36_10th_ms"] for r in rs]))),
            "img36": int(round(mean([r["img36_36th_ms"] for r in rs]))),
            "cpu_total_ms": int(round(mean([r["client_cpu_ms"] + r["server_cpu_ms"] for r in rs]))),
            "heap_mb": mean([r["client_heap_mb"] for r in rs]),
            "srv_mem_mb": mean([r["server_mem_mb"] for r in rs]),
            "total_errs": total_errs,
            "seek_errs": sum(
                r.get("seek256_open_errs", 0)
                + r.get("seek256_read_errs", 0)
                + r.get("seek1m_open_errs", 0)
                + r.get("seek1m_read_errs", 0)
                for r in rs
            ),
        }
    return agg


def eval_gate(base, cand, require_seek_gain=True):
    reasons = []
    # 1. Seek p95 improvement >= 20% (both 256 KiB and 1 MiB)
    s256_imp = (base["s256_p95"] - cand["s256_p95"]) / base["s256_p95"] * 100.0 if base["s256_p95"] > 0 else 0.0
    s1m_imp = (base["s1m_p95"] - cand["s1m_p95"]) / base["s1m_p95"] * 100.0 if base["s1m_p95"] > 0 else 0.0
    if require_seek_gain:
        if cand["s256_n"] < 200 or base["s256_n"] < 200:
            reasons.append(f"s256_n<200({base['s256_n']}/{cand['s256_n']})")
        if cand["s1m_n"] < 200 or base["s1m_n"] < 200:
            reasons.append(f"s1m_n<200({base['s1m_n']}/{cand['s1m_n']})")
        if s256_imp < 20.0:
            reasons.append(f"s256_imp={s256_imp:+.1f}%<20%")
        if s1m_imp < 20.0:
            reasons.append(f"s1m_imp={s1m_imp:+.1f}%<20%")

    # 2. Goodput retention >= 95% (both DL and UL)
    dl_ret = (cand["dl_mbps"] / base["dl_mbps"] * 100.0) if base["dl_mbps"] > 0 else 100.0
    ul_ret = (cand["ul_mbps"] / base["ul_mbps"] * 100.0) if base["ul_mbps"] > 0 else 100.0
    if dl_ret < 95.0:
        reasons.append(f"DL_ret={dl_ret:.1f}%<95%")
    if ul_ret < 95.0:
        reasons.append(f"UL_ret={ul_ret:.1f}%<95%")

    # 3. RPC p95 regression <= max(+10%, +10ms)
    dl_rpc_lim = max(base["dl_rpc_p95"] * 1.10, base["dl_rpc_p95"] + 10)
    if cand["dl_rpc_p95"] > dl_rpc_lim:
        reasons.append(f"DL_RPC_p95={cand['dl_rpc_p95']}ms>{dl_rpc_lim:.0f}ms")
    ul_rpc_lim = max(base["ul_rpc_p95"] * 1.10, base["ul_rpc_p95"] + 10)
    if cand["ul_rpc_p95"] > ul_rpc_lim:
        reasons.append(f"UL_RPC_p95={cand['ul_rpc_p95']}ms>{ul_rpc_lim:.0f}ms")

    # 4. 36-image regression <= max(+10%, +25ms)
    img10_lim = max(base["img10"] * 1.10, base["img10"] + 25)
    img36_lim = max(base["img36"] * 1.10, base["img36"] + 25)
    if cand["img10"] > img10_lim:
        reasons.append(f"img10={cand['img10']}ms>{img10_lim:.0f}ms")
    if cand["img36"] > img36_lim:
        reasons.append(f"img36={cand['img36']}ms>{img36_lim:.0f}ms")

    # 5. UL startup regression <= max(+15%, +25ms)
    ulst_lim = max(base["ul_start_p95"] * 1.15, base["ul_start_p95"] + 25)
    if cand["ul_start_p95"] > ulst_lim:
        reasons.append(f"ul_start={cand['ul_start_p95']}ms>{ulst_lim:.0f}ms")

    # 6. CPU <= +10% (with +50ms noise floor), Heap <= max(+15%, +4MB)
    cpu_lim = max(base["cpu_total_ms"] * 1.10, base["cpu_total_ms"] + 50)
    if cand["cpu_total_ms"] > cpu_lim:
        reasons.append(f"CPU={cand['cpu_total_ms']}ms>{cpu_lim:.0f}ms")
    heap_lim = max(base["heap_mb"] * 1.15, base["heap_mb"] + 4.0)
    if cand["heap_mb"] > heap_lim:
        reasons.append(f"Heap={cand['heap_mb']:.1f}MB>{heap_lim:.1f}MB")

    # 7. Reliability: zero added failures
    if cand["total_errs"] > base["total_errs"]:
        reasons.append(f"errs={cand['total_errs']}>{base['total_errs']}")

    return (len(reasons) == 0), s256_imp, s1m_imp, dl_ret, ul_ret, reasons


def main():
    if len(sys.argv) < 2:
        print("usage: analyze.py <raw.jsonl> [--regression-only]", file=sys.stderr)
        sys.exit(2)
    path = sys.argv[1]
    reg_only = "--regression-only" in sys.argv[2:]
    records = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    agg = aggregate(records)
    slices = sorted({(k[0], k[1], k[2]) for k in agg.keys()})
    cells = ["C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"]
    if reg_only:
        cells = ["C0_BASE", "C1_LOWAT"]

    print("| Profile | Loss | Transport | Cell | n256/n1M | S256 p50/p95 (Δ%) | S1M p50/p95 (Δ%) | Sim4 p95 | DL Mbps (ret%) | UL Mbps (ret%) | UL start p95 | DL/UL RPC p95 | 36img 10th/36th | CPU ms | Heap/Srv MB | Errs | Gate |")
    print("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")

    cell_pass_counts = defaultdict(lambda: [0, 0])
    for prof, loss, tr in slices:
        base = agg.get((prof, loss, tr, "C0_BASE"))
        for c in cells:
            m = agg.get((prof, loss, tr, c))
            if not m:
                continue
            if c == "C0_BASE" or not base:
                gate = "BASELINE"
                s256_s = f"{m['s256_p50']}/{m['s256_p95']}"
                s1m_s = f"{m['s1m_p50']}/{m['s1m_p95']}"
                dl_s = f"{m['dl_mbps']:.2f}"
                ul_s = f"{m['ul_mbps']:.2f}"
            else:
                ok, s256_i, s1m_i, dl_r, ul_r, reasons = eval_gate(base, m, require_seek_gain=not reg_only)
                cell_pass_counts[c][1] += 1
                if ok:
                    cell_pass_counts[c][0] += 1
                    gate = "PASS"
                else:
                    gate = "FAIL: " + ", ".join(reasons)
                s256_s = f"{m['s256_p50']}/{m['s256_p95']} ({s256_i:+.1f}%)"
                s1m_s = f"{m['s1m_p50']}/{m['s1m_p95']} ({s1m_i:+.1f}%)"
                dl_s = f"{m['dl_mbps']:.2f} ({dl_r:.1f}%)"
                ul_s = f"{m['ul_mbps']:.2f} ({ul_r:.1f}%)"
            print(
                f"| {prof} | {loss:.1f}% | {tr} | {c} | {m['s256_n']}/{m['s1m_n']} | {s256_s} | {s1m_s} | {m['sim4_p95']}ms | {dl_s} | {ul_s} | {m['ul_start_p95']}ms | {m['dl_rpc_p95']}/{m['ul_rpc_p95']}ms | {m['img10']}/{m['img36']}ms | {m['cpu_total_ms']} | {m['heap_mb']:.1f}/{m['srv_mem_mb']:.1f} | {m['total_errs']} | {gate} |"
            )

    print("\n### Cell Gate Summary (Strict Per-Profile Rule)")
    for c in cells:
        if c == "C0_BASE":
            continue
        p, tot = cell_pass_counts[c]
        verdict = "PROMOTABLE (ALL PROFILES PASS)" if (tot > 0 and p == tot) else "REJECTED (HOLD DEFAULT OFF)"
        print(f"- `{c}`: {p}/{tot} profile slices passed -> **{verdict}**")


if __name__ == "__main__":
    main()
