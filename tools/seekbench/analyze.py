#!/usr/bin/env python3
"""
Strict fail-closed analyzer for tools/seekbench JSONL outputs.

Validates an optional expected-run manifest, matched (build, profile, loss, transport, rep, seed)
pairs, positive finite throughput, exact LOWAT kernel status, populated RPC & completion arrays,
negotiated protocol / packet-counter assertions, and both TTFB and completion gates.

Exits nonzero (code 2) and prints "INCOMPLETE" on any missing, duplicate, mismatched, or broken
input so partial or corrupted runs can never falsely approve a candidate.
"""

import argparse
import json
import math
import sys
from collections import defaultdict

# Canonical agreed release plan matching tools/seekbench/run_matrix.sh.
# A candidate may only receive PROMOTABLE in release mode when a single build-pinned manifest
# and matching JSONL records satisfy EVERY required slice across both suites.
RELEASE_PLAN = {
    "matrix4": {
        "profiles": ("100m_60ms", "16m_40ms"),
        "losses": (0.0, 0.5, 1.0, 2.0),
        "transports": ("spectra", "quanta"),
        "cells": ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"),
        "rep_seeds": {1: 424242, 2: 848484},
        "min_reps": 2,
    },
    "transports8": {
        "profiles": ("16m_40ms",),
        "losses": (0.0, 1.0),
        "transports": (
            "spectra",
            "spectra_split",
            "quanta",
            "spectra_h3",
            "h3_native",
            "strata",
            "phantom",
            "vortex",
            "helix",
            "ws",
            "h3_fallback",
        ),
        "cells": ("C0_BASE", "C1_LOWAT"),
        "rep_seeds": {1: 424242, 2: 848484},
        "min_reps": 2,
    },
}


def is_pos_finite(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v > 0.0


def is_nonneg_finite(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0.0


def pct(xs, p):
    if not xs:
        return 0
    s = sorted(xs)
    idx = (len(s) * p + 99) // 100 - 1
    idx = max(0, min(len(s) - 1, idx))
    return s[idx]


def mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def row_key(r):
    return (
        str(r.get("kind", "matrix4")),
        str(r.get("profile", "")),
        round(float(r.get("loss_pct", 0.0)), 4),
        str(r.get("transport", "")),
        int(r.get("rep", 0)),
        int(r.get("seed", 0)),
        str(r.get("cell", "")),
    )


def pair_key(r):
    return (
        str(r.get("kind", "matrix4")),
        str(r.get("profile", "")),
        round(float(r.get("loss_pct", 0.0)), 4),
        str(r.get("transport", "")),
        int(r.get("rep", 0)),
        int(r.get("seed", 0)),
    )


def validate_release_plan(manifest, by_key, plan=None):
    """Validate that a single build-pinned manifest + matched records cover the full release plan."""
    plan = plan or RELEASE_PLAN
    errors = []
    if not manifest:
        errors.append("release mode requires a build-pinned --manifest covering both matrix4 and transports8 suites")
        return errors
    build_sha = str(manifest.get("build_sha", "")).strip()
    if not build_sha:
        errors.append("release mode manifest missing non-empty build_sha")

    manifest_runs = manifest.get("runs") or []
    manifest_reps = defaultdict(set)
    for entry in manifest_runs:
        ek = row_key(entry)
        manifest_reps[(ek[0], ek[1], ek[2], ek[3], ek[6])].add((ek[4], ek[5]))

    record_reps = defaultdict(set)
    for rk in by_key.keys():
        record_reps[(rk[0], rk[1], rk[2], rk[3], rk[6])].add((rk[4], rk[5]))

    for kind, spec in plan.items():
        min_reps = int(spec["min_reps"])
        pinned_rep_seeds = spec.get("rep_seeds")
        expected_pairs = set(pinned_rep_seeds.items()) if pinned_rep_seeds else None
        for prof in spec["profiles"]:
            for loss in spec["losses"]:
                loss_r = round(float(loss), 4)
                for tr in spec["transports"]:
                    slice_cell_maps = {}
                    for cell in spec["cells"]:
                        sk = (kind, prof, loss_r, tr, cell)
                        m_pairs = manifest_reps.get(sk, set())
                        r_pairs = record_reps.get(sk, set())
                        m_reps = {rep for rep, _ in m_pairs}
                        m_seeds = {seed for _, seed in m_pairs}
                        r_reps = {rep for rep, _ in r_pairs}
                        r_seeds = {seed for _, seed in r_pairs}
                        if len(m_pairs) < min_reps or len(m_reps) < min_reps or len(m_seeds) < min_reps:
                            errors.append(
                                f"release plan manifest incomplete/collapsed for {sk}: pairs={sorted(m_pairs)} (need >= {min_reps} distinct reps and seeds)"
                            )
                        elif expected_pairs and not expected_pairs.issubset(m_pairs):
                            errors.append(
                                f"release plan manifest rep->seed mismatch for {sk}: got {sorted(m_pairs)} want {sorted(expected_pairs)}"
                            )
                        elif len(r_pairs) < min_reps or len(r_reps) < min_reps or len(r_seeds) < min_reps:
                            errors.append(
                                f"release plan records incomplete/collapsed for {sk}: pairs={sorted(r_pairs)} (need >= {min_reps} distinct reps and seeds)"
                            )
                        elif expected_pairs and not expected_pairs.issubset(r_pairs):
                            errors.append(
                                f"release plan records rep->seed mismatch for {sk}: got {sorted(r_pairs)} want {sorted(expected_pairs)}"
                            )
                        else:
                            slice_cell_maps[cell] = r_pairs
                    if len(slice_cell_maps) > 1:
                        ref_cell, ref_pairs = next(iter(slice_cell_maps.items()))
                        for cell, cpairs in slice_cell_maps.items():
                            if cpairs != ref_pairs:
                                errors.append(
                                    f"release plan rep->seed mismatch across cells for {(kind, prof, loss_r, tr)}: {cell}={sorted(cpairs)} != {ref_cell}={sorted(ref_pairs)}"
                                )
    return errors


def validate_records(
    records,
    manifest=None,
    min_seeks=200,
    require_both=False,
    regression_only=False,
    mode="release",
    release_plan=None,
):
    errors = []
    if mode not in ("release", "exploratory"):
        return [f"invalid mode {mode!r} (expected 'release' or 'exploratory')"]
    if not records:
        return ["no records supplied"]

    # 1. Build SHA consistency check (if any row carries build_sha, all must match; manifest may pin one)
    manifest_build = manifest.get("build_sha", "") if manifest else ""
    seen_builds = {str(r.get("build_sha", "")).strip() for r in records if str(r.get("build_sha", "")).strip()}
    if manifest_build:
        for i, r in enumerate(records):
            b = str(r.get("build_sha", "")).strip()
            if b != manifest_build:
                errors.append(f"row[{i}] build_sha={b!r} != manifest build_sha={manifest_build!r}")
    elif len(seen_builds) > 1:
        errors.append(f"mixed build_sha values across rows: {sorted(seen_builds)}")

    # 2. Duplicate detection & per-row sanity checks
    by_key = {}
    expected_by_key = {}
    if manifest:
        for entry in manifest.get("runs", []):
            ek = row_key(entry)
            if ek in expected_by_key:
                errors.append(f"manifest contains duplicate key {ek}")
            expected_by_key[ek] = entry

    for idx, r in enumerate(records):
        rk = row_key(r)
        if rk in by_key:
            errors.append(f"duplicate row for key {rk}")
            continue
        by_key[rk] = r

        kind = rk[0]
        cell = rk[6]
        if r.get("setup_error"):
            errors.append(f"{rk}: setup_error={r['setup_error']!r}")

        # Positive finite DL & UL goodput required (never treat 0 Mbps as 100% retention!)
        if not is_pos_finite(r.get("dl_mbps")):
            errors.append(f"{rk}: non-positive or non-finite dl_mbps={r.get('dl_mbps')!r}")
        if not is_pos_finite(r.get("ul_mbps")):
            errors.append(f"{rk}: non-positive or non-finite ul_mbps={r.get('ul_mbps')!r}")

        # Treatment / kernel LOWAT verification
        lowat_errs = r.get("lowat_set_errors", 0)
        if not isinstance(lowat_errs, int) or lowat_errs != 0:
            errors.append(f"{rk}: lowat_set_errors={lowat_errs!r} != 0")

        lowat_kb = r.get("lowat_kb")
        if lowat_kb is None:
            lowat_kb = 128 if cell in ("C1_LOWAT", "C3_BOTH") else 0
        expected_cfg = int(lowat_kb) * 1024
        cfg_b = r.get("lowat_configured_bytes", -999)
        eff_b = r.get("lowat_effective_bytes", -999)
        if expected_cfg > 0:
            if cfg_b != expected_cfg or eff_b != expected_cfg:
                errors.append(
                    f"{rk}: LOWAT ineffective/mismatch configured={cfg_b} effective={eff_b} want={expected_cfg}"
                )
        else:
            if cfg_b not in (0, None):
                errors.append(f"{rk}: baseline/non-LOWAT cell has lowat_configured_bytes={cfg_b} != 0")
            if eff_b not in (0, -1, None):
                errors.append(f"{rk}: baseline/non-LOWAT cell has unexpected lowat_effective_bytes={eff_b}")

        # Populated RPC distributions with finite nonnegative samples
        dl_rpc = r.get("dl_rpc_ms") or []
        ul_rpc = r.get("ul_rpc_ms") or []
        if len(dl_rpc) == 0:
            errors.append(f"{rk}: empty dl_rpc_ms")
        elif any(not is_nonneg_finite(v) for v in dl_rpc):
            errors.append(f"{rk}: non-finite or negative sample in dl_rpc_ms")
        if len(ul_rpc) == 0:
            errors.append(f"{rk}: empty ul_rpc_ms")
        elif any(not is_nonneg_finite(v) for v in ul_rpc):
            errors.append(f"{rk}: non-finite or negative sample in ul_rpc_ms")

        # Explicit upload startup evidence required for every row (never silently map empty [] to 0ms!)
        if "ul_startup_ms" not in r or not isinstance(r.get("ul_startup_ms"), list):
            errors.append(f"{rk}: missing or non-list ul_startup_ms")
        else:
            ul_start = r["ul_startup_ms"]
            ul_start_errs = r.get("ul_startup_errs", 0)
            ul_start_timeouts = r.get("ul_startup_timeout_errs", 0)
            ul_start_attempted = r.get("ul_startup_attempted")
            if not isinstance(ul_start_errs, int) or isinstance(ul_start_errs, bool) or ul_start_errs < 0:
                errors.append(f"{rk}: invalid ul_startup_errs={ul_start_errs!r}")
                ul_start_errs = 0
            if not isinstance(ul_start_timeouts, int) or isinstance(ul_start_timeouts, bool) or ul_start_timeouts < 0:
                errors.append(f"{rk}: invalid ul_startup_timeout_errs={ul_start_timeouts!r}")
                ul_start_timeouts = 0
            if any(not is_nonneg_finite(v) for v in ul_start):
                errors.append(f"{rk}: non-finite or negative sample in ul_startup_ms")
            total_accounted = len(ul_start) + ul_start_errs + ul_start_timeouts
            if ul_start_attempted is not None:
                if (
                    not isinstance(ul_start_attempted, int)
                    or isinstance(ul_start_attempted, bool)
                    or ul_start_attempted <= 0
                ):
                    errors.append(f"{rk}: invalid ul_startup_attempted={ul_start_attempted!r}")
                elif total_accounted != ul_start_attempted:
                    errors.append(
                        f"{rk}: ul_startup accounting mismatch ok={len(ul_start)} + errs={ul_start_errs} + timeouts={ul_start_timeouts} != attempted={ul_start_attempted}"
                    )
            if len(ul_start) == 0:
                errors.append(f"{rk}: empty ul_startup_ms (no established upload startup measurements)")

        # Populated seek TTFB + completion arrays (1:1 lengths, finite nonnegative, completion >= first byte per sample!)
        def check_paired_timings(name, ttfb_arr, done_arr, required=True):
            if required and len(ttfb_arr) == 0:
                errors.append(f"{rk}: invalid {name} arrays ttfb={len(ttfb_arr)} done={len(done_arr)}")
                return
            if len(done_arr) != len(ttfb_arr):
                errors.append(f"{rk}: invalid {name} arrays ttfb={len(ttfb_arr)} done={len(done_arr)}")
                return
            for si, (tv, dv) in enumerate(zip(ttfb_arr, done_arr)):
                if not is_nonneg_finite(tv) or not is_nonneg_finite(dv):
                    errors.append(f"{rk}: invalid {name}[{si}] non-finite/negative ttfb={tv!r} done={dv!r}")
                    return
                if dv < tv:
                    errors.append(f"{rk}: impossible {name}[{si}] completion {dv} < first-byte {tv}")
                    return

        s256_t = r.get("seek256_ttfb_ms") or []
        s256_d = r.get("seek256_done_ms") or []
        s1m_t = r.get("seek1m_ttfb_ms") or []
        s1m_d = r.get("seek1m_done_ms") or []
        sim4_t = r.get("sim4_ttfb_ms") or []
        sim4_d = r.get("sim4_done_ms") or []
        check_paired_timings("seek256", s256_t, s256_d, required=True)
        check_paired_timings("seek1m", s1m_t, s1m_d, required=True)
        if len(sim4_t) > 0 or len(sim4_d) > 0:
            check_paired_timings("sim4", sim4_t, sim4_d, required=False)

        # 36-image metrics (36th must be >= 10th)
        img10 = r.get("img36_10th_ms")
        img36 = r.get("img36_36th_ms")
        if not is_pos_finite(img10) or not is_pos_finite(img36):
            errors.append(f"{rk}: missing/non-positive img36 timings")
        elif img36 < img10:
            errors.append(f"{rk}: impossible img36_36th_ms={img36} < img36_10th_ms={img10}")

        # Manifest per-row expectations (negotiated protocol, packet counter, min per-row samples)
        exp = expected_by_key.get(rk)
        if exp is not None:
            want_proto = exp.get("expected_proto", "")
            got_proto = str(r.get("negotiated_proto", ""))
            if want_proto and got_proto != want_proto:
                errors.append(f"{rk}: negotiated_proto={got_proto!r} != expected {want_proto!r}")
            if exp.get("require_shaped_packets"):
                pkts = r.get("netem_packets_shaped", 0)
                if not isinstance(pkts, int) or pkts <= 0:
                    errors.append(f"{rk}: netem_packets_shaped={pkts!r} <= 0 (traffic did not traverse netem)")
            if exp.get("min_seeks256") and len(s256_t) < int(exp["min_seeks256"]):
                errors.append(f"{rk}: seek256 count {len(s256_t)} < manifest min {exp['min_seeks256']}")
            if exp.get("min_seeks1m") and len(s1m_t) < int(exp["min_seeks1m"]):
                errors.append(f"{rk}: seek1m count {len(s1m_t)} < manifest min {exp['min_seeks1m']}")
            if exp.get("min_dl_rpcs") and len(dl_rpc) < int(exp["min_dl_rpcs"]):
                errors.append(f"{rk}: dl_rpc count {len(dl_rpc)} < manifest min {exp['min_dl_rpcs']}")
            if exp.get("min_ul_rpcs") and len(ul_rpc) < int(exp["min_ul_rpcs"]):
                errors.append(f"{rk}: ul_rpc count {len(ul_rpc)} < manifest min {exp['min_ul_rpcs']}")
        elif r.get("expected_proto"):
            if str(r.get("negotiated_proto", "")) != str(r.get("expected_proto")):
                errors.append(
                    f"{rk}: negotiated_proto={r.get('negotiated_proto')!r} != expected {r.get('expected_proto')!r}"
                )

    # 3. Manifest completeness check (missing or unexpected rows)
    if manifest:
        missing = sorted(set(expected_by_key.keys()) - set(by_key.keys()))
        extra = sorted(set(by_key.keys()) - set(expected_by_key.keys()))
        for m in missing:
            errors.append(f"missing expected manifest row {m}")
        for ex in extra:
            errors.append(f"unexpected row not in manifest {ex}")

    # 4. Matched-pair validation: every (kind, profile, loss, transport, rep, seed) must have full expected cell set
    pairs = defaultdict(dict)
    for rk, r in by_key.items():
        pairs[pair_key(r)][rk[6]] = r

    kinds_present = set()
    for pk, cell_map in sorted(pairs.items()):
        kind = pk[0]
        kinds_present.add(kind)
        if regression_only or kind == "transports8":
            req_cells = ("C0_BASE", "C1_LOWAT")
        else:
            req_cells = ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH")
        missing_cells = [c for c in req_cells if c not in cell_map]
        if missing_cells:
            errors.append(f"matched pair {pk} missing cells {missing_cells}")

    if mode == "release":
        if regression_only:
            errors.append("release mode cannot run with --regression-only; both matrix4 and transports8 suites are required")
        else:
            errors.extend(validate_release_plan(manifest, by_key, plan=release_plan))

    if require_both or mode == "release":
        if "matrix4" not in kinds_present:
            errors.append("require-both: missing tuning suite (kind='matrix4')")
        if "transports8" not in kinds_present:
            errors.append("require-both: missing regression suite (kind='transports8')")

    # 5. Pooled sample-size validation per (kind, profile, loss, transport, cell)
    pooled_counts = defaultdict(lambda: [0, 0])
    for rk, r in by_key.items():
        sk = (rk[0], rk[1], rk[2], rk[3], rk[6])
        pooled_counts[sk][0] += len(r.get("seek256_ttfb_ms") or [])
        pooled_counts[sk][1] += len(r.get("seek1m_ttfb_ms") or [])

    for sk, (n256, n1m) in sorted(pooled_counts.items()):
        kind = sk[0]
        if kind != "transports8" and not regression_only:
            if n256 < min_seeks:
                errors.append(f"slice {sk}: pooled seek256 count {n256} < {min_seeks}")
            if n1m < min_seeks:
                errors.append(f"slice {sk}: pooled seek1m count {n1m} < {min_seeks}")

    return errors


def total_row_errs(r):
    return (
        r.get("dl_rpc_open_errs", 0)
        + r.get("dl_rpc_errs", 0)
        + r.get("seek256_open_errs", 0)
        + r.get("seek256_read_errs", 0)
        + r.get("seek1m_open_errs", 0)
        + r.get("seek1m_read_errs", 0)
        + r.get("sim4_errs", 0)
        + r.get("ul_startup_errs", 0)
        + r.get("ul_startup_timeout_errs", 0)
        + r.get("ul_rpc_open_errs", 0)
        + r.get("ul_rpc_errs", 0)
        + r.get("img36_errs", 0)
    )


def aggregate(records):
    groups = defaultdict(list)
    for r in records:
        key = (str(r.get("kind", "matrix4")), r["profile"], round(float(r["loss_pct"]), 4), r["transport"], r["cell"])
        groups[key].append(r)

    agg = {}
    for key, rs in groups.items():
        rs_sorted = sorted(rs, key=lambda x: (int(x.get("rep", 0)), int(x.get("seed", 0))))
        s256_t = [x for r in rs_sorted for x in (r.get("seek256_ttfb_ms") or [])]
        s256_d = [x for r in rs_sorted for x in (r.get("seek256_done_ms") or [])]
        s1m_t = [x for r in rs_sorted for x in (r.get("seek1m_ttfb_ms") or [])]
        s1m_d = [x for r in rs_sorted for x in (r.get("seek1m_done_ms") or [])]
        sim4_t = [x for r in rs_sorted for x in (r.get("sim4_ttfb_ms") or [])]
        dl_rpc = [x for r in rs_sorted for x in (r.get("dl_rpc_ms") or [])]
        ul_rpc = [x for r in rs_sorted for x in (r.get("ul_rpc_ms") or [])]
        ul_st = [x for r in rs_sorted for x in (r.get("ul_startup_ms") or [])]

        agg[key] = {
            "runs": len(rs_sorted),
            "rows_by_pair": {(int(r.get("rep", 0)), int(r.get("seed", 0))): r for r in rs_sorted},
            "lowat_cfg": rs_sorted[0].get("lowat_configured_bytes", 0),
            "lowat_eff": rs_sorted[0].get("lowat_effective_bytes", -1),
            "lowat_err": sum(r.get("lowat_set_errors", 0) for r in rs_sorted),
            "dl_mbps": mean([r["dl_mbps"] for r in rs_sorted]),
            "ul_mbps": mean([r["ul_mbps"] for r in rs_sorted]),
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
            "img10": int(round(mean([r["img36_10th_ms"] for r in rs_sorted]))),
            "img36": int(round(mean([r["img36_36th_ms"] for r in rs_sorted]))),
            "cpu_total_ms": int(round(mean([r["client_cpu_ms"] + r["server_cpu_ms"] for r in rs_sorted]))),
            "heap_mb": mean([r["client_heap_mb"] for r in rs_sorted]),
            "srv_mem_mb": mean([r["server_mem_mb"] for r in rs_sorted]),
            "total_errs": sum(total_row_errs(r) for r in rs_sorted),
        }
    return agg


def eval_gate(base, cand, require_seek_gain=True, min_seeks=200):
    reasons = []

    # 0. Paired (rep, seed) consistency & matched-run retention before aggregation
    base_pairs = base["rows_by_pair"]
    cand_pairs = cand["rows_by_pair"]
    if set(base_pairs.keys()) != set(cand_pairs.keys()):
        reasons.append(f"pair_mismatch({sorted(base_pairs.keys())}!={sorted(cand_pairs.keys())})")
    else:
        dl_pair_ratios = []
        ul_pair_ratios = []
        for pk in sorted(base_pairs.keys()):
            br = base_pairs[pk]
            cr = cand_pairs[pk]
            if not is_pos_finite(br.get("dl_mbps")) or not is_pos_finite(cr.get("dl_mbps")):
                reasons.append(f"pair{pk}_invalid_dl")
            else:
                dl_pair_ratios.append(cr["dl_mbps"] / br["dl_mbps"] * 100.0)
            if not is_pos_finite(br.get("ul_mbps")) or not is_pos_finite(cr.get("ul_mbps")):
                reasons.append(f"pair{pk}_invalid_ul")
            else:
                ul_pair_ratios.append(cr["ul_mbps"] / br["ul_mbps"] * 100.0)
            if total_row_errs(cr) > total_row_errs(br):
                reasons.append(f"pair{pk}_errs={total_row_errs(cr)}>{total_row_errs(br)}")
        dl_ret = mean(dl_pair_ratios) if dl_pair_ratios else 0.0
        ul_ret = mean(ul_pair_ratios) if ul_pair_ratios else 0.0

    # 1. Seek p95 TTFB improvement >= 20% (both 256 KiB and 1 MiB) + completion non-regression
    if base["s256_p95"] <= 0 or base["s1m_p95"] <= 0:
        reasons.append("nonpositive_baseline_seek_p95")
        s256_imp = 0.0
        s1m_imp = 0.0
    else:
        s256_imp = (base["s256_p95"] - cand["s256_p95"]) / base["s256_p95"] * 100.0
        s1m_imp = (base["s1m_p95"] - cand["s1m_p95"]) / base["s1m_p95"] * 100.0

    if require_seek_gain:
        if cand["s256_n"] < min_seeks or base["s256_n"] < min_seeks:
            reasons.append(f"s256_n<{min_seeks}({base['s256_n']}/{cand['s256_n']})")
        if cand["s1m_n"] < min_seeks or base["s1m_n"] < min_seeks:
            reasons.append(f"s1m_n<{min_seeks}({base['s1m_n']}/{cand['s1m_n']})")
        if s256_imp < 20.0:
            reasons.append(f"s256_imp={s256_imp:+.1f}%<20%")
        if s1m_imp < 20.0:
            reasons.append(f"s1m_imp={s1m_imp:+.1f}%<20%")

    # Gate on completion p95 as well (must not regress > max(+10%, +25ms))
    s256_done_lim = max(base["s256_done95"] * 1.10, base["s256_done95"] + 25)
    if cand["s256_done95"] > s256_done_lim:
        reasons.append(f"s256_done95={cand['s256_done95']}ms>{s256_done_lim:.0f}ms")
    s1m_done_lim = max(base["s1m_done95"] * 1.10, base["s1m_done95"] + 25)
    if cand["s1m_done95"] > s1m_done_lim:
        reasons.append(f"s1m_done95={cand['s1m_done95']}ms>{s1m_done_lim:.0f}ms")

    # 2. Goodput retention >= 95% (matched-pair mean AND pooled mean must both satisfy >= 95%)
    pooled_dl_ret = (cand["dl_mbps"] / base["dl_mbps"] * 100.0) if is_pos_finite(base["dl_mbps"]) else 0.0
    pooled_ul_ret = (cand["ul_mbps"] / base["ul_mbps"] * 100.0) if is_pos_finite(base["ul_mbps"]) else 0.0
    if not (set(base_pairs.keys()) == set(cand_pairs.keys())):
        dl_ret, ul_ret = pooled_dl_ret, pooled_ul_ret
    eff_dl_ret = min(dl_ret, pooled_dl_ret)
    eff_ul_ret = min(ul_ret, pooled_ul_ret)
    if eff_dl_ret < 95.0:
        reasons.append(f"DL_ret={eff_dl_ret:.1f}%<95%")
    if eff_ul_ret < 95.0:
        reasons.append(f"UL_ret={eff_ul_ret:.1f}%<95%")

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

    return (len(reasons) == 0), s256_imp, s1m_imp, eff_dl_ret, eff_ul_ret, reasons


def analyze_files(
    paths,
    manifest_path=None,
    regression_only=False,
    require_both=False,
    min_seeks=200,
    mode="release",
    release_plan=None,
):
    manifest = None
    if manifest_path:
        try:
            with open(manifest_path) as mf:
                manifest = json.load(mf)
        except (OSError, json.JSONDecodeError) as e:
            return 2, f"INCOMPLETE\n- manifest {manifest_path}: {e}\n"
        if manifest.get("require_both"):
            require_both = True

    records = []
    for p in paths:
        try:
            with open(p) as f:
                for lineno, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError as e:
                        return 2, f"INCOMPLETE\n- {p}:{lineno}: invalid JSON ({e})\n"
        except OSError as e:
            return 2, f"INCOMPLETE\n- {p}: {e}\n"

    val_errors = validate_records(
        records,
        manifest=manifest,
        min_seeks=min_seeks,
        require_both=require_both,
        regression_only=regression_only,
        mode=mode,
        release_plan=release_plan,
    )
    if val_errors:
        lines = ["INCOMPLETE", "Validation failed; refusing to evaluate promotion gate:"]
        for e in val_errors:
            lines.append(f"- {e}")
        return 2, "\n".join(lines) + "\n"

    agg = aggregate(records)
    slices = sorted({(k[0], k[1], k[2], k[3]) for k in agg.keys()})
    out = [
        "| Kind | Profile | Loss | Transport | Cell | n256/n1M | S256 p50/p95 (Δ%) | S256 done95 | S1M p50/p95 (Δ%) | S1M done95 | Sim4 p95 | DL Mbps (ret%) | UL Mbps (ret%) | UL start p95 | DL/UL RPC p95 | 36img 10th/36th | CPU ms | Heap/Srv MB | Errs | Gate |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]

    # Track per-suite pass counts separately so promotion requires BOTH suites when require_both=True.
    suite_pass = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for kind, prof, loss, tr in slices:
        base = agg.get((kind, prof, loss, tr, "C0_BASE"))
        is_reg = regression_only or kind == "transports8"
        cells = ["C0_BASE", "C1_LOWAT"] if is_reg else ["C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"]
        for c in cells:
            m = agg.get((kind, prof, loss, tr, c))
            if not m:
                continue
            if c == "C0_BASE":
                gate = "BASELINE"
                s256_s = f"{m['s256_p50']}/{m['s256_p95']}"
                s1m_s = f"{m['s1m_p50']}/{m['s1m_p95']}"
                dl_s = f"{m['dl_mbps']:.2f}"
                ul_s = f"{m['ul_mbps']:.2f}"
            else:
                ok, s256_i, s1m_i, dl_r, ul_r, reasons = eval_gate(
                    base, m, require_seek_gain=not is_reg, min_seeks=min_seeks
                )
                suite_pass[kind][c][1] += 1
                if ok:
                    suite_pass[kind][c][0] += 1
                    gate = "PASS"
                else:
                    gate = "FAIL: " + ", ".join(reasons)
                s256_s = f"{m['s256_p50']}/{m['s256_p95']} ({s256_i:+.1f}%)"
                s1m_s = f"{m['s1m_p50']}/{m['s1m_p95']} ({s1m_i:+.1f}%)"
                dl_s = f"{m['dl_mbps']:.2f} ({dl_r:.1f}%)"
                ul_s = f"{m['ul_mbps']:.2f} ({ul_r:.1f}%)"
            out.append(
                f"| {kind} | {prof} | {loss:.1f}% | {tr} | {c} | {m['s256_n']}/{m['s1m_n']} | {s256_s} | {m['s256_done95']}ms | {s1m_s} | {m['s1m_done95']}ms | {m['sim4_p95']}ms | {dl_s} | {ul_s} | {m['ul_start_p95']}ms | {m['dl_rpc_p95']}/{m['ul_rpc_p95']}ms | {m['img10']}/{m['img36']}ms | {m['cpu_total_ms']} | {m['heap_mb']:.1f}/{m['srv_mem_mb']:.1f} | {m['total_errs']} | {gate} |"
            )

    mode_hdr = "Release Promotion Gate" if mode == "release" else "Exploratory Subset Summary (NOT ELIGIBLE FOR PROMOTION)"
    out.append(f"\n### Cell Gate Summary ({mode_hdr})")
    all_candidates = ["C1_LOWAT"] if regression_only else ["C1_LOWAT", "C2_IW10", "C3_BOTH"]
    for c in all_candidates:
        m4_p, m4_tot = suite_pass["matrix4"][c]
        t8_p, t8_tot = suite_pass["transports8"][c]
        # For C2_IW10/C3_BOTH, transports8 checks listener LOWAT via C1_LOWAT; require C1_LOWAT regression suite for LOWAT cells
        if regression_only:
            ok = t8_tot > 0 and t8_p == t8_tot
            detail = f"transports8={t8_p}/{t8_tot}"
        elif require_both or mode == "release":
            reg_ok = (t8_tot > 0 and t8_p == t8_tot) if c == "C1_LOWAT" else (
                suite_pass["transports8"]["C1_LOWAT"][1] > 0
                and suite_pass["transports8"]["C1_LOWAT"][0] == suite_pass["transports8"]["C1_LOWAT"][1]
                if c == "C3_BOTH"
                else True
            )
            ok = (m4_tot > 0 and m4_p == m4_tot) and reg_ok
            detail = f"matrix4={m4_p}/{m4_tot}, transports8_lowat={suite_pass['transports8']['C1_LOWAT'][0]}/{suite_pass['transports8']['C1_LOWAT'][1]}"
        else:
            ok = m4_tot > 0 and m4_p == m4_tot
            detail = f"matrix4={m4_p}/{m4_tot}"
        if mode == "exploratory":
            verdict = "EXPLORATORY (SUBSET PASSED — NOT PROMOTABLE)" if ok else "EXPLORATORY (REJECTED)"
        else:
            verdict = "PROMOTABLE (ALL PROFILES PASS)" if ok else "REJECTED (HOLD DEFAULT OFF)"
        out.append(f"- `{c}`: {detail} -> **{verdict}**")

    return 0, "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Strict fail-closed analyzer for tools/seekbench JSONL outputs")
    ap.add_argument("files", nargs="+", help="One or more raw JSONL result files")
    ap.add_argument("--manifest", help="Expected run manifest JSON file (required in release mode)")
    ap.add_argument(
        "--mode",
        choices=("release", "exploratory"),
        default="release",
        help="release (default, requires full build-pinned plan) or exploratory (subset only, never prints PROMOTABLE)",
    )
    ap.add_argument("--regression-only", action="store_true", help="Evaluate regression suite only (exploratory mode)")
    ap.add_argument("--require-both", action="store_true", help="Require both matrix4 and transports8 suites to pass")
    ap.add_argument("--min-seeks", type=int, default=200, help="Minimum pooled completed seeks per size for tuning mode")
    args = ap.parse_args()

    code, text = analyze_files(
        args.files,
        manifest_path=args.manifest,
        regression_only=args.regression_only,
        require_both=args.require_both,
        min_seeks=args.min_seeks,
        mode=args.mode,
    )
    sys.stdout.write(text)
    sys.exit(code)


if __name__ == "__main__":
    main()
