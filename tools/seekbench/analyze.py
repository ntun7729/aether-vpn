#!/usr/bin/env python3
"""
Strict fail-closed analyzer for tools/seekbench JSONL outputs.

Validates an optional expected-run manifest, matched (build, profile, loss, transport, rep, seed)
pairs, exact cell-to-treatment invariants (lowat_kb, iw10, kernel effective bytes, server_stats_ok),
positive finite throughput, non-negative finite resource/error counters, pinned upload startup
attempt counts, populated RPC & Sim4 & seek completion arrays, negotiated protocol / packet-counter
assertions, and both TTFB and completion/resource gates across both suites.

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
        "profile_specs": {
            "100m_60ms": {"rate_mbps": 100, "rtt_ms": 60},
            "16m_40ms": {"rate_mbps": 16, "rtt_ms": 40},
        },
        "losses": (0.0, 0.5, 1.0, 2.0),
        "transports": ("spectra", "quanta"),
        "transport_carriers": {
            "spectra": 1,
            "quanta": 1,
        },
        "cells": ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"),
        "cell_lowat_kb": {
            "C0_BASE": 0,
            "C1_LOWAT": 128,
            "C2_IW10": 0,
            "C3_BOTH": 128,
        },
        "rep_seeds": {1: 424242, 2: 848484},
        "rep_order": {
            1: ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"),
            2: ("C3_BOTH", "C2_IW10", "C1_LOWAT", "C0_BASE"),
        },
        "min_reps": 2,
        "expected_ul_startup_attempts": 5,
        "min_sim4": 10,
        "min_dl_rpcs": 5,
        "min_ul_rpcs": 5,
    },
    "transports8": {
        "profiles": ("16m_40ms",),
        "profile_specs": {
            "16m_40ms": {"rate_mbps": 16, "rtt_ms": 40},
        },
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
        "transport_carriers": {
            "spectra": 1,
            "spectra_split": 1,
            "quanta": 1,
            "spectra_h3": 1,
            "h3_native": 1,
            "strata": 4,
            "phantom": 3,
            "vortex": 2,
            "helix": 2,
            "ws": 4,
            "h3_fallback": 2,
        },
        "cells": ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"),
        "cell_lowat_kb": {
            "C0_BASE": 0,
            "C1_LOWAT": 128,
            "C2_IW10": 0,
            "C3_BOTH": 128,
        },
        "rep_seeds": {1: 424242, 2: 848484},
        "rep_order": {
            1: ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"),
            2: ("C3_BOTH", "C2_IW10", "C1_LOWAT", "C0_BASE"),
        },
        "min_reps": 2,
        "expected_ul_startup_attempts": 5,
        "min_sim4": 4,
        "min_dl_rpcs": 5,
        "min_ul_rpcs": 5,
    },
}

# Exact expected treatment configuration per cell (never trust swapped or disabled treatments!).
CELL_TREATMENTS = {
    "C0_BASE": {"lowat": False, "iw10": False},
    "C1_LOWAT": {"lowat": True, "iw10": False},
    "C2_IW10": {"lowat": False, "iw10": True},
    "C3_BOTH": {"lowat": True, "iw10": True},
}

ERR_FIELDS = (
    "dl_rpc_open_errs",
    "dl_rpc_errs",
    "seek256_open_errs",
    "seek256_read_errs",
    "seek1m_open_errs",
    "seek1m_read_errs",
    "sim4_errs",
    "ul_startup_errs",
    "ul_startup_timeout_errs",
    "ul_rpc_open_errs",
    "ul_rpc_errs",
    "img36_errs",
)

H3_TRANSPORTS = frozenset({"h3_native", "spectra_h3", "quanta_h3"})
KNOWN_TRANSPORT_TOKENS = ("spectra", "quanta", "strata", "phantom", "vortex", "helix", "ws", "h3")


def _reject_nonfinite_json(constant):
    raise ValueError(f"non-finite JSON constant not allowed: {constant}")


def is_strict_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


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


def _protocol_matches_transport(transport, negotiated_proto):
    tr = str(transport or "").strip().lower()
    gp = str(negotiated_proto or "").strip()
    if not gp:
        return False
    if tr in H3_TRANSPORTS:
        return gp == "HTTP/3.0"
    gpl = gp.lower()
    # Allow generic HTTP/2.0 wire label in fixtures/H2 transports, but reject explicit fallback to a different transport!
    if gpl == "http/2.0":
        return True
    expected_family = "spectra" if tr in ("spectra", "spectra_split") else ("h3" if tr == "h3_fallback" else tr)
    for tok in KNOWN_TRANSPORT_TOKENS:
        if tok == expected_family:
            continue
        if gpl == tok or gpl.startswith(tok + "-") or gpl.startswith(tok + "_"):
            # h3_fallback legitimately negotiates ws/h2 fallback rather than native h3
            if tr == "h3_fallback" and tok in ("ws", "h2"):
                continue
            return False
    return True


def validate_release_plan(manifest, by_key, plan=None):
    """Validate that a single build-pinned manifest + matched records cover the full release plan."""
    plan = plan or RELEASE_PLAN
    errors = []
    if not isinstance(manifest, dict) or not manifest:
        errors.append("release mode requires a build-pinned --manifest covering both matrix4 and transports8 suites")
        return errors
    build_sha = str(manifest.get("build_sha", "")).strip()
    if not build_sha:
        errors.append("release mode manifest missing non-empty build_sha")
    if build_sha.endswith("-dirty"):
        errors.append(f"release mode refuses dirty build_sha={build_sha!r}")

    manifest_runs = manifest.get("runs")
    if not isinstance(manifest_runs, list):
        errors.append("release mode manifest missing valid runs list")
        return errors

    manifest_reps = defaultdict(set)
    for entry in manifest_runs:
        if not isinstance(entry, dict):
            errors.append("release mode manifest contains non-object run entry")
            continue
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
    plan = release_plan or RELEASE_PLAN
    if mode not in ("release", "exploratory"):
        return [f"invalid mode {mode!r} (expected 'release' or 'exploratory')"]
    if manifest is not None and not isinstance(manifest, dict):
        return [f"invalid manifest root type {type(manifest).__name__} (expected JSON object)"]
    if not records:
        return ["no records supplied"]

    # 1. Build SHA consistency check (if any row carries build_sha, all must match; manifest may pin one)
    manifest_build = str(manifest.get("build_sha", "")).strip() if manifest else ""
    seen_builds = {str(r.get("build_sha", "")).strip() for r in records if isinstance(r, dict) and str(r.get("build_sha", "")).strip()}
    if manifest_build:
        for i, r in enumerate(records):
            if not isinstance(r, dict):
                errors.append(f"row[{i}] is not a JSON object")
                continue
            b = str(r.get("build_sha", "")).strip()
            if b != manifest_build:
                errors.append(f"row[{i}] build_sha={b!r} != manifest build_sha={manifest_build!r}")
    elif len(seen_builds) > 1:
        errors.append(f"mixed build_sha values across rows: {sorted(seen_builds)}")

    # 2. Duplicate detection & per-row sanity checks
    by_key = {}
    expected_by_key = {}
    if manifest:
        runs = manifest.get("runs")
        if not isinstance(runs, list):
            errors.append("manifest missing valid runs list")
            runs = []
        for entry in runs:
            if not isinstance(entry, dict):
                errors.append("manifest contains non-object run entry")
                continue
            ek = row_key(entry)
            if ek in expected_by_key:
                errors.append(f"manifest contains duplicate key {ek}")
            expected_by_key[ek] = entry

    for idx, r in enumerate(records):
        if not isinstance(r, dict):
            errors.append(f"row[{idx}] is not a JSON object")
            continue
        try:
            rk = row_key(r)
        except (TypeError, ValueError) as e:
            errors.append(f"row[{idx}] invalid key fields: {e}")
            continue
        if rk in by_key:
            errors.append(f"duplicate row for key {rk}")
            continue
        by_key[rk] = r

        kind = rk[0]
        profile = rk[1]
        transport = rk[3]
        rep_num = rk[4]
        cell = rk[6]
        suite_spec = plan.get(kind, {})
        if r.get("setup_error"):
            errors.append(f"{rk}: setup_error={r['setup_error']!r}")

        # Release-mode pinned profile (rate_mbps, rtt_ms), requested carrier count, and execution order checks
        if mode == "release":
            prof_specs = suite_spec.get("profile_specs") or {}
            prof_spec = prof_specs.get(profile)
            if prof_spec is None:
                errors.append(f"{rk}: unknown profile {profile!r} for release suite {kind!r}")
            else:
                want_rate = int(prof_spec["rate_mbps"])
                want_rtt = int(prof_spec["rtt_ms"])
                got_rate = r.get("rate_mbps")
                got_rtt = r.get("rtt_ms")
                if not is_strict_int(got_rate) or got_rate != want_rate:
                    errors.append(f"{rk}: release mode requires rate_mbps={want_rate} for {profile!r} (got {got_rate!r})")
                if not is_strict_int(got_rtt) or got_rtt != want_rtt:
                    errors.append(f"{rk}: release mode requires rtt_ms={want_rtt} for {profile!r} (got {got_rtt!r})")

            tr_carriers = suite_spec.get("transport_carriers") or {}
            want_carriers = tr_carriers.get(transport)
            if want_carriers is None:
                errors.append(f"{rk}: unknown transport {transport!r} for release suite {kind!r}")
            else:
                got_carriers = r.get("carriers")
                if not is_strict_int(got_carriers) or got_carriers != int(want_carriers):
                    errors.append(
                        f"{rk}: release mode requires requested carriers={int(want_carriers)} for {kind}/{transport} (got {got_carriers!r})"
                    )

            rep_orders = suite_spec.get("rep_order") or {}
            planned_order = rep_orders.get(rep_num)
            got_oidx = r.get("order_idx")
            if planned_order is None:
                errors.append(f"{rk}: unexpected rep={rep_num} without planned execution order")
            elif not is_strict_int(got_oidx):
                errors.append(f"{rk}: missing/non-integer order_idx={got_oidx!r}")
            elif cell in planned_order:
                want_oidx = planned_order.index(cell)
                if got_oidx != want_oidx:
                    errors.append(
                        f"{rk}: order_idx={got_oidx} != planned {want_oidx} for {cell} in rep={rep_num}"
                    )
        else:
            if "rate_mbps" in r and (not is_strict_int(r.get("rate_mbps")) or r["rate_mbps"] <= 0):
                errors.append(f"{rk}: invalid rate_mbps={r.get('rate_mbps')!r}")
            if "rtt_ms" in r and (not is_strict_int(r.get("rtt_ms")) or r["rtt_ms"] < 0):
                errors.append(f"{rk}: invalid rtt_ms={r.get('rtt_ms')!r}")
            if "carriers" in r and (not is_strict_int(r.get("carriers")) or r["carriers"] <= 0):
                errors.append(f"{rk}: invalid carriers={r.get('carriers')!r}")
            if "order_idx" in r and (not is_strict_int(r.get("order_idx")) or r["order_idx"] < 0):
                errors.append(f"{rk}: invalid order_idx={r.get('order_idx')!r}")

        # Validate measured active_carriers separately if present (never conflate with requested carriers).
        if "active_carriers" in r:
            ac = r.get("active_carriers")
            if not is_strict_int(ac) or ac <= 0:
                errors.append(f"{rk}: invalid active_carriers={ac!r}")

        # Positive finite DL & UL goodput required (never treat 0 Mbps as 100% retention!)
        if not is_pos_finite(r.get("dl_mbps")):
            errors.append(f"{rk}: non-positive or non-finite dl_mbps={r.get('dl_mbps')!r}")
        if not is_pos_finite(r.get("ul_mbps")):
            errors.append(f"{rk}: non-positive or non-finite ul_mbps={r.get('ul_mbps')!r}")

        # Resource metrics validation (reject missing, bool, NaN/Inf, negative values)
        for cpu_field in ("client_cpu_ms", "server_cpu_ms"):
            if cpu_field not in r or not is_nonneg_finite(r.get(cpu_field)):
                errors.append(f"{rk}: missing/invalid {cpu_field}={r.get(cpu_field)!r}")
        for mem_field in ("client_heap_mb", "server_mem_mb"):
            if mem_field not in r or not is_pos_finite(r.get(mem_field)):
                errors.append(f"{rk}: missing/invalid {mem_field}={r.get(mem_field)!r}")

        # Error counter validation (reject bool, NaN/Inf, negative counters that cancel real errors!)
        for ef in ERR_FIELDS:
            if ef in r:
                ev = r.get(ef)
                if not is_strict_int(ev) or ev < 0:
                    errors.append(f"{rk}: invalid {ef}={ev!r} (must be non-negative integer)")

        # Server stats fetch status check (required True in release mode)
        if mode == "release":
            if r.get("server_stats_ok") is not True:
                errors.append(f"{rk}: release mode requires server_stats_ok=True (got {r.get('server_stats_ok')!r})")
        elif "server_stats_ok" in r and r.get("server_stats_ok") is not True:
            errors.append(f"{rk}: server_stats_ok={r.get('server_stats_ok')!r} != True")

        # Exact cell-to-treatment verification (LOWAT + IW10 — never allow swapped or disabled treatments!)
        lowat_errs = r.get("lowat_set_errors", 0)
        if not is_strict_int(lowat_errs) or lowat_errs != 0:
            errors.append(f"{rk}: lowat_set_errors={lowat_errs!r} != 0")

        treat = CELL_TREATMENTS.get(cell)
        if treat is None:
            errors.append(f"{rk}: unknown treatment cell {cell!r}")
        else:
            want_lowat = treat["lowat"]
            want_iw10 = treat["iw10"]
            lowat_kb = r.get("lowat_kb")
            if mode == "release":
                pinned_lowat_map = suite_spec.get("cell_lowat_kb") or {}
                expected_lowat_kb = int(pinned_lowat_map.get(cell, 128 if want_lowat else 0))
                # Always derive expected byte count independently from the release plan, never from the row!
                expected_cfg = expected_lowat_kb * 1024
                if not is_strict_int(lowat_kb) or lowat_kb != expected_lowat_kb:
                    errors.append(
                        f"{rk}: release mode requires lowat_kb={expected_lowat_kb} for {cell} in {kind} (got {lowat_kb!r})"
                    )
            else:
                if not is_strict_int(lowat_kb) or lowat_kb < 0:
                    errors.append(f"{rk}: missing/invalid lowat_kb={lowat_kb!r}")
                    expected_cfg = 128 * 1024 if want_lowat else 0
                else:
                    if want_lowat and lowat_kb <= 0:
                        errors.append(f"{rk}: LOWAT cell has disabled lowat_kb={lowat_kb} (must be > 0)")
                    elif not want_lowat and lowat_kb != 0:
                        errors.append(f"{rk}: non-LOWAT cell has lowat_kb={lowat_kb} != 0")
                    expected_cfg = lowat_kb * 1024

            cfg_b = r.get("lowat_configured_bytes", -999)
            eff_b = r.get("lowat_effective_bytes", -999)
            if not is_strict_int(cfg_b) or not is_strict_int(eff_b):
                errors.append(f"{rk}: non-integer LOWAT bytes configured={cfg_b!r} effective={eff_b!r}")
            elif want_lowat:
                if expected_cfg <= 0 or cfg_b != expected_cfg or eff_b != expected_cfg:
                    errors.append(
                        f"{rk}: LOWAT ineffective/mismatch configured={cfg_b} effective={eff_b} want={expected_cfg}"
                    )
            else:
                if cfg_b != 0:
                    errors.append(f"{rk}: baseline/non-LOWAT cell has lowat_configured_bytes={cfg_b} != 0")
                if eff_b not in (0, -1):
                    errors.append(f"{rk}: baseline/non-LOWAT cell has unexpected lowat_effective_bytes={eff_b}")

            iw10_val = r.get("iw10")
            if not isinstance(iw10_val, bool):
                errors.append(f"{rk}: missing/non-bool iw10={iw10_val!r}")
            elif iw10_val is not want_iw10:
                errors.append(f"{rk}: treatment mismatch iw10={iw10_val!r} != expected {want_iw10!r} for {cell}")

            if mode == "release" or "iw10_effective" in r:
                iw_eff = r.get("iw10_effective")
                if not isinstance(iw_eff, bool) or iw_eff is not want_iw10:
                    errors.append(f"{rk}: server iw10_effective={iw_eff!r} != expected {want_iw10!r} for {cell}")

        # Populated RPC distributions with finite nonnegative samples
        dl_rpc = r.get("dl_rpc_ms")
        ul_rpc = r.get("ul_rpc_ms")
        if not isinstance(dl_rpc, list):
            errors.append(f"{rk}: non-list dl_rpc_ms")
            dl_rpc = []
        elif len(dl_rpc) == 0:
            errors.append(f"{rk}: empty dl_rpc_ms")
        elif any(not is_nonneg_finite(v) for v in dl_rpc):
            errors.append(f"{rk}: non-finite or negative sample in dl_rpc_ms")
        if not isinstance(ul_rpc, list):
            errors.append(f"{rk}: non-list ul_rpc_ms")
            ul_rpc = []
        elif len(ul_rpc) == 0:
            errors.append(f"{rk}: empty ul_rpc_ms")
        elif any(not is_nonneg_finite(v) for v in ul_rpc):
            errors.append(f"{rk}: non-finite or negative sample in ul_rpc_ms")

        # Explicit upload startup evidence & pinned planned attempt count validation (Codex R16 #3)
        exp = expected_by_key.get(rk)
        planned_ul_attempts = None
        if exp is not None and exp.get("expected_ul_startup_attempts") is not None:
            planned_ul_attempts = exp.get("expected_ul_startup_attempts")
        elif suite_spec.get("expected_ul_startup_attempts") is not None:
            planned_ul_attempts = suite_spec["expected_ul_startup_attempts"]

        if "ul_startup_ms" not in r or not isinstance(r.get("ul_startup_ms"), list):
            errors.append(f"{rk}: missing or non-list ul_startup_ms")
        else:
            ul_start = r["ul_startup_ms"]
            ul_start_errs = r.get("ul_startup_errs", 0)
            ul_start_timeouts = r.get("ul_startup_timeout_errs", 0)
            ul_start_attempted = r.get("ul_startup_attempted")
            if not is_strict_int(ul_start_errs) or ul_start_errs < 0:
                ul_start_errs = 0
            if not is_strict_int(ul_start_timeouts) or ul_start_timeouts < 0:
                ul_start_timeouts = 0
            if any(not is_nonneg_finite(v) for v in ul_start):
                errors.append(f"{rk}: non-finite or negative sample in ul_startup_ms")
            total_accounted = len(ul_start) + ul_start_errs + ul_start_timeouts
            if mode == "release":
                if not is_strict_int(ul_start_attempted) or ul_start_attempted <= 0:
                    errors.append(f"{rk}: release mode requires positive integer ul_startup_attempted (got {ul_start_attempted!r})")
                else:
                    if planned_ul_attempts is not None and ul_start_attempted != int(planned_ul_attempts):
                        errors.append(
                            f"{rk}: ul_startup_attempted={ul_start_attempted} != planned {int(planned_ul_attempts)}"
                        )
                    if total_accounted != ul_start_attempted:
                        errors.append(
                            f"{rk}: ul_startup accounting mismatch ok={len(ul_start)} + errs={ul_start_errs} + timeouts={ul_start_timeouts} != attempted={ul_start_attempted}"
                        )
            elif ul_start_attempted is not None:
                if not is_strict_int(ul_start_attempted) or ul_start_attempted <= 0:
                    errors.append(f"{rk}: invalid ul_startup_attempted={ul_start_attempted!r}")
                elif total_accounted != ul_start_attempted:
                    errors.append(
                        f"{rk}: ul_startup accounting mismatch ok={len(ul_start)} + errs={ul_start_errs} + timeouts={ul_start_timeouts} != attempted={ul_start_attempted}"
                    )
            if len(ul_start) == 0:
                errors.append(f"{rk}: empty ul_startup_ms (no established upload startup measurements)")

        # Populated seek TTFB + completion arrays (1:1 lengths, finite nonnegative, completion >= first byte per sample!)
        def check_paired_timings(name, ttfb_arr, done_arr, required=True):
            if not isinstance(ttfb_arr, list) or not isinstance(done_arr, list):
                errors.append(f"{rk}: non-list {name} arrays")
                return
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

        s256_t = r.get("seek256_ttfb_ms") if isinstance(r.get("seek256_ttfb_ms"), list) else []
        s256_d = r.get("seek256_done_ms") if isinstance(r.get("seek256_done_ms"), list) else []
        s1m_t = r.get("seek1m_ttfb_ms") if isinstance(r.get("seek1m_ttfb_ms"), list) else []
        s1m_d = r.get("seek1m_done_ms") if isinstance(r.get("seek1m_done_ms"), list) else []
        sim4_t = r.get("sim4_ttfb_ms") if isinstance(r.get("sim4_ttfb_ms"), list) else []
        sim4_d = r.get("sim4_done_ms") if isinstance(r.get("sim4_done_ms"), list) else []
        check_paired_timings("seek256", r.get("seek256_ttfb_ms"), r.get("seek256_done_ms"), required=True)
        check_paired_timings("seek1m", r.get("seek1m_ttfb_ms"), r.get("seek1m_done_ms"), required=True)
        require_sim4 = mode == "release"
        if require_sim4 or len(sim4_t) > 0 or len(sim4_d) > 0:
            check_paired_timings("sim4", r.get("sim4_ttfb_ms"), r.get("sim4_done_ms"), required=require_sim4)
            if require_sim4:
                min_sim4 = int(suite_spec.get("min_sim4", 1))
                sim4_errs = r.get("sim4_errs", 0) if is_strict_int(r.get("sim4_errs", 0)) else 0
                if len(sim4_t) + sim4_errs < min_sim4:
                    errors.append(f"{rk}: sim4 count {len(sim4_t)} + errs {sim4_errs} < release min {min_sim4}")

        # 36-image metrics (36th must be >= 10th)
        img10 = r.get("img36_10th_ms")
        img36 = r.get("img36_36th_ms")
        if not is_pos_finite(img10) or not is_pos_finite(img36):
            errors.append(f"{rk}: missing/non-positive img36 timings")
        elif img36 < img10:
            errors.append(f"{rk}: impossible img36_36th_ms={img36} < img36_10th_ms={img10}")

        # Release-mode hard floors (cannot be weakened by manifest flags!)
        got_proto = str(r.get("negotiated_proto", "")).strip()
        if mode == "release":
            pkts = r.get("netem_packets_shaped", 0)
            if not is_strict_int(pkts) or pkts <= 0:
                errors.append(f"{rk}: release mode requires netem_packets_shaped > 0 (got {pkts!r})")
            if not _protocol_matches_transport(transport, got_proto):
                errors.append(f"{rk}: negotiated_proto={got_proto!r} incompatible with transport={transport!r}")
            if transport == "spectra_split":
                sp_h2 = r.get("split_opens_h2", 0)
                if not is_strict_int(sp_h2) or sp_h2 <= 0:
                    errors.append(f"{rk}: spectra_split requires split_opens_h2 > 0 (got {sp_h2!r})")
            min_dl_rpcs = int(suite_spec.get("min_dl_rpcs", 5))
            min_ul_rpcs = int(suite_spec.get("min_ul_rpcs", 5))
            if len(dl_rpc) < min_dl_rpcs:
                errors.append(f"{rk}: dl_rpc count {len(dl_rpc)} < release floor {min_dl_rpcs}")
            if len(ul_rpc) < min_ul_rpcs:
                errors.append(f"{rk}: ul_rpc count {len(ul_rpc)} < release floor {min_ul_rpcs}")

        # Manifest per-row expectations (negotiated protocol, packet counter, min per-row samples)
        if exp is not None:
            want_proto = str(exp.get("expected_proto", "")).strip()
            if want_proto and got_proto != want_proto:
                errors.append(f"{rk}: negotiated_proto={got_proto!r} != expected {want_proto!r}")
            if exp.get("require_shaped_packets"):
                pkts = r.get("netem_packets_shaped", 0)
                if not is_strict_int(pkts) or pkts <= 0:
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
            if got_proto != str(r.get("expected_proto")).strip():
                errors.append(
                    f"{rk}: negotiated_proto={got_proto!r} != expected {r.get('expected_proto')!r}"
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
        if regression_only or (kind == "transports8" and mode == "exploratory"):
            req_cells = ("C0_BASE", "C1_LOWAT")
        else:
            req_cells = tuple(plan.get(kind, {}).get("cells", ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH")))
        missing_cells = [c for c in req_cells if c not in cell_map]
        if missing_cells:
            errors.append(f"matched pair {pk} missing cells {missing_cells}")
        elif mode == "release":
            rep_num = pk[4]
            planned_order = (plan.get(kind, {}).get("rep_order") or {}).get(rep_num)
            if planned_order is not None:
                oidxs = [cell_map[c].get("order_idx") for c in req_cells]
                if any(not is_strict_int(oi) for oi in oidxs) or set(oidxs) != set(range(len(req_cells))):
                    errors.append(
                        f"matched pair {pk} invalid/duplicate order_idx set {oidxs} (want unique 0..{len(req_cells) - 1})"
                    )
                else:
                    actual_order = tuple(c for _, c in sorted((cell_map[c]["order_idx"], c) for c in req_cells))
                    if actual_order != tuple(planned_order):
                        errors.append(
                            f"matched pair {pk} execution order {actual_order} != planned {tuple(planned_order)}"
                        )

    if mode == "release":
        if regression_only:
            errors.append("release mode cannot run with --regression-only; both matrix4 and transports8 suites are required")
        else:
            errors.extend(validate_release_plan(manifest, by_key, plan=plan))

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
    return sum(r.get(f, 0) for f in ERR_FIELDS)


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
        sim4_d = [x for r in rs_sorted for x in (r.get("sim4_done_ms") or [])]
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
            "sim4_n": len(sim4_t),
            "sim4_p95": pct(sim4_t, 95),
            "sim4_done95": pct(sim4_d, 95),
            "img10": int(round(mean([r["img36_10th_ms"] for r in rs_sorted]))),
            "img36": int(round(mean([r["img36_36th_ms"] for r in rs_sorted]))),
            "cpu_total_ms": int(round(mean([r["client_cpu_ms"] + r["server_cpu_ms"] for r in rs_sorted]))),
            "heap_mb": mean([r["client_heap_mb"] for r in rs_sorted]),
            "srv_mem_mb": mean([r["server_mem_mb"] for r in rs_sorted]),
            "total_errs": sum(total_row_errs(r) for r in rs_sorted),
        }
    return agg


def eval_gate(base, cand, require_seek_gain=True, min_seeks=200, require_zero_errs=True):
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

    # 1. Seek p95 TTFB: >= 20% gain on tuning suite, non-regression (<= max(+10%, +15ms)) on regression suite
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
    else:
        s256_reg_lim = max(base["s256_p95"] * 1.10, base["s256_p95"] + 15)
        if cand["s256_p95"] > s256_reg_lim:
            reasons.append(f"s256_p95={cand['s256_p95']}ms>{s256_reg_lim:.0f}ms")
        s1m_reg_lim = max(base["s1m_p95"] * 1.10, base["s1m_p95"] + 15)
        if cand["s1m_p95"] > s1m_reg_lim:
            reasons.append(f"s1m_p95={cand['s1m_p95']}ms>{s1m_reg_lim:.0f}ms")

    # Gate on completion p95 as well (must not regress > max(+10%, +25ms))
    s256_done_lim = max(base["s256_done95"] * 1.10, base["s256_done95"] + 25)
    if cand["s256_done95"] > s256_done_lim:
        reasons.append(f"s256_done95={cand['s256_done95']}ms>{s256_done_lim:.0f}ms")
    s1m_done_lim = max(base["s1m_done95"] * 1.10, base["s1m_done95"] + 25)
    if cand["s1m_done95"] > s1m_done_lim:
        reasons.append(f"s1m_done95={cand['s1m_done95']}ms>{s1m_done_lim:.0f}ms")

    # Gate simultaneous 4-connection cancel+seek (Sim4) TTFB and completion non-regression
    if base["sim4_n"] > 0 or cand["sim4_n"] > 0:
        if base["sim4_n"] == 0 or cand["sim4_n"] == 0:
            reasons.append(f"sim4_missing({base['sim4_n']}/{cand['sim4_n']})")
        else:
            sim4_ttfb_lim = max(base["sim4_p95"] * 1.15, base["sim4_p95"] + 25)
            if cand["sim4_p95"] > sim4_ttfb_lim:
                reasons.append(f"sim4_p95={cand['sim4_p95']}ms>{sim4_ttfb_lim:.0f}ms")
            sim4_done_lim = max(base["sim4_done95"] * 1.15, base["sim4_done95"] + 25)
            if cand["sim4_done95"] > sim4_done_lim:
                reasons.append(f"sim4_done95={cand['sim4_done95']}ms>{sim4_done_lim:.0f}ms")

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

    # 6. CPU <= +10% (+50ms noise floor), Client Heap <= max(+15%, +4MB), Server Mem <= max(+25%, +20MB)
    cpu_lim = max(base["cpu_total_ms"] * 1.10, base["cpu_total_ms"] + 50)
    if cand["cpu_total_ms"] > cpu_lim:
        reasons.append(f"CPU={cand['cpu_total_ms']}ms>{cpu_lim:.0f}ms")
    heap_lim = max(base["heap_mb"] * 1.15, base["heap_mb"] + 4.0)
    if cand["heap_mb"] > heap_lim:
        reasons.append(f"Heap={cand['heap_mb']:.1f}MB>{heap_lim:.1f}MB")
    srv_mem_lim = max(base["srv_mem_mb"] * 1.25, base["srv_mem_mb"] + 20.0)
    if cand["srv_mem_mb"] > srv_mem_lim:
        reasons.append(f"SrvMem={cand['srv_mem_mb']:.1f}MB>{srv_mem_lim:.1f}MB")

    # 7. Reliability: zero added failures (and zero candidate failures in release mode!)
    if cand["total_errs"] > base["total_errs"]:
        reasons.append(f"errs={cand['total_errs']}>{base['total_errs']}")
    elif require_zero_errs and cand["total_errs"] > 0:
        reasons.append(f"cand_errs={cand['total_errs']}>0")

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
                manifest = json.load(mf, parse_constant=_reject_nonfinite_json)
        except (OSError, json.JSONDecodeError, ValueError) as e:
            return 2, f"INCOMPLETE\n- manifest {manifest_path}: {e}\n"
        if not isinstance(manifest, dict):
            return 2, f"INCOMPLETE\n- manifest {manifest_path}: root must be a JSON object\n"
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
                        records.append(json.loads(line, parse_constant=_reject_nonfinite_json))
                    except (json.JSONDecodeError, ValueError) as e:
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
        "| Kind | Profile | Loss | Transport | Cell | n256/n1M | S256 p50/p95 (Δ%) | S256 done95 | S1M p50/p95 (Δ%) | S1M done95 | Sim4 p95/done95 | DL Mbps (ret%) | UL Mbps (ret%) | UL start p95 | DL/UL RPC p95 | 36img 10th/36th | CPU ms | Heap/Srv MB | Errs | Gate |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]

    # Track per-suite pass counts separately so promotion requires BOTH suites per candidate!
    suite_pass = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for kind, prof, loss, tr in slices:
        base = agg.get((kind, prof, loss, tr, "C0_BASE"))
        is_reg = regression_only or kind == "transports8"
        cells = ["C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"]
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
                    base,
                    m,
                    require_seek_gain=not is_reg,
                    min_seeks=min_seeks,
                    require_zero_errs=(mode == "release"),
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
                f"| {kind} | {prof} | {loss:.1f}% | {tr} | {c} | {m['s256_n']}/{m['s1m_n']} | {s256_s} | {m['s256_done95']}ms | {s1m_s} | {m['s1m_done95']}ms | {m['sim4_p95']}/{m['sim4_done95']}ms | {dl_s} | {ul_s} | {m['ul_start_p95']}ms | {m['dl_rpc_p95']}/{m['ul_rpc_p95']}ms | {m['img10']}/{m['img36']}ms | {m['cpu_total_ms']} | {m['heap_mb']:.1f}/{m['srv_mem_mb']:.1f} | {m['total_errs']} | {gate} |"
            )

    mode_hdr = "Release Promotion Gate" if mode == "release" else "Exploratory Subset Summary (NOT ELIGIBLE FOR PROMOTION)"
    out.append(f"\n### Cell Gate Summary ({mode_hdr})")
    all_candidates = ["C1_LOWAT"] if regression_only else ["C1_LOWAT", "C2_IW10", "C3_BOTH"]
    for c in all_candidates:
        m4_p, m4_tot = suite_pass["matrix4"][c]
        t8_p, t8_tot = suite_pass["transports8"][c]
        if regression_only:
            ok = t8_tot > 0 and t8_p == t8_tot
            detail = f"transports8={t8_p}/{t8_tot}"
        elif require_both or mode == "release":
            # Every candidate (C1_LOWAT, C2_IW10, C3_BOTH) MUST pass its own transports8 regression suite!
            reg_ok = t8_tot > 0 and t8_p == t8_tot
            ok = (m4_tot > 0 and m4_p == m4_tot) and reg_ok
            detail = f"matrix4={m4_p}/{m4_tot}, transports8={t8_p}/{t8_tot}"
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
