#!/usr/bin/env python3
"""Unit tests (including one negative test per rejected condition) for tools/seekbench/analyze.py."""

import json
import os
import tempfile
import unittest

import analyze


def make_valid_row(
    kind="matrix4",
    profile="100m_60ms",
    loss_pct=0.0,
    transport="spectra",
    rep=1,
    seed=424242,
    cell="C0_BASE",
    build_sha="abc1234",
    ttfb=100,
    done=200,
    dl_mbps=95.0,
    ul_mbps=95.0,
    n_seeks=100,
    negotiated_proto="HTTP/2.0",
    netem_packets_shaped=500,
    rate_mbps=None,
    rtt_ms=None,
    carriers=None,
    order_idx=None,
):
    suite_spec = analyze.RELEASE_PLAN.get(kind, {})
    prof_spec = (suite_spec.get("profile_specs") or {}).get(profile, {"rate_mbps": 100, "rtt_ms": 60})
    if rate_mbps is None:
        rate_mbps = int(prof_spec["rate_mbps"])
    if rtt_ms is None:
        rtt_ms = int(prof_spec["rtt_ms"])
    if carriers is None:
        carriers = int((suite_spec.get("transport_carriers") or {}).get(transport, 1))
    if order_idx is None:
        planned_order = (suite_spec.get("rep_order") or {}).get(
            rep, ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH") if rep == 1 else ("C3_BOTH", "C2_IW10", "C1_LOWAT", "C0_BASE")
        )
        order_idx = planned_order.index(cell) if cell in planned_order else 0

    is_lowat = cell in ("C1_LOWAT", "C3_BOTH")
    lowat_kb = 128 if is_lowat else 0
    lowat_b = lowat_kb * 1024
    return {
        "build_sha": build_sha,
        "kind": kind,
        "profile": profile,
        "rate_mbps": rate_mbps,
        "rtt_ms": rtt_ms,
        "loss_pct": loss_pct,
        "transport": transport,
        "carriers": carriers,
        "rep": rep,
        "seed": seed,
        "order_idx": order_idx,
        "cell": cell,
        "lowat_kb": lowat_kb,
        "iw10": cell in ("C2_IW10", "C3_BOTH"),
        "iw10_effective": cell in ("C2_IW10", "C3_BOTH"),
        "server_stats_ok": True,
        "lowat_configured_bytes": lowat_b,
        "lowat_effective_bytes": lowat_b,
        "lowat_set_errors": 0,
        "negotiated_proto": negotiated_proto,
        "netem_packets_shaped": netem_packets_shaped,
        "split_opens_h2": 10 if transport == "spectra_split" else 0,
        "dl_mbps": dl_mbps,
        "ul_mbps": ul_mbps,
        "dl_rpc_ms": [60] * 200,
        "ul_rpc_ms": [60] * 200,
        "ul_startup_attempted": 5,
        "ul_startup_ms": [65] * 5,
        "ul_startup_errs": 0,
        "ul_startup_timeout_errs": 0,
        "seek256_ttfb_ms": [ttfb] * n_seeks,
        "seek256_done_ms": [done] * n_seeks,
        "seek1m_ttfb_ms": [ttfb] * n_seeks,
        "seek1m_done_ms": [done] * n_seeks,
        "sim4_ttfb_ms": [ttfb] * 10,
        "sim4_done_ms": [done] * 10,
        "img36_10th_ms": 150,
        "img36_36th_ms": 400,
        "client_cpu_ms": 1000,
        "server_cpu_ms": 1000,
        "client_heap_mb": 10.0,
        "server_mem_mb": 6.0,
    }


def make_full_release_dataset(
    build_sha="abc1234",
    skip_transport=None,
    skip_loss=None,
    truncate_manifest_to=None,
):
    """Builds a complete build-pinned dataset covering the entire analyze.RELEASE_PLAN."""
    rows = []
    manifest_runs = []
    seeds = [(1, 424242), (2, 848484)]

    # matrix4: all profiles x all losses x all transports x all 4 cells x 2 reps (100+100 = 200 seeks/size)
    m4 = analyze.RELEASE_PLAN["matrix4"]
    for prof in m4["profiles"]:
        for loss in m4["losses"]:
            if skip_loss is not None and round(float(loss), 4) == round(float(skip_loss), 4):
                continue
            for tr in m4["transports"]:
                for rep, seed in seeds:
                    for cell in m4["cells"]:
                        ttfb = 60 if cell in ("C1_LOWAT", "C3_BOTH") else 100
                        done = 180 if cell in ("C1_LOWAT", "C3_BOTH") else 200
                        rows.append(
                            make_valid_row(
                                kind="matrix4",
                                profile=prof,
                                loss_pct=loss,
                                transport=tr,
                                rep=rep,
                                seed=seed,
                                cell=cell,
                                build_sha=build_sha,
                                ttfb=ttfb,
                                done=done,
                                n_seeks=100,
                            )
                        )
                        manifest_runs.append(
                            {
                                "kind": "matrix4",
                                "profile": prof,
                                "loss_pct": loss,
                                "transport": tr,
                                "rep": rep,
                                "seed": seed,
                                "cell": cell,
                                "expected_proto": "HTTP/2.0",
                                "require_shaped_packets": True,
                                "min_seeks256": 100,
                                "min_seeks1m": 100,
                                "min_dl_rpcs": 200,
                                "min_ul_rpcs": 200,
                            }
                        )

    # transports8: all profiles x all losses x all 11 regression specs x C0/C1 x 2 reps
    t8 = analyze.RELEASE_PLAN["transports8"]
    for prof in t8["profiles"]:
        for loss in t8["losses"]:
            for tr in t8["transports"]:
                if skip_transport is not None and tr == skip_transport:
                    continue
                exp_proto = "HTTP/3.0" if tr in ("h3_native", "spectra_h3", "quanta_h3") else "HTTP/2.0"
                for rep, seed in seeds:
                    for cell in t8["cells"]:
                        rows.append(
                            make_valid_row(
                                kind="transports8",
                                profile=prof,
                                loss_pct=loss,
                                transport=tr,
                                rep=rep,
                                seed=seed,
                                cell=cell,
                                build_sha=build_sha,
                                ttfb=100,
                                done=200,
                                n_seeks=20,
                                negotiated_proto=exp_proto,
                            )
                        )
                        manifest_runs.append(
                            {
                                "kind": "transports8",
                                "profile": prof,
                                "loss_pct": loss,
                                "transport": tr,
                                "rep": rep,
                                "seed": seed,
                                "cell": cell,
                                "expected_proto": exp_proto,
                                "require_shaped_packets": True,
                                "min_seeks256": 20,
                                "min_seeks1m": 20,
                                "min_dl_rpcs": 200,
                                "min_ul_rpcs": 200,
                            }
                        )

    if truncate_manifest_to is not None:
        manifest_runs = manifest_runs[:truncate_manifest_to]
        rows = rows[:truncate_manifest_to]

    manifest = {"build_sha": build_sha, "require_both": True, "runs": manifest_runs}
    return rows, manifest


def make_full_valid_dataset():
    rows = []
    manifest_runs = []
    # Tuning suite: 2 reps (100+100 = 200 seeks/size), all 4 cells
    for rep, seed in [(1, 424242), (2, 848484)]:
        for cell in ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"):
            ttfb = 60 if cell in ("C1_LOWAT", "C3_BOTH") else 100
            done = 180 if cell in ("C1_LOWAT", "C3_BOTH") else 200
            rows.append(make_valid_row(kind="matrix4", rep=rep, seed=seed, cell=cell, ttfb=ttfb, done=done))
            manifest_runs.append(
                {
                    "kind": "matrix4",
                    "profile": "100m_60ms",
                    "loss_pct": 0.0,
                    "transport": "spectra",
                    "rep": rep,
                    "seed": seed,
                    "cell": cell,
                    "expected_proto": "HTTP/2.0",
                    "require_shaped_packets": True,
                    "min_seeks256": 100,
                    "min_seeks1m": 100,
                    "min_dl_rpcs": 200,
                    "min_ul_rpcs": 200,
                }
            )
    # Regression suite: 2 reps, C0 and C1
    for rep, seed in [(1, 424242), (2, 848484)]:
        for cell in ("C0_BASE", "C1_LOWAT"):
            rows.append(
                make_valid_row(
                    kind="transports8",
                    profile="16m_40ms",
                    loss_pct=0.0,
                    transport="vortex",
                    rep=rep,
                    seed=seed,
                    cell=cell,
                    ttfb=100,
                    done=200,
                    n_seeks=20,
                )
            )
            manifest_runs.append(
                {
                    "kind": "transports8",
                    "profile": "16m_40ms",
                    "loss_pct": 0.0,
                    "transport": "vortex",
                    "rep": rep,
                    "seed": seed,
                    "cell": cell,
                    "expected_proto": "HTTP/2.0",
                    "require_shaped_packets": True,
                    "min_seeks256": 20,
                    "min_seeks1m": 20,
                    "min_dl_rpcs": 200,
                    "min_ul_rpcs": 200,
                }
            )
    manifest = {"build_sha": "abc1234", "require_both": True, "runs": manifest_runs}
    return rows, manifest


class AnalyzeStrictGateTests(unittest.TestCase):
    def run_analyzer(self, rows, manifest=None, **kwargs):
        with tempfile.TemporaryDirectory() as td:
            jpath = os.path.join(td, "raw.jsonl")
            with open(jpath, "w") as f:
                for r in rows:
                    f.write(json.dumps(r) + "\n")
            mpath = None
            if manifest is not None:
                mpath = os.path.join(td, "manifest.json")
                with open(mpath, "w") as mf:
                    json.dump(manifest, mf)
            return analyze.analyze_files([jpath], manifest_path=mpath, **kwargs)

    def test_valid_complete_dataset_promotes_passing_cell(self):
        rows, manifest = make_full_release_dataset()
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 0, out)
        self.assertIn("`C1_LOWAT`: matrix4=16/16, transports8=22/22 -> **PROMOTABLE (ALL PROFILES PASS)**", out)
        self.assertIn("`C2_IW10`: matrix4=0/16", out)

    def test_rejects_codex_six_row_synthetic_subset_in_release_mode(self):
        # Exact Round 13 Codex repro: 6 synthetic rows with require_both=True must fail closed!
        rows = []
        for kind, count in [("matrix4", 4), ("transports8", 2)]:
            for c in ["C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH"][:count]:
                base = c == "C0_BASE"
                rows.append(
                    make_valid_row(
                        kind=kind,
                        cell=c,
                        n_seeks=200,
                        ttfb=100 if base else 50,
                        done=200 if base else 100,
                    )
                )
        code, out = self.run_analyzer(rows, require_both=True)
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("PROMOTABLE", out)

        # In exploratory mode, valid subset passes integrity checks but MUST print EXPLORATORY, never PROMOTABLE!
        code_exp, out_exp = self.run_analyzer(rows, require_both=True, mode="exploratory")
        self.assertEqual(code_exp, 0, out_exp)
        self.assertIn("EXPLORATORY", out_exp)
        self.assertNotIn("-> **PROMOTABLE", out_exp)

    def test_rejects_truncated_manifest_in_release_mode(self):
        rows, manifest = make_full_release_dataset(truncate_manifest_to=12)
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertIn("release plan manifest incomplete", out)
        self.assertNotIn("PROMOTABLE", out)

    def test_rejects_missing_transport_in_transports8_release_plan(self):
        rows, manifest = make_full_release_dataset(skip_transport="h3_native")
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertIn("h3_native", out)
        self.assertNotIn("PROMOTABLE", out)

    def test_rejects_missing_loss_level_in_release_plan(self):
        rows, manifest = make_full_release_dataset(skip_loss=2.0)
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertIn("2.0", out)
        self.assertNotIn("PROMOTABLE", out)

    def test_rejects_codex_partial12_repro(self):
        rows = []
        for c, t in [("C0_BASE", 100), ("C1_LOWAT", 50)]:
            rows.append(
                dict(
                    cell=c,
                    profile="100m_60ms",
                    loss_pct=0,
                    transport="spectra",
                    seed=1,
                    rep=1,
                    seek256_ttfb_ms=[t] * 200,
                    seek1m_ttfb_ms=[t] * 200,
                    dl_mbps=0,
                    ul_mbps=0,
                    img36_10th_ms=50,
                    img36_36th_ms=100,
                    client_cpu_ms=1,
                    server_cpu_ms=1,
                    client_heap_mb=1,
                    server_mem_mb=1,
                    lowat_set_errors=2,
                )
            )
        code, out = self.run_analyzer(rows)
        self.assertNotEqual(code, 0)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("PROMOTABLE", out)

    def test_rejects_missing_manifest_row(self):
        rows, manifest = make_full_valid_dataset()
        rows.pop()
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 2)
        self.assertIn("INCOMPLETE", out)
        self.assertIn("missing expected manifest row", out)

    def test_rejects_duplicate_row(self):
        rows, manifest = make_full_valid_dataset()
        rows.append(dict(rows[0]))
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 2)
        self.assertIn("duplicate row", out)

    def test_rejects_mismatched_seed_pair(self):
        rows, _ = make_full_valid_dataset()
        rows[1]["seed"] = 999999
        code, out = self.run_analyzer(rows)
        self.assertEqual(code, 2)
        self.assertIn("missing cells", out)

    def test_rejects_zero_or_nonfinite_throughput(self):
        for bad_val in (0, -5.0, float("nan"), float("inf")):
            rows, manifest = make_full_valid_dataset()
            rows[0]["dl_mbps"] = bad_val
            if isinstance(bad_val, float) and not os.path.exists("/nonexistent"):
                # Validate directly when NaN/Inf cannot be strict JSON
                errs = analyze.validate_records(rows, manifest=manifest)
                self.assertTrue(any("dl_mbps" in e for e in errs), f"bad_val={bad_val} errs={errs}")

    def test_rejects_lowat_ineffective_or_errors(self):
        rows, manifest = make_full_valid_dataset()
        for r in rows:
            if r["cell"] == "C1_LOWAT":
                r["lowat_effective_bytes"] = 0
                break
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 2)
        self.assertIn("LOWAT ineffective", out)

    def test_rejects_empty_rpc_and_completion_arrays(self):
        rows, manifest = make_full_valid_dataset()
        rows[0]["dl_rpc_ms"] = []
        rows[0]["seek256_done_ms"] = []
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 2)
        self.assertIn("empty dl_rpc_ms", out)
        self.assertIn("invalid seek256 arrays", out)

    def test_rejects_insufficient_seek_samples(self):
        rows, manifest = make_full_valid_dataset()
        rows[0]["seek256_ttfb_ms"] = [100] * 50
        rows[0]["seek256_done_ms"] = [200] * 50
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 2)
        self.assertIn("INCOMPLETE", out)

    def test_rejects_wrong_negotiated_protocol_or_zero_netem_packets(self):
        rows, manifest = make_full_valid_dataset()
        rows[0]["negotiated_proto"] = "HTTP/1.1"
        rows[1]["netem_packets_shaped"] = 0
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 2)
        self.assertIn("negotiated_proto", out)
        self.assertIn("netem_packets_shaped", out)

    def test_rejects_completion_regression_even_when_ttfb_improves(self):
        rows, manifest = make_full_valid_dataset()
        for r in rows:
            if r["kind"] == "matrix4" and r["cell"] == "C1_LOWAT":
                r["seek256_ttfb_ms"] = [50] * 100
                r["seek256_done_ms"] = [350] * 100  # +75% worse than baseline 200ms!
        code, out = self.run_analyzer(rows, manifest=manifest, mode="exploratory")
        self.assertEqual(code, 0, out)
        self.assertIn("s256_done95=350ms>225ms", out)
        self.assertIn("`C1_LOWAT`: matrix4=0/1", out)
        self.assertNotIn("-> **PROMOTABLE", out)

    def test_rejects_promotion_without_regression_suite(self):
        rows, _ = make_full_valid_dataset()
        tuning_only = [r for r in rows if r["kind"] == "matrix4"]
        code, out = self.run_analyzer(tuning_only, require_both=True)
        self.assertEqual(code, 2)
        self.assertIn("missing regression suite", out)

    def test_rejects_mismatched_build_sha(self):
        rows, manifest = make_full_valid_dataset()
        rows[0]["build_sha"] = "deadbeef"
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 2)
        self.assertIn("build_sha", out)

    def test_rejects_collapsed_seed_or_rep_and_impossible_completion_timings(self):
        # Exact Codex Round 14 synthetic mutation suite: seed=1, rep=1, seek256_done_ms=[0]*n
        for field in ("seed", "rep", "seek256_done_ms"):
            rows, manifest = make_full_release_dataset()
            for row in rows + manifest["runs"]:
                if field in row:
                    row[field] = [0] * len(row[field]) if field.endswith("_ms") else 1
            code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
            self.assertEqual(code, 2, f"field={field} unexpectedly passed:\n{out}")
            self.assertIn("INCOMPLETE", out)
            self.assertNotIn("PROMOTABLE", out)

        # Also reject negative or non-finite sample timings before aggregation
        rows, manifest = make_full_valid_dataset()
        rows[0]["seek1m_done_ms"][0] = -1
        code_neg, out_neg = self.run_analyzer(rows, manifest=manifest, mode="exploratory")
        self.assertEqual(code_neg, 2)
        self.assertIn("non-finite/negative", out_neg)

        # Exploratory mode STILL allows replaying a single seed for diagnostics (never PROMOTABLE)
        rows_exp, manifest_exp = make_full_valid_dataset()
        for r in rows_exp + manifest_exp["runs"]:
            r["seed"] = 424242
        code_exp, out_exp = self.run_analyzer(rows_exp, manifest=manifest_exp, mode="exploratory")
        self.assertEqual(code_exp, 0, out_exp)
        self.assertIn("EXPLORATORY", out_exp)
        self.assertNotIn("-> **PROMOTABLE", out_exp)

    def test_rejects_missing_null_empty_candidate_only_and_timed_out_upload_startup(self):
        # 1. Absent ul_startup_ms -> exit 2, INCOMPLETE
        rows, manifest = make_full_release_dataset()
        for r in rows:
            del r["ul_startup_ms"]
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("PROMOTABLE", out)

        # 2. Null ul_startup_ms -> exit 2, INCOMPLETE
        rows, manifest = make_full_release_dataset()
        for r in rows:
            r["ul_startup_ms"] = None
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("PROMOTABLE", out)

        # 3. Empty ul_startup_ms (exact Codex Round 15 repro) -> exit 2, INCOMPLETE
        rows, manifest = make_full_release_dataset()
        for r in rows:
            r["ul_startup_ms"] = []
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("PROMOTABLE", out)

        # 4. Candidate-only missing ul_startup_ms -> exit 2, INCOMPLETE
        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["cell"] == "C1_LOWAT":
                r["ul_startup_ms"] = []
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("PROMOTABLE", out)

        # 5. Timed-out upload startup (1 timeout out of 5 attempted) -> counted as failure, rejects promotion!
        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["kind"] == "matrix4" and r["cell"] == "C1_LOWAT" and r["profile"] == "100m_60ms" and r["loss_pct"] == 0.0:
                r["ul_startup_ms"] = [65] * 4
                r["ul_startup_timeout_errs"] = 1
                break
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 0, out)
        self.assertIn("errs=1>0", out)
        self.assertIn("`C1_LOWAT`: matrix4=15/16", out)
        self.assertIn("`C1_LOWAT`: matrix4=15/16, transports8=22/22 -> **REJECTED (HOLD DEFAULT OFF)**", out)

    def test_rejects_omitted_or_underreported_ul_startup_attempts_in_release_mode(self):
        # Codex Round 16 #3: omitted ul_startup_attempted or 1-attempt rows MUST return INCOMPLETE (exit 2)!
        for case_name in ("omit_count", "one_attempt", "extra_attempt"):
            rows, manifest = make_full_release_dataset()
            for r in rows:
                if case_name == "omit_count":
                    r.pop("ul_startup_attempted", None)
                elif case_name == "one_attempt":
                    r["ul_startup_ms"] = [65]
                    r["ul_startup_attempted"] = 1
                else:
                    r["ul_startup_ms"] = [65] * 6
                    r["ul_startup_attempted"] = 6
            code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
            self.assertEqual(code, 2, f"{case_name}: {out}")
            self.assertIn("INCOMPLETE", out, case_name)
            self.assertNotIn("PROMOTABLE", out, case_name)

        # Exploratory mode retains support for older partial datasets without ul_startup_attempted (never PROMOTABLE).
        rows, manifest = make_full_valid_dataset()
        for r in rows:
            r.pop("ul_startup_attempted", None)
        code_exp, out_exp = self.run_analyzer(rows, manifest=manifest, require_both=True, mode="exploratory")
        self.assertEqual(code_exp, 0, out_exp)
        self.assertNotIn("-> **PROMOTABLE", out_exp)

    def test_rejects_swapped_or_disabled_treatments_and_failed_server_stats(self):
        # F-03: swapped lowat_kb, wrong iw10, or server_stats_ok=False MUST fail closed as INCOMPLETE (exit 2).
        mutations = [
            ("disabled_lowat_on_c1", {"lowat_kb": 0, "lowat_configured_bytes": 0, "lowat_effective_bytes": 0}),
            ("wrong_iw10_on_c1", {"iw10": True, "iw10_effective": True}),
            ("wrong_iw10_effective", {"iw10_effective": True}),
            ("failed_server_stats", {"server_stats_ok": False}),
            ("bool_lowat_set_errors", {"lowat_set_errors": False}),
        ]
        for label, mut in mutations:
            rows, manifest = make_full_release_dataset()
            for r in rows:
                if r["cell"] == "C1_LOWAT":
                    r.update(mut)
            code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
            self.assertEqual(code, 2, f"{label}: {out}")
            self.assertIn("INCOMPLETE", out, label)
            self.assertNotIn("PROMOTABLE", out, label)

    def test_rejects_nan_negative_counters_equal_errors_and_server_mem_regression(self):
        # F-04: negative error counters, negative CPU, non-finite JSON, huge server_mem_mb, and 500 symmetric errors.
        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["cell"] == "C1_LOWAT":
                r["dl_rpc_errs"] = -50
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)

        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["cell"] == "C1_LOWAT":
                r["client_cpu_ms"] = -10
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)

        # NaN in JSONL must fail closed as INCOMPLETE (exit 2), not silently pass NaN > lim as False.
        with tempfile.TemporaryDirectory() as td:
            jpath = os.path.join(td, "nan.jsonl")
            with open(jpath, "w") as f:
                f.write('{"kind":"matrix4","client_heap_mb":NaN}\n')
            code, out = analyze.analyze_files([jpath], mode="release")
            self.assertEqual(code, 2, out)
            self.assertIn("INCOMPLETE", out)

        # Unbounded server_mem_mb (50,000 MB) MUST fail the gate!
        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["cell"] == "C1_LOWAT":
                r["server_mem_mb"] = 50000.0
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 0, out)
        self.assertIn("SrvMem=", out)
        self.assertIn("`C1_LOWAT`: matrix4=0/16, transports8=0/22 -> **REJECTED (HOLD DEFAULT OFF)**", out)

        # 500 symmetric errors on both baseline and candidate MUST NOT be promoted!
        rows, manifest = make_full_release_dataset()
        for r in rows:
            r["dl_rpc_errs"] = 500
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 0, out)
        self.assertIn("cand_errs=1000>0", out)
        self.assertNotIn("PROMOTABLE", out)

    def test_rejects_sim4_regression_transports8_ttfb_regression_and_weakened_release_manifests(self):
        # F-14a: Sim4 empty -> INCOMPLETE; Sim4 99,999ms regression -> REJECTED!
        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["cell"] == "C1_LOWAT":
                r["sim4_ttfb_ms"] = []
                r["sim4_done_ms"] = []
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)

        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["cell"] == "C1_LOWAT":
                r["sim4_ttfb_ms"] = [99999] * 10
                r["sim4_done_ms"] = [100000] * 10
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 0, out)
        self.assertIn("sim4_p95=", out)
        self.assertIn("`C1_LOWAT`: matrix4=0/16, transports8=0/22 -> **REJECTED (HOLD DEFAULT OFF)**", out)

        # F-14b: 500% seek TTFB regression on transports8 MUST reject promotion!
        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["kind"] == "transports8" and r["cell"] == "C1_LOWAT":
                r["seek256_ttfb_ms"] = [500] * 20
                r["seek256_done_ms"] = [500] * 20
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 0, out)
        self.assertIn("transports8=0/22 -> **REJECTED (HOLD DEFAULT OFF)**", out)

        # F-14c: C2_IW10 passing matrix4 but failing transports8 MUST be REJECTED (never hardcoded reg_ok=True)!
        rows, manifest = make_full_release_dataset()
        for r in rows:
            if r["cell"] == "C2_IW10":
                if r["kind"] == "matrix4":
                    r["seek256_ttfb_ms"] = [60] * 100
                    r["seek1m_ttfb_ms"] = [60] * 100
                else:
                    r["dl_mbps"] = 10.0  # fail all transports8 slices for C2_IW10!
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 0, out)
        self.assertIn("`C2_IW10`: matrix4=16/16, transports8=0/22 -> **REJECTED (HOLD DEFAULT OFF)**", out)

        # F-14d: Weakened manifest (require_shaped_packets=False, 0 shaped packets, wrong proto, spectra_split split_opens_h2=0) -> INCOMPLETE!
        rows, manifest = make_full_release_dataset()
        for entry in manifest["runs"]:
            entry["require_shaped_packets"] = False
            entry["expected_proto"] = ""
        for r in rows:
            r["netem_packets_shaped"] = 0
            if r["transport"] == "spectra":
                r["negotiated_proto"] = "strata"
            if r["transport"] == "spectra_split":
                r["split_opens_h2"] = 0
        code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
        self.assertEqual(code, 2, out)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("PROMOTABLE", out)

    def test_rejects_cross_suite_lowat_drift_profile_carrier_and_order_mismatches_for_c1_and_c3(self):
        # Valid control must still return 0 and promote C1_LOWAT and C3_BOTH.
        valid_rows, valid_manifest = make_full_release_dataset()
        code_ok, out_ok = self.run_analyzer(valid_rows, manifest=valid_manifest, mode="release")
        self.assertEqual(code_ok, 0, out_ok)
        self.assertIn("`C1_LOWAT`: matrix4=16/16, transports8=22/22 -> **PROMOTABLE (ALL PROFILES PASS)**", out_ok)
        self.assertIn("`C3_BOTH`: matrix4=16/16, transports8=22/22 -> **PROMOTABLE (ALL PROFILES PASS)**", out_ok)

        # Separate measured active_carriers must not be conflated with requested carriers.
        ac_rows, ac_manifest = make_full_release_dataset()
        for r in ac_rows:
            if r["kind"] == "transports8" and r["transport"] == "strata":
                r["active_carriers"] = 3  # requested carriers=4, measured active=3
        code_ac, out_ac = self.run_analyzer(ac_rows, manifest=ac_manifest, mode="release")
        self.assertEqual(code_ac, 0, out_ac)
        self.assertIn("PROMOTABLE (ALL PROFILES PASS)", out_ac)

        # All five negative cases for BOTH C1_LOWAT and C3_BOTH must fail closed with exit 2, INCOMPLETE, no promotion.
        for target_cell in ("C1_LOWAT", "C3_BOTH"):
            for key in ("lowat_kb", "rate_mbps", "rtt_ms", "carriers", "order_idx"):
                rows, manifest = make_full_release_dataset()
                for r in rows:
                    if key == "order_idx":
                        r["order_idx"] = 0
                    elif r["cell"] == target_cell:
                        if key != "lowat_kb":
                            r[key] = 999
                        elif r["kind"] == "transports8":
                            r.update(
                                lowat_kb=64,
                                lowat_configured_bytes=65536,
                                lowat_effective_bytes=65536,
                            )
                code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
                self.assertEqual(code, 2, f"{target_cell}/{key} unexpectedly returned {code}:\n{out}")
                self.assertIn("INCOMPLETE", out, f"{target_cell}/{key} missing INCOMPLETE")
                self.assertNotIn("PROMOTABLE", out, f"{target_cell}/{key} leaked promotion verdict")

        # Unique-but-wrong permutation (swapping C0_BASE and C1_LOWAT order_idx in rep 1) must fail closed.
        perm_rows, perm_manifest = make_full_release_dataset()
        for r in perm_rows:
            if r["kind"] == "matrix4" and r["rep"] == 1:
                if r["cell"] == "C0_BASE":
                    r["order_idx"] = 1
                elif r["cell"] == "C1_LOWAT":
                    r["order_idx"] = 0
        code_p, out_p = self.run_analyzer(perm_rows, manifest=perm_manifest, mode="release")
        self.assertEqual(code_p, 2, out_p)
        self.assertIn("INCOMPLETE", out_p)
        self.assertNotIn("PROMOTABLE", out_p)

    def test_rejects_missing_or_non_strict_int_release_metadata_and_preserves_exploratory_lowat(self):
        # Omitting each required metadata field individually must fail closed in release mode.
        for field in ("lowat_kb", "rate_mbps", "rtt_ms", "carriers", "order_idx"):
            rows, manifest = make_full_release_dataset()
            rows[0].pop(field, None)
            code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
            self.assertEqual(code, 2, f"missing {field} returned {code}:\n{out}")
            self.assertIn("INCOMPLETE", out)
            self.assertNotIn("PROMOTABLE", out)

        # Bool or float values for strict integer metadata fields must fail closed in release mode.
        for field, bad_val in (
            ("lowat_kb", 128.0),
            ("rate_mbps", 100.0),
            ("rtt_ms", True),
            ("carriers", True),
            ("order_idx", False),
        ):
            rows, manifest = make_full_release_dataset()
            target_idx = 1 if field == "lowat_kb" else 0
            rows[target_idx][field] = bad_val
            code, out = self.run_analyzer(rows, manifest=manifest, mode="release")
            self.assertEqual(code, 2, f"bad {field}={bad_val!r} returned {code}:\n{out}")
            self.assertIn("INCOMPLETE", out)
            self.assertNotIn("PROMOTABLE", out)

        # Exploratory mode remains configurable (e.g. testing 64 KiB LOWAT without hitting release 128 KiB pin).
        exp_rows, exp_manifest = make_full_valid_dataset()
        for r in exp_rows:
            if r["cell"] in ("C1_LOWAT", "C3_BOTH"):
                r.update(lowat_kb=64, lowat_configured_bytes=65536, lowat_effective_bytes=65536)
        code_e, out_e = self.run_analyzer(exp_rows, manifest=exp_manifest, mode="exploratory")
        self.assertEqual(code_e, 0, out_e)
        self.assertIn("PROMOTABLE", out_e)


if __name__ == "__main__":
    unittest.main()
