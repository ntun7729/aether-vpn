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
):
    is_lowat = cell in ("C1_LOWAT", "C3_BOTH")
    lowat_kb = 128 if is_lowat else 0
    lowat_b = lowat_kb * 1024
    return {
        "build_sha": build_sha,
        "kind": kind,
        "profile": profile,
        "loss_pct": loss_pct,
        "transport": transport,
        "rep": rep,
        "seed": seed,
        "cell": cell,
        "lowat_kb": lowat_kb,
        "iw10": cell in ("C2_IW10", "C3_BOTH"),
        "lowat_configured_bytes": lowat_b,
        "lowat_effective_bytes": lowat_b,
        "lowat_set_errors": 0,
        "negotiated_proto": negotiated_proto,
        "netem_packets_shaped": netem_packets_shaped,
        "dl_mbps": dl_mbps,
        "ul_mbps": ul_mbps,
        "dl_rpc_ms": [60] * 200,
        "ul_rpc_ms": [60] * 200,
        "ul_startup_ms": [65] * 5,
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
        rows, manifest = make_full_valid_dataset()
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 0, out)
        self.assertIn("`C1_LOWAT`: matrix4=1/1, transports8_lowat=1/1 -> **PROMOTABLE (ALL PROFILES PASS)**", out)
        self.assertIn("`C2_IW10`: matrix4=0/1", out)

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
        code, out = self.run_analyzer(rows, manifest=manifest)
        self.assertEqual(code, 0, out)
        self.assertIn("s256_done95=350ms>225ms", out)
        self.assertIn("`C1_LOWAT`: matrix4=0/1", out)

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


if __name__ == "__main__":
    unittest.main()
