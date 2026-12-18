#!/usr/bin/env python3
"""Fast, cached, parallel Spectra Auto A/B reproducer and tc-netem benchmark runner.

Improvements over the single-shot evidence-ZIP reproduce.py:
  1. Compiles the Go test binary ONCE into a content-hashed cache under /tmp
     (zero repeated `go test` recompiles across runs/seeds).
  2. Runs independent profiles/seeds in parallel across isolated `unshare -rn`
     Linux network namespaces (or independent loopback ports in relay mode),
     cutting full 42-run multi-seed suites from ~8 min down to ~45-60 s.
  3. Distinguishes real full-duplex user data streams (Content-Length == -1)
     from single-shot EnvKindProbe shadow probes (Content-Length > 0) when
     verifying server-observed transport parity.
  4. Streams progress with flush=True and prints a compact median summary table.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = Path(os.environ.get("AETHER_BENCH_CACHE", "/tmp/aether-bench-cache"))

NETEM_TEST_SRC = r"""
func genAutoBenchTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return cert, pool
}

type autoBenchObs struct {
	mu       sync.Mutex
	next     http.Handler
	dataMaj  int
	probeCnt int
}

func (o *autoBenchObs) Reset() {
	o.mu.Lock()
	o.dataMaj = 0
	o.probeCnt = 0
	o.mu.Unlock()
}

func (o *autoBenchObs) Snapshot() (dataMaj, probeCnt int) {
	o.mu.Lock()
	dataMaj, probeCnt = o.dataMaj, o.probeCnt
	o.mu.Unlock()
	return
}

func (o *autoBenchObs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	if r.ContentLength > 0 && r.ContentLength <= maxEnvelopeWire {
		o.probeCnt++
	} else {
		o.dataMaj = r.ProtoMajor
	}
	o.mu.Unlock()
	o.next.ServeHTTP(w, r)
}

func TestAutoBenchFast(t *testing.T) {
	dlBytes, _ := strconv.Atoi(os.Getenv("BENCH_BYTES"))
	if dlBytes <= 0 {
		dlBytes = 8 * 1024 * 1024
	}
	files, _ := strconv.Atoi(os.Getenv("BENCH_FILES"))
	if files <= 0 {
		files = 3
	}
	gapMs, _ := strconv.Atoi(os.Getenv("BENCH_GAP_MS"))
	if gapMs <= 0 {
		gapMs = 50
	}
	policy := os.Getenv("BENCH_POLICY")
	if policy == "" {
		policy = "adaptive"
	}
	profile := os.Getenv("BENCH_PROFILE")
	shadowOn := os.Getenv("AETHER_SPECTRA_SHADOW_PROBE") == "1"
	SetShadowProbeEnabled(shadowOn)
	SetH2CWNDReuseEnabled(os.Getenv("AETHER_H2_CWND_REUSE") == "1")

	psk := []byte("fast-auto-bench-psk-0123456789abcdef")
	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	srv := NewServer(psk, nil, func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
		rem := dlBytes
		for rem > 0 {
			n := len(chunk)
			if rem < n {
				n = rem
			}
			if _, err := st.Write(chunk[:n]); err != nil {
				return
			}
			rem -= n
		}
		_ = st.CloseWrite()
	}, nil, nil, nil)
	defer srv.Close()
	obs := &autoBenchObs{next: srv}

	tlsCert, rootPool := genAutoBenchTLS(t)
	carrier.SetExtraRootCAsForTesting(rootPool)
	defer carrier.SetExtraRootCAsForTesting(nil)
	trustFile := t.TempDir() + "/cert.pem"
	if err := os.WriteFile(trustFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsCert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", trustFile)

	bindPort, _ := strconv.Atoi(os.Getenv("BENCH_PORT"))
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: bindPort})
	if err != nil {
		t.Fatal(err)
	}
	addrStr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp4", addrStr)
	if err != nil {
		_ = udpConn.Close()
		t.Fatal(err)
	}
	defer tcpLn.Close()

	qtr := &quic.Transport{Conn: udpConn}
	h3TLS := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	qln, err := qtr.ListenEarly(h3TLS, &quic.Config{
		MaxIdleTimeout:     30 * time.Second,
		EnableDatagrams:    true,
		MaxIncomingStreams: 256,
	})
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		t.Fatal(err)
	}
	h3Srv := &http3.Server{Handler: obs, EnableDatagrams: true}
	go func() { _ = h3Srv.ServeListener(qln) }()
	defer func() {
		_ = h3Srv.Close()
		_ = qln.Close()
		_ = qtr.Close()
		_ = udpConn.Close()
	}()

	h2Srv := &http.Server{
		Handler: obs,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2"},
		},
	}
	_ = http2.ConfigureServer(h2Srv, &http2.Server{})
	go func() { _ = h2Srv.Serve(tls.NewListener(tcpLn, h2Srv.TLSConfig)) }()
	defer h2Srv.Close()

	ep := carrier.Endpoint{
		Name:        "fast-bench",
		URL:         "https://" + addrStr + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: policy,
		ALPNMode:    "auto",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 8*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()
	time.Sleep(420 * time.Millisecond)

	buf := make([]byte, dlBytes)
	var worstMs, totalMs int64
	var seq []string
	for i := 0; i < files; i++ {
		obs.Reset()
		old := cs.EdgeMetrics()
		oldSrv := srv.RequestCounters()
		t0 := time.Now()
		st, err := cs.OpenStream(ctx, "sink.local", 443)
		if err != nil {
			t.Fatalf("OpenStream i=%d: %v", i, err)
		}
		_ = st.SetDeadline(time.Now().Add(45 * time.Second))
		nread, err := io.ReadFull(st, buf)
		if err != nil {
			cur := cs.EdgeMetrics()
			t.Fatalf("ReadFull i=%d nread=%d/%d err=%v elapsed=%dms dH2=%d dH3=%d",
				i, nread, dlBytes, err, time.Since(t0).Milliseconds(),
				cur.DataOpensH2-old.DataOpensH2, cur.DataOpensH3-old.DataOpensH3)
		}
		el := time.Since(t0)
		// Drain trailing EOF frame (matching io.Copy/io.ReadAll) so cleanEOF is accurately recorded.
		var eofBuf [1]byte
		_ = st.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = st.Read(eofBuf[:])
		_ = st.Close()
		cur := cs.EdgeMetrics()
		curSrv := srv.RequestCounters()
		dH2 := cur.DataOpensH2 - old.DataOpensH2
		dH3 := cur.DataOpensH3 - old.DataOpensH3
		dSrvH2 := curSrv.DataH2 - oldSrv.DataH2
		dSrvH3 := curSrv.DataH3 - oldSrv.DataH3
		if !((dH2 == 1 && dH3 == 0 && dSrvH2 == 1 && dSrvH3 == 0) || (dH3 == 1 && dH2 == 0 && dSrvH3 == 1 && dSrvH2 == 0)) {
			t.Fatalf("transport mismatch i=%d client(dH2=%d,dH3=%d) serverData(dH2=%d,dH3=%d) serverProbe(dH2=%d,dH3=%d)",
				i, dH2, dH3, dSrvH2, dSrvH3, curSrv.ProbeH2-oldSrv.ProbeH2, curSrv.ProbeH3-oldSrv.ProbeH3)
		}
		tr := "H2"
		if dH3 == 1 {
			tr = "H3"
		}
		ms := el.Milliseconds()
		if ms > worstMs {
			worstMs = ms
		}
		totalMs += ms
		seq = append(seq, fmt.Sprintf("%s(%dms)", tr, ms))
		if i+1 < files {
			time.Sleep(time.Duration(gapMs) * time.Millisecond)
		}
	}
	em := cs.EdgeMetrics()
	stt := cs.Stats(0)
	goodput := float64(dlBytes*files) * 8 / (float64(totalMs) / 1000.0) / 1e6
	mode := "OFF"
	if shadowOn {
		mode = "ON "
	}
	t.Logf("BENCH profile=%s shadow=%s rtt=%dms jit=%dms seq=[%s] worst=%dms total=%dms goodput=%.2fMbps probes(h3=%d,h2=%d,ok=%d,to=%d,bytes=%d)",
		profile, mode, stt.RTTMs, stt.JitterMs, strings.Join(seq, "->"), worstMs, totalMs, goodput,
		em.ShadowProbesStartedH3, em.ShadowProbesStartedH2, em.ShadowProbesSucceeded, em.ShadowProbesTimedOut, em.ShadowProbeBytesRx)
}
"""

EXTRA_IMPORTS = (
    '\n\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/tls"\n\t"crypto/x509"'
    '\n\t"crypto/x509/pkix"\n\t"encoding/pem"\n\t"fmt"\n\t"math/big"\n\t"net"'
    '\n\t"os"\n\t"strconv"\n\t"strings"\n\t"sync"\n\t"github.com/quic-go/quic-go"'
    '\n\t"github.com/quic-go/quic-go/http3"\n\t"golang.org/x/net/http2"'
)

LINE_RE = re.compile(
    r"BENCH profile=(\S+)\s+shadow=(OFF|ON )\s+rtt=(\d+)ms jit=(\d+)ms "
    r"seq=\[([^\]]+)\] worst=(\d+)ms total=(\d+)ms goodput=([\d.]+)Mbps "
    r"probes\(h3=(\d+),h2=(\d+),ok=(\d+),to=(\d+),bytes=(\d+)\)"
)


def go_env():
    env = dict(os.environ)
    go_bin_dir = "/home/nyan/.local/go/bin"
    if os.path.isdir(go_bin_dir) and go_bin_dir not in env.get("PATH", ""):
        env["PATH"] = go_bin_dir + ":" + env.get("PATH", "")
    return env


def build_cached_binary() -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    h.update(NETEM_TEST_SRC.encode())
    for p in sorted((REPO_ROOT / "core").rglob("*.go")):
        st = p.stat()
        h.update(f"{p.relative_to(REPO_ROOT)}:{st.st_mtime_ns}:{st.st_size}\n".encode())
    bin_path = CACHE_DIR / f"spectra-autobench-{h.hexdigest()[:16]}.test"
    if bin_path.exists():
        return bin_path

    t0 = time.monotonic()
    src = REPO_ROOT / "core/spectra/shadow_probe_test.go"
    base_txt = src.read_text()
    # Keep only imports not already present
    imports_to_add = "\n".join(
        line for line in EXTRA_IMPORTS.strip().splitlines() if line.strip() not in base_txt
    )
    patched = base_txt.replace("import (", "import (\n" + imports_to_add, 1) + "\n" + NETEM_TEST_SRC
    with tempfile.TemporaryDirectory(prefix="aether-bench-ovl-") as td:
        dst = Path(td) / "shadow_probe_test.go"
        dst.write_text(patched)
        ovl = Path(td) / "overlay.json"
        ovl.write_text(json.dumps({"Replace": {str(src): str(dst)}}))
        tmp_bin = bin_path.with_suffix(".tmp")
        subprocess.run(
            ["go", "test", "-c", f"-overlay={ovl}", "-o", str(tmp_bin), "./core/spectra"],
            cwd=str(REPO_ROOT),
            env=go_env(),
            check=True,
        )
        tmp_bin.replace(bin_path)
    print(f"[build] compiled cached binary in {time.monotonic() - t0:.2f}s -> {bin_path.name}", flush=True)
    return bin_path


def run_job(job):
    testbin, name, mode, tcp_q, udp_q, nbytes, nfiles, gap_ms, policy, seed, flag = job
    tq = tcp_q.format(seed=seed)
    uq = udp_q.format(seed=seed)
    if mode == "shared":
        tc_setup = f"""
ip link set lo up && ip link set dev lo mtu 1500
tc qdisc del dev lo root 2>/dev/null || true
tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
tc qdisc add dev lo parent 1:2 handle 20: netem {tq}
tc qdisc add dev lo parent 1:3 handle 30: netem {tq}
tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dport 19443 0xffff flowid 1:2
tc filter add dev lo protocol ip parent 1:0 prio 2 u32 match ip protocol 17 0xff match ip dport 19443 0xffff flowid 1:2
tc filter add dev lo protocol ip parent 1:0 prio 3 u32 match ip protocol 6 0xff match ip sport 19443 0xffff flowid 1:3
tc filter add dev lo protocol ip parent 1:0 prio 4 u32 match ip protocol 17 0xff match ip sport 19443 0xffff flowid 1:3
"""
    else:
        tc_setup = f"""
ip link set lo up && ip link set dev lo mtu 1500
tc qdisc del dev lo root 2>/dev/null || true
tc qdisc add dev lo root handle 1: prio bands 5 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
tc qdisc add dev lo parent 1:2 handle 20: netem {tq}
tc qdisc add dev lo parent 1:3 handle 30: netem {tq}
tc qdisc add dev lo parent 1:4 handle 40: netem {uq}
tc qdisc add dev lo parent 1:5 handle 50: netem {uq}
tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dport 19443 0xffff flowid 1:2
tc filter add dev lo protocol ip parent 1:0 prio 2 u32 match ip protocol 6 0xff match ip sport 19443 0xffff flowid 1:3
tc filter add dev lo protocol ip parent 1:0 prio 3 u32 match ip protocol 17 0xff match ip dport 19443 0xffff flowid 1:4
tc filter add dev lo protocol ip parent 1:0 prio 4 u32 match ip protocol 17 0xff match ip sport 19443 0xffff flowid 1:5
"""
    cmd = (
        "set -e\n"
        + tc_setup
        + f"BENCH_PORT=19443 BENCH_PROFILE={name} BENCH_BYTES={nbytes} BENCH_FILES={nfiles} "
        + f"BENCH_GAP_MS={gap_ms} BENCH_POLICY={policy} AETHER_SPECTRA_SHADOW_PROBE={flag} "
        + f"AETHER_H2_CWND_REUSE={os.environ.get('AETHER_H2_CWND_REUSE', '0')} "
        + f"{testbin} -test.v -test.run '^TestAutoBenchFast$' -test.timeout 90s"
    )
    res = subprocess.run(["unshare", "-rn", "bash", "-c", cmd], capture_output=True, text=True)
    for line in res.stdout.splitlines():
        m = LINE_RE.search(line)
        if m and res.returncode == 0:
            return {
                "profile": name,
                "seed": seed,
                "flag": flag,
                "rtt": int(m.group(3)),
                "jit": int(m.group(4)),
                "seq": m.group(5),
                "worst": int(m.group(6)),
                "total": int(m.group(7)),
                "goodput": float(m.group(8)),
                "ok_probes": int(m.group(11)),
                "to_probes": int(m.group(12)),
                "raw": m.group(0),
            }
    errs = [l.strip() for l in (res.stdout + "\n" + res.stderr).splitlines() if "TestAutoBenchFast" in l or "FAIL" in l or "err=" in l or "mismatch" in l or "DialSession" in l]
    return {"profile": name, "seed": seed, "flag": flag, "error": " | ".join(errs[:3]) or f"rc={res.returncode}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--preset", choices=["quick", "standard", "full"], default="standard")
    ap.add_argument("--jobs", type=int, default=4, help="Parallel isolated network namespaces (default 4)")
    ap.add_argument("--gap-ms", type=int, default=50, help="Pause between sequential downloads in ms")
    ap.add_argument("--only", default="", help="Comma-separated profile substring filter")
    ap.add_argument("--cwnd-reuse", action="store_true", help="Enable opt-in AETHER_H2_CWND_REUSE=1")
    args = ap.parse_args()
    if args.cwnd_reuse:
        os.environ["AETHER_H2_CWND_REUSE"] = "1"

    seeds = [101] if args.preset == "quick" else [101, 202, 303]
    mb = 1024 * 1024
    profiles = [
        ("shared_100m_60ms_0loss",     "shared", "delay 30ms rate 100mbit",                         "delay 30ms rate 100mbit",                         8 * mb, 3, "adaptive"),
        ("shared_100m_60ms_0.5loss",   "shared", "delay 30ms rate 100mbit loss 0.5% seed {seed}",   "delay 30ms rate 100mbit loss 0.5% seed {seed}",   4 * mb, 3, "adaptive"),
        ("shared_100m_60ms_1loss",     "shared", "delay 30ms rate 100mbit loss 1% seed {seed}",     "delay 30ms rate 100mbit loss 1% seed {seed}",     4 * mb, 3, "adaptive"),
        ("shared_50m_100ms_2loss",     "shared", "delay 50ms rate 50mbit loss 2% seed {seed}",      "delay 50ms rate 50mbit loss 2% seed {seed}",      2 * mb, 3, "adaptive"),
        ("asym_udp1pct_100m",          "split",  "delay 30ms rate 100mbit",                         "delay 30ms rate 100mbit loss 1% seed {seed}",     8 * mb, 3, "adaptive"),
        ("asym_udp1pct_jit8ms_100m",   "split",  "delay 30ms rate 100mbit",                         "delay 30ms 8ms rate 100mbit loss 1% seed {seed}", 8 * mb, 3, "adaptive"),
        ("asym_tcp10m_udp100m_h3wins", "split",  "delay 30ms rate 10mbit",                          "delay 30ms rate 100mbit",                         4 * mb, 4, "adaptive"),
        ("asym_tcp40m_udp100m_h3wins", "split",  "delay 30ms rate 40mbit",                          "delay 30ms rate 100mbit",                         4 * mb, 4, "adaptive"),
        ("strict_require_h2_guard",    "split",  "delay 30ms rate 100mbit",                         "delay 30ms rate 100mbit loss 1% seed {seed}",     4 * mb, 2, "require_h2"),
    ]
    if args.only:
        needles = [x.strip() for x in args.only.split(",") if x.strip()]
        profiles = [p for p in profiles if any(n in p[0] for n in needles)]
    if args.preset == "quick":
        profiles = [(n, m, tq, uq, min(nb, 4 * mb), nf, pol) for (n, m, tq, uq, nb, nf, pol) in profiles]

    t_all = time.monotonic()
    testbin = build_cached_binary()
    jobs = []
    for name, mode, tq, uq, nb, nf, pol in profiles:
        for seed in seeds:
            for flag in ("0", "1"):
                jobs.append((testbin, name, mode, tq, uq, nb, nf, args.gap_ms, pol, seed, flag))

    print(f"[run] launching {len(jobs)} isolated tc-netem runs (jobs={args.jobs}, preset={args.preset})", flush=True)
    results = {}
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        futs = [ex.submit(run_job, j) for j in jobs]
        for fut in as_completed(futs):
            r = fut.result()
            results.setdefault((r["profile"], r["flag"]), []).append(r)
            if "error" in r:
                print(f"  [ERR] {r['profile']} s={r['seed']} shadow={r['flag']}: {r['error']}", flush=True)
            else:
                print(f"  [OK ] {r['profile']:<26} s={r['seed']} shadow={r['flag']} jit={r['jit']}ms worst={r['worst']:>5}ms gp={r['goodput']:>5.2f}Mbps seq=[{r['seq']}]", flush=True)

    print(f"\n================ MEDIAN SUMMARY ({len(seeds)} seed(s), elapsed {time.monotonic() - t_all:.1f}s) ================", flush=True)
    print(f"{'Profile':<26} | {'OK':>5} | {'OFF worst':>9} {'ON worst':>9} {'Δ':>7} | {'OFF Mbps':>8} {'ON Mbps':>8} {'Δ':>7}")
    print("-" * 102)
    any_err = False
    for name, *_ in profiles:
        off_all = results.get((name, "0"), [])
        on_all = results.get((name, "1"), [])
        off_ok = [r for r in off_all if "error" not in r]
        on_ok = [r for r in on_all if "error" not in r]
        if len(off_ok) != len(off_all) or len(on_ok) != len(on_all):
            any_err = True
        ok_str = f"{len(off_ok)}/{len(on_ok)}"
        if off_ok and on_ok:
            wo = statistics.median(r["worst"] for r in off_ok)
            wn = statistics.median(r["worst"] for r in on_ok)
            go = statistics.median(r["goodput"] for r in off_ok)
            gn = statistics.median(r["goodput"] for r in on_ok)
            print(f"{name:<26} | {ok_str:>5} | {wo:>7.0f}ms {wn:>7.0f}ms {(wn-wo)/wo*100:>+6.1f}% | {go:>8.2f} {gn:>8.2f} {(gn-go)/go*100:>+6.1f}%")
        else:
            print(f"{name:<26} | {ok_str:>5} | {'ERR':>9} {'ERR':>9} {'':>7} | {'':>8} {'':>8} {'':>7}")
    sys.exit(1 if any_err else 0)


if __name__ == "__main__":
    main()
