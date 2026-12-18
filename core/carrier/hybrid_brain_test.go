package carrier

import (
	"testing"
	"time"
)

func TestHybridTransportBrainPreferH3(t *testing.T) {
	b := NewHybridTransportBrain()
	// Seed H2 with higher throughput than H3 — under adaptive H2 would win,
	// under prefer_h3 H3 MUST still be chosen while healthy.
	b.RecordThroughput(false, 40*1024*1024, time.Second)
	b.RecordThroughput(true, 10*1024*1024, time.Second)

	if got := b.PickTransport("prefer_h3", true, true, 0, 0, 0); !got {
		t.Fatalf("prefer_h3 with healthy H3: got useH3=%v, want true", got)
	}
	if got := b.PickTransport("prefer_h3", false, true, 0, 0, 0); got {
		t.Fatalf("prefer_h3 with H3 unavailable: got useH3=%v, want false", got)
	}

	// Recording 2 H3 errors puts H3 into 15s cooldown -> prefer_h3 should temporarily fall back to H2.
	b.RecordError(true)
	b.RecordError(true)
	if got := b.PickTransport("prefer_h3", true, true, 0, 0, 0); got {
		t.Fatalf("prefer_h3 during H3 error cooldown: got useH3=%v, want false", got)
	}

	// Advancing network generation must clear prior-network error cooldown immediately.
	b.ResetForGeneration(1)
	if got := b.PickTransport("prefer_h3", true, true, 0, 0, 0); !got {
		t.Fatalf("prefer_h3 after ResetForGeneration(1): got useH3=%v, want true", got)
	}
}

func TestHybridTransportBrainShadowProbePolicyAndSingleFlight(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewHybridTransportBrain()
	b.nowFn = func() time.Time { return now }

	// Strict policies and prefer_h3 must NEVER emit a shadow probe or change selection.
	for _, tc := range []struct {
		policy string
		wantH3 bool
	}{
		{"require_h2", false},
		{"require_h3", true},
		{"prefer_h3", true},
	} {
		dec := b.PickTransportWithProbe(tc.policy, true, true, 0, 0, 0, true)
		if dec.UseH3 != tc.wantH3 || dec.ShadowProbe {
			t.Fatalf("policy=%s: got %+v, want UseH3=%v ShadowProbe=false", tc.policy, dec, tc.wantH3)
		}
	}

	// Default-off (shadowProbeEnabled=false) must match PickTransport and never emit ShadowProbe.
	bOff := NewHybridTransportBrain()
	bOff.nowFn = func() time.Time { return now }
	bOff.RecordThroughput(false, 8*1024*1024, 734*time.Millisecond)
	decOff := bOff.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, false)
	if !decOff.UseH3 || decOff.ShadowProbe {
		t.Fatalf("default-off adaptive with unmeasured H3: got %+v, want UseH3=true ShadowProbe=false", decOff)
	}

	// Unknown path with warm H2: default adaptive policy serves File 1 on warm H2 with bounded
	// concurrent H3 sampling so lossy UDP paths never stall File 1 while fast H3 is discovered.
	decClean := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if decClean.UseH3 || !decClean.ShadowProbe || !decClean.ShadowProbeH3 || !decClean.ShadowProbeConcurrent {
		t.Fatalf("unknown warm-H2 cold start shadow probe: got %+v, want UseH3=false ShadowProbe=true ShadowProbeH3=true ShadowProbeConcurrent=true", decClean)
	}
	b.FinishShadowProbeForGen(0)

	// Opt-out (warmH2UnknownFirst=false): keeps legacy H3-first unknown-path selection with H2 shadow probe.
	bLegacy := NewHybridTransportBrain()
	bLegacy.nowFn = func() time.Time { return now }
	off := false
	bLegacy.SetWarmH2UnknownFirst(&off)
	decLegacy := bLegacy.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !decLegacy.UseH3 || !decLegacy.ShadowProbe || decLegacy.ShadowProbeH3 || decLegacy.ShadowProbeConcurrent {
		t.Fatalf("legacy opt-out cold start shadow probe: got %+v, want UseH3=true ShadowProbe=true ShadowProbeH3=false ShadowProbeConcurrent=false", decLegacy)
	}
	bLegacy.FinishShadowProbeForGen(0)

	// Cold start on jittery/lossy mobile link (ctrlJitMs >= 6): keep File 1 on warm H2 and schedule single-flight H3 shadow probe.
	b.ResetForGeneration(1)
	b.UpdateControlHealthForGen(1, 60, 12)
	dec1 := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if dec1.UseH3 || !dec1.ShadowProbe || !dec1.ShadowProbeH3 {
		t.Fatalf("jittery cold start shadow probe: got %+v, want UseH3=false ShadowProbe=true ShadowProbeH3=true", dec1)
	}

	// Concurrent second stream while shadow probe is in-flight: stays on H2, NO duplicate probe.
	dec2 := b.PickTransportWithProbe("adaptive", true, true, 1, 0, 1, true)
	if dec2.UseH3 || dec2.ShadowProbe {
		t.Fatalf("in-flight concurrent stream: got %+v, want UseH3=false ShadowProbe=false", dec2)
	}

	// H2 records 90 Mbps; H3 shadow probe times out / degrades at 3 Mbps.
	b.RecordThroughputForGen(1, false, 8*1024*1024, 734*time.Millisecond)
	b.RecordProbeTimeoutForGen(1, true, 384*1024, 1000*time.Millisecond)
	b.FinishShadowProbeForGen(1)

	// Next stream must stay on H2 and NOT re-probe before 25s cooldown.
	now = now.Add(5 * time.Second)
	dec3 := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if dec3.UseH3 || dec3.ShadowProbe {
		t.Fatalf("post-slow-probe within 25s: got %+v, want UseH3=false ShadowProbe=false", dec3)
	}
}

func TestHybridTransportBrainShadowProbeCleanH3WinsAnd25sRecovery(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewHybridTransportBrain()
	b.nowFn = func() time.Time { return now }

	// H2 is throttled to 10 Mbps; unmeasured H3 triggers background shadow probe while keeping stream on H2.
	b.RecordThroughput(false, 10*1024*1024/8, time.Second)
	dec := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if dec.UseH3 || !dec.ShadowProbe || !dec.ShadowProbeH3 {
		t.Fatalf("unmeasured H3 vs slow H2: got %+v, want UseH3=false ShadowProbe=true ShadowProbeH3=true", dec)
	}
	// Clean H3 shadow probe measures 32 Mbps -> H3 must immediately win next stream!
	b.RecordProbeThroughputForGen(0, true, 256*1024, 65*time.Millisecond)
	b.FinishShadowProbeForGen(0)
	decWin := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !decWin.UseH3 || decWin.ShadowProbe {
		t.Fatalf("clean H3 wins: got %+v, want UseH3=true ShadowProbe=false", decWin)
	}

	// Now simulate H3 degraded at t=0 (3 Mbps) vs H2 (20 Mbps), then UDP recovers after 26s.
	b2 := NewHybridTransportBrain()
	b2.nowFn = func() time.Time { return now }
	b2.RecordThroughput(false, 20*1024*1024/8, time.Second)
	b2.RecordProbeThroughputForGen(0, true, 384*1024, time.Second) // ~3.1 Mbps

	now = now.Add(26 * time.Second)
	// Refresh H2 so only H3 is stale (>=25s).
	b2.RecordThroughput(false, 20*1024*1024/8, time.Second)
	decReprobe := b2.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if decReprobe.UseH3 || !decReprobe.ShadowProbe || !decReprobe.ShadowProbeH3 {
		t.Fatalf("25s stale H3 re-probe: got %+v, want UseH3=false ShadowProbe=true ShadowProbeH3=true", decReprobe)
	}
	// H3 recovers to ~40 Mbps; stale 3 Mbps estimate must be replaced so H3 wins cleanly.
	b2.RecordProbeThroughputForGen(0, true, 256*1024, 52*time.Millisecond)
	b2.FinishShadowProbeForGen(0)
	decAfter := b2.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !decAfter.UseH3 || decAfter.ShadowProbe {
		t.Fatalf("post-25s H3 recovery: got %+v, want UseH3=true ShadowProbe=false", decAfter)
	}

	// Roaming must clear in-flight guard and drop stale generation probe results so gen 1
	// starts cleanly as an unknown path (not biased by the stale gen-0 H3 probe sample).
	b2.mu.Lock()
	b2.shadowProbeInFlight = true
	b2.mu.Unlock()
	b2.ResetForGeneration(1)
	b2.RecordProbeThroughputForGen(0, true, 256*1024, 10*time.Millisecond)
	if _, ok := b2.LastMbpsForGen(1, true); ok {
		t.Fatal("stale gen-0 H3 probe result leaked into gen 1")
	}
	decRoam := b2.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if decRoam.UseH3 || !decRoam.ShadowProbe || !decRoam.ShadowProbeH3 || !decRoam.ShadowProbeConcurrent {
		t.Fatalf("post-roam fresh unknown gen: got %+v, want UseH3=false ShadowProbe=true ShadowProbeH3=true ShadowProbeConcurrent=true", decRoam)
	}
}

func TestHybridTransportBrainShadowProbeBackoffAndWinnerDropWake(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewHybridTransportBrain()
	b.nowFn = func() time.Time { return now }

	// H2 wins at 80 Mbps; first H3 shadow probe loses at 3 Mbps (streak=1 -> next wait 25s).
	b.RecordThroughput(false, 80*1024*1024/8, time.Second)
	dec := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !dec.ShadowProbe || !dec.ShadowProbeH3 {
		t.Fatalf("initial H3 probe: got %+v", dec)
	}
	b.RecordProbeMbpsForGen(0, true, 3.0, true)
	b.FinishShadowProbeForGen(0)

	// At +24s: must NOT re-probe yet.
	now = now.Add(24 * time.Second)
	b.RecordThroughput(false, 80*1024*1024/8, time.Second)
	if d := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true); d.ShadowProbe {
		t.Fatalf("unexpected early re-probe at +24s: %+v", d)
	}

	// At +25s: 1st re-probe fires; H3 loses again -> streak=2 -> next wait 60s.
	now = now.Add(1 * time.Second)
	if d := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true); !d.ShadowProbe || !d.ShadowProbeH3 {
		t.Fatalf("expected 1st re-probe at +25s, got %+v", d)
	}
	b.RecordProbeMbpsForGen(0, true, 3.0, true)
	b.FinishShadowProbeForGen(0)

	// At +50s after 1st re-probe: backoff is 60s, so must NOT re-probe yet.
	now = now.Add(50 * time.Second)
	b.RecordThroughput(false, 80*1024*1024/8, time.Second)
	if d := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true); d.ShadowProbe {
		t.Fatalf("unexpected re-probe during 60s backoff: %+v", d)
	}

	// At +60s: 2nd re-probe fires; H3 loses again -> streak=3 -> next wait 180s.
	now = now.Add(10 * time.Second)
	if d := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true); !d.ShadowProbe || !d.ShadowProbeH3 {
		t.Fatalf("expected 2nd re-probe at +60s, got %+v", d)
	}
	b.RecordProbeMbpsForGen(0, true, 3.0, true)
	b.FinishShadowProbeForGen(0)

	// Sudden >40% winner drop on H2 (80 -> 10 Mbps) after 10s must immediately reset 180s backoff and wake H3 probe!
	now = now.Add(10 * time.Second)
	b.RecordThroughput(false, 10*1024*1024/8, time.Second)
	b.RecordThroughput(false, 10*1024*1024/8, time.Second) // EWMA drops well below 0.60*80=48 Mbps
	if d := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true); !d.ShadowProbe || !d.ShadowProbeH3 {
		t.Fatalf("expected immediate H3 re-probe after >40%% H2 winner collapse, got %+v", d)
	}
	b.FinishShadowProbeForGen(0)
}

func TestHybridTransportBrainDoesNotTrapOnH3WhenH2WarmExpires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewHybridTransportBrain()
	b.nowFn = func() time.Time { return now }

	// Brand-new session with zero samples and cold H2 stays on H3 (no cold TCP stall on File 1),
	// while shadow-probe mode schedules a deferred H2 probe.
	if !b.PickTransport("adaptive", true, false, 0, 0, 0) {
		t.Fatal("fresh cold-H2 session: PickTransport should stay on H3 initially")
	}
	decCold := b.PickTransportWithProbe("adaptive", true, false, 0, 0, 0, true)
	if !decCold.UseH3 || !decCold.ShadowProbe || decCold.ShadowProbeH3 {
		t.Fatalf("fresh cold-H2 shadow probe: got %+v, want UseH3=true ShadowProbe=true ShadowProbeH3=false", decCold)
	}
	b.FinishShadowProbeForGen(0)

	// After H3 finishes slowly (e.g. 21.9s > sharedH2PreDialTTL), h2Warm is now false.
	// PickTransport MUST NOT stay trapped on H3 — it must probe H2 (return false).
	now = now.Add(22 * time.Second)
	b.RecordThroughput(true, 8*1024*1024, 22*time.Second) // ~3.0 Mbps
	if b.PickTransport("adaptive", true, false, 0, 0, 0) {
		t.Fatal("expired h2Warm after slow H3 sample trapped PickTransport on H3")
	}

	// Once H2 is proven faster (90 Mbps vs 3 Mbps) and later goes idle (h2Warm=false),
	// BOTH PickTransport and PickTransportWithProbe must still select H2.
	b.RecordThroughput(false, 8*1024*1024, 735*time.Millisecond)
	if b.PickTransport("adaptive", true, false, 0, 0, 0) {
		t.Fatal("expired h2Warm overrode proven-faster H2 winner in PickTransport")
	}
	if decWin := b.PickTransportWithProbe("adaptive", true, false, 0, 0, 0, true); decWin.UseH3 {
		t.Fatalf("expired h2Warm overrode proven-faster H2 winner in PickTransportWithProbe: %+v", decWin)
	}
}

func TestHybridBrainRecentWinnerHintTTLAndRoamInvalidation(t *testing.T) {
	InvalidateRecentTransportWinners()
	t.Cleanup(InvalidateRecentTransportWinners)

	now := time.Unix(1_700_000_000, 0)
	const key = "spectra|edge.test:443|edge.test||eth0"

	b1 := NewHybridTransportBrain()
	b1.nowFn = func() time.Time { return now }
	b1.SetRouteKey(key)
	// Narrow win (<1.35x) must NOT write a recent-winner hint.
	b1.RecordThroughput(true, 10*1024*1024, time.Second)  // ~83.9 Mbps
	b1.RecordThroughput(false, 12*1024*1024, time.Second) // ~100.7 Mbps (1.20x)

	b2 := NewHybridTransportBrain()
	b2.nowFn = func() time.Time { return now }
	b2.SetRouteKey(key)
	if !b2.PickTransport("adaptive", true, true, 0, 0, 0) {
		t.Fatal("expected narrow (<1.35x) H2 win not to bias cold H3 start")
	}

	// Clear H2 win (>=1.35x) records hint so a fresh reconnect starts on H2 (even if H2 is cold)
	// and schedules an H3 shadow probe instead of sacrificing File 1.
	b1.RecordProbeMbpsForGen(0, true, 5.0, true)
	b3 := NewHybridTransportBrain()
	b3.nowFn = func() time.Time { return now.Add(10 * time.Second) }
	b3.SetRouteKey(key)
	dec := b3.PickTransportWithProbe("adaptive", true, false, 0, 0, 0, true)
	if dec.UseH3 || !dec.ShadowProbe || !dec.ShadowProbeH3 {
		t.Fatalf("expected fresh reconnect to use cached H2 winner and shadow-probe H3, got %+v", dec)
	}
	b3.FinishShadowProbeForGen(0)

	// TTL expiry (5m) restores neutral cold start.
	b4 := NewHybridTransportBrain()
	b4.nowFn = func() time.Time { return now.Add(recentWinnerTTL + time.Second) }
	b4.SetRouteKey(key)
	if !b4.PickTransport("adaptive", true, true, 0, 0, 0) {
		t.Fatal("expected expired recent-winner hint to be ignored")
	}

	// Re-record and verify ResetForGeneration clears the cached route key on roam.
	b1.RecordProbeMbpsForGen(0, true, 4.0, true)
	b1.ResetForGeneration(1)
	b5 := NewHybridTransportBrain()
	b5.nowFn = func() time.Time { return now.Add(2 * time.Second) }
	b5.SetRouteKey(key)
	if !b5.PickTransport("adaptive", true, true, 0, 0, 0) {
		t.Fatal("expected ResetForGeneration to clear cached recent-winner hint for route key")
	}
}

func TestHybridBrainEarlyQUICLossSignal(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewHybridTransportBrain()
	b.nowFn = func() time.Time { return now }

	// Below minimum packet threshold or single lost packet must NOT trigger early loss.
	b.UpdateQUICLossForGen(0, 10, 1)
	b.UpdateQUICLossForGen(0, 200, 1) // 0.5% < 0.8% and < 2 lost
	if !b.PickTransport("adaptive", true, true, 0, 0, 0) {
		t.Fatal("expected low/insufficient QUIC loss counters not to flip cold start off H3")
	}

	// Stale generation must be ignored.
	b.UpdateQUICLossForGen(99, 50, 5)
	if !b.PickTransport("adaptive", true, true, 0, 0, 0) {
		t.Fatal("expected stale-generation QUIC loss update to be ignored")
	}

	// >=20 sent, >=2 lost, >=0.8% triggers early loss: cold start with warm H2 picks H2 and probes H3.
	b.UpdateQUICLossForGen(0, 50, 2) // 4%
	dec := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if dec.UseH3 || !dec.ShadowProbe || !dec.ShadowProbeH3 {
		t.Fatalf("expected early QUIC loss to pick warm H2 and shadow-probe H3, got %+v", dec)
	}
	b.FinishShadowProbeForGen(0)

	// Clearing after >=200 packets with <0.3% loss restores neutral start on a clean brain.
	b.UpdateQUICLossForGen(0, 500, 1) // 0.2%
	if !b.PickTransport("adaptive", true, true, 0, 0, 0) {
		t.Fatal("expected recovered QUIC loss ratio (<0.3% over >=200 pkts) to clear early-loss flag")
	}
}

func TestHybridBrainWarmH2UnknownFirstWithConcurrentH3Sampling(t *testing.T) {
	InvalidateRecentTransportWinners()
	t.Cleanup(InvalidateRecentTransportWinners)

	now := time.Unix(1_700_000_000, 0)
	on := true

	// 1. Unknown path + warm H2 + shadow probe ON: pick warm H2 with bounded concurrent H3 sampling.
	b := NewHybridTransportBrain()
	b.nowFn = func() time.Time { return now }
	b.SetWarmH2UnknownFirst(&on)
	b.SetRouteKey("spectra|unknown.test:443|unknown.test||eth0")

	dec := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if dec.UseH3 || !dec.ShadowProbe || !dec.ShadowProbeH3 || !dec.ShadowProbeConcurrent {
		t.Fatalf("unknown path + warm H2: got %+v, want UseH3=false ShadowProbe=true ShadowProbeH3=true ShadowProbeConcurrent=true", dec)
	}
	b.FinishShadowProbeForGen(0)

	// 2. Explicit policies MUST remain preserved even with warmH2UnknownFirst enabled.
	for _, tc := range []struct {
		policy string
		wantH3 bool
	}{
		{"require_h3", true},
		{"prefer_h3", true},
		{"require_h2", false},
	} {
		d := b.PickTransportWithProbe(tc.policy, true, true, 0, 0, 0, true)
		if d.UseH3 != tc.wantH3 || d.ShadowProbe {
			t.Fatalf("policy=%s: got %+v, want UseH3=%v ShadowProbe=false", tc.policy, d, tc.wantH3)
		}
	}

	// 3. Cold H2 control (!h2Warm): keep first pick on H3 so no cold TCP dial stalls File 1.
	bCold := NewHybridTransportBrain()
	bCold.nowFn = func() time.Time { return now }
	bCold.SetWarmH2UnknownFirst(&on)
	dCold := bCold.PickTransportWithProbe("adaptive", true, false, 0, 0, 0, true)
	if !dCold.UseH3 {
		t.Fatalf("cold H2 unknown path: got %+v, want UseH3=true", dCold)
	}
	bCold.FinishShadowProbeForGen(0)

	// 4. Known-good H3 history must keep starting on H3!
	const h3Key = "spectra|h3-winner.test:443|h3-winner.test||eth0"
	bHist := NewHybridTransportBrain()
	bHist.nowFn = func() time.Time { return now }
	bHist.SetRouteKey(h3Key)
	bHist.RecordThroughput(true, 90*1024*1024/8, time.Second)
	bHist.RecordThroughput(false, 10*1024*1024/8, time.Second)

	bReconn := NewHybridTransportBrain()
	bReconn.nowFn = func() time.Time { return now.Add(5 * time.Second) }
	bReconn.SetRouteKey(h3Key)
	bReconn.SetWarmH2UnknownFirst(&on)
	dHist := bReconn.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !dHist.UseH3 || !dHist.ShadowProbe || dHist.ShadowProbeH3 {
		t.Fatalf("known-good H3 history: got %+v, want UseH3=true ShadowProbe=true ShadowProbeH3=false", dHist)
	}
	bReconn.FinishShadowProbeForGen(0)

	// 5. Slow H3 probe sample (<8 Mbps) while H2 is still unmeasured must NOT route Stream 2 to slow H3.
	bSlow := NewHybridTransportBrain()
	bSlow.nowFn = func() time.Time { return now }
	bSlow.SetWarmH2UnknownFirst(&on)
	bSlow.RecordProbeMbpsForGen(0, true, 2.8, true)
	dSlow := bSlow.PickTransportWithProbe("adaptive", true, true, 1, 0, 1, true)
	if dSlow.UseH3 {
		t.Fatalf("slow H3 probe (<8 Mbps) with unmeasured H2: got %+v, want UseH3=false", dSlow)
	}
}
