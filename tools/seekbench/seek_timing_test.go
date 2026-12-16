package main

import (
	"testing"
	"time"
)

func TestMeasureSeekCancelAndReplaceIncludesCloseDelay(t *testing.T) {
	// Baseline: fast Close (~0ms) + 20ms replacement open/ttfb + 20ms completion.
	baseSample, isOpenErr, err := measureSeekCancelAndReplace(
		func() error { return nil },
		func() (int64, int64, int64, bool, error) {
			time.Sleep(20 * time.Millisecond)
			return 5, 15, 20, false, nil
		},
	)
	if err != nil || isOpenErr {
		t.Fatalf("baseline seek failed: openErr=%v err=%v", isOpenErr, err)
	}
	if baseSample.CloseMs > 30 {
		t.Fatalf("expected fast CloseMs (<=30ms), got %d", baseSample.CloseMs)
	}

	// Delayed Close fixture: inject a 150ms Close() stall while replacement fetch stays identical.
	const injectedDelay = 150 * time.Millisecond
	delayedSample, isOpenErr, err := measureSeekCancelAndReplace(
		func() error {
			time.Sleep(injectedDelay)
			return nil
		},
		func() (int64, int64, int64, bool, error) {
			time.Sleep(20 * time.Millisecond)
			return 5, 15, 20, false, nil
		},
	)
	if err != nil || isOpenErr {
		t.Fatalf("delayed seek failed: openErr=%v err=%v", isOpenErr, err)
	}

	// 1. User-facing durations MUST reflect the 150ms cancellation delay.
	if delayedSample.CloseMs < 135 {
		t.Fatalf("CloseMs=%d want >= 135ms for 150ms delayed Close", delayedSample.CloseMs)
	}
	if deltaTTFB := delayedSample.UserTTFBMs - baseSample.UserTTFBMs; deltaTTFB < 130 {
		t.Fatalf("user-facing TTFB delta=%dms want >= 130ms (base=%d delayed=%d)",
			deltaTTFB, baseSample.UserTTFBMs, delayedSample.UserTTFBMs)
	}
	if deltaDone := delayedSample.UserDoneMs - baseSample.UserDoneMs; deltaDone < 130 {
		t.Fatalf("user-facing Done delta=%dms want >= 130ms (base=%d delayed=%d)",
			deltaDone, baseSample.UserDoneMs, delayedSample.UserDoneMs)
	}
	if delayedSample.OpenMs < delayedSample.CloseMs {
		t.Fatalf("user-facing OpenMs=%d must be >= CloseMs=%d", delayedSample.OpenMs, delayedSample.CloseMs)
	}

	// 2. Replacement-only timings MUST remain stable (~15ms/20ms, unaffected by the 150ms Close stall).
	if delayedSample.ReplaceTTFBMs > 60 || delayedSample.ReplaceDoneMs > 60 {
		t.Fatalf("replacement-only timing polluted by Close delay: replaceTTFB=%dms replaceDone=%dms",
			delayedSample.ReplaceTTFBMs, delayedSample.ReplaceDoneMs)
	}
}
