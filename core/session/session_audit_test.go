package session

import (
	"testing"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

func TestSmartModeKeepsFullInitialWindow(t *testing.T) {
	var sid [16]byte
	s := New(sid, &acrypto.SessionCipher{CipherID: acrypto.CipherNone}, false, nil, nil)
	defer s.Close()

	// Default "auto" profile uses crisp BDP-safe 768 KB initial window (>34 Mbps even at 180ms RTT without 16 MB Wi-Fi bloat),
	// while explicit "max" profile uses full InitialStreamWindow (16 MB) for high-BDP fiber links.
	stAuto := newStream(s, 1, nil, false)
	if stAuto.sendWindow != 768<<10 {
		t.Fatalf("auto stream sendWindow = %d, want 768KB BDP initial window (%d)", stAuto.sendWindow, 768<<10)
	}

	s.SetWindowProfile("max")
	stSmart := newStream(s, 3, nil, false)
	stSmart.smartStriped = true
	stSmart.mode.Store(stripeModeSmart)
	if stSmart.sendWindow != InitialStreamWindow {
		t.Fatalf("max smart stream sendWindow = %d, want full InitialStreamWindow (%d)", stSmart.sendWindow, InitialStreamWindow)
	}

	stStriped := newStream(s, 2, nil, true)
	if stStriped.sendWindow != StripedInitialWindow {
		t.Fatalf("striped stream sendWindow = %d, want StripedInitialWindow (%d)", stStriped.sendWindow, StripedInitialWindow)
	}
}

func TestClosedStreamDedupPreventsZombieDuplicateOpen(t *testing.T) {
	var sid [16]byte
	s := New(sid, &acrypto.SessionCipher{CipherID: acrypto.CipherNone}, true, nil, nil)
	defer s.Close()

	st, created, rejected := s.registerStreamChecked(42, nil, false)
	if !created || rejected || st == nil {
		t.Fatalf("initial registerStreamChecked failed: st=%v created=%v rejected=%v", st, created, rejected)
	}
	// Simulate immediate close/rejection before late P10 duplicate FrameStreamOpen arrives
	s.removeStream(42)

	st2, created2, rejected2 := s.registerStreamChecked(42, nil, false)
	if created2 || rejected2 || st2 != nil {
		t.Fatalf("expected late duplicate stream 42 to be ignored cleanly, got st=%v created=%v rejected=%v", st2, created2, rejected2)
	}
}
