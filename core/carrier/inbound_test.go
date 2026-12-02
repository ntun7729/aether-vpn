package carrier

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestOrderedInboundReassemblyAndDoSGuards(t *testing.T) {
	ctx := context.Background()

	// 1. Pre-handshake DoS: batchSeq > 8 before seq=1 must fail with ErrInboundOverflow
	q := newOrderedInbound()
	if err := q.Feed(ctx, 99, [][]byte{[]byte("spam")}); !errors.Is(err, ErrInboundOverflow) {
		t.Fatalf("expected ErrInboundOverflow for pre-handshake seq=99, got %v", err)
	}

	// 2. Legitimate out-of-order batches (seq 3, 2, 1) reassemble strictly in order 1 -> 2 -> 3
	if err := q.Feed(ctx, 3, [][]byte{[]byte("three")}); err != nil {
		t.Fatalf("feed 3: %v", err)
	}
	if err := q.Feed(ctx, 2, [][]byte{[]byte("two")}); err != nil {
		t.Fatalf("feed 2: %v", err)
	}
	if err := q.Feed(ctx, 1, [][]byte{[]byte("one")}); err != nil {
		t.Fatalf("feed 1: %v", err)
	}
	// Duplicate seq=2 is silently ignored
	if err := q.Feed(ctx, 2, [][]byte{[]byte("dup-two")}); err != nil {
		t.Fatalf("feed dup 2: %v", err)
	}

	for _, want := range []string{"one", "two", "three"} {
		got, err := q.Read(2*time.Second, 2*time.Second)
		if err != nil {
			t.Fatalf("Read(%s): %v", want, err)
		}
		if string(got) != want {
			t.Fatalf("orderedInbound mismatch: got %q, want %q", got, want)
		}
	}
	q.Close()

	// 3. Pending byte overflow (> MaxInboundReorderBytes) must fail-closed with ErrInboundOverflow
	q2 := newOrderedInbound()
	if err := q2.Feed(ctx, 1, [][]byte{[]byte("hello")}); err != nil {
		t.Fatalf("feed 1: %v", err)
	}
	_, _ = q2.Read(time.Second, time.Second)
	big := bytes.Repeat([]byte{0xAB}, 1024*1024)
	var hitOverflow bool
	for seq := uint64(3); seq <= 10; seq++ { // gap at seq=2 forces buffering in pending
		err := q2.Feed(ctx, seq, [][]byte{big})
		if errors.Is(err, ErrInboundOverflow) {
			hitOverflow = true
			break
		}
	}
	if !hitOverflow {
		t.Fatal("expected ErrInboundOverflow when out-of-order pending exceeds 4 MB cap")
	}
	q2.Close()
}

func TestReplayGuardDuplicateAndCap(t *testing.T) {
	rg := NewReplayGuard(240 * time.Second)
	var tag [32]byte
	tag[0] = 0x42
	if !rg.CheckAndRecord(tag) {
		t.Fatal("first tag should be accepted")
	}
	if rg.CheckAndRecord(tag) {
		t.Fatal("replayed tag should be rejected")
	}

	// Ensure filling past maxReplayEntries never OOMs or hangs and evicts cleanly
	for i := 0; i < maxReplayEntries+100; i++ {
		var k [32]byte
		binary.BigEndian.PutUint32(k[:4], uint32(i+1))
		if !rg.CheckAndRecord(k) {
			t.Fatalf("fresh tag %d unexpectedly rejected", i)
		}
	}
	rg.mu.Lock()
	n := len(rg.seen)
	rg.mu.Unlock()
	if n > maxReplayEntries {
		t.Fatalf("ReplayGuard exceeded cap: %d > %d", n, maxReplayEntries)
	}
}
