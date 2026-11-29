package carrier

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type flushRecorder struct {
	*httptest.ResponseRecorder
}

func (f *flushRecorder) Flush() {}

func TestSSEServerPipelinedSeqReorder(t *testing.T) {
	rec := &flushRecorder{httptest.NewRecorder()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sc := NewSSEServerCarrier(ctx, rec, rec, Endpoint{Name: "test"})
	defer sc.WaitWriter()

	mkBody := func(seq uint64, chunks ...[]byte) *bytes.Reader {
		enc := make([]string, len(chunks))
		for i, c := range chunks {
			enc[i] = base64.RawURLEncoding.EncodeToString(c)
		}
		raw, _ := json.Marshal(map[string]any{"v": 2, "seq": seq, "chunks": enc})
		return bytes.NewReader(raw)
	}

	// Deliver seq 3, then seq 2, then seq 1 — server must deliver 1 -> 2 -> 3 in order!
	if err := sc.FeedPostBody(mkBody(3, []byte("third"))); err != nil {
		t.Fatalf("feed seq 3: %v", err)
	}
	if err := sc.FeedPostBody(mkBody(2, []byte("second"))); err != nil {
		t.Fatalf("feed seq 2: %v", err)
	}
	if err := sc.FeedPostBody(mkBody(1, []byte("first"))); err != nil {
		t.Fatalf("feed seq 1: %v", err)
	}

	want := []string{"first", "second", "third"}
	for i, w := range want {
		got, err := sc.ReadPacket()
		if err != nil {
			t.Fatalf("read #%d: %v", i, err)
		}
		if string(got) != w {
			t.Fatalf("read #%d: got %q, want %q", i, string(got), w)
		}
	}

	// Also verify v1 backward compatibility (seq == 0)
	if err := sc.FeedPostBody(mkBody(0, []byte("legacy"))); err != nil {
		t.Fatalf("feed v1: %v", err)
	}
	got, err := sc.ReadPacket()
	if err != nil || string(got) != "legacy" {
		t.Fatalf("v1 read: got %q err=%v", string(got), err)
	}
	var _ http.Flusher = rec
}
