package spectra

import "testing"

func TestUDPDedupWindow(t *testing.T) {
	var d udpDedupWindow
	if !d.Accept(100) {
		t.Fatal("first seq must be accepted")
	}
	if d.Accept(100) {
		t.Fatal("duplicate seq must be rejected")
	}
	if !d.Accept(102) {
		t.Fatal("future seq must be accepted")
	}
	if !d.Accept(101) {
		t.Fatal("in-window out-of-order seq must be accepted once")
	}
	if d.Accept(101) {
		t.Fatal("duplicate out-of-order seq must be rejected")
	}
	if !d.Accept(900) {
		t.Fatal("large jump seq must be accepted")
	}
	if d.Accept(100) {
		t.Fatal("expired old seq must be rejected")
	}
	if d.Accept(900) {
		t.Fatal("duplicate after jump must be rejected")
	}
}
