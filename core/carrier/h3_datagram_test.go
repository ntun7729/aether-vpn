package carrier

import "testing"

func TestH3CarrierDatagramsRequireExplicitServerOptIn(t *testing.T) {
	c := &H3Carrier{}
	// Without explicit X-Aether-Datagrams: 1 from server, SupportsDatagrams must be false
	// so CDN proxies (e.g. Cloudflare HTTP/3 edge) cannot silently drop raw UDP/DNS frames.
	if c.SupportsDatagrams() {
		t.Fatal("expected SupportsDatagrams() == false without server X-Aether-Datagrams opt-in")
	}
	// Even with rawDatagramsOK set, without a live quicConn it must remain false.
	c.rawDatagramsOK.Store(true)
	if c.SupportsDatagrams() {
		t.Fatal("expected SupportsDatagrams() == false when quicConn is nil")
	}
}
