package carrier

import "sync"

// FrameBufCap is the standard pooled TX buffer capacity (64 KB), covering the max
// 60 KB frame chunk + header + 255B padding + 24B AEAD nonce/tag with zero heap churn.
const FrameBufCap = 64 * 1024

var frameBufPool = sync.Pool{
	New: func() any {
		return new([FrameBufCap]byte)
	},
}

// AcquireFrameBuf returns a byte slice with length 0 and capacity >= need.
// When need <= FrameBufCap it draws from the shared 64 KB sync.Pool with zero heap allocs.
func AcquireFrameBuf(need int) []byte {
	if need <= FrameBufCap {
		bp := frameBufPool.Get().(*[FrameBufCap]byte)
		return bp[:0:FrameBufCap]
	}
	return make([]byte, 0, need)
}

// ReleaseFrameBuf returns a pooled 64 KB frame buffer back to the sync.Pool.
// Safe no-op for nil, non-pooled, or differently sized slices.
func ReleaseFrameBuf(b []byte) {
	if cap(b) != FrameBufCap {
		return
	}
	bp := (*[FrameBufCap]byte)(b[:FrameBufCap])
	frameBufPool.Put(bp)
}

// DatagramConn is an optional interface implemented by QUIC/HTTP3 carriers that support
// RFC 9221 unreliable datagrams for head-of-line-free real-time UDP/gaming/DNS packets.
type DatagramConn interface {
	SupportsDatagrams() bool
	WriteDatagram(data []byte) error
}

// DatagramFallbackRecorder is an optional telemetry hook implemented by DatagramConn carriers
// to distinguish stream fallback due to unavailable datagram support vs a failed datagram send.
type DatagramFallbackRecorder interface {
	RecordDatagramFallbackUnavailable()
	RecordDatagramFallbackSendError()
}
