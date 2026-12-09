package spectra

import "sync"

const dedupWindowSize = 512

// udpDedupWindow is a bounded sliding-window sequence deduplicator for anti-loss Gaming UDP mirroring.
// Returns true the first time a sequence number is seen and false for duplicate mirrored copies.
type udpDedupWindow struct {
	mu     sync.Mutex
	inited bool
	maxSeq uint32
	bitmap [dedupWindowSize / 64]uint64
}

func (d *udpDedupWindow) Accept(seq uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.inited {
		d.inited = true
		d.maxSeq = seq
		d.bitmap[0] = 1
		return true
	}

	diff := int32(seq - d.maxSeq)
	if diff == 0 {
		return false
	}
	if diff > 0 {
		shift := uint32(diff)
		if shift >= dedupWindowSize {
			d.bitmap = [dedupWindowSize / 64]uint64{}
		} else {
			d.shiftLeftLocked(shift)
		}
		d.maxSeq = seq
		d.bitmap[0] |= 1
		return true
	}

	// Out-of-order older packet
	age := uint32(-diff)
	if age >= dedupWindowSize {
		return false
	}
	word := age / 64
	bit := uint64(1) << (age % 64)
	if d.bitmap[word]&bit != 0 {
		return false
	}
	d.bitmap[word] |= bit
	return true
}

func (d *udpDedupWindow) shiftLeftLocked(shift uint32) {
	wordShift := shift / 64
	bitShift := shift % 64
	n := uint32(len(d.bitmap))
	for i := int(n) - 1; i >= 0; i-- {
		var val uint64
		src := i - int(wordShift)
		if src >= 0 {
			val = d.bitmap[src] << bitShift
			if bitShift > 0 && src-1 >= 0 {
				val |= d.bitmap[src-1] >> (64 - bitShift)
			}
		}
		d.bitmap[i] = val
	}
}
