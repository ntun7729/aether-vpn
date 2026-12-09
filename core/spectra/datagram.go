package spectra

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

const (
	// Datagram flags
	dgramFlagFullAddr byte = 0x01 // Datagram carries full Address (first packet or uncached flow)
	dgramFlagCompact  byte = 0x00 // Steady-state compact packet (5 bytes overhead: flowID[4] + flags[1])

	// Max unreliable QUIC datagram payload budget (fits comfortably inside 1200-1360B MTU)
	MaxUnreliableDatagramPayload = 1120
	maxFlowTableEntries          = 1024
	flowTableEntryTTL            = 90 * time.Second
)

type flowEntry struct {
	addr     Address
	lastUsed time.Time
}

// FlowTable caches flowID -> destination Address mappings so steady-state gaming, VoIP, DNS,
// and YouTube QUIC UDP datagrams carry only 5 bytes of framing overhead (flowID[4] + flags[1]).
type FlowTable struct {
	mu      sync.RWMutex
	entries map[uint32]flowEntry
}

func NewFlowTable() *FlowTable {
	return &FlowTable{
		entries: make(map[uint32]flowEntry, 64),
	}
}

func (ft *FlowTable) Lookup(flowID uint32) (Address, bool) {
	if ft == nil {
		return Address{}, false
	}
	ft.mu.RLock()
	e, ok := ft.entries[flowID]
	ft.mu.RUnlock()
	if !ok {
		return Address{}, false
	}
	return e.addr, true
}

func (ft *FlowTable) Record(flowID uint32, addr Address) {
	if ft == nil {
		return
	}
	now := time.Now()
	ft.mu.Lock()
	if len(ft.entries) >= maxFlowTableEntries {
		for k, v := range ft.entries {
			if now.Sub(v.lastUsed) > flowTableEntryTTL {
				delete(ft.entries, k)
			}
		}
		if len(ft.entries) >= maxFlowTableEntries {
			// Bounded eviction
			evict := maxFlowTableEntries / 8
			for k := range ft.entries {
				delete(ft.entries, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	ft.entries[flowID] = flowEntry{addr: addr, lastUsed: now}
	ft.mu.Unlock()
}

// ShouldUseFullAddr returns true if flowID hasn't been sent with this exact addr recently
// (always send full addr on first packet of a flow or if destination changes).
func (ft *FlowTable) ShouldUseFullAddr(flowID uint32, addr Address) bool {
	if ft == nil {
		return true
	}
	ft.mu.RLock()
	e, ok := ft.entries[flowID]
	ft.mu.RUnlock()
	if !ok || e.addr != addr {
		ft.Record(flowID, addr)
		return true
	}
	return false
}

// EncodeDatagram encodes a UDP packet for RFC 9221/9297 unreliable QUIC datagram transport.
//   Full:    [ flowID(4) ][ 0x01 ][ encodedAddr ][ payload ]
//   Compact: [ flowID(4) ][ 0x00 ][ payload ]
func EncodeDatagram(flowID uint32, addr Address, payload []byte, fullAddr bool) ([]byte, error) {
	if !fullAddr {
		out := make([]byte, 5+len(payload))
		binary.BigEndian.PutUint32(out[0:4], flowID)
		out[4] = dgramFlagCompact
		copy(out[5:], payload)
		return out, nil
	}
	out := make([]byte, 5, 5+32+len(payload))
	binary.BigEndian.PutUint32(out[0:4], flowID)
	out[4] = dgramFlagFullAddr
	var err error
	out, err = encodeAddress(out, addr)
	if err != nil {
		return nil, err
	}
	out = append(out, payload...)
	return out, nil
}

// DecodeDatagram decodes an unreliable QUIC datagram using the peer's FlowTable.
func DecodeDatagram(pkt []byte, ft *FlowTable) (flowID uint32, addr Address, payload []byte, err error) {
	if len(pkt) < 5 {
		return 0, Address{}, nil, errors.New("spectra: short datagram")
	}
	flowID = binary.BigEndian.Uint32(pkt[0:4])
	flags := pkt[4]
	if flags&dgramFlagFullAddr != 0 {
		var n int
		addr, n, err = decodeAddress(pkt[5:])
		if err != nil {
			return 0, Address{}, nil, err
		}
		if ft != nil {
			ft.Record(flowID, addr)
		}
		return flowID, addr, pkt[5+n:], nil
	}
	var ok bool
	addr, ok = ft.Lookup(flowID)
	if !ok {
		return 0, Address{}, nil, errors.New("spectra: unknown compact datagram flow")
	}
	return flowID, addr, pkt[5:], nil
}
