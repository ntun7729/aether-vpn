package session

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

const (
	// Asymmetric PQ Double-Ratchet trigger thresholds (Post-Compromise Security)
	AsymPQRatchetBytes uint64 = 128 * 1024 * 1024 // 128 MiB
	AsymPQRatchetAge          = 10 * time.Minute
)

var ErrPayloadTooLarge = errors.New("aether/session: v5 payload exceeds 65535 bytes")

// pendingPQRatchet stores client-side ephemeral keys awaiting Server's FrameRatchetAck.
type pendingPQRatchet struct {
	ratchetID uint32
	targetGen uint32
	x25519    acrypto.KeyPair
	pq768     *mlkem.DecapsulationKey768
	pq1024    *mlkem.DecapsulationKey1024
	createdAt time.Time
}

// useV5Wire returns true whenever this session negotiated V5 framing — including CipherNone so
// V5 SACK, Copa delay-gradient pacing, BDP windowing, bundling, and FEC stay active for fair speed comparisons!
func (s *Session) useV5Wire() bool {
	return s.Cipher != nil && s.Cipher.IsV5()
}

// ActiveFECK returns the current live XOR-FEC block size K (0 = disabled / 0% overhead).
func (s *Session) ActiveFECK() int {
	if s.fecEnc == nil {
		return 0
	}
	return s.fecEnc.CurrentK()
}

// SetFECMode sets the adaptive XOR-FEC mode ("auto" | "off" | "always") live.
func (s *Session) SetFECMode(mode string) {
	if s.fecEnc != nil {
		s.fecEnc.SetMode(strings.ToLower(strings.TrimSpace(mode)))
	}
}

// SetAsymmetricSwarm enables/disables Pillar 5 asymmetric UL/DL split-path bias.
func (s *Session) SetAsymmetricSwarm(enabled bool) {
	s.asymmetricSwarm.Store(enabled)
}

// SetZeroRTTUsed marks whether this session resumed via a 0-RTT encrypted ticket.
func (s *Session) SetZeroRTTUsed(used bool) {
	s.zeroRTTUsed.Store(used)
}

// SetTicketHandler registers a callback invoked on the client when the server issues a 0-RTT ticket.
func (s *Session) SetTicketHandler(fn func(ticketBlob []byte)) {
	if fn != nil {
		s.onTicket.Store(fn)
	}
}

// PathBrain returns the session's autonomous contextual bandit scheduler.
func (s *Session) PathBrain() *PathBrain {
	return s.pathBrain
}

// SendTicket pushes an encrypted 0-RTT resumption ticket blob from Server -> Client.
func (s *Session) SendTicket(ticketBlob []byte) error {
	if !s.IsServer || len(ticketBlob) == 0 {
		return nil
	}
	c := s.pickHealthyCarrier()
	if c == nil {
		return ErrNoCarriers
	}
	return s.sendOnCarrier(c, &proto.Frame{
		Type:    proto.FrameTicket,
		Payload: ticketBlob,
	}, 0, true)
}

// SendPathHint notifies the server which carrier IDs the client prefers for bulk downlink traffic
// (Pillar 5 Asymmetric Split-Path Swarm).
func (s *Session) SendPathHint(preferredDLCarrierIDs []uint64) error {
	if s.IsServer || s.closed.Load() || len(preferredDLCarrierIDs) == 0 {
		return nil
	}
	if len(preferredDLCarrierIDs) > 8 {
		preferredDLCarrierIDs = preferredDLCarrierIDs[:8]
	}
	payload := make([]byte, len(preferredDLCarrierIDs)*8)
	for i, id := range preferredDLCarrierIDs {
		binary.BigEndian.PutUint64(payload[i*8:(i+1)*8], id)
	}
	c := s.pickHealthyCarrier()
	if c == nil {
		return ErrNoCarriers
	}
	return s.sendOnCarrier(c, &proto.Frame{
		Type:    proto.FramePathHint,
		Payload: payload,
	}, 0, true)
}

// v5MaintenanceLoop runs every 100ms for PHANTOM v5 sessions:
//   - Flushes delayed SACK acknowledgements (<= 25ms max delay on active streams)
//   - Retransmits RTO-expired reliable frames onto surviving carriers
//   - Updates PathBrain contextual bandit scores every 2s
//   - Initiates client-side 3-step Asymmetric PQ Double-Ratchet every 128 MiB / 10 min
func (s *Session) v5MaintenanceLoop() {
	sackTick := time.NewTicker(25 * time.Millisecond)
	rtoTick := time.NewTicker(100 * time.Millisecond)
	brainTick := time.NewTicker(2 * time.Second)
	defer sackTick.Stop()
	defer rtoTick.Stop()
	defer brainTick.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-sackTick.C:
			if s.rxReliable != nil && s.rxReliable.HasUnacked() {
				if payload, ok := s.rxReliable.BuildSACK(false); ok {
					if c := s.pickHealthyCarrier(); c != nil {
						_ = s.sendOnCarrierV5Raw(c, 0, &proto.Frame{
							Type:    proto.FrameSessionAck,
							Payload: payload,
						}, 0, true, false)
					}
				}
			}
		case now := <-rtoTick.C:
			if s.retransRing != nil && s.retransRing.HasPending() {
				// Acquire worker admission BEFORE CollectTimedOut so retry counters & sentAt never
				// advance for a batch that would be dropped while a previous worker is still in flight!
				if s.retransInFlight.CompareAndSwap(false, true) {
					rto := s.retransRing.RTO()
					if timedOut := s.retransRing.ReserveTimedOut(now, rto); len(timedOut) > 0 {
						go func(entries []*sentReliableEntry) {
							defer s.retransInFlight.Store(false)
							s.retransmitEntriesReserved(entries, true)
						}(timedOut)
					} else {
						s.retransInFlight.Store(false)
					}
				}
			}
		case <-brainTick.C:
			s.updatePathBrainMetrics()
			if !s.IsServer && s.Cipher != nil && s.Cipher.IsV5() && s.Cipher.CipherID != acrypto.CipherNone {
				rekeyMin := s.rekeyIntervalMin.Load()
				if rekeyMin >= 0 {
					ageLimit := AsymPQRatchetAge
					if rekeyMin > 0 {
						ageLimit = time.Duration(rekeyMin) * time.Minute
					}
					txTotal := s.txBytes.Load() + s.rxBytes.Load()
					prevBytes := s.lastAsymRatchetBytes.Load()
					prevAt := time.Unix(0, s.lastAsymRatchetAt.Load())
					if txTotal-prevBytes >= AsymPQRatchetBytes || (!prevAt.IsZero() && time.Since(prevAt) >= ageLimit) {
						go func() { _ = s.TriggerPQRatchet() }()
					}
				}
			}
		}
	}
}

func (s *Session) updatePathBrainMetrics() {
	if s.pathBrain == nil {
		return
	}
	loss := 0.0
	if s.retransRing != nil {
		loss = s.retransRing.LossRate()
	}
	s.carrierMu.RLock()
	for _, c := range s.carriers {
		cid := c.CarrierID()
		var bps int64
		if rt := s.carrierRateBps[cid]; rt != nil {
			bps = rt.Load()
		}
		// Include RX delivery activity when TX is quiet (e.g. client downloading heavy streams)
		if rxRate := s.carrierRxRateBps[cid]; rxRate != nil {
			if rxb := rxRate.Load(); rxb > bps {
				bps = rxb
			}
		}
		jitMs := s.carrierJitterNs[cid] / int64(time.Millisecond)
		bloatMs := (s.carrierRTTNs[cid] - s.carrierBaseRTTNs[cid]) / int64(time.Millisecond)
		if bloatMs < 0 {
			bloatMs = 0
		}
		reward := ComputeCarrierReward(bps, loss, jitMs, bloatMs, c.Degraded())
		s.pathBrain.UpdateCarrier(cid, c.GetEndpoint().Transport, reward)
	}
	s.carrierMu.RUnlock()
}

// sendOnCarrierV5 encodes, tracks (SACK), optionally FEC-protects, paces, and seals a frame in PHANTOM v5 format.
func (s *Session) sendOnCarrierV5(c carrier.Conn, f *proto.Frame, pad int, highPriority bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if c == nil || c.IsClosed() {
		c = s.pickHealthyCarrier()
		if c == nil {
			return ErrNoCarriers
		}
	}

	// Copa delay-gradient + delivery-rate pacing applies ONLY to bulk Tier 3 traffic!
	if !highPriority && f.Type == proto.FrameStreamData {
		cid := c.CarrierID()
		s.carrierMu.RLock()
		pacer := s.carrierPacer[cid]
		var rateBps int64
		if rt := s.carrierRateBps[cid]; rt != nil {
			rateBps = rt.Load()
		}
		rttNs := s.carrierRTTNs[cid]
		baseRTTNs := s.carrierBaseRTTNs[cid]
		activeN := int64(len(s.carriers))
		s.carrierMu.RUnlock()
		if activeN < 1 {
			activeN = 1
		}
		if s.retransRing != nil {
			if peerRate := int64(s.retransRing.peerRxBps.Load()) / activeN; peerRate > rateBps {
				rateBps = peerRate
			}
		}
		var bloatMs int64
		if rttNs > 0 && baseRTTNs > 0 && rttNs > baseRTTNs {
			bloatMs = (rttNs - baseRTTNs) / int64(time.Millisecond)
		}
		var carrierBDP int64
		if rateBps > 0 && baseRTTNs > 0 {
			carrierBDP = (rateBps * baseRTTNs) / int64(time.Second)
		}
		if pacer != nil {
			if wait := pacer.PaceBulkCopa(len(f.Payload), rateBps, c.QueueLen(), bloatMs, s.targetBloatMs(), carrierBDP); wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-t.C:
				case <-s.ctx.Done():
					t.Stop()
					return ErrSessionClosed
				}
				// Re-verify carrier is still alive after pacing sleep
				if c.IsClosed() {
					if repl := s.pickHealthyCarrier(); repl != nil {
						c = repl
					}
				}
			}
		}
	}

	reliable := IsReliableFrameType(f.Type) && s.retransRing != nil
	var relSeq uint64
	if reliable {
		relSeq = s.nextRelSeq.Add(1)
	}
	return s.sendOnCarrierV5Raw(c, relSeq, f, pad, highPriority, reliable)
}

func (s *Session) sendOnCarrierV5Raw(c carrier.Conn, relSeq uint64, f *proto.Frame, pad int, highPriority, trackReliable bool) error {
	if c == nil || c.IsClosed() {
		if c != nil {
			s.removeCarrier(c)
		}
		c = s.pickHealthyCarrier()
		if c == nil {
			return ErrNoCarriers
		}
	}
	if pad < 0 {
		pad = 0
	}
	if pad > proto.MaxPaddingSize {
		pad = proto.MaxPaddingSize
	}

	// Encode inner frame bytes (use exact pad when morphing/stealth explicitly computed target bucket/floor!)
	maxFrameLen := proto.HeaderSize + len(f.Payload) + pad
	frameBuf := make([]byte, maxFrameLen)
	var frameLen int
	var err error
	if pad > 0 && (s.getMorphMode() != "off" || s.getMaxPad() >= 64) {
		frameLen, err = f.EncodeIntoExactPad(frameBuf, pad)
	} else {
		frameLen, err = f.EncodeInto(frameBuf, pad)
	}
	if err != nil {
		return err
	}
	frameBytes := frameBuf[:frameLen]

	origTok := s.carrierToken(c)
	var origAttempt uint64
	if trackReliable && relSeq > 0 {
		lane := uint8(0)
		if highPriority {
			lane = 1
		}
		critical := highPriority && f.Type != proto.FrameStreamData
		var ok bool
		origAttempt, ok = s.retransRing.TrackWithAttachmentAttempt(relSeq, frameBytes, false, c.CarrierID(), origTok, lane, critical)
		if !ok {
			return ErrSessionClosed
		}
	}

	flags := acrypto.V5ClassNormal
	if relSeq > 0 {
		flags |= acrypto.V5FlagReliable
	}
	// Only apply cross-carrier XOR-FEC to reliable stream frames (never Ping/Pong/UDP/Chaff/SACK/FECParity).
	allowFEC := relSeq > 0 && (f.Type == proto.FrameStreamData || f.Type == proto.FrameStreamOpen || f.Type == proto.FrameStreamFin)
	return s.sealAndWriteV5PayloadCore(c, origTok, origAttempt, flags, relSeq, frameBytes, f.Type == proto.FrameUDPPacket, highPriority, allowFEC, false)
}

// sealAndWriteV5Payload builds the v5 plaintext envelope ([optional 8B relSeq][optional 10B FEC hdr][payload]),
// optionally emits cross-carrier XOR-FEC parity, seals with Header Protection, and writes to carrier.
func (s *Session) sealAndWriteV5Payload(c carrier.Conn, flags byte, relSeq uint64, body []byte, isUDP, highPriority, allowFEC bool) error {
	return s.sealAndWriteV5PayloadCore(c, s.carrierToken(c), 0, flags, relSeq, body, isUDP, highPriority, allowFEC, false)
}

func (s *Session) sealAndWriteV5PayloadCore(c carrier.Conn, origTok, origAttempt uint64, flags byte, relSeq uint64, body []byte, isUDP, highPriority, allowFEC, reservedRetrans bool) error {
	if c == nil || c.IsClosed() {
		dead := c
		if !reservedRetrans {
			if repl := s.pickHealthyCarrier(); repl != nil && repl != dead {
				if relSeq > 0 && s.retransRing != nil && flags&acrypto.V5FlagReliable != 0 {
					var deadCID uint64
					if dead != nil {
						deadCID = dead.CarrierID()
					}
					if !s.retransRing.ClaimOriginalWriteFailover(relSeq, deadCID, origTok, origAttempt, repl.CarrierID(), s.carrierToken(repl)) {
						// Failover already committed, is reserved, was ACKed, or moved off this attachment.
						if dead != nil {
							s.removeCarrier(dead)
						}
						return nil
					}
				}
				c = repl
				if dead != nil {
					s.removeCarrier(dead)
				}
			} else if dead != nil {
				s.removeCarrier(dead)
			}
		} else if dead != nil {
			s.removeCarrier(dead)
		}
		if c == nil || c.IsClosed() {
			if !reservedRetrans && relSeq > 0 && s.retransRing != nil {
				if flags&acrypto.V5FlagReliable != 0 && s.ActiveCarriers() > 0 {
					return nil
				}
				s.retransRing.Remove(relSeq)
			}
			return ErrNoCarriers
		}
	}

	// Build inner payload (including 8-byte relSeq prefix if V5FlagReliable is set)
	var inner []byte
	if flags&acrypto.V5FlagReliable != 0 {
		inner = make([]byte, 8+len(body))
		binary.BigEndian.PutUint64(inner[0:8], relSeq)
		copy(inner[8:], body)
	} else {
		inner = body
	}

	// Adaptive Cross-Carrier XOR-FEC (0% overhead on clean links or single-carrier sessions!)
	var parityOut []byte
	var fecGroup uint32
	var fecK int
	var fecIdx uint8
	if allowFEC && s.fecEnc != nil && len(inner) <= FECMaxPayloadSize && s.ActiveCarriers() >= 2 {
		loss := 0.0
		if s.retransRing != nil {
			loss = s.retransRing.LossRate()
		}
		if k := s.fecEnc.ActiveK(loss, s.jitterMs.Load()); k >= 2 {
			gid, idx, parity := s.fecEnc.AddDataPacket(k, flags, inner)
			if gid > 0 {
				fecGroup, fecK, fecIdx = gid, k, idx
				parityOut = parity
			}
		}
	}

	// If FEC tagged, wrap as [FECHeader(10B)][inner] with V5ClassFEC packet class
	wirePlain := inner
	wireFlags := flags
	if fecGroup > 0 {
		wrapped := make([]byte, FECHeaderSize+len(inner))
		binary.BigEndian.PutUint32(wrapped[0:4], fecGroup)
		wrapped[4] = byte(fecK)
		wrapped[5] = fecIdx
		wrapped[6] = flags
		binary.BigEndian.PutUint16(wrapped[7:9], uint16(len(inner)))
		wrapped[9] = 0
		copy(wrapped[FECHeaderSize:], inner)
		wirePlain = wrapped
		wireFlags = (flags &^ 0x03) | acrypto.V5ClassFEC
	}

	hdrOverhead := acrypto.V5HeaderSize
	need := hdrOverhead + len(wirePlain) + acrypto.TagSize
	raw := carrier.AcquireFrameBuf(need)
	buf := raw[:hdrOverhead+len(wirePlain)]
	copy(buf[hdrOverhead:], wirePlain)

	wire := s.Cipher.SealV5InPlace(buf, wireFlags, len(wirePlain))
	if wire == nil {
		carrier.ReleaseFrameBuf(raw)
		return ErrPayloadTooLarge
	}

	// Fast path: small UDP datagrams over RFC 9221 QUIC datagrams when server explicitly opted in
	if isUDP && len(wire) <= 1150 && fecGroup == 0 {
		if dg, ok := c.(carrier.DatagramConn); ok {
			if dg.SupportsDatagrams() {
				if err := dg.WriteDatagram(wire); err == nil {
					return nil
				}
				if rec, ok := c.(carrier.DatagramFallbackRecorder); ok {
					rec.RecordDatagramFallbackSendError()
				}
				raw = carrier.AcquireFrameBuf(need)
				buf = raw[:hdrOverhead+len(wirePlain)]
				copy(buf[hdrOverhead:], wirePlain)
				wire = s.Cipher.SealV5InPlace(buf, wireFlags, len(wirePlain))
				if wire == nil {
					carrier.ReleaseFrameBuf(raw)
					return ErrPayloadTooLarge
				}
			} else if rec, ok := c.(carrier.DatagramFallbackRecorder); ok {
				rec.RecordDatagramFallbackUnavailable()
			}
		}
	}

	var writeErr error
	if lac, ok := c.(carrier.LaneAwareConn); ok {
		var laneTag uint8
		laneTag, writeErr = lac.WritePacketLane(wire, highPriority)
		if writeErr == nil && relSeq > 0 && s.retransRing != nil {
			s.retransRing.SetLane(relSeq, laneTag)
		}
	} else {
		writeErr = c.WritePacketPriority(wire, highPriority)
	}
	if writeErr != nil {
		carrier.ReleaseFrameBuf(wire)
		s.removeCarrier(c)
		if reservedRetrans {
			// Reserved retransmissions MUST surface the actual write error without deleting the
			// unacknowledged entry or pretending another carrier already wrote it (R05).
			return writeErr
		}
		// If tracked in retransmitRing, removeCarrier already triggers instant fast-replay on surviving carrier!
		if flags&acrypto.V5FlagReliable != 0 && s.ActiveCarriers() > 0 {
			return nil
		}
		if relSeq > 0 && s.retransRing != nil {
			s.retransRing.Remove(relSeq)
		}
		return writeErr
	}

	// Send cross-carrier XOR-FEC parity ONLY on a distinct sibling carrier with high priority (0-RTT loss recovery!)
	if len(parityOut) > 0 {
		if parityCarrier := s.pickBackupCarrier(c.CarrierID()); parityCarrier != nil {
			_ = s.sendOnCarrierV5Raw(parityCarrier, 0, &proto.Frame{
				Type:    proto.FrameFECParity,
				Payload: parityOut,
			}, 0, true, false)
		}
	}
	return nil
}

// handleV5Payload processes a decrypted PHANTOM v5 payload: unwraps optional FEC header,
// deduplicates reliableSeq & triggers SACKs, unpacks optional FrameBundle, and dispatches frames.
func (s *Session) handleV5Payload(src carrier.Conn, flags byte, plain []byte, wireLen int) error {
	// 1. Unwrap FEC-tagged data packet if packet class == V5ClassFEC
	if (flags & 0x03) == acrypto.V5ClassFEC {
		if len(plain) < FECHeaderSize {
			return proto.ErrTruncatedFrame
		}
		gid := binary.BigEndian.Uint32(plain[0:4])
		k := int(plain[4])
		idx := plain[5]
		origFlags := plain[6]
		origLen := int(binary.BigEndian.Uint16(plain[7:9]))
		if FECHeaderSize+origLen > len(plain) {
			return proto.ErrTruncatedFrame
		}
		inner := plain[FECHeaderSize : FECHeaderSize+origLen]
		if s.fecDec != nil {
			if recFlags, recPayload, ok := s.fecDec.RecordData(gid, k, idx, origFlags, inner); ok {
				// 0-RTT erasure recovery completed by this data packet!
				_ = s.dispatchV5Inner(src, recFlags, recPayload, len(recPayload))
			}
		}
		return s.dispatchV5Inner(src, origFlags, inner, wireLen)
	}

	return s.dispatchV5Inner(src, flags, plain, wireLen)
}

func (s *Session) dispatchV5Inner(src carrier.Conn, flags byte, inner []byte, wireLen int) error {
	payload := inner
	isReliable := flags&acrypto.V5FlagReliable != 0
	var relSeq uint64
	if isReliable {
		if len(inner) < 8 {
			return proto.ErrTruncatedFrame
		}
		relSeq = binary.BigEndian.Uint64(inner[0:8])
		payload = inner[8:]
		if s.rxReliable != nil && s.rxReliable.ShouldSkipBeforeDispatch(relSeq) {
			if _, ackNow := s.rxReliable.MarkReceived(relSeq, wireLen); ackNow {
				s.sendReliableSACKAsync(src, true)
			}
			return nil // Already delivered or beyond rx tracking window
		}
	}

	accepted := true
	if flags&acrypto.V5FlagBundled != 0 {
		frames, err := proto.DecodeBundle(payload)
		if err != nil {
			return err
		}
		for _, rawF := range frames {
			fr, ferr := proto.DecodeFrameZeroCopy(rawF)
			if ferr != nil {
				continue
			}
			if !s.handleFrame(src, &fr) {
				accepted = false
			}
		}
	} else {
		fr, err := proto.DecodeFrameZeroCopy(payload)
		if err != nil {
			return err
		}
		accepted = s.handleFrame(src, &fr)
	}

	// Only record reliable receipt after every contained frame was either delivered or safely
	// retained in pendingEarlyStreams; if backpressure rejected an early unknown-stream frame,
	// leave relSeq unacknowledged so the sender replays it once FrameStreamOpen registers.
	if isReliable && accepted && s.rxReliable != nil {
		isDup, ackNow := s.rxReliable.MarkReceived(relSeq, wireLen)
		if ackNow {
			s.sendReliableSACKAsync(src, isDup)
		}
	}
	return nil
}

func (s *Session) sendReliableSACKAsync(src carrier.Conn, force bool) {
	if s.rxReliable == nil {
		return
	}
	if ackPayload, ok := s.rxReliable.BuildSACK(force); ok {
		go func(p []byte) {
			target := s.pickHealthyCarrier()
			if target == nil || target.IsClosed() {
				target = src
			}
			if target != nil {
				_ = s.sendOnCarrierV5Raw(target, 0, &proto.Frame{
					Type:    proto.FrameSessionAck,
					Payload: p,
				}, 0, true, false)
			}
		}(ackPayload)
	}
}

// replayDeadCarrierFrames immediately replays every unacked reliable frame that was in flight on
// the finalized attachment onto a surviving healthy carrier in <1ms (zero-drop failover!).
func (s *Session) replayDeadCarrierFrames(deadCarrierID, deadToken uint64, ownsCID, intentional bool) {
	if s.retransRing == nil || s.closed.Load() {
		return
	}
	if s.pickHealthyCarrier() == nil {
		return
	}
	entries := s.retransRing.ReserveForDeadAttachment(deadCarrierID, deadToken, ownsCID, intentional)
	if len(entries) > 0 {
		go s.retransmitEntriesReserved(entries, !intentional)
	}
}

func (s *Session) retransmitEntries(entries []*sentReliableEntry) {
	s.retransmitEntriesInternal(entries, true, true)
}

func (s *Session) retransmitEntriesReserved(entries []*sentReliableEntry, recordLoss bool) {
	s.retransmitEntriesInternal(entries, true, recordLoss)
}

func (s *Session) retransmitEntriesInternal(entries []*sentReliableEntry, reserved bool, recordLoss bool) {
	releaseRemaining := func(from int) {
		if !reserved || s.retransRing == nil {
			return
		}
		for i := from; i < len(entries); i++ {
			s.retransRing.ReleaseRetransmit(entries[i].relSeq)
		}
	}
	for i, e := range entries {
		if s.closed.Load() {
			releaseRemaining(i)
			return
		}
		target := s.pickBackupCarrier(e.carrierID)
		if target == nil {
			target = s.pickHealthyCarrier()
		}
		if target == nil {
			releaseRemaining(i)
			return
		}
		if !reserved {
			s.retransRing.UpdateCarrier(e.relSeq, target.CarrierID())
		}
		flags := acrypto.V5ClassNormal | acrypto.V5FlagReliable
		if e.bundled {
			flags |= acrypto.V5FlagBundled
		}
		// Never flood Express/Strand-A with large bulk retransmits (>4KB); only small/control frames ride Express!
		retransHigh := len(e.rawFrame) <= carrier.HelixExpressMaxBytes
		err := s.sealAndWriteV5PayloadCore(target, s.carrierToken(target), 0, flags, e.relSeq, e.rawFrame, false, retransHigh, false, reserved)
		if err == nil && s.queueMetrics != nil {
			s.queueMetrics.RecordRetransmittedBytes(s.NetworkGeneration(), uint64(len(e.rawFrame)))
		}
		if reserved && s.retransRing != nil {
			if err == nil {
				s.retransRing.CommitRetransmitWithToken(e.relSeq, target.CarrierID(), s.carrierToken(target), time.Now(), recordLoss)
			} else {
				s.retransRing.ReleaseRetransmit(e.relSeq)
			}
		}
	}
}

// SendCoalescedFrame enqueues a tiny reliable frame into the 2ms FrameBundle coalescer (v5 only).
func (s *Session) flushCoalescedBundle(bundle []byte, _ int) {
	if s.closed.Load() || !s.useV5Wire() {
		return
	}
	c := s.pickHealthyCarrier()
	if c == nil {
		return
	}
	var relSeq uint64
	origTok := s.carrierToken(c)
	var origAttempt uint64
	flags := acrypto.V5ClassNormal | acrypto.V5FlagBundled
	if s.retransRing != nil {
		relSeq = s.nextRelSeq.Add(1)
		var ok bool
		origAttempt, ok = s.retransRing.TrackWithAttachmentAttempt(relSeq, bundle, true, c.CarrierID(), origTok, 1, false)
		if !ok {
			return
		}
		flags |= acrypto.V5FlagReliable
	}
	_ = s.sealAndWriteV5PayloadCore(c, origTok, origAttempt, flags, relSeq, bundle, false, true, true, false)
}

// TriggerPQRatchet executes Step 1 of the client-initiated 3-step Asymmetric PQ Double-Ratchet
// (fresh ephemeral X25519 + ML-KEM-768/1024 key exchange in-band for Post-Compromise Security).
// Strictly serialized with an in-flight guard so concurrent timers never overwrite staged PQ keys!
func (s *Session) TriggerPQRatchet() error {
	if s.IsServer || s.closed.Load() || s.Cipher == nil || !s.Cipher.IsV5() || s.Cipher.CipherID == acrypto.CipherNone {
		return nil
	}
	nowNs := time.Now().UnixNano()
	if !s.pqRatchetInFlight.CompareAndSwap(false, true) {
		// Release stuck guard after 30s if an earlier FrameRatchetAck was lost
		if started := s.pqRatchetStartedAt.Load(); started > 0 && nowNs-started > int64(30*time.Second) {
			s.pqRatchetInFlight.Store(false)
			if !s.pqRatchetInFlight.CompareAndSwap(false, true) {
				return nil
			}
		} else {
			return nil
		}
	}
	s.pqRatchetStartedAt.Store(nowNs)
	s.lastAsymRatchetBytes.Store(s.txBytes.Load() + s.rxBytes.Load())
	s.lastAsymRatchetAt.Store(nowNs)

	kp, err := acrypto.GenerateKeyPair()
	if err != nil {
		s.pqRatchetInFlight.Store(false)
		return err
	}
	rid := s.nextRatchetID.Add(1)
	curGen, _ := s.Cipher.CurrentEpoch()
	targetGen := curGen + 1

	pending := pendingPQRatchet{
		ratchetID: rid,
		targetGen: targetGen,
		x25519:    *kp,
		createdAt: time.Now(),
	}
	var pqEncap []byte
	switch s.Cipher.PQLevel {
	case "mlkem1024":
		if dk, perr := acrypto.GeneratePQ1024KeyPair(); perr == nil {
			pending.pq1024 = dk
			pqEncap = dk.EncapsulationKey().Bytes()
		}
	case "mlkem768":
		if dk, perr := acrypto.GeneratePQKeyPair(); perr == nil {
			pending.pq768 = dk
			pqEncap = dk.EncapsulationKey().Bytes()
		}
	}

	s.pqRatchetMu.Lock()
	if s.pendingRatchet == nil {
		s.pendingRatchet = make(map[uint32]pendingPQRatchet, 2)
	}
	// Prune stale pending attempts older than 30s
	for k, v := range s.pendingRatchet {
		if time.Since(v.createdAt) > 30*time.Second {
			delete(s.pendingRatchet, k)
		}
	}
	s.pendingRatchet[rid] = pending
	s.pqRatchetMu.Unlock()

	// Payload: ratchetID(4) || targetGen(4) || ephX25519Pub(32) || pqEncapKey(0|1184|1568)
	payload := make([]byte, 8+acrypto.KeySize+len(pqEncap))
	binary.BigEndian.PutUint32(payload[0:4], rid)
	binary.BigEndian.PutUint32(payload[4:8], targetGen)
	copy(payload[8:8+acrypto.KeySize], kp.Public[:])
	copy(payload[8+acrypto.KeySize:], pqEncap)

	c := s.pickHealthyCarrier()
	if c == nil {
		s.pqRatchetInFlight.Store(false)
		return ErrNoCarriers
	}
	if err := s.sendOnCarrier(c, &proto.Frame{
		Type:    proto.FrameRatchetInit,
		Payload: payload,
	}, 0, true); err != nil {
		s.pqRatchetInFlight.Store(false)
		return err
	}
	return nil
}

func (s *Session) handleRatchetInit(src carrier.Conn, payload []byte) {
	if !s.IsServer || s.Cipher == nil || !s.Cipher.IsV5() || len(payload) < 8+acrypto.KeySize {
		return
	}
	rid := binary.BigEndian.Uint32(payload[0:4])
	targetGen := binary.BigEndian.Uint32(payload[4:8])
	var peerPub [acrypto.KeySize]byte
	copy(peerPub[:], payload[8:8+acrypto.KeySize])
	pqEncap := payload[8+acrypto.KeySize:]

	s.pqRatchetMu.Lock()
	defer s.pqRatchetMu.Unlock()
	curGen, _ := s.Cipher.CurrentEpoch()
	if targetGen <= curGen || targetGen <= s.serverMaxStagedPQGen {
		return // Duplicate/overlapping FrameRatchetInit: NEVER overwrite already-staged targetGen!
	}

	skp, err := acrypto.GenerateKeyPair()
	if err != nil {
		return
	}
	priv, err := ecdh.X25519().NewPrivateKey(skp.Private[:])
	if err != nil {
		return
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPub[:])
	if err != nil {
		return
	}
	dhSecret, err := priv.ECDH(pub)
	if err != nil {
		return
	}
	defer clear(dhSecret)

	var pqSecret, pqCT []byte
	switch len(pqEncap) {
	case acrypto.MLKEM1024EncapKeySize:
		pqSecret, pqCT, err = acrypto.EncapsulatePQ1024(pqEncap)
	case acrypto.MLKEM768EncapKeySize:
		pqSecret, pqCT, err = acrypto.EncapsulatePQ(pqEncap)
	}
	if err != nil {
		return
	}
	defer clear(pqSecret)

	// Step 2: Stage BOTH directions for targetGen on server WITHOUT switching send key yet!
	if err := s.Cipher.StagePQAsymmetricRatchet(targetGen, dhSecret, pqSecret); err != nil {
		return
	}
	s.serverMaxStagedPQGen = targetGen

	// Reply FrameRatchetAck: ratchetID(4) || targetGen(4) || srvX25519Pub(32) || pqCiphertext
	ack := make([]byte, 8+acrypto.KeySize+len(pqCT))
	binary.BigEndian.PutUint32(ack[0:4], rid)
	binary.BigEndian.PutUint32(ack[4:8], targetGen)
	copy(ack[8:8+acrypto.KeySize], skp.Public[:])
	copy(ack[8+acrypto.KeySize:], pqCT)
	_ = s.sendOnCarrier(src, &proto.Frame{
		Type:    proto.FrameRatchetAck,
		Payload: ack,
	}, 0, true)
}

func (s *Session) handleRatchetAck(payload []byte) {
	if s.IsServer || s.Cipher == nil || !s.Cipher.IsV5() || len(payload) < 8+acrypto.KeySize {
		return
	}
	rid := binary.BigEndian.Uint32(payload[0:4])
	targetGen := binary.BigEndian.Uint32(payload[4:8])
	var srvPub [acrypto.KeySize]byte
	copy(srvPub[:], payload[8:8+acrypto.KeySize])
	pqCT := payload[8+acrypto.KeySize:]

	s.pqRatchetMu.Lock()
	pending, ok := s.pendingRatchet[rid]
	if ok {
		delete(s.pendingRatchet, rid)
	}
	s.pqRatchetMu.Unlock()
	if !ok || pending.targetGen != targetGen {
		return
	}
	defer s.pqRatchetInFlight.Store(false)

	priv, err := ecdh.X25519().NewPrivateKey(pending.x25519.Private[:])
	if err != nil {
		return
	}
	pub, err := ecdh.X25519().NewPublicKey(srvPub[:])
	if err != nil {
		return
	}
	dhSecret, err := priv.ECDH(pub)
	if err != nil {
		return
	}
	defer clear(dhSecret)

	var pqSecret []byte
	if pending.pq1024 != nil && len(pqCT) == acrypto.MLKEM1024CiphertextSize {
		pqSecret, err = pending.pq1024.Decapsulate(pqCT)
	} else if pending.pq768 != nil && len(pqCT) == acrypto.MLKEM768CiphertextSize {
		pqSecret, err = pending.pq768.Decapsulate(pqCT)
	}
	if err != nil {
		return
	}
	defer clear(pqSecret)

	// Step 3: Stage both directions, broadcast FrameRatchetCommit on ALL carriers, then switch client send key!
	if err := s.Cipher.StagePQAsymmetricRatchet(targetGen, dhSecret, pqSecret); err != nil {
		return
	}
	s.broadcastRatchetCommitAndSwitch(rid, targetGen)
}

func (s *Session) handleRatchetCommit(payload []byte) {
	if s.Cipher == nil || !s.Cipher.IsV5() || len(payload) < 8 {
		return
	}
	rid := binary.BigEndian.Uint32(payload[0:4])
	targetGen := binary.BigEndian.Uint32(payload[4:8])
	_ = s.Cipher.PromoteRecvPQRatchet(targetGen)

	// Server echoes FrameRatchetCommit across all carriers and commits its server->client send key!
	if s.IsServer {
		curSendGen, _ := s.Cipher.CurrentEpoch()
		if curSendGen < targetGen {
			s.broadcastRatchetCommitAndSwitch(rid, targetGen)
		}
	}
}

func (s *Session) broadcastRatchetCommitAndSwitch(rid, targetGen uint32) {
	s.rekeyMu.Lock()
	defer s.rekeyMu.Unlock()

	curGen, _ := s.Cipher.CurrentEpoch()
	if curGen >= targetGen {
		return
	}
	var commitPayload [8]byte
	binary.BigEndian.PutUint32(commitPayload[0:4], rid)
	binary.BigEndian.PutUint32(commitPayload[4:8], targetGen)

	s.carrierMu.RLock()
	carriers := append([]carrier.Conn(nil), s.carriers...)
	s.carrierMu.RUnlock()
	for _, c := range carriers {
		_ = s.sendOnCarrier(c, &proto.Frame{
			Type:    proto.FrameRatchetCommit,
			Payload: commitPayload[:],
		}, 0, true)
	}
	_ = s.Cipher.CommitSendPQRatchet(targetGen)
}
