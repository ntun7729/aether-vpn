# Aether v5 "PHANTOM" Protocol & All-Transport Upgrade — Technical Design Specification

**Date:** 2026-12-04  
**Target Release:** `v10.0.0`  
**Scope:** Core Protocol (`core/crypto`, `core/proto`, `core/session`, `core/carrier`), Exit Server & Dashboard (`cmd/aether-server`), Cloudflare Worker Edge (`cf-worker`), CLI (`cmd/aether-client`), Mobile Go Engine (`mobile`), Android App (`android`), Desktop compilation parity (`desktop`).

---

## 1. Intent & Why

AetherVPN `v9.0.4` already offers 13 transports, ML-KEM-1024 hybrid handshakes, ChaCha20 outer wire masking, SNI record splitting, traffic morphing, and multi-carrier striping. However, five structural ceilings remain:

1. **No session-layer recovery:** `FrameSessionAck` is declared in `core/proto/frame.go` but never implemented. If any carrier socket dies mid-download or during Wi-Fi ↔ 5G roaming, in-flight frames are dropped and active TCP streams reset after `ReorderStallTimeout`.
2. **Cleartext outer sequence metadata & 1-RTT startup:** Every packet still prepends an unencrypted 8-byte monotonic sequence number outside AEAD, and reconnects/roaming pay a full 1-RTT handshake before `StreamOpen` can be sent.
3. **Timer-only symmetric rekeying:** Keys only rotate on a coarse minute timer with no in-band post-quantum asymmetric ratchet (no Post-Compromise Security if RAM state is ever compromised).
4. **Static symmetric carriers & TLS-in-TLS fingerprinting:** Every carrier sticks to one transport with symmetric bidirectional flow, 1-to-1 frame-to-packet mapping, and uniform `0..255B` padding — leaving flow-correlation and TLS-in-TLS length signatures exposed to ML-based DPI.
5. **Legacy transport fingerprints & uneven feature coverage:** Existing transports still carry identifiable artifacts (`Sec-WebSocket-Protocol: aether.v2` in `wsh2`, `/aether.v1.SyncService/Tunnel` in `grpc`, static `0xABCD` + `cdn.edgeapi.net` in `doh`, fixed `mid+6` SNI split in `fragment.go`, and missing `WireMask` on `ws`, `h3`, `media`, `range`, `pulse`, `doh`).

**Goal:** Build **Aether v5 "PHANTOM"** — a unified 9-pillar next-generation protocol that outperforms every existing combination on **stealth, speed under loss, latency/QoS, and zero-drop resilience** — AND upgrade all 13 existing transports so every transport benefits from the new engine and drops legacy fingerprints.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **100% Railway + Cloudflare Worker Edge Compatible:** Every transport, including `phantom`, operates strictly over valid TLS 1.3 / HTTP/1.1 / HTTP/2 / HTTP/3 / WebSocket on port 443. Zero raw-VPS requirement.
- **100% Backward-Compatible:** A `v10.0.0` server seamlessly accepts legacy `v1–v4` clients (`proto.Version == 1`) alongside `v5` PHANTOM clients (`proto.Version == 5`), and legacy paths (`/ws/sync`, `/aether.v1.SyncService/Tunnel`) continue to work.
- **Zero-Drop Carrier Failover:** Killing 1..N−1 active carriers mid-download causes **0** TCP stream resets via session-layer SACK + bounded retransmission ring.
- **Zero-Overhead Clean-Link Performance:** On lossless links, adaptive FEC runs at 0% parity overhead; BBR-style pacing + 4-Tier WFQ keeps interactive DNS/gaming latency flat even under 100% download saturation.
- **Zero Production Log Noise:** `cmd/aether-server` emits 0 stdout/stderr log lines unless `DEBUG_LOGS=1`.

### Non-Goals
- Bare-metal raw UDP / stolen-cert REALITY sockets (incompatible with Railway/Cloudflare).
- Desktop GUI redesign (keep `desktop/` compiling, passing `go vet` and `go test -race`, and supporting new synced config fields without regressions).
- Breaking `cf-worker/wrangler.toml` routes or `ORIGIN_POOL`.

### Anti-Goals (Failure Conditions)
- Any transport regression on Railway Singapore or Cloudflare Edge (`sync.novv.tech`).
- Throughput regression vs `v9.0.4` on clean links (e.g., FEC or coalescing throttling clean bulk downloads).
- Data races (`go test -race ./...` must be 100% clean) or unbounded memory growth in retransmit/FEC/coalesce buffers.
- Active-probing oracle: invalid/replayed PHANTOM auth MUST NEVER return `401`/`403` or distinctive reset timing.

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
|---|---|---|---|
| **A: Aether v5 "PHANTOM"** | Full 9-pillar upgrade (encrypted headers + 0-RTT tickets + PQ Double-Ratchet + session SACK/retransmit + adaptive cross-carrier XOR-FEC + polymorphic asymmetric swarm + coalescing/Markov shaping + TOTP paths/honey-trap + PathBrain bandit + 4-Tier WFQ) + upgrades to all 13 existing transports | Largest codebase change across all layers; ~2–4% CPU for HP/SACK/FEC | **Selected (User Approved)** |
| **B: MIRAGE (Mimicry Only)** | Pure HTTP/HLS/JSON application-layer camouflage on top of v4 | 15–35% bandwidth overhead; still drops streams on carrier death | Rejected |
| **C: HYPERION (Raw UDP/REALITY)** | Bare-metal UDP/QUIC + borrowed-cert REALITY | Incompatible with Railway & Cloudflare Edge | Rejected |

---

## 4. Detailed Architecture — The 9 Pillars of Aether v5 "PHANTOM"

### Protocol Version Negotiation & Wire Compatibility
- `proto.Version = 1` (legacy v1–v4) remains untouched for existing clients.
- `proto.VersionV5 = 5` signals full PHANTOM v5 capabilities in `ClientHello.Version`.
- **Clean v5 `ClientHello` Flags (Zero Bit Collision):** When `Version == 5`, `buf[1]` uses a dedicated v5 bit layout: `bits 0..1` = Mode (`0=NewSession`, `1=AttachCarrier`, `2=ZeroRTT`), `bit 2` = `FlagBlindedSID`, `bit 3` = `FlagPQHybrid`, `bits 4..7` = `CipherID`. Legacy `Version == 1` parsing is untouched.
- **Rolling-Upgrade `v10` Client ↔ `v9` Server Auto-Downgrade:** If a `Version == 5` initial handshake receives EOF/rejection on dial, `ClientManager` transparently retries once with `Version == 1` (v4) so `v10` clients still connect seamlessly to older `v9` servers.
- **`CipherNone` (`fast` profile) Handling:** When `CipherNone` (`tagSize == 0`) is selected, the outer wire layer uses v1 pass-through framing (preserving raw `fast` throughput with 0 header-protection overhead) while still benefiting from v5 session-layer SACK, 4-Tier WFQ, and `PathBrain`. All AEAD ciphers (`xchacha20-poly1305`, `aes-256-gcm`, `aes-128-gcm`, `chacha20-poly1305`) use full v5 encrypted header protection.
- When `Version == 5` is negotiated, BOTH endpoints enable:
  - Encrypted Packet Headers (Pillar 1)
  - Continuous Symmetric + Asymmetric Double Ratchet (Pillar 2)
  - Session-Layer SACK + Retransmission Ring (Pillar 3)
  - Adaptive Cross-Carrier XOR-FEC (Pillar 4)
  - Multi-Frame Coalescing `FrameBundle` (Pillar 6)
  - 4-Tier WFQ Scheduler (Pillar 9)
- **Universal Benefit:** Even if the user selects an existing transport (`ws`, `h3`, `xhttp`, `media`, `grpc`, `hybrid`, etc.), connecting a v10 client to a v10 server automatically negotiates `proto.VersionV5` and gets Pillars 1, 2, 3, 4, 6, and 9 automatically! Selecting transport = `phantom` additionally activates Pillars 5, 7, and 8 (Polymorphic Asymmetric Swarm, TOTP-Rotating Endpoints, and Autonomous `PathBrain`).

---

### Pillar 1: Zero-Metadata Wire Format (QUIC-Style Header Protection) + 0-RTT Resumption Tickets

#### 1A. Encrypted Outer Packet Header (`core/crypto/phantom_wire.go`)
Legacy v1–v4 wire packet layout:
```
[ seq (8B CLEARTEXT) ][ AEAD(frame || padding) ][ tag (16B) ]
```
PHANTOM v5 wire packet layout (for all AEAD ciphers):
```
[ maskedHdr (12B) ][ AEAD_ciphertext (N B) ][ tag (16B) ]
```
Where the 12-byte plaintext header before masking is:
- `flags (1B)`:
  - bits `0..1`: packet class (`0=normal`, `1=fec_parity`, `2=0rtt_early`, `3=reserved`)
  - bit `2`: `reliable` (payload carries a 4-byte/8-byte session `reliableSeq` envelope)
  - bit `3`: `bundled` (payload is a `FrameBundle` of coalesced frames)
  - bits `4..7`: random salt nibble (4 bits of CSPRNG noise per packet)
- `epochByte (1B)`: packs `pqGen (top 4 bits, uint8(pqEpoch & 0x0F))` | `symLow (bottom 4 bits, uint8(symEpoch & 0x0F))` — unambiguously separates symmetric KDF steps from PQ-ratchet generations!
- `seq (6B)`: 48-bit big-endian monotonic outer AEAD packet sequence number (max $2^{48}-1 \approx 2.8 \times 10^{14}$ packets per session — never wraps, used for AEAD nonce + replay filter, strictly independent of `reliableSeq`)
- `padHint (2B)`: random decoy / AAD binding salt
- `payloadLen (2B)`: uint16 ciphertext payload length

**Header Protection Masking (QUIC RFC 9001 §5.4 & §6 style):**
- Derive a **session-constant** per-direction 32-byte `hpKey` alongside initial `sendKey`/`recvKey` in HKDF-v5 (`"aether-v5-hp-c2s"` / `"aether-v5-hp-s2c"`). Keeping `hpKey` constant across symmetric/PQ key rotations (exact QUIC RFC 9001 §6 model) guarantees **O(1) single-pass unmasking** with zero trial-decryption CPU DoS and zero epoch ambiguity! (0-RTT early packets use `earlyHPKey` derived from the ticket master secret only during the pre-`ServerHello` window.)
- Sample 12 bytes from the AEAD **tag** (`sample := tag[0:12]`, cryptographically uniform random output of Poly1305/GHASH).
- Compute `mask := ChaCha20(hpKey, nonce=sample, counter=1)[:12]` (stack-allocated, zero heap allocs).
- XOR `maskedHdr = plainHdr ^ mask`.
- **AAD:** The plaintext 12-byte header is passed as AEAD Additional Authenticated Data (AAD), so tampering with any bit of the masked header causes AEAD failure.
- **Receiver unmask:** Read `sample := pkt[len(pkt)-16 : len(pkt)-4]`, unmask `pkt[0:12]` in O(1), read `(pqGen, symLow, seq, flags)`, select exact epoch AEAD key, verify replay filter, and AEAD-Open with `plainHdr` as AAD!

#### 1B. 0-RTT Encrypted Resumption Tickets (`core/crypto/ticket.go`)
- After a full v5 ML-KEM-1024 + X25519 handshake completes, the server sends `FrameTicket` (`0x0E`) containing an opaque encrypted ticket blob (`~112 bytes`):
  - Server encrypts `(sessionMasterSecret[32], cipherID[1], pqLevel[1], issuedAt[8], ticketID[16])` using `XChaCha20-Poly1305` keyed with `ticketKey = HKDF(PSK, "aether-v5-ticket-v1")`.
  - **Ticket TTL & Replay Safety:** **1-hour TTL**; tickets are **single-use** (evicted on use in `ticketReplayGuard` keyed by `ticketID`), stored **in-memory** inside `ClientManager` for instant roaming/reconnects (never written plaintext to disk).
- **0-RTT Reconnect / Roaming Flow & Transparent Fallback:**
  - Client sends `ClientHello(Version=5, Mode=ModeZeroRTT)` carrying `Ticket` + fresh ephemeral X25519 + ML-KEM public keys, and may immediately send up to **64 KB of idempotent early frames** (`FrameStreamOpen`, DNS queries) encrypted under `earlyKey = HKDF(sessionMasterSecret, ticketNonce, "aether-v5-0rtt")`, retaining a copy in an early-data fallback buffer.
  - `ServerHello` carries an explicit `EarlyDataAccepted` flag (`0x01`).
  - If accepted: zero extra RTT; server already opened the streams!
  - If rejected (expired/replayed/restarted server): server discards early packets and completes the normal 1-RTT v5 handshake; client sees `EarlyDataAccepted == false` and transparently replays its buffered early frames (including DNS/UDP) under the newly established 1-RTT v5 keys with **zero user-visible error**.
  - Parallel `attachExtraCarrier` dials wait until the primary carrier's `ServerHello` confirms the session ID, eliminating pre-`ServerHello` `ErrUnknownSession` races.

---

### Pillar 2: Post-Quantum Double-Ratchet (`core/crypto/ratchet.go`)

Two nested ratchets operate seamlessly inside `SessionCipher` (v5 mode):

1. **Fast Symmetric KDF Chain (Automatic, 0-RTT, Every 16 MiB OR 90 seconds):**
   - Each direction tracks `symEpoch uint32`, `epochBytes uint64`, and `epochStartedAt time.Time`.
   - When `epochBytes >= 16 MiB` or `time.Since(epochStartedAt) >= 90s`, sender advances `symEpoch++` and derives:
     ```
     nextChainKey, nextAEADKey, nextSalt = HKDF(curChainKey, "aether-v5-sym-ratchet" || uint32(pqGen) || uint32(symEpoch))
     ```
   - Receiver reads `(pqGen, symLow)` directly from the O(1)-unmasked header. If `pqGen == recvPQGen` and `symLow` is 1..4 steps ahead of `recvSymEpoch`, receiver derives the matching symmetric key (retaining up to 4 previous epochs for 12s for out-of-order multi-carrier packets) and decrypts with **0 packet loss and 0 extra wire bytes**!

2. **Asymmetric Post-Quantum Ratchet (Client-Initiated 3-Step Atomic Commit, Every 128 MiB OR 10 min):**
   - **Client-initiated only** (completely eliminates dual-initiation glare!).
   - New frame types in `core/proto/frame.go`:
     - `FrameRatchetInit = 0x0F`: `ratchetID(4B) || ephX25519Pub(32B) || pqEncapKey(0|1184|1568B)` (Client → Server, Tier 0 reliable).
     - `FrameRatchetAck = 0x10`: `ratchetID(4B) || ephX25519Pub(32B) || pqCiphertext(0|1088|1568B)` (Server → Client, Tier 0 reliable). Server stages `pendingPQSecret[ratchetID]` WITHOUT switching keys yet!
     - `FrameRatchetCommit = 0x13`: `ratchetID(4B) || newPQGen(4B)` (sent on ALL active carriers before switching send key!).
   - **3-Step Zero-Overtaking Switch:**
     1. Client sends `FrameRatchetInit`.
     2. Server computes `(dhSecret, pqSecret, pqCT)`, stages `nextPQRoot` for `pqGen + 1` in `stagedRecvPQ[pqGen+1]` AND `stagedSendPQ[pqGen+1]`, and replies `FrameRatchetAck`.
     3. Client computes the identical `(dhSecret, pqSecret)`, installs `stagedRecvPQ[pqGen+1]`, sends `FrameRatchetCommit(ratchetID, pqGen+1)` on ALL carriers, and atomically switches its send direction to `(pqGen+1, symEpoch=0)`!
     4. Server receives `FrameRatchetCommit` (or sees `pqGen == recvPQGen+1` when `stagedRecvPQ[pqGen+1]` is ready — zero carrier-kill race even if a data packet overtakes the commit on Carrier B!), promotes its recv key, sends `FrameRatchetCommit(ratchetID, pqGen+1)` on ALL carriers, and switches its send direction to `(pqGen+1, symEpoch=0)`!
   - Full Signal-class **PQ Forward Secrecy + Post-Compromise Security** with zero packet loss and zero cross-carrier overtaking races!

---

### Pillar 3: True Session-Layer SACK & Bounded Retransmission Ring (`core/session/reliable.go`)

- **Dedicated Sequence Space (Zero Collision):**
  - Reliable v5 packets (`flags.reliable == 1`) carry an explicit 8-byte `reliableSeq` inside the encrypted payload header (`[reliableSeq(8B)][frame or FrameBundle]`), completely independent of outer `pktSeq` (AEAD nonce) and `Frame.Seq` (per-stream order / striping mode). Retransmitted frames get a brand-new outer `pktSeq` (fresh AEAD nonce) while keeping the exact same `reliableSeq`!
  - Unreliable frames (`FrameUDPPacket`, `FramePing`, `FramePong`, `FrameChaff`, `FrameSessionAck`, `FrameFECParity`) set `flags.reliable == 0` and bypass the retransmit ring completely.
- **High-BDP Bounded Retransmission Ring (`retransmitRing`):**
  - Bounded at **`MaxRetransmitBytes = 16 MiB` OR `2048` frames** (matching `InitialStreamWindow = 16 MiB`, so clean high-BDP links NEVER hit ring backpressure!).
  - If all carriers stall completely and the ring hits `16 MiB / 2048` frames, senders apply **soft backpressure** (wait on condition variable) rather than evicting unacked frames — guaranteeing 100% zero-drop failover without unbounded RAM growth!
  - **Instant Carrier-Death Fast Replay:** Inside `removeCarrier(deadCarrier)`, immediately scan unacked entries where `sentCarrierID == deadCarrier.CarrierID()` and re-queue them onto a healthy surviving carrier in **<1 ms**.
- **Wide SACK + Delivery-Rate Feedback (`FrameSessionAck = 0x09`):**
  - Payload: `cumAck (8B)` + `sackBitmapLo (8B)` + `sackBitmapHi (8B)` (**128-packet SACK horizon** beyond `cumAck`) + `rxRateBps (4B)` = 28 bytes.
  - Emitted piggybacked inside coalesced bundles or every 16 reliable packets / 25 ms max delay.
  - Fast-retransmit on ≥3 higher SACKed packets OR adaptive `RTO = clamp(2*SRTT + 4*RTTVAR, 150ms, 1500ms)` onto a different surviving carrier (up to `maxRetransmits = 6`).
- **Receiver Deduplication:** Session-level 2048-bit sliding `reliableRxFilter` guarantees every retransmitted `reliableSeq` is delivered **exactly once**!

---

### Pillar 4: Adaptive Cross-Carrier XOR-FEC + BDP Delivery-Rate Pacing (`core/session/fec.go`, `core/session/pacer.go`)

#### 4A. Adaptive Block XOR-FEC (`FrameFECParity = 0x11`)
- **Layer & Size Safety:** Operates on **inner plaintext payloads** (protecting both reliable frames AND latency-sensitive UDP datagrams `<= 1400 B`!).
  - When `fec_mode == "auto"` and link is clean (`lossRate < 1.5%` and `jitterMs < 35ms`): **FEC is OFF (0% overhead, full `60 KB` chunks)**.
  - When loss/jitter rises (`lossRate >= 1.5%` or `jitterMs >= 35ms`, or `fec_mode == "always"`): dynamically caps FEC-protected chunk size at **`32 KB`** (so `FrameFECParity` = `15B + 32KB` is ALWAYS safely `< MaxPayloadSize = 65535`!) and activates `K = 8` (12.5% parity) or `K = 4` (25% parity when `lossRate >= 5%` or `jitterMs >= 80ms`).
- **Cross-Carrier Parity Diversity:**
  - Groups `K` consecutive FEC-tagged inner payloads (`groupID uint32`, `idx 0..K-1`, `origLen uint16`) and computes bitwise XOR across them.
  - Sends `FrameFECParity` (`groupID(4B) || k(1B) || flags(1B) || maxLen(2B) || xorPayload`) over a **sibling carrier** (`carrierID != dataCarrierID`) whenever ≥2 carriers are active.
  - If any 1 packet in the group is lost on Carrier A, Receiver XORs the `K-1` received payloads + Parity from Carrier B and recovers the exact inner payload in **0 extra RTT**!
  - Bounded receiver FEC table: max 16 active groups (~1 MB RAM cap).

#### 4B. BBR-Inspired Delivery-Rate Pacer (`core/session/pacer.go`)
- Uses `rxRateBps` reported in `FrameSessionAck` (plus local `carrierRateBps` drain rate) and per-carrier `baseRTTNs` to pace writes smoothly (`pacingRate = 1.25 * deliveryRate`, bounded by healthy `QueueLen < 6`), preventing TCP/HTTP2 `SO_SNDBUF` bufferbloat under multi-carrier striping.

---

### Pillar 5: Polymorphic Asymmetric Carrier Swarm (`core/carrier/phantom.go` + `pool.go`)

- New transport name: **`"phantom"`** (plus 1-tap flagship Protocol Profile **`"phantom"`**).
- **Endpoint-Aware Heterogeneous Swarm Pool:**
  - When a QUIC/H3-capable CDN edge endpoint (e.g., Cloudflare Worker `sync.novv.tech`) is configured alongside TCP-only Railway, `phantom` promotes the H3-capable endpoint (same behavior as `h3` in `pool.go`) so all 4 heterogeneous slots run natively on one session:
    - Slot 0: `h3` (QUIC/HTTP3)
    - Slot 1: `ws` (WebSocket)
    - Slot 2: `media` (MP4/WebM HTTP/2 stream)
    - Slot 3: `xhttp` (HTTP/1.1/H2 dual-socket)
  - When ONLY a TCP-only endpoint (direct Railway, no CF Edge) is configured — or if UDP/443 is blocked by the user's ISP — Slot 0 automatically adapts to `h2` (`h2` + `ws` + `media` + `xhttp`), giving a full 4-transport polymorphic swarm with zero dial errors!
- **Asymmetric Split-Path Routing:**
  - Carriers are dynamically biased (`UL`, `DL`, or `BOTH`) and announced via `FramePathHint = 0x12` (`[]uint64 preferredDLCarrierIDs`), so bulk downloads flow predominantly over `h3`/`media` while uplinks flow predominantly over `ws`/`xhttp` — breaking symmetric flow-correlation ML DPI!
- **Jittered Continuous Carrier Rotation:**
  - Rotates 1 carrier at a time every `60–150s` (randomized) via Make-Before-Break + SACK fast replay — zero dropped streams.

---

### Pillar 6: Multi-Frame Packet Coalescing + Markov Web-Flow Shaping (`core/session/coalesce.go` + `core/session/shaper.go`)

#### 6A. `FrameBundle` Coalescing
- When `flags.bundled == 1`, the AEAD plaintext contains back-to-back length-prefixed frames: `[u16 len1][frame1][u16 len2][frame2]...`
- **Zero-Lag Bulk Bypass:** Large frames (`>= 4 KB`) flush **immediately** (0 ms latency penalty on downloads/uploads). Tiny frames (`SessionAck`, `WindowUpdate`, `StreamOpen`, DNS, tiny ACKs `< 1200 B`) coalesce inside a **2 ms micro-window** (cutting packet count 40–65% on interactive traffic).

#### 6B. Hybrid Markov Web-Flow Shaping (`morph_mode = "phantom"`)
- Applies a 4-state Markov model (`Idle`, `RequestBurst 256–640B`, `TLSRecord 1200–1420B`, `BulkSegment 36–60KB`) so **zero clean-link throughput regression** occurs:
  - **Interactive & TLS-in-TLS protection (`st.txBytes < 64 KB`):** Inner TLS ClientHello records (`0x16 0x03`) are automatically split across 2–3 randomized Markov outer quantums, erasing website/TLS-in-TLS fingerprints where they actually occur!
  - **Bulk throughput graduation (`st.txBytes >= 64 KB`):** Smoothly scales to jittered `36–60 KB` CDN-segment chunks — keeping sustained bulk throughput at `>= v9.0.4` speed while avoiding uniform fixed-size chunk signatures!

---

### Pillar 7: HMAC-TOTP Rotating Endpoints + Active-Probe Honey-Trap Defense

#### 7A. Deterministic Time-Rotating Camouflage Paths (`core/carrier/totp_path.go`)
- Every **5-minute epoch** (`ep = floor(unix / 300)`), client & server derive 4 authentic-looking API/CDN paths from `PSK`:
  - `tag = hex(HMAC-SHA256(PSK, "aether-totp-path-v1:" || uint64(ep) || ":" || slot)[:6])` (12 hex chars)
  - Templates: `/v3/cdn/<tag>/chunk`, `/api/v2/metrics/<tag>`, `/assets/js/<tag>.mjs`, `/static/media/<tag>.m4s`
- **Cloudflare Worker (`cf-worker/src/index.js`) Support:**
  - Add regex allow-listing for those 4 path templates (+ optional transport suffixes `/h2|/h3|/quic|/xhttp|/grpc|/rpc|/wsh2|/asset|/media|/range|/pulse|/doh|/cfg`) without needing `PSK` in the Worker!
  - Railway's `matchTunnelRoute()` validates the 12-hex HMAC tag across `epoch-1, epoch, epoch+1` (15-min skew tolerance) in constant time.

#### 7B. Constant-Time Active-Probe Honey-Trap (`cmd/aether-server/main.go` + `cf-worker/src/index.js`)
- **Pre-Upgrade HTTP Honey-Trap:** Any HTTP request with an invalid/expired TOTP tag, unknown path, invalid `/cfg` HMAC, or missing/malformed upgrade headers waits a random `8–35 ms` jitter and serves the authentic decoy HTML / reverse-proxy page with HTTP `200 OK` (or standard `404` for `.mjs`/`.m4s`) — NEVER `401`/`403`!
- **Post-Upgrade Auth Failure:** After `101`/`200` is committed, invalid/replayed `ClientHello` waits `8–35 ms` jitter and closes silently without error payloads.
- **Cloudflare Worker Parity (No Cooldown DoS / Oracle):** In `cf-worker/src/index.js`, if a WebSocket upgrade request receives an HTTP `<500` non-`101` response from Railway (such as Railway's `200 OK` Honey-Trap decoy), the Worker returns that decoy response directly and does **NOT** mark the healthy origin into `originCooldownUntil`!

---

### Pillar 8: Autonomous Adaptive Path Brain (`core/session/pathbrain.go`)

- Runs an **Exponentially-Weighted UCB / Thompson-style Multi-Armed Bandit** over the candidate transports (`h3`, `ws`, `media`, `xhttp`, `h2`, `grpc`) in `phantom` (and `hybrid`/`auto`) mode:
  - Every 2 seconds, computes per-carrier reward:
    $$\text{score}(c) = \frac{\log_2(1 + \text{goodput}_{\text{kbps}}) \cdot (1 - \text{lossRate})}{1 + \text{p95Jitter}_{\text{ms}} / 50 + \text{bloat}_{\text{ms}} / 100}$$
  - Applies a `0.15` exploration bonus for under-sampled transports so if an ISP lifts a throttle or Wi-Fi changes to 5G, `PathBrain` rediscovers faster transports automatically!
  - Automatically biases scheduling weight toward top-scoring carriers AND chooses the winning transport when rotating/replacing degraded carriers.
  - Exposes live per-transport bandit scores in `ClientManager.Stats()` so Android Diagnostics & Quantum HUD can display why `PathBrain` picked each path!

---

### Pillar 9: 4-Tier Weighted Fair Queueing (WFQ) Inside Session (`core/session/wfq.go`)

Replaces the current binary `highCh` / `bulkCh` split with a strict 4-tier session scheduler:
- **Tier 0 (Critical Control):** `FrameSessionAck`, `FramePing`/`Pong`, `FrameRekey`, `FrameRatchetInit`/`Ack`, `FrameTicket`, `FramePathHint`, `FrameConfigSync`, `FrameStreamRst`, `FrameFECParity`. *(Zero queueing delay — always preempts data.)*
- **Tier 1 (Interactive / Fast-Start):** DNS (`UDP:53`), `FrameStreamOpen`, `FrameWindowUpdate`, AND the **first 32 KB** of every new TCP stream (`st.txBytes < 32768`, covering TLS handshakes + HTTP headers + small API/webpage fetches!).
- **Tier 2 (Real-Time UDP):** Gaming, VoIP, QUIC/UDP flows (`port != 53`).
- **Tier 3 (Bulk Flows):** Sustained TCP streams after their first 32 KB (downloads, uploads, video streaming), fair-queued round-robin across streams so one giant download never starves another tab.

---

## 5. Upgrades to ALL 13 Existing Transports

In addition to every transport automatically inheriting **PHANTOM v5** (Pillars 1, 2, 3, 4, 6, 9) whenever both sides speak `v5`, we directly upgrade every existing transport:

| Transport(s) | Concrete Audit Findings Fixed / Upgraded in v10.0.0 |
|---|---|
| **`ws`** (`ws.go`) | Add `WireMask` outer stream masking support; upgrade handshake to support v5 0-RTT first-flight + TOTP paths. |
| **`h3`, `quic`** (`h3.go`) | Add `WireMask` outer masking on H3 stream bodies; honor TOTP paths; expose explicit server `X-Aether-Datagrams` capability cleanly; smooth BDP uplink pacing. |
| **`wsh2`** (`turbo.go`) | Remove identifying `Sec-WebSocket-Protocol: aether.v2` header → use neutral `sync.v2` (server accepts both for backward compat!). |
| **`grpc`** (`turbo.go` + `server`) | Add stealth default gRPC route `/telemetry.v2.EventIngest/Stream` (replacing `"aether"` in path; server still accepts `/aether.v1.SyncService/Tunnel` for backward compat!). |
| **`asset`** (`turbo.go`) | Randomize RIFF WebP header size per connection (no static `0x7FFFFFFF`) and vary WebP chunk padding (`VP8X`/`VP8L`/`VP8 `) instead of static 0-byte `JUNK` keepalives. |
| **`h2`, `xhttp`, `rpc`** (`turbo.go`) | Add TOTP path support, randomized keepalive interval jitter (`12–28s` instead of fixed timer), and unified v5 framing. |
| **`media`** (`media.go`) | Add `WireMask` support; remove literal `&p=cdn_video` / `&p=google_video` fingerprint from query strings (use neutral numeric `fmt`/`itag` mapping on server while accepting legacy `p=` param for backward compat!); randomize session query tokens (`sq`, `rn`). |
| **`doh`** (`burst.go`) | Eliminate static `0xABCD` DNS transaction ID & static `cdn.edgeapi.net` QNAME! Generate fresh random 16-bit DNS ID per POST and rotate realistic QNAMEs (`edge-telemetry.cdn-api.net`, `metrics-v2.cloudassets.org`, etc.), parsing RFC 1035 question length dynamically on server (100% backward-compatible with v9 clients!). Add `WireMask` support. |
| **`range`, `pulse`** (`burst.go`) | Add `WireMask` support; jitter HTTP `Range: bytes=start-end` window sizes (`64KB..256KB`) instead of fixed `192KB` multiples; add TOTP path support. |
| **`fragment.go`** (All TCP transports) | Randomize `cut2` offset (`mid + rand(3..12)`) instead of hardcoded `mid + 6` to eliminate fixed 2nd TLS record length fingerprint. |
| **`hybrid`, `auto`** (`pool.go`) | Upgrade `hybrid` and `auto` to use `PathBrain` live bandit scoring + 4-Tier WFQ + SACK failover! |

---

## 6. Sync Config, Telemetry, Server & Android Integration

### New Synced Config Fields (`SyncConfig` / `SyncPatch` / `ConfigStore.kt` / `dashboard.go` / `cmd/aether-client`)
- `transport`: adds `"phantom"` (and `protocol_profile` adds `"phantom"` 1-tap flagship preset: `transport=phantom, cipher=xchacha20-poly1305, pq_level=1024, wire_mask=true, record_split=true, morph_mode=phantom, striped_mode=smart, carriers=4, fec_mode=auto, totp_paths=true`).
- `fec_mode`: `"auto"` (default: 0% overhead on clean links, dynamic XOR-FEC under loss) | `"off"` | `"always"`
- `totp_paths`: `bool` (default `true` for `phantom`, optional toggle for any transport)
- `zero_rtt`: `bool` (default `true` — enables 0-RTT encrypted resumption tickets)
- `asymmetric_swarm`: `bool` (default `true` in `phantom` — splits UL/DL across separate carriers)
- `morph_mode`: adds `"phantom"` (Markov Web-Flow Shaping + TLS-in-TLS splitting) alongside `"off" | "https" | "video"`.

### Live Telemetry Additions (`SessionStats` / `mobile` / Android UI / Dashboard)
- `protocol_version`: `5` (`PHANTOM v5`) vs `1` (`Legacy v4`)
- `ratchet_epoch`: current symmetric + asymmetric PQ ratchet epoch count
- `zero_rtt_used`: boolean whether 0-RTT resumed on this session
- `fec_recovered`: count of packets recovered in 0-RTT by XOR-FEC
- `sack_retransmits`: count of frames saved from carrier death / loss by SACK
- `wfq_active`: boolean + per-carrier `role` (`UL`/`DL`/`BOTH`) & `path_score` from `PathBrain`
- **Android UI (focus on Android, keep Desktop compiling cleanly):**
  - Add **"PHANTOM v5"** as the featured flagship Protocol Profile & Transport chip in `Protocol & Transport` (`MainActivity.kt`), plus toggles for `Adaptive XOR-FEC`, `0-RTT Resumption`, `HMAC-TOTP Rotating Paths`, and `Asymmetric Split-Path`.
  - Upgrade the **Quantum Pipeline Card** & **Diagnostics / Security Card** to show live `v5 PHANTOM`, `Ratchet Epoch #N`, `0-RTT`, `FEC Saved`, `SACK Saved`, and per-carrier `PathBrain` scores & `UL/DL` split badges!
  - Railway Web Dashboard (`dashboard.go`): bump `serverVersion = "10.0.0"`, expose the new PHANTOM v5 controls + live session badges (`v5`, `Ratchet`, `FEC`, `SACK`).

---

## 7. Phased Rollout & Verification Strategy

To keep every change testable, race-free, and verifiable with zero regressions:
- **Phase 1 (Crypto & Wire Format):** `proto.VersionV5`, new frame types (`0x0E..0x12`), `core/crypto/phantom_wire.go` (Header Protection), `core/crypto/ticket.go` (0-RTT Tickets + Replay Guard), `core/crypto/ratchet.go` (Symmetric + PQ Asymmetric Double-Ratchet), plus exhaustive unit & `-race` tests.
- **Phase 2 (Session Engine):** `core/session/reliable.go` (SACK + 4 MB Retransmit Ring + Instant Carrier-Death Replay), `core/session/fec.go` (Adaptive Cross-Carrier XOR-FEC), `core/session/pacer.go` (BDP Delivery-Rate Pacer), `core/session/coalesce.go` (`FrameBundle`), `core/session/shaper.go` (Markov Web-Flow + TLS-in-TLS Split), `core/session/wfq.go` (4-Tier WFQ), `core/session/pathbrain.go` (Autonomous Bandit Scheduler), plus simulated loss/carrier-kill/saturation `-race` tests.
- **Phase 3 (All 13 Existing Transports + PHANTOM Swarm + TOTP Paths + Edge Worker):** `core/carrier/totp_path.go`, `core/carrier/phantom.go`, upgrades to `ws.go`, `h3.go`, `turbo.go`, `media.go`, `burst.go`, `fragment.go`, `cf-worker/src/index.js`, and `cmd/aether-server/` (Honey-Trap + v5 handshake + Dashboard v10.0.0).
- **Phase 4 (Mobile, Android UI, CLI & Live Verification):** `mobile/mobile.go`, `cmd/aether-client/main.go`, `android/` (`ConfigStore.kt`, `MainActivity.kt`, `AetherHero3D.kt`, `DiagnosticsScreen.kt`, `build.gradle.kts` → `v10.0.0` / `versionCode = 41`), all 5 verification gates, deploy CF Worker + Railway Singapore, live `eth0` torture + speed + carrier-kill verification, CI APK + GitHub Release `v10.0.0`.

---

## 8. Left to the Builder (Implementation Details)
- Exact Go struct layouts, sync.Pool buffer sizing, and lock hierarchy (must maintain strict lock ordering so `go test -race ./...` passes cleanly).
- Exact Compose card styling/spacing in Android UI matching the existing v9 Quantum Glass design system.
- Exact `PathBrain` smoothing window constants (as long as score combines goodput, loss, jitter, and exploration bonus).
