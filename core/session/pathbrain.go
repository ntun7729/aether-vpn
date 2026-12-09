package session

import (
	"math"
	"sync"
)

// Carrier asymmetric split-path role tags (Pillar 5).
const (
	RoleBoth = "BOTH"
	RoleUL   = "UL"
	RoleDL   = "DL"
)

type transportArm struct {
	score   float64
	samples uint64
}

// PathBrain implements Pillar 8: an autonomous online contextual bandit (UCB-style) that scores
// live carriers and transports by goodput * (1 - loss) / (1 + jitter/50 + bloat/100) + exploration bonus,
// and coordinates Pillar 5 asymmetric UL/DL carrier role assignment.
type PathBrain struct {
	mu           sync.RWMutex
	arms         map[string]*transportArm
	carrierScore map[uint64]float64
	carrierRole  map[uint64]string
	preferredDL  map[uint64]struct{} // Server-side: client-hinted DL carriers via FramePathHint
	totalSamples uint64
}

func newPathBrain() *PathBrain {
	return &PathBrain{
		arms:         make(map[string]*transportArm, 8),
		carrierScore: make(map[uint64]float64, 8),
		carrierRole:  make(map[uint64]string, 8),
		preferredDL:  make(map[uint64]struct{}, 8),
	}
}

// ComputeCarrierReward scores a carrier from live telemetry (higher = healthier & faster).
func ComputeCarrierReward(goodputBps int64, lossRate float64, jitterMs, bloatMs int64, degraded bool) float64 {
	if degraded {
		return 0.05
	}
	kbps := float64(goodputBps) * 8.0 / 1000.0
	if kbps < 100 {
		kbps = 100 // Baseline prior before first bulk sample
	}
	if lossRate < 0 {
		lossRate = 0
	}
	if lossRate > 0.95 {
		lossRate = 0.95
	}
	if jitterMs < 0 {
		jitterMs = 0
	}
	if bloatMs < 0 {
		bloatMs = 0
	}
	denom := 1.0 + float64(jitterMs)/50.0 + float64(bloatMs)/100.0
	return math.Log2(1.0+kbps) * (1.0 - lossRate) / denom
}

// UpdateCarrier records a live telemetry reward observation for carrierID and its transport.
func (pb *PathBrain) UpdateCarrier(carrierID uint64, transport string, reward float64) {
	pb.mu.Lock()
	defer pb.mu.Unlock()
	if prev, ok := pb.carrierScore[carrierID]; ok {
		pb.carrierScore[carrierID] = prev*0.7 + reward*0.3
	} else {
		pb.carrierScore[carrierID] = reward
	}
	if transport != "" {
		arm, ok := pb.arms[transport]
		if !ok {
			arm = &transportArm{score: reward}
			pb.arms[transport] = arm
		} else {
			arm.score = arm.score*0.75 + reward*0.25
		}
		arm.samples++
		pb.totalSamples++
	}
}

// RecordDialFailure penalizes a transport arm whose carrier dial failed (e.g. blocked UDP/443 H3)
// so PathBrain UCB rotates toward working transports instead of repeatedly dialing a blocked one.
func (pb *PathBrain) RecordDialFailure(transport string) {
	if transport == "" {
		return
	}
	pb.mu.Lock()
	arm, ok := pb.arms[transport]
	if !ok {
		arm = &transportArm{score: 0.05}
		pb.arms[transport] = arm
	} else {
		arm.score = arm.score*0.6 + 0.02
	}
	arm.samples++
	pb.totalSamples++
	pb.mu.Unlock()
}

// CarrierScore returns the latest PathBrain score for a carrier (or 1.0 default).
func (pb *PathBrain) CarrierScore(carrierID uint64) float64 {
	pb.mu.RLock()
	sc, ok := pb.carrierScore[carrierID]
	pb.mu.RUnlock()
	if !ok {
		return 1.0
	}
	return sc
}

// PickBestTransport selects the highest UCB-scored transport from candidates for carrier rotation/healing.
func (pb *PathBrain) PickBestTransport(candidates []string) string {
	if len(candidates) == 0 {
		return "ws"
	}
	pb.mu.RLock()
	defer pb.mu.RUnlock()
	best := candidates[0]
	bestUCB := -1.0
	total := float64(pb.totalSamples + 1)
	for _, tr := range candidates {
		arm, ok := pb.arms[tr]
		if !ok || arm.samples == 0 {
			// Unexplored transport gets strong exploration bonus so PathBrain probes all swarm paths
			return tr
		}
		ucb := arm.score + 0.15*math.Sqrt(math.Log(total+1.0)/float64(arm.samples))
		if ucb > bestUCB {
			bestUCB = ucb
			best = tr
		}
	}
	return best
}

// AssignRole sets a carrier's asymmetric role ("UL", "DL", or "BOTH").
func (pb *PathBrain) AssignRole(carrierID uint64, role string) {
	pb.mu.Lock()
	pb.carrierRole[carrierID] = role
	pb.mu.Unlock()
}

// Role returns a carrier's assigned role ("BOTH" if unassigned).
func (pb *PathBrain) Role(carrierID uint64) string {
	pb.mu.RLock()
	r := pb.carrierRole[carrierID]
	pb.mu.RUnlock()
	if r == "" {
		return RoleBoth
	}
	return r
}

// RemoveCarrier cleans up maps when a carrier disconnects.
func (pb *PathBrain) RemoveCarrier(carrierID uint64) {
	pb.mu.Lock()
	delete(pb.carrierScore, carrierID)
	delete(pb.carrierRole, carrierID)
	delete(pb.preferredDL, carrierID)
	pb.mu.Unlock()
}

// SetPreferredDLCarriers updates the server's client-hinted downlink carrier ID set (from FramePathHint).
func (pb *PathBrain) SetPreferredDLCarriers(ids []uint64) {
	pb.mu.Lock()
	clear(pb.preferredDL)
	for _, id := range ids {
		pb.preferredDL[id] = struct{}{}
	}
	pb.mu.Unlock()
}

// IsPreferredDL reports whether carrierID is preferred for downlink traffic (true if no hints are set).
func (pb *PathBrain) IsPreferredDL(carrierID uint64) bool {
	pb.mu.RLock()
	defer pb.mu.RUnlock()
	if len(pb.preferredDL) == 0 {
		return true
	}
	_, ok := pb.preferredDL[carrierID]
	return ok
}
