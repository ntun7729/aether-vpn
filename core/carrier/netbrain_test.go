package carrier

import (
	"path/filepath"
	"testing"
)

func TestNetworkBrainPerNetworkRankingAndPersistence(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "net_brain.json")
	ConfigureNetworkBrainStore(tmp)

	SetActiveNetworkProfile("wifi:home")
	RecordNetworkIPOutcome("cdn.example.test", "104.21.76.76:443", 0, false)
	RecordNetworkIPOutcome("cdn.example.test", "172.67.191.26:443", 58, true)

	ranked := RankIPsForNetwork("cdn.example.test", []string{"104.21.76.76", "172.67.191.26"})
	if len(ranked) != 2 || ranked[0] != "172.67.191.26" {
		t.Fatalf("expected healthy fast IP first on wifi:home, got %v", ranked)
	}

	// Switching to mobile 5G profile keeps independent rankings!
	SetActiveNetworkProfile("cell:5g")
	RecordNetworkIPOutcome("cdn.example.test", "104.21.76.76:443", 42, true)
	RecordNetworkIPOutcome("cdn.example.test", "172.67.191.26:443", 190, true)

	rankedCell := RankIPsForNetwork("cdn.example.test", []string{"172.67.191.26", "104.21.76.76"})
	if len(rankedCell) != 2 || rankedCell[0] != "104.21.76.76" {
		t.Fatalf("expected 104.21.76.76 first on cell:5g, got %v", rankedCell)
	}

	FlushNetworkBrain()
	// Reset in-memory map and verify reload from JSON store.
	brainMu.Lock()
	clear(brainProfiles)
	brainMu.Unlock()

	ConfigureNetworkBrainStore(tmp)
	SetActiveNetworkProfile("wifi:home")
	reloaded := RankIPsForNetwork("cdn.example.test", []string{"104.21.76.76", "172.67.191.26"})
	if len(reloaded) != 2 || reloaded[0] != "172.67.191.26" {
		t.Fatalf("expected persisted wifi:home ranking after reload, got %v", reloaded)
	}
}
