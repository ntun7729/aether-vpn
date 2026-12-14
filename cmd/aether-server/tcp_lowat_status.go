package main

import "sync"

// TCPLowatStatus reports bounded configured vs kernel-observed TCP_NOTSENT_LOWAT listener state.
// EffectiveBytes is -1 when unsupported, unsampled, or using the kernel default (unset / UINT_MAX).
type TCPLowatStatus struct {
	Supported       bool   `json:"supported"`
	ConfiguredBytes int    `json:"configured_bytes"`
	EffectiveBytes  int    `json:"effective_bytes"`
	SampledConns    uint64 `json:"sampled_conns"`
	SetErrors       uint64 `json:"set_errors"`
	LastError       string `json:"last_error,omitempty"`
}

var (
	tcpLowatMu    sync.Mutex
	tcpLowatState = TCPLowatStatus{EffectiveBytes: -1}
)

// GetTCPLowatStatus returns a bounded snapshot of TCP_NOTSENT_LOWAT listener configuration and observed state.
func GetTCPLowatStatus() TCPLowatStatus {
	tcpLowatMu.Lock()
	defer tcpLowatMu.Unlock()
	return tcpLowatState
}

func resetTCPLowatStatus(supported bool, configuredBytes int) {
	tcpLowatMu.Lock()
	tcpLowatState = TCPLowatStatus{
		Supported:       supported,
		ConfiguredBytes: configuredBytes,
		EffectiveBytes:  -1,
	}
	tcpLowatMu.Unlock()
}

func recordTCPLowatSetError(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	if len(msg) > 128 {
		msg = msg[:128]
	}
	tcpLowatMu.Lock()
	tcpLowatState.SetErrors++
	tcpLowatState.LastError = msg
	tcpLowatMu.Unlock()
}

func recordTCPLowatSample(effectiveBytes int) {
	if effectiveBytes < 0 || effectiveBytes >= 0x7fffffff {
		effectiveBytes = -1
	}
	tcpLowatMu.Lock()
	tcpLowatState.EffectiveBytes = effectiveBytes
	tcpLowatState.SampledConns++
	tcpLowatMu.Unlock()
}
