// Package multipath contains LQUIC's native Multipath QUIC protocol model.
//
// The manager schedules validated UDP paths for the native transport using
// draft-ietf-quic-multipath-21. Path IDs are never recycled within a connection.
package multipath

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// PathID identifies a QUIC path. The current draft limits it to uint32.
type PathID uint32

// SchedulingPolicy chooses a path among validated, available paths.
type SchedulingPolicy uint8

const (
	RoundRobin SchedulingPolicy = iota
	LowLatency
	MinRTT
)

const defaultMaxPaths = 2

var (
	ErrUnsupported = errors.New("lquic multipath: extension was not negotiated")
	ErrNoPath      = errors.New("lquic multipath: no validated path is available")
)

// Config contains local Multipath limits. MaxPaths is the count of paths,
// including path 0. Set QUICConfig.Multipath on both endpoints.
type Config struct {
	MaxPaths int
	Policy   SchedulingPolicy
}

func validateConfig(maxPaths int, policy SchedulingPolicy) (*Config, error) {
	if maxPaths == 0 {
		maxPaths = defaultMaxPaths
	}
	if maxPaths < 2 || maxPaths > 65 {
		return nil, errors.New("lquic multipath: MaxPaths must be between 2 and 65, including path 0")
	}
	if policy > MinRTT {
		return nil, fmt.Errorf("lquic multipath: unknown scheduling policy %d", policy)
	}
	return &Config{MaxPaths: maxPaths, Policy: policy}, nil
}

// NewClientConfig creates local Multipath configuration for a client.
func NewClientConfig(maxPaths int, policy SchedulingPolicy) (*Config, error) {
	return validateConfig(maxPaths, policy)
}

// NewServerConfig creates local Multipath configuration for a server.
func NewServerConfig(maxPaths int, policy SchedulingPolicy) (*Config, error) {
	return validateConfig(maxPaths, policy)
}

// PathState describes a local path state. Path zero is the handshake path.
type PathState uint8

const (
	PathPending PathState = iota
	PathValidated
	PathBackup
	PathAbandoned
)

// PathInfo is a snapshot of a path and its scheduler metrics.
type PathInfo struct {
	PacketsSent, PacketsReceived uint64
	ID                           PathID
	State                        PathState
	SmoothedRTT                  uint64 // nanoseconds
	Latency                      uint64 // application-measured latency score
	BytesInFlight                uint64
}

// Manager tracks local path state and selects a path for a caller. Callers
// remain responsible for carrying these decisions into the QUIC packet layer.
type Manager struct {
	mu        sync.Mutex
	maxPathID uint32
	policy    SchedulingPolicy
	paths     map[PathID]PathInfo
	next      PathID
}

// NewManager creates a path state manager with path 0 initially validated.
func NewManager(config *Config) (*Manager, error) {
	if config == nil {
		config, _ = validateConfig(0, RoundRobin)
	}
	config, err := validateConfig(config.MaxPaths, config.Policy)
	if err != nil {
		return nil, err
	}
	m := &Manager{maxPathID: uint32(config.MaxPaths - 1), policy: config.Policy, paths: make(map[PathID]PathInfo)}
	m.paths[0] = PathInfo{ID: 0, State: PathValidated}
	return m, nil
}

// AddPath reserves a new path ID and tracks its initial state. It does not
// create sockets, exchange frames, or validate network reachability.
func (m *Manager) AddPath() (PathID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := uint32(1); i <= m.maxPathID; i++ {
		id := PathID(i)
		if _, ok := m.paths[id]; !ok {
			m.paths[id] = PathInfo{ID: id, State: PathPending}
			return id, nil
		}
	}
	return 0, ErrNoPath
}

// SetPathMetrics updates local scheduler metrics for an existing path.
func (m *Manager) SetPathMetrics(id PathID, rtt, latency, bytesInFlight uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.paths[id]
	if !ok || p.State == PathAbandoned {
		return errors.New("lquic multipath: unknown or abandoned path")
	}
	p.SmoothedRTT, p.Latency, p.BytesInFlight = rtt, latency, bytesInFlight
	m.paths[id] = p
	return nil
}

// Validate marks a pending path validated and eligible for scheduling.
func (m *Manager) Validate(id PathID) error { return m.setState(id, PathValidated) }

// SetBackup marks a path as available only when no primary path is available.
func (m *Manager) SetBackup(id PathID) error { return m.setState(id, PathBackup) }
func (m *Manager) setState(id PathID, state PathState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.paths[id]
	if !ok || p.State == PathAbandoned {
		return errors.New("lquic multipath: unknown or abandoned path")
	}
	p.State = state
	m.paths[id] = p
	return nil
}

// Abandon locally disables a path. A PATH_ABANDON frame still needs to be
// transmitted by the transport integration.
func (m *Manager) Abandon(id PathID) error {
	return m.setState(id, PathAbandoned)
}

// Paths returns a stable snapshot ordered by path ID.
func (m *Manager) Paths() []PathInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PathInfo, 0, len(m.paths))
	for _, p := range m.paths {
		out = append(out, p)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// SelectPath chooses an available validated path according to the configured
// policy. Backup paths are considered only if no validated path is available.
func (m *Manager) SelectPath() (PathInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	candidates := make([]PathInfo, 0, len(m.paths))
	for _, p := range m.paths {
		if p.State == PathValidated {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		for _, p := range m.paths {
			if p.State == PathBackup {
				candidates = append(candidates, p)
			}
		}
	}
	if len(candidates) == 0 {
		return PathInfo{}, ErrNoPath
	}
	slices.SortFunc(candidates, func(a, b PathInfo) int { return int(a.ID) - int(b.ID) })
	if m.policy == RoundRobin {
		idx := int(m.next) % len(candidates)
		m.next++
		return candidates[idx], nil
	}
	// Zero means an unknown metric for a path that has not produced a sample.
	// Prefer measured paths; if all are unknown, use a stable round-robin pick.
	metric := func(p PathInfo) uint64 {
		if m.policy == LowLatency {
			return p.Latency
		}
		return p.SmoothedRTT
	}
	measured := candidates[:0]
	for _, p := range candidates {
		if metric(p) != 0 {
			measured = append(measured, p)
		}
	}
	if len(measured) == 0 {
		idx := int(m.next) % len(candidates)
		m.next++
		return candidates[idx], nil
	}
	best := measured[0]
	for _, p := range measured[1:] {
		if m.policy == LowLatency && p.Latency < best.Latency {
			best = p
		}
		if m.policy == MinRTT && p.SmoothedRTT < best.SmoothedRTT {
			best = p
		}
	}
	return best, nil
}

// EncodePathAbandon returns the draft-defined PATH_ABANDON control frame.
func EncodePathAbandon(id PathID, errorCode uint64) ([]byte, error) {
	return (wire.PathAbandonFrame{PathID: uint64(id), ErrorCode: errorCode}).AppendTo(nil)
}

// EncodeMaxPathID returns a MAX_PATH_ID frame.
func EncodeMaxPathID(id PathID) ([]byte, error) {
	return (wire.MaxPathIDFrame{Maximum: uint64(id)}).AppendTo(nil)
}
