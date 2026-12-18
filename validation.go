package lquic

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/multipath"
)

// ErrInvalidConfig identifies a static endpoint configuration error.
var ErrInvalidConfig = errors.New("lquic: invalid configuration")

// Validate checks the QUIC settings used by managed clients and servers.
// A nil configuration and zero-valued fields select the endpoint defaults.
// Validate does not modify q or open a socket.
func (q *QUICConfig) Validate() error {
	if q == nil {
		return nil
	}
	if q.QUICVersion != 0 && q.QUICVersion != QUICVersion1 && q.QUICVersion != QUICVersion2 {
		return fmt.Errorf("%w: unsupported QUICVersion %#x", ErrInvalidConfig, q.QUICVersion)
	}
	if err := validateVersions(q.Versions); err != nil {
		return err
	}
	if q.QUICVersion != 0 && len(q.Versions) != 0 && !slices.Contains(q.Versions, q.QUICVersion) {
		return fmt.Errorf("%w: QUICVersion %#x is absent from Versions", ErrInvalidConfig, q.QUICVersion)
	}
	switch q.CongestionControl {
	case "", "newreno", "reno", "cubic", "bbr", "bbr2", "bbrv2", "auto":
	default:
		return fmt.Errorf("%w: unsupported CongestionControl %q", ErrInvalidConfig, q.CongestionControl)
	}
	if mp := q.Multipath; mp != nil {
		if _, err := multipath.NewClientConfig(mp.MaxPaths, mp.Policy); err != nil {
			return fmt.Errorf("%w: Multipath: %w", ErrInvalidConfig, err)
		}
	}
	if n := q.MaxDatagramSize; n != 0 && (n < 1200 || n > 65527) {
		return fmt.Errorf("%w: MaxDatagramSize %d must be zero or in [1200, 65527]", ErrInvalidConfig, n)
	}
	if q.HandshakeTimeout != 0 && q.HandshakeTimeout < time.Millisecond {
		return fmt.Errorf("%w: HandshakeTimeout %s must be zero or at least 1ms", ErrInvalidConfig, q.HandshakeTimeout)
	}
	if q.KeepAlivePeriod != 0 && q.KeepAlivePeriod < time.Millisecond {
		return fmt.Errorf("%w: KeepAlivePeriod %s must be zero or at least 1ms", ErrInvalidConfig, q.KeepAlivePeriod)
	}
	if q.MaxIdleTimeout != 0 && q.MaxIdleTimeout < time.Millisecond {
		return fmt.Errorf("%w: MaxIdleTimeout %s must be zero or at least 1ms", ErrInvalidConfig, q.MaxIdleTimeout)
	}
	if q.ActiveConnectionIDLimit == 1 {
		return fmt.Errorf("%w: ActiveConnectionIDLimit must be zero or at least 2", ErrInvalidConfig)
	}
	// Stream counts are limited by the two low bits of the stream ID.
	// Byte limits are varints. The transport may further reduce the
	// advertised credit to fit a smaller local buffering budget.
	for _, limit := range []struct {
		name   string
		n, max uint64
	}{
		{"InitialMaxStreamsBidi", q.InitialMaxStreamsBidi, 1 << 60},
		{"InitialMaxStreamsUni", q.InitialMaxStreamsUni, 1 << 60},
		{"InitialMaxData", q.InitialMaxData, wire.MaxVarInt},
		{"InitialMaxStreamDataBidiLocal", q.InitialMaxStreamDataBidiLocal, wire.MaxVarInt},
		{"InitialMaxStreamDataBidiRemote", q.InitialMaxStreamDataBidiRemote, wire.MaxVarInt},
		{"InitialMaxStreamDataUni", q.InitialMaxStreamDataUni, wire.MaxVarInt},
		{"ActiveConnectionIDLimit", q.ActiveConnectionIDLimit, wire.MaxVarInt},
		{"MaxDatagramFrameSize", q.MaxDatagramFrameSize, wire.MaxVarInt},
	} {
		if limit.n > limit.max {
			return fmt.Errorf("%w: %s %d exceeds %d", ErrInvalidConfig, limit.name, limit.n, limit.max)
		}
	}
	return nil
}

func validateVersions(versions []uint32) error {
	for i, v := range versions {
		if v != QUICVersion1 && v != QUICVersion2 {
			return fmt.Errorf("%w: unsupported Versions[%d] %#x", ErrInvalidConfig, i, v)
		}
		if slices.Contains(versions[:i], v) {
			return fmt.Errorf("%w: duplicate Versions[%d] %#x", ErrInvalidConfig, i, v)
		}
	}
	return nil
}
