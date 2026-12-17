package lquic

import (
	"errors"
	"fmt"

	"LQUIC/internal/streams"
	"LQUIC/internal/transport"
)

const (
	QUICVersion1 uint32 = 0x00000001
	QUICVersion2 uint32 = 0x6b3343cf
)

var ErrUnsupportedExtension = errors.New("lquic: extension is not implemented by the native transport yet")

// Stream errors may be checked with errors.Is. ResetCode and StopCode
// report the application-specific code supplied by the peer.
var (
	ErrStreamReset              = streams.ErrStreamReset
	ErrStopped                  = streams.ErrStopped
	ErrReliableResetUnavailable = transport.ErrReliableResetUnavailable
)

// ConfigureVersions sets the permitted versions in descending preference.
// Clients start with the first and servers prefer it during compatible negotiation.
func ConfigureVersions(config *QUICConfig, versions ...uint32) error {
	if config == nil || len(versions) == 0 {
		return errors.New("lquic: config and at least one version required")
	}
	for i, v := range versions {
		if v != QUICVersion1 && v != QUICVersion2 {
			return fmt.Errorf("lquic: unsupported QUIC version %#08x", v)
		}
		for _, prev := range versions[:i] {
			if v == prev {
				return errors.New("lquic: duplicate QUIC version")
			}
		}
	}
	config.QUICVersion = versions[0]
	config.Versions = append([]uint32(nil), versions...)
	return nil
}

// EnableDatagrams enables RFC 9221 negotiation for native QUIC endpoints.
func EnableDatagrams(config *QUICConfig) error {
	if config == nil {
		return errors.New("lquic: QUIC config is nil")
	}
	config.EnableDatagrams = true
	if config.MaxDatagramFrameSize == 0 {
		config.MaxDatagramFrameSize = 1200
	}
	return nil
}

// EnableReliableStreamReset advertises support for RESET_STREAM_AT
// (draft-ietf-quic-reliable-stream-reset-11).
func EnableReliableStreamReset(config *QUICConfig) error {
	if config == nil {
		return errors.New("lquic: QUIC config is nil")
	}
	config.EnableReliableStreamReset = true
	return nil
}

// SetStreamPriority applies RFC 9218 urgency and incremental scheduling to a
// native stream. Streams that do not implement the priority setter return an
// unsupported-extension error.
func SetStreamPriority(stream PriorityStream, urgency uint8, incremental bool) error {
	if stream == nil {
		return errors.New("lquic: stream is nil")
	}
	if urgency > 7 {
		return fmt.Errorf("lquic: urgency %d is outside RFC 9218 range 0..7", urgency)
	}
	setter, ok := stream.(interface {
		SetPriority(uint8, bool) error
	})
	if !ok {
		return ErrUnsupportedExtension
	}
	return setter.SetPriority(urgency, incremental)
}

// PriorityStream identifies a stream accepted by SetStreamPriority.
type PriorityStream interface{ ID() uint64 }
