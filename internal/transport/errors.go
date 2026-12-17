package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/luzhuzai/LQUIC/internal/flowcontrol"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

var (
	ErrHandshakeTimeout = fmt.Errorf("transport: handshake timeout: %w", context.DeadlineExceeded)
	ErrIdleTimeout      = errors.New("transport: negotiated idle timeout expired")
	errStreamLimit      = errors.New("transport: peer exceeded advertised stream count")
	errStreamState      = errors.New("transport: invalid stream state")
	errCryptoBuffer     = errors.New("transport: CRYPTO buffering limit exceeded")
)

func errorCode(err error) uint64 {
	var alert tls.AlertError
	switch {
	case errors.Is(err, errConnectionIDLimit):
		return 0x09
	case errors.Is(err, ErrTransportParameter):
		return 0x08
	case errors.Is(err, ErrVersionNegotiation):
		return 0x11
	case errors.Is(err, ErrAEADLimit):
		return 0x0f
	case errors.Is(err, ErrKeyUpdateError):
		return 0x0e
	case errors.Is(err, errCryptoBuffer):
		return 0x0d
	case errors.Is(err, flowcontrol.ErrFlowControl):
		return 0x03
	case errors.Is(err, errStreamLimit):
		return 0x04
	case errors.Is(err, errStreamState), errors.Is(err, streams.ErrStreamClosed), errors.Is(err, streams.ErrResetState):
		return 0x05
	case errors.Is(err, streams.ErrFinalSize), errors.Is(err, flowcontrol.ErrFinalSize):
		return 0x06
	case errors.Is(err, wire.ErrMalformed), errors.Is(err, wire.ErrTruncated), errors.Is(err, wire.ErrValueRange), errors.Is(err, streams.ErrOffsetOverflow), errors.Is(err, flowcontrol.ErrOffset):
		return 0x07
	case errors.As(err, &alert):
		return transportErrCryptoBase + uint64(alert)
	}
	return transportErrProtocolViolation
}

// Done is closed when the connection is no longer available to applications.
func (c *Connection) Done() <-chan struct{} { return c.closed }
