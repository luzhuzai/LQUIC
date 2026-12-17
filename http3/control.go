package http3

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

const (
	maxControlPayload = 64 << 10
	maxSettingsCount  = 256
)

var (
	errSettingsSize   = errors.New("http3: SETTINGS exceeds the local resource limit")
	errSettingsLayout = errors.New("http3: truncated SETTINGS identifier or value")
)

// Monitor the sending halves too. A STOP_SENDING can arrive long after the
// last write and is just as fatal as FIN or RESET_STREAM from the peer.
func (p *peerControlState) watchCriticalStreams(encoder, decoder *transport.Stream) {
	go func() {
		select {
		case <-p.conn.Done():
			return
		case <-p.control.WriteAborted():
		case <-encoder.WriteAborted():
		case <-decoder.WriteAborted():
		}
		p.fail(errClosedCriticalStream, errors.New("http3: peer stopped a critical stream"))
	}()
}

func (p *peerControlState) readControlFrames(r io.Reader) {
	for {
		typ, err := readVarint(r)
		if err != nil {
			p.fail(errClosedCriticalStream, errors.New("http3: peer closed its control stream"))
			return
		}
		switch typ {
		case frameSettings, frameData, frameHeaders, framePushPromise, 0x2, 0x6, 0x8, 0x9:
			p.unexpected(typ)
			return
		case wtBidiStreamType:
			if p.supportsWebTransport() {
				p.unexpected(typ)
				return
			}
		case framePriorityUpdateRequest, framePriorityUpdatePush, frameMaxPushID:
			if p.isClient {
				p.unexpected(typ)
				return
			}
		}
		n, err := readVarint(r)
		if err != nil {
			p.fail(errClosedCriticalStream, err)
			return
		}
		switch typ {
		case frameGoAway, frameMaxPushID, frameCancelPush:
			if n == 0 || n > 8 {
				p.fail(errFrame, errors.New("http3: invalid control frame identifier length"))
				return
			}
		case framePriorityUpdateRequest, framePriorityUpdatePush:
		case frameOrigin:
			if p.isClient {
				break
			}
			// RFC 8336: a server ignores client-sent ORIGIN.
			fallthrough
		default:
			// Unknown frames can be very large. Skip without allocating a
			// payload or interpreting the extension's internal structure.
			if _, err = io.CopyN(io.Discard, r, int64(n)); err != nil {
				p.fail(errClosedCriticalStream, err)
				return
			}
			continue
		}
		if n > maxControlPayload {
			p.fail(errExcessiveLoad, errors.New("http3: control frame too large"))
			return
		}
		payload := make([]byte, int(n))
		if _, err = io.ReadFull(r, payload); err != nil {
			p.fail(errClosedCriticalStream, err)
			return
		}
		switch typ {
		case frameOrigin:
			if err = p.addOrigins(payload); err != nil {
				p.fail(errFrame, err)
				return
			}
		case framePriorityUpdateRequest, framePriorityUpdatePush:
			if code, err := p.priorityUpdate(typ, payload); err != nil {
				p.fail(code, err)
				return
			}
		default:
			if p.controlID(typ, payload) != nil {
				return
			}
			if typ == frameGoAway && p.webtransport != nil {
				p.webtransport.drain()
			}
		}
	}
}

func settingsErrorCode(err error) uint64 {
	switch {
	case errors.Is(err, errSettingsOrder):
		return errMissingSettings
	case errors.Is(err, errSettingsSize):
		return errExcessiveLoad
	case errors.Is(err, errSettingsLayout):
		return errFrame
	case criticalClosed(err):
		return errClosedCriticalStream
	default:
		return errSettings
	}
}

func readSettings(r io.Reader) (map[uint64]uint64, error) {
	typ, err := readVarint(r)
	if err != nil {
		return nil, err
	}
	if typ != frameSettings {
		return nil, errSettingsOrder
	}
	n, err := readVarint(r)
	if err != nil {
		return nil, err
	}
	// Each setting is exactly two QUIC varints, each at most 8 bytes.
	if n > maxSettingsCount*16 {
		return nil, errSettingsSize
	}
	payload := make([]byte, int(n))
	if _, err = io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	settings := make(map[uint64]uint64)
	for len(payload) > 0 {
		if len(settings) >= maxSettingsCount {
			return nil, errSettingsSize
		}
		id, consumed, e := decodeVarintBytes(payload)
		if e != nil {
			return nil, errSettingsLayout
		}
		payload = payload[consumed:]
		value, consumed, e := decodeVarintBytes(payload)
		if e != nil {
			return nil, errSettingsLayout
		}
		payload = payload[consumed:]
		if _, seen := settings[id]; seen {
			return nil, fmt.Errorf("http3: duplicate setting %#x", id)
		}
		switch id {
		case 0, 2, 3, 4, 5:
			return nil, fmt.Errorf("http3: reserved setting %#x", id)
		case settingWTMaxStreamsBidi, settingWTMaxStreamsUni:
			if value > 1<<60 {
				return nil, errors.New("http3: WebTransport stream limit exceeds 2^60")
			}
		case settingWebTransport, settingWebTransport17, settingEnableConnectProtocol, settingH3Datagram:
			if value > 1 {
				return nil, fmt.Errorf("http3: unsupported boolean setting %#x value %d", id, value)
			}
		}
		settings[id] = value
	}
	return settings, nil
}

func defaultTimeout(d time.Duration) time.Duration {
	if d == 0 {
		return 10 * time.Second
	}
	return d
}

// Wait once per connection rather than parking a goroutine per request.
func (p *peerControlState) awaitSettings(timeout time.Duration) bool {
	var expired <-chan time.Time
	if d := defaultTimeout(timeout); d > 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case <-p.ready:
		return p.getError() == nil
	case <-p.conn.Done():
		return false
	case <-expired:
		p.fail(errMissingSettings, errors.New("http3: SETTINGS timeout"))
		return false
	}
}
