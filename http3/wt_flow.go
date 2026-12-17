package http3

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/luzhuzai/LQUIC/webtransport"
)

// WebTransportLimits sets the receive windows advertised in HTTP/3 SETTINGS.
// A nil configuration defaults to 1 MiB and 100 streams of each type. A
// non-nil configuration preserves zero limits. Setting all three to zero
// disables session flow control and permits only one session per connection.
type WebTransportLimits struct {
	InitialMaxData        uint64
	InitialMaxStreamsBidi uint64
	InitialMaxStreamsUni  uint64
}

const (
	wtData = iota
	wtBidi
	wtUni
	wtResources
)

type wtWindows [wtResources]uint64

func (v *WebTransportLimits) windows() wtWindows {
	if v == nil {
		return wtWindows{1 << 20, 100, 100}
	}
	return wtWindows{v.InitialMaxData, v.InitialMaxStreamsBidi, v.InitialMaxStreamsUni}
}
func (v wtWindows) valid() bool { return v[wtData] < 1<<62 && v[wtBidi] <= 1<<60 && v[wtUni] <= 1<<60 }

func wtDirection(uni bool) int {
	if uni {
		return wtUni
	}
	return wtBidi
}

var wtMaximum = [wtResources]uint64{webtransport.MaxDataCapsuleType, webtransport.MaxStreamsBidiCapsuleType, webtransport.MaxStreamsUniCapsuleType}
var wtBlocked = [wtResources]uint64{webtransport.DataBlockedCapsuleType, webtransport.StreamsBlockedBidiCapsuleType, webtransport.StreamsBlockedUniCapsuleType}

// The send side reserves session credit before entering QUIC. On the receive
// side, offsets are charged when frames arrive, not when the application reads
// them. One writer coalesces and serializes cumulative grants on CONNECT.
type wtFlow struct {
	enabled                       bool
	mu                            sync.Mutex
	send, used, receive, received wtWindows
	blocked, notified             [wtResources]bool
	consumed                      uint64
	changed                       chan struct{}
	update                        chan struct{}
	failed                        bool
}

func newWTFlow(local, remote wtWindows) *wtFlow {
	return &wtFlow{enabled: local != wtWindows{} && remote != wtWindows{}, send: remote, receive: local, changed: make(chan struct{}), update: make(chan struct{}, 1)}
}

func (f *wtFlow) signal() {
	select {
	case f.update <- struct{}{}:
	default:
	}
}
func (f *wtFlow) wake() {
	close(f.changed)
	f.changed = make(chan struct{})
}

func (l *wtLink) reserve(ctx context.Context, kind int, n uint64, abort <-chan struct{}) (uint64, error) {
	f := l.flow
	for {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-l.ctx.Done():
			return 0, webtransport.ErrSessionClosed
		case <-abort:
			return 0, io.ErrClosedPipe
		default:
		}
		if !f.enabled {
			return n, nil
		}
		f.mu.Lock()
		if available := f.send[kind] - f.used[kind]; available > 0 {
			n = min(n, available)
			f.used[kind] += n
			f.mu.Unlock()
			return n, nil
		}
		if !f.notified[kind] {
			f.blocked[kind] = true
			f.notified[kind] = true
			f.signal()
		}
		changed := f.changed
		f.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-l.ctx.Done():
			return 0, webtransport.ErrSessionClosed
		case <-abort:
			return 0, io.ErrClosedPipe
		}
	}
}

func (f *wtFlow) refund(kind int, n uint64) {
	if !f.enabled || n == 0 {
		return
	}
	f.mu.Lock()
	f.used[kind] -= n
	f.wake()
	f.mu.Unlock()
}

func (f *wtFlow) apply(c webtransport.Capsule) error {
	if !f.enabled {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.Type == webtransport.MaxStreamDataCapsuleType || c.Type == webtransport.StreamDataBlockedCapsuleType {
		return webtransport.ErrInvalidFlowControl
	}
	for i, typ := range wtMaximum {
		if typ == c.Type {
			if c.Limit <= f.send[i] {
				return webtransport.ErrInvalidFlowControl
			}
			f.send[i] = c.Limit
			f.notified[i], f.blocked[i] = false, false
			f.wake()
			break
		}
	}
	return nil
}

// chargeLocked is also called from the receive observer under QUIC locks.
// Never call the transport here, including on a protocol violation.
func (f *wtFlow) chargeLocked(kind int, n uint64) bool {
	if !f.enabled {
		return true
	}
	if f.failed || n > f.receive[kind]-f.received[kind] {
		f.failed = true
		f.signal()
		return false
	}
	f.received[kind] += n
	return true
}
func (f *wtFlow) incoming(kind int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.chargeLocked(kind, 1)
}
func (f *wtFlow) replenishLocked(kind int, n uint64) {
	if !f.enabled || f.failed || n == 0 {
		return
	}
	maxValue := uint64(1 << 60)
	if kind == wtData {
		maxValue = (1 << 62) - 1
	}
	f.receive[kind] += min(n, maxValue-f.receive[kind])
	f.signal()
}

func (l *wtLink) sendUpdates() {
	f := l.flow
	last := l.owner.local
	for {
		select {
		case <-f.update:
		case <-l.ctx.Done():
			return
		}
		f.mu.Lock()
		failed, grants, blocked, limits := f.failed, f.receive, f.blocked, f.send
		f.blocked = [wtResources]bool{}
		f.mu.Unlock()
		if failed {
			l.fail(webtransport.FlowControlErrorCode)
			return
		}
		var data []byte
		for i, grant := range grants {
			if grant > last[i] {
				b, _ := webtransport.EncodeControlCapsule(wtMaximum[i], grant)
				data = append(data, b...)
			}
			if blocked[i] {
				b, _ := webtransport.EncodeControlCapsule(wtBlocked[i], limits[i])
				data = append(data, b...)
			}
		}
		last = grants
		if len(data) > 0 {
			if err := l.writeCapsules(data); err != nil {
				if !errors.Is(err, webtransport.ErrSessionClosed) {
					l.fail(errMessage)
				}
				return
			}
		}
	}
}
