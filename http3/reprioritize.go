package http3

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

func (p *peerControlState) priorityUpdate(typ uint64, payload []byte) (uint64, error) {
	id, priority, err := parsePriorityUpdate(typ, payload)
	if errors.Is(err, errPriorityTarget) {
		return errID, err
	}
	if err != nil {
		return errFrame, err
	}
	if typ == framePriorityUpdateRequest {
		if !p.conn.UpdateRequestPriority(id, transport.StreamPriority(priority)) {
			return errID, errPriorityTarget
		}
		return 0, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.push.allowed || id > p.push.maxID || id >= p.push.nextID {
		return errID, errors.New("http3: PRIORITY_UPDATE references an unpromised push")
	}
	if push := p.push.active[id]; push != nil {
		push.priority = priority
		if push.stream != nil {
			_ = push.stream.SetPriority(priority.Urgency, priority.Incremental)
		}
	}
	return 0, nil
}

// A write stalled by a peer withholding control-stream credit must not
// indefinitely block GOAWAY, CANCEL_PUSH or other control frames.
func (p *peerControlState) sendControl(typ uint64, payload []byte) error {
	p.controlMu.Lock()
	defer p.controlMu.Unlock()
	timer := time.AfterFunc(10*time.Second, func() {
		p.fail(errExcessiveLoad, errors.New("http3: control stream write timed out"))
	})
	defer timer.Stop()
	return writeFrame(p.control, typ, payload)
}

type priorityKey struct{}
type priorityBinding struct {
	mu      sync.Mutex
	peer    *peerControlState
	id, typ uint64
}

// WithPriorityUpdates returns a request and a function for changing its
// response priority after dispatch. Use one returned request per exchange.
// For the initial priority use SetRequestPriority on the request headers.
func WithPriorityUpdates(req *http.Request) (*http.Request, func(Priority) error) {
	b := &priorityBinding{}
	return req.WithContext(context.WithValue(req.Context(), priorityKey{}, b)), b.update
}

func (b *priorityBinding) update(priority Priority) error {
	if priority.Urgency > 7 {
		return errors.New("http3: invalid urgency")
	}
	b.mu.Lock()
	peer, id, typ := b.peer, b.id, b.typ
	b.mu.Unlock()
	if peer == nil {
		return errors.New("http3: request is not active")
	}
	payload, _ := appendHTTP3Varint(nil, id)
	return peer.sendControl(typ, append(payload, FormatPriority(priority)...))
}

func bindRequestPriority(req *http.Request, p *peerControlState, s *transport.Stream) func() {
	detach := p.trackHTTP(req, s)
	b, ok := req.Context().Value(priorityKey{}).(*priorityBinding)
	if !ok {
		return detach
	}
	b.mu.Lock()
	b.peer, b.id, b.typ = p, s.ID(), framePriorityUpdateRequest
	b.mu.Unlock()
	return func() {
		detach()
		b.mu.Lock()
		if b.id == s.ID() && b.peer == p {
			b.peer = nil
		}
		b.mu.Unlock()
	}
}

// UpdatePushPriority reprioritizes the promised response during OnPush.
func UpdatePushPriority(req *http.Request, priority Priority) error {
	b, ok := req.Context().Value(priorityKey{}).(*priorityBinding)
	if !ok {
		return errors.New("http3: no active push")
	}
	b.mu.Lock()
	push := b.typ == framePriorityUpdatePush
	b.mu.Unlock()
	if !push {
		return errors.New("http3: no active push")
	}
	return b.update(priority)
}
