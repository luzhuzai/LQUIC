package http3

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

// ErrRequestRejected means that a request could not be admitted after GOAWAY,
// or that the server explicitly indicated it was not processed. The caller can
// retry the request on a different connection with a fresh body. A connection
// failure by itself never implies this error (RFC 9114, Sections 4.1.1 and 5.4).
var ErrRequestRejected = errors.New("http3: request rejected before processing")

// clientRequests tracks admission and response-header waits under peerControlState.mu.
// Exchanges without a watcher stay registered after the final headers so the
// connection can release unread responses on close. They ignore later GOAWAYs.
// After the first GOAWAY, even an ID below the cutoff cannot be newly admitted.
// Previously admitted streams below the cutoff can still receive responses.
type clientRequests map[*clientRequest]struct{}

type clientRequest struct {
	admissionContext
	stream   *transport.Stream
	timer    *time.Timer
	observer *clientExchange // non-nil when no dedicated watcher is needed
	settled  bool            // result has retired the header wait, guarded by peer.mu
}

// admissionContext is private to OpenStreamSync. Uncontended admission
// uses only Err, which must not take peer.mu under the transport lock. A
// credit waiter calls Done after releasing that lock, and only then needs
// a child cancelable by GOAWAY. Traces get a standard context instead,
// since they may retain it past admission.
type admissionContext struct {
	peer   *peerControlState
	ctx    context.Context
	child  atomic.Pointer[context.Context]
	cancel context.CancelCauseFunc // installed under peer.mu
}

func (a *admissionContext) Deadline() (time.Time, bool) { return a.ctx.Deadline() }
func (a *admissionContext) Value(key any) any           { return a.ctx.Value(key) }
func (a *admissionContext) Err() error                  { return a.current().Err() }
func (a *admissionContext) Done() <-chan struct{} {
	a.peer.mu.Lock()
	a.ensureCancelLocked()
	a.peer.mu.Unlock()
	return a.current().Done()
}

func (a *admissionContext) current() context.Context {
	if ctx := a.child.Load(); ctx != nil {
		return *ctx
	}
	return a.ctx
}

func (a *admissionContext) ensureCancelLocked() {
	if a.cancel == nil {
		child, cancel := context.WithCancelCause(a.ctx)
		a.cancel = cancel
		a.child.Store(&child)
	}
}

// reject wakes blocked stream allocators as well as unprocessed requests.
// Do not perform stream I/O on the control-stream reader's goroutine.
func (requests clientRequests) reject(id uint64) {
	for r := range requests {
		if !r.settled && (r.stream == nil || r.stream.ID() >= id) {
			r.failLocked(ErrRequestRejected)
		}
	}
}

func (p *peerControlState) openRequest(ctx context.Context) (*clientRequest, error) {
	r := new(clientRequest)
	if err := r.open(p, ctx); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *clientRequest) open(p *peerControlState, ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	if p.goAway {
		p.mu.Unlock()
		return ErrRequestRejected
	}
	if p.requests == nil {
		p.requests = make(clientRequests)
	}
	r.peer = p
	if r.observer == nil {
		r.ctx, r.cancel = context.WithCancelCause(ctx)
		ctx = r.ctx
	} else {
		r.ctx = ctx
		ctx = &r.admissionContext
	}
	p.requests[r] = struct{}{}
	p.mu.Unlock()

	stream, err := p.conn.OpenStreamSync(ctx)
	p.mu.Lock()
	r.stream = stream
	if cause := context.Cause(r.current()); cause != nil {
		err = cause
	}
	p.mu.Unlock()
	if err != nil {
		r.done()
		if stream != nil {
			_ = stream.CancelWrite(errRequestCanceled)
			_ = stream.CancelRead(errRequestCanceled)
		}
		return err
	}
	return nil
}

// GOAWAY and header timeouts are serialized with result under peer.mu.
// A credit waiter has no stream yet and wakes through the request context.
func (r *clientRequest) failLocked(cause error) {
	r.ensureCancelLocked()
	r.cancel(cause)
	if r.observer != nil && r.stream != nil {
		go r.observer.abort()
	}
}

func (x *clientExchange) failUpload(cause error) {
	x.peer.mu.Lock()
	x.failLocked(cause)
	x.peer.mu.Unlock()
}

// Reuse the connection's existing shutdown notification for responses
// whose caller never drains or closes the body.
func (p *peerControlState) abortExchanges() {
	var closing []*clientExchange
	p.mu.Lock()
	for r := range p.requests {
		if r.observer != nil && r.stream != nil {
			closing = append(closing, r.observer)
		}
	}
	p.mu.Unlock()
	// Neither stream I/O nor completion may run under peer.mu.
	for _, x := range closing {
		x.abort()
	}
}

func (r *clientRequest) done() {
	r.peer.mu.Lock()
	delete(r.peer.requests, r)
	cancel := r.cancel
	r.peer.mu.Unlock()
	if cancel != nil {
		cancel(nil)
	}
}

// The timeout competes with receipt of the final headers, never with reading
// the response body. The request map and timer transitions share the same lock.
func (r *clientRequest) startHeaderTimer(d time.Duration) {
	if d <= 0 {
		return
	}
	r.peer.mu.Lock()
	defer r.peer.mu.Unlock()
	if _, ok := r.peer.requests[r]; ok && !r.settled && r.timer == nil {
		r.timer = time.AfterFunc(d, func() {
			r.peer.mu.Lock()
			if _, ok := r.peer.requests[r]; ok && !r.settled {
				r.failLocked(context.DeadlineExceeded)
			}
			r.peer.mu.Unlock()
		})
	}
}

// result retires the stream from GOAWAY and header timeout tracking. Once a
// final response is settled, the exchange can never be retried as unprocessed.
func (r *clientRequest) result(err error) error {
	r.peer.mu.Lock()
	if r.observer == nil {
		delete(r.peer.requests, r)
	} else {
		r.settled = true
	}
	if r.timer != nil {
		r.timer.Stop()
	}
	cause := context.Cause(r.current())
	r.peer.mu.Unlock()
	if cause != nil {
		return cause
	}
	if err != nil {
		if code, ok := r.stream.ResetCode(); ok && code == errRequestRejected {
			return ErrRequestRejected
		}
	}
	return err
}
