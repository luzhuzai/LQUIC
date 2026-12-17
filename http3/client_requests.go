package http3

import (
	"context"
	"errors"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

// ErrRequestRejected means that a request could not be admitted after GOAWAY,
// or that the server explicitly indicated it was not processed. The caller can
// retry the request on a different connection with a fresh body. A connection
// failure by itself never implies this error (RFC 9114, Sections 4.1.1 and 5.4).
var ErrRequestRejected = errors.New("http3: request rejected before processing")

// clientRequests tracks admission and response-header waits under peerControlState.mu.
// After the first GOAWAY, even an ID below the cutoff cannot be newly admitted.
// Previously admitted streams below the cutoff can still receive responses.
type clientRequests map[*clientRequest]struct{}

type clientRequest struct {
	peer   *peerControlState
	ctx    context.Context
	cancel context.CancelCauseFunc
	stream *transport.Stream
	timer  *time.Timer
}

// reject wakes blocked stream allocators as well as unprocessed requests.
// Do not perform stream I/O on the control-stream reader's goroutine.
func (requests clientRequests) reject(id uint64) {
	for r := range requests {
		if r.stream == nil || r.stream.ID() >= id {
			r.cancel(ErrRequestRejected)
		}
	}
}

func (p *peerControlState) openRequest(ctx context.Context) (*clientRequest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.goAway {
		p.mu.Unlock()
		return nil, ErrRequestRejected
	}
	if p.requests == nil {
		p.requests = make(clientRequests)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	r := &clientRequest{peer: p, ctx: ctx, cancel: cancel}
	p.requests[r] = struct{}{}
	p.mu.Unlock()

	stream, err := p.conn.OpenStreamSync(ctx)
	p.mu.Lock()
	r.stream = stream
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	p.mu.Unlock()
	if err != nil {
		r.done()
		if stream != nil {
			_ = stream.CancelWrite(errRequestCanceled)
			_ = stream.CancelRead(errRequestCanceled)
		}
		return nil, err
	}
	return r, nil
}

func (r *clientRequest) done() {
	r.peer.mu.Lock()
	delete(r.peer.requests, r)
	r.peer.mu.Unlock()
	r.cancel(nil)
}

// The timeout competes with receipt of the final headers, never with reading
// the response body. The request map and timer transitions share the same lock.
func (r *clientRequest) startHeaderTimer(d time.Duration) {
	if d <= 0 {
		return
	}
	r.peer.mu.Lock()
	defer r.peer.mu.Unlock()
	if _, ok := r.peer.requests[r]; ok && r.timer == nil {
		r.timer = time.AfterFunc(d, func() {
			r.peer.mu.Lock()
			if _, ok := r.peer.requests[r]; ok {
				r.cancel(context.DeadlineExceeded)
			}
			r.peer.mu.Unlock()
		})
	}
}

// result retires the stream from GOAWAY and header timeout tracking. Once a
// final response is delivered, the exchange can never be retried as unprocessed.
func (r *clientRequest) result(err error) error {
	r.peer.mu.Lock()
	delete(r.peer.requests, r)
	if r.timer != nil {
		r.timer.Stop()
	}
	cause := context.Cause(r.ctx)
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
