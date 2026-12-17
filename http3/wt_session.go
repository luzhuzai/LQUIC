package http3

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/webtransport"
)

type wtConn struct {
	conn     *transport.Connection
	peer     *peerControlState
	local    wtWindows
	mu       sync.Mutex
	sessions map[uint64]*wtLink
	pending  map[uint64]*pendingSession

	pendingCount int
	closed       map[uint64]bool
}

// WebTransport data streams can overtake their CONNECT request. Bound
// both the number retained and how long they can consume stream credit.
type pendingSession struct {
	streams []acceptedWTStream
	timer   *time.Timer
}

func (w *wtConn) takePendingLocked(id uint64) []acceptedWTStream {
	pending := w.pending[id]
	if pending == nil {
		return nil
	}
	pending.timer.Stop()
	delete(w.pending, id)
	w.pendingCount -= len(pending.streams)
	return pending.streams
}

func (w *wtConn) expirePending(id uint64, pending *pendingSession) {
	w.mu.Lock()
	if w.pending[id] != pending {
		w.mu.Unlock()
		return
	}
	streams := w.takePendingLocked(id)
	w.mu.Unlock()
	for _, in := range streams {
		rejectWTStream(in.stream, webtransport.BufferedStreamRejectedErrorCode)
	}
}

type wtLink struct {
	owner              *wtConn
	connStream         *transport.Stream
	flow               *wtFlow
	ctx                context.Context
	cancel             context.CancelFunc
	mu                 sync.Mutex
	activeStreams      map[uint64]*wtOwnedStream
	streams            [wtResources]chan *wtOwnedStream
	datagrams          chan []byte
	capsuleMu          sync.Mutex
	ready              chan struct{}
	drain              chan struct{}
	drainOnce          sync.Once
	finishOnce         sync.Once
	finished           chan struct{}
	closeNotifications chan webtransport.SessionCloseInfo
	release            func()
}

func newWTConn(conn *transport.Connection, cfg *WebTransportLimits) *wtConn {
	return &wtConn{conn: conn, local: cfg.windows(), sessions: make(map[uint64]*wtLink), pending: make(map[uint64]*pendingSession), closed: make(map[uint64]bool)}
}

func (w *wtConn) register(id uint64, connect *transport.Stream, release func()) (*wtLink, error) {
	p := w.peer
	remote := wtWindows{p.getSetting(settingWTInitialMaxData), p.getSetting(settingWTMaxStreamsBidi), p.getSetting(settingWTMaxStreamsUni)}
	f := newWTFlow(w.local, remote)
	w.mu.Lock()
	if w.sessions[id] != nil || w.closed[id] || !f.enabled && len(w.sessions) > 0 {
		w.mu.Unlock()
		return nil, errors.New("http3: WebTransport session not permitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &wtLink{
		owner: w, connStream: connect, release: release, flow: f, ctx: ctx, cancel: cancel,
		ready: make(chan struct{}), drain: make(chan struct{}), finished: make(chan struct{}),
		datagrams: make(chan []byte, 64), activeStreams: make(map[uint64]*wtOwnedStream),
		closeNotifications: make(chan webtransport.SessionCloseInfo, 1),
	}
	for i := wtBidi; i <= wtUni; i++ {
		l.streams[i] = make(chan *wtOwnedStream, min(max(w.local[i], 64), 1024))
	}
	w.sessions[id] = l
	pending := w.takePendingLocked(id)
	w.peer.datagrams.track(connect, l.datagrams)
	w.mu.Unlock()
	for _, in := range pending {
		l.enqueue(in)
	}
	return l, nil
}

func (w *wtConn) unregister(id uint64) {
	w.mu.Lock()
	delete(w.sessions, id)
	if w.peer.datagrams != nil {
		w.peer.datagrams.remove(id)
	}
	if len(w.closed) >= 1024 {
		for old := range w.closed {
			if w.conn.StreamRetired(old) {
				delete(w.closed, old)
			}
		}
	}
	w.closed[id] = true
	pending := w.takePendingLocked(id)
	w.mu.Unlock()
	for _, in := range pending {
		rejectWTStream(in.stream, webtransport.SessionGoneErrorCode)
	}
}

func (w *wtConn) routeStream(stream *transport.Stream, uni bool, prefix []byte, id uint64) {
	if id%4 != 0 {
		w.peer.fail(errID, errors.New("http3: invalid WebTransport session ID"))
		return
	}
	in := acceptedWTStream{stream: stream, uni: uni, prefix: prefix}
	w.mu.Lock()
	l, closed := w.sessions[id], w.closed[id] || w.conn.StreamRetired(id)
	pending := w.pending[id]
	if l == nil && !closed && (pending == nil || len(pending.streams) < 64) && w.pendingCount < 256 {
		if pending == nil {
			pending = &pendingSession{}
			pending.timer = time.AfterFunc(10*time.Second, func() { w.expirePending(id, pending) })
			w.pending[id] = pending
		}
		pending.streams = append(pending.streams, in)
		w.pendingCount++
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	if l != nil {
		l.enqueue(in)
	} else if closed {
		rejectWTStream(stream, webtransport.SessionGoneErrorCode)
	} else {
		rejectWTStream(stream, webtransport.BufferedStreamRejectedErrorCode)
	}
}

func (l *wtLink) SendDatagram(payload []byte) error {
	if l.ctx.Err() != nil {
		return webtransport.ErrSessionClosed
	}
	return sendHTTPDatagram(l.connStream, payload)
}
func (l *wtLink) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case b := <-l.datagrams:
		return b, nil
	case <-l.ctx.Done():
		return nil, webtransport.ErrSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *wtLink) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	if len(label) < 1 || len(label) > 255 || len(context) > 255 || length < 0 || length > 255*32 {
		return nil, errors.New("http3: invalid exporter input length")
	}
	b := binary.BigEndian.AppendUint64(nil, l.connStream.ID())
	b = append(append(b, byte(len(label))), label...)
	b = append(append(b, byte(len(context))), context...)
	state := l.owner.conn.TLSConnectionState()
	return state.ExportKeyingMaterial("EXPORTER-WebTransport", b, length)
}

func (l *wtLink) CloseNotifications() <-chan webtransport.SessionCloseInfo {
	return l.closeNotifications
}
func (l *wtLink) Draining() <-chan struct{} { return l.drain }
func (l *wtLink) markDraining()             { l.drainOnce.Do(func() { close(l.drain) }) }
func (w *wtConn) drain() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, l := range w.sessions {
		l.markDraining()
	}
}
func (l *wtLink) Drain() error {
	data, _ := webtransport.EncodeControlCapsule(webtransport.DrainSessionCapsuleType, 0)
	l.markDraining()
	return l.writeCapsules(data)
}

func (l *wtLink) markHeadersReady() {
	close(l.ready)
	if l.flow.enabled {
		go l.sendUpdates()
	}
	go l.readCapsules()
}

// Session capsules are bytes of the HTTP message body. A capsule may span
// several DATA frames, and one DATA frame may contain multiple capsules.
func (l *wtLink) writeCapsules(data []byte) error {
	select {
	case <-l.ready:
	case <-l.ctx.Done():
		return webtransport.ErrSessionClosed
	}
	l.capsuleMu.Lock()
	defer l.capsuleMu.Unlock()
	if l.ctx.Err() != nil {
		return webtransport.ErrSessionClosed
	}
	return writeFrame(l.connStream, frameData, data)
}

func (l *wtLink) CloseSession(code uint64, message string) error {
	b, err := webtransport.EncodeCloseSessionCapsule(code, message)
	if err != nil {
		return err
	}
	l.stop()
	send := func() error {
		l.capsuleMu.Lock()
		defer l.capsuleMu.Unlock()
		err := writeFrame(l.connStream, frameData, b)
		if err == nil {
			err = l.connStream.Close()
		}
		if err != nil {
			l.fail(errMessage)
		}
		return err
	}
	select {
	case <-l.ready:
		return send()
	default:
		go func() {
			select {
			case <-l.ready:
				_ = send()
			case <-l.finished:
			}
		}()
		return nil
	}
}

func (l *wtLink) readCapsules() {
	body := &messageBody{peer: l.owner.peer, stream: l.connStream, expected: -1, tunnel: true, trailers: make(http.Header)}
	for {
		c, err := webtransport.ReadCapsule(body)
		if err == io.EOF {
			l.finish(webtransport.SessionCloseInfo{})
			return
		}
		if err != nil {
			if errors.Is(err, webtransport.ErrInvalidFlowControl) {
				l.fail(webtransport.FlowControlErrorCode)
			} else {
				l.fail(errMessage)
			}
			return
		}
		switch c.Type {
		case webtransport.CloseSessionCapsuleType:
			l.stop()
			_ = l.connStream.Close()
			// No more bytes may follow a close capsule, even an empty frame.
			if body.remaining != 0 {
				l.fail(errMessage)
				return
			}
			var extra [1]byte
			if n, err := l.connStream.Read(extra[:]); n > 0 || err == nil {
				l.fail(errMessage)
				return
			}
			l.finish(c.Close)
			return
		case webtransport.DrainSessionCapsuleType:
			l.markDraining()
		default:
			if l.flow.apply(c) != nil {
				l.fail(webtransport.FlowControlErrorCode)
				return
			}
		}
	}
}

// Stop using every associated data stream immediately. The CONNECT stream
// stays alive until the peer's final response or reset is received.
func (l *wtLink) stop() {
	l.mu.Lock()
	l.cancel()
	streams := l.activeStreams
	l.activeStreams = nil
	l.mu.Unlock()
	for _, s := range streams {
		rejectWTStream(s.Stream, webtransport.SessionGoneErrorCode)
	}
}

func (l *wtLink) finish(info webtransport.SessionCloseInfo) {
	l.finishOnce.Do(func() {
		close(l.finished)
		l.stop()
		_ = l.connStream.Close()
		l.owner.unregister(l.connStream.ID())
		l.closeNotifications <- info
		close(l.closeNotifications)
		if l.release != nil {
			l.release()
		}
	})
}

func (l *wtLink) fail(code uint64) {
	rejectWTStream(l.connStream, code)
	l.finish(webtransport.SessionCloseInfo{})
}
func (l *wtLink) abort() { l.fail(webtransport.SessionGoneErrorCode) }

func (l *wtLink) session() (*webtransport.Session, error) {
	maxStreams := l.owner.local[wtBidi] + l.owner.local[wtUni]
	if !l.flow.enabled {
		maxStreams = 200
	}
	return webtransport.NewSession(l.connStream.ID(), l, &webtransport.Config{MaxIncomingStreams: maxStreams})
}

var _ webtransport.SessionTransport = (*wtLink)(nil)
