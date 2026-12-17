package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/webtransport"
)

type acceptedWTStream struct {
	stream *transport.Stream
	uni    bool
	prefix []byte
}

type wtOwnedStream struct {
	*transport.Stream
	link                    *wtLink
	incoming, uni           bool
	preamble                *bytes.Reader
	readPrefix, writePrefix uint64
	readMu, writeMu         sync.Mutex
	// Receive-side fields are protected by link.flow.mu. They remain live
	// after local cancellation until the peer's final size is known.
	highest, consumed uint64
	discarded         bool
	// Half-close state is protected by link.mu.
	readDone, writeDone bool
}

func (l *wtLink) track(st *transport.Stream, uni, incoming bool, prefix []byte) *wtOwnedStream {
	s := &wtOwnedStream{Stream: st, link: l, incoming: incoming, uni: uni, readDone: uni && !incoming, writeDone: uni && incoming}
	if incoming {
		s.preamble = bytes.NewReader(prefix)
		s.readPrefix = st.ReceiveOffset()
	}
	l.mu.Lock()
	if l.ctx.Err() != nil {
		l.mu.Unlock()
		rejectWTStream(st, webtransport.SessionGoneErrorCode)
		return nil
	}
	l.activeStreams[st.ID()] = s
	l.mu.Unlock()
	if !(uni && !incoming) && l.flow.enabled {
		st.ObserveReceive(s.observe)
	}
	if !uni || !incoming {
		priority := l.connStream.Priority()
		_ = st.SetPriority(priority.Urgency, priority.Incremental)
	}
	return s
}

func rejectWTStream(st *transport.Stream, code uint64) {
	_ = st.CancelRead(code)
	_ = st.CancelWrite(code)
}

func (l *wtLink) enqueue(in acceptedWTStream) {
	kind := wtDirection(in.uni)
	if !l.flow.incoming(kind) {
		rejectWTStream(in.stream, webtransport.SessionGoneErrorCode)
		return
	}
	s := l.track(in.stream, in.uni, true, in.prefix)
	if s == nil {
		return
	}
	select {
	case l.streams[kind] <- s:
	default:
		rejectWTStream(in.stream, webtransport.BufferedStreamRejectedErrorCode)
		s.consume(0, true)
		s.complete(true, true)
	}
}

func (l *wtLink) OpenStream(ctx context.Context, uni bool) (webtransport.Stream, error) {
	kind := wtDirection(uni)
	if _, err := l.reserve(ctx, kind, 1, nil); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(l.ctx, cancel)
	defer stop()
	var st *transport.Stream
	var err error
	if uni {
		st, err = l.owner.conn.OpenUniStreamSync(ctx)
	} else {
		st, err = l.owner.conn.OpenStreamSync(ctx)
	}
	if err != nil {
		l.flow.refund(kind, 1)
		if l.ctx.Err() != nil {
			return nil, webtransport.ErrSessionClosed
		}
		return nil, err
	}
	s := l.track(st, uni, false, nil)
	if s == nil {
		return nil, webtransport.ErrSessionClosed
	}
	return s, nil
}

func (l *wtLink) AcceptStreamDirection(ctx context.Context, uni bool) (webtransport.Stream, error) {
	select {
	case s := <-l.streams[wtDirection(uni)]:
		if l.ctx.Err() != nil {
			return nil, webtransport.ErrSessionClosed
		}
		return s, nil
	case <-l.ctx.Done():
		return nil, webtransport.ErrSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *wtLink) AcceptStream(ctx context.Context) (webtransport.Stream, bool, error) {
	select {
	case s := <-l.streams[wtUni]:
		return s, true, nil
	case s := <-l.streams[wtBidi]:
		return s, false, nil
	case <-l.ctx.Done():
		return nil, false, webtransport.ErrSessionClosed
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (s *wtOwnedStream) observe(highest uint64, _ bool) {
	f := s.link.flow
	f.mu.Lock()
	defer f.mu.Unlock()
	if highest <= s.readPrefix+s.highest {
		return
	}
	value := highest - s.readPrefix
	if !f.chargeLocked(wtData, value-s.highest) {
		return
	}
	s.highest = value
	if s.discarded {
		s.consumeLocked(0, true)
	}
}

func (s *wtOwnedStream) consume(n int, discard bool) {
	f := s.link.flow
	if !f.enabled {
		return
	}
	f.mu.Lock()
	s.consumeLocked(uint64(n), discard)
	f.mu.Unlock()
}

func (s *wtOwnedStream) consumeLocked(n uint64, discard bool) {
	f := s.link.flow
	s.discarded = s.discarded || discard
	if s.discarded {
		n = s.highest - s.consumed
	}
	s.consumed += n
	f.consumed += n
	// Batch updates at half a window. A blocked writer never has to send
	// DATA_BLOCKED in order to receive new credit.
	if f.consumed >= (s.link.owner.local[wtData]+1)/2 {
		f.replenishLocked(wtData, f.consumed)
		f.consumed = 0
	}
}

func (s *wtOwnedStream) complete(read, write bool) {
	l := s.link
	l.mu.Lock()
	s.readDone = s.readDone || read
	s.writeDone = s.writeDone || write
	release := s.readDone && s.writeDone && l.activeStreams[s.ID()] != nil
	if release {
		delete(l.activeStreams, s.ID())
	}
	l.mu.Unlock()
	if release && s.incoming {
		l.flow.mu.Lock()
		l.flow.replenishLocked(wtDirection(s.uni), 1)
		l.flow.mu.Unlock()
	}
}

func (s *wtOwnedStream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.preamble != nil && s.preamble.Len() > 0 {
		return s.preamble.Read(p)
	}
	if s.uni && !s.incoming {
		return 0, io.ErrClosedPipe
	}
	n, err := s.Stream.Read(p)
	done := err != nil
	select {
	case <-s.ReadDone():
		done = true
	default:
	}
	s.consume(n, done)
	if done {
		s.complete(true, false)
	}
	return n, err
}

func (s *wtOwnedStream) WritePreamble(header []byte) error {
	if err := writeAllHTTP3(s.Stream, header); err != nil {
		return err
	}
	s.writePrefix = uint64(len(header))
	return s.Stream.SetReliableSize(s.writePrefix)
}

func (s *wtOwnedStream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.uni && s.incoming {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		grant, err := s.link.reserve(context.Background(), wtData, uint64(len(p)), s.WriteAborted())
		if err != nil {
			s.complete(false, true)
			return total, err
		}
		n, err := s.Stream.Write(p[:grant])
		total += n
		s.link.flow.refund(wtData, grant-uint64(n))
		if err != nil {
			s.complete(false, true)
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		p = p[n:]
	}
	return total, nil
}

func (s *wtOwnedStream) CancelWriteAt(code, reliable uint64) error {
	if reliable >= (1<<62)-s.writePrefix {
		return errors.New("http3: WebTransport reset offset exceeds 62 bits")
	}
	err := s.Stream.CancelWriteAt(code, s.writePrefix+reliable)
	if err == nil {
		s.complete(false, true)
	}
	return err
}

func (s *wtOwnedStream) CancelRead(code uint64) error {
	err := s.Stream.CancelRead(code)
	if err == nil {
		s.consume(0, true)
		s.complete(true, false)
	}
	return err
}

func (s *wtOwnedStream) Close() error {
	if s.uni && s.incoming {
		select {
		case <-s.ReadDone():
			s.consume(0, true)
			s.complete(true, false)
			return nil
		default:
		}
		return s.CancelRead(errNoError)
	}
	err := s.Stream.Close()
	if err == nil {
		s.complete(false, true)
	}
	return err
}
