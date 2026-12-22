package http3

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
)

// PushHandler receives one promised request and its streaming response.
// The transport closes the response body upon return.
type PushHandler func(*http.Request, *http.Response)

const (
	clientPushAllowance = 32
	defaultPushTimeout  = 5 * time.Second
)

type promisedPush struct {
	// Retain only a bounded tombstone after delivery or cancellation. RFC
	// 9114 §§6.2.2 and 7.2.5 still require checks on later uses of this ID.
	digest                         [sha256.Size]byte
	promised, streamSeen, finished bool

	request *http.Request
	stream  *transport.Stream
	timer   *time.Timer
	cancel  context.CancelFunc
}

// RFC 9114 §7.2.5 compares the ordered names and values, independent of the
// QPACK representation (including N). Prefix lengths prevent ambiguous joins.
func promiseDigest(fields []qpack.HeaderField) [sha256.Size]byte {
	h := sha256.New()
	var length [8]byte
	for _, field := range fields {
		for _, value := range [...]string{field.Name, field.Value} {
			binary.BigEndian.PutUint64(length[:], uint64(len(value)))
			_, _ = h.Write(length[:])
			_, _ = io.WriteString(h, value)
		}
	}
	var digest [sha256.Size]byte
	h.Sum(digest[:0])
	return digest
}

type outgoingPush struct {
	cancel   context.CancelFunc
	stream   *transport.Stream
	priority Priority
}

func (p *peerControlState) receivingPush() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, entry := range p.push.promises {
		if !entry.finished && (entry.stream != nil || entry.request != nil) {
			return true
		}
	}
	return false
}

type pushState struct {
	allowed       bool
	maxID, nextID uint64
	promises      map[uint64]*promisedPush
	active        map[uint64]*outgoingPush
}

func (p *peerControlState) sendID(typ, id uint64) error {
	payload, err := appendHTTP3Varint(nil, id)
	if err != nil {
		return err
	}
	return p.sendControl(typ, payload)
}

func (p *peerControlState) draining() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.goAway
}
func (p *peerControlState) rejected(id uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.goAway && id >= p.goAwayID
}

func (p *peerControlState) controlID(typ uint64, payload []byte) error {
	id, n, err := decodeVarintBytes(payload)
	if err != nil || n != len(payload) {
		err = errors.New("http3: control frame requires exactly one identifier")
		p.fail(errFrame, err)
		return err
	}
	if p.isClient && typ == frameMaxPushID {
		return p.unexpected(typ)
	}
	p.mu.Lock()
	var abort *transport.Stream
	var canceled bool
	switch typ {
	case frameGoAway:
		if p.isClient && id%4 != 0 || p.goAway && id > p.goAwayID {
			err = errors.New("http3: invalid GOAWAY identifier")
		} else {
			p.goAway, p.goAwayID = true, id
			if p.isClient {
				p.requests.reject(id)
			} else {
				for pushID, push := range p.push.active {
					if pushID >= id {
						push.cancel()
					}
				}
			}
		}
	case frameMaxPushID:
		if p.push.allowed && id < p.push.maxID {
			err = errors.New("http3: MAX_PUSH_ID decreased")
		} else {
			p.push.allowed, p.push.maxID = true, id
		}
	case frameCancelPush:
		if p.isClient {
			if !p.push.allowed || id > p.push.maxID {
				err = errors.New("http3: CANCEL_PUSH exceeds MAX_PUSH_ID")
			} else {
				entry := p.getPushLocked(id)
				if !entry.finished {
					abort = entry.finishLocked()
					canceled = true
				}
			}
		} else if id >= p.push.nextID {
			err = errors.New("http3: cancel for unallocated push ID")
		} else if push := p.push.active[id]; push != nil {
			push.cancel()
		}
	}
	p.mu.Unlock()
	if canceled {
		if abort != nil {
			p.cancelPushStream(abort)
		}
		p.pushIdleChanged()
	}
	if err != nil {
		p.fail(errID, err)
	}
	return err
}

func (p *peerControlState) getPushLocked(id uint64) *promisedPush {
	if p.push.promises == nil {
		p.push.promises = make(map[uint64]*promisedPush)
		go func() {
			<-p.conn.Done()
			p.mu.Lock()
			for _, entry := range p.push.promises {
				entry.finishLocked()
			}
			p.mu.Unlock()
			p.pushIdleChanged()
		}()
	}
	entry := p.push.promises[id]
	if entry == nil {
		entry = &promisedPush{}
		p.push.promises[id] = entry
	}
	return entry
}

// finishLocked must run under p.mu. The caller performs any transport
// operation or pool callback after releasing the mutex.
func (entry *promisedPush) finishLocked() *transport.Stream {
	if entry.timer != nil {
		entry.timer.Stop()
		entry.timer = nil
	}
	if entry.cancel != nil {
		entry.cancel()
		entry.cancel = nil
	}
	s := entry.stream
	entry.request, entry.stream, entry.finished = nil, nil, true
	return s
}

func (p *peerControlState) pushTimeout() time.Duration {
	if t := p.clientPool; t != nil && t.ResponseHeaderTimeout > 0 {
		return t.ResponseHeaderTimeout
	}
	return defaultPushTimeout
}

// A deadline applies separately to matching the two halves in either order
// and to receiving the final response headers. A stopped timer racing with
// the next phase must not abort it or a streaming response body.
func (p *peerControlState) armPushLocked(id uint64, entry *promisedPush) {
	if entry.timer != nil {
		entry.timer.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(p.pushTimeout(), func() {
		p.mu.Lock()
		if entry.timer != timer {
			p.mu.Unlock()
			return
		}
		s := entry.finishLocked()
		p.mu.Unlock()
		defer p.pushIdleChanged()
		if s == nil {
			// CANCEL_PUSH is for promises with no corresponding stream.
			_ = p.sendID(frameCancelPush, id)
		} else {
			p.cancelPushStream(s)
		}
	})
	entry.timer = timer
}

func (p *peerControlState) receivePromise(stream *transport.Stream, n uint64) error {
	reader := &io.LimitedReader{R: stream, N: int64(n)}
	id, err := readVarint(reader)
	if err != nil {
		return p.frameError(err)
	}
	if p.onPush == nil || !p.push.allowed || id > p.push.maxID {
		return p.invalidPush(id)
	}
	fields, err := p.readFields(stream, uint64(reader.N), nil)
	if err != nil {
		return err
	}
	digest := promiseDigest(fields)
	req, malformed := decodeRequest(fields)
	if malformed == nil {
		// A Host field suffices for ordinary requests but never for a push.
		explicit := false
		for _, f := range fields {
			if f.Name == ":authority" && f.Value != "" {
				explicit = true
				break
			}
		}
		if !explicit {
			malformed = errors.New("http3: missing PUSH_PROMISE :authority")
		}
	}
	p.mu.Lock()
	entry := p.getPushLocked(id)
	if entry.promised && entry.digest != digest {
		p.mu.Unlock()
		err := errors.New("http3: PUSH_PROMISE header mismatch")
		p.fail(errGeneralProtocol, err)
		return err
	}
	duplicate := entry.promised
	entry.promised, entry.digest = true, digest
	if duplicate || entry.finished {
		p.mu.Unlock()
	} else if malformed != nil || !sameAuthority(req.Host, p.authority) ||
		(req.Method != http.MethodGet && req.Method != http.MethodHead) ||
		req.ContentLength > 0 || len(req.Header.Values("Trailer")) != 0 {
		s := entry.finishLocked()
		p.mu.Unlock()
		defer p.pushIdleChanged()
		if s != nil {
			p.cancelPushStream(s)
		} else if err := p.sendID(frameCancelPush, id); err != nil {
			return err
		}
	} else {
		entry.request = req
		p.advancePushLocked(id, entry)
		p.mu.Unlock()
	}
	if malformed != nil {
		_ = stream.CancelRead(errMessage)
		_ = stream.CancelWrite(errMessage)
		return malformed
	}
	return nil
}

func (p *peerControlState) invalidPush(id uint64) error {
	err := fmt.Errorf("http3: invalid push ID %d", id)
	p.fail(errID, err)
	return err
}

func (p *peerControlState) cancelPushStream(s *transport.Stream) {
	_ = s.CancelRead(errRequestCanceled)
	if err := p.decoder.Cancel(s.ID()); err != nil {
		p.fail(errClosedCriticalStream, err)
	}
}

func (p *peerControlState) acceptPush(stream *transport.Stream) {
	if !p.isClient {
		p.fail(errStreamCreation, errors.New("http3: client sent a push stream"))
		return
	}
	timer := time.AfterFunc(p.pushTimeout(), func() { p.cancelPushStream(stream) })
	id, err := readVarint(stream)
	if !timer.Stop() || err != nil {
		// A unidirectional stream may end before its header (RFC 9114 §6.2).
		return
	}
	if p.onPush == nil || !p.push.allowed || id > p.push.maxID {
		p.invalidPush(id)
		return
	}
	p.mu.Lock()
	entry := p.getPushLocked(id)
	if entry.streamSeen {
		p.mu.Unlock()
		p.invalidPush(id)
		return
	}
	entry.streamSeen = true
	if entry.finished {
		p.mu.Unlock()
		p.cancelPushStream(stream)
		return
	}
	entry.stream = stream
	p.advancePushLocked(id, entry)
	p.mu.Unlock()
}

// Exactly one transition is possible for each newly received half. No
// client callback may run until both halves and a valid final response exist.
func (p *peerControlState) advancePushLocked(id uint64, entry *promisedPush) {
	p.armPushLocked(id, entry)
	if entry.stream == nil || entry.request == nil {
		return
	}
	s := entry.stream
	b := &priorityBinding{peer: p, typ: framePriorityUpdatePush, id: id}
	ctx, cancel := context.WithCancel(entry.request.Context())
	entry.cancel = cancel
	req := entry.request.WithContext(context.WithValue(ctx, priorityKey{}, b))
	go func() {
		defer func() {
			b.mu.Lock()
			b.peer = nil
			b.mu.Unlock()
			p.mu.Lock()
			entry.finishLocked()
			p.mu.Unlock()
			p.pushIdleChanged()
		}()
		resp, err := p.readResponse(s, req)
		p.mu.Lock()
		if entry.finished {
			p.mu.Unlock()
			return
		}
		entry.timer.Stop()
		entry.timer = nil
		p.mu.Unlock()
		if err != nil {
			p.cancelPushStream(s)
			return
		}
		defer resp.Body.Close()
		p.onPush(req, resp)
	}()
}

func (w *responseWriter) Push(target string, opts *http.PushOptions) error {
	if w.push || isTunnel(w.req.connect, w.status) {
		return http.ErrNotSupported
	}
	u, err := url.Parse(target)
	if err != nil || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return errors.New("http3: invalid push target")
	}
	if !u.IsAbs() && !strings.HasPrefix(target, "/") {
		return errors.New("http3: push target requires an absolute path")
	}
	u = w.req.URL.ResolveReference(u)
	if u.Scheme != "https" || !sameAuthority(u.Host, w.req.Host) {
		return errors.New("http3: push target must be same origin")
	}
	method := http.MethodGet
	var h http.Header
	if opts != nil {
		if opts.Method != "" {
			method = opts.Method
		}
		h = opts.Header.Clone()
	}
	if method != http.MethodGet && method != http.MethodHead {
		return errors.New("http3: invalid push request method")
	}
	for name := range h {
		if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Trailer") {
			return errors.New("http3: invalid content metadata in push request")
		}
	}
	req, err := http.NewRequest(method, u.String(), nil)
	if err != nil {
		return err
	}
	if h != nil {
		req.Header = h
	}
	fields, err := requestFields(req)
	if err != nil {
		return err
	}
	p := w.peer
	p.mu.Lock()
	if !p.push.allowed || p.push.nextID > p.push.maxID || p.goAway || len(p.push.active) >= clientPushAllowance {
		p.mu.Unlock()
		return http.ErrNotSupported
	}
	// Only promised IDs can be used by CANCEL_PUSH and PRIORITY_UPDATE.
	// Reject a local encoding limit before reserving an ID.
	limit, ok := p.settings[settingMaxFieldSectionSize]
	if !ok {
		limit = qpack.MaxFieldSectionSize
	}
	if err := p.encoder.CheckFieldSectionSize(fields, limit); err != nil {
		p.mu.Unlock()
		return err
	}
	id := p.push.nextID
	p.push.nextID++
	ctx, cancel := context.WithCancel(context.Background())
	if p.push.active == nil {
		p.push.active = make(map[uint64]*outgoingPush)
	}
	push := &outgoingPush{cancel: cancel, priority: ParsePriority(req.Header.Values("Priority"))}
	p.push.active[id] = push
	p.mu.Unlock()
	release := func() { cancel(); p.mu.Lock(); delete(p.push.active, id); p.mu.Unlock() }
	block, err := p.encodeFields(w.stream, fields)
	if err != nil {
		release()
		return err
	}
	payload, _ := appendHTTP3Varint(nil, id)
	if err = w.writePushPromise(append(payload, block...)); err != nil {
		release()
		return err
	}
	req.Proto, req.ProtoMajor, req.TLS, req.RequestURI = "HTTP/3.0", 3, w.req.TLS, u.RequestURI()
	req.RemoteAddr = w.req.RemoteAddr
	go func() {
		defer release()
		openCtx, stopOpen := context.WithTimeout(ctx, defaultPushTimeout)
		s, err := p.conn.OpenUniStreamSync(openCtx)
		stopOpen()
		if err != nil {
			_ = p.sendID(frameCancelPush, id)
			return
		}
		p.mu.Lock()
		push.stream = s
		_ = s.SetPriority(push.priority.Urgency, push.priority.Incremental)
		p.mu.Unlock()
		stop := context.AfterFunc(ctx, func() { _ = s.CancelWrite(errRequestCanceled) })
		defer stop()
		if err = writeVarint(s, streamPush); err == nil {
			err = writeVarint(s, id)
		}
		if err != nil {
			_ = s.CancelWrite(errInternal)
			_ = p.sendID(frameCancelPush, id)
			return
		}
		req.Body = http.NoBody
		p.server.runHandler(s, req.WithContext(ctx), p, true)
	}()
	return nil
}
