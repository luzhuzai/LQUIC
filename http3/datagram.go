package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

const errDatagram = 0x33

// DatagramStream exchanges RFC 9297 HTTP Datagrams on an extended CONNECT.
// The payload belongs to the negotiated protocol. The library supplies the
// quarter stream ID. Keep the corresponding HTTP send direction open.
type DatagramStream struct {
	mu     sync.Mutex
	st     *transport.Stream
	queue  chan []byte
	closed chan struct{}
}

type datagramKey struct{}

// WithDatagrams opts a single extended CONNECT request into HTTP Datagrams.
// The protocol must explicitly define datagram semantics. Use a streaming
// request body and call Send after receiving a successful response.
func WithDatagrams(req *http.Request) (*http.Request, *DatagramStream, error) {
	if req == nil || req.Method != http.MethodConnect || ConnectProtocol(req) == "" || isWebTransportRequest(req) {
		return nil, nil, errors.New("http3: datagrams require an extended CONNECT protocol")
	}
	d := newDatagramStream()
	return req.WithContext(context.WithValue(req.Context(), datagramKey{}, d)), d, nil
}

// RequestDatagrams returns the datagram stream when a matching protocol and
// bilateral SETTINGS permit HTTP Datagrams.
func RequestDatagrams(req *http.Request) (*DatagramStream, bool) {
	d, ok := req.Context().Value(datagramKey{}).(*DatagramStream)
	return d, ok
}

func newDatagramStream() *DatagramStream {
	return &DatagramStream{queue: make(chan []byte, 64), closed: make(chan struct{})}
}

func (d *DatagramStream) Send(payload []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st == nil {
		return io.ErrClosedPipe
	}
	return sendHTTPDatagram(d.st, payload)
}

func (d *DatagramStream) Receive(ctx context.Context) ([]byte, error) {
	d.mu.Lock()
	st := d.st
	d.mu.Unlock()
	if st == nil {
		return nil, io.ErrClosedPipe
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.closed:
		return nil, io.ErrClosedPipe
	case <-st.ReadDone():
		return nil, io.EOF
	case b := <-d.queue:
		return b, nil
	}
}

func sendHTTPDatagram(st *transport.Stream, payload []byte) error {
	if len(payload) > 65527 {
		return errors.New("http3: datagram exceeds maximum UDP payload")
	}
	b, _ := appendHTTP3Varint(nil, st.ID()/4)
	return st.SendDatagram(append(b, payload...))
}

type datagramRoute struct {
	st *transport.Stream
	in chan []byte
}

type datagramRouter struct {
	mu     sync.Mutex
	active map[uint64]datagramRoute
}

func (p *peerControlState) startDatagrams() {
	if !p.conn.DatagramsEnabled() {
		return
	}
	p.datagrams = &datagramRouter{active: make(map[uint64]datagramRoute)}
	go p.receiveDatagrams()
}

func (p *peerControlState) checkDatagramRequest(req *http.Request) error {
	d, ok := RequestDatagrams(req)
	if !ok {
		return nil
	}
	if req.Method != http.MethodConnect || ConnectProtocol(req) == "" || p.datagrams == nil || p.getSetting(settingH3Datagram) != 1 {
		return errors.New("http3: extended CONNECT datagrams not negotiated")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st != nil {
		return errors.New("http3: datagram stream already in use")
	}
	select {
	case <-d.closed:
		return io.ErrClosedPipe
	default:
		return nil
	}
}

func (p *peerControlState) trackHTTP(req *http.Request, st *transport.Stream) func() {
	if p.datagrams == nil {
		return func() {}
	}
	d, ok := RequestDatagrams(req)
	var ch chan []byte
	if ok {
		d.mu.Lock()
		if d.st != nil {
			d.mu.Unlock()
			rejectWTStream(st, errRequestCanceled)
			return func() {}
		}
		select {
		case <-d.closed:
			d.mu.Unlock()
			rejectWTStream(st, errRequestCanceled)
			return func() {}
		default:
		}
		d.st = st
		ch = d.queue
		d.mu.Unlock()
	}
	p.datagrams.track(st, ch)
	return func() {
		p.datagrams.remove(st.ID())
		if ok {
			d.mu.Lock()
			if d.st == st {
				d.st = nil
				close(d.closed)
			}
			d.mu.Unlock()
		}
	}
}

func (s *Server) datagramRequest(p *peerControlState, r *http.Request) *http.Request {
	proto := ConnectProtocol(r)
	if proto != "" && slices.Contains(s.DatagramProtocols, proto) && p.datagrams != nil && p.getSetting(settingH3Datagram) == 1 {
		return r.WithContext(context.WithValue(r.Context(), datagramKey{}, newDatagramStream()))
	}
	return r
}

func (router *datagramRouter) track(st *transport.Stream, in chan []byte) {
	router.mu.Lock()
	router.active[st.ID()] = datagramRoute{st, in}
	router.mu.Unlock()
}

func (router *datagramRouter) remove(id uint64) {
	router.mu.Lock()
	delete(router.active, id)
	router.mu.Unlock()
}

// RFC 9297 §2.1 allows silently dropping datagrams that beat the request.
// No timer, stream, or queue is allocated for an unrecognized stream ID.
func (p *peerControlState) receiveDatagrams() {
	select {
	case <-p.ready:
	case <-p.conn.Done():
		return
	}
	if p.getError() != nil {
		return
	}
	for {
		b, err := p.conn.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		quarter, n, err := decodeVarintBytes(b)
		if err != nil || quarter >= 1<<60 {
			p.fail(errDatagram, errors.New("http3: invalid quarter stream ID"))
			return
		}
		if quarter >= p.conn.ClientStreamLimit() {
			p.fail(errID, errors.New("http3: datagram exceeds stream limit"))
			return
		}
		p.datagrams.mu.Lock()
		route, ok := p.datagrams.active[4*quarter]
		p.datagrams.mu.Unlock()
		if !ok {
			continue
		}
		select {
		case <-route.st.ReadDone():
			continue
		default:
		}
		if route.in == nil || p.getSetting(settingH3Datagram) != 1 {
			rejectWTStream(route.st, errDatagram)
			continue
		}
		select {
		case route.in <- b[n:]:
		default:
		}
	}
}
