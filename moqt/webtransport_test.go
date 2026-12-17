package moqt

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/webtransport"
)

type adapterTestTransport struct {
	incoming chan adapterTestIncoming
	uni      chan webtransport.Stream
	dgrams   chan []byte
	peer     *adapterTestTransport
}

type adapterTestIncoming struct {
	stream webtransport.Stream
	uni    bool
}

type adapterTestPipe struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *adapterTestPipe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *adapterTestPipe) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *adapterTestPipe) Close() error                { return p.w.Close() }

func newAdapterTestPipe() (*adapterTestPipe, *adapterTestPipe) {
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	return &adapterTestPipe{r: ar, w: aw}, &adapterTestPipe{r: br, w: bw}
}

func newAdapterTestPair() (*webtransport.Session, *webtransport.Session) {
	a := &adapterTestTransport{incoming: make(chan adapterTestIncoming, 8), uni: make(chan webtransport.Stream, 8), dgrams: make(chan []byte, 8)}
	b := &adapterTestTransport{incoming: make(chan adapterTestIncoming, 8), uni: make(chan webtransport.Stream, 8), dgrams: make(chan []byte, 8)}
	a.peer, b.peer = b, a
	left, _ := webtransport.NewSession(0, a, nil)
	right, _ := webtransport.NewSession(0, b, nil)
	return left, right
}

func (t *adapterTestTransport) OpenStream(ctx context.Context, uni bool) (webtransport.Stream, error) {
	local, remote := newAdapterTestPipe()
	if uni {
		select {
		case t.peer.uni <- remote:
			return local, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case t.peer.incoming <- adapterTestIncoming{stream: remote, uni: uni}:
		return local, nil
	case <-ctx.Done():
		_ = local.Close()
		_ = remote.Close()
		return nil, ctx.Err()
	}
}
func (t *adapterTestTransport) AcceptStream(ctx context.Context) (webtransport.Stream, bool, error) {
	select {
	case in := <-t.incoming:
		return in.stream, in.uni, nil
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}
func (t *adapterTestTransport) AcceptStreamDirection(ctx context.Context, uni bool) (webtransport.Stream, error) {
	if !uni {
		s, _, err := t.AcceptStream(ctx)
		return s, err
	}
	select {
	case s := <-t.uni:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (p *adapterTestPipe) CancelRead(uint64) error { return p.r.Close() }
func (t *adapterTestTransport) SendDatagram(b []byte) error {
	t.peer.dgrams <- append([]byte(nil), b...)
	return nil
}
func (t *adapterTestTransport) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case b := <-t.dgrams:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (t *adapterTestTransport) CloseSession(uint64, string) error { return nil }

func TestWebTransportAdapterSetupRequestAndDatagram(t *testing.T) {
	clientWT, serverWT := newAdapterTestPair()
	defer clientWT.Close()
	defer serverWT.Close()
	client, err := NewWebTransportAdapter(clientWT, ClientEndpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewWebTransportAdapter(serverWT, ServerEndpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	starts := make(chan error, 2)
	go func() { starts <- client.Start(ctx) }()
	go func() { starts <- server.Start(ctx) }()
	if err := <-starts; err != nil {
		t.Fatal(err)
	}
	if err := <-starts; err != nil {
		t.Fatal(err)
	}
	if err := client.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := server.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.PeerSetupOptions(); !ok {
		t.Fatal("client did not retain peer SETUP")
	}

	responseBody, err := (MessageFields{ErrorCode: 1, Reason: "not found"}).MarshalBody(MsgRequestError)
	if err != nil {
		t.Fatal(err)
	}
	requestDone := make(chan error, 1)
	go func() {
		req, e := server.AcceptRequest(ctx, nil)
		if e != nil {
			requestDone <- e
			return
		}
		if req.Message.Type != MsgTrackStatus || req.Fields.RequestID != 0 {
			requestDone <- ErrProtocol
			return
		}
		requestDone <- req.Respond(Message{Type: MsgRequestError, Body: responseBody})
	}()
	response, fields, err := client.RoundTripRequest(ctx, MsgTrackStatus, MessageFields{Namespace: Namespace{[]byte("demo")}, TrackName: []byte("video")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if response.Type != MsgRequestError || fields.Reason != "not found" {
		t.Fatalf("response = %#v, fields %#v", response, fields)
	}
	if err := <-requestDone; err != nil {
		t.Fatal(err)
	}

	obj := Object{TrackAlias: 9, Location: Location{Group: 2, Object: 3}, Priority: 4, Payload: []byte("frame")}
	if err := client.SendObjectDatagram(obj, false); err != nil {
		t.Fatal(err)
	}
	received, err := server.ReceiveObjectDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if received.TrackAlias != obj.TrackAlias || received.Location != obj.Location || string(received.Payload) != string(obj.Payload) {
		t.Fatalf("datagram object = %#v", received)
	}
}
