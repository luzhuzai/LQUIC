package moqt

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/server"
	"github.com/luzhuzai/LQUIC/webtransport"
)

// Exercise the complete path through two WebTransport CONNECT sessions on one
// real LQUIC connection. The relay must isolate aliases and request IDs.
func TestNativeWebTransportRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cfg := http3.ConfigureTLSConfig(ts.TLS)
	ts.Close()
	q := &lquic.QUICConfig{EnableDatagrams: true, EnableReliableStreamReset: true}
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: cfg, QUICConfig: q})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	broker := NewBroker()
	failed := make(chan error, 2)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := webtransport.SessionFromContext(r.Context())
		if !ok || r.Header.Get("WT-Available-Protocols") != `"moqt-22"` {
			http.Error(w, "missing moqt", 400)
			return
		}
		w.Header().Set("WT-Protocol", `"moqt-22"`)
		w.WriteHeader(http.StatusOK)
		peer, err := NewWebTransportAdapter(session, ServerEndpoint, nil)
		if err == nil {
			err = peer.Start(ctx)
		}
		if err == nil {
			err = broker.ServeRelay(ctx, peer)
		}
		if err != nil && !errors.Is(err, webtransport.ErrSessionClosed) && !errors.Is(err, context.Canceled) {
			failed <- err
			cancel()
		}
	})
	srv := http3.NewServer(handler, cfg, q)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ep) }()
	tr := http3.NewTransport(&tls.Config{InsecureSkipVerify: true}, q)
	tr.RequireWebTransportProtocol = true
	defer func() {
		cancel()
		_ = tr.Close()
		_ = ep.Close()
		<-done
		select {
		case err := <-failed:
			t.Errorf("relay error: %v", err)
		default:
		}
	}()
	dial := func() *WebTransportAdapter {
		t.Helper()
		base := "https://" + ep.Addr().String()
		req, _ := http.NewRequest(http.MethodConnect, base+"/media", nil)
		req.Header.Set("Origin", base)
		req.Header.Set("WT-Available-Protocols", `"moqt-22"`)
		session, resp, err := tr.DialWebTransport(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || resp.Header.Get("WT-Protocol") != `"moqt-22"` {
			t.Fatalf("protocol negotiation failed: %v", resp)
		}
		a, err := NewWebTransportAdapter(session, ClientEndpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = a.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if err = a.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
		return a
	}
	pub, sub := dial(), dial()
	name := TrackName{Namespace: Namespace{[]byte("demo")}, Name: []byte("video")}
	fields := MessageFields{Namespace: name.Namespace, TrackName: name.Name}
	pf := fields
	pf.TrackAlias, pf.HasTrackAlias = 42, true
	pf.TrackProperties = []KeyValue{{Type: 0x0e, Integer: 55}}
	publish, err := pub.OpenRequest(ctx, MsgPublish, pf)
	if err != nil {
		t.Fatal(err)
	}
	if publish.Message.Type != MsgRequestOK {
		t.Fatalf("publish: %+v", publish.Fields)
	}
	subscribe, err := sub.OpenRequest(ctx, MsgSubscribe, fields)
	if err != nil {
		t.Fatal(err)
	}
	if subscribe.Message.Type != MsgSubscribeOK || !subscribe.Fields.HasTrackAlias {
		t.Fatalf("subscribe: %+v", subscribe.Fields)
	}
	alias := subscribe.Fields.TrackAlias
	if alias == pf.TrackAlias {
		t.Fatal("expected downstream alias assignment")
	}
	if subscribe.Fields.RequestID != 0 || publish.Fields.RequestID != 0 {
		t.Fatal("new sessions must start at request ID zero")
	}
	if err = pub.SendObjectDatagram(Object{TrackAlias: 42, Location: Location{Group: 2, Object: 3}, Payload: []byte("newest")}, true); err != nil {
		t.Fatal(err)
	}
	datagram, err := sub.ReceiveObjectDatagram(ctx)
	if err != nil || datagram.TrackAlias != alias || datagram.Priority != 55 || string(datagram.Payload) != "newest" {
		t.Fatalf("datagram=%+v err=%v", datagram, err)
	}
	h := SubgroupHeader{TrackAlias: 42, GroupID: 1, SubgroupIDMode: 1, Priority: 22, Properties: true, FirstObject: true, EndOfGroup: true}
	frame := bytes.Repeat([]byte("frame"), 500)
	if err = pub.SendSubgroup(ctx, h, []SubgroupObject{{IDDelta: 5, Payload: frame, Properties: []KeyValue{{Type: 2, Integer: 300}}}, {IDDelta: 2, Payload: []byte("end")}}); err != nil {
		t.Fatal(err)
	}
	header, objects, err := sub.ReceiveSubgroup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if header.TrackAlias != alias || header.SubgroupID != 5 || !header.FirstObject || !header.EndOfGroup || len(objects) != 2 || objects[1].Location.Object != 8 || !bytes.Equal(objects[0].Payload, frame) || len(objects[0].Properties) != 1 {
		t.Fatalf("subgroup=%+v objects=%d", header, len(objects))
	}
	status, sf, err := sub.RoundTripRequest(ctx, MsgTrackStatus, fields, Draft22ParameterDecoder)
	if err != nil || status.Type != MsgRequestOK || len(sf.Parameters) != 1 || !bytes.Equal(sf.Parameters[0].Value, []byte{2, 3}) {
		t.Fatalf("track status %+v %v", sf, err)
	}

	// Concurrent requests deliberately use different group orders. Responses
	// are routed by request ID even when the data streams arrive out of order.
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			desc := i%2 == 1
			response, got, e := sub.Fetch(ctx, name, Location{}, &Location{Group: 10}, desc)
			if e == nil && (response.EndLocation != (Location{Group: 2, Object: 3}) || len(got) != 3 || got[0].Datagram != desc || got[2].Datagram == desc) {
				e = ErrMalformed
			}
			results <- e
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	_, empty, err := sub.Fetch(ctx, name, Location{}, &Location{Group: 1, Object: 1}, false)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty FETCH=%v err=%v", empty, err)
	}
	_, _, err = sub.Fetch(ctx, name, Location{Group: 20}, nil, false)
	var rejected *RequestError
	if !errors.As(err, &rejected) || rejected.Code != ErrorInvalidRange {
		t.Fatalf("range error=%v", err)
	}
	fillSub, fill, err := sub.SubscribeWithFill(ctx, name, Location{Group: 1, Object: 6}, true)
	if err != nil || len(fill) != 2 || !fill[0].Datagram || fill[1].Location.Object != 8 {
		t.Fatalf("fill: %d objects %v", len(fill), err)
	}
	for _, forward := range []byte{0, 1} {
		typ, resp, e := sub.UpdateSubscription(ctx, fillSub, []Parameter{{Type: 0x10, Value: []byte{forward}}})
		if e != nil || typ.Type != MsgRequestOK || len(resp.Parameters) != 1 {
			t.Fatalf("update: %v %+v", e, resp)
		}
	}
	if err = publish.FinishPublish(1); err != nil {
		t.Fatal(err)
	}
	m, ending, err := subscribe.ReadResponse(ctx)
	if err != nil || m.Type != MsgPublishDone || ending.StatusCode != PublishTrackEnded || ending.StreamCount != 1 {
		t.Fatalf("PUBLISH_DONE=%+v err=%v", ending, err)
	}
	_ = fillSub.Stream.Close()
	m, ending, err = fillSub.ReadResponse(ctx)
	if err != nil || m.Type != MsgPublishDone || ending.StreamCount != 1 {
		t.Fatalf("fill PUBLISH_DONE=%+v %v", ending, err)
	}
	_ = subscribe.Stream.Close()
	if _, _, err = subscribe.ReadResponse(ctx); err != io.EOF {
		t.Fatalf("missing FIN after PUBLISH_DONE: %v", err)
	}
	response, got, err := sub.Fetch(ctx, name, Location{}, nil, false)
	if err != nil || !response.EndOfTrack || len(got) != 3 {
		t.Fatalf("final FETCH objects=%d end=%t err=%v", len(got), response.EndOfTrack, err)
	}
}
