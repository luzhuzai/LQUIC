package moqt

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestFetchWireVectors(t *testing.T) {
	objects := []Object{
		{Location: Location{7, 4}, SubgroupID: 5, Priority: 17, Payload: []byte("A")},
		{Location: Location{7, 5}, SubgroupID: 5, Priority: 17},
		{Location: Location{7, 8}, SubgroupID: 6, Priority: 17, Payload: []byte("B")},
		{Location: Location{7, 9}, RangeEnd: FetchRangeUnknown},
		{Location: Location{7, 10}, SubgroupID: 6, Priority: 17},
		{Location: Location{4, 0}, Priority: 17, Datagram: true, Properties: []KeyValue{{Type: 2, Integer: 9}}},
	}
	wire := []byte{
		0x1f, 7, 5, 4, 17, 1, 'A', // full fields
		0x01, 0, // reuse previous subgroup, empty payload, no status
		0x06, 3, 1, 'B', // subgroup + 1 and explicit object delta
		0x81, 0x0c, 7, 9, // end of unknown range
		0x01, 0, // priority and subgroup survive range markers
		0x6c, 2, 0, 2, 2, 9, 0, // descending group, datagram properties
	}
	got, err := EncodeFetchObjects(objects, true)
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("encode=%x err=%v", got, err)
	}
	decoded, err := ParseFetchObjects(wire, true)
	if err != nil || len(decoded) != len(objects) {
		t.Fatalf("decode=%v err=%v", decoded, err)
	}
	for i, o := range decoded {
		w := objects[i]
		if o.Location != w.Location || o.Datagram != w.Datagram || o.RangeEnd != w.RangeEnd || o.SubgroupID != w.SubgroupID || o.Priority != w.Priority || !bytes.Equal(o.Payload, w.Payload) {
			t.Fatalf("object %d=%+v", i, o)
		}
	}
	if len(decoded[5].Properties) != 1 || decoded[5].Properties[0].Integer != 9 {
		t.Fatal("lost properties")
	}
	// Datagram flag suppresses the subgroup bits, even if nonzero.
	wire[len(wire)-7] |= 3
	if _, err := ParseFetchObjects(wire, true); err != nil {
		t.Fatal(err)
	}
}

func TestFetchRejectsMalformedData(t *testing.T) {
	maxWire, _ := appendVarint(nil, MaxVarInt)
	for _, b := range [][]byte{
		{0, 1, 2}, {0x0c, 0, 0, 0}, {0x1d, 0, 0, 5, 0}, {0x1e, 0, 0, 5, 0}, // missing fields
		{0x80, 0x80, 1, 1},                                         // unknown range marker
		{0x1c, 0, 0, 42, 3, 1},                                     // truncated body
		{0x1c, 0, 0, 42, 0, 0x0c, 0, 1, 0},                         // descending before zero
		{0x1c, 2, 0, 42, 0, 0x04, 0, 0},                            // repeated location
		append(append([]byte{0x1c, 7}, maxWire...), 42, 0, 0, 0),   // prior object + 1
		append(append([]byte{0x1f, 1}, maxWire...), 0, 2, 0, 2, 0), // prior subgroup + 1
	} {
		if _, err := ParseFetchObjects(b, true); err == nil {
			t.Errorf("accepted malformed stream %x", b)
		}
	}
	src := []Object{{Location: Location{2, 0}}, {Location: Location{1, 0}}}
	if _, err := EncodeFetchObjects(src, false); !errors.Is(err, ErrProtocol) {
		t.Fatal("ascending order not validated")
	}
	if _, err := ParseFetchObjects(nil, false); err != nil {
		t.Fatal(err)
	}
}

func TestBrokerFetchSnapshotAndLimits(t *testing.T) {
	name := TrackName{Namespace: Namespace{[]byte("x")}, Name: []byte("y")}
	b := NewBroker()
	if _, _, err := b.Fetch(name, Location{}, nil, false); !errors.Is(err, ErrTrackNotFound) {
		t.Fatal(err)
	}
	if _, err := b.PublishTrack(name, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Fetch(name, Location{}, nil, false); !errors.Is(err, ErrInvalidRange) {
		t.Fatal(err)
	}
	for _, l := range []Location{{9, 2}, {4, 3}, {9, 0}, {2, 3}} {
		if _, err := b.PublishObject(name, Object{Location: l, Payload: []byte("data")}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.PublishObject(name, Object{Location: Location{9, 2}}); !errors.Is(err, ErrProtocol) {
		t.Fatal(err)
	}
	f, objs, err := b.Fetch(name, Location{4, 3}, &Location{10, 5}, true)
	if err != nil || len(objs) != 3 || f.EndLocation != (Location{9, 2}) || objs[0].Location != (Location{9, 0}) || objs[2].Location != (Location{4, 3}) {
		t.Fatalf("response=%+v objects=%+v error=%v", f, objs, err)
	}
	objs[0].Payload[0] = 'X'
	track, _ := b.Lookup(name)
	if *track.Largest != f.EndLocation || string(track.Objects[2].Payload) != "data" {
		t.Fatal("cache modified by caller")
	}
	for _, v := range []struct {
		in  []byte
		out Location
	}{
		{[]byte{1, 0}, Location{10, 0}}, {[]byte{1, 2}, Location{8, 0}}, {[]byte{1, 11}, Location{}}, {[]byte{5}, Location{9, 3}},
	} {
		got, _, err := resolveRange([]Parameter{{Type: 0x21, Value: v.in}}, track.Largest)
		if got != v.out || err != nil {
			t.Fatalf("filter %x=%+v %v", v.in, got, err)
		}
	}
	over, _ := appendVarint([]byte{3}, MaxVarInt)
	over = append(over, 0, 1)
	if _, _, err := resolveRange([]Parameter{{Type: 0x21, Value: over}}, nil); !errors.Is(err, ErrProtocol) {
		t.Fatal("allowed overflowing group range")
	}
}

func TestFetchBeforeResponse(t *testing.T) {
	left, right := newAdapterTestPair()
	defer left.Close()
	defer right.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	a, _ := NewWebTransportAdapter(left, ClientEndpoint, nil)
	b, _ := NewWebTransportAdapter(right, ServerEndpoint, nil)
	done := make(chan error, 1)
	go func() {
		if err := b.Start(ctx); err != nil {
			done <- err
			return
		}
		req, err := b.AcceptRequest(ctx, Draft22ParameterDecoder)
		if err != nil {
			done <- err
			return
		}
		objects := []Object{{Location: Location{1, 3}, Priority: 17, Payload: []byte("early")}}
		if err = b.SendFetchStream(ctx, req.Fields.RequestID, objects, false); err != nil {
			done <- err
			return
		}
		body, _ := (MessageFields{EndLocation: Location{1, 3}}).MarshalBody(MsgFetchOK)
		done <- req.Respond(Message{Type: MsgFetchOK, Body: body})
	}()
	if err := a.Start(ctx); err != nil {
		t.Fatal(err)
	}
	_, objects, err := a.Fetch(ctx, TrackName{Namespace: Namespace{[]byte("ns")}, Name: []byte("n")}, Location{}, nil, false)
	if err != nil || len(objects) != 1 || string(objects[0].Payload) != "early" {
		t.Fatalf("objects=%+v err=%v", objects, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
