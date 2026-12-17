package webtransport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

type testStream struct{ *bytes.Buffer }

func (testStream) Close() error { return nil }

type accepted struct {
	stream *testStream
	uni    bool
}

type testTransport struct {
	opened     []*testStream
	incoming   chan accepted
	sent       [][]byte
	datagrams  chan []byte
	closedCode uint64
	closedMsg  string
}

func newTestTransport() *testTransport {
	return &testTransport{incoming: make(chan accepted, 4), datagrams: make(chan []byte, 4)}
}

type notifyingTransport struct {
	*testTransport
	notifications chan SessionCloseInfo
}

func (t *notifyingTransport) CloseNotifications() <-chan SessionCloseInfo { return t.notifications }

func (t *testTransport) OpenStream(context.Context, bool) (Stream, error) {
	s := &testStream{Buffer: new(bytes.Buffer)}
	t.opened = append(t.opened, s)
	return s, nil
}

func (t *testTransport) AcceptStream(ctx context.Context) (Stream, bool, error) {
	select {
	case s := <-t.incoming:
		return s.stream, s.uni, nil
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (t *testTransport) SendDatagram(p []byte) error {
	t.sent = append(t.sent, append([]byte(nil), p...))
	return nil
}

func (t *testTransport) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case p := <-t.datagrams:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (t *testTransport) CloseSession(code uint64, message string) error {
	t.closedCode, t.closedMsg = code, message
	return nil
}

func TestOpenStreamWritesTypeAndSessionPreamble(t *testing.T) {
	transport := newTestTransport()
	session, err := NewSession(4, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := session.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stream.SessionID != 4 || stream.Unidirectional {
		t.Fatalf("stream metadata = %+v", stream)
	}
	if got := transport.opened[0].Bytes(); !bytes.Equal(got, []byte{0x40, 0x41, 0x04}) {
		t.Fatalf("stream preamble = %x, want 404104", got)
	}
}

func TestAcceptStreamValidatesPreambleAndReleasesSlot(t *testing.T) {
	transport := newTestTransport()
	session, err := NewSession(4, transport, &Config{MaxIncomingStreams: 1})
	if err != nil {
		t.Fatal(err)
	}
	transport.incoming <- accepted{stream: &testStream{bytes.NewBuffer([]byte{0x40, 0x41, 0x04, 'x'})}}
	stream, err := session.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got [1]byte
	if n, err := stream.Read(got[:]); n != 1 || err != nil || got[0] != 'x' {
		t.Fatalf("stream payload read = %d, %v, %q", n, err, got[:])
	}
	_, _ = stream.Read(got[:]) // EOF releases the accepted-stream slot.
	transport.incoming <- accepted{stream: &testStream{bytes.NewBuffer([]byte{0x40, 0x41, 0x05})}}
	if _, err := session.AcceptStream(context.Background()); !errors.Is(err, ErrWrongSession) {
		t.Fatalf("wrong session error = %v, want ErrWrongSession", err)
	}
}

func TestDatagramContextFramingAndSessionClose(t *testing.T) {
	transport := newTestTransport()
	session, err := NewSession(4, transport, &Config{UseDatagramContexts: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := session.SendDatagram([]byte("out")); err != nil {
		t.Fatal(err)
	}
	if got := transport.sent[0]; !bytes.Equal(got, []byte{0x00, 'o', 'u', 't'}) {
		t.Fatalf("datagram wire payload = %x", got)
	}
	transport.datagrams <- []byte{0x01, 'x'} // unsupported context is skipped
	transport.datagrams <- []byte{0x00, 'i', 'n'}
	got, err := session.ReceiveDatagram(context.Background())
	if err != nil || string(got) != "in" {
		t.Fatalf("ReceiveDatagram() = %q, %v", got, err)
	}
	if err := session.CloseWithError(9, "done"); err != nil {
		t.Fatal(err)
	}
	if !session.Closed() || transport.closedCode != 9 || transport.closedMsg != "done" {
		t.Fatal("session close was not propagated")
	}
	if info, closed := session.CloseInfo(); !closed || info != (SessionCloseInfo{Code: 9, Message: "done"}) {
		t.Fatalf("local close info = %+v, closed=%v", info, closed)
	}
	if _, err := session.ReceiveDatagram(context.Background()); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("closed session receive error = %v", err)
	}
}

func TestCloseSessionCapsuleRoundTripAndUnknownCapsule(t *testing.T) {
	capsule, err := EncodeCloseSessionCapsule(0x01020304, "closed 🙂")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(capsule[:2], []byte{0x68, 0x43}) {
		t.Fatalf("capsule type encoding = %x, want 6843", capsule[:2])
	}
	unknown := []byte{0x40, 0x01, 0x02, 'x', 'y'} // type 1, length 2
	wire := append(unknown, capsule...)
	info, found, err := ReadCloseSessionCapsule(bytes.NewReader(wire))
	if err != nil || !found {
		t.Fatalf("ReadCloseSessionCapsule() = %+v, %v, %v", info, found, err)
	}
	if info.Code != 0x01020304 || info.Message != "closed 🙂" {
		t.Fatalf("close info = %+v", info)
	}
	info, found, err = ReadCloseSessionCapsule(bytes.NewReader(nil))
	if !errors.Is(err, io.EOF) || found || info != (SessionCloseInfo{}) {
		t.Fatalf("empty stream close = %+v, %v, %v", info, found, err)
	}
}

func TestCloseSessionCapsuleRejectsInvalidPayload(t *testing.T) {
	for name, message := range map[string]string{
		"oversize":      string(bytes.Repeat([]byte{'x'}, MaxCloseMessageSize+1)),
		"invalid UTF-8": string([]byte{0xff}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := EncodeCloseSessionCapsule(0, message); err == nil {
				t.Fatal("invalid close message was accepted")
			}
		})
	}
	if _, err := EncodeCloseSessionCapsule(1<<32, ""); err == nil {
		t.Fatal("close code above 32 bits was accepted")
	}
	tooShort := []byte{0x68, 0x43, 0x03, 0, 0, 0}
	if _, _, err := ReadCloseSessionCapsule(bytes.NewReader(tooShort)); !errors.Is(err, ErrInvalidCloseSession) {
		t.Fatalf("short payload error = %v", err)
	}
	invalidUTF8 := []byte{0x68, 0x43, 0x05, 0, 0, 0, 0, 0xff}
	if _, _, err := ReadCloseSessionCapsule(bytes.NewReader(invalidUTF8)); !errors.Is(err, ErrInvalidCloseSession) {
		t.Fatalf("invalid UTF-8 error = %v", err)
	}
}

func TestSessionReceivesPeerCloseAndReportsDetails(t *testing.T) {
	transport := &notifyingTransport{testTransport: newTestTransport(), notifications: make(chan SessionCloseInfo, 1)}
	session, err := NewSession(12, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	transport.notifications <- SessionCloseInfo{Code: 42, Message: "peer done"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	info, err := session.WaitClosed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Code != 42 || info.Message != "peer done" || !session.Closed() {
		t.Fatalf("peer close info = %+v, closed=%v", info, session.Closed())
	}
	if _, err := session.OpenStream(ctx); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("open after peer close error = %v", err)
	}
}

func TestInvalidLocalCloseDoesNotTerminateSession(t *testing.T) {
	transport := newTestTransport()
	session, err := NewSession(16, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.CloseWithError(1<<32, "invalid"); err == nil {
		t.Fatal("out-of-range close code was accepted")
	}
	if session.Closed() {
		t.Fatal("invalid close request terminated the session")
	}
	if err := session.CloseWithError(7, "valid"); err != nil {
		t.Fatal(err)
	}
	if transport.closedCode != 7 || transport.closedMsg != "valid" {
		t.Fatalf("valid close was not sent: code=%d message=%q", transport.closedCode, transport.closedMsg)
	}
}

func TestStreamErrorMappingAndCapsules(t *testing.T) {
	for _, n := range []uint64{0, 29, 30, 31, 59, 60, 0xffffffff} {
		h, err := ApplicationError(n)
		if err != nil {
			t.Fatal(err)
		}
		if value, ok := ParseApplicationError(h); !ok || value != n {
			t.Fatalf("%x mapped to %x", n, h)
		}
	}
	if value, err := ApplicationError(0xffffffff); err != nil || value != lastApplicationError {
		t.Fatal("wrong upper boundary")
	}
	if _, err := ApplicationError(1 << 32); err == nil {
		t.Fatal("accepted error above 32 bits")
	}
	for _, n := range []uint64{firstApplicationError + 30, SessionGoneErrorCode, 0x21, lastApplicationError + 1} {
		if _, ok := ParseApplicationError(n); ok {
			t.Fatalf("reserved code %x accepted", n)
		}
	}
	for _, typ := range []uint64{MaxDataCapsuleType, MaxStreamsUniCapsuleType, MaxStreamsBidiCapsuleType, DataBlockedCapsuleType, StreamsBlockedUniCapsuleType, StreamsBlockedBidiCapsuleType} {
		b, err := EncodeControlCapsule(typ, 1<<31)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ReadCapsule(bytes.NewReader(b))
		if err != nil || c.Type != typ || c.Limit != 1<<31 {
			t.Fatalf("capsule %+v %v", c, err)
		}
		if _, err = ReadCapsule(bytes.NewReader(b[:len(b)-1])); !errors.Is(err, ErrInvalidFlowControl) {
			t.Fatalf("truncation: %v", err)
		}
	}
	if _, err := ReadCapsule(bytes.NewReader([]byte{0x40})); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncation: %v", err)
	}
	if _, err := EncodeControlCapsule(MaxStreamsUniCapsuleType, 1<<60+1); err == nil {
		t.Fatal("accepted invalid stream count")
	}
}

func TestDatagramPayloadUnmodified(t *testing.T) {
	transport := newTestTransport()
	session, err := NewSession(0, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{0xff, 2, 0}
	if err = session.SendDatagram(payload); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(transport.sent[0], payload) {
		t.Fatalf("changed payload: %x", transport.sent[0])
	}
}
