package http3

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

// An application may never read a response after canceling its request.
// Release the connection even when cancellation follows the final headers.
func TestClientCancellationReleasesUnreadResponse(t *testing.T) {
	f := clientFixtureFor(t)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	if err := writeFrame(st, frameHeaders, []byte{0, 0, 0xd9}); err != nil {
		t.Fatal(err)
	}
	r := clientReply(t, f.ctx, result)
	if r.err != nil {
		t.Fatal(r.err)
	}
	cancel()
	select {
	case <-st.WriteAborted():
	case <-f.ctx.Done():
		t.Fatal("unread response not canceled")
	}
	for {
		f.tr.mu.Lock()
		users := -1
		for cc := range f.tr.conns {
			users = cc.users
		}
		f.tr.mu.Unlock()
		if users == 0 {
			break
		}
		select {
		case <-time.After(time.Millisecond):
		case <-f.ctx.Done():
			t.Fatalf("canceled exchange still holds the connection, users=%d", users)
		}
	}
	if err := r.resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if r.resp.Body.(*messageBody).onFinish != nil {
		t.Fatal("closed body retained the exchange")
	}
}

// Neither the single-frame upload nor a blocked stream write requires
// subscribing to STOP_SENDING on behalf of an in-memory reader.
func TestClientStopSendingDuringMemoryUpload(t *testing.T) {
	f := clientFixtureFor(t)
	req, _ := http.NewRequestWithContext(f.ctx, http.MethodPost, f.url, bytes.NewReader(make([]byte, 512<<10)))
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	if err := st.CancelRead(errNoError); err != nil {
		t.Fatal(err)
	}
	clientSendOK(t, st)
	r := clientReply(t, f.ctx, result)
	if r.err != nil || r.resp.StatusCode != http.StatusOK {
		t.Fatalf("early response %v, %v", r.resp, r.err)
	}
	if _, err := io.ReadAll(r.resp.Body); err != nil {
		t.Fatal(err)
	}
	if r.resp.Body.(*messageBody).onFinish != nil {
		t.Fatal("body retained the exchange after EOF")
	}
}
