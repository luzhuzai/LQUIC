package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

func awaitH3State(t *testing.T, ctx context.Context, ready func() bool) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !ready() {
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestServerConcurrentAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	release := make(chan struct{})
	var srv *Server
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
		}
		_, _ = io.WriteString(w, "ok")
	}, func(s *Server) { srv = s; s.MaxConcurrentRequests = 1 })
	get := func(path string) (*http.Response, error) {
		r, _ := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		return tr.RoundTrip(r)
	}
	held, err := get("/hold")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Body.Close()
	if rsp, err := get("/blocked"); !errors.Is(err, ErrRequestRejected) {
		if rsp != nil {
			rsp.Body.Close()
		}
		t.Fatalf("over limit = %v", err)
	}
	if got := srv.Stats(); got != (ServerStats{Connections: 1, ActiveRequests: 1, PeakRequests: 1, AdmittedRequests: 1, RejectedRequests: 1}) {
		t.Fatalf("while blocked: %+v", got)
	}
	close(release)
	if _, err = io.Copy(io.Discard, held.Body); err != nil {
		t.Fatal(err)
	}
	awaitH3State(t, ctx, func() bool { return srv.Stats().ActiveRequests == 0 })
	next, err := get("/next")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Body.Close()
	if b, err := io.ReadAll(next.Body); err != nil || string(b) != "ok" {
		t.Fatalf("%q %v", b, err)
	}
	awaitH3State(t, ctx, func() bool { return srv.Stats().ActiveRequests == 0 })
	if got := srv.Stats(); got != (ServerStats{Connections: 1, PeakRequests: 1, AdmittedRequests: 2, RejectedRequests: 1}) {
		t.Fatalf("after release: %+v", got)
	}
}

func TestH3ServerValidation(t *testing.T) {
	for _, s := range []*Server{
		{MaxConcurrentRequests: -1},
		{DatagramProtocols: []string{"bad protocol"}},
		{DatagramProtocols: []string{"webtransport-h3"}},
		{Origins: []string{"https://::1:443"}},
		{Origins: []string{"https://[127.0.0.1]"}},
	} {
		if s.validate() == nil {
			t.Errorf("unexpectedly accepted %+v", s)
		}
	}
}

// A PRIORITY_UPDATE may overtake HEADERS. The older Priority header must
// never overwrite this signal. Reprioritization must still work mid-response.
func TestHTTP3RequestReprioritization(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	early := Priority{Urgency: 1, Incremental: true}
	later := Priority{Urgency: 2}
	var srv *Server
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		st := w.(*responseWriter).stream
		if p := Priority(st.Priority()); p != early {
			t.Errorf("priority after HEADERS = %+v", p)
		}
		w.(http.Flusher).Flush()
		for Priority(st.Priority()) != later {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
		_, _ = io.WriteString(w, "updated")
	}, func(s *Server) { srv = s })
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/dynamic", nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	payload := append([]byte{0}, FormatPriority(early)...)
	if err = cc.peer.sendControl(framePriorityUpdateRequest, payload); err != nil {
		t.Fatal(err)
	}
	awaitH3State(t, ctx, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		for p := range srv.peers {
			if Priority(p.conn.StreamPriority(0)) == early {
				return true
			}
		}
		return false
	})
	SetRequestPriority(req.Header, 6, false)
	req, update := WithPriorityUpdates(req)
	if update(later) == nil {
		t.Fatal("update before dispatch succeeded")
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if update(Priority{Urgency: 8}) == nil {
		t.Fatal("invalid urgency")
	}
	if err = update(later); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "updated" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestHTTP3PushReprioritization(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	target := Priority{Urgency: 0, Incremental: true}
	arrived := make(chan error, 1)
	var srv *Server
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/asset" {
			st := w.(*responseWriter).stream
			w.(http.Flusher).Flush()
			for Priority(st.Priority()) != target {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Millisecond):
				}
			}
			_, _ = io.WriteString(w, "pushed")
			return
		}
		if err := w.(http.Pusher).Push("/asset", nil); err != nil {
			t.Error(err)
		}
	}, func(s *Server) { srv = s })
	tr.OnPush = func(req *http.Request, resp *http.Response) {
		if err := UpdatePushPriority(req, target); err != nil {
			arrived <- err
			return
		}
		b, err := io.ReadAll(resp.Body)
		if err == nil && string(b) != "pushed" {
			err = errors.New("missing pushed response")
		}
		arrived <- err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/", nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	awaitH3State(t, ctx, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		for p := range srv.peers {
			p.mu.Lock()
			ok := p.push.allowed
			p.mu.Unlock()
			if ok {
				return true
			}
		}
		return false
	})
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-arrived:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
