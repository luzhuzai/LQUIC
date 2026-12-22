package http3

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// Stopping a stale admission handle must have no effect on a new lease,
// even if sync.Pool handed the same underlying alarm to another stream.
func TestHeaderTimerLeaseIsolation(t *testing.T) {
	s := Server{ReadHeaderTimeout: time.Hour}
	first := s.headerDeadline(nil)
	if !first.stop() || first.alarm != nil {
		t.Fatal("completed header retained its alarm")
	}
	second := s.headerDeadline(nil)
	defer second.stop()
	if !first.stop() || second.alarm == nil || !second.stop() {
		t.Fatal("a second stop on the old request changed the new deadline")
	}
}

func TestHandlerRequestIsolation(t *testing.T) {
	for _, method := range []string{http.MethodHead, http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			originalURL := &url.URL{Scheme: "https", Host: "example.test", Path: "/request"}
			state := &tls.ConnectionState{NegotiatedProtocol: "h3"}
			req := &http.Request{Method: method, URL: originalURL, TLS: state, Host: "example.test", RemoteAddr: "127.0.0.1:1234"}
			var w responseWriter
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := w.handlerRequest(req, ctx)
			// A wrapper can rewrite a request before dispatching to a handler.
			r.Method, r.Host, r.RemoteAddr, r.URL, r.TLS = http.MethodPost, "changed", "", nil, nil
			cancel()
			if r.Context().Err() != context.Canceled {
				t.Fatal("request context lost its cancellation")
			}
			if w.req.Method != method || w.req.URL != originalURL || w.req.Host != "example.test" || w.req.RemoteAddr != "127.0.0.1:1234" || w.req.TLS != state {
				t.Fatal("handler replaced metadata used for response framing or push")
			}
			if got, want := isTunnel(w.req.connect, 200), method == http.MethodConnect; got != want {
				t.Fatalf("tunnel = %t, want %t", got, want)
			}
		})
	}
}
