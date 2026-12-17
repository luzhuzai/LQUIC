package http3

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	lquic "github.com/luzhuzai/LQUIC"
)

func TestConfigureTLSConfigClonesAndSetsHTTP3ALPN(t *testing.T) {
	original := &tls.Config{NextProtos: []string{"h2"}}
	configured := ConfigureTLSConfig(original)
	if configured == original {
		t.Fatal("ConfigureTLSConfig returned the original TLS config")
	}
	if len(configured.NextProtos) != 1 || configured.NextProtos[0] != "h3" {
		t.Fatalf("configured ALPN = %v, want [h3]", configured.NextProtos)
	}
	if len(original.NextProtos) != 1 || original.NextProtos[0] != "h2" {
		t.Fatalf("original TLS config was mutated: %v", original.NextProtos)
	}
}

func TestConstructorsUseNativeConfig(t *testing.T) {
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	tlsConfig := &tls.Config{}
	quicConfig := &lquic.QUICConfig{EnableDatagrams: true}

	server := NewServer(handler, tlsConfig, quicConfig)
	if server.Handler == nil || server.TLSConfig == tlsConfig || server.QUICConfig != quicConfig {
		t.Fatal("server constructor did not preserve native configuration")
	}
	if got := server.TLSConfig.NextProtos; len(got) != 1 || got[0] != "h3" {
		t.Fatalf("server ALPN = %v, want [h3]", got)
	}
	transport := NewTransport(tlsConfig, quicConfig)
	if transport.TLSClientConfig == tlsConfig || transport.QUICConfig != quicConfig {
		t.Fatal("transport constructor did not preserve native configuration")
	}
	if got := transport.TLSClientConfig.NextProtos; len(got) != 1 || got[0] != "h3" {
		t.Fatalf("transport ALPN = %v, want [h3]", got)
	}
	if client := NewHTTPClient(nil, nil); client.Transport == nil {
		t.Fatal("NewHTTPClient returned no transport")
	}
}

func TestRequestWasEarlyDataAndRejectEarlyData(t *testing.T) {
	called := false
	handler := RejectEarlyData(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))

	earlyReq := httptest.NewRequest(http.MethodPost, "https://example.test/", nil)
	earlyReq = earlyReq.WithContext(contextWithEarlyData(earlyReq, true))
	if !RequestWasEarlyData(earlyReq) {
		t.Fatal("RequestWasEarlyData returned false for an early request")
	}
	earlyResp := httptest.NewRecorder()
	handler.ServeHTTP(earlyResp, earlyReq)
	if earlyResp.Code != http.StatusTooEarly || called {
		t.Fatalf("early request got status %d and handler called=%v", earlyResp.Code, called)
	}

	regularReq := httptest.NewRequest(http.MethodPost, "https://example.test/", nil)
	if RequestWasEarlyData(regularReq) {
		t.Fatal("ordinary request was reported as early data")
	}
	regularResp := httptest.NewRecorder()
	handler.ServeHTTP(regularResp, regularReq)
	if regularResp.Code != http.StatusNoContent || !called {
		t.Fatalf("regular request got status %d and handler called=%v", regularResp.Code, called)
	}
}

func contextWithEarlyData(req *http.Request, early bool) context.Context {
	return context.WithValue(req.Context(), earlyDataContextKey{}, early)
}
