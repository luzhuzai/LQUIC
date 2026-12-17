package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
)

func TestQPACKConfigValidation(t *testing.T) {
	for _, bad := range []QPACKConfig{
		{MaxTableCapacity: qpack.MaxTableCapacity + 1},
		{MaxBlockedStreams: qpack.MaxBlockedStreams + 1},
		{MaxFieldSectionSize: qpack.MaxFieldSectionSize + 1},
		{BlockedTimeout: -time.Second},
		{WriteTimeout: -time.Second},
		{NeverIndex: []string{"Bad Name"}},
	} {
		if _, err := bad.normalized(); err == nil {
			t.Fatalf("accepted invalid config %+v", bad)
		}
	}
	cfg := QPACKConfig{NeverIndex: []string{"X-Private", ":Path"}}
	got, err := cfg.normalized()
	if err != nil || got.MaxBlockedStreams != 0 || got.MaxTableCapacity != 0 ||
		got.MaxFieldSectionSize != qpack.MaxFieldSectionSize || got.WriteTimeout != 10*time.Second ||
		got.BlockedTimeout != 10*time.Second || got.NeverIndex[0] != "x-private" || got.NeverIndex[1] != ":path" ||
		cfg.NeverIndex[0] != "X-Private" {
		t.Fatalf("bad normalized config %+v, %v", got, err)
	}
}

func TestQPACKCriticalWriteWatchdog(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	expired := make(chan struct{})
	writer := criticalWriter{w, 10 * time.Millisecond, func() {
		close(expired)
		_ = r.Close()
	}}
	result := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte{1})
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("write error = %v", err)
		}
		<-expired
	case <-time.After(2 * time.Second):
		t.Fatal("critical writer did not interrupt blocked write")
	}
}

func TestQPACKStreamFailureIsolation(t *testing.T) {
	cfg := DefaultQPACKConfig()
	cfg.MaxFieldSectionSize = 512
	cfg.MaxTableCapacity = 256
	cfg.MaxBlockedStreams = 1
	cfg.BlockedTimeout = 30 * time.Millisecond
	tr, base := testHTTP3(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}, func(s *Server) { s.QPACK = &cfg })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	p := cc.peer
	if p.getSetting(settingMaxFieldSectionSize) != 512 || p.getSetting(settingQPACKMaxTableCapacity) != 256 || p.getSetting(settingQPACKBlockedStreams) != 1 {
		t.Fatal("server settings did not reflect its QPACK configuration")
	}
	for _, tc := range []struct {
		name  string
		block []byte
		reset uint64
	}{
		{"blocked timeout", []byte{2, 0x80, 0x10}, errRequestCanceled},
		{"integer overflow", append(bytes.Repeat([]byte{0xff}, 9), 0x7f, 0), errDecompressionFailed},
		{"decoded aggregate", append([]byte{0, 0}, bytes.Repeat([]byte{0xd1}, 13)...), 0},
	} {
		stream, err := p.conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		stop := context.AfterFunc(ctx, func() { _ = stream.CancelRead(errRequestCanceled) })
		defer stop()
		if err := writeFrame(stream, frameHeaders, tc.block); err != nil {
			t.Fatal(tc.name, err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(tc.name, err)
		}
		resp, err := p.readResponse(stream, req)
		if tc.reset != 0 {
			code, ok := stream.ResetCode()
			if err == nil || !ok || code != tc.reset {
				t.Fatalf("%s: reset=%v %#x, err=%v, conn=%v", tc.name, ok, code, err, p.conn.Err())
			}
			continue
		}
		if err != nil {
			t.Fatal(tc.name, err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("%s: status=%d, err=%v", tc.name, resp.StatusCode, err)
		}
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "ok" || p.conn.State() != transport.StateEstablished {
		t.Fatalf("following request: %q, err=%v, conn=%v", body, err, p.conn.Err())
	}
}

func TestQPACKFrameAndConnectionErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
		code  uint64
	}{
		{"invalid dynamic reference", []byte{frameHeaders, 3, 0, 0, 0x80}, errDecompressionFailed},
		{"incomplete QPACK in complete frame", []byte{frameHeaders, 1, 0}, errDecompressionFailed},
		{"incomplete frame", []byte{frameHeaders, 2, 0}, errFrame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, base := testHTTP3(t, func(http.ResponseWriter, *http.Request) { t.Error("invalid headers reached handler") })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
			cc, err := tr.acquire(req)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.release(cc)
			conn := cc.peer.conn
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := stream.Write(tc.frame); err != nil {
				t.Fatal(err)
			}
			_ = stream.Close()
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-conn.Done():
			}
			var cause *transport.ConnectionCloseError
			if !errors.As(conn.Err(), &cause) || !cause.Remote || !cause.Application || cause.Code != tc.code {
				t.Fatalf("got %v, want remote application close %#x", conn.Err(), tc.code)
			}
		})
	}
}

func TestQPACKNeverIndexThroughIntermediary(t *testing.T) {
	up, upstream := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Secret") != "same" || !slices.Equal(NeverIndexFields(r), []string{":method", "x-secret"}) {
			t.Errorf("upstream headers lost metadata: %v", NeverIndexFields(r))
		}
		w.Header().Set("X-Reply", "private")
		w.Header().Set("Trailer", "X-Final")
		_, _ = io.WriteString(w, "ok")
		w.Header().Set("X-Final", "done")
	}, func(s *Server) {
		config := DefaultQPACKConfig()
		config.NeverIndex = []string{"X-Reply", ":status"}
		s.QPACK = &config
	})
	proxy, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		out := r.Clone(r.Context())
		out.URL, _ = url.Parse(upstream)
		out.Host = out.URL.Host
		out.RequestURI = ""
		out.Body = nil
		resp, err := up.RoundTrip(out)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		if err = ForwardNeverIndex(w, resp); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("X-Reply", resp.Header.Get("X-Reply"))
		w.Header().Set("Trailer", "X-Final")
		w.WriteHeader(resp.StatusCode)
		if _, err = io.Copy(w, resp.Body); err != nil {
			t.Error(err)
		}
		w.Header().Set("X-Final", resp.Trailer.Get("X-Final"))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	raw.Header.Set("X-Secret", "same")
	req, err := WithNeverIndex(raw, "X-Secret", ":Method")
	if err != nil || len(NeverIndexFields(raw)) != 0 {
		t.Fatalf("marking changed original request: %v", err)
	}
	names := NeverIndexFields(req)
	if !slices.Equal(names, []string{":method", "x-secret"}) {
		t.Fatalf("metadata=%v", names)
	}
	names[0] = "modified"
	if _, err := WithNeverIndex(req, "invalid name"); err == nil {
		t.Fatal("accepted invalid field name")
	}
	for range 2 {
		resp, err := proxy.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "ok" || resp.Trailer.Get("X-Final") != "done" || resp.Header.Get("X-Reply") != "private" {
			t.Fatalf("body=%q headers=%v trailers=%v err=%v", body, resp.Header, resp.Trailer, err)
		}
		names := resp.Body.(*messageBody).neverIndex
		if _, ok := names[":status"]; !ok {
			t.Fatal("lost N bit on statically indexable response status")
		}
		if _, ok := names["x-reply"]; !ok {
			t.Fatal("lost N bit on regular response field")
		}
		if err := ForwardNeverIndex(httptest.NewRecorder(), resp); !errors.Is(err, http.ErrNotSupported) {
			t.Fatal("unsupported response writer silently lost N bits")
		}
	}
}
