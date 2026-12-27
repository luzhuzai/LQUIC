package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"golang.org/x/net/http/httpguts"
)

func section(pairs ...string) []qpack.HeaderField {
	var fields []qpack.HeaderField
	for len(pairs) > 0 {
		fields = append(fields, qpack.HeaderField{Name: pairs[0], Value: pairs[1]})
		pairs = pairs[2:]
	}
	return fields
}

func TestRequestTargetSemantics(t *testing.T) {
	for _, host := range []string{"example.org", "example.org:", "127.0.0.1:8443", "[::1]", "[2001:db8::1]:443", "[vF.a:b]", "b%C3%BCcher.example"} {
		if !validAuthority(host) {
			t.Errorf("invalid authority %q", host)
		}
	}
	for _, host := range []string{"", ":", ":443", "user@example.org", "host:abc", "host:-1", "host:0", "host:65536", "a:b:c", "[127.0.0.1]", "[::1", "[::1]junk", "2001:db8::1", "[]", "[v1.]", "x\r\ny", "a/b", "a#b", "a?b", "a%b", "x%2Fy", "%80", "[::1%eth0]"} {
		if validAuthority(host) {
			t.Errorf("accepted authority %q", host)
		}
	}
	for _, tc := range []struct{ method, url, wantPath, wantHost string }{
		{"GET", "https://example.org", "/", "example.org"},
		{"OPTIONS", "https://example.org", "*", "example.org"},
		{"OPTIONS", "https://example.org?size=2", "/?size=2", "example.org"},
		{"OPTIONS", "https://example.org/", "/", "example.org"},
		{"GET", "https://bücher.example:8443//a/%2Fb?what=a/b?c#local", "//a/%2Fb?what=a/b?c", "xn--bcher-kva.example:8443"},
		{"CONNECT", "https://[::1]:443/", "[::1]:443", "[::1]:443"},
	} {
		req, err := http.NewRequest(tc.method, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		fields, err := requestFields(req)
		if err != nil {
			t.Errorf("encode %q: %v", tc.url, err)
			continue
		}
		got, err := decodeRequest(fields)
		if err != nil || got.RequestURI != tc.wantPath || got.Host != tc.wantHost || got.URL.Host != tc.wantHost {
			t.Errorf("round trip %s %s: request=%+v err=%v", tc.method, tc.url, got, err)
		}
	}
	for _, path := range []string{"", "*", "?q", "//foo#bar", "/x\\y", "/x y", "/x\ty", "/%", "/%xz", "/?q=%1", "/?q=%zz", "/?q=1#f", "https://host/"} {
		if _, err := decodeRequest(section(":method", "GET", ":scheme", "https", ":authority", "example.org", ":path", path)); err == nil {
			t.Errorf("accepted path %q", path)
		}
	}
	req, _ := http.NewRequest("GET", "https://example.org/", nil)
	req.URL.RawQuery = "x=a\nb"
	if _, err := requestFields(req); err == nil {
		t.Fatal("accepted invalid outbound query")
	}
}

func TestRequestFieldSemantics(t *testing.T) {
	for _, suffix := range [][]string{
		{":method", "POST"}, {":authority", "example.org"}, {":scheme", "https"}, {":path", "/"},
		{":protocol", "websocket"}, {":status", "200"}, {"x", "v", ":unknown", "x"},
		{"te", "gzip"}, {"te", "trailerſ"}, {"upgrade", "h2c"}, {"transfer-encoding", "chunked"},
		{"connection", "close"}, {"keep-alive", "2"}, {"proxy-connection", "keep-alive"},
		{"host", "other"}, {"host", "example.org", "host", "example.org"},
		{"a", " value"}, {"b", "x\t"}, {"c", "a\rb"}, {"d", "a\x00b"}, {"Uppercase", "value"},
		{"content-length", ""}, {"content-length", "+1"}, {"content-length", "-1"},
		{"content-length", "1", "content-length", "2"}, {"content-length", "1,2"},
		{"content-length", "9223372036854775808"}, {"trailer", "Digest, Host"}, {"trailer", "x, :path"},
		{"trailer", "Upgrade"}, {"trailer", "Te"}, {"trailer", "Content-Length"},
	} {
		fields := section(":method", "GET", ":authority", "example.org", ":scheme", "https", ":path", "/")
		if _, err := decodeRequest(append(fields, section(suffix...)...)); err == nil {
			t.Errorf("accepted %q", suffix)
		}
	}
	req, err := decodeRequest(section(":method", "POST", ":scheme", "HTTPS", ":path", "/submit",
		"host", "example.org", "te", "Trailers", "cookie", "a=1", "cookie", "b=2",
		"content-length", "20", "content-length", "20", "trailer", "X-A, \tX-B"))
	if err != nil || req.Host != "example.org" || req.URL.Scheme != "https" || req.Header.Get("Cookie") != "a=1; b=2" ||
		req.ContentLength != 20 || len(req.Header.Values("Content-Length")) != 1 || len(req.Trailer) != 2 {
		t.Fatalf("decode request %+v: %v", req, err)
	}
}

func TestOutboundRequestSemantics(t *testing.T) {
	for _, tc := range []struct{ method, field, value, body string }{
		{"TRACE", "Cookie", "a=b", ""}, {"TRACE", "Authorization", "secret", ""},
		{"TRACE", "X", "Y", "body"}, {"OPTIONS", "X", "Y", "body"}, {"GET", "Expect", "100-continue", ""},
		{"POST", "Key", "value", ""}, {"CONNECT", "trailer", "Digest", ""},
		{"POST", "te", "gzip", "body"}, {"POST", "trailer", "upgrade", "body"},
	} {
		req, _ := http.NewRequest(tc.method, "https://example.org:443/", strings.NewReader(tc.body))
		req.Header[tc.field] = []string{tc.value}
		if _, err := requestFields(req); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	req, _ := http.NewRequest("POST", "https://example.org/", nil)
	fields, err := requestFields(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeRequest(fields)
	if err != nil || got.ContentLength != 0 {
		t.Fatalf("empty POST %+v %v", got, err)
	}
	req.ContentLength = 1
	if _, err = requestFields(req); !errors.Is(err, http.ErrContentLength) {
		t.Fatalf("missing body: %v", err)
	}
}

func TestResponseFieldSemantics(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.org/", nil)
	for _, fields := range [][]string{
		{}, {":status", "000", ":status", "200"}, {":status", "101"}, {":status", "600"},
		{":status", "200", ":status", "201"}, {"x", "y", ":status", "200"},
		{":status", "200", "te", "trailers"}, {":status", "200", "trailer", "X-Test, Upgrade"},
		{":status", "200", "content-length", "42", "content-length", "41"},
		{":status", "204", "content-length", "0"}, {":status", "103", "content-length", "0"},
		{":status", "205", "content-length", "5"}, {":status", "304", "trailer", "X"},
	} {
		if _, err := decodeResponse(req, section(fields...)); err == nil {
			t.Errorf("accepted %q", fields)
		}
	}
	for _, tc := range []struct {
		method, status, length string
		expected               int64
	}{
		{"GET", "304", "100", 100}, {"HEAD", "200", "100", 100}, {"POST", "205", "0", 0},
		{"CONNECT", "200", "12345", -1}, {"CONNECT", "403", "3", 3},
	} {
		req.Method = tc.method
		resp, err := decodeResponse(req, section(":status", tc.status, "content-length", tc.length))
		if err != nil || resp.ContentLength != tc.expected || tc.expected < 0 && resp.Header.Get("Content-Length") != "" {
			t.Errorf("%+v response=%+v err=%v", tc, resp, err)
		}
	}
}

func TestNativeNoContentAndDate(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		w.Header()["content-length"] = []string{"42", "42"}
		switch req.URL.Path {
		case "/no-content":
			w.Header().Set("Trailer", "X-Hidden")
			w.WriteHeader(204)
			w.Header().Set("X-Hidden", "trailer")
		case "/not-modified":
			w.WriteHeader(304)
		default:
			w.WriteHeader(200)
			if _, err := w.Write([]byte("body")); err != nil {
				t.Error(err)
			}
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, tc := range []struct {
		method, target, length string
		status                 int
	}{
		{"GET", "/no-content", "", 204}, {"GET", "/not-modified", "42", 304}, {"HEAD", "/", "42", 200},
	} {
		req, _ := http.NewRequestWithContext(ctx, tc.method, base+tc.target, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || len(data) != 0 || resp.StatusCode != tc.status ||
			resp.Header.Get("Content-Length") != tc.length || len(resp.Header.Values("Content-Length")) > 1 || len(resp.Trailer) != 0 {
			t.Fatalf("response %+v data=%q err=%v", resp, data, err)
		}
		if _, err := http.ParseTime(resp.Header.Get("Date")); err != nil {
			t.Errorf("date: %v", err)
		}
	}
}

func TestNativeAutomaticContinue(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/expectation":
			t.Error("unsupported expectation reached the handler")
			return
		case "/reject":
			w.WriteHeader(403)
			return
		case "/explicit":
			w.WriteHeader(100)
		case "/hints":
			w.WriteHeader(103)
		}
		data, err := io.ReadAll(req.Body)
		if err != nil || string(data) != "body" {
			t.Errorf("received %q err=%v", data, err)
		}
		w.WriteHeader(204)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, tc := range []struct {
		path, expect string
		status       int
		interim      string
	}{
		{"/", "100-continue", 204, "100 "},
		{"/hints", "100-Continue", 204, "103 100 "},
		{"/explicit", "100-continue", 204, "100 "},
		{"/reject", "100-continue", 403, ""},
		{"/expectation", "other", 417, ""},
	} {
		var interim strings.Builder
		trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
			switch code {
			case 100:
				interim.WriteString("100 ")
			case 103:
				interim.WriteString("103 ")
			default:
				t.Errorf("unexpected status %d", code)
			}
			return nil
		}}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "POST", base+tc.path, strings.NewReader("body"))
		req.Header.Set("Expect", tc.expect)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.status || interim.String() != tc.interim {
			t.Fatalf("%s status=%d interim=%q err=%v", tc.path, resp.StatusCode, interim.String(), err)
		}
	}
}

// A malformed HTTP message terminates only that stream. Send complete wire
// frames with invalid message semantics, including trailers with valid
// prefixes, then reuse the same connection for a normal request.
func TestMalformedHTTPBodyResetsOnlyItsStream(t *testing.T) {
	result := make(chan error, 4)
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet {
			_, _ = io.WriteString(w, "ok")
			return
		}
		_, err := io.ReadAll(req.Body)
		if len(req.Trailer) != 0 {
			t.Errorf("partially exposed invalid trailer section: %v", req.Trailer)
		}
		result <- err
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	peer := cc.peer
	for _, tc := range []struct {
		name, length string
		trailers     []qpack.HeaderField
	}{
		{"too short", "5", nil},
		{"too long", "3", nil},
		{"invalid trailer", "4", section("x-good", "not visible", "upgrade", "h2c")},
		{"duplicate request", "4", section(":method", "POST")},
	} {
		st, err := peer.conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		stop := context.AfterFunc(ctx, func() { _ = st.CancelRead(errRequestCanceled) })
		fields := section(":method", "POST", ":scheme", "https", ":authority", req.Host, ":path", "/", "content-length", tc.length)
		if err := peer.writeFields(st, fields); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := writeFrame(st, frameData, []byte("1234")); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.trailers != nil {
			if err := peer.writeFields(st, tc.trailers); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.Close()
		if _, err := peer.readResponse(st, req); err == nil {
			t.Fatalf("%s: accepted malformed body", tc.name)
		}
		stop()
		if code, ok := st.ResetCode(); !ok || code != errMessage {
			t.Fatalf("%s: received reset %#x (%t), want H3_MESSAGE_ERROR", tc.name, code, ok)
		}
		select {
		case err := <-result:
			if err == nil {
				t.Fatalf("%s: handler received no error", tc.name)
			}
		case <-ctx.Done():
			t.Fatal(tc.name, ctx.Err())
		}
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || string(data) != "ok" {
		t.Fatalf("following request %q, %v", data, err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.pool) != 1 || tr.pool[strings.TrimPrefix(base, "https://")] != cc {
		t.Fatal("malformed message disturbed connection reuse")
	}
}

func TestInterimResponseLimit(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		for range maxInterimResponses + 1 {
			w.WriteHeader(103)
		}
		w.WriteHeader(204)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	count := 0
	trace := &httptrace.ClientTrace{Got1xxResponse: func(int, textproto.MIMEHeader) error {
		count++
		return nil
	}}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", base, nil)
	resp, err := tr.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("accepted excessive interim responses")
	}
	if count != maxInterimResponses || !strings.Contains(err.Error(), "informational") {
		t.Fatalf("%d interim responses: %v", count, err)
	}
}

func TestSharedFieldNamesPreserveSemantics(t *testing.T) {
	req, err := http.NewRequest("POST", "https://example.org/", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header["Content-Length"] = []string{"123"}
	req.Header["Content-Type"] = []string{"text/plain"}
	req.Header["X-oThEr"] = []string{"a", "b"}
	fields, err := requestFields(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeRequest(fields)
	if err != nil || got.ContentLength != 4 || got.Header.Get("Content-Type") != "text/plain" || strings.Join(got.Header.Values("X-Other"), ",") != "a,b" {
		t.Fatalf("request %+v, err %v", got, err)
	}
	resp, err := decodeResponse(req, section(":status", "200", "content-type", "text/plain", "set-cookie", "a=1", "set-cookie", "b=2"))
	if err != nil || resp.Status != "200 OK" || strings.Join(resp.Header.Values("Set-Cookie"), ",") != "a=1,b=2" {
		t.Fatalf("response %+v, err %v", resp, err)
	}
	for _, bad := range [][]string{
		{"Content-Type", "text/plain"}, {"content-type", " text/plain"}, {"cookie", "a\nb"}, {"capsule-protocol", "?1"},
	} {
		if _, err := decodeResponse(req, append(section(":status", "200"), section(bad...)...)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	req.Header["CaPsUlE-pRoToCoL"] = []string{"?1"}
	if _, err := requestFields(req); err == nil {
		t.Fatal("accepted capsule metadata on POST")
	}
}

func TestHTTPFieldOctets(t *testing.T) {
	for n := range 256 {
		octet := string([]byte{byte(n)})
		for _, value := range []string{octet + "a", "a" + octet, "a" + octet + "b"} {
			want := strings.Trim(value, " \t") == value && httpguts.ValidHeaderFieldValue(value)
			if validValue(value) != want {
				t.Fatalf("unexpected field value validation for %q", value)
			}
		}
	}
	for _, name := range []string{"Key", "Hoſt", "X-\xff", "X-名", ":status", "", "X Test", "X\tTest"} {
		req, _ := http.NewRequest("GET", "https://example.org/", nil)
		req.Header[name] = []string{"v"}
		if _, err := requestFields(req); err == nil {
			t.Errorf("encoded invalid request field %q", name)
		}
		if _, err := responseFields(req.Header, 200, nil); err == nil {
			t.Errorf("encoded invalid response field %q", name)
		}
		if _, err := decodeResponse(req, section(":status", "200", name, "v")); err == nil {
			t.Errorf("decoded invalid response field %q", name)
		}
		if _, err := decodeRequest(section(":method", "GET", ":scheme", "https", ":authority", "example.org", ":path", "/", name, "v")); err == nil {
			t.Errorf("decoded invalid request field %q", name)
		}
	}
}

func TestHTTPFieldRoundTripIsolation(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Cookie") != "a=1; b=2" || req.Header.Get("Te") != "trailers" || req.Header.Get("X-Label") != "café\t1" {
			t.Errorf("request headers %v", req.Header)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header()["Set-Cookie"] = []string{"a=1", "b=2"}
		w.Header().Set("X-Label", req.Header.Get("X-Label"))
		w.Header().Set("Trailer", "X-Final")
		_, _ = w.Write([]byte("done"))
		w.Header().Set("X-Final", "yes")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for range 3 {
		req, _ := http.NewRequestWithContext(ctx, "GET", base+"/", nil)
		req.Header["Cookie"] = []string{"a=1", "b=2"}
		req.Header["TE"] = []string{"trailers"}
		req.Header["X-lABel"] = []string{"café\t1"}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != "done" || strings.Join(resp.Header.Values("Set-Cookie"), ",") != "a=1,b=2" ||
			resp.Header.Get("X-Label") != "café\t1" || resp.Trailer.Get("X-Final") != "yes" {
			t.Fatalf("headers %v, trailer %v, body %q, err %v", resp.Header, resp.Trailer, body, err)
		}
		// The next exchange may reuse QPACK entries but cannot share
		// mutable slices or maps with this response.
		resp.Header["Set-Cookie"][0] = "changed"
		resp.Trailer.Set("X-Final", "changed")
	}
}
