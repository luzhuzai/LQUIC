package http3

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCloseRequestAtHeaders(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		b := r.Body.(*messageBody)
		var called bool
		var code uint64
		b.onFinish = func(c uint64) { called = true; code = c }
		if err := r.Body.Close(); err != nil {
			t.Error(err)
		}
		if !b.deadline.closed {
			t.Error("closing the body left the read deadline active")
		}
		want := uint64(errNoError)
		if r.Method == http.MethodGet {
			want = 0
		}
		if !called || code != want {
			t.Errorf("%s finished with %#x, want %#x", r.Method, code, want)
		}
		_, _ = io.WriteString(w, "ok")
	})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("not empty")
		}
		req, err := http.NewRequestWithContext(t.Context(), method, base, body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != "ok" {
			t.Fatal(string(data), err)
		}
	}
}
