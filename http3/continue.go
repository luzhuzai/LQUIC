package http3

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

// continueReader delays 100 Continue until the handler needs the body. A
// handler may send its final response first (RFC 9110 Section 10.1.1).
// Reading the request concurrently with a response or a PUSH_PROMISE must
// not interleave bytes on the bidirectional stream.
type continueReader struct {
	io.ReadCloser
	w *responseWriter

	mu   sync.Mutex
	sent bool // or suppressed by a final response
	err  error
}

func (r *continueReader) Read(buf []byte) (int, error) {
	if err := r.w.readDeadline.err(nil); err != nil {
		return 0, err
	}
	if len(buf) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	if !r.sent {
		r.sent = true
		if r.err = r.w.writeDeadline.err(nil); r.err == nil {
			r.err = r.w.peer.writeResponseHeaders(r.w.stream, nil, http.StatusContinue)
		}
	}
	err := r.err
	r.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return r.ReadCloser.Read(buf)
}

func (w *responseWriter) prepareContinue(req *http.Request) bool {
	if w.push {
		return true
	}
	expectContinue := false
	for _, line := range req.Header.Values("Expect") {
		for token := range strings.SplitSeq(line, ",") {
			token = strings.Trim(token, " \t")
			if token == "" {
				continue
			}
			if len(token) != len("100-continue") || !strings.EqualFold(token, "100-continue") {
				w.WriteHeader(http.StatusExpectationFailed)
				return false
			}
			expectContinue = true
		}
	}
	if expectContinue && req.ContentLength != 0 && req.Method != http.MethodConnect {
		w.expect = &continueReader{ReadCloser: req.Body, w: w}
		req.Body = w.expect
	}
	return true
}

func (w *responseWriter) writePushPromise(payload []byte) error {
	if w.expect != nil {
		w.expect.mu.Lock()
		defer w.expect.mu.Unlock()
	}
	if isTunnel(w.req.connect, w.status) {
		return errors.New("http3: PUSH_PROMISE not allowed on established tunnel")
	}
	// Preserve the order in which QPACK sections were encoded on this stream.
	if w.pending != nil {
		if err := w.flushPending(false); err != nil {
			return err
		}
	}
	return writeFrame(w.stream, framePushPromise, payload)
}
