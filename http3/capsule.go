package http3

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/dunglas/httpsfv"
)

// CapsuleProtocol reports whether the Capsule-Protocol header is the
// Structured Field Boolean true (RFC 9297 §3.4). The extended CONNECT
// protocol determines whether the peers actually use capsules.
func CapsuleProtocol(h http.Header) bool {
	var values []string
	for k, v := range h {
		if strings.EqualFold(k, "Capsule-Protocol") {
			values = append(values, v...)
		}
	}
	if len(values) != 1 {
		return false
	}
	item, err := httpsfv.UnmarshalItem(values)
	return err == nil && item.Value == true
}

// Decoded sections and response snapshots already have canonical keys.
// Unnormalized application requests still need a case-insensitive scan.
func checkCanonicalCapsuleHeaders(req *http.Request, h http.Header, status int) error {
	if h["Capsule-Protocol"] == nil && !isTunnel(req, status) {
		return nil
	}
	return checkCapsuleHeaders(req, h, status)
}

func checkCapsuleHeaders(req *http.Request, h http.Header, status int) error {
	enabled := CapsuleProtocol(h)
	if !enabled && !(isTunnel(req, status) && CapsuleProtocol(req.Header)) {
		return nil
	}
	if req == nil || req.Method != http.MethodConnect || ConnectProtocol(req) == "" {
		return errors.New("http3: Capsule Protocol requires extended CONNECT")
	}
	if status != 0 && (!isTunnel(req, status) || status == 204 || status == 205 || status == 206) {
		return errors.New("http3: invalid capsule response status")
	}
	for name, values := range h {
		if len(values) != 0 && (strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Transfer-Encoding")) {
			return errors.New("http3: content metadata on capsule stream")
		}
	}
	return nil
}

// WriteDatagramCapsule writes one reliable RFC 9297 §3.5 DATAGRAM Capsule
// to the message body of a tunnel using capsules. No quarter stream ID is
// included. Serialize writes with any other writers to the same tunnel.
func WriteDatagramCapsule(w io.Writer, payload []byte) error {
	return writeFrame(w, 0, payload)
}

// ReadDatagramCapsule reads one DATAGRAM Capsule from a tunnel whose only
// recognized capsule type is DATAGRAM. Other types are skipped in constant
// space. A datagram larger than dst is consumed and returns io.ErrShortBuffer.
// A truncated capsule is a message error. EOF between capsules is clean.
func ReadDatagramCapsule(r io.Reader, dst []byte) (int, error) {
	incomplete := func(err error) (int, error) {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		if err == io.ErrUnexpectedEOF {
			if b, ok := r.(*messageBody); ok {
				b.malformed(err)
				b.finish(errMessage)
			}
		}
		return 0, err
	}
	for {
		typ, err := readVarint(r)
		if err == io.EOF {
			return 0, io.EOF
		}
		if err != nil {
			return incomplete(err)
		}
		size, err := readVarint(r)
		if err != nil {
			return incomplete(err)
		}
		if typ != 0 || size > uint64(len(dst)) {
			if _, err = io.CopyN(io.Discard, r, int64(size)); err != nil {
				return incomplete(err)
			}
			if typ == 0 {
				return 0, io.ErrShortBuffer
			}
			continue
		}
		n, err := io.ReadFull(r, dst[:size])
		if err != nil {
			return incomplete(err)
		}
		return n, nil
	}
}
