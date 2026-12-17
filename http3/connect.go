package http3

import (
	"context"
	"errors"
	"net"
	"net/http"

	"golang.org/x/net/http/httpguts"
)

type connectProtocolKey struct{}

// WithConnectProtocol returns a shallow copy of a CONNECT request with the
// extended CONNECT protocol from RFC 9220. It is sent only if the server
// advertised SETTINGS_ENABLE_CONNECT_PROTOCOL. Use DialWebTransport for WT.
func WithConnectProtocol(req *http.Request, protocol string) (*http.Request, error) {
	if req == nil || req.Method != http.MethodConnect || !httpguts.ValidHeaderFieldName(protocol) || protocol == "webtransport-h3" {
		return nil, errors.New("http3: invalid extended CONNECT protocol or method")
	}
	return req.WithContext(context.WithValue(req.Context(), connectProtocolKey{}, protocol)), nil
}

// ConnectProtocol reports the extended CONNECT protocol on client or server
// requests. An empty value indicates a regular request or standard CONNECT.
func ConnectProtocol(req *http.Request) string {
	protocol, _ := req.Context().Value(connectProtocolKey{}).(string)
	return protocol
}

func validConnectAuthority(authority string) bool {
	_, port, err := net.SplitHostPort(authority)
	return err == nil && port != "" && validAuthority(authority)
}

// Responses to a successful CONNECT carry a sequence of DATA frames
// without content-length or trailers (RFC 9114 Section 4.4).
func isTunnel(req *http.Request, status int) bool {
	return req != nil && req.Method == http.MethodConnect && status >= 200 && status < 300
}
