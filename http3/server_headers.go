package http3

import (
	"net/http"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Only ordinary fields that are legal in both directions belong here.
// Pseudo-fields, Host, TE and connection-specific fields must go through
// the full parser. Never cache arbitrary names from peers or handlers.
var commonCanonicalNames, commonWireNames = func() (map[string]string, map[string]string) {
	names := [...]string{
		"accept", "accept-encoding", "accept-language", "accept-ranges",
		"authorization", "cache-control", "content-disposition", "content-encoding",
		"content-length", "content-range", "content-type", "cookie", "date",
		"etag", "if-modified-since", "if-none-match", "last-modified", "location",
		"range", "referer", "server", "set-cookie", "user-agent", "vary",
	}
	canonical := make(map[string]string, len(names))
	wire := make(map[string]string, len(names))
	for _, name := range names {
		key := http.CanonicalHeaderKey(name)
		canonical[name], wire[key] = key, name
	}
	return canonical, wire
}()

// Validate the original bytes before lowercasing. Unicode case folding can
// otherwise turn an invalid HTTP name into a valid ASCII field.
func wireHeaderName(name string) string {
	if lower := commonWireNames[name]; lower != "" {
		return lower
	}
	if !httpguts.ValidHeaderFieldName(name) {
		return ""
	}
	return strings.ToLower(name)
}
