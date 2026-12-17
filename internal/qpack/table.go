// Package qpack implements RFC 9204 field sections and instruction streams.
package qpack

import "errors"

// HeaderField represents one field line. NeverIndex must be preserved by
// intermediaries when forwarding sensitive fields.
type HeaderField struct {
	Name, Value string
	NeverIndex  bool
}

func (f HeaderField) size() uint64 { return 32 + uint64(len(f.Name)) + uint64(len(f.Value)) }

var (
	errIndex            = errors.New("qpack: invalid or evicted entry")
	errCapacity         = errors.New("qpack: invalid dynamic table capacity or entry size")
	ErrFieldSectionSize = errors.New("qpack: field section exceeds advertised limit")
	ErrCanceled         = errors.New("qpack: field section canceled")
)

// RFC 9204, Appendix A. The wire index is the position in this array.
var staticTable = [...]struct{ name, value string }{
	{":authority", ""}, {":path", "/"}, {"age", "0"}, {"content-disposition", ""}, {"content-length", "0"},
	{"cookie", ""}, {"date", ""}, {"etag", ""}, {"if-modified-since", ""}, {"if-none-match", ""},
	{"last-modified", ""}, {"link", ""}, {"location", ""}, {"referer", ""}, {"set-cookie", ""},
	{":method", "CONNECT"}, {":method", "DELETE"}, {":method", "GET"}, {":method", "HEAD"}, {":method", "OPTIONS"},
	{":method", "POST"}, {":method", "PUT"}, {":scheme", "http"}, {":scheme", "https"}, {":status", "103"},
	{":status", "200"}, {":status", "304"}, {":status", "404"}, {":status", "503"}, {"accept", "*/*"},
	{"accept", "application/dns-message"}, {"accept-encoding", "gzip, deflate, br"}, {"accept-ranges", "bytes"},
	{"access-control-allow-headers", "cache-control"}, {"access-control-allow-headers", "content-type"},
	{"access-control-allow-origin", "*"}, {"cache-control", "max-age=0"}, {"cache-control", "max-age=2592000"},
	{"cache-control", "max-age=604800"}, {"cache-control", "no-cache"}, {"cache-control", "no-store"},
	{"cache-control", "public, max-age=31536000"}, {"content-encoding", "br"}, {"content-encoding", "gzip"},
	{"content-type", "application/dns-message"}, {"content-type", "application/javascript"},
	{"content-type", "application/json"}, {"content-type", "application/x-www-form-urlencoded"},
	{"content-type", "image/gif"}, {"content-type", "image/jpeg"}, {"content-type", "image/png"},
	{"content-type", "text/css"}, {"content-type", "text/html; charset=utf-8"}, {"content-type", "text/plain"},
	{"content-type", "text/plain;charset=utf-8"}, {"range", "bytes=0-"}, {"strict-transport-security", "max-age=31536000"},
	{"strict-transport-security", "max-age=31536000; includesubdomains"},
	{"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
	{"vary", "accept-encoding"}, {"vary", "origin"}, {"x-content-type-options", "nosniff"},
	{"x-xss-protection", "1; mode=block"}, {":status", "100"}, {":status", "204"}, {":status", "206"},
	{":status", "302"}, {":status", "400"}, {":status", "403"}, {":status", "421"}, {":status", "425"},
	{":status", "500"}, {"accept-language", ""}, {"access-control-allow-credentials", "FALSE"},
	{"access-control-allow-credentials", "TRUE"}, {"access-control-allow-headers", "*"},
	{"access-control-allow-methods", "get"}, {"access-control-allow-methods", "get, post, options"},
	{"access-control-allow-methods", "options"}, {"access-control-expose-headers", "content-length"},
	{"access-control-request-headers", "content-type"}, {"access-control-request-method", "get"},
	{"access-control-request-method", "post"}, {"alt-svc", "clear"}, {"authorization", ""},
	{"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"},
	{"early-data", "1"}, {"expect-ct", ""}, {"forwarded", ""}, {"if-range", ""}, {"origin", ""},
	{"purpose", "prefetch"}, {"server", ""}, {"timing-allow-origin", "*"}, {"upgrade-insecure-requests", "1"},
	{"user-agent", ""}, {"x-forwarded-for", ""}, {"x-frame-options", "deny"}, {"x-frame-options", "sameorigin"},
}

var staticNames = make(map[string]uint64)
var staticFields = make(map[HeaderField]uint64)

func init() {
	for i, e := range staticTable {
		if _, ok := staticNames[e.name]; !ok {
			staticNames[e.name] = uint64(i)
		}
		staticFields[HeaderField{Name: e.name, Value: e.value}] = uint64(i)
	}
}

func staticField(index uint64) (HeaderField, error) {
	if index >= uint64(len(staticTable)) {
		return HeaderField{}, errIndex
	}
	e := staticTable[index]
	return HeaderField{Name: e.name, Value: e.value}, nil
}

type dynamicTable struct {
	entries                  []HeaderField // oldest to newest, containing only resident entries
	capacity, size, inserted uint64
}

func (t *dynamicTable) oldest() uint64 { return t.inserted - uint64(len(t.entries)) }

func (t *dynamicTable) at(abs uint64) (HeaderField, error) {
	if abs < t.oldest() || abs >= t.inserted {
		return HeaderField{}, errIndex
	}
	return t.entries[abs-t.oldest()], nil
}

func (t *dynamicTable) evict() {
	t.size -= t.entries[0].size()
	t.entries[0] = HeaderField{}
	t.entries = t.entries[1:]
}

func (t *dynamicTable) resize(n uint64) {
	t.capacity = n
	for t.size > n {
		t.evict()
	}
}

func (t *dynamicTable) insert(f HeaderField) error {
	if f.size() > t.capacity || t.inserted == maxInt {
		return errCapacity
	}
	for t.size+f.size() > t.capacity {
		t.evict()
	}
	t.size += f.size()
	t.entries = append(t.entries, f)
	t.inserted++
	return nil
}
