package http3

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// validAuthority checks the host and optional port, not just the set of
// characters. In particular, userinfo and unbracketed IPv6 addresses cannot
// be forwarded as a Host field (RFC 9114 Section 4.3.1).
func validAuthority(authority string) bool {
	var port string
	if strings.HasPrefix(authority, "[") {
		literal, suffix, ok := strings.Cut(authority[1:], "]")
		if !ok || !validIPLiteral(literal) {
			return false
		}
		if suffix != "" {
			if suffix[0] != ':' {
				return false
			}
			port = suffix[1:]
		}
	} else {
		var host string
		host, port, _ = strings.Cut(authority, ":")
		if host == "" || !validURIBytes(host, "") {
			return false
		}
		if strings.Contains(host, "%") {
			// RFC 3986 Section 3.2.2 permits percent escapes in a
			// registered name only for a UTF-8 sequence. Do not admit
			// encoded ASCII delimiters or controls into the authority.
			unescaped, err := url.PathUnescape(host)
			if err != nil || !utf8.ValidString(unescaped) {
				return false
			}
			for i := 0; i < len(host); i++ {
				if host[i] == '%' {
					if host[i+1] < '8' {
						return false
					}
					i += 2
				}
			}
		}
	}
	// Empty or omitted ports denote the scheme's default (RFC 9110
	// Section 4.2.2). Standard CONNECT requires an explicit port.
	if port == "" {
		return true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

func validIPLiteral(literal string) bool {
	if strings.HasPrefix(literal, "v") || strings.HasPrefix(literal, "V") {
		version, addr, ok := strings.Cut(literal[1:], ".")
		return ok && version != "" && strings.Trim(version, "0123456789ABCDEFabcdef") == "" &&
			addr != "" && !strings.Contains(addr, "%") && validURIBytes(addr, ":")
	}
	ip, err := netip.ParseAddr(literal)
	return err == nil && ip.Is6() && ip.Zone() == ""
}

// RFC 9114 erratum 7014 uses HTTP's absolute-path, which permits "//" at
// the start. A fragment delimiter is never part of the request target.
func validPath(method, path string) bool {
	return method == "OPTIONS" && path == "*" || strings.HasPrefix(path, "/") && validURIBytes(path, ":@/?")
}

// RFC 3986 unreserved, sub-delims, pct-encoded and component-specific bytes.
func validURIBytes(s, extra string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if c == '%' {
			if i+2 >= len(s) || !hexDigit(s[i+1]) || !hexDigit(s[i+2]) {
				return false
			}
			i += 2
		} else if strings.IndexByte("-._~!$&'()*+,;=", c) < 0 && strings.IndexByte(extra, c) < 0 {
			return false
		}
	}
	return true
}

func hexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
