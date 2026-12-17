package http3

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// The origin set is informational. A peer's claim never relaxes certificate
// checks, changes request routing, or enables cross-origin connection sharing.
const maxOrigins = 128

func httpsOrigin(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 65535 || strings.ContainsAny(raw, "/?#%*@\\") {
		return "", false
	}
	u, err := url.Parse("https://" + raw)
	if err != nil || u.Hostname() == "" || strings.HasSuffix(raw, ":") {
		return "", false
	}
	host := u.Hostname()
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if ip.Is6() {
			if !strings.HasPrefix(raw, "[") || !validAuthority(raw) {
				return "", false
			}
			host = "[" + ip.String() + "]"
		} else if strings.HasPrefix(raw, "[") {
			return "", false
		}
	} else {
		if strings.ContainsAny(host, ":[]") || strings.HasPrefix(raw, "[") {
			return "", false
		}
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || host == "" || len(host) > 254 || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
			return "", false
		}
		host = strings.ToLower(host)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", false
		}
		if n != 443 {
			host += ":" + strconv.FormatUint(n, 10)
		}
	}
	return "https://" + host, true
}

func parseOrigin(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "https://") {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '!' || raw[i] > '~' {
			return "", false
		}
	}
	return httpsOrigin(raw[len("https://"):])
}

func (s *Server) writeOrigins(w io.Writer) error {
	if s.Origins == nil {
		return nil
	}
	if len(s.Origins) > maxOrigins {
		return errors.New("http3: too many advertised origins")
	}
	var buf []byte
	for _, raw := range s.Origins {
		origin, ok := parseOrigin(raw)
		if !ok || len(buf)+2+len(origin) > maxControlPayload {
			return errors.New("http3: invalid HTTPS origin list")
		}
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(origin)))
		buf = append(buf, origin...)
	}
	return writeFrame(w, frameOrigin, buf)
}

// RFC 8336 §2.3 uses SNI and the actual peer port, falling back to the
// peer address if the client sent no server name.
func (p *peerControlState) initialOrigin() (string, bool) {
	if p.conn != nil {
		if remote := p.conn.ActivePath().Remote; remote.IsValid() {
			host := p.conn.TLSConnectionState().ServerName
			if host == "" || net.ParseIP(host) != nil {
				host = remote.Addr().Unmap().String()
			}
			return httpsOrigin(net.JoinHostPort(host, strconv.Itoa(int(remote.Port()))))
		}
	}
	return httpsOrigin(p.authority)
}

// RFC 9412 and RFC 8336 use a two-byte length (not a QUIC varint).
// Invalid serializations are ignored individually. Invalid framing is fatal.
func (p *peerControlState) addOrigins(payload []byte) error {
	add := make(map[string]struct{})
	for len(payload) > 0 {
		if len(payload) < 2 {
			return io.ErrUnexpectedEOF
		}
		n := int(binary.BigEndian.Uint16(payload))
		payload = payload[2:]
		if n > len(payload) {
			return io.ErrUnexpectedEOF
		}
		if len(add) < maxOrigins {
			if value, ok := parseOrigin(string(payload[:n])); ok {
				add[value] = struct{}{}
			}
		}
		payload = payload[n:]
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.origins == nil {
		p.origins = make(map[string]struct{})
		if initial, ok := p.initialOrigin(); ok {
			p.origins[initial] = struct{}{}
		}
	}
	for value := range add {
		if len(p.origins) < maxOrigins+1 {
			p.origins[value] = struct{}{}
		}
	}
	return nil
}

// Origins returns a sorted snapshot of the connection's advertised HTTPS
// origins, including its initial origin. Pass a host or host:port. A nil
// result indicates no established connection or no ORIGIN frame yet.
func (t *Transport) Origins(authority string) []string {
	cc := t.pooledConnection(authority)
	if cc == nil {
		return nil
	}
	cc.peer.mu.Lock()
	defer cc.peer.mu.Unlock()
	if cc.peer.origins == nil {
		return nil
	}
	out := make([]string, 0, len(cc.peer.origins))
	for origin := range cc.peer.origins {
		out = append(out, origin)
	}
	sort.Strings(out)
	return out
}

// A 421 removes the origin and retires this pool entry. Existing exchanges
// may finish; the next request establishes a new connection.
func (t *Transport) misdirected(cc *clientConn, authority string) {
	origin, _ := httpsOrigin(authority)
	t.mu.Lock()
	if t.pool[cc.key] == cc {
		delete(t.pool, cc.key)
	}
	t.mu.Unlock()
	cc.peer.mu.Lock()
	delete(cc.peer.origins, origin)
	cc.peer.mu.Unlock()
}
