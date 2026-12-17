package client

import (
	"context"
	"fmt"
	"net"
)

// ConnectStage identifies the operation that failed during connection setup.
type ConnectStage string

const (
	StageResolve   ConnectStage = "resolve"
	StageDial      ConnectStage = "dial"
	StageHandshake ConnectStage = "handshake"
)

// ConnectError describes a failed connection attempt. Use errors.As to
// inspect Stage and errors.Is to check context cancellation and timeouts.
type ConnectError struct {
	Stage ConnectStage
	Err   error
}

func (e *ConnectError) Error() string {
	return fmt.Sprintf("lquic client: %s: %v", e.Stage, e.Err)
}

func (e *ConnectError) Unwrap() error { return e.Err }

// Resolve the service and host under the caller's deadline. Preserve the
// IPv4 preference of net.ResolveUDPAddr and the zone on scoped IPv6 literals.
func resolveUDPAddr(ctx context.Context, resolver *net.Resolver, addr string) (*net.UDPAddr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, service, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	port, err := resolver.LookupPort(ctx, "udp", service)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return &net.UDPAddr{IP: net.IPv4zero, Port: port}, nil
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	peer := ips[0]
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			peer = ip
			break
		}
	}
	return &net.UDPAddr{IP: peer.IP, Zone: peer.Zone, Port: port}, nil
}
