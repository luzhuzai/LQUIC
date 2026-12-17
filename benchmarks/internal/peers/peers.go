// Package peers creates the stream endpoints used by both QUIC workloads.
package peers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"os"
	"strconv"

	l "github.com/luzhuzai/LQUIC"
	lc "github.com/luzhuzai/LQUIC/client"
	ls "github.com/luzhuzai/LQUIC/server"
	q "github.com/quic-go/quic-go"
	"lquic-compare/internal/load"
)

type Open func(context.Context) (io.ReadWriteCloser, error)
type stats func() load.Counters

func local(c *l.Conn) stats {
	return func() load.Counters {
		s := c.Stats()
		return load.Counters{Sent: s.PacketsSent, Bytes: s.BytesSent, Lost: s.LostPackets}
	}
}
func reference(c *q.Conn) stats {
	return func() load.Counters {
		s := c.ConnectionStats()
		return load.Counters{Sent: s.PacketsSent, Bytes: s.BytesSent, Lost: s.PacketsLost}
	}
}

type Pair struct {
	Send, Accept   Open
	Server, client stats
	Remote         *load.Remote
	close          []func()
}

func (p *Pair) Close() {
	for i := len(p.close) - 1; i >= 0; i-- {
		p.close[i]()
	}
}

func (p *Pair) Stats() load.Counters {
	a := p.client()
	if p.Server != nil {
		a = Add(a, p.Server())
	}
	return a
}
func Add(a, b load.Counters) load.Counters {
	return load.Counters{Sent: a.Sent + b.Sent, Bytes: a.Bytes + b.Bytes, Lost: a.Lost + b.Lost}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func Connect(ctx context.Context, k string, cert tls.Certificate, roots *x509.CertPool) *Pair {
	st := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"perf"}}
	ct := &tls.Config{RootCAs: roots, NextProtos: []string{"perf"}}
	conf := &l.QUICConfig{}
	check(l.ConfigureVersions(conf, l.QUICVersion1))
	qc := &q.Config{Versions: []q.Version{q.Version1}}
	if v := os.Getenv("STREAMS"); v != "" {
		m, err := strconv.ParseUint(v, 10, 60)
		check(err)
		conf.InitialMaxStreamsBidi = m
		qc.MaxIncomingStreams = int64(m)
	}
	if os.Getenv("MATCH") == "1" {
		conf.MaxDatagramSize = 1200
		qc.InitialPacketSize = 1200
		qc.DisablePathMTUDiscovery = true
		qc.InitialStreamReceiveWindow = 1 << 20
		qc.MaxStreamReceiveWindow = 1 << 20
		qc.InitialConnectionReceiveWindow = 16 << 20
		qc.MaxConnectionReceiveWindow = 16 << 20
	}
	p := &Pair{Remote: load.Spawn()}
	p.close = append(p.close, p.Remote.Close)
	var addr string
	var accept func()
	if p.Remote != nil {
		addr = p.Remote.Addr
	} else {
		switch k[len(k)-1:] {
		case "L":
			s, err := ls.New(ls.Config{TLSConfig: st, Addr: "127.0.0.1:0", QUICConfig: conf})
			check(err)
			check(s.Start())
			p.close = append(p.close, func() { s.Close() })
			addr = s.Addr().String()
			accept = func() {
				b, err := s.Accept(ctx)
				check(err)
				p.Accept = func(ctx context.Context) (io.ReadWriteCloser, error) { return b.AcceptStream(ctx) }
				p.Server = local(b)
			}
		case "Q":
			s, err := q.ListenAddr("127.0.0.1:0", st, qc.Clone())
			check(err)
			p.close = append(p.close, func() { s.Close() })
			addr = s.Addr().String()
			accept = func() {
				b, err := s.Accept(ctx)
				check(err)
				p.close = append(p.close, func() { b.CloseWithError(0, "") })
				p.Accept = func(ctx context.Context) (io.ReadWriteCloser, error) { return b.AcceptStream(ctx) }
				p.Server = reference(b)
			}
		default:
			panic("unknown server")
		}
		load.Announce(addr)
	}
	if !load.IsServer() {
		switch k[:1] {
		case "L":
			c, err := lc.New(lc.Config{RemoteAddr: addr, TLSConfig: ct, QUICConfig: conf})
			check(err)
			check(c.ConnectContext(ctx))
			p.close = append(p.close, func() { c.Close() })
			a, err := c.Conn()
			check(err)
			p.Send = func(ctx context.Context) (io.ReadWriteCloser, error) { return a.OpenStreamSync(ctx) }
			p.client = local(a)
		case "Q":
			a, err := q.DialAddr(ctx, addr, ct, qc.Clone())
			check(err)
			p.close = append(p.close, func() { a.CloseWithError(0, "") })
			p.Send = func(ctx context.Context) (io.ReadWriteCloser, error) { return a.OpenStreamSync(ctx) }
			p.client = reference(a)
		default:
			panic("unknown client")
		}
	}
	if accept != nil {
		accept()
	}
	return p
}
