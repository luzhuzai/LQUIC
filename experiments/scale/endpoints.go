package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	l "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/server"
	q "github.com/quic-go/quic-go"
)

// Keep all traffic on the IPv4 loopback interface. No address, DNS or
// certificate input comes from flags or the environment.
const loopback = "127.0.0.1:0"
const idle = 30 * time.Minute

type stream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}
type openStream func(context.Context) (stream, error)
type sender struct {
	open  openStream
	close func() error
}
type endpoints struct {
	connect  func(context.Context) (sender, error)
	accept   func(context.Context) (openStream, error)
	close    func() error
	drops    func() uint64
	accepted atomic.Int64
	handlers sync.WaitGroup
}

func configs() (*tls.Config, *tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	alpn := []string{"scale-v1"}
	st := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}}, NextProtos: alpn}
	ct := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: alpn}
	return st, ct, nil
}

func start(cfg settings) (*endpoints, error) {
	st, ct, err := configs()
	if err != nil {
		return nil, err
	}
	ep := new(endpoints)
	if cfg.Impl == "quic-go" {
		qc := &q.Config{MaxIdleTimeout: idle, Versions: []q.Version{q.Version1}}
		listener, err := q.ListenAddr(loopback, st, qc.Clone())
		if err != nil {
			return nil, err
		}
		ep.close = listener.Close
		ep.accept = func(ctx context.Context) (openStream, error) {
			c, e := listener.Accept(ctx)
			if e != nil {
				return nil, e
			}
			return func(ctx context.Context) (stream, error) { return c.AcceptStream(ctx) }, nil
		}
		ep.connect = func(ctx context.Context) (sender, error) {
			c, e := q.DialAddr(ctx, listener.Addr().String(), ct.Clone(), qc.Clone())
			if e != nil {
				return sender{}, e
			}
			return sender{func(ctx context.Context) (stream, error) { return c.OpenStreamSync(ctx) }, func() error { return c.CloseWithError(0, "") }}, nil
		}
	} else {
		qc := &l.QUICConfig{MaxIdleTimeout: idle}
		if err = l.ConfigureVersions(qc, l.QUICVersion1); err != nil {
			return nil, err
		}
		listener, err := server.New(server.Config{Addr: loopback, TLSConfig: st, QUICConfig: qc, MaxConnections: cfg.Connections, PacketWorkers: cfg.PacketWorkers})
		if err != nil {
			return nil, err
		}
		if err = listener.Start(); err != nil {
			return nil, err
		}
		ep.close = listener.Close
		ep.drops = listener.WorkerQueueDrops
		ep.accept = func(ctx context.Context) (openStream, error) {
			c, e := listener.Accept(ctx)
			if e != nil {
				return nil, e
			}
			return func(ctx context.Context) (stream, error) {
				if err := l.AwaitHandshake(ctx, c); err != nil {
					return nil, err
				}
				return c.AcceptStream(ctx)
			}, nil
		}
		ep.connect = func(ctx context.Context) (sender, error) {
			cl, e := client.New(client.Config{RemoteAddr: listener.Addr().String(), TLSConfig: ct, QUICConfig: qc})
			if e != nil {
				return sender{}, e
			}
			if e = cl.ConnectContext(ctx); e != nil {
				cl.Close()
				return sender{}, e
			}
			c, e := cl.Conn()
			if e != nil {
				cl.Close()
				return sender{}, e
			}
			return sender{func(ctx context.Context) (stream, error) { return c.OpenStreamSync(ctx) }, cl.Close}, nil
		}
	}
	return ep, nil
}

type payload [64]byte

func readMessage(s stream) (payload, error) {
	var b payload
	_, err := io.ReadFull(s, b[:])
	if err != nil {
		return b, err
	}
	var extra [1]byte
	if n, e := s.Read(extra[:]); n != 0 || e != io.EOF {
		return b, fmt.Errorf("expected FIN, got %d bytes and %v", n, e)
	}
	return b, nil
}

func writeMessage(s stream, b payload) error {
	n, err := s.Write(b[:])
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return s.Close()
}

func acceptMessage(ctx context.Context, next openStream, timeout time.Duration) (stream, payload, error) {
	s, err := next(ctx)
	if err != nil {
		return nil, payload{}, err
	}
	if err = s.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, payload{}, err
	}
	b, err := readMessage(s)
	return s, b, err
}

func echo(ctx context.Context, next openStream, timeout time.Duration) error {
	for {
		s, b, err := acceptMessage(ctx, next, timeout)
		if err != nil {
			return err
		}
		if err = writeMessage(s, b); err != nil {
			return err
		}
	}
}

func (ep *endpoints) servePerConnection(ctx context.Context, cancel context.CancelCauseFunc, timeout time.Duration) {
	ep.handlers.Go(func() {
		for {
			next, err := ep.accept(ctx)
			if err != nil {
				cancel(fmt.Errorf("accept: %w", err))
				return
			}
			ep.accepted.Add(1)
			ep.handlers.Go(func() {
				if err := echo(ctx, next, timeout); err != nil {
					cancel(fmt.Errorf("server stream: %w", err))
				}
			})
		}
	})
}

func message(id int, round uint64) payload {
	var request payload
	binary.BigEndian.PutUint64(request[:], uint64(id))
	binary.BigEndian.PutUint64(request[8:], round)
	return request
}

func exchange(ctx context.Context, c sender, id int, round uint64) error {
	request := message(id, round)
	s, err := c.open(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	deadline, _ := ctx.Deadline()
	if err = s.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	if err = writeMessage(s, request); err != nil {
		return fmt.Errorf("write message: %w", err)
	}
	got, err := readMessage(s)
	if err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if got != request {
		return errors.New("echo mismatch")
	}
	return nil
}
