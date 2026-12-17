package main

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"sync"
	"time"
)

type impairmentStats struct {
	Upstream, Dropped, Forwarded, Downstream uint64
	MinDelay                                 time.Duration
}

// The relay binds loopback and accepts the first local source. Each trial gets an upstream
// socket connected to exactly one test server. Delay and drop apply to the
// client-to-server packets only, including the handshake and ACKs.
func relay(cfg config) (netip.AddrPort, func() (impairmentStats, error), error) {
	var zero netip.AddrPort
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return zero, nil, err
	}
	remote, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(cfg.addr))
	if err != nil {
		local.Close()
		return zero, nil, err
	}

	type packet struct {
		payload []byte
		due     time.Time
	}
	queue := make(chan packet, 8192)
	peer := make(chan netip.AddrPort, 1)
	done := make(chan struct{})
	var wg sync.WaitGroup
	var counts impairmentStats
	var failure error
	var once sync.Once
	stop := func(e error) {
		once.Do(func() {
			failure = e
			close(done)
			local.Close()
			remote.Close()
		})
	}
	wg.Go(func() {
		rng := rand.New(rand.NewSource(cfg.seed))
		var from netip.AddrPort
		buf := make([]byte, 65535)
		for {
			n, addr, e := local.ReadFromUDPAddrPort(buf)
			if e != nil {
				stop(e)
				return
			}
			if !from.IsValid() {
				from = addr
				peer <- from
			}
			if addr != from {
				continue
			}
			counts.Upstream++
			if rng.Float64() < cfg.loss {
				counts.Dropped++
				continue
			}
			select {
			case queue <- packet{append([]byte(nil), buf[:n]...), time.Now().Add(cfg.delay)}:
			case <-done:
				return
			default:
				stop(errors.New("impairment queue saturated"))
				return
			}
		}
	})
	wg.Go(func() {
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case p := <-queue:
				if d := time.Until(p.due); d > 0 {
					timer.Reset(d)
					select {
					case <-done:
						return
					case <-timer.C:
					}
				}
				held := cfg.delay + time.Since(p.due)
				if _, e := remote.Write(p.payload); e != nil {
					stop(e)
					return
				}
				if counts.Forwarded == 0 || held < counts.MinDelay {
					counts.MinDelay = held
				}
				counts.Forwarded++
			}
		}
	})
	wg.Go(func() {
		var addr netip.AddrPort
		select {
		case <-done:
			return
		case addr = <-peer:
		}
		buf := make([]byte, 65535)
		for {
			n, e := remote.Read(buf)
			if e != nil {
				stop(e)
				return
			}
			if _, e = local.WriteToUDPAddrPort(buf[:n], addr); e != nil {
				stop(e)
				return
			}
			counts.Downstream++
		}
	})
	return local.LocalAddr().(*net.UDPAddr).AddrPort(), func() (impairmentStats, error) {
		stop(nil)
		wg.Wait()
		if failure != nil {
			return counts, fmt.Errorf("UDP relay: %w", failure)
		}
		return counts, nil
	}, nil
}
