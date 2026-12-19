package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const (
	boundedEcho       = "bounded-v1"
	perConnectionEcho = "per-connection-v1"
)

// The server learns each slot from its first real stream. No scheduling,
// connection handles, sweep counters or payloads come from the client loop.
type echoSlots struct {
	setup sync.Mutex
	peers []openStream
}

func (s *echoSlots) register(b payload, next openStream) error {
	id := binary.BigEndian.Uint64(b[:])
	if id >= uint64(len(s.peers)) || b != message(int(id), 0) {
		return fmt.Errorf("invalid setup payload for slot %d", id)
	}
	s.setup.Lock()
	defer s.setup.Unlock()
	if s.peers[id] != nil {
		return fmt.Errorf("duplicate slot %d", id)
	}
	s.peers[id] = next
	return nil
}

func (s *echoSlots) respond(ctx context.Context, arrivals <-chan openStream, id int, round uint64, timeout time.Duration) error {
	var next openStream
	if round == 0 {
		select {
		case next = <-arrivals:
		case <-ctx.Done():
			return ctx.Err()
		}
	} else {
		next = s.peers[id]
	}
	stream, b, err := acceptMessage(ctx, next, timeout)
	if err != nil {
		return err
	}
	if round == 0 {
		if err = s.register(b, next); err != nil {
			return err
		}
	} else if b != message(id, round) {
		return fmt.Errorf("unexpected request on slot %d in sweep %d", id, round)
	}
	return writeMessage(stream, b)
}

func (ep *endpoints) serve(ctx context.Context, cancel context.CancelCauseFunc, cfg settings) {
	if cfg.EchoMode == perConnectionEcho {
		ep.servePerConnection(ctx, cancel, cfg.Deadline)
		return
	}
	width := min(cfg.Workers, cfg.Connections)
	arrivals := make(chan openStream, width)
	ep.handlers.Go(func() {
		// Keep accepting after setup to detect any extra connection.
		for {
			next, err := ep.accept(ctx)
			if err != nil {
				cancel(fmt.Errorf("accept: %w", err))
				return
			}
			if ep.accepted.Add(1) > int64(cfg.Connections) {
				cancel(fmt.Errorf("more than %d connections", cfg.Connections))
				return
			}
			select {
			case arrivals <- next:
			case <-ctx.Done():
				return
			}
		}
	})
	ep.handlers.Go(func() {
		slots := echoSlots{peers: make([]openStream, cfg.Connections)}
		for round := uint64(0); ctx.Err() == nil; round++ {
			// Like the client, issue an ascending prefix of slots so an
			// earlier blocked operation cannot strand both worker sets.
			var cursor atomic.Int64
			var sweep sync.WaitGroup
			for range width {
				sweep.Go(func() {
					for ctx.Err() == nil {
						id := int(cursor.Add(1) - 1)
						if id >= len(slots.peers) {
							return
						}
						if err := slots.respond(ctx, arrivals, id, round, cfg.Deadline); err != nil {
							cancel(fmt.Errorf("server sweep %d: %w", round, err))
							return
						}
					}
				})
			}
			// Publish the completed registration table and finish all writes
			// and FINs before any worker accepts the following sweep.
			sweep.Wait()
		}
	})
}
