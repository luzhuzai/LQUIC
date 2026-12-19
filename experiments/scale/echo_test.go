package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type memoryStream struct {
	*bytes.Reader
	reply  bytes.Buffer
	finish func([]byte) error
}

func (s *memoryStream) SetDeadline(time.Time) error { return nil }
func (s *memoryStream) Write(p []byte) (int, error) { return s.reply.Write(p) }
func (s *memoryStream) Close() error                { return s.finish(s.reply.Bytes()) }

func TestEchoRejectsInvalidMessages(t *testing.T) {
	good := message(1, 0)
	bad := message(1, 1)
	bad[63] = 1
	for _, tc := range []struct {
		name  string
		data  payload
		round uint64
	}{
		{"slot out of range", message(2, 0), 0},
		{"late setup", message(1, 1), 0},
		{"different connection", message(0, 1), 1},
		{"stale round", good, 1},
		{"future round", message(1, 2), 1},
		{"damaged tail", bad, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &memoryStream{Reader: bytes.NewReader(tc.data[:])}
			next := func(context.Context) (stream, error) { return s, nil }
			slots := echoSlots{peers: make([]openStream, 2)}
			arrivals := make(chan openStream, 1)
			if tc.round == 0 {
				arrivals <- next
			} else {
				if err := slots.register(good, next); err != nil {
					t.Fatal(err)
				}
				if err := slots.register(good, next); err == nil {
					t.Fatal("accepted duplicate setup")
				}
			}
			if err := slots.respond(t.Context(), arrivals, 1, tc.round, time.Second); err == nil || s.reply.Len() != 0 {
				t.Fatal("accepted or echoed invalid request")
			}
		})
	}
}

func TestEchoSweepsAreIndependentAndBounded(t *testing.T) {
	cfg := defaults()
	cfg.Connections, cfg.Workers = 7, 3
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	var active atomic.Int32
	var complete [5]atomic.Int32
	finished := errors.New("finished all test sweeps")
	peers := make(chan openStream, cfg.Connections)
	// The listener sees connections in a different order from slot IDs.
	for _, id := range []int{5, 2, 1, 6, 4, 3, 0} {
		var sequence atomic.Uint64
		peers <- func(context.Context) (stream, error) {
			round := sequence.Add(1) - 1
			if round > 0 && int(complete[round-1].Load()) != cfg.Connections {
				return nil, fmt.Errorf("accepted slot %d in sweep %d early", id, round)
			}
			if round == uint64(len(complete)) {
				return nil, finished
			}
			if int(active.Add(1)) > cfg.Workers {
				return nil, errors.New("too many active echo workers")
			}
			b := message(id, round)
			return &memoryStream{Reader: bytes.NewReader(b[:]), finish: func(p []byte) error {
				if !bytes.Equal(p, b[:]) {
					return errors.New("incorrect echo")
				}
				active.Add(-1)
				complete[round].Add(1)
				return nil
			}}, nil
		}
	}
	ep := endpoints{accept: func(ctx context.Context) (openStream, error) {
		select {
		case peer := <-peers:
			return peer, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	ep.serve(ctx, cancel, cfg)
	done := make(chan struct{})
	go func() { ep.handlers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not drain")
	}
	if !errors.Is(context.Cause(ctx), finished) || active.Load() != 0 {
		t.Fatalf("unexpected stop: %v, %d active", context.Cause(ctx), active.Load())
	}
}

func TestEchoModesSmallLoopback(t *testing.T) {
	for _, impl := range []string{"lquic", "quic-go"} {
		for _, mode := range []string{boundedEcho, perConnectionEcho} {
			t.Run(impl+"/"+mode, func(t *testing.T) {
				cfg := defaults()
				cfg.Impl, cfg.EchoMode = impl, mode
				cfg.Connections, cfg.Workers = 17, 3
				cfg.Warm, cfg.Duration, cfg.Pause = 10*time.Millisecond, 20*time.Millisecond, 0
				if err := run(t.Context(), cfg, io.Discard); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestRejectLateRecoverySnapshot(t *testing.T) {
	cfg := defaults()
	cfg.Settle = time.Nanosecond
	base, err := snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = recoverResources(cfg, 1, base, json.NewEncoder(&buf))
	if err == nil || !strings.Contains(err.Error(), "resource recovery took") {
		t.Fatalf("expected late snapshot failure, got %v", err)
	}
	var r report
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil || r.Phase != "closed" || r.Elapsed <= cfg.Settle {
		t.Fatalf("missing late snapshot: %s, %v", buf.String(), err)
	}
}
