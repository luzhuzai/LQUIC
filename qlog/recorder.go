// Package qlog writes a bounded, asynchronous subset of qlog 0.3 JSON-SEQ.
// A recorder may be shared by concurrent connections on the same endpoint.
// Events contain timings, lengths and packet numbers. LQUIC never supplies
// addresses, connection IDs, payloads, keys or peer-supplied reason strings.
package qlog

import (
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Recorder owns a single writer goroutine. Use New to construct one.
// The caller owns the writer and must keep it open until Close returns.
type Recorder struct {
	start   time.Time
	next    atomic.Uint64
	dropped atomic.Uint64
	mu      sync.Mutex
	queue   chan event
	done    chan struct{}
	closed  bool
	err     error
}

// New starts a recorder with space for capacity pending events. A slow
// writer causes events to be dropped, never a wait for disk or network I/O.
func New(w io.Writer, capacity int) (*Recorder, error) {
	if w == nil || capacity < 1 {
		return nil, errors.New("qlog: writer and positive capacity required")
	}
	r := &Recorder{start: time.Now(), queue: make(chan event, capacity), done: make(chan struct{})}
	go r.write(w)
	return r, nil
}

// Dropped counts events discarded because of backpressure, closure or failure.
func (r *Recorder) Dropped() uint64 { return r.dropped.Load() }

// Close drains outstanding records and returns the first write error.
// Close is safe to call more than once. It may wait on the underlying writer.
func (r *Recorder) Close() error {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
	r.mu.Unlock()
	<-r.done
	return r.err
}

// Trace identifies one connection using a recorder-local counter.
type Trace struct {
	r      *Recorder
	id     string
	server bool
}

// StartTrace registers a new group. Use separate recorders for clients and servers.
func (r *Recorder) StartTrace(server bool) *Trace {
	t := &Trace{r: r, id: strconv.FormatUint(r.next.Add(1), 16), server: server}
	t.State("handshake_started")
	return t
}

// State records a connection_state_updated event.
func (t *Trace) State(state string) {
	t.record(event{name: "connectivity:connection_state_updated", state: state})
}

// Packet records a packet_sent, packet_received or packet_lost event.
// name is the full qlog event name, including the category.
func (t *Trace) Packet(name, typ string, pn, path uint64, length int) {
	t.record(event{name: name, typ: typ, pn: pn, path: path, length: length})
}

type event struct {
	t                *Trace
	ms               float64
	name, state, typ string
	pn, path         uint64
	length           int
}

func (t *Trace) record(e event) {
	r := t.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed && r.err == nil {
		e.t = t
		e.ms = float64(time.Since(r.start)) / float64(time.Millisecond)
		select {
		case r.queue <- e:
			return
		default:
		}
	}
	r.dropped.Add(1)
}

func (r *Recorder) write(w io.Writer) {
	defer close(r.done)
	first := true
	for e := range r.queue {
		if r.err != nil {
			r.dropped.Add(1)
			continue
		}
		var err error
		if first {
			first = false
			role := "client"
			if e.t.server {
				role = "server"
			}
			err = writeRecord(w, map[string]any{
				"qlog_version": "0.3", "qlog_format": "JSON-SEQ",
				"trace": map[string]any{
					"vantage_point": map[string]string{"type": role},
					"common_fields": map[string]any{"time_format": "relative", "reference_time": float64(r.start.UnixMicro()) / 1000},
				},
			})
		}
		if err == nil {
			data := map[string]any{}
			if e.state != "" {
				data["new"] = e.state
			} else {
				data["header"] = map[string]any{"packet_type": e.typ, "packet_number": e.pn}
				if e.length > 0 {
					data["raw"] = map[string]int{"length": e.length}
				}
			}
			rec := map[string]any{"time": e.ms, "group_id": e.t.id, "name": e.name, "data": data}
			if e.path != 0 {
				rec["path_id"] = e.path
			}
			err = writeRecord(w, rec)
		}
		if err != nil {
			r.mu.Lock()
			r.err = err
			r.mu.Unlock()
			r.dropped.Add(1)
		}
	}
}

func writeRecord(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	line := append(make([]byte, 1, len(data)+2), data...)
	line[0] = 0x1e
	line = append(line, '\n')
	n, err := w.Write(line)
	if n != len(line) && err == nil {
		return io.ErrShortWrite
	}
	return err
}
