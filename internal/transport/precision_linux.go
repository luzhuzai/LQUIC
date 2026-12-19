package transport

import (
	"container/heap"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Keep the normal Go timer as the authoritative fallback. A short QUIC
// deadline can otherwise wait for a millisecond-resolution poll timeout on
// an idle Linux host. One nonblocking timerfd feeds every active scheduler.
// There is no periodic wakeup and no descriptor per connection.
type precisionAlarm struct {
	at                  time.Time
	wake                chan struct{}
	index               int
	joined, unavailable bool
}

type alarmHeap []*precisionAlarm

func (h alarmHeap) Len() int           { return len(h) }
func (h alarmHeap) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h alarmHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *alarmHeap) Push(x any) {
	a := x.(*precisionAlarm)
	a.index = len(*h)
	*h = append(*h, a)
}
func (h *alarmHeap) Pop() any {
	q := *h
	n := len(q) - 1
	a := q[n]
	q[n], a.index = nil, -1
	*h = q[:n]
	return a
}

type alarmClock struct {
	mu    sync.Mutex
	users int
	q     alarmHeap
	fd    int
	file  *os.File
	armed time.Time
}

var shortClock alarmClock

// Only the scheduler consumer calls reset and stop. The clock reader never
// locks a scheduler or connection. Wake is just a hint to recheck the heap.
func (a *precisionAlarm) reset(at time.Time, wake chan struct{}) {
	if a.unavailable || (at.IsZero() && !a.joined) {
		return
	}
	g := &shortClock
	g.mu.Lock()
	defer g.mu.Unlock()
	if !a.joined {
		if g.users == 0 {
			g.start()
		}
		if g.file == nil {
			a.unavailable = true
			return
		}
		g.users++
		a.joined, a.wake, a.index = true, wake, -1
	}
	if g.file == nil {
		a.unavailable = true
		return
	}
	if at.IsZero() {
		if a.index >= 0 {
			heap.Remove(&g.q, a.index)
		}
		return
	}
	a.at = at
	if a.index < 0 {
		heap.Push(&g.q, a)
	} else {
		heap.Fix(&g.q, a.index)
	}
	g.arm()
}

func (a *precisionAlarm) stop() {
	if !a.joined {
		return
	}
	g := &shortClock
	g.mu.Lock()
	defer g.mu.Unlock()
	if a.index >= 0 {
		heap.Remove(&g.q, a.index)
	}
	a.joined, a.wake = false, nil
	g.users--
	if g.users == 0 {
		g.close()
	}
}

func (g *alarmClock) start() {
	fd, err := unix.TimerfdCreate(unix.CLOCK_MONOTONIC, unix.TFD_NONBLOCK|unix.TFD_CLOEXEC)
	if err != nil {
		return
	}
	g.fd, g.file = fd, os.NewFile(uintptr(fd), "quic-deadlines")
	go g.read(g.file)
}

func (g *alarmClock) close() {
	if g.file != nil {
		g.file.Close()
		g.file = nil
	}
	for len(g.q) > 0 {
		heap.Pop(&g.q)
	}
	g.q, g.armed = nil, time.Time{}
}

// An earlier outstanding expiration can do the rearm. This avoids another
// syscall when an ACK rides on an outgoing packet or a deadline moves out.
func (g *alarmClock) arm() {
	if len(g.q) == 0 {
		return
	}
	at := g.q[0].at
	if !g.armed.IsZero() && !at.Before(g.armed) {
		return
	}
	spec := unix.ItimerSpec{Value: unix.NsecToTimespec(max(1, time.Until(at).Nanoseconds()))}
	if unix.TimerfdSettime(g.fd, 0, &spec, nil) != nil {
		g.close()
		return
	}
	g.armed = at
}

func (g *alarmClock) read(f *os.File) {
	var ticks [8]byte
	for {
		n, err := f.Read(ticks[:])
		g.mu.Lock()
		if g.file != f {
			g.mu.Unlock()
			return
		}
		if err != nil || n != len(ticks) {
			g.close()
			g.mu.Unlock()
			return
		}
		g.armed = time.Time{}
		now := time.Now()
		// Bound time under the shared lock when many ACKs coincide.
		// If more are due, arm schedules the pending head immediately.
		for i := 0; i < 64 && len(g.q) > 0 && !g.q[0].at.After(now); i++ {
			a := heap.Pop(&g.q).(*precisionAlarm)
			select {
			case a.wake <- struct{}{}:
			default:
			}
		}
		g.arm()
		g.mu.Unlock()
	}
}
