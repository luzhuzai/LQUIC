package transport

import (
	"container/heap"
	"sync"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
)

type job struct {
	conn       *Connection
	key        string
	at         time.Time
	index      int
	ready, ack bool
}

type deadlines []*job

func (h deadlines) Len() int           { return len(h) }
func (h deadlines) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h deadlines) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *deadlines) Push(x any)        { j := x.(*job); j.index = len(*h); *h = append(*h, j) }
func (h *deadlines) Pop() any {
	a := *h
	j := a[len(a)-1]
	a[len(a)-1] = nil
	*h = a[:len(a)-1]
	j.index = -1
	return j
}

// Scheduler has one consumer. Producers never need the endpoint's routing
// lock. The channel is only a doorbell; queued work survives coalescing.
type Scheduler struct {
	mu        sync.Mutex
	queue     deadlines
	wake      chan struct{}
	timer     *time.Timer
	armed     time.Time
	sleeping  bool
	precision precisionAlarm
	short     bool
	// TryDispatch is configured by the endpoint before attaching connections.
	TryDispatch func(*Connection, string, *Stream) bool
}

func NewScheduler() *Scheduler {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return &Scheduler{wake: make(chan struct{}, 1), timer: t}
}
func (s *Scheduler) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer.Stop()
	s.precision.stop()
	s.short = false
}
func (s *Scheduler) Wake() <-chan struct{} { return s.wake }
func (s *Scheduler) Attach(c *Connection, key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scheduler = s
	c.job = job{conn: c, key: key, index: -1}
	c.enableWritesLocked()
	c.wakeLocked()
}
func (s *Scheduler) Detach(c *Connection) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.scheduler == s {
		if c.writes.Enabled() {
			c.writes.Stop()
			c.drainWritesLocked()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if c.job.index >= 0 {
			heap.Remove(&s.queue, c.job.index)
		}
		c.scheduler = nil
	}
}
func (c *Connection) wakeLocked() {
	s := c.scheduler
	if s == nil || c.driving {
		return
	}
	s.wakeJob(&c.job)
}

func (s *Scheduler) wakeJob(j *job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j.index >= 0 && j.ready {
		return
	}
	j.at = time.Now()
	j.ready = true
	if j.index < 0 {
		heap.Push(&s.queue, j)
	} else {
		heap.Fix(&s.queue, j.index)
	}
	s.notifyLocked()
}

func (s *Scheduler) notifyLocked() {
	if !s.sleeping {
		return
	}
	s.sleeping = false
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Rearm runs after processing input or a ready job. Never overwrite a
// concurrent write that raced with draining the socket batch.
func (s *Scheduler) Rearm(c *Connection) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s.rearmLocked(c)
}
func (s *Scheduler) rearmLocked(c *Connection) {
	if c.scheduler != s {
		return
	}
	if c.more && c.state < StateDraining {
		c.wakeLocked()
		return
	}
	at := c.nextDeadlineLocked()
	s.mu.Lock()
	defer s.mu.Unlock()
	j := &c.job
	if j.index >= 0 && j.ready {
		return
	}
	j.ready = false
	// Only pending ACK deadlines need the extra clock. Ordinary pacing
	// and loss recovery never contend on the shared timerfd.
	ps := &c.spaces[recovery.Application]
	j.ack = ps.ackPending && !ps.ackDue.IsZero() && at.Equal(ps.ackDue)
	j.at = at
	if at.IsZero() {
		if j.index >= 0 {
			heap.Remove(&s.queue, j.index)
		}
	} else if j.index < 0 {
		heap.Push(&s.queue, j)
	} else {
		heap.Fix(&s.queue, j.index)
	}
	// A producer can rearm during shutdown while the consumer is
	// sleeping on a later timer, or while it has no timer at all.
	if !at.IsZero() && j.index == 0 && (s.armed.IsZero() || at.Before(s.armed)) {
		s.notifyLocked()
	}
}
func (s *Scheduler) Next(now time.Time) (*Connection, string, <-chan time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sleeping = true
	if len(s.queue) == 0 {
		s.disarmShort()
		s.armed = time.Time{}
		return nil, "", nil
	}
	j := s.queue[0]
	// A producer may have queued work after the caller sampled now
	// but before Next acquired the lock. Such work needs no timer.
	if j.ready || !now.Before(j.at) {
		s.sleeping = false
		s.disarmShort()
		heap.Pop(&s.queue)
		return j.conn, j.key, nil
	}
	if !s.armed.Equal(j.at) {
		delay := j.at.Sub(now)
		s.timer.Reset(delay)
		if j.ack && delay < time.Millisecond {
			s.short = true
			s.precision.reset(j.at, s.wake)
		} else {
			s.disarmShort()
		}
		s.armed = j.at
	}
	return nil, "", s.timer.C
}

func (s *Scheduler) disarmShort() {
	if s.short {
		s.precision.reset(time.Time{}, nil)
		s.short = false
		s.armed = time.Time{}
	}
}

func (c *Connection) HandshakeDone() <-chan struct{} { return c.handshakeDone }
func (c *Connection) signalHandshakeLocked() {
	c.enableWritesLocked()
	if c.handshakeDone != nil && !c.handshakeSignaled {
		if c.trace != nil && c.state == StateEstablished {
			c.trace.State("handshake_completed")
		}
		close(c.handshakeDone)
		c.handshakeSignaled = true
	}
}

func (c *Connection) NextDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nextDeadlineLocked()
}
func (c *Connection) nextDeadlineLocked() time.Time {
	var at time.Time
	add := func(t time.Time) {
		if !t.IsZero() && (at.IsZero() || t.Before(at)) {
			at = t
		}
	}
	if c.state == StateClosed {
		return at
	}
	if c.state >= StateClosing {
		add(c.closeDeadline)
		if c.state == StateClosing && !c.lastCloseSent.IsZero() && len(c.pending) == 0 {
			add(c.lastCloseSent.Add(c.closePTO))
		}
		return at
	}
	if c.state == StateHandshaking {
		add(c.handshakeDeadline)
	}
	add(c.idleDeadlineLocked())
	add(c.keepAliveDeadlineLocked())
	add(c.earlyDiscardAt)
	add(c.keyUpdate.readPreviousExpiry)
	probe := func(v *pathValidation) {
		if v != nil {
			add(v.expires)
			if !v.fullSize && len(v.challenges) < 8 {
				add(v.next)
			}
		}
	}
	probe(c.paths.candidate)
	path := func(cc *recovery.Controller) {
		_, alarm := cc.LossAlarm()
		add(alarm)
		add(cc.CongestionDeadline())
	}
	if !c.primaryAbandonedLocked() {
		path(c.recovery)
	}
	for i := range c.spaces {
		if c.spaces[i].ackPending {
			add(c.spaces[i].ackDue)
		}
	}
	add(c.pacingDue)
	if c.mp != nil {
		if !c.mp.primaryReleased {
			add(c.mp.primaryReleaseAt)
		}
		for _, r := range c.mp.routes {
			if r.closed {
				if !r.released {
					add(r.releaseAt)
				}
				continue
			}
			probe(r.probe)
			if r.ready {
				path(r.cc)
				if r.pn.ackPending {
					add(r.pn.ackDue)
				}
			}
		}
	}
	return at
}

// RunDue services application work without invoking recovery prematurely.
func (c *Connection) RunDue(now time.Time) error {
	c.mu.Lock()
	if at := c.nextDeadlineLocked(); !at.IsZero() && !now.Before(at) {
		if c.perf != nil {
			c.perf.AlarmDelay.record(now.Sub(at))
		}
		c.mu.Unlock()
		return c.OnTimer(now)
	}
	defer c.mu.Unlock()
	c.driving = true
	defer func() { c.driving = false }()
	err := c.flushLocked()
	// Count engine-owned frames. A concurrent unpublished reservation
	// may roll back without a scheduler wake if the writer had no credit.
	limit := maxPending
	if c.activity != nil && c.writes.Enabled() {
		limit = c.writeAheadLimit()
	}
	if len(c.pending) < limit {
		c.signalActivityLocked()
	}
	return err
}

// TryCompose reserves one idle connection turn while the endpoint holds
// the writer lock. Busy or expired connections always use the worker.
func (s *Scheduler) TryCompose(c *Connection, st *Stream) (Path, []OutboundDatagram, bool) {
	if !c.mu.TryLock() {
		return Path{}, nil, false
	}
	defer c.mu.Unlock()
	if c.scheduler != s || st.conn != c || c.state != StateEstablished || !c.handshakeConfirmed || c.earlyIndex < c.earlyCount ||
		c.mp != nil || c.paths.candidate != nil || c.cfg.StreamTrace != nil || c.trace != nil ||
		len(c.pending) > 0 || len(c.out) > 0 || c.more || !c.pacingDue.IsZero() || c.activity != nil ||
		!c.writes.Enabled() || !s.mu.TryLock() {
		return Path{}, nil, false
	}
	idle := s.sleeping && c.job.index >= 0 && !c.job.ready && time.Now().Before(c.job.at)
	s.mu.Unlock()
	if !idle || !c.drainIfAloneLocked(st.inner) {
		return Path{}, nil, false
	}
	c.driving = true
	err := c.flushDrainedLocked()
	c.driving = false
	if err != nil {
		c.closeLocked(err)
	}
	batch := c.out
	c.out = nil
	return c.paths.active, batch, true
}

// FinishDispatch returns packet ownership and timer work to the worker.
// A synchronous send error may have closed the connection. Only the
// worker can unregister it, so make it runnable even with no deadline.
func (s *Scheduler) FinishDispatch(c *Connection, batch []OutboundDatagram) {
	if state, _ := s.Finish(c, batch); state == StateClosed {
		c.mu.Lock()
		if c.scheduler == s {
			c.wakeLocked()
		}
		c.mu.Unlock()
	}
}
