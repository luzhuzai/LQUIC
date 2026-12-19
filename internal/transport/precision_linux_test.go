package transport

import (
	"container/heap"
	"sync"
	"testing"
	"time"
)

func TestSharedPrecisionWakeups(t *testing.T) {
	var a, b precisionAlarm
	first, second := make(chan struct{}, 1), make(chan struct{}, 1)
	a.reset(time.Now().Add(time.Hour), first)
	defer a.stop()
	shortClock.mu.Lock()
	file := shortClock.file
	shortClock.mu.Unlock()
	if file == nil {
		t.Skip("timerfd unavailable")
	}
	at := time.Now().Add(time.Millisecond)
	b.reset(at, second)
	defer b.stop()
	shortClock.mu.Lock()
	shared := file == shortClock.file && shortClock.users >= 2
	shortClock.mu.Unlock()
	if !shared {
		t.Fatal("schedulers do not share the clock")
	}
	select {
	case <-second:
		if time.Now().Before(at) {
			t.Fatal("early wakeup")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("earlier deadline did not wake")
	}
	a.reset(time.Time{}, nil)
	b.reset(time.Now().Add(time.Millisecond), second)
	select {
	case <-second:
	case <-time.After(3 * time.Second):
		t.Fatal("failed to rearm")
	}
	select {
	case <-first:
		t.Fatal("canceled event delivered")
	default:
	}
}

func TestPrecisionClockChurn(t *testing.T) {
	shortClock.mu.Lock()
	before := shortClock.users
	shortClock.mu.Unlock()
	var group sync.WaitGroup
	for range 32 {
		group.Go(func() {
			var a precisionAlarm
			wake := make(chan struct{}, 1)
			for i := range 80 {
				a.reset(time.Now().Add(time.Duration(i+1)*time.Microsecond), wake)
				if i%3 == 0 {
					a.reset(time.Time{}, nil)
				}
				if i%5 == 0 {
					a.stop()
				}
			}
			a.stop()
			a.stop()
		})
	}
	group.Wait()
	shortClock.mu.Lock()
	defer shortClock.mu.Unlock()
	if shortClock.users != before || before == 0 && (shortClock.file != nil || len(shortClock.q) != 0) {
		t.Fatalf("alarm leak: users=%d pending=%d", shortClock.users, len(shortClock.q))
	}
}

func TestPrecisionWakeCannotRunRecoveryEarly(t *testing.T) {
	s := NewScheduler()
	defer s.Stop()
	c := bareConnectionForCloseTest()
	s.Attach(c, "test")
	defer s.Detach(c)
	now := time.Now()
	s.Next(now)
	c.spaces[2].scheduleAck(now, false, 650*time.Microsecond)
	s.Rearm(c)
	if ready, _, fallback := s.Next(now); ready != nil || fallback == nil {
		t.Fatal("missing fallback timer")
	}
	// A stale or coalesced notification must not bypass the due time.
	if ready, _, _ := s.Next(now.Add(time.Microsecond)); ready != nil {
		t.Fatal("premature timer")
	}
	if ready, _, _ := s.Next(c.spaces[2].ackDue); ready != c {
		t.Fatal("lost due timer")
	}
}

func TestPrecisionUnavailableUsesGoTimer(t *testing.T) {
	s := NewScheduler()
	defer s.Stop()
	s.precision.unavailable = true
	c := bareConnectionForCloseTest()
	s.Attach(c, "test")
	defer s.Detach(c)
	now := time.Now()
	s.Next(now)
	c.spaces[2].scheduleAck(now, false, 350*time.Microsecond)
	s.Rearm(c)
	_, _, fallback := s.Next(now)
	select {
	case <-fallback:
	case <-time.After(3 * time.Second):
		t.Fatal("Go timer not armed")
	}
	if ready, _, _ := s.Next(time.Now()); ready != c || s.precision.joined {
		t.Fatal("failed to service fallback")
	}
}

// Several batches can become due together on a busy server. The shared
// clock must rearm until the entire due set has been delivered, without
// waking canceled schedulers or depending on the normal timer.
func TestPrecisionClockBurst(t *testing.T) {
	const count = 257
	alarms := make([]precisionAlarm, count)
	wakes := make([]chan struct{}, count)
	for i := range alarms {
		wakes[i] = make(chan struct{}, 1)
		alarms[i].reset(time.Now().Add(time.Hour), wakes[i])
		defer alarms[i].stop()
		if alarms[i].unavailable {
			t.Skip("timerfd unavailable")
		}
	}
	// Move a full cohort into the past atomically to exercise the
	// 64-event limit without an assumption about machine speed.
	shortClock.mu.Lock()
	if shortClock.file == nil {
		shortClock.mu.Unlock()
		t.Skip("timerfd unavailable")
	}
	at := time.Now().Add(-time.Millisecond)
	for i := range alarms {
		a := &alarms[i]
		if i%4 == 0 {
			heap.Remove(&shortClock.q, a.index)
		} else {
			a.at = at
			heap.Fix(&shortClock.q, a.index)
		}
	}
	shortClock.arm()
	shortClock.mu.Unlock()
	end := time.After(3 * time.Second)
	for i, wake := range wakes {
		if i%4 == 0 {
			continue
		}
		select {
		case <-wake:
		case <-end:
			t.Fatalf("missing notification for alarm %d", i)
		}
	}
	for i, wake := range wakes {
		if len(wake) != 0 {
			t.Fatalf("unexpected notification for alarm %d", i)
		}
	}
}
