//go:build !lquic_timerfd

package load

import "time"

// The standard benchmark uses one reusable Go timer per worker.
type slotTimer struct{ *time.Timer }

func newSlotTimer() *slotTimer {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return &slotTimer{t}
}

func (t *slotTimer) wait(d time.Duration) {
	t.Reset(d)
	<-t.C
}

func (t *slotTimer) stop() { t.Stop() }
