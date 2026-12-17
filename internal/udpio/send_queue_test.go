package udpio

import (
	"slices"
	"testing"
	"testing/synctest"
)

type testJob func()

func (f testJob) Send() { f() }

func TestSendQueueDirectBurstAndBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q SendQueue[testJob]
		if q.Async(1) || q.Async(16) || q.jobs != nil || !q.Async(16) || q.Async(1) {
			t.Fatal("isolated packets must go directly, only sustained bursts should queue")
		}
		unblock := make(chan struct{})
		var sent []int
		q.Enqueue(func() { <-unblock; sent = append(sent, 0) })
		synctest.Wait()
		if !q.Async(1) {
			t.Fatal("would overtake a blocked datagram")
		}
		for i := 1; i <= 4; i++ {
			q.Enqueue(func() { sent = append(sent, i) })
		}
		done := make(chan struct{})
		go func() {
			q.Enqueue(func() { sent = append(sent, 5) })
			close(done)
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("writer accepted a fifth queued batch")
		default:
		}
		close(unblock)
		<-done
		synctest.Wait()
		if q.Async(1) || !slices.Equal(sent, []int{0, 1, 2, 3, 4, 5}) {
			t.Fatalf("after drain, pending=%v, order=%v", q.Pending(), sent)
		}
		q.Enqueue(func() { sent = append(sent, 6) })
		q.Stop()
		if q.Pending() || len(sent) != 7 {
			t.Fatal("Stop didn't wait for outstanding writes")
		}
	})
}
