package udpio

import (
	"sync"
	"sync/atomic"
)

// A protocol worker has one producer, including while flushing on shutdown.
// The zero value sends directly, without a channel or a writer goroutine.
// When busy, the bounded FIFO takes ownership of sealed batches. A full queue
// stops further production until the writer can accept another batch.
type SendQueue[T interface{ Send() }] struct {
	jobs    chan T
	pending atomic.Int32
	writer  sync.WaitGroup
	bulk    bool
}

// Async selects the writer for consecutive full transport bursts. Never
// wait for a batch to fill and never let a new write pass an older one.
func (q *SendQueue[T]) Async(packets int) bool {
	bulk := packets >= 16
	async := q.pending.Load() != 0 || q.bulk && bulk
	q.bulk = bulk
	return async
}

func (q *SendQueue[T]) Pending() bool { return q.pending.Load() != 0 }

func (q *SendQueue[T]) Enqueue(batch T) {
	if q.jobs == nil {
		jobs := make(chan T, 4)
		q.jobs = jobs
		q.writer.Go(func() {
			for job := range jobs {
				job.Send()
				q.pending.Add(-1)
			}
		})
	}
	q.pending.Add(1)
	q.jobs <- batch
}

// Stop is called by the producer before closing its sockets.
func (q *SendQueue[T]) Stop() {
	if q.jobs != nil {
		close(q.jobs)
		q.writer.Wait()
		q.jobs = nil
	}
}
