package http3

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

type feedbackSink func([]byte) (int, error)

func (s feedbackSink) Write(b []byte) (int, error) { return s(b) }

func TestFeedbackWhileWriterBlocked(t *testing.T) {
	q := &feedbackQueue{wake: make(chan struct{}, 1)}
	done := make(chan struct{})
	defer close(done)
	entered := make(chan struct{})
	resume := make(chan struct{})
	finished := make(chan error, 1)
	var got []byte
	sink := feedbackSink(func(b []byte) (int, error) {
		if len(got) == 0 {
			close(entered)
			select {
			case <-resume:
			case <-done:
				return 0, io.ErrClosedPipe
			}
		}
		got = append(got, b...)
		if len(got) >= 5 {
			return len(b), io.ErrClosedPipe
		}
		return len(b), nil
	})
	go func() { finished <- q.run(done, criticalWriter{sink, time.Second, func() {}}) }()
	p := []byte{0x01}
	if _, err := q.Write(p); err != nil {
		t.Fatal(err)
	}
	clear(p)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first instruction stranded")
	}
	for _, b := range [][]byte{{0x80, 0x44}, {2}, {0x88}} {
		if _, err := q.Write(b); err != nil {
			t.Fatal(err)
		}
		clear(b)
	}
	close(resume)
	select {
	case err := <-finished:
		if !errors.Is(err, io.ErrClosedPipe) || !bytes.Equal(got, []byte{1, 0x80, 0x44, 2, 0x88}) {
			t.Fatal(got, err)
		}
	case <-time.After(time.Second):
		t.Fatal("last wake lost")
	}
	if _, err := q.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost write error", err)
	}
}

func TestFeedbackLimits(t *testing.T) {
	q := &feedbackQueue{wake: make(chan struct{}, 1)}
	if _, err := q.Write(make([]byte, maxFeedbackBytes)); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Write([]byte{1}); n != 0 || err == nil {
		t.Fatal("unbounded queue")
	}
	if err := q.run(nil, criticalWriter{}); err == nil {
		t.Fatal("lost overflow")
	}
	q = &feedbackQueue{wake: make(chan struct{}, 1)}
	_, _ = q.Write([]byte{1})
	q.first = time.Now().Add(-time.Minute)
	expired := false
	if err := q.run(nil, criticalWriter{io.Discard, time.Second, func() { expired = true }}); err == nil || !expired {
		t.Fatal("queue time not charged")
	}
}

func TestPartialFeedbackDoesNotOvertake(t *testing.T) {
	var got []byte
	calls := 0
	q := &feedbackQueue{wake: make(chan struct{}, 1), try: func(p []byte) (int, error) { calls++; got = append(got, p[0]); return 1, nil }}
	for _, p := range [][]byte{{1, 2, 3}, {4, 5}} {
		if n, err := q.Write(p); err != nil || n != len(p) {
			t.Fatal(n, err)
		}
	}
	if calls != 1 {
		t.Fatal("bypassed pending instructions")
	}
	sink := feedbackSink(func(p []byte) (int, error) {
		if _, err := q.Write([]byte{6}); err != nil {
			t.Fatal(err)
		}
		if calls != 1 {
			t.Fatal("bypassed write in progress")
		}
		got = append(got, p...)
		if len(got) == 6 {
			return len(p), io.ErrClosedPipe
		}
		return len(p), nil
	})
	if err := q.run(nil, criticalWriter{sink, time.Second, func() {}}); !errors.Is(err, io.ErrClosedPipe) || !bytes.Equal(got, []byte{1, 2, 3, 4, 5, 6}) {
		t.Fatal(got, err)
	}
}

func TestSectionAckDeadlineAndCancellation(t *testing.T) {
	for _, urgent := range []bool{true, false} {
		q := &feedbackQueue{wake: make(chan struct{}, 1), delay: time.Millisecond}
		if urgent {
			q.delay = time.Hour
		}
		want := []byte{0x80, 0x84}
		for _, b := range want {
			if _, err := q.Write([]byte{b}); err != nil {
				t.Fatal(err)
			}
		}
		result := make(chan []byte, 1)
		sink := feedbackSink(func(b []byte) (int, error) { result <- bytes.Clone(b); return len(b), io.ErrClosedPipe })
		done := make(chan struct{})
		go q.run(done, criticalWriter{sink, time.Second, func() {}})
		if urgent {
			want = append(want, 0x44)
			if _, err := q.Write([]byte{0x44}); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case b := <-result:
			if !bytes.Equal(want, b) {
				t.Fatal(b)
			}
		case <-time.After(time.Second):
			t.Fatal("stranded acknowledgment")
		}
		close(done)
	}
}
