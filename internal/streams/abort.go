package streams

// An abort callback is triggered once and never runs on the caller's
// transport goroutine. Normal FIN and ACK leave it untouched.
type abortCallback struct {
	next *abortCallback
	run  func()
}

func (s *Stream) AfterAbort(f func()) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.readAborted:
		go f()
		return func() {}
	case <-s.writeAborted:
		go f()
		return func() {}
	default:
	}
	node := &abortCallback{next: s.callbacks, run: f}
	s.callbacks = node
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for link := &s.callbacks; *link != nil; link = &(*link).next {
			if *link == node {
				*link = node.next
				return
			}
		}
	}
}

func (s *Stream) notifyAbortLocked() {
	for s.callbacks != nil {
		node := s.callbacks
		s.callbacks = node.next
		go node.run()
	}
}
