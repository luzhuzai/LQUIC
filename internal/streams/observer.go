package streams

// ObserveReceive installs an upper-layer flow-control observer and immediately
// replays the highest received offset, including any RESET_STREAM final size.
// The callback runs with stream and possibly transport locks held. It may only
// update independent counters and signal work to be performed asynchronously.
func (s *Stream) ObserveReceive(observer func(highest uint64, final bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.receiveObserver = observer
	s.notifyReceiveLocked()
}

func (s *Stream) notifyReceiveLocked() {
	if s.receiveObserver != nil {
		if s.finalSize != nil {
			// A completed stream can already be reaped from the manager.
			s.receiveObserver(*s.finalSize, true)
			s.receiveObserver = nil
		} else {
			s.receiveObserver(s.manager.receiver.StreamUsed(s.id), false)
		}
	}
}

// PendingDelivery reports whether stream data, FINs, or resets are still
// awaiting acknowledgment. Open idle control streams do not block shutdown.
func (m *Manager) PendingDelivery() bool {
	m.mu.Lock()
	live := make([]*Stream, 0, len(m.streams))
	for _, s := range m.streams {
		live = append(live, s)
	}
	m.mu.Unlock()
	for _, s := range live {
		s.mu.Lock()
		pending := s.delivery.prefix < s.sendOffset
		if s.sendClosed {
			pending = !s.delivery.complete(s.sendOffset)
		}
		s.mu.Unlock()
		if pending {
			return true
		}
	}
	return false
}
