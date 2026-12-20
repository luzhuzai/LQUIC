package transport

import "github.com/luzhuzai/LQUIC/internal/wire"

// RFC 9000 section 13.2.4. Tracking what the peer has seen is separate
// from accepting packet numbers. The full receive history and replay
// floor always apply, even if a shorter ACK is sufficient on the wire.
type ackFeedback struct {
	confirmed uint64 // exclusive upper bound
	recent    [4]struct{ packet, through uint64 }
	next      int
}

// Only allocate for a fragmented receive history. Sample at most once
// every 32 packet numbers. Missing the feedback for a sampled packet
// simply keeps more ranges in subsequent ACKs.
func (s *pnSpace) sentFeedback(packet, largest uint64) {
	if s.feedback == nil {
		s.feedback = new(ackFeedback)
	}
	a := s.feedback
	prev := a.recent[(a.next+len(a.recent)-1)%len(a.recent)]
	if prev.through != 0 && packet-prev.packet < 32 {
		return
	}
	a.recent[a.next].packet = packet
	a.recent[a.next].through = largest + 1
	a.next = (a.next + 1) % len(a.recent)
}

func (a *ackFeedback) confirm(ranges []wire.AckRange) {
	for _, sample := range a.recent {
		if sample.through <= a.confirmed {
			continue
		}
		for _, r := range ranges {
			if sample.packet >= r.Smallest && sample.packet <= r.Largest {
				a.confirmed = sample.through
				break
			}
		}
	}
}

func (a *ackFeedback) advertise(ranges []wire.AckRange) []wire.AckRange {
	if a.confirmed == 0 || len(ranges) < 2 {
		return ranges
	}
	// Keep the newest interval intact, even for a duplicate. A newer
	// disjoint interval can never mask a newly accepted older packet,
	// since record resets both the samples and the confirmation.
	n := 1
	for n < len(ranges) && ranges[n].Largest >= a.confirmed {
		n++
	}
	return ranges[:n]
}
