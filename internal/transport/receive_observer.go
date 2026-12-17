package transport

// ObserveReceive reports receive credit consumed by stream offsets, including
// the final size of a reset. The callback must not block or call into QUIC.
func (s *Stream) ObserveReceive(observer func(highest uint64, final bool)) {
	s.inner.ObserveReceive(observer)
}
