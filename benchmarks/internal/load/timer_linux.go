//go:build linux && lquic_timerfd

package load

import (
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Linux-only diagnostic. A one-shot timerfd wakes the poller when a slot
// becomes due. Keep the descriptor non-blocking so Read parks the goroutine.
type slotTimer struct {
	fd   int
	file *os.File
}

func newSlotTimer() *slotTimer {
	fd, err := unix.TimerfdCreate(unix.CLOCK_MONOTONIC, unix.TFD_CLOEXEC|unix.TFD_NONBLOCK)
	if err != nil {
		panic(os.NewSyscallError("timerfd_create", err))
	}
	return &slotTimer{fd: fd, file: os.NewFile(uintptr(fd), "load-timer")}
}

func (t *slotTimer) wait(d time.Duration) {
	spec := unix.ItimerSpec{Value: unix.NsecToTimespec(d.Nanoseconds())}
	if err := unix.TimerfdSettime(t.fd, 0, &spec, nil); err != nil {
		panic(os.NewSyscallError("timerfd_settime", err))
	}
	var expirations [8]byte
	if _, err := io.ReadFull(t.file, expirations[:]); err != nil {
		panic(err)
	}
}

func (t *slotTimer) stop() {
	if err := t.file.Close(); err != nil {
		panic(err)
	}
}
