package load

import (
	"syscall"
	"time"
)

// ProcessCPU includes both endpoints and the load generator. Measure
// around the timed region to exclude build, setup, warmup and reporting.
func ProcessCPU() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
