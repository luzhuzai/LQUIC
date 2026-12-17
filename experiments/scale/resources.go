//go:build darwin || linux

package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

type resources struct {
	Goroutines, FDs, Sockets              int
	LiveHeap, HeapObjects, Stack, PeakRSS uint64
	CPU                                   time.Duration
}

// Samples include both endpoints. Force GC between complete sweeps, never
// while a request or a connection attempt is being timed.
func snapshot() (resources, error) {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
		return resources{}, err
	}
	r := resources{Goroutines: runtime.NumGoroutine(), LiveHeap: m.HeapAlloc,
		HeapObjects: m.HeapObjects, Stack: m.StackInuse, PeakRSS: uint64(ru.Maxrss),
		CPU: time.Duration(ru.Utime.Nano() + ru.Stime.Nano())}
	dir := "/dev/fd"
	if runtime.GOOS == "linux" {
		dir = "/proc/self/fd"
		r.PeakRSS *= 1024
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return resources{}, err
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		// Skip the transient directory descriptor used by ReadDir.
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
			continue
		}
		r.FDs++
		if _, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err == nil {
			r.Sockets++
		}
	}
	return r, nil
}

type budget struct {
	SoftFDLimit                          uint64
	OpenFDs, RequiredFDs, EphemeralPorts int
}

func (b budget) check() error {
	if uint64(b.RequiredFDs) > b.SoftFDLimit {
		return fmt.Errorf("need %d file descriptors including reserve, soft limit %d", b.RequiredFDs, b.SoftFDLimit)
	}
	if b.EphemeralPorts > 0 && b.EphemeralPorts < b.RequiredFDs-b.OpenFDs-64 {
		return fmt.Errorf("ephemeral UDP range covers only %d ports", b.EphemeralPorts)
	}
	return nil
}

func preflight(current, n int) (budget, error) {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		return budget{}, err
	}
	// One listener, one client socket per peer and a 64-FD reserve.
	b := budget{SoftFDLimit: uint64(limit.Cur), OpenFDs: current, RequiredFDs: current + n + 1 + 64}
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
		if err != nil {
			return b, err
		}
		var lo, hi int
		if _, err = fmt.Sscan(string(data), &lo, &hi); err != nil || hi < lo || lo < 1 || hi > 65535 {
			return b, fmt.Errorf("invalid UDP port range %q", data)
		}
		b.EphemeralPorts = hi - lo + 1
	}
	return b, b.check()
}

type delta struct {
	LiveHeap                 int64
	Goroutines, FDs, Sockets int
}

func change(r, base resources) delta {
	return delta{int64(r.LiveHeap) - int64(base.LiveHeap), r.Goroutines - base.Goroutines, r.FDs - base.FDs, r.Sockets - base.Sockets}
}

func (d delta) recovered(cfg settings) bool {
	return d.Sockets <= 0 && d.FDs <= 2 && d.Goroutines <= 2 && d.LiveHeap <= cfg.ResidualMiB<<20
}
