package load

import (
	"bytes"
	"math"
	"os"
	"runtime"
	"strconv"
)

// Linux can carry a high-water mark across exec. Keep getrusage as the
// primary measurement and add the current address space's VmHWM to each
// raw receipt. Never subtract a startup estimate from a measured peak.
var launchRSS = peakRSS()

func imagePeak() int64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	return statusPeak(raw)
}

// Zero means unavailable, including on systems with no procfs.
func statusPeak(raw []byte) int64 {
	for len(raw) > 0 {
		line, rest, _ := bytes.Cut(raw, []byte("\n"))
		raw = rest
		value, ok := bytes.CutPrefix(line, []byte("VmHWM:"))
		if !ok {
			continue
		}
		parts := bytes.Fields(value)
		if len(parts) != 2 || string(parts[1]) != "kB" {
			return 0
		}
		n, err := strconv.ParseUint(string(parts[0]), 10, 64)
		if err != nil || n > math.MaxInt64/1024 {
			return 0
		}
		return int64(n) * 1024
	}
	return 0
}
