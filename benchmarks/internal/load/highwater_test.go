package load

import "testing"

func TestImagePeakUnits(t *testing.T) {
	for text, want := range map[string]int64{
		"VmRSS: 9000 kB\nVmHWM:\t12289 kB\nVmSize: 600000 kB": 12289 << 10,
		"VmHWM: 1 kB": 1024,
		"VmRSS: 9 kB": 0, "VmHWM: -1 kB": 0, "VmHWM: 9007199254740992 kB": 0,
		"VmHWM: 7 B": 0, "VmHWM: 9": 0, "xVmHWM: 10 kB": 0,
	} {
		if got := statusPeak([]byte(text)); got != want {
			t.Errorf("peak of %q = %d, want %d", text, got, want)
		}
	}
}
