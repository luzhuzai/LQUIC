//go:build !darwin && !linux

package udpio

func setDF(int, bool) bool { return false }
