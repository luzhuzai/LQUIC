//go:build darwin || freebsd || (linux && !(amd64 || arm64))

package udpio

func (a *sendAttempt) trySingle(fd uintptr) bool { return false }
