package main

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/luzhuzai/LQUIC/qlog"
)

// A preflight listener serves one trial. Record the first handshake only.
// Write directly to the file so a timed-out subprocess leaves a usable prefix.
type handshakeTrace struct {
	recorder *qlog.Recorder
	finish   func() error
}

type tracePrefix struct {
	file      *os.File
	remaining int
}

func (w *tracePrefix) Write(b []byte) (int, error) {
	if len(b) > w.remaining {
		return 0, errors.New("handshake trace exceeded 256 KiB")
	}
	w.remaining -= len(b)
	return w.file.Write(b)
}

func newTrace(path string) (handshakeTrace, error) {
	if path == "" {
		return handshakeTrace{finish: func() error { return nil }}, nil
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return handshakeTrace{}, err
	}
	recorder, err := qlog.New(&tracePrefix{file: file, remaining: 256 << 10}, 256)
	if err != nil {
		file.Close()
		return handshakeTrace{}, err
	}
	return handshakeTrace{recorder: recorder, finish: sync.OnceValue(func() error {
		dropped := recorder.Dropped()
		err := errors.Join(recorder.Close(), file.Close())
		if dropped != 0 {
			return errors.Join(err, fmt.Errorf("handshake trace omitted %d events", dropped))
		}
		return err
	})}, nil
}
