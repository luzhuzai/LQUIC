package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestCapacityOnlyCountsCompleteCyclesInsideWindow(t *testing.T) {
	var data bytes.Buffer
	r := capacityRun{Start: 100, WarmEnd: 110, End: 170, Workers: 2}
	runs := [][]cycle{
		{{start: 1, finish: 10e9 + 1, bytes: 3}, {start: 10e9 + 1, finish: 70e9 - 1, bytes: 3}, {start: 70e9 - 1, finish: 70e9, bytes: 3}},
		{{start: 10e9, finish: 12e9, bytes: 3}, {start: 12e9, finish: 70e9 + 2, bytes: 3}},
	}
	if err := r.summarize(&data, runs); err != nil {
		t.Fatal(err)
	}
	if r.Warmup != 1 || r.Completed != 2 || r.VerifiedBytes != 6 || r.Drained != 2 || r.Requests != 5 || r.Errors != 0 {
		t.Fatalf("wrong accounting %+v", r)
	}
	rows, err := csv.NewReader(&data).ReadAll()
	if err != nil || len(rows) != 6 || rows[4][0] != "3" || rows[4][1] != "1" {
		t.Fatal(rows, err)
	}
}
func TestCapacityIncludesFailedPull(t *testing.T) {
	var data bytes.Buffer
	r := capacityRun{Start: 100, WarmEnd: 110, End: 170, Workers: 1}
	testErr := errors.New("read failed")
	if err := r.summarize(&data, [][]cycle{{{start: 10e9, finish: 11e9, bytes: 3, err: testErr}}}); !errors.Is(err, testErr) || r.Errors != 1 || r.Requests != 1 || r.VerifiedBytes != 0 || r.Completed != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}
func TestMixedCycleStopsOnFailure(t *testing.T) {
	s := schedule{workers: 4, application: imageApp, addr: "127.0.0.1:9090", pull: func(_ *http.Client, origin string, index int) (int64, error) {
		if origin != "https://127.0.0.1:9090" {
			t.Errorf("unexpected origin %s", origin)
		}
		if index == 0 {
			return 123, nil
		}
		return 0, io.ErrUnexpectedEOF
	}}
	start := time.Now()
	jobs := s.cycles(&http.Client{}, make([]module, 2), start, start.Add(time.Second))
	for _, rs := range jobs {
		if len(rs) != 1 || rs[0].err != io.ErrUnexpectedEOF || rs[0].bytes != 123 {
			t.Fatal(rs)
		}
	}
}
