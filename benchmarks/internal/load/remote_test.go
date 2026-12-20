package load

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestExchangeDrain(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	deadline := time.Now().Add(3 * time.Second)
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- exchangeDrain(server, server, true) }()
	if err := exchangeDrain(client, client, false); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDrainRequiresBothConfirmations(t *testing.T) {
	for _, server := range []bool{false, true} {
		for _, msg := range []string{"", "started\n", "drained extra\n"} {
			var sent bytes.Buffer
			if err := exchangeDrain(strings.NewReader(msg), &sent, server); err == nil {
				t.Fatalf("server=%t accepted %q", server, msg)
			}
			if !server && sent.Len() != 0 {
				t.Fatal("client confirmed invalid server response")
			}
		}
	}
}

func TestDrainLocal(t *testing.T) {
	t.Setenv("BENCH_ROLE", "")
	var local *Remote
	finished := false
	local.Drain(t.Context(), func() { finished = true })
	if !finished {
		t.Fatal("returned before local verification")
	}
}

func TestDrainTimeoutReapsBlockedPeer(t *testing.T) {
	if os.Getenv("LOAD_TEST_BLOCKED_PEER") == "1" {
		// Keep stdout open without confirming the client's drain.
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	t.Setenv("BENCH_ROLE", "")
	limit, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	cmd := exec.CommandContext(limit, os.Args[0], "-test.run=^TestDrainTimeoutReapsBlockedPeer$")
	cmd.Env = append(os.Environ(), "LOAD_TEST_BLOCKED_PEER=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := &Remote{cmd: cmd, to: in, from: bufio.NewReader(out)}
	ctx, cancel := context.WithTimeout(limit, 50*time.Millisecond)
	defer cancel()
	var failure any
	func() {
		defer func() { failure = recover() }()
		r.Drain(ctx, func() {})
	}()
	if err := cmd.Wait(); err == nil || limit.Err() != nil {
		t.Fatal("expected prompt child termination", err, limit.Err())
	}
	if err, ok := failure.(error); !ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected drain timeout, got %v", failure)
	}
}
