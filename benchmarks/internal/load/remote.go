package load

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

// Remote runs the server in a separate process with its own Go scheduler,
// heap and CPU accounting. Its control pipe never carries benchmark traffic.
type Remote struct {
	cmd  *exec.Cmd
	to   io.WriteCloser
	from *bufio.Reader
	Addr string
}

func IsServer() bool { return os.Getenv("BENCH_ROLE") == "server" }

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func Spawn() *Remote {
	if os.Getenv("SPLIT") != "1" || IsServer() {
		return nil
	}
	if len(os.Args) != 2 {
		panic("split mode expects one trial")
	}
	exe, err := os.Executable()
	must(err)
	cmd := exec.Command(exe, os.Args[1])
	cmd.Env = append(os.Environ(), "BENCH_ROLE=server")
	cmd.Stderr = os.Stderr
	to, err := cmd.StdinPipe()
	must(err)
	out, err := cmd.StdoutPipe()
	must(err)
	must(cmd.Start())
	r := &Remote{cmd: cmd, to: to, from: bufio.NewReader(out)}
	_, err = fmt.Fscanln(r.from, &r.Addr)
	if err != nil {
		r.Close()
		panic(err)
	}
	return r
}

func (r *Remote) Close() {
	if r == nil {
		return
	}
	_ = r.to.Close()
	must(r.cmd.Wait())
}

func Announce(addr string) {
	if IsServer() {
		fmt.Println(addr)
	}
}

// Serve blocks until the client has obtained the server's measurements.
// EOF also terminates the child if the parent fails during warm-up.
func Serve(addresses func() int, stats func() Counters) {
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() {
		return
	}
	if in.Text() != "start" {
		panic("expected start")
	}
	var first, last runtime.MemStats
	var network Counters
	if stats != nil {
		network = stats()
	}
	runtime.ReadMemStats(&first)
	before := ProcessCPU()
	fmt.Println("started")
	if !in.Scan() {
		return
	}
	if in.Text() != "end" {
		panic("expected end")
	}
	cpu := ProcessCPU() - before
	runtime.ReadMemStats(&last)
	var delta Counters
	if stats != nil {
		now := stats()
		delta = Counters{now.Sent - network.Sent, now.Bytes - network.Bytes, now.Lost - network.Lost, now.Background - network.Background}
	}
	count := 1
	if addresses != nil {
		count = addresses()
	}
	fmt.Println(cpu.Nanoseconds(), last.TotalAlloc-first.TotalAlloc, last.Mallocs-first.Mallocs, count, peakRSS(), launchRSS, imagePeak(), delta.Sent, delta.Bytes, delta.Lost, delta.Background)
}

func (r *Remote) Start() {
	if r == nil {
		return
	}
	_, err := fmt.Fprintln(r.to, "start")
	must(err)
	var resp string
	_, err = fmt.Fscanln(r.from, &resp)
	must(err)
	if resp != "started" {
		panic(resp)
	}
}

type Counters struct{ Sent, Bytes, Lost, Background uint64 }

func peakRSS() int64 {
	var u syscall.Rusage
	must(syscall.Getrusage(syscall.RUSAGE_SELF, &u))
	if runtime.GOOS == "darwin" {
		return int64(u.Maxrss)
	}
	return int64(u.Maxrss) * 1024
}

func (r *Remote) End(n, expected int) Counters {
	if r == nil {
		return Counters{}
	}
	_, err := fmt.Fprintln(r.to, "end")
	must(err)
	var cpu, bytes, allocs uint64
	var count int
	var rss, initial, image int64
	var delta Counters
	_, err = fmt.Fscanln(r.from, &cpu, &bytes, &allocs, &count, &rss, &initial, &image, &delta.Sent, &delta.Bytes, &delta.Lost, &delta.Background)
	must(err)
	if count != expected {
		panic("connection changed")
	}
	fmt.Printf("server_cpu_s=%.6f server_alloc_B=%d server_allocs=%d client_rss=%d server_rss=%d ", float64(cpu)/1e9, bytes/uint64(n), allocs/uint64(n), peakRSS(), rss)
	fmt.Printf("client_launch_rss=%d server_launch_rss=%d ", launchRSS, initial)
	if v := imagePeak(); v > 0 {
		fmt.Printf("client_vmhwm=%d ", v)
	}
	if image > 0 {
		fmt.Printf("server_vmhwm=%d ", image)
	}
	return delta
}

// Drain runs only after both measurements have stopped. Each peer must
// finish its own payload checks before it can release the other endpoint.
// A stalled read or missing control message fails the trial.
func (r *Remote) Drain(ctx context.Context, finish func()) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		finish()
		switch {
		case IsServer():
			done <- exchangeDrain(os.Stdin, os.Stdout, true)
		case r != nil:
			done <- exchangeDrain(r.from, r.to, false)
		default:
			done <- nil
		}
	}()
	select {
	case err := <-done:
		must(err)
	case <-ctx.Done():
		if r != nil {
			// Remote.Close waits for this child even on the panic path.
			_ = r.cmd.Process.Kill()
		}
		panic(fmt.Errorf("benchmark drain: %w", ctx.Err()))
	}
}

// The client must receive the server's confirmation before closing QUIC.
// Its reply lets the server close even when the server sent the last FIN.
func exchangeDrain(from io.Reader, to io.Writer, server bool) error {
	if server {
		if _, err := fmt.Fprintln(to, "drained"); err != nil {
			return err
		}
	}
	var ack string
	if _, err := fmt.Fscanln(from, &ack); err != nil {
		return err
	}
	if ack != "drained" {
		return fmt.Errorf("expected drain confirmation, got %q", ack)
	}
	if !server {
		_, err := fmt.Fprintln(to, "drained")
		return err
	}
	return nil
}
