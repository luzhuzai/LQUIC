// Linux experiment only. Record the direct child's wait4 result.
package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

func main() {
	c := exec.Command(os.Args[2], os.Args[3:]...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if e := c.Start(); e != nil {
		panic(e)
	}
	if e := os.WriteFile(os.Args[1]+".pid", []byte(strconv.Itoa(c.Process.Pid)), 0600); e != nil {
		panic(e)
	}
	_ = c.Wait()
	s := c.ProcessState
	v := map[string]any{"code": s.ExitCode(), "rss": s.SysUsage().(*syscall.Rusage).Maxrss * 1024, "cpu": float64(s.UserTime()+s.SystemTime()) / float64(time.Second)}
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	if e = os.WriteFile(os.Args[1]+".json", b, 0600); e != nil {
		panic(e)
	}
}
