// Command launch gives both split clients a small, identical parent on
// Linux. A direct exec from the Python driver can otherwise leave its RSS
// in the client's ru_maxrss for the entire run. The client and server still
// use their own, unadjusted getrusage peaks. No payload passes through here.
package main

import (
	"fmt"
	"os"
	"os/exec"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "missing benchmark executable")
		os.Exit(2)
	}
	child := exec.Command(os.Args[1], os.Args[2:]...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := child.Run(); err != nil {
		if status, ok := err.(*exec.ExitError); ok && status.ExitCode() >= 0 {
			os.Exit(status.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
