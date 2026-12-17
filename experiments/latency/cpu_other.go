//go:build !linux && !darwin

package main

import "time"

func processCPU() time.Duration { return 0 }
