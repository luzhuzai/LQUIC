//go:build !linux

package transport

import "time"

type precisionAlarm struct{}

func (*precisionAlarm) reset(time.Time, chan struct{}) {}
func (*precisionAlarm) stop()                          {}
