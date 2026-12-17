package main

import (
	"context"
	"testing"
	"time"
)

func TestNativeCIDRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := run(ctx, "", "", "", "localhost"); err != nil {
		t.Fatal(err)
	}
}
