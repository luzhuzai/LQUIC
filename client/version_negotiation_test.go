package client

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestSelectVersionAvoidsAttemptedAndUnsupportedVersions(t *testing.T) {
	if selected, ok := selectVersion([]wire.Version{wire.Version1, wire.Version2}, wire.Version1); !ok || selected != wire.Version2 {
		t.Fatalf("selectVersion returned %#x, %v", uint32(selected), ok)
	}
	if selected, ok := selectVersion([]wire.Version{wire.Version1, wire.Version2}, wire.Version2); !ok || selected != wire.Version1 {
		t.Fatalf("selectVersion returned %#x, %v", uint32(selected), ok)
	}
	if _, ok := selectVersion([]wire.Version{wire.Version1, 0xfaceb00c}, wire.Version1); ok {
		t.Fatal("accepted a negotiation list with no version different from the attempt")
	}
}
