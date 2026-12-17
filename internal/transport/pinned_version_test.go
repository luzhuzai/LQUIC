package transport

import (
	"errors"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestPinnedV2VersionInformation(t *testing.T) {
	for _, role := range []Role{Server, Client} {
		cfg := ConnConfig{Role: role, Version: wire.Version2, Versions: []wire.Version{wire.Version2}}
		c := &Connection{cfg: cfg, originalVersion: wire.Version2}
		if err := c.processVersionLocked(nil); err != nil {
			t.Fatalf("role %d direct v2: %v", role, err)
		}
		if err := c.processVersionLocked(&VersionInformation{Chosen: wire.Version1, Available: []wire.Version{wire.Version1}}); !errors.Is(err, ErrVersionNegotiation) {
			t.Fatalf("role %d accepted mismatched version", role)
		}
		c.cfg.AfterVersionNegotiation = true
		if !errors.Is(c.processVersionLocked(nil), ErrVersionNegotiation) {
			t.Fatalf("role %d accepted missing parameter after VN", role)
		}
		c.cfg.AfterVersionNegotiation = false
		c.originalVersion = wire.Version1
		if !errors.Is(c.processVersionLocked(nil), ErrVersionNegotiation) {
			t.Fatalf("role %d accepted missing parameter on version switch", role)
		}
		c.originalVersion = wire.Version2
		c.cfg.Versions = []wire.Version{wire.Version2, wire.Version1}
		if !errors.Is(c.processVersionLocked(nil), ErrVersionNegotiation) {
			t.Fatalf("role %d accepted missing parameter with alternatives", role)
		}
	}
}
