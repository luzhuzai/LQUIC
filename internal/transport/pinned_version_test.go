package transport

import (
	"errors"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestDirectV2VersionInformation(t *testing.T) {
	pinned := []wire.Version{wire.Version2}
	dual := []wire.Version{wire.Version1, wire.Version2}
	for _, tc := range []struct {
		name        string
		role        Role
		versions    []wire.Version
		wantMissing error
	}{
		{"server-pinned", Server, pinned, nil},
		{"client-pinned", Client, pinned, nil},
		{"server-dual", Server, dual, nil},
		{"client-dual", Client, dual, ErrVersionNegotiation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ConnConfig{Role: tc.role, Version: wire.Version2, Versions: tc.versions, PreferVersions: true}
			c := &Connection{cfg: cfg, originalVersion: wire.Version2}
			if err := c.processVersionLocked(nil); !errors.Is(err, tc.wantMissing) || c.cfg.Version != wire.Version2 {
				t.Fatalf("direct v2 without version_information: version %#x, err %v, want %v", c.cfg.Version, err, tc.wantMissing)
			}
			wrong := &VersionInformation{Chosen: wire.Version1, Available: []wire.Version{wire.Version1}}
			if err := c.processVersionLocked(wrong); !errors.Is(err, ErrVersionNegotiation) {
				t.Fatalf("mismatched version: %v", err)
			}
			c.cfg.AfterVersionNegotiation = true
			if !errors.Is(c.processVersionLocked(nil), ErrVersionNegotiation) {
				t.Fatal("accepted missing parameter after VN")
			}
			c.cfg.AfterVersionNegotiation = false
			c.originalVersion = wire.Version1
			if !errors.Is(c.processVersionLocked(nil), ErrVersionNegotiation) {
				t.Fatal("accepted missing parameter on version switch")
			}
		})
	}
}

func TestMalformedClientVersionInformation(t *testing.T) {
	// An empty initial_source_connection_id is valid in a client hello.
	base := []byte{byte(parameterInitialSourceCID), 0}
	if _, err := ParseTransportParameters(base, ClientParameters); err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{
		nil,
		{1, 2, 3},
		(VersionInformation{Chosen: wire.Version2, Available: []wire.Version{wire.Version1}}).encode(),
		(VersionInformation{Chosen: wire.Version2, Available: []wire.Version{wire.Version2, 0}}).encode(),
	} {
		data := append(base, byte(parameterVersionInformation), byte(len(value)))
		if _, err := ParseTransportParameters(append(data, value...), ClientParameters); !errors.Is(err, ErrTransportParameter) {
			t.Fatalf("malformed client parameter %x: %v", value, err)
		}
	}
}
