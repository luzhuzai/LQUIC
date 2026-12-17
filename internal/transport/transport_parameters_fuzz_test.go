package transport

import (
	"bytes"
	"reflect"
	"testing"
)

func FuzzTransportParameters(f *testing.F) {
	for _, raw := range [][]byte{
		nil, {15, 0}, {15, 0, 0, 0}, {15, 0, 15, 0}, {15, 0, 0x1d, 0, 0x20, 2, 0x44, 0xb0},
		{15, 0, 0x11, 8, 0, 0, 0, 1, 0, 0, 0, 1}, {15, 0, 0x3e, 1, 3, 0x0c, 0},
		{15, 0, 0x40, 0x77, 2, 4, 2}, {15, 0, 0x0a, 1, 21}, {15, 0, 0x0e, 1, 1},
		append([]byte{15, 0, 0, 0, 2, 16}, make([]byte, 16)...),
		append([]byte{15, 0, 0x08, 8}, bytes.Repeat([]byte{0xff}, 8)...),
	} {
		f.Add(raw, false)
		f.Add(raw, true)
	}
	f.Fuzz(func(t *testing.T, raw []byte, server bool) {
		if len(raw) > 65535 {
			return
		}
		role := ClientParameters
		if server {
			role = ServerParameters
		}
		p, err := ParseTransportParameters(raw, role)
		if err != nil {
			return
		}
		out, err := EncodeTransportParameters(p, role)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseTransportParameters(out, role)
		if err != nil || !reflect.DeepEqual(p, got) {
			t.Fatalf("parameter round trip failed: %v", err)
		}
		if _, e := ParseTransportParameters(append(out, 0x0f, 0), role); e == nil {
			t.Fatal("accepted duplicate initial_source_connection_id")
		}
	})
}
