package routingcid

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"testing"
)

func TestDraft22FourPassVector(t *testing.T) {
	key, _ := hex.DecodeString("fdf726a9893ec05c0632d3956680baf0")
	sid, _ := hex.DecodeString("31441a")
	g, err := New(Config{ServerID: sid, Key: key, NonceLen: 4})
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte{0x31, 0x44, 0x1a, 0x9c, 0x69, 0xc2, 0x75}
	got := encrypt(mustBlock(t, key), plain)
	if want := "67947d29be054a"; hex.EncodeToString(got) != want {
		t.Fatalf("encrypt() = %s, want %s", hex.EncodeToString(got), want)
	}
	cid, err := g.GenerateConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(cid, 0, len(sid), 4, key)
	if err != nil || string(decoded) != string(sid) {
		t.Fatalf("Decode() = %x, %v; want %x", decoded, err, sid)
	}
	if gotCID := hex.EncodeToString(cid); len(gotCID) != 16 || gotCID[:2] != "07" {
		t.Fatalf("generated CID = %s; expected self-described 8-byte CID", gotCID)
	}
}

func TestSinglePassAndUniqueCIDs(t *testing.T) {
	key, _ := hex.DecodeString("8f95f09245765f80256934e50c66207f")
	g, err := New(Config{ServerID: []byte{0xed, 0x79, 0x3a}, Key: key, NonceLen: 13, ConfigID: 2})
	if err != nil {
		t.Fatal(err)
	}
	first, err := g.GenerateConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := g.GenerateConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("generated duplicate connection IDs")
	}
	if first[0]>>5 != 2 {
		t.Fatalf("config ID = %d, want 2", first[0]>>5)
	}
	decoded, err := Decode(first, 2, 3, 13, key)
	if err != nil || hex.EncodeToString(decoded) != "ed793a" {
		t.Fatalf("Decode() = %x, %v", decoded, err)
	}
}

func TestDecodeRejectsMismatchedConfig(t *testing.T) {
	g, err := New(Config{ServerID: []byte{1}, Key: make([]byte, 16), NonceLen: 15})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := g.GenerateConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(cid, 1, 1, 15, make([]byte, 16)); err != ErrInvalidCID {
		t.Fatalf("Decode() error = %v, want ErrInvalidCID", err)
	}
	if _, err := New(Config{ServerID: []byte{1}, Key: make([]byte, 16), NonceLen: 3}); err != ErrInvalidConfig {
		t.Fatalf("New() error = %v, want ErrInvalidConfig", err)
	}
}

func TestGeneratorConnectionIDLength(t *testing.T) {
	if got := (&Generator{length: 8}).ConnectionIDLen(); got != 8 {
		t.Fatalf("ConnectionIDLen() = %d, want 8", got)
	}
}

func mustBlock(t *testing.T, key []byte) cipher.Block {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
