package packetprotection

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// RFC 9001 Appendix A.1 and RFC 9369 Appendix A.1.
func TestInitialSecrets(t *testing.T) {
	for _, tc := range []struct {
		v    Version
		keys [6]string
	}{
		{Version1, [6]string{"1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2", "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"}},
		{Version2, [6]string{"8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9", "82db637861d55e1d011f19ea71d5d2a7", "dd13c276499c0249d3310652", "edf6d05c83121201b436e16877593c3a"}},
	} {
		a, b, e := InitialSecretsForVersion(unhex(t, "8394c8f03e515708"), tc.v)
		if e != nil {
			t.Fatal(e)
		}
		for i, key := range [][]byte{a.key, a.iv, a.hpKey, b.key, b.iv, b.hpKey} {
			if !bytes.Equal(key, unhex(t, tc.keys[i])) {
				t.Errorf("version %x key %d: %x", tc.v, i, key)
			}
		}
	}
}

// RFC 9001 Appendix A.5 includes the protected short header and PING.
func TestChaCha20ShortHeader(t *testing.T) {
	k, err := KeysFromTrafficSecret(unhex(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"), TLSChaCha20Poly1305SHA256)
	if err != nil {
		t.Fatal(err)
	}
	aad := unhex(t, "4200bff4")
	payload, err := k.Seal(654360564, aad, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	packet := append(aad, payload...)
	if err = k.ProtectHeader(packet, 1, false); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(packet, unhex(t, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")) {
		t.Fatalf("%x", packet)
	}
	if _, _, err = k.UnprotectHeader(packet, 1, false); err != nil {
		t.Fatal(err)
	}
	if opened, e := k.Open(654360564, packet[:4], packet[4:]); e != nil || !bytes.Equal(opened, []byte{1}) {
		t.Fatalf("%x %v", opened, e)
	}
}

func TestPathNonce(t *testing.T) {
	k := Keys{iv: unhex(t, "6b26114b9cba2b63a9e8dd4f")}
	if got := k.pathNonce(make([]byte, 12), 3, 54321); !bytes.Equal(got, unhex(t, "6b2611489cba2b63a9e8097e")) {
		t.Fatalf("draft-21 section 2.4 nonce = %x", got)
	}
	for _, suite := range []Suite{TLSAES128GCM_SHA256, TLSAES256GCM_SHA384, TLSChaCha20Poly1305SHA256} {
		hash, _, _ := suiteParameters(suite)
		key, err := KeysFromTrafficSecret(make([]byte, hash().Size()), suite)
		if err != nil {
			t.Fatal(err)
		}
		b, err := key.SealOnPath(2, 4, nil, []byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = key.OpenOnPath(3, 4, nil, b); err == nil {
			t.Fatal("ciphertext authenticated on another path")
		}
		if _, err = key.OpenOnPath(2, 4, nil, b); err != nil {
			t.Fatal(err)
		}
	}
}

func BenchmarkProtect1200(b *testing.B) {
	k, _, err := InitialSecrets([]byte("12345678"))
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 1162)
	header := make([]byte, 22)
	b.SetBytes(1200)
	b.ReportAllocs()
	for b.Loop() {
		if _, err = k.Seal(1, header, payload); err != nil {
			b.Fatal(err)
		}
	}
}
