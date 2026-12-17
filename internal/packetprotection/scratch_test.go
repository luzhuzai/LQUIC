package packetprotection

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
)

func TestConcurrentPacketBuffers(t *testing.T) {
	for _, suite := range []Suite{TLSAES128GCM_SHA256, TLSAES256GCM_SHA384, TLSChaCha20Poly1305SHA256} {
		hash, _, _ := suiteParameters(suite)
		k, err := KeysFromTrafficSecret(make([]byte, hash().Size()), suite)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for path := range uint32(12) {
			wg.Go(func() {
				for pn := range uint64(96) {
					var nonce [12]byte
					binary.BigEndian.PutUint32(nonce[:], path)
					binary.BigEndian.PutUint64(nonce[4:], pn)
					for j, b := range k.iv {
						nonce[j] ^= b
					}
					var buf [128]byte
					header := []byte{0x40, byte(pn)}
					payload := bytes.Repeat([]byte{byte(path)}, 48)
					want := k.aead.Seal(nil, nonce[:], payload, header)
					pkt, err := k.SealOnPathInto(append(buf[:0], header...), path, pn, header, payload)
					if err != nil || !bytes.Equal(pkt[2:], want) {
						t.Errorf("seal suite %d path %d packet %d: %v", suite, path, pn, err)
						return
					}
					if err = k.ProtectHeader(pkt, 1, false); err != nil {
						t.Error(err)
						return
					}
					if _, n, e := k.UnprotectHeader(pkt, 1, false); e != nil || n != pn || !bytes.Equal(header, pkt[:2]) {
						t.Errorf("header on path %d packet %d: %d, %v", path, pn, n, e)
						return
					}
					if _, e := k.OpenOnPathInto(nil, path+1, pn, header, pkt[2:]); e == nil {
						t.Error("accepted a packet on the wrong path")
						return
					}
					got, err := k.OpenOnPathInto(pkt[2:2], path, pn, header, pkt[2:])
					if err != nil || !bytes.Equal(got, payload) {
						t.Errorf("open on path %d packet %d: %v", path, pn, err)
						return
					}
				}
			})
		}
		wg.Wait()
	}
}

func BenchmarkPacketBuffers(b *testing.B) {
	k, _, err := InitialSecrets([]byte("12345678"))
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 1200)
	header := []byte{0x40, 0}
	buf := make([]byte, 0, 1240)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		n := uint64(i)
		pkt, err := k.SealOnPathInto(append(buf[:0], header...), 2, n, header, payload)
		if err != nil {
			b.Fatal(err)
		}
		if err = k.ProtectHeader(pkt, 1, false); err != nil {
			b.Fatal(err)
		}
		if _, _, err = k.UnprotectHeader(pkt, 1, false); err != nil {
			b.Fatal(err)
		}
		if _, err = k.OpenOnPathInto(pkt[2:2], 2, n, header, pkt[2:]); err != nil {
			b.Fatal(err)
		}
	}
}
