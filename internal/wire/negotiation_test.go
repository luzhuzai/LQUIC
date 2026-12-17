package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestVersionNegotiationRoundTrip(t *testing.T) {
	dcid := []byte{1, 2, 3, 4}
	scid := []byte{5, 6, 7}
	versions := []Version{Version1, Version2}
	packet, err := EncodeVersionNegotiation(dcid, scid, versions)
	if err != nil {
		t.Fatal(err)
	}
	if packet[0]&0x40 == 0 {
		t.Fatal("Version Negotiation fixed bit is not set")
	}
	h, _, err := ParseHeader(packet, 0)
	if err != nil {
		t.Fatal(err)
	}
	if h.Type != PacketVersionNegotiation || !bytes.Equal(h.DestConnID, dcid) || !bytes.Equal(h.SrcConnID, scid) {
		t.Fatalf("unexpected Version Negotiation header: %#v", h)
	}
	if len(h.VersionList) != len(versions) {
		t.Fatalf("got versions %v", h.VersionList)
	}
	for i := range versions {
		if h.VersionList[i] != versions[i] {
			t.Fatalf("got versions %v", h.VersionList)
		}
	}
}

func TestParseUnsupportedVersionHeader(t *testing.T) {
	packet := []byte{0xc0, 0x12, 0x34, 0x56, 0x78, 4, 1, 2, 3, 4, 2, 5, 6}
	h, ok := ParseUnsupportedVersionHeader(packet)
	if !ok {
		t.Fatal("expected unsupported version header")
	}
	if h.Version != Version(0x12345678) || !bytes.Equal(h.DestConnID, []byte{1, 2, 3, 4}) || !bytes.Equal(h.SrcConnID, []byte{5, 6}) {
		t.Fatalf("unexpected parsed header: %#v", h)
	}
	if _, ok := ParseUnsupportedVersionHeader(append([]byte(nil), packet[:11]...)); ok {
		t.Fatal("accepted truncated unsupported version header")
	}
	if _, ok := ParseUnsupportedVersionHeader([]byte{0x40, 0, 0, 0, 0, 0, 0}); ok {
		t.Fatal("accepted short header")
	}
}

func TestRetryIntegrityBothVersions(t *testing.T) {
	odcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	dcid := []byte{0x11, 0x22, 0x33, 0x44}
	scid := []byte{0x55, 0x66, 0x77, 0x88}
	token := []byte("opaque address validation token")
	for _, version := range []Version{Version1, Version2} {
		packet, err := EncodeRetry(version, dcid, scid, token, odcid)
		if err != nil {
			t.Fatalf("version %#x: encode: %v", uint32(version), err)
		}
		h, _, err := ParseHeader(packet, 0)
		if err != nil || h.Type != PacketRetry || h.Version != version || !bytes.Equal(h.Token, token) {
			t.Fatalf("version %#x: parsed %#v, err %v", uint32(version), h, err)
		}
		if err := ValidateRetryIntegrity(packet, odcid); err != nil {
			t.Fatalf("version %#x: validate: %v", uint32(version), err)
		}
		if err := ValidateRetryIntegrity(packet, []byte("wrong odcid")); err == nil {
			t.Fatalf("version %#x: accepted wrong original destination CID", uint32(version))
		}
		bad := append([]byte(nil), packet...)
		bad[len(bad)-1] ^= 1
		if err := ValidateRetryIntegrity(bad, odcid); err == nil {
			t.Fatalf("version %#x: accepted corrupted integrity tag", uint32(version))
		}
	}
}

func TestRetryIntegrityRFC9001Vector(t *testing.T) {
	packet, err := hex.DecodeString("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
	if err != nil {
		t.Fatal(err)
	}
	odcid, _ := hex.DecodeString("8394c8f03e515708")
	if err := ValidateRetryIntegrity(packet, odcid); err != nil {
		t.Fatalf("RFC 9001 Retry vector rejected: %v", err)
	}
}

func TestVersionNegotiationRejectsEmptyOrUnsupportedList(t *testing.T) {
	if _, err := EncodeVersionNegotiation(nil, nil, nil); err == nil {
		t.Fatal("accepted empty version list")
	}
	// Verify the version field is zero for the packet-independent VN format.
	packet, err := EncodeVersionNegotiation(nil, nil, []Version{Version1})
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(packet[1:5]); got != 0 {
		t.Fatalf("got VN version %#x", got)
	}
}
