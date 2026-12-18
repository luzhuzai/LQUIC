package lquic_test

import (
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/multipath"
	"github.com/luzhuzai/LQUIC/server"
)

func TestQUICConfigValidation(t *testing.T) {
	const v1, v2 = lquic.QUICVersion1, lquic.QUICVersion2
	const overflow = 1 << 62
	for _, tc := range []struct {
		field string
		q     lquic.QUICConfig
	}{
		{"QUICVersion", lquic.QUICConfig{QUICVersion: 123}},
		{"Versions", lquic.QUICConfig{Versions: []uint32{v1, 123}}},
		{"Versions", lquic.QUICConfig{Versions: []uint32{v1, v1}}},
		{"QUICVersion", lquic.QUICConfig{QUICVersion: v2, Versions: []uint32{v1}}},
		{"CongestionControl", lquic.QUICConfig{CongestionControl: "newrenoo"}},
		{"MaxDatagramSize", lquic.QUICConfig{MaxDatagramSize: -1}},
		{"MaxDatagramSize", lquic.QUICConfig{MaxDatagramSize: 1199}},
		{"MaxDatagramSize", lquic.QUICConfig{MaxDatagramSize: 65528}},
		{"MaxIdleTimeout", lquic.QUICConfig{MaxIdleTimeout: -time.Second}},
		{"MaxIdleTimeout", lquic.QUICConfig{MaxIdleTimeout: time.Microsecond}},
		{"Multipath", lquic.QUICConfig{Multipath: &multipath.Config{MaxPaths: 1}}},
		{"Multipath", lquic.QUICConfig{Multipath: &multipath.Config{Policy: 99}}},
		{"ActiveConnectionIDLimit", lquic.QUICConfig{ActiveConnectionIDLimit: 1}},
		{"ActiveConnectionIDLimit", lquic.QUICConfig{ActiveConnectionIDLimit: overflow}},
		{"MaxDatagramFrameSize", lquic.QUICConfig{EnableDatagrams: true, MaxDatagramFrameSize: overflow}},
		{"InitialMaxStreamsBidi", lquic.QUICConfig{InitialMaxStreamsBidi: 1<<60 + 1}},
		{"InitialMaxStreamsUni", lquic.QUICConfig{InitialMaxStreamsUni: 1<<60 + 1}},
		{"InitialMaxData", lquic.QUICConfig{InitialMaxData: overflow}},
		{"InitialMaxStreamDataUni", lquic.QUICConfig{InitialMaxStreamDataUni: overflow}},
		{"InitialMaxStreamDataBidiLocal", lquic.QUICConfig{InitialMaxStreamDataBidiLocal: overflow}},
		{"InitialMaxStreamDataBidiRemote", lquic.QUICConfig{InitialMaxStreamDataBidiRemote: overflow}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if !errors.Is(err, lquic.ErrInvalidConfig) || !strings.Contains(err.Error(), tc.field) {
					t.Fatalf("expected configuration error naming %s, got %v", tc.field, err)
				}
			}
			check(tc.q.Validate())
			_, err := client.New(client.Config{RemoteAddr: "127.0.0.1:443", TLSConfig: &tls.Config{}, QUICConfig: &tc.q})
			check(err)
			_, err = server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{}, QUICConfig: &tc.q})
			check(err)
		})
	}
}

func TestQUICConfigValidBoundaries(t *testing.T) {
	for _, q := range []*lquic.QUICConfig{
		nil, {}, {MaxDatagramSize: 1200}, {MaxDatagramSize: 65527},
		{CongestionControl: "auto"},
		{InitialMaxStreamsBidi: 1 << 60, InitialMaxStreamsUni: 1 << 60, InitialMaxData: 1<<62 - 1},
		{MaxBufferedBytes: 16, MaxStreamBufferedBytes: 8, InitialMaxData: 1024},
		{UDPReadBuffer: -1, UDPWriteBuffer: -1, CongestionControl: "bbrv2", MaxIdleTimeout: time.Millisecond},
		{Multipath: &multipath.Config{}}, {Multipath: &multipath.Config{MaxPaths: 65, Policy: multipath.MinRTT}},
	} {
		if err := q.Validate(); err != nil {
			t.Fatalf("rejected valid config %+v: %v", q, err)
		}
	}
	q := &lquic.QUICConfig{Versions: []uint32{lquic.QUICVersion2}}
	_, _, from, to := newNativePair(t, q, q)
	if from.Version() != lquic.QUICVersion2 || to.Version() != lquic.QUICVersion2 || q.QUICVersion != 0 {
		t.Fatal("explicit version list must select v2 without mutating caller config")
	}
}

func TestEndpointTLSVersionValidation(t *testing.T) {
	cfg := &tls.Config{MaxVersion: tls.VersionTLS12}
	_, clientErr := client.New(client.Config{RemoteAddr: "127.0.0.1:443", TLSConfig: cfg})
	_, serverErr := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: cfg})
	if !errors.Is(clientErr, lquic.ErrInvalidConfig) || !errors.Is(serverErr, lquic.ErrInvalidConfig) {
		t.Fatalf("expected invalid TLS version, got client %v, server %v", clientErr, serverErr)
	}
}

func TestHTTP3RejectsInvalidQUICConfigBeforeNetworkIO(t *testing.T) {
	q := &lquic.QUICConfig{CongestionControl: "newrenoo"}
	srv := http3.NewServer(nil, nil, q)
	if err := srv.ListenAndServe("invalid-address"); !errors.Is(err, lquic.ErrInvalidConfig) {
		t.Fatalf("server error = %v", err)
	}
	tr := http3.NewTransport(nil, q)
	defer tr.Close()
	c := &http.Client{Transport: tr, Timeout: time.Second}
	if _, err := c.Get("https://127.0.0.1:1/"); !errors.Is(err, lquic.ErrInvalidConfig) {
		t.Fatalf("client error = %v", err)
	}
}
