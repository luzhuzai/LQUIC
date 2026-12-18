package transport

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/multipath"
)

func newLifecycleConn(t *testing.T) *Connection {
	t.Helper()
	return newLifecycleConnWithController(t, "")
}

func newLifecycleConnWithController(t *testing.T, name string) *Connection {
	t.Helper()
	c := bareConnectionForCloseTest()
	c.cfg.Role = Client
	c.cfg.MaxDatagramSize = 1250
	c.cfg.CongestionControl = name
	if name != "" {
		cc, err := makeController(c.cfg)
		if err != nil {
			t.Fatal(err)
		}
		cc.SetHandshakeConfirmed()
		c.recovery = cc
	}
	c.cfg.LocalConnID = []byte("localcid")
	c.cfg.PeerConnID = []byte("serverid")
	c.cfg.Multipath = &multipath.Config{MaxPaths: 3}
	c.cfg.TransportParameters.InitialMaxPathID = 2
	c.peerTP.HasInitialMaxPathID = true
	c.peerTP.InitialMaxPathID = 2
	c.handshakeConfirmed, c.started = true, true
	c.cids = newCIDState(c.cfg.LocalConnID, c.cfg.PeerConnID, 4, 4)
	c.paths.active = Path{Local: netip.MustParseAddrPort("192.0.2.2:4545"), Remote: netip.MustParseAddrPort("192.0.2.1:443")}
	if err := c.startMultipathLocked(); err != nil {
		t.Fatal(err)
	}
	c.pending = nil
	return c
}

func lifecyclePath(c *Connection) Path {
	return Path{Local: netip.MustParseAddrPort("192.0.2.2:4546"), Remote: c.paths.active.Remote}
}

func lifecycleCID(id uint64) wire.PathNewConnectionIDFrame {
	return wire.PathNewConnectionIDFrame{PathID: id, ConnectionID: []byte{0x11, byte(id)}, StatelessResetToken: [16]byte{0x7f, byte(id)}}
}

func TestMultipathResetBoundToSocketAndPeer(t *testing.T) {
	c := newLifecycleConn(t)
	r := c.mp.routes[1]
	r.path = lifecyclePath(c)
	f := lifecycleCID(1)
	if err := c.receivePathCIDLocked(r, f); err != nil {
		t.Fatal(err)
	}
	reset := append([]byte{0x40, 1, 2, 3, 4}, f.StatelessResetToken[:]...)
	if c.HandleStatelessResetFrom(reset, r.path) {
		t.Fatal("unused CID accepted a reset")
	}
	r.ids.noteSent(f.ConnectionID, nil)
	if c.HandleStatelessResetFrom(reset, c.paths.active) {
		t.Fatal("alternate token accepted on primary socket")
	}
	other := r.path
	other.Remote = netip.MustParseAddrPort("192.0.2.1:444")
	if c.HandleStatelessResetFrom(reset, other) {
		t.Fatal("alternate token accepted from wrong remote address")
	}
	if err := c.HandleDatagramFrom(reset, r.path, 0); err != nil {
		t.Fatal(err)
	}
	if c.State() != StateDraining || !errors.Is(c.Err(), ErrStatelessReset) {
		t.Fatalf("reset on secondary socket ignored: %v %v", c.State(), c.Err())
	}
}

func TestResetOnMigrationCandidate(t *testing.T) {
	c := newLifecycleConn(t)
	f := peerCID(1, 0)
	if _, _, err := c.cids.receiveNewPeer(f); err != nil {
		t.Fatal(err)
	}
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	path := lifecyclePath(c)
	if err := c.StartPathValidation(path); err != nil {
		t.Fatal(err)
	}
	reset := append([]byte{0x40, 1, 2, 3, 4}, f.StatelessResetToken...)
	if c.HandleStatelessResetFrom(reset, c.paths.active) || !c.HandleStatelessResetFrom(reset, path) {
		t.Fatal("candidate token not scoped to probing socket")
	}
}

func TestMultipathCIDUniqueness(t *testing.T) {
	c := newLifecycleConn(t)
	f := lifecycleCID(1)
	if err := c.receivePathCIDLocked(c.mp.routes[1], f); err != nil {
		t.Fatal(err)
	}
	g := lifecycleCID(2)
	for _, pair := range []struct{ cid, token []byte }{{f.ConnectionID, g.StatelessResetToken[:]}, {g.ConnectionID, f.StatelessResetToken[:]}} {
		if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.NewConnectionIDFrame{Sequence: 1, ConnectionID: pair.cid, StatelessResetToken: pair.token}); err == nil {
			t.Fatal("primary path accepted extra path CID or token")
		}
		if err := c.receivePathCIDLocked(c.mp.routes[2], wire.PathNewConnectionIDFrame{PathID: 2, ConnectionID: pair.cid, StatelessResetToken: [16]byte(pair.token)}); err == nil {
			t.Fatal("reused path CID or token")
		}
	}
	if err := c.cids.setPeerParameters(TransportParameters{HasStatelessResetToken: true, StatelessResetToken: g.StatelessResetToken[:]}); err != nil {
		t.Fatal(err)
	}
	if err := c.receivePathCIDLocked(c.mp.routes[2], g); err == nil {
		t.Fatal("extra path accepted primary token")
	}
	entry := c.mp.routes[1].ids.local[0]
	c.cfg.StatelessResetToken = func([]byte) [16]byte { return [16]byte(entry.token) }
	if err := c.issuePathCIDLocked(c.mp.routes[2]); err == nil {
		t.Fatal("issued duplicate local token")
	}
	c.cfg.StatelessResetToken = nil
	c.cfg.GenerateConnectionID = func() ([]byte, error) { return bytes.Clone(entry.cid), nil }
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	if err := c.issueReplacementCIDLocked(); err == nil {
		t.Fatal("issued duplicate local CID")
	}
}

func TestMultipathPreValidationStatus(t *testing.T) {
	c := newLifecycleConn(t)
	r := c.mp.routes[2]
	if err := c.receivePathCIDLocked(r, lifecycleCID(2)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint64{0, 2} {
		for _, f := range []wire.PathStatusFrame{{PathID: id, Sequence: 1, Backup: true}, {PathID: id, Sequence: 0}, {PathID: id, Sequence: 1}} {
			if err := c.handleMultiFrameLocked(tlsquic.LevelApplication, f); err != nil {
				t.Fatal(err)
			}
		}
	}
	if paths := c.Paths(); paths[0].State != multipath.PathBackup || paths[2].State != multipath.PathPending {
		t.Fatalf("status before validation: %+v", paths)
	}
	if err := c.SetPathBackup(2, true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPathBackup(2, false); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPathBackup(0, true); err != nil {
		t.Fatal(err)
	}
	if !c.pathFrameObsoleteLocked(wire.PathStatusFrame{PathID: 2, Sequence: 0}) || c.pathFrameObsoleteLocked(wire.PathStatusFrame{PathID: 0, Sequence: 0}) || c.pathFrameObsoleteLocked(wire.PathStatusFrame{PathID: 2, Sequence: 1}) {
		t.Fatal("status sequence spaces were not independent")
	}
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	id, err := c.StartAdditionalPath(lifecyclePath(c))
	if err != nil || id != 2 {
		t.Fatalf("did not probe smallest available path with CID: %d %v", id, err)
	}
	for challenge := range r.probe.challenges {
		if err := c.confirmExtraLocked(r, challenge); err != nil {
			t.Fatal(err)
		}
		break
	}
	if paths := c.Paths(); paths[2].State != multipath.PathBackup {
		t.Fatalf("lost backup status on validation: %+v", paths)
	}
	if err := c.handleMultiFrameLocked(tlsquic.LevelApplication, wire.PathStatusFrame{PathID: 2, Sequence: 2}); err != nil {
		t.Fatal(err)
	}
	if c.Paths()[2].State != multipath.PathValidated {
		t.Fatal("newer status change ignored")
	}
}

func TestMultipathAbandonRetiresTokensAndDelaysCIDRelease(t *testing.T) {
	for _, local := range []bool{false, true} {
		c := newLifecycleConn(t)
		r := c.mp.routes[1]
		r.path = lifecyclePath(c)
		r.ready = true
		f := lifecycleCID(1)
		if err := c.receivePathCIDLocked(r, f); err != nil {
			t.Fatal(err)
		}
		r.ids.noteSent(f.ConnectionID, nil)
		cid := r.ids.local[0].cid
		var removedTokens, removedCID int
		c.cfg.OnLocalCID = func(_ []byte, active bool) {
			if !active {
				removedCID++
			}
		}
		c.cfg.OnPeerResetToken = func(_ []byte, active bool) {
			if !active {
				removedTokens++
			}
		}
		c.out = []OutboundDatagram{{Path: r.path}, {Path: c.paths.active}}
		if local {
			c.closeExtraLocked(r, true, 1)
			if !r.releaseAt.IsZero() {
				t.Fatal("premature release before peer response")
			}
		}
		for range 2 {
			if err := c.handleMultiFrameLocked(tlsquic.LevelApplication, wire.PathAbandonFrame{PathID: 1}); err != nil {
				t.Fatal(err)
			}
		}
		if len(c.pending) != 1 || c.pending[0].frame.(wire.PathAbandonFrame).PathID != 1 || len(c.out) != 1 || c.out[0].Path != c.paths.active {
			t.Fatal("incorrect abandon response or stale packet")
		}
		if removedTokens != 1 || removedCID != 0 || c.mp.local[string(cid)] != r || r.releaseAt.IsZero() {
			t.Fatal("incorrect token or delayed routing state")
		}
		reset := append([]byte{0x40, 1, 2, 3, 4}, f.StatelessResetToken[:]...)
		if c.HandleStatelessResetFrom(reset, r.path) {
			t.Fatal("closed path token accepted")
		}
		for _, frame := range []wire.Frame{wire.PathStatusFrame{PathID: 1}, wire.PathNewConnectionIDFrame{PathID: 1}, wire.PathCIDsBlockedFrame{PathID: 1}, wire.PathRetireConnectionIDFrame{PathID: 1}} {
			if !c.pathFrameObsoleteLocked(frame) {
				t.Fatalf("obsolete %T still scheduled", frame)
			}
		}
		if err := c.tickMultipathLocked(r.releaseAt.Add(-time.Nanosecond)); err != nil || removedCID != 0 {
			t.Fatal("released during grace period", err)
		}
		for range 2 {
			if err := c.tickMultipathLocked(r.releaseAt); err != nil {
				t.Fatal(err)
			}
		}
		if removedCID != 1 || c.mp.local[string(cid)] != nil {
			t.Fatal("delayed release failed")
		}
	}
}

func TestMultipathRetireSoleUnusedCID(t *testing.T) {
	c := newLifecycleConn(t)
	r := c.mp.routes[1]
	old := r.ids.local[0].cid
	c.mp.dest = c.cfg.LocalConnID
	if err := c.handleMultiFrameLocked(tlsquic.LevelApplication, wire.PathRetireConnectionIDFrame{PathID: 0}); err == nil {
		t.Fatal("retired containing packet CID")
	}
	for range 2 {
		if err := c.handleMultiFrameLocked(tlsquic.LevelApplication, wire.PathRetireConnectionIDFrame{PathID: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if c.mp.local[string(old)] != nil || r.ids.localCurrent != 1 || len(r.ids.local) != 1 || !c.pathFrameObsoleteLocked(wire.PathNewConnectionIDFrame{PathID: 1, Sequence: 0}) {
		t.Fatal("failed to replace retired CID of an unvalidated path")
	}
}

func TestAutoStatsFollowControlPath(t *testing.T) {
	c := newLifecycleConnWithController(t, "auto")
	r := c.mp.routes[1]
	r.path, r.ready = lifecyclePath(c), true
	if err := c.mp.applyStatus(r.id); err != nil {
		t.Fatal(err)
	}
	// Simulate sustained loss only on the secondary path.
	now, pn := time.Unix(1, 0), uint64(0)
	for i := range 40 {
		first := pn
		for n := r.cc.SendAllowance() / 1250; n > 0; n-- {
			p := recovery.SentPacket{Number: pn, SentAt: now, Bytes: 1250, InFlight: true, AckEliciting: true}
			if err := r.cc.OnPacketSent(recovery.Application, p); err != nil {
				t.Fatal(err)
			}
			pn++
		}
		if i%6 == 0 && pn-first >= 4 {
			first++
		}
		now = now.Add(25 * time.Millisecond)
		rs := []recovery.Range{{Smallest: first, Largest: pn - 1}}
		if _, _, err := r.cc.OnAckReceived(recovery.Application, rs, 0, now); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Microsecond)
	}
	check := func(name string, count uint64) {
		t.Helper()
		s := c.Stats()
		if s.ActiveCongestionControl != name || s.CongestionSwitches != count {
			t.Fatalf("got %s/%d, want %s/%d", s.ActiveCongestionControl, s.CongestionSwitches, name, count)
		}
	}
	check("newreno", 0)
	if err := c.closePrimaryLocked(true, 0); err != nil {
		t.Fatal(err)
	}
	check("bbr", 1)
	r.cc.ResetPath(now)
	check("newreno", 0)
}
