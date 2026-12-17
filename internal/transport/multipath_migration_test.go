package transport

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/multipath"
)

func newMigratableRoute(t *testing.T) (*Connection, *mpRoute) {
	t.Helper()
	c := newLifecycleConn(t)
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	c.addressValidated = true
	r := c.mp.routes[1]
	r.ready = true
	r.path = lifecyclePath(c)
	r.pn.next = 9
	if err := c.mp.scheduler.Validate(1); err != nil {
		t.Fatal(err)
	}
	for i := uint64(0); i <= 1; i++ {
		f := lifecycleCID(1)
		f.Sequence = i
		f.ConnectionID[0] += byte(i)
		f.StatelessResetToken[0] += byte(i)
		if err := c.receivePathCIDLocked(r, f); err != nil {
			t.Fatal(err)
		}
	}
	r.ids.noteSent(r.ids.peer[0].cid, nil)
	return c, r
}

func extraChallenge(t *testing.T, r *mpRoute) [8]byte {
	t.Helper()
	for data := range r.probe.challenges {
		return data
	}
	t.Fatal("validation challenge missing")
	return [8]byte{}
}

func TestMultipathMigrationTimeoutAndCancellation(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		c, r := newMigratableRoute(t)
		original := r.path
		next := Path{Local: netip.MustParseAddrPort("192.0.2.3:4547"), Remote: original.Remote}
		if err := c.StartAdditionalPathMigration(1, next); err != nil {
			t.Fatal(err)
		}
		if !c.PathPending(next) || r.path != original || !r.ready {
			t.Fatal("probe displaced active route")
		}
		if cancel {
			if !c.AbandonPath(next) {
				t.Fatal("cancellation failed")
			}
		} else if err := c.probeExtraLocked(r, r.probe.expires); err != nil {
			t.Fatal(err)
		}
		if c.PathPending(next) || r.path != original || !r.ready || r.closed || !r.ids.peer[1].retired || r.ids.peer[0].retired {
			t.Fatal("migration failure abandoned the active route or retained the probe token")
		}
		if err := c.sendExtraLocked(r, wire.PingFrame{}, false, true); err != nil {
			t.Fatal(err)
		}
		if c.out[len(c.out)-1].Path != original || r.pn.next != 11 {
			t.Fatal("lost original address or packet number space")
		}
	}
}

func TestMultipathMigrationCrossPathResponse(t *testing.T) {
	c, r := newMigratableRoute(t)
	original := r.path
	next := Path{Local: netip.MustParseAddrPort("192.0.2.3:4547"), Remote: original.Remote}
	if err := c.StartAdditionalPathMigration(1, next); err != nil {
		t.Fatal(err)
	}
	data := extraChallenge(t, r)
	fake := data
	fake[0] ^= 1
	// PATH_RESPONSE returns on path zero. Only the challenge token
	// identifies which migration it is allowed to confirm.
	c.mp.incoming = nil
	for _, token := range [][8]byte{fake, data} {
		if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.PathResponseFrame{Data: token}); err != nil {
			t.Fatal(err)
		}
		if token == fake && r.path != original {
			t.Fatal("invalid echo promoted candidate")
		}
	}
	if r.path != next || c.AbandonPath(next) || r.ids.peerCurrent != 1 || !r.ids.peer[0].retired || r.pn.next != 11 {
		t.Fatalf("wrong path after cross-path validation %+v", r.path)
	}
	if r.cc.RTT.Latest != 0 || c.Paths()[1].State != multipath.PathValidated {
		t.Fatal("changed scheduler state or carried RTT over address change")
	}
}

func TestMultipathNATRebindingSelectionAndBudget(t *testing.T) {
	c, r := newMigratableRoute(t)
	c.cfg.Role = Server
	original := r.path
	next := Path{Local: original.Local, Remote: netip.MustParseAddrPort("192.0.2.1:8443")}
	in := func(path Path, pn uint64, frame wire.Frame) {
		t.Helper()
		if !c.acceptsExtraTupleLocked(r, path) {
			t.Fatal("unexpected tuple rejection")
		}
		c.paths.incoming, c.paths.datagramSize, c.mp.incoming = path, 80, r
		if err := c.observeExtraLocked(r, pn, []wire.Frame{frame}); err != nil {
			t.Fatal(err)
		}
	}
	in(original, 10, wire.PingFrame{})
	in(next, 9, wire.PingFrame{})
	if r.probe != nil {
		t.Fatal("late packet initiated migration")
	}
	in(next, 11, wire.PathChallengeFrame{})
	if err := c.respondExtraLocked(r, [8]byte{7}); err != nil {
		t.Fatal(err)
	}
	if err := c.probeExtraLocked(r, time.Now()); err != nil {
		t.Fatal(err)
	}
	if r.probe == nil || r.probe.sent > 240 || r.probe.selected || len(c.out) != 2 || r.path != original {
		t.Fatal("ignored anti-amplification or prematurely migrated")
	}
	for _, p := range c.out {
		h, _, err := wire.ParseHeader(p.Data, len(r.ids.peer[1].cid))
		if err != nil || !bytes.Equal(h.DestConnID, r.ids.peer[1].cid) || p.Path != next {
			t.Fatalf("wrong address or CID in probe/response: %v %x %v", p.Path, h.DestConnID, err)
		}
	}
	// Unpadded challenge validates the address but a second, padded
	// challenge is required to validate the MTU before promotion.
	if err := c.confirmExtraLocked(r, extraChallenge(t, r)); err != nil {
		t.Fatal(err)
	}
	if err := c.probeExtraLocked(r, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(c.out[len(c.out)-1].Data) != 1200 {
		t.Fatal("missing MTU probe")
	}
	if err := c.confirmExtraLocked(r, extraChallenge(t, r)); err != nil {
		t.Fatal(err)
	}
	if r.path != original || r.probe == nil || !r.probe.fullSize {
		t.Fatal("probe-only traffic changed selected tuple")
	}
	in(next, 12, wire.PingFrame{})
	if err := c.probeExtraLocked(r, time.Now()); err != nil {
		t.Fatal(err)
	}
	if r.path != next || r.probe != nil || r.ids.peerCurrent != 1 || !r.ids.peer[0].retired {
		t.Fatal("newest non-probing packet failed to activate validated tuple")
	}
	in(original, 11, wire.PingFrame{})
	if r.path != next || r.probe != nil {
		t.Fatal("late packet reversed migration")
	}
}

func TestMultipathMigrationRequestsSpareOnce(t *testing.T) {
	c, r := newMigratableRoute(t)
	v := r.ids.peer[1]
	delete(r.ids.peer, 1)
	delete(r.ids.peerByCID, string(v.cid))
	delete(r.ids.peerTokens, string(v.token))
	path := Path{Local: netip.MustParseAddrPort("192.0.2.3:4547"), Remote: r.path.Remote}
	for range 3 {
		if err := c.StartAdditionalPathMigration(1, path); err != ErrNoSpareCID {
			t.Fatal(err)
		}
	}
	f := wire.PathCIDsBlockedFrame{PathID: 1, NextSequence: 1}
	if len(c.pending) != 1 || c.pending[0].frame != f || c.pathFrameObsoleteLocked(f) {
		t.Fatal("failed to signal shortage exactly once")
	}
	if err := c.receivePathCIDLocked(r, wire.PathNewConnectionIDFrame{PathID: 1, Sequence: 1, ConnectionID: v.cid, StatelessResetToken: [16]byte(v.token)}); err != nil {
		t.Fatal(err)
	}
	if !c.pathFrameObsoleteLocked(f) {
		t.Fatal("continued requesting after obtaining spare")
	}
	for _, bad := range []wire.Frame{
		wire.PathCIDsBlockedFrame{PathID: 1, NextSequence: r.ids.nextLocal + 1},
		wire.PathCIDsBlockedFrame{PathID: 0, NextSequence: c.cids.nextLocal + 1},
		wire.PathsBlockedFrame{Maximum: c.cfg.TransportParameters.InitialMaxPathID + 1},
	} {
		if err := c.handleMultiFrameLocked(tlsquic.LevelApplication, bad); err == nil {
			t.Fatalf("invalid blocked frame accepted: %+v", bad)
		}
	}
}
