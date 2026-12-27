package recovery

import (
	"slices"
	"testing"
)

func TestSingleFrameIsStoredInPacket(t *testing.T) {
	owner := new(int)
	packet := SentPacket{Frames: OneFrame(owner)}
	copied := packet
	if packet.Frames.Single() != owner || &packet.Frames.Values()[0] == &copied.Frames.Values()[0] {
		t.Fatal("the single frame must not require an external list")
	}
	packet.Frames.rewrite(func(any) any { return nil })
	if !packet.Frames.Empty() || copied.Frames.Single() != owner {
		t.Fatal("rewriting a packet changed a copied record")
	}
}

func TestFrameSetRewrite(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15} {
		// Hints include non-retransmittable trailing frames. Verify that they
		// never appear in the list.
		for _, extra := range []int{0, 3} {
			var set FrameSet
			var packed []any
			var want []any
			for i := range n {
				if i == 0 {
					set = OneFrame(i)
				} else {
					if i == 1 {
						packed = set.Expand(n + extra)
					}
					packed[0] = i
					packed = packed[1:]
				}
				want = append(want, i)
			}
			check := func() {
				t.Helper()
				if !slices.Equal(set.Values(), want) || set.Empty() != (len(want) == 0) {
					t.Fatalf("n=%d extra=%d: %v, want %v", n, extra, set.Values(), want)
				}
				if len(want) == 1 {
					if set.Single() != want[0] {
						t.Fatal("did not return to inline storage")
					}
				} else if set.Single() != nil {
					t.Fatal("empty or packed packet exposed as a singleton")
				}
			}
			check()
			for len(want) > 0 {
				// Keep the terminal obligation, replacing each survivor as a
				// reliable reset can do when rewriting a payload prefix.
				drop := want[0]
				set.rewrite(func(v any) any {
					if v == drop {
						return nil
					}
					return v.(int) + 1
				})
				want = want[1:]
				for i := range want {
					want[i] = want[i].(int) + 1
				}
				check()
			}
		}
	}
}
