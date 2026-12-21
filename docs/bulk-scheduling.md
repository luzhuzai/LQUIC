# Keeping the resend buffer proportional to useful delivery

A sender can allocate fewer objects per second and still use more memory. A
full window keeps both STREAM bytes and their retransmission records alive.
On a short path an increasing RTT can indicate that the sender is holding
several turns of redundant queue depth. A fixed byte cap can also starve a
fast path with a long propagation delay.

## The scheduling decision

The [bulk scheduler](../internal/transport/bulk_window.go) asks whether to
publish another turn of managed STREAM frames. NewReno continues to decide
which packets have transmission credit. Flow control, loss recovery, pacing
and path validation retain their existing checks.

1. Start observing only a confirmed connection with at least 192 KiB still
   in flight. Skip duplicate ACKs. On a loss-free ACK the fall in in-flight
   bytes measures delivered bytes. The observation interval lasts at least
   the larger of 2 ms and the minimum RTT.
2. Require two consecutive intervals whose lowest observed RTT exceeds the
   minimum RTT by more than the larger of 1 ms and half the minimum RTT.
   A single scheduling pause should not constrain the next transfer.
3. Use the higher delivery rate of those intervals. Budget two minimum RTTs
   of delivered bytes, one millisecond of scheduling slack and two 48 KiB
   scheduler turns. Keep a floor of eight turns. These constants are
   heuristics for the current packet and time budgets.
4. At the upper bound, wait until a full turn is available. Wake on feedback,
   without adding a polling timer. A clean interval adds one turn to explore
   newly available bandwidth. A drained flight, long feedback gap, loss,
   PTO or path change clears the estimate.

The threshold applies at turn boundaries. One active turn can overshoot.
A mixed queue bypasses the hold when it includes control frames, a new
short stream or work carrying explicit priorities. ACK-only packets and PTO
probes have independent send paths. Multipath, caller-driven packet loops and
the other congestion controllers do not use this policy.

## Design sources and differences

[Copa](https://www.usenix.org/conference/nsdi18/presentation/arun),
[XQUIC](https://github.com/alibaba/xquic/blob/main/src/congestion_control/xqc_copa.c)
and [mvfst](https://github.com/facebook/mvfst/blob/main/quic/congestion_control/Copa.cpp)
motivated measuring persistent delay. [HyStart++](https://www.rfc-editor.org/rfc/rfc9406.html)
uses confirmation to reduce premature reactions to transient RTT changes.
[QUIC Steps](https://arxiv.org/abs/2505.09222) examines the impact of
pacing choices. [quiche](https://github.com/cloudflare/quiche/blob/master/quiche/src/h3/mod.rs#L1640-L1679)
uses current stream capacity when submitting HTTP/3 DATA.

LQUIC combines a delay test with the cost of retaining retransmission data.
The decision unit is a batch that can actually be serviced by the packet
scheduler. The separate resume threshold lets small ACKs accumulate into
one useful turn. This keeps the policy out of the application, requires no
special knowledge of artifact sizes, and leaves the congestion window intact.

The [quic-go receive tracker](https://github.com/quic-go/quic-go/blob/v0.66.0/internal/ackhandler/received_packet_tracker.go#L47-L65)
also reuses ACK storage. LQUIC borrows the range slice and ECN counters from
the packet number space while holding the connection lock. Only the encoded
bytes and delivery bookkeeping survive transmission. On retry the sender
rebuilds the view using the latest receive history.

## Checking the trade-off

Run `go test -race ./internal/transport -run 'BulkWindow|OutgoingAck'` to
check delay spikes, long paths, refill, loss, feedback and probe progress.
The [application runner](../experiments/canary/README.md) compares throughput
at saturation and latency and machine load at a fixed arrival rate. Keep
the two populations separate. A reduction in saturated RSS alone does not
establish a release result.
