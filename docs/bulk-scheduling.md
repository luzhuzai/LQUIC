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
   newly available bandwidth. A drained flight clears the active limit.
5. After a measured hold, a flight that drains within 20 ms of the last
   observation can leave one hint for a nearby burst. For up to 250 ms,
   a new observation with minimum RTT at most 2 ms can use the old limit
   plus one turn. The first clean interval discards that hint. Extending
   the policy to another burst requires fresh queue measurements and an
   actual hold. Loss, PTO and path changes clear the estimate.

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

## Packet and read boundaries

On a stable, confirmed path a managed sender can use the actual destination
connection ID length and a two-byte STREAM length for ordinary path sizes.
It still reserves the largest packet number and offset. The payload stops at
the current pool size class. For example, with an eight-byte destination ID
and one-byte stream ID, a 1,452-byte limit admits 1,408 bytes in the same
block that previously held 1,397. All stream ID widths must fit their old
classes. The sender checks the path again before transmission and splits
queued data if necessary. Only the last fragment carries FIN. A fast check
can reject a full congestion window before composing the packet. The final
credit check includes the actual encoded size.

[ngtcp2](https://github.com/ngtcp2/ngtcp2/blob/main/lib/ngtcp2_pmtud.c)
and [quiche](https://github.com/cloudflare/quiche/blob/master/quiche/src/pmtud.rs)
illustrate how probe state tracks path capacity. Here the buffer boundary
only affects the use of already available space. It cannot increase the
validated datagram limit.

On Linux, a connected IPv4 socket can receive an ordinary packet straight
into a 1,536-byte pooled prefix. A second vector element holds any overflow.
The process shares one such batch, with the existing generic reader available
under contention. On handoff the reader replaces only the consumed prefixes.
A GRO segment crossing the split is reassembled before delivery. This
combines the batch processing illustrated by
[quic-go](https://github.com/quic-go/quic-go/blob/v0.66.0/internal/udp/conn_oob.go)
with independent lifetimes for the normal packet and its overflow space.

For HTTP/3, a blocked DATA read of at least 4 KiB can offer its destination
as the next contiguous page. [MsQuic's preview API](https://github.com/microsoft/msquic/blob/main/docs/api/StreamProvideReceiveBuffers.md)
allows application-provided receive buffers. LQUIC uses the duration of a
single blocking Go read as the ownership boundary. The offer ends at the
DATA boundary or 65,535 bytes, whichever comes first. A gap moves the
prefix into the ordinary sparse index. If the read fails after bytes arrive,
the stream copies any remaining borrowed prefix back into its own storage
before returning. Receive credit advances on consumption. Once a gap drains,
the next contiguous arrival can use pages again, keeping the empty index
available until the next successful sequential read in case another gap
appears immediately.

For an exact-length asynchronous upload backed by a byte buffer or byte
reader, HEADERS and the DATA prefix can share a write. The upload then
uses the original bytes in 16 KiB chunks, preserving the transport's
write limits and placing FIN after trailers when present. Unknown lengths,
custom readers and Expect requests retain the streaming path.

## Checking the trade-off

Run `go test -race ./internal/transport -run 'BulkWindow|OutgoingAck'` to
check delay spikes, long paths, refill, loss, feedback and probe progress.
The [application runner](../experiments/canary/README.md) compares throughput
at saturation and latency and machine load at a fixed arrival rate. Keep
the two populations separate. A reduction in saturated RSS alone does not
establish a release result.

Exercise both common and exceptional buffer lifetimes with
`go test -race ./internal/udpio ./internal/streams ./internal/transport ./http3`.
Run `go test -run '^$' -bench BenchmarkReceiveAfterReordering -benchmem ./internal/streams`
to isolate the cost of occasional and persistent reordering. This benchmark
does not measure end-to-end download time.
