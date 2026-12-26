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

## Limiting work in a single turn

The [packet composer](../internal/transport/compose.go) applies a second
limit inside each turn. A confirmed 4096-byte path used to reach its 24 KiB
budget after about six full datagrams. When more than six frames are queued
and the existing bulk detector finds adjacent large frames on the same
stream, the scheduler can now spend 48 KiB in one turn. The 16-packet cap
and 150 microsecond time check still apply. The scheduler checks these
limits between packets, so one final packet can cross the byte threshold.
It never waits to assemble a batch. Other path sizes retain their budgets.

The scheduling turn and the UDP batch are separate decisions.
[QUIC Steps](https://arxiv.org/abs/2505.09222) examines the effect of
timers and operating system scheduling on pacing.
[Cloudflare's UDP experiments](https://blog.cloudflare.com/accelerating-udp-packet-transmission-for-quic/)
describe the syscall savings of batching. Here the aim is to drain more
already eligible STREAM bytes per wakeup. Every datagram still passes the
existing congestion and pacing checks. A shorter pending queue may increase
in-flight bytes. Compare total RSS, queue depth, flight size and latency
together, including on paths with loss and competing streams.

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

The 1,536-byte class is shared by socket reads, queued output, sequential
receive pages and full STREAM payloads. Each block has one live owner.
A copy overwrites the prefix and clears the tail. For a large packet of known
size, the builder clears only the spare tail and fills the entire prefix
before publication. Small packets still get a full aligned clear.
A released receive page can therefore serve another
queue without exposing its previous contents. This is separate from
the 4 KiB pool and the smaller size classes.

For HTTP/3, a blocked DATA read of at least 1,536 bytes can offer its destination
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
passes the original bytes to the stream. The transport already admits
bounded groups of packets and releases the lock between groups. A second
16 KiB boundary can force a partial packet and another admission. FIN
still follows the last byte or trailer. Custom readers retain the bounded
streaming buffer and can be interrupted by STOP_SENDING.

## Where a buffer stops being live

[MsQuic](https://microsoft.github.io/msquic/msquicdocs/docs/Streams.html)
describes the ownership trade-off between copying application data and
waiting for acknowledgement.
[quic-go](https://github.com/quic-go/quic-go/blob/v0.66.0/internal/wire/stream_frame.go)
reuses STREAM storage. We distinguish three points of release.

* The UDP writer owns a vector until the last write, including partial
  retries. A bulk turn can produce 32 packets. Starting with a 16-entry
  vector used to discard that allocation when appending packet 17. The
  composer can now borrow a full turn up front. After writing, the writer
  clears the whole vector and returns it without taking the connection
  lock. A small per-connection spare remains available for sparse traffic.
  The [Go pool contract](https://pkg.go.dev/sync#Pool) allows eviction.
  Correctness never depends on the next borrower getting the same array.
* The separately owned STREAM bytes must remain available to recovery
  after the UDP write. Neither the ACK rule nor the congestion window
  changes. This is important when comparing allocation rate, live heap
  and process RSS. Each measures a different cost.
* A finished HTTP/3 body drops its callback so retaining a closed response
  does not retain the uploader through that reference. The exchange uses
  existing connection shutdown signal for ordinary GETs and known
  in-memory uploads. A request can register a cancellation callback and
  allocate a child context when blocked on admission. This saves a
  watcher goroutine on the common path. Blocking request readers still
  need a dedicated watcher to close them on STOP_SENDING. The connection
  stays in use until both directions finish.

[quiche's octet reader](https://github.com/cloudflare/quiche/blob/master/octets/src/lib.rs#L194-L218)
can determine the encoded integer width from the leading byte. For a
stream, we inspect the first available sequential byte while holding the
same lock that consumes it. The read stops at the integer boundary even
when DATA follows in the same buffer. Sparse, fragmented and truncated
input still goes through the ordinary delivery and EOF checks.

As in [Go's HTTP header tables](https://github.com/golang/go/blob/master/src/net/http/internal/httpcommon/headermap.go),
only a fixed set of common field names has precomputed spellings. LQUIC
limits this set to ordinary fields valid in both directions. Header values
are checked on every request. A bit tracks presence separately from
content for each permitted pseudo-field, including an empty value.

## Reclaiming ACK records

The [picoquic description of memory copies](https://www.privateoctopus.com/picoquic/managing-memory-copies.html)
illustrates why a UDP write can finish while retransmission state is still
live. LQUIC walks validated ACK ranges from the oldest packet number to
the newest. It copies newly acknowledged runs to scratch and compacts
holes into slots already examined. After the scan it moves the holes
next to the untouched suffix and clears the vacated entries. Live packet
records keep their order, including when an ACK contains multiple gaps.

Scratch grows in whole runs. Up to 128 records, growth stays within the
reuse limit even when the allocator would round a slice append past it.
Larger acknowledgements are processed in full without retaining the oversized
array. A sparse ACK on a large flight reserves space for the packets it
confirms, with a small initial allowance. Run
`go test -run Acknowledged -bench AcknowledgeFlight -benchmem ./internal/recovery`
to compare sparse and cumulative acknowledgements.

## Return credit without copying an ACK batch

The [quic-go sent packet history](https://github.com/quic-go/quic-go/blob/v0.66.0/internal/ackhandler/sent_packet_history.go)
tracks outstanding packets in order. LQUIC exploits two separate kinds of
contiguity. When an ACK retires the front of the history, the connection
borrows those slots until it finishes processing the ACK. It clears all
references before another send can reuse the slots. Sparse ACKs use
separate storage with a bounded cache.

After per-packet congestion and loss accounting, consecutive single-frame
packets covering adjacent bytes of one stream can report delivery under
one stream lock. Each payload returns to its own pool as soon as its
offset, length and FIN have been read. A gap, stream change, FIN or
control frame ends the run. Acknowledging two packet numbers together
alone says nothing about the bytes between their stream offsets.

Receive credit has a different lifetime. Each stream keeps its highest
received offset, consumed offset and explicit limit together. Repeated
access to a single stream promotes that state out of the map. Connected
UDP receives allow the kernel to overwrite a recycled buffer before
clearing its unused tail. Any following GRO segment must first be saved.
HTTP/3 handlers share the connection's immutable address snapshot and get
their own address object on first access.

Run the following commands to check the boundaries and measure local costs.

```sh
go test -race ./internal/recovery ./internal/transport ./internal/flowcontrol ./internal/udpio ./http3
go test -run '^$' -bench 'ColdFlight|AckDelivery|ConnectedHandoff' -benchmem ./internal/recovery ./internal/transport ./internal/udpio
```

The [Go GC guide](https://go.dev/doc/gc-guide) explains how the live heap
and allocation rate affect collection frequency. Record cumulative allocations,
retained capacity and process RSS separately. For application comparisons,
use the same fixtures, latency recorder, warm-up and observation window on
both sides. Keep startup effects in the reported peak.

## Checking the trade-off

Run `go test -run '^$' -bench 'BenchmarkStreamReadShape|BenchmarkServerHeaders' -benchmem ./internal/transport ./http3`
for header processing and payload-only controls. Exercise vector ownership
with `go test -race ./internal/transport -run 'BulkBatchOwnership|UDPSender'`.
Use application measurements for end-to-end conclusions. The [IFIP
comparison of QUIC implementations](https://publikationen.bibliothek.kit.edu/1000190592)
discusses how the benchmark workload affects implementation comparisons.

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

## Serving a resident, immutable resource

A cache that already holds the entire response can let the retransmission
queue reference a snapshot. Create it **once** when populating the cache.
Open a fresh cursor for each response. For example, the following handler
serves the same byte representation to every request.

```go
func cachedHandler(src []byte) http.Handler {
    body := http3.NewStaticBody(src)
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Length", strconv.FormatInt(body.Size(), 10))
        cursor := body.Open()
        defer cursor.Close()
        if _, err := io.Copy(w, cursor); err != nil {
            return // The response may already have started.
        }
    })
}
```

The constructor copies its input. Subsequent full-body copies to LQUIC's
HTTP/3 writer can reference the snapshot for managed bulk writes. The
queue caps each slice at its length, tracks delivery separately for each
stream and retains the snapshot until the last reference disappears.
Writing through a wrapper can fall back to ordinary streaming. Normal
`Write` calls still allow the caller to reuse its input immediately.

This trade-off is useful for frequently served objects that stay in
memory across requests. A single unacknowledged fragment can pin the
entire object after cache eviction. Use a streaming source for one-off
responses and for caches with frequent replacement. Compare both warm-up
and steady-state peaks when investigating cache memory.

A client closing with pending datagrams lets the last packet reader or
driver release the abandoned receive queue. Closing from the driver itself
does not require joining that goroutine. Test shutdown during a path change
with `go test -race ./client ./internal/udpio`.

For an application that already guarantees immutability, the optional
`http3.ImmutableWriter` interface lets the handler pass the existing
slice directly. All aliases must stay read-only for the lifetime of the
data. Never pass a pooled buffer or overwrite the slice after the call.
Check the type assertion on the writer supplied to the handler. If it
fails, use its normal `Write` method so middleware can still transform
the response. The registry benchmark exercises this integration on a
resident blob. Storage lookup, cursor position and digest checks apply
to both transports.

[Quinn](https://github.com/quinn-rs/quinn/blob/main/quinn-proto/src/connection/send_buffer.rs)
keeps reference-counted byte ranges for retransmission. In Go, a slice
keeps its backing array live even when its capacity is restricted. A
caller that cannot guarantee immutability should take a snapshot once
or keep using `Write`.

## Returning spare storage

[TCMalloc](https://github.com/google/tcmalloc/blob/master/docs/design.md)
transfers objects between caches in batches.
[jemalloc](https://jemalloc.net/jemalloc.3.html) ages unused pages.
Here the unit of reuse is a packet block. Each class keeps local batches
of up to 32 blocks in a Go pool. Batches of 16 can move to a shared cache
with a 2 MiB limit per class. That limit excludes active buffers and
local batches. It does not bound total process memory.

While a shared cache holds spare blocks, it tracks the lowest free count
over 500 ms. On a busy path it retains one refill beyond the observed
demand and drops older surplus references. If nothing borrowed a block
during an entire interval and no new blocks arrived, the cache drops
all references and stops the timer. There is no periodic per-connection
work. Returning storage to the Go heap makes it eligible for reclamation.
The runtime and operating system determine when RSS falls.

When a connection permanently stops sending application data, outstanding
STREAM records no longer serve recovery. The connection drops those
references on every path, including pending submissions and early data
kept for replay. Other owners may still reference the same storage. This
step leaves the final congestion counters, RTT and close response intact.
Holding a closed connection for its statistics therefore does not pin a
cached resource through the packet history.

## File reads and retransmission storage

An HTTP/3 handler can stream an ordinary file using `http.ServeContent`
or `io.CopyN`. When the destination's `ReadFrom` is selected, the reader
fills an exclusive 32 KiB chunk with five bytes of headroom for a DATA
header. For reads filling at least half the available payload, a managed
writer can publish the initialized range directly. Short reads use the
copying path to avoid keeping a whole chunk alive for a small fragment.
A known final kilobyte can use the small response pool. The regular
`Write` contract and the public stream API are unchanged.

[Netty's retained slices](https://netty.io/wiki/reference-counted-objects.html)
and [Quinn's send buffer](https://github.com/quinn-rs/quinn/blob/main/quinn-proto/src/connection/send_buffer.rs)
illustrate two costs of sharing storage. Views need independent lifetimes,
and one outstanding byte can keep a larger allocation alive. Each LQUIC
admission registers all new views in one operation under the stream lock.
The producer holds a reference across partial admissions. A loss moves
the same reference to the repair queue. A probe copies its own data.
An MTU split detaches before releasing the original. ACK, reset and
obsolete-frame removal each consume their own references. Abandoned
connections can leave storage to the garbage collector. Before another
reader sees the storage, the entire chunk is cleared.

This removes a body copy at the application and stream boundary. Packet
assembly, protection, short reads and joining a partially occupied tail can
still copy bytes. The extra owner pointer also enlarges ordinary STREAM
descriptors. Measure both throughput and memory on mixed traffic.

### When to pull another chunk

[picoquic](https://www.privateoctopus.com/picoquic/managing-memory-copies.html)
defers requesting bytes until transmission needs them.
[Cloudflare](https://blog.cloudflare.com/http-2-prioritization-with-nginx/)
describes the effect of limiting queued output on scheduling. LQUIC gives
the first read immediate access. For a limited reader with more than a
kilobyte left, it can delay the next read after releasing the producer
reference. No source read or spare chunk is held by the waiting loop.

On confirmed, managed NewReno paths with a minimum RTT up to 2 ms, the
threshold is the greater of eight scheduler turns and the most recent
delivery estimate from the bulk scheduler. This compares bytes in flight
with delivered bytes over two minimum RTTs plus one millisecond. It is a
read-ahead heuristic. It does not measure heap ownership, enforce a hard
memory cap or change congestion credit. Explicit stream priorities,
multipath and path validation bypass it. One 2 ms allowance covers every
notification during a wait. A write deadline or a stop can end it sooner.

Run `go test -run '^$' -bench BenchmarkBodyQueue -benchmem ./internal/streams`
to isolate admission and release. That test omits the socket, recovery and
the OS file system. Measure the application separately before drawing a
conclusion about CPU, RSS or latency.
