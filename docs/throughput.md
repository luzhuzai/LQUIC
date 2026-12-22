# Measuring steady UDP capacity

A transfer can finish faster by spending less CPU per packet, by putting
more useful data into each packet, or by sending more packets per second.
Measure all three separately. A sender's interface may account for traffic
that never reaches the other guest.

## Independent path check

Use two otherwise idle Linux hosts with synchronized clocks. Test the
direction used for large downloads. Keep the same routes, MTU and guest
configuration as the application runs. Record interface names, kernel
versions, offloads, socket buffer sizes and the IP version. Run this check
separately from all application trials.

1. Use [iperf 2](https://iperf2.sourceforge.io/iperf-manpage.html) in
   reverse UDP mode on an isolated test network. Start a single-client UDP
   server on the application server host. Pick a port reserved for the test.
2. Choose a common future Unix time in seconds for both sampling processes.
   Run the following command from `experiments/network` on each host,
   using a separate output file per host. Start traffic one second after
   the first sample. In this example the run lasts 65 seconds.

   ```sh
   python3 -B sample_interface.py "$IFACE" --seconds 69 --start "$START" > "$OUT"
   ```

3. For example, use these server and client commands with iperf 2.2.0.
   The server sends the data in this direction. Save both logs, including
   any warning about the actual socket buffer size.

   ```sh
   iperf -s -u -B "$SERVER" -p "$PORT" -1 -t 67 -i 1 -f m -w 2M
   iperf -u -R -B "$CLIENT" -c "$SERVER" -p "$PORT" -b 1750m -l 1472 -t 65 -i 1 -f m -w 2M
   ```

4. Compare a load comfortably below the suspected limit with a higher
   load. Repeat at different unfragmented datagram sizes. Repeat the high
   load with two simultaneous flows at half the requested rate each. Use
   one counter log per host even for simultaneous flows.
5. Copy the counters to the analysis machine. Supply the application
   target in decimal Mbit/s. The example uses 1,602 Mbit/s.

   ```sh
   python3 -B udp_capacity.py --tx server.jsonl --rx client.jsonl \
     --duration 65 --payload 1472 --target-mbps 1602 --streams 1
   ```

The JSONL format is an array of the timestamp, the 16 Linux interface
counters in `/proc/net/dev` order and the host UDP counters from
`/proc/net/snmp`. The analyzer uses samples 10 through duration minus 2,
inclusive, and each host's actual elapsed time. It rejects missing intervals,
large clock skew and counter resets. Inspect both one-second iperf logs
for interruptions or a startup burst that extends into this window.

For unfragmented IPv4 with no options, the example assumes the interface
counts 14 bytes of Ethernet, 20 of IP and 8 of UDP per datagram. Check
`bytes_per_packet` on a quiet link before using this model. Set
`--overhead` to match what the driver counts. Aggregation, tunneling,
unrelated traffic and header offload can invalidate packet accounting.
The estimated UDP payload ceiling at this operating point is
`RX bit rate × payload / (payload + overhead)`. It still includes QUIC
framing, authentication tags, retransmissions and application headers.
It is an optimistic estimate for this workload, not a provider guarantee.
UDP receive buffer errors can be included in input errors. Never sum them.

A common RX byte rate across different packet rates and stream counts,
with TX continuing to rise, suggests a byte-rate constraint between
accounting points. If RX continues to rise while application throughput
stalls, inspect socket drops, CPU, read scheduling and receiver credit.
Always run the original paired benchmark and confidence intervals for
release decisions. Do not normalize the results by this estimate.

## Reducing cost within the available bandwidth

[QUICHE](https://github.com/google/quiche/blob/main/quiche/quic/core/batch_writer/quic_gso_batch_writer.cc)
illustrates packet compatibility checks for segmentation.
[mvfst](https://github.com/facebook/mvfst/blob/main/quic/api/QuicBatchWriter.cpp)
combines segmented writes and batching.
[quic-go](https://github.com/quic-go/quic-go/blob/v0.66.0/send_conn.go)
keeps a fallback for failed segmented sends.

LQUIC groups already eligible datagrams into at most four independently
segmented messages sharing a budget of 64 vectors. A short final packet
closes just its own group. A partial send commits a prefix of complete
messages. Convert this prefix to a datagram count before retrying.
The writer never waits for a fuller batch or grants extra send credit.

On receive, an outstanding application read has first claim on arriving
bytes. Otherwise a client can transfer a nearly full packet buffer to an
ordered stream, swapping in a spare for the next packet. The stream checks
flow control, available buffer credit and exact slice ownership first.
A gap moves retained data to the sparse index. Small fragments and packets
with multiple frames stay on the normal path. The driver processes queued
inputs without setting a sleep timer and still checks deadlines at each
bounded turn. Measure the local page cost independently with

```sh
go test ./internal/streams -run '^$' -bench BenchmarkPacketPages -benchmem -count=5
```

The microbenchmark covers queueing and draining 16 payloads. It excludes
network I/O, packet processing, application work and flow control.

## Probing the gap below a rejected jumbo datagram

A failed 4096-byte probe gives little information about a 1472-byte UDP
payload. A sender can leave 20 bytes unused on every full IPv4 datagram
if it always stops at 1452 bytes after a jumbo failure.

[quic-go](https://github.com/quic-go/quic-go/blob/v0.66.0/mtu_discoverer.go)
keeps track of failed probe sizes.
[Cloudflare quiche](https://github.com/cloudflare/quiche/blob/master/quiche/src/pmtud.rs)
uses an optimistic binary search. LQUIC keeps its initial 1452-byte
probe and its direct jump for bulk transfers. It uses one intermediate
candidate after the larger size fails, guided by the common IPv4
Ethernet payload and by demand for consecutive full STREAM frames.
This avoids a search on an idle connection and preserves a direct path
to jumbo delivery.

The IPv4 address only selects a candidate. The peer's advertised receive
limit, the current path, congestion credit and pacing still apply. An
explicit padded PING must be acknowledged before data can use the larger
size, following [RFC 9000 section 14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14).
A local size error keeps the last confirmed size. A network loss also
applies the existing retry delay. A second failure leaves the 1452-byte
limit in place. Reordered ACKs for the old probe cannot promote it.

## Matching the wire budget to buffer ownership

The send queue publishes two sizes atomically. The conservative payload
chooses the memory pool. The stable route supplies a second limit based
on the actual destination connection ID. A writer subtracts the encoded
stream ID width before applying the pool capacity. This lets a long-lived
connection continue using spare bytes in the same block after stream IDs
grow. The packetizer checks again after migration or a connection ID change.

For a final nonempty STREAM in an unpadded short-header packet, the encoder
can omit the length as permitted by
[RFC 9000 section 19.8](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.8).
Only the last frame earns the saving. If another frame follows, the previous
one needs its full length field again. The retransmission record keeps the
explicit length, so a lost frame can safely precede another frame later.
Empty FIN frames and padded sends retain their usual encoding.

On receive, the stream can now check for data, discard a stale wake and
register a blocked reader while holding the same lock. The HTTP/3 parser
reads exactly the bytes of each frame type and length. A complete request
ending at the decoded headers can close without generating cancellation
feedback. Aborted streams, outstanding body lengths and unread trailing
frames still use the cancellation path.

For diagnostics, compare interface packets per verified cycle and the
ratio of verified bytes to interface bytes. Report both endpoints and
exclude warmup. A smaller packet count can save CPU even when the byte
rate is saturated. It cannot recover more than the wire overhead that
was actually removed.
