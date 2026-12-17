# Media over QUIC on LQUIC

The package targets [draft-ietf-moq-transport-22](https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport-22). It runs over the native HTTP/3 WebTransport implementation. Use the `moqt-22` WebTransport subprotocol and raw WebTransport datagrams.

## Start an endpoint

Enable `EnableDatagrams` and `EnableReliableStreamReset` in the server's `lquic.QUICConfig`. A client offers `WT-Available-Protocols: "moqt-22"` on its CONNECT request, sets `http3.Transport.RequireWebTransportProtocol`, and calls `DialWebTransport`. In the HTTP handler, authorize the request, check its offered protocols, select `WT-Protocol: "moqt-22"`, and write a successful response. Obtain the server session using `webtransport.SessionFromContext(r.Context())`. Keep the handler running while serving that session.

Use one broker for the sessions that may exchange tracks. The following helper takes a session accepted by the handler.

```go
func serve(ctx context.Context, session *webtransport.Session, broker *moqt.Broker) error {
    peer, err := moqt.NewWebTransportAdapter(session, moqt.ServerEndpoint, nil)
    if err != nil {
        return err
    }
    if err := peer.Start(ctx); err != nil {
        return err
    }
    return broker.ServeRelay(ctx, peer)
}
```

On each client session, construct an adapter with `moqt.ClientEndpoint`, call `Start(ctx)` and wait for `WaitReady(ctx)`. Both peers must send SETUP. Closing the WebTransport session ends its receive loops. Cancelling the relay's context closes that session.

## Publish, subscribe and fetch

* Open a publication with `OpenRequest(ctx, moqt.MsgPublish, fields)`. Set `Namespace`, `TrackName`, `TrackAlias` and `HasTrackAlias`. Check for `MsgRequestOK` before sending objects. Use `SendObjectDatagram` for disposable objects and `SendSubgroup` for a sequence on a reliable unidirectional stream. Set the first ID delta to the absolute object ID, then send each subsequent ID minus the previous ID minus one. Call `FinishPublish(streamCount)` after closing the data streams. Exclude datagrams from the count.
* Open a live subscription with `OpenRequest(ctx, moqt.MsgSubscribe, fields)` and check for `MsgSubscribeOK`. Match incoming objects to the returned `Fields.TrackAlias`. Read datagrams with `ReceiveObjectDatagram` and complete subgroups with `ReceiveSubgroup`. For incremental consumption, use `AcceptSubgroup`, read with `Next` until EOF, then close the reader.
* `SubscribeWithFill(ctx, name, start, descending)` atomically selects the cached range from `start` through the largest published object and starts live delivery at the next object. Its live request remains open for updates. Use `UpdateSubscription` with FORWARD or LOCATION_FILTER to pause, resume or change the live range. Serialize updates with reads of subsequent responses. Read `PUBLISH_DONE` with `ReadResponse`. To abandon a subscription, send `Stream.CancelRead(1)` and close the sending direction.
* `Fetch(ctx, name, start, end, descending)` returns the FETCH_OK fields and a snapshot. Both endpoints of the range are inclusive. A nil end means the largest known location. Descending order reverses groups and preserves increasing object IDs within each group. A valid gap yields an empty result. A request beyond the published range returns a `*moqt.RequestError` with `ErrorInvalidRange`.
* Use `RoundTripRequest` for a single control exchange such as TRACK_STATUS. The typed FETCH and fill helpers register stream routing before sending their requests, so data may arrive before their control responses.

[The native integration test](native_test.go) contains a complete example with two WebTransport sessions on one QUIC connection. It exercises publication, alias translation, datagrams, subgroup delivery, concurrent FETCH responses, fill, pause/resume and completion.

```sh
go test -race -count=10 ./moqt
```

## Scope and limits

* This is a draft implementation tested against LQUIC peers on loopback. Independent MoQT implementations and browser clients have not been verified. Native QUIC transport for a `moqt://` URL is outside this adapter.
* The relay supports direct publications and subscriptions, standalone FETCH, subscription fills, TRACK_STATUS and selected REQUEST_UPDATE parameters. Namespace discovery, upstream relay selection, range-filter sets, authorization-token policy, prioritization and delivery-timeout scheduling remain application work. Avoid advertising MAX_FILTER_RANGES. Filter types 0x25 through 0x29 are rejected. The relay has no per-track authorization policy. Only attach sessions authorized to read and publish within the broker.
* Each track has one publisher. The broker keeps an in-memory ordered object cache through normal publication completion. Unpublish tracks to release cache memory. There is no persistent cache, automatic eviction or total cache budget. The relay buffers each incoming subgroup through FIN and handles different subgroup streams concurrently. Objects received before their publication alias is known may be discarded.
* FETCH snapshots and buffered subgroups are limited to 65,536 objects and approximately 64 MiB per stream. Relay subscriptions hold up to 256 queued objects. A full queue can drop datagrams and ends an overloaded reliable subscription with TOO_FAR_BEHIND. The relay waits up to two seconds for declared streams that arrive after PUBLISH_DONE. A delayed or lost datagram may be absent from the cache.
