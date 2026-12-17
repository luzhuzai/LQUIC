// Copyright 2026 The LQUIC Authors. All rights reserved.
//
// Package moqt implements LQUIC-owned MOQT message framing, shared wire
// structures, draft-22 control message bodies, object datagrams, subgroup
// streams, FETCH, and an in-memory relay over HTTP/3 WebTransport.
//
// The wire format is pinned to IETF draft-ietf-moq-transport-22, published
// October 2026. It is an Internet-Draft and may change. Establish the
// moqt-22 WebTransport session, start a WebTransportAdapter on both peers,
// and attach authorized server sessions to a shared Broker with ServeRelay.
//
// Protocol reference: https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport-22
package moqt
