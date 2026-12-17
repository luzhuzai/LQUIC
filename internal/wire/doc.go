// Package wire implements the QUIC v1 wire primitives used by LQUIC.
//
// It provides bounded parsing and encoding for packet headers and the core
// RFC 9000 frame set. It does not encrypt packets, remove header protection,
// validate connection state, or implement transport parameters. Callers must
// remove header protection before interpreting packet-number bits and must
// validate parsed frames against the connection state.
package wire
