module lquic-network

go 1.27.5

replace github.com/luzhuzai/LQUIC => ../..

require (
	github.com/luzhuzai/LQUIC v0.0.0
	github.com/quic-go/quic-go v0.66.0
)

require (
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
