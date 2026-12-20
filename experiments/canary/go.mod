module lquic-canary

go 1.27.5

replace github.com/luzhuzai/LQUIC => ../..

require (
	github.com/goproxy/goproxy v0.27.0
	github.com/luzhuzai/LQUIC v0.0.0
	github.com/quic-go/quic-go v0.66.0
)

require (
	github.com/aofei/backoff v1.2.0 // indirect
	github.com/dunglas/httpsfv v1.1.2 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)
