# QUIC v2, DATAGRAM and stream echo

Run the server and client from the repository root. The one-shot server exits after it sends the stream echo and waits for delivery. By default each process has 30 seconds to complete the exchange. Use `-timeout 2m` if you need longer between terminal commands.

For a local test, create a temporary self-signed certificate with a localhost subject alternative name. These commands work with OpenSSL and LibreSSL.

```sh
demo=$(mktemp -d)
cat > "$demo/cert.cnf" <<'CONFIG'
[req]
distinguished_name = dn
x509_extensions = local
prompt = no
[dn]
CN = localhost
[local]
subjectAltName = DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
CONFIG
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -config "$demo/cert.cnf" -keyout "$demo/key.pem" -out "$demo/cert.pem"
go run ./examples/extensions -mode server -cert "$demo/cert.pem" -key "$demo/key.pem" &
server_pid=$!
```

Once the server logs that it is listening, run these commands in the same shell.

```sh
go run ./examples/extensions -mode client -server-name localhost -ca "$demo/cert.pem"
wait "$server_pid"
```

The client checks the certificate and verifies both echoed payloads. With `-ca` it trusts only certificates in the supplied PEM bundle. Omit the flag to use system roots. Both processes default to `127.0.0.1:4433`. To select another UDP address, set `-addr` on both.

Expected client output includes the following lines.

```text
DATAGRAM response: echo: telemetry
stream response: reliable stream payload
```

DATAGRAM delivery is unreliable. A lost message can cause this demonstration to time out. QUIC streams provide reliable, ordered delivery.

## Rotating server connection IDs

The [QUIC-LB example](../quic-lb/server.go) uses the same credentials or generates its own in memory when run without arguments.

```sh
go run ./examples/quic-lb -cert "$demo/cert.pem" -key "$demo/key.pem" -ca "$demo/cert.pem"
go run ./examples/quic-lb
```

It starts a loopback server with a QUIC-LB CID generator and verifies the Retry, Initial and five rotated server IDs. It checks an echo before and after each rotation on the same native connection. CID decoding occurs inside the demo process. An external load balancer is unnecessary.

After the demos, remove the temporary credentials.

```sh
rm "$demo/cert.cnf" "$demo/key.pem" "$demo/cert.pem"
rmdir "$demo"
```
