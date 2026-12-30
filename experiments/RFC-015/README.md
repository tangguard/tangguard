# RFC-015: compact response lab

[Measurements and trade-offs](../../docs/research/RFC-015.md). Research
only. This deliberately tests a trust bootstrap **outside** managed v1.
Never use these TLS contexts for application traffic.

On Linux AMD64 use Go 1.27.5, Python 3.13–3.15 with OpenSSL 3.5 and
`cryptography` 50.0.0 or 50.0.2. From this directory:

```sh
lab=$(mktemp -d)
CGO_ENABLED=0 go build -o "$lab/server" main.go
go vet main.go
python3 -IB client.py "$lab/server"
```

To test the packaged Core interpreter without starting Home Assistant:

```sh
podman run --rm --network none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --entrypoint python \
  -v "$PWD/client.py:/probe.py:ro,z" -v "$lab/server:/server:ro,z" \
  ghcr.io/home-assistant/home-assistant@sha256:c4db5b6ae253e6484e896265cce937feb9abfa4e89eb5b27e744f5fa04d24aeb \
  -IB /probe.py /server
```

Run the Python driver only. It creates fresh keys in a private temporary
directory, starts the Go child with `GODEBUG=tlsauth=pq` and deletes
the scratch inputs on exit. The child binds ephemeral IPv4 loopback.
Its stdout models trusted manual transfer and coordinates trials; it
chooses the TLS policy for each connection in advance. No real listener
multiplexer, registration store or public retrieval route is implemented.
Expected handshake failures appear on stderr. Require exit zero and
the final `passed:` line listing all 15 trials. Size comparisons use the
same metadata and checksum overhead for each candidate, not a new codec.
