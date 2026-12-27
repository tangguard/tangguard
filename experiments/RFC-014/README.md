# RFC-014: disposable post-quantum mTLS

See [results and limitations](../../docs/research/RFC-014.md). Use Linux
AMD64, Go 1.27.5, Python 3.13–3.15 with OpenSSL 3.5 and `cryptography`
50.0.2 in an isolated environment. No third-party Go modules. From here:

```sh
lab=$(mktemp -d)
CGO_ENABLED=0 go build -o "$lab/server" main.go
go vet main.go
python3 -IB client.py "$lab/server"
```

The client creates the private temporary directory, builds fresh keys and
CSRs, starts the Go child there and removes the files on exit. Never invoke
the child directly: it writes test certificates in its working directory.
The only network traffic is on ephemeral IPv4 loopback. `--default-go`
after the binary path omits the Go process policy for a negative control:
expect a missing client certificate on the tested Go 1.27.5 build.
Revisit that expectation on toolchain changes.

To try the same binary with Home Assistant's packaged interpreter
without starting Home Assistant, use rootless Podman after building:

```sh
podman run --rm --network none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --entrypoint python \
  -v "$PWD/client.py:/probe.py:ro,z" -v "$lab/server:/server:ro,z" \
  ghcr.io/home-assistant/home-assistant@sha256:c4db5b6ae253e6484e896265cce937feb9abfa4e89eb5b27e744f5fa04d24aeb \
  -IB /probe.py /server --ha
```

`--ha` checks the real Core multiline text selector against each generated
envelope. It does not launch a browser. The probe checks file round trips,
compares nested and segmented Base64URL and measures zlib level 9 and
(Python 3.14+) Zstandard level 19. Compression uses the same checksum
overhead and a single stream of raw bytes, with two-byte lengths before
each bundle component. Random credentials change compressed lengths.
None of the compressed samples is a supported pairing format.

The two-byte `ok` proves that the server verified the client and accepted
the pin. A successful client-side handshake alone is insufficient in TLS
1.3. The final classical-only listener is a separate control, never a
retry. On 3.13/3.14 its acceptance records a client limitation. On 3.15
rejection is mandatory. The probe does not send WebSocket messages.
