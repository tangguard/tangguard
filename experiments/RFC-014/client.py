"""Disposable Python → Go credential and TLS probe, no real pairing data."""

import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import zlib

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa


def request(directory, name):
    key = mldsa.MLDSA65PrivateKey.generate()
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, None)
    (directory / f"{name}.csr").write_bytes(csr.public_bytes(ser.Encoding.DER))
    path = directory / f"{name}.key"
    path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    assert ser.load_pem_private_key(path.read_bytes(), None).public_key() == key.public_key()


def encode(blob):
    return base64.urlsafe_b64encode(blob).rstrip(b"=").decode("ascii")


def envelope(prefix, *parts):
    text = prefix + ".".join(map(encode, parts))
    return text + "." + hashlib.sha256(text.encode("ascii")).hexdigest()


def compare(directory, name, prefix, parts):
    wire = envelope(prefix, *parts)
    path = directory / name
    path.write_text(wire + "\n", encoding="ascii")
    body, checksum = path.read_text(encoding="ascii").removesuffix("\n").rsplit(".", 1)
    assert hashlib.sha256(body.encode("ascii")).hexdigest() == checksum
    segments = body.removeprefix(prefix).split(".")
    assert [base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)) for s in segments] == parts
    print(name, "single encoding:", len(wire))
    if "--ha" in sys.argv:
        from homeassistant.helpers.selector import TextSelector

        assert TextSelector({"multiline": True})(wire) == wire
        print(name, "HA multiline selector preserved input")
    # Give compression a single stream, including repeated certificate fields.
    # DER CSR alone needs no lengths; delimit bundle components with uint16.
    raw = parts[0] if len(parts) == 1 else b"".join(len(p).to_bytes(2, "big") + p for p in parts)
    print(name, "zlib (9):", len(envelope(prefix, zlib.compress(raw, 9))))
    if sys.version_info >= (3, 14):
        from compression import zstd

        print(name, "zstd (19):", len(envelope(prefix, zstd.compress(raw, level=19))))


def sizes(directory):
    def der(name):
        cert = x509.load_pem_x509_certificate((directory / f"{name}.pem").read_bytes())
        assert isinstance(cert.public_key(), mldsa.MLDSA65PublicKey)
        return cert.public_bytes(ser.Encoding.DER)

    csr = (directory / "first.csr").read_bytes()
    print("CSR DER:", len(csr))
    compare(directory, "request", "tgcsr1_", [csr])
    metadata = dict(installation_id="550e8400-e29b-41d4-a716-446655440000",
                    backend_id="A" * 22, alias="homeassistant", origin="wss://server.example:8443",
                    generation=1)
    parts = [json.dumps(metadata, separators=(",", ":")).encode(), der("first")]
    for root in ("root1", "root2"):
        parts.append(der(root))
        bundle = dict(metadata, leaf=encode(parts[1]), anchors=list(map(encode, parts[2:])))
        data = json.dumps(bundle, separators=(",", ":")).encode()
        print(root, "nested encoding:", len(envelope("tgpair1_", data)))
        compare(directory, root + ".bundle", "tgpair1_", parts)


def context(directory, label):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.hostname_checks_common_name = False
    if label == "classical-client":
        if hasattr(ctx, "set_groups"):
            ctx.set_groups("secp256r1")
        else:
            ctx.set_ecdh_curve("prime256v1")
    elif hasattr(ctx, "set_groups"):
        ctx.set_groups("X25519MLKEM768")
    if label not in ("retirement", "classical-server"):
        ctx.load_verify_locations(directory / "root1.pem")
    if label in ("cutover", "retirement", "classical-server"):
        ctx.load_verify_locations(directory / "root2.pem")
    client = "first"
    if label == "renewal":
        client = "renewed"
    if label in ("missing-anchor", "cutover", "retirement", "classical-server"):
        client = "migrated"
    ctx.load_cert_chain(directory / f"{client}.pem", directory / f"{client}.key")
    return ctx


def connect(ctx, label, port):
    host = "wrong.invalid" if label == "wrong-host" else "localhost"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(raw, server_hostname=host) as conn:
            assert conn.version() == "TLSv1.3" and not conn.session_reused
            if hasattr(conn, "group"):
                assert conn.group() == "X25519MLKEM768", conn.group()
            with conn.makefile("rb") as reader:
                assert reader.read(2) == b"ok"


def probe(directory, server):
    strict = hasattr(ssl.SSLContext, "set_groups")
    reject = {"wrong-host", "retired", "missing-anchor", "classical-client"}
    if strict:
        reject.add("classical-server")
    passed = []
    env = {"GODEBUG": "tlsauth=pq" if "--default-go" not in sys.argv else ""}
    with subprocess.Popen([server, "strict" if strict else "default"], cwd=directory, env=env,
                          stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            label, port, count = line.split()
            if label == "initial":
                sizes(directory)
            ctx = context(directory, label)
            timings = []
            for _ in range(int(count)):
                start = time.perf_counter_ns()
                try:
                    connect(ctx, label, int(port))
                except ssl.SSLError as exc:
                    if label not in reject:
                        raise
                    if label in ("wrong-host", "missing-anchor"):
                        assert isinstance(exc, ssl.SSLCertVerificationError)
                    if label == "wrong-host":
                        assert exc.verify_code == 62
                    print(label, "rejected:", exc.reason)
                else:
                    assert label not in reject, label
                    timings.append((time.perf_counter_ns() - start) / 1e6)
            if label == "initial":
                print("100 fresh handshakes ms (median, p95, max):",
                      statistics.median(timings), sorted(timings)[94], max(timings))
            elif timings:
                print(label, "accepted")
            passed.append(label)
        assert process.wait() == 0 and len(passed) == 9
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    print("Go CPU seconds and peak RSS KiB:", usage.ru_utime + usage.ru_stime, usage.ru_maxrss)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("assertions required")
    print(sys.version.split()[0], ssl.OPENSSL_VERSION, "cryptography", cryptography.__version__)
    with tempfile.TemporaryDirectory() as tmp:
        for identity in ("first", "renewed", "migrated"):
            request(Path(tmp), identity)
        probe(Path(tmp), Path(sys.argv[1]).resolve())
