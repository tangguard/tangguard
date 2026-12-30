"""Loopback only: pin discovery, same-key pickup, then ordinary managed mTLS."""

import base64
import hashlib
import json
import socket
import ssl
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa


def encode(blob):
    return base64.urlsafe_b64encode(blob).rstrip(b"=").decode()


def verify(blob, pin):
    if not 0 < len(blob) <= 8192 or encode(hashlib.sha256(blob).digest()) != pin:
        raise ValueError("wrong object")
    cert = x509.load_der_x509_certificate(blob)
    assert isinstance(cert.public_key(), mldsa.MLDSA65PublicKey)
    return cert


def identity(tmp, name):
    key = mldsa.MLDSA65PrivateKey.generate()
    (tmp / (name + ".key")).write_bytes(key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    # TLS needs a certificate-shaped container for the already approved key.
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "probe")])
    proof = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
             .public_key(key.public_key()).serial_number(1)
             .not_valid_before(now - timedelta(minutes=1))
             .not_valid_after(now + timedelta(minutes=5)).sign(key, None))
    (tmp / (name + ".pem")).write_bytes(proof.public_bytes(ser.Encoding.PEM))
    return key


def context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.hostname_checks_common_name = False
    if hasattr(ctx, "set_groups"):
        ctx.set_groups("X25519MLKEM768")
    return ctx


def discover(port, pin):
    # Untrusted bytes only. No client certificate, private data or application I/O.
    ctx = context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as conn:
            chain = conn.get_unverified_chain()
            if len(chain) != 2:
                raise ValueError("missing CA")
            ca = verify(chain[1], pin)
            ca.verify_directly_issued_by(ca)
            assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            return ca


def exchange(port, tmp, ca, label):
    ctx = context()
    ctx.load_verify_locations(cadata=ca.public_bytes(ser.Encoding.PEM).decode())
    normal = label in ("normal", "normal-next", "retired-normal")
    name = "other" if label == "wrong-key" else "client"
    cert = "issued" if normal else name
    ctx.load_cert_chain(tmp / (cert + ".pem"), tmp / (name + ".key"))
    if not normal and label not in ("no-alpn", "strict-proof"):
        ctx.set_alpn_protocols(["tg-pickup-lab"])
    host = "wrong.invalid" if label == "wrong-host" else "localhost"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as conn:
            assert conn.version() == "TLSv1.3" and not conn.session_reused
            if hasattr(conn, "group"):
                assert conn.group() == "X25519MLKEM768"
            with conn.makefile("rb") as reader:
                data = reader.read(35001)
            assert 0 < len(data) <= 35000
            if normal:
                assert data == b"ok"
                return
            assert conn.selected_alpn_protocol() == "tg-pickup-lab"
            return [base64.b64decode(v, validate=True) for v in json.loads(data)]


def sizes(blobs, pins):
    for longest in (False, True):
        origin = "wss://" + ".".join(["a" * 63] * 3 + ["b" * 61]) + ":65535"
        meta = dict(installation_id="550e8400-e29b-41d4-a716-446655440000",
                    backend_id="A" * 22, alias="a" * 63 if longest else "homeassistant",
                    origin=origin if longest else "wss://server.example:8443",
                    generation=2**63 - 2 if longest else 1)
        for count in (2, 3):
            if count == 3:
                meta["retire_at"] = "2032-01-01T00:00:00Z"
            first = encode(json.dumps(meta, separators=(",", ":")).encode())
            full = list(map(encode, blobs[:count]))
            lengths = []
            for parts in (full, full[:1] + pins[1:count], pins[:count]):
                body = "tgpair1_" + ".".join([first, *parts])
                lengths.append(len(body) + 65)
            print("long" if longest else "typical", count - 1, "CA(s): full / leaf / pins", lengths)


def run(tmp, server):
    key = identity(tmp, "client")
    identity(tmp, "other")
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, None)
    (tmp / "client.csr").write_bytes(csr.public_bytes(ser.Encoding.DER))
    with subprocess.Popen([server], env={"GODEBUG": "tlsauth=pq"}, cwd=tmp,
                          stdout=subprocess.PIPE, text=True) as proc:
        port, *pins = json.loads(proc.stdout.readline())
        first = None
        tested = []
        for line in proc.stdout:
            label = line.strip()
            tested.append(label)
            if label in ("missing-root", "untrusted-root"):
                try:
                    discover(port, pins[1])
                except ValueError as exc:
                    assert str(exc) == ("missing CA" if label == "missing-root" else "wrong object")
                    continue
                raise AssertionError(label)
            if label.startswith("discover"):
                root = discover(port, pins[1 if label == "discover" else 2])
                continue
            reject = label in ("strict-proof", "wrong-host", "wrong-key", "no-alpn",
                               "retired", "retired-normal")
            try:
                blobs = exchange(port, tmp, root, label)
            except ssl.SSLError as exc:
                assert reject, label
                if label == "wrong-host":
                    assert exc.verify_code == 62
                continue
            assert not reject, label
            if blobs is None:
                continue
            expected = pins if label == "overlap" else pins[:2]
            leaf, *roots = [verify(b, p) for b, p in zip(blobs, expected, strict=True)]
            assert leaf.public_key() == key.public_key()
            leaf.verify_directly_issued_by(roots[0])
            for ca in roots:
                ca.verify_directly_issued_by(ca)
            if first is None:
                first = blobs
                for bad, pin in [(blobs[1], pins[2]), (blobs[0][:-1], pins[0])]:
                    try:
                        verify(bad, pin)
                    except ValueError:
                        continue
                    raise AssertionError("substitution accepted")
                (tmp / "issued.pem").write_bytes(leaf.public_bytes(ser.Encoding.PEM))
            assert first == blobs[:2]
            if label == "overlap":
                sizes(blobs, pins)
        assert proc.wait() == 0 and len(tested) == 15
        print("passed:", *tested)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("assertions required")
    print(sys.version.split()[0], ssl.OPENSSL_VERSION, cryptography.__version__)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), Path(sys.argv[1]).resolve())
