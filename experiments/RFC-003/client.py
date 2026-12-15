"""Loopback WSS interop probe; the Go test supplies temporary identities."""

import asyncio
from pathlib import Path
import ssl
import sys

from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus


def context(anchor, identity, name="home"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=anchor / "root.pem")
    ctx.load_cert_chain(identity / f"{name}.pem", identity / f"{name}.key")
    return ctx


def dial(url, ctx, host="lab.test"):
    return connect(
        url, ssl=ctx, server_hostname=host, proxy=None, open_timeout=3, close_timeout=1
    )


async def identify(ws):
    await ws.send('{"backend_id":"other"}')
    if await asyncio.wait_for(ws.recv(), 3) != "home":
        raise AssertionError("incorrect registration")


async def main(url_a, a, url_b, b):
    a, b = Path(a), Path(b)
    print(sys.version.split()[0], ssl.OPENSSL_VERSION)
    # Positive control: process default roots include A via SSL_CERT_FILE.
    default = ssl.create_default_context()
    if ssl.PEM_cert_to_DER_cert(
        (a / "root.pem").read_text()
    ) not in default.get_ca_certs(True):
        raise AssertionError("missing ambient trust control")
    for ctx, host in [(context(b, a), "lab.test"), (context(a, a), "wrong.test")]:
        try:
            async with dial(url_a, ctx, host):
                raise AssertionError("unexpected server trust")
        except ssl.SSLCertVerificationError:
            pass
    try:
        async with dial(url_a, context(a, a, "other")):
            raise AssertionError("unexpected registration")
    except InvalidStatus as exc:
        if exc.response.status_code != 403:
            raise
    async with dial(url_b, context(b, b), "127.0.0.1") as second:
        async with dial(url_a, context(a, a)) as first:
            await asyncio.gather(identify(first), identify(second))
        await identify(second)


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:]))
