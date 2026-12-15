"""Extract guest TCP source addresses before QEMU user-mode NAT."""

import ipaddress
from pathlib import Path
import struct


def sources(ipv6, trace=None):
    # Ethernet + base IP header + ports, no TCP payload for the tested family.
    path = Path("headers.pcap")
    offsets = (22, 38, 54) if ipv6 else (26, 30, 34)
    proto, ether = (20, b"\x86\xdd") if ipv6 else (23, b"\x08\x00")
    seen = set()
    with path.open("rb") as stream:
        stream.read(24)
        while len(header := stream.read(16)) == 16:
            frame = stream.read(struct.unpack_from("<I", header, 8)[0])
            if (
                len(frame) < offsets[2] + 4
                or frame[12:14] != ether
                or frame[proto] != 6
            ):
                continue
            port = struct.unpack_from("!H", frame, offsets[2] + 2)[0]
            if trace is not None and not ipv6 and len(frame) >= 48:
                src = struct.unpack_from("!H", frame, 34)[0]
                sec, us = struct.unpack_from("<II", header)
                if port in (19090, 19443) or src in (19090, 19443):
                    trace.append((sec + us / 1e6, src, port, frame[47]))
            if port in (19090, 19443):
                seen.add(
                    (str(ipaddress.ip_address(frame[offsets[0] : offsets[1]])), port)
                )
    path.unlink()
    return sorted(seen)
