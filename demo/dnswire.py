"""
dnswire.py
----------
Tiny helpers shared by the demo programs: build a DNS query packet, and read
the name back out of one. Real DNS packet format (RFC 1035), no libraries.
"""

import random
import struct

DEMO_HOST = "127.0.0.1"   # everything runs on your own laptop
DEMO_PORT = 5353          # the monitor listens here (no admin rights needed)


def build_query(name, qtype=1):
    """Return the bytes of a standard DNS query for `name` (type A by default)."""
    header = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    question = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".") if p)
    return header + question + b"\x00" + struct.pack(">HH", qtype, 1)


def parse_name(packet):
    """Return the query name inside a DNS query packet, or None."""
    if len(packet) < 13:
        return None
    labels, pos = [], 12
    while pos < len(packet):
        n = packet[pos]
        if n == 0:
            return ".".join(labels)
        if n > 63 or pos + 1 + n > len(packet):
            return None
        labels.append(packet[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    return None
