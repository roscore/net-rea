"""Bounded classic pcap and pcapng readers for Ethernet."""
from fractions import Fraction
from struct import unpack_from

MAX_CAPTURE = 32 * 1024 * 1024
MAX_FRAMES = 100000
MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 10**6), b"\xa1\xb2\xc3\xd4": (">", 10**6),
          b"\x4d\x3c\xb2\xa1": ("<", 10**9), b"\xa1\xb2\x3c\x4d": (">", 10**9)}
SECTION = b"\x0a\x0d\x0d\x0a"


class Reject(ValueError):
    """Only static reasons, numerical indices and frame references in diagnostics."""
    def __init__(self, reason, frames=()):
        self.reason = reason
        self.frames = tuple(frames)
        super().__init__(reason + " " + cite(self.frames))


def cite(frames):
    return "[" + (", ".join(f"frame {n}" for n in frames) or "no matching frame") + "]"


def packets(data):
    if len(data) > MAX_CAPTURE:
        raise Reject("capture size limit")
    if data[:4] == SECTION:
        yield from ng(data)
        return
    if len(data) < 24 or data[:4] not in MAGICS:
        raise Reject("invalid capture header")
    order, scale = MAGICS[data[:4]]
    major, minor, _, _, snap, link = unpack_from(order+"HHIIII", data, 4)
    if (major, minor, link) != (2, 4, 1):
        raise Reject("expected Ethernet pcap 2.4")
    pos = 24
    number = 0
    while pos < len(data):
        number += 1
        if number > MAX_FRAMES or len(data)-pos < 16:
            raise Reject("frame limit or truncated packet header", [number])
        sec, frac, size, orig = unpack_from(order+"IIII", data, pos)
        pos += 16
        if size != orig or size > snap or pos+size > len(data) or frac >= scale:
            raise Reject("invalid or truncated packet", [number])
        yield number, sec + Fraction(frac, scale), data[pos:pos+size]
        pos += size


def interface(block, order):
    if len(block) < 8:
        raise Reject("short interface block")
    link, _, snap = unpack_from(order+"HHI", block)
    if link != 1:
        raise Reject("only Ethernet interfaces supported")
    pos = 8
    scale, offset = 10**6, 0
    seen = set()
    while pos < len(block):
        code, size = unpack_from(order+"HH", block, pos)
        pos += 4
        if pos+size > len(block) or (code in (9, 14) and code in seen):
            raise Reject("invalid interface option")
        seen.add(code)
        if not code:
            if size or pos != len(block):
                raise Reject("invalid option terminator")
            break
        if code == 9:
            if size != 1:
                raise Reject("invalid resolution")
            v = block[pos]
            scale = (2 if v & 128 else 10) ** (v & 127)
        if code == 14:
            if size != 8:
                raise Reject("invalid timestamp offset")
            offset, = unpack_from(order+"q", block, pos)
        pos += (size+3) & ~3
    return snap, scale, offset


def ng(data):
    pos, number = 0, 0
    order = None
    while pos < len(data):
        if pos+12 > len(data):
            raise Reject("short pcapng block", [number+1])
        if data[pos:pos+4] == SECTION:
            if order:
                raise Reject("multiple sections unsupported")
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(data[pos+8:pos+12])
            if not order:
                raise Reject("invalid section byte order")
            interfaces = []
        kind, size = unpack_from(order+"II", data, pos)
        if (size < 12 or size % 4 or pos+size > len(data)
                or unpack_from(order+"I", data, pos+size-4)[0] != size):
            raise Reject("bad pcapng block length", [number+1] if kind == 6 else ())
        block = data[pos+8:pos+size-4]
        pos += size
        if kind == 0x0a0d0d0a:
            if len(block) < 16 or unpack_from(order+"HH", block, 4) != (1, 0):
                raise Reject("unsupported pcapng section")
        elif kind == 1:
            if interfaces:
                raise Reject("multiple interfaces unsupported")
            interfaces.append(interface(block, order))
        elif kind in (2, 3):
            raise Reject("expected Enhanced Packet Block", [number+1])
        elif kind == 6:
            number += 1
            if number > MAX_FRAMES or len(block) < 20:
                raise Reject("frame limit or short packet block", [number])
            idx, hi, lo, length, orig = unpack_from(order+"IIIII", block)
            if idx >= len(interfaces):
                raise Reject("unknown interface", [number])
            snap, scale, offset = interfaces[idx]
            if length != orig or (snap and length > snap) or length > len(block)-20:
                raise Reject("truncated packet", [number])
            yield number, offset+Fraction((hi << 32)+lo, scale), block[20:20+length]
