"""Optional, redacted hints from two fixed multicast destinations in the file."""
from dataclasses import dataclass
import struct

from .capture import SENSITIVE, segment
from .formats import packets, cite, Reject


@dataclass(frozen=True)
class _AnnouncementFlow:
    src: str
    sport: int
    dst: str
    dport: int
    protocol: str = "udp"


def destinations(target):
    return (_AnnouncementFlow(target, 5353, "224.0.0.251", 5353),
            _AnnouncementFlow(target, 1900, "239.255.255.250", 1900))


def _ptr(data):
    # Inspect only the first, uncompressed answer owner. Never follow pointers.
    if len(data) < 12 or SENSITIVE.search(data):
        return False
    transaction, flags, questions, answers = struct.unpack_from("!4H", data)
    if transaction or flags != 0x8400 or questions or not answers:
        return False
    pos = 12
    while pos < len(data) and data[pos]:
        size = data[pos]
        if size > 63 or pos+size >= len(data) or pos+size > 265:
            return False
        pos += 1+size
    if pos+11 > len(data) or not data[12:pos].lower().endswith(b"\x05local"):
        return False
    kind, cls, ttl, size = struct.unpack_from("!HHIH", data, pos+1)
    return kind == 12 and cls & 0x7fff == 1 and ttl > 0 and 2 <= size <= len(data)-pos-11


def _alive(data):
    if not data.startswith(b"NOTIFY * HTTP/1.1\r\n") or not data.endswith(b"\r\n\r\n"):
        return False
    headers = data.split(b"\r\n",1)[1].lower()
    if SENSITIVE.search(headers):
        return False
    fields = {}
    for line in headers[:-4].split(b"\r\n"):
        name, sep, value = line.partition(b":")
        if not sep or name in fields:
            return False
        fields[name] = value.strip()
    return (fields.get(b"host") == b"239.255.255.250:1900"
            and fields.get(b"nts") == b"ssdp:alive" and bool(fields.get(b"nt")))


def announcements(data, target):
    mdns, ssdp = destinations(target)
    for n, _, frame in packets(data):
        for flow, predicate, label in ((mdns, _ptr, "mDNS PTR"), (ssdp, _alive, "SSDP alive")):
            try:
                item = segment(frame, n, flow)
            except Reject:
                continue
            if item and len(item[2]) <= 4096 and predicate(item[2]):
                yield f"Passive {label} candidate, excluded from fitting {cite([n])}"
