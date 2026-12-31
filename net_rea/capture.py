"""Offline capture decoding."""
from dataclasses import dataclass
from fractions import Fraction
from ipaddress import IPv4Address, IPv4Network
import re
import struct

from .formats import packets, Reject

MAX_RECORD = 4096
SENSITIVE = re.compile(
    rb"auth|cookie|bearer|token|passwd|password|secret|api[-_ ]?key|credential|session|"
    rb"encrypt|private|login|nonce|digest|csrf|jwt|ssh-|https?/", re.I)
NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,31}")
EXCLUDED_RECORD = re.compile(rb"[\x14-\x18](?:\x03[\x00-\x04]|\xfe[\xfd\xff])")


def public_name(name):
    return (type(name) is str and NAME.fullmatch(name)
            and not SENSITIVE.search(name.encode()) and "key" not in name.lower())


@dataclass(frozen=True)
class Scope:
    src: str
    sport: int
    dst: str
    dport: int
    protocol: str
    format: str
    plaintext: bool
    prefix: bytes = b""
    size: int = 0
    keys: tuple = ()
    no_checksum: bool = False

    def __post_init__(self):
        if self.plaintext is not True:
            raise ValueError("explicit known unauthenticated plaintext required")
        nets = [IPv4Network(n) for n in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12")]
        for address in (self.src, self.dst):
            if not any(IPv4Address(address) in net for net in nets):
                raise ValueError("private IPv4 endpoints required")
        if self.src == self.dst or not all(type(n) is int and 0 < n < 65536
                                            for n in (self.sport, self.dport)):
            raise ValueError("two distinct hosts and exact ports required")
        if self.protocol not in ("udp", "tcp") or self.format not in ("binary", "json", "http"):
            raise ValueError("unsupported protocol or format")
        if self.format == "http" and self.protocol != "tcp":
            raise ValueError("HTTP requires TCP")
        if {self.sport, self.dport} & {22, 443, 465, 636, 853, 993, 995, 8443, 8883}:
            raise ValueError("excluded port")
        if self.format == "binary":
            if type(self.prefix) is not bytes or len(self.prefix) > 16 or self.keys:
                raise ValueError("invalid public prefix or unexpected keys")
            if self.protocol == "tcp":
                if not 1 <= self.size <= MAX_RECORD:
                    raise ValueError("fixed TCP record size required")
            elif self.size:
                raise ValueError("UDP uses datagram framing")
        elif (self.prefix or self.size or self.no_checksum or not 1 <= len(self.keys) <= 8
              or not all(public_name(k) for k in self.keys) or len(set(self.keys)) != len(self.keys)):
            raise ValueError("declare unique public JSON keys")


@dataclass
class Record:
    time: Fraction
    frames: tuple
    body: bytes


def segment(frame, n, scope):
    """Select the directed stream before looking at application data."""
    offset = 14
    if frame[12:14] in (b"\x81\x00", b"\x88\xa8"):
        offset += 4
    if frame[offset-2:offset] != b"\x08\x00":
        return
    ip = frame[offset:]
    if len(ip) < 20:
        raise Reject("short IPv4 packet", [n])
    if ip[12:20] != IPv4Address(scope.src).packed + IPv4Address(scope.dst).packed:
        return
    if ip[9] != (17 if scope.protocol == "udp" else 6):
        return
    ihl = (ip[0] & 15)*4
    length, _, flags = struct.unpack_from("!HHH", ip, 2)
    if flags & 0x3fff:
        raise Reject("IP fragmentation unsupported", [n])
    if ip[0] >> 4 != 4 or ihl < 20 or not ihl+4 <= length <= len(ip):
        raise Reject("invalid IPv4 length", [n])
    data = ip[ihl:length]
    if data[:4] != struct.pack("!HH", scope.sport, scope.dport):
        return
    if scope.protocol == "udp":
        if len(data) < 8 or int.from_bytes(data[4:6], "big") != len(data):
            raise Reject("bad UDP length", [n])
        return None, 0, data[8:]
    if len(data) < 20 or not 20 <= (start := (data[12] >> 4)*4) <= len(data):
        raise Reject("bad TCP header", [n])
    return int.from_bytes(data[4:8], "big"), data[13], data[start:]


def guard(body, frames, binary):
    if (EXCLUDED_RECORD.match(body)
            or SENSITIVE.search(body)
            or re.match(rb"\s*(GET |POST |PUT |PATCH |DELETE |CONNECT |HEAD |OPTIONS )", body)
            or (binary and body.lstrip().startswith((b"{", b"[", b"<")) and len(body) > 8)):
        raise Reject("excluded traffic in selected stream", frames)


def http_length(header, scope, refs):
    """Only a fixed root POST and three explicit headers are allowed."""
    lines = header.lower().split(b"\r\n")
    error = Reject("excluded HTTP envelope", refs)
    if len(lines) != 4 or lines[0] != b"post / http/1.1":
        raise error
    fields = {}
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if not colon or name in fields:
            raise error
        fields[name] = value.strip(b" \t")
    host = scope.dst if scope.dport == 80 else f"{scope.dst}:{scope.dport}"
    size = fields.get(b"content-length", b"")
    if (fields.get(b"host") != host.encode("ascii")
            or fields.get(b"content-type") != b"application/json"
            or not re.fullmatch(rb"[1-9][0-9]{0,3}", size) or int(size) > MAX_RECORD):
        raise error
    return int(size)


def records(data, scope):
    """Contiguous, single-connection TCP or one record per UDP datagram."""
    expected = None
    seen = closed = False
    buffer = bytearray()
    refs = []
    first = None
    previous = None
    binary = scope.format == "binary"
    http = scope.format == "http"
    needed = scope.size
    tail = b""
    recent = []
    for n, time, frame in packets(data):
        item = segment(frame, n, scope)
        if item is None:
            continue
        seq, flags, body = item
        if previous is not None and time < previous:
            raise Reject("non-monotonic stream time", [last, n])
        previous, last = time, n
        if seq is None:
            guard(body, [n], binary)
            if not 1 <= len(body) <= MAX_RECORD:
                raise Reject("unsupported datagram size", [n])
            yield Record(time, (n,), body)
            continue
        if flags & 2:
            if seen or body:
                raise Reject("ambiguous TCP connection or SYN data", [n])
            expected = (seq+1) % 2**32
        seen = True
        if body:
            if closed or flags & 36 or (expected is not None and seq != expected):
                raise Reject("TCP gap, overlap or invalid state", [n])
            expected = (seq+len(body)) % 2**32
            # Keep the exclusion filter independent of caller-selected framing.
            joined = tail + body
            recent = recent[-15:] + [n]
            if EXCLUDED_RECORD.search(joined):
                raise Reject("excluded traffic in selected stream", recent)
            if not http:
                if SENSITIVE.search(joined):
                    raise Reject("excluded traffic in selected stream", recent)
                guard(body, [n], False)
            tail = joined[-15:]
            pos = 0
            while pos < len(body):
                if not refs:
                    first = time
                if not refs or refs[-1] != n:
                    refs.append(n)
                if http and not needed:
                    # Header state ends at the first blank line, even across segments.
                    while pos < len(body) and not buffer.endswith(b"\r\n\r\n"):
                        buffer.append(body[pos])
                        pos += 1
                        if len(buffer) > 1024:
                            raise Reject("excluded HTTP header", refs)
                    if not buffer.endswith(b"\r\n\r\n"):
                        break
                    needed = http_length(bytes(buffer[:-4]), scope, refs)
                    buffer.clear()
                if needed:
                    end = min(len(body), pos+needed-len(buffer))
                else:
                    newline = body.find(b"\n", pos)
                    end = len(body) if newline < 0 else newline+1
                buffer.extend(body[pos:end])
                pos = end
                if len(buffer) > MAX_RECORD:
                    raise Reject("TCP record too long", refs)
                if len(buffer) == needed or (not needed and buffer.endswith(b"\n")):
                    guard(buffer, refs, binary)
                    yield Record(first, tuple(refs), bytes(buffer))
                    buffer.clear()
                    refs.clear()
                    needed = scope.size
        if flags & 5:
            closed = True
    if refs:
        guard(buffer, refs, binary)
        raise Reject("incomplete TCP record", refs)
