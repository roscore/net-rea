"""Synthetic Ethernet fixtures only."""
import csv
import json
from ipaddress import IPv4Address
import struct
from .capture import Scope

BASE = 1700000000


def ip_sum(data):
    words = struct.iter_unpack("!H", data + b"\0" * (len(data) % 2))
    total = sum(x for x, in words)
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return struct.pack("!H", total ^ 65535)


def ethernet(s, body, seq=0):
    src, dst = IPv4Address(s.src).packed, IPv4Address(s.dst).packed
    ports = struct.pack("!HH", s.sport, s.dport)
    if s.protocol == "udp":
        protocol = 17
        segment = ports + struct.pack("!HH", len(body)+8, 0) + body
    else:
        protocol = 6
        segment = ports + struct.pack("!IIBBHHH", seq, 0, 80, 24, 8192, 0, 0) + body
        pseudo = src + dst + struct.pack("!BBH", 0, protocol, len(segment))
        segment = segment[:16] + ip_sum(pseudo + segment) + segment[18:]
    header = struct.pack("!BBHHHBBH4s4s", 69, 0, len(segment)+20, 0, 0, 64,
                         protocol, 0, src, dst)
    header = header[:10] + ip_sum(header) + header[12:]
    destination = bytes.fromhex("020000000002")
    if IPv4Address(s.dst).is_multicast:
        destination = b"\x01\x00\x5e" + bytes([dst[1] & 127]) + dst[2:]
    return destination + bytes.fromhex("0200000000010800") + header + segment


def pcap(frames):
    data = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for micros, raw in frames:
        data.extend(struct.pack("<IIII", *divmod(micros, 1000000), len(raw), len(raw)))
        data.extend(raw)
    return bytes(data)


def fixture(root, device):
    root.mkdir(exist_ok=True, parents=True)
    if device == "fan":
        return fan(root)
    if device != "lamp":
        raise ValueError("unknown example")
    s = Scope("192.168.7.2", 45000, "192.168.7.3", 7000, "udp",
              "binary", True, prefix=b"\xa5")
    capture, labels = root / "lamp.pcap", root / "labels.csv"
    frames = []
    with labels.open("w", newline="", encoding="utf8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "action", "value"])
        for i, value in enumerate([0, 75, 20, 100, 10, 75, 40, 90]):
            writer.writerow([BASE+i, "brightness", value])
            payload = bytes([165, 21+i, 2*value])
            body = payload + bytes([sum(payload) % 256])
            frames.append(((BASE+i)*1000000+30000, ethernet(s, body)))
    capture.write_bytes(pcap(frames))
    return capture, labels, s


def pcapng(frames):
    def block(kind, payload):
        length = len(payload)+12
        return struct.pack("<II", kind, length) + payload + struct.pack("<I", length)

    data = bytearray(block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1)))
    data.extend(block(1, struct.pack("<HHI", 1, 0, 65535)))
    for t, frame in frames:
        header = struct.pack("<IIIII", 0, t >> 32, t & 0xffffffff, len(frame), len(frame))
        data.extend(block(6, header + frame + b"\0" * (-len(frame) % 4)))
    return bytes(data)


def fan(root):
    s = Scope("10.1.8.7", 43000, "10.1.8.9", 5500, "tcp", "json", True,
              keys=("speed", "seq"))
    capture, labels = root / "fan.pcapng", root / "labels.json"
    frames, actions = [], []
    seq = 50000
    for i, level in enumerate((2, 1, 3, 0, 1, 0, 2, 3)):
        actions.append(dict(timestamp=BASE+i, action="speed", value=level))
        wire = (0, 7, 25, 42)[level]
        body = ('{"speed":%d,"seq":%d}\n' % (wire, (252+i) % 256)).encode("ascii")
        for j, piece in enumerate((body[:11], body[11:])):
            frames.append(((BASE+i)*1000000+30000+1000*j, ethernet(s, piece, seq)))
            seq += len(piece)
    capture.write_bytes(pcapng(frames))
    labels.write_text(json.dumps(actions, indent=2)+"\n", encoding="utf8")
    return capture, labels, s
