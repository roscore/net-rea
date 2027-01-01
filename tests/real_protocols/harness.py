"""Requires: pip install yeelight lifxlan flux_led pywizlight

Real-library payloads -> synthetic LAN pcaps -> net-rea analyze.

Each client library talks to a local fake device on 127.0.0.1; the bytes the
library actually sent are recorded and re-wrapped as 192.168.1.10 -> 192.168.1.50
Ethernet frames so net-rea's private-LAN scope check is satisfied.
"""
import asyncio, json, socket, struct, subprocess, sys, threading, time
from pathlib import Path

OUT = Path(__file__).parent / "cases"
NETREA = str(Path(__file__).resolve().parents[2] / "net-rea")
VALUES = [10, 75, 20, 100, 5, 60, 40, 90]
SRC, DST = "192.168.1.10", "192.168.1.50"


# ---------- pcap writer ----------
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff

def ip(proto, payload, ident):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(payload), ident, 0x4000, 64, proto, 0,
                    socket.inet_aton(SRC), socket.inet_aton(DST))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return b"\x02\0\0\0\0\x50" + b"\x02\0\0\0\0\x10" + b"\x08\x00" + h + payload

def udp(sport, dport, data):
    return struct.pack("!HHHH", sport, dport, 8+len(data), 0) + data

def tcp(sport, dport, seq, flags, data):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 65535, 0, 0) + data

def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, fr in frames:
            f.write(struct.pack("<IIII", int(t), int(round((t % 1)*1e6)), len(fr), len(fr)) + fr)

def build(case, payloads, proto, sport, dport):
    frames, t0 = [], 1700000000
    seq = 1000
    if proto == "tcp":
        frames.append((t0 - 0.5, ip(6, tcp(sport, dport, seq, 0x02, b""), 1)))
        seq += 1
    for i, p in enumerate(payloads):
        t = t0 + i + 0.1
        if proto == "udp":
            frames.append((t, ip(17, udp(sport, dport, p), 10+i)))
        else:
            frames.append((t, ip(6, tcp(sport, dport, seq, 0x18, p), 10+i))); seq += len(p)
    d = OUT / case; d.mkdir(parents=True, exist_ok=True)
    write_pcap(d / "capture.pcap", frames)
    with open(d / "labels.csv", "w") as f:
        f.write("timestamp,action,value\n")
        for i, v in enumerate(VALUES):
            f.write(f"{t0+i},brightness,{v}\n")
    (d / "payloads.txt").write_text("\n".join(repr(p) for p in payloads))
    return d


# ---------- fake devices capturing what real libraries send ----------
def udp_sink(port, reply):
    got = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port)); s.settimeout(0.2)
    stop = threading.Event()
    def run():
        while not stop.is_set():
            try: data, addr = s.recvfrom(4096)
            except socket.timeout: continue
            got.append(data)
            if reply: s.sendto(reply(data), addr)
    th = threading.Thread(target=run, daemon=True); th.start()
    return got, lambda: (stop.set(), th.join(), s.close())

def tcp_sink(port, reply):
    got = []
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(); srv.settimeout(0.2)
    stop = threading.Event()
    def run():
        while not stop.is_set():
            try: c, _ = srv.accept()
            except socket.timeout: continue
            c.settimeout(0.2); buf = b""
            while not stop.is_set():
                try: data = c.recv(4096)
                except socket.timeout: continue
                if not data: break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1); got.append(line + b"\n")
                    if reply: c.sendall(reply(line))
            c.close()
    th = threading.Thread(target=run, daemon=True); th.start()
    return got, lambda: (stop.set(), th.join(), srv.close())


def wiz():
    # documented WiZ setPilot body (pywizlight needs a live bulb handshake)
    return [json.dumps({"method": "setPilot", "params": {"state": True, "dimming": v}},
                       separators=(",", ":")).encode() for v in VALUES]

def yee():
    import yeelight
    got, stop = tcp_sink(55443, lambda l: (json.dumps({"id": json.loads(l)["id"], "result": ["ok"]})+"\r\n").encode())
    b = yeelight.Bulb("127.0.0.1", effect="sudden")
    for v in VALUES:
        b.set_brightness(max(v, 1))
    time.sleep(0.3); stop()
    return got

def lifx():
    from lifxlan import Light
    got, stop = udp_sink(56700, None)
    l = Light("d0:73:d5:00:00:01", "127.0.0.1")
    for v in VALUES:
        l.set_color([0, 0, int(v*65535/100), 3500], rapid=True)
    time.sleep(0.3); stop()
    return got

def magichome():
    # flux_led LEDENET 8-byte protocol, red channel at level v
    from flux_led.protocol import ProtocolLEDENET8Byte
    p = ProtocolLEDENET8Byte()
    return [bytes(p.construct_levels_change(1, round(v*2.55), 0, 0, None, None, 0)[0]) for v in VALUES]

def wled_drgb():
    # WLED UDP realtime DRGB (documented): [2, timeout, R,G,B...] one LED white
    return [bytes([2, 2, round(v*2.55), round(v*2.55), round(v*2.55)]) for v in VALUES]

def wled_warls_red():
    # WARLS: [1, timeout, index, R, G, B]; only red channel changes
    return [bytes([1, 2, 0, round(v*2.55), 0, 0]) for v in VALUES]


CASES = {
    # name: (generator, proto, sport, dport, format, extra args)
    "wiz-udp-json": (wiz, "udp", 50000, 38899, "json", ["--keys", "dimming"]),
    "yeelight-tcp-jsonl": (yee, "tcp", 50001, 55443, "json", ["--keys", "id"]),
    "lifx-udp-binary": (lifx, "udp", 56700, 56700, "binary", []),
    "magichome-red": (magichome, "tcp", 50002, 5577, "binary", ["--size", "8", "--prefix", "31"]),
    "wled-drgb": (wled_drgb, "udp", 50004, 21324, "binary", ["--no-checksum"]),
    "wled-warls-red": (wled_warls_red, "udp", 50005, 21324, "binary", ["--no-checksum"]),
}

if __name__ == "__main__":
    names = sys.argv[1:] or list(CASES)
    results = {}
    for name in names:
        gen, proto, sp, dp, fmt, extra = CASES[name]
        try:
            payloads = gen()
        except Exception as e:
            results[name] = f"GEN-ERROR {type(e).__name__}: {e}"; print(name, results[name]); continue
        if len(payloads) != len(VALUES):
            results[name] = f"GEN-COUNT {len(payloads)}"; print(name, results[name], payloads[:3]); continue
        d = build(name, payloads, proto, sp, dp)
        cmd = [NETREA, "analyze", "--capture", str(d/"capture.pcap"), "--labels", str(d/"labels.csv"),
               "--out", str(d/"out"), "--source", SRC, "--target", DST, "--source-port", str(sp),
               "--target-port", str(dp), "--protocol", proto, "--format", fmt, "--known-plaintext", *extra]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        results[name] = {"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-600:],
                         "sample": repr(payloads[1])[:160]}
        print(f"== {name} rc={r.returncode}\n  sample {results[name]['sample']}\n  {results[name]['out']}")
    (OUT / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
