import ast
from dataclasses import replace
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from net_rea import analyze, Reject
from net_rea.examples import BASE, ethernet, fixture, pcap, pcapng
from net_rea.capture import records
from net_rea.checks import checks


def request(body, extra=b""):
    return (b"POST / HTTP/1.1\r\nHost: 192.168.7.3:7000\r\n"
            b"Content-Type: application/json\r\n"+extra+
            b"Content-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body)


class ProtocolsTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.capture, self.labels, self.scope = fixture(self.root, "lamp")
        self.output = self.root / "draft"
        self.values = [0, 75, 20, 100, 10, 75, 40, 90]

    def fit(self, scope, bodies):
        frames = []
        seq = 300
        for i, body in enumerate(bodies):
            for j, piece in enumerate([body[:5],body[5:]] if scope.protocol == "tcp" and len(body)>5 else [body]):
                frames.append(((BASE+i)*1000000+10000+j,ethernet(scope,piece,seq)))
                seq += len(piece)
        self.capture.write_bytes(pcapng(frames))
        analyze(self.capture, self.labels, scope, self.output)
        ns = {}
        exec((self.output / "driver.py").read_text(encoding="utf8"), ns)
        return ns["encode"]

    def test_crc_and_fixed_tcp(self):
        vectors = {"SUM8":"dd", "XOR8":"31", "CRC-8/SMBUS":"f4",
                   "CRC-16/ARC LE":"3dbb", "CRC-16/ARC BE":"bb3d",
                   "CRC-16/IBM-3740 LE":"b129", "CRC-16/IBM-3740 BE":"29b1"}
        for name, check in checks().items():
            with self.subTest(name=name):
                bodies = []
                for i,x in enumerate(self.values):
                    payload = b"1234567" + bytes([x, 201+i])
                    bodies.append(payload+check(payload))
                scope = replace(self.scope, protocol="tcp", size=len(bodies[0]), prefix=b"1234567")
                encode = self.fit(scope, bodies)
                self.assertIn(name, (self.output/"report.md").read_text(encoding="utf8"))
                expected = b"123456789" + bytes.fromhex(vectors[name])
                self.assertEqual(encode("brightness",56,sequence=57), expected)

    def test_http_body_only(self):
        s = replace(self.scope, format="http", protocol="tcp", prefix=b"", keys=("level",))
        encode = self.fit(s, [request(b'{"level":%d}' % (x*2)) for x in self.values])
        self.assertEqual(encode("brightness",43), b'{"level":86}')
        with self.assertRaises(ValueError):
            encode("brightness",43,sequence=1)
        self.assertNotIn(s.dst, (self.output/"driver.py").read_text())

    def test_http_rejections(self):
        s = replace(self.scope, format="http", protocol="tcp", prefix=b"", keys=("level",))
        for extra in (b"Content-Length: 5\r\n", b"Authorization: Basic SAMPLE\r\n",
                      b"Cookie: SAMPLE\r\n", b"Transfer-Encoding: chunked\r\n"):
            with self.assertRaisesRegex(Reject, "excluded.*frame 1, frame 2"):
                self.fit(s, [request(b'{"level":0}',extra)])
            self.assertNotIn("SAMPLE",(self.output/"report.md").read_text())

    def test_declared_no_checksum(self):
        s = replace(self.scope, no_checksum=True)
        encode = self.fit(s, [bytes([165, x]) for x in self.values])
        self.assertEqual(encode("brightness",66), b"\xa5B")

    def test_ha_read_only(self):
        analyze(self.capture, self.labels, self.scope, self.output)
        folder = self.output / "custom_components/net_rea_preview"
        manifest = json.loads((folder/"manifest.json").read_text())
        self.assertEqual(manifest["domain"],folder.name)
        sensor = (folder/"sensor.py").read_text()
        ast.parse(sensor)
        self.assertIn("linear",sensor)
        self.assertNotIn("socket",sensor)
        self.assertNotIn(self.scope.dst,sensor)
        with self.assertRaises(Reject):
            analyze(self.capture, self.labels, self.scope, self.output, 1)
        self.assertNotIn("linear",(folder/"sensor.py").read_text())

    def test_ng_big_endian_options(self):
        def block(kind,payload):
            length = len(payload)+12
            return struct.pack(">II",kind,length)+payload+struct.pack(">I",length)
        data = block(0x0a0d0d0a,struct.pack(">IHHq",0x1a2b3c4d,1,0,-1))
        opts = struct.pack(">HHB3xHHqI",9,1,0x8a,14,8,7,0)
        data += block(1,struct.pack(">HHI",1,0,65535)+opts)
        frame = ethernet(self.scope,b"ab")
        data += block(6,struct.pack(">IIIII",0,0,1024,len(frame),len(frame))+frame)
        self.assertEqual(next(records(data,self.scope)).time,8)
