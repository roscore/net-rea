import unittest
import struct
from dataclasses import replace
from fractions import Fraction

from net_rea.capture import Scope, records
from net_rea.examples import ethernet, pcap, pcapng

S = Scope("10.2.3.1", 12345, "10.2.3.2", 9999, "udp", "binary", True)
T = replace(S, protocol="tcp", size=4)


def stream(*parts, scope=T):
    return list(records(pcap([(1000000+i, ethernet(scope, b, n))
                              for i,(n,b) in enumerate(parts)]), scope))


class CaptureTest(unittest.TestCase):
    def test_ng_reassembly(self):
        data = pcapng([(1234567, ethernet(T, b"ab", 17)),
                       (1234589, ethernet(T, b"cdefgh", 19))])
        a,b = records(data, T)
        self.assertEqual((a.body, a.frames, a.time), (b"abcd", (1,2), Fraction(1234567,10**6)))
        self.assertEqual((b.body,b.frames), (b"efgh",(2,)))

    def test_stream_discontinuity(self):
        for n in (100, 102, 105):
            with self.assertRaisesRegex(ValueError, "TCP"):
                stream((100,b"abcd"), (n,b"efgh"))

    def test_stream_incomplete(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            stream((71,b"abcdef"))

    def test_wrap(self):
        self.assertEqual(stream((2**32-2,b"ab"),(0,b"cd"))[0].body,b"abcd")

    def test_target_filter(self):
        frames = [ethernet(replace(S, sport=1), b"x"), ethernet(T,b"x"),
                  ethernet(replace(S,dst="10.2.3.3"), b"x"), ethernet(S,b"yes")]
        packet, = records(pcap(list(enumerate(frames))), S)
        self.assertEqual(packet.frames, (4,))

    def test_scope(self):
        for kw in (dict(plaintext=False),dict(dst="1.1.1.1"),dict(dport=0),
                   dict(protocol="tcp"),dict(src=S.dst),dict(dport=443)):
            with self.assertRaises(ValueError):
                replace(S, **kw)

    def test_excluded(self):
        for data in (b"\x16\x03\x03\x00\x0e", b"\x17\x03\x01xx",
                     b"GET / HTTP/1.1\r\nCookie: x", b'{"token":"sample"}'):
            with self.assertRaisesRegex(ValueError, "excluded"):
                stream((0,data),scope=S)
        with self.assertRaisesRegex(ValueError, "excluded"):
            stream((1,b"\x16"), (2,b"\x03\x01x"))
        with self.assertRaisesRegex(ValueError, "excluded"):
            stream((1,b"\x16"), (2,b"\x03\x01x"), scope=replace(T,size=2))

    def test_vlan(self):
        packet = ethernet(S,b"vlan")
        tagged = packet[:12]+b"\x81\x00\x00\x03"+packet[12:]
        self.assertEqual(next(records(pcap([(9,tagged)]),S)).body, b"vlan")

    def test_duplicate_connection(self):
        syn = bytearray(ethernet(T,b""))
        syn[47] = 2
        with self.assertRaisesRegex(ValueError,"ambiguous TCP"):
            list(records(pcap([(1,syn),(2,syn)]),T))

    def test_fragments(self):
        frame = bytearray(ethernet(S,b"test"))
        frame[20] = 32
        with self.assertRaisesRegex(ValueError, "fragment"):
            list(records(pcap([(0,frame)]),S))

    def test_malformed(self):
        for bad in (b"junk", pcap([(1,ethernet(S,b"abc"))])[:-1],
                    pcapng([(1,ethernet(S,b"abc"))])[:-1]):
            with self.assertRaises(ValueError):
                list(records(bad,S))

    def test_big_endian_ns(self):
        frame = ethernet(S,b"abc")
        data = struct.pack(">IHHIIIIIIII", 0xa1b23c4d, 2, 4, 0, 0, 65535, 1,
                           10, 55, len(frame), len(frame)) + frame
        self.assertEqual(next(records(data,S)).time, 10+Fraction(55,10**9))
