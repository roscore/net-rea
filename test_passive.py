import struct
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from net_rea import analyze
from net_rea.examples import BASE, ethernet, fixture, pcap
from net_rea.passive import announcements, destinations


class PassiveTest(unittest.TestCase):
    def test_only_selected_device_multicast(self):
        with TemporaryDirectory(dir=".") as tmp:
            root = Path(tmp)
            capture, labels, scope = fixture(root,"lamp")
            mdns, ssdp = destinations(scope.dst)
            dns = (struct.pack("!6H",0,0x8400,0,1,0,0) + b"\x07_sample\x04_tcp\x05local\0" +
                   struct.pack("!HHIH",12,1,120,10) + b"\x07EXAMPLE\xc0\x0c")
            notify = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                      b"NT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: EXAMPLE-ID\r\n\r\n")
            items = [(mdns,dns),(ssdp,notify),(replace(mdns,src=scope.src),dns),
                     (mdns,dns[:12]),(ssdp,notify.replace(b"alive",b"byebye")),
                     (ssdp,notify.replace(b"USN:",b"Authorization:"))]
            data = pcap([((BASE+10+i)*10**6,ethernet(flow,body))
                         for i,(flow,body) in enumerate(items)])
            self.assertEqual(len(list(announcements(data,scope.dst))),2)
            capture.write_bytes(capture.read_bytes()+data[24:])
            out = root/"out"
            analyze(capture,labels,scope,out)
            self.assertNotIn("mDNS",(out/"report.md").read_text())
            original = (out/"driver.py").read_bytes()
            analyze(capture,labels,scope,out, passive=True)
            report = (out/"report.md").read_text(encoding="utf8")
            self.assertIn("mDNS",report)
            self.assertIn("SSDP",report)
            self.assertIn("frame 9",report)
            self.assertIn("frame 10",report)
            self.assertNotIn("EXAMPLE",report)
            self.assertNotIn("frame 11",report)
            self.assertEqual((out/"driver.py").read_bytes(),original)
