import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


class LampTest(unittest.TestCase):
    def test_udp_capture_to_encoder(self):
        from net_rea.examples import fixture
        from net_rea import analyze

        with TemporaryDirectory(dir=".") as tmp:
            capture, labels, scope = fixture(Path(tmp), "lamp")
            out = Path(tmp) / "out"
            analyze(capture, labels, scope, out)
            namespace = {}
            exec((out / "driver.py").read_text(), namespace)
            packet = namespace["encode"]("brightness", 37, sequence=80)
            self.assertEqual(packet, bytes([0xA5, 80, 74, 63]))
            self.assertIn("frame 1", (out / "report.md").read_text())
