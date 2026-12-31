import ast
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from dataclasses import replace
from fractions import Fraction

from net_rea import analyze, Reject
from net_rea.__main__ import main
from net_rea.capture import Record
from net_rea.examples import BASE, ethernet, fixture, pcap
from net_rea.labels import load_labels, match
from net_rea.simulator import Receiver, verify


class AnalysisTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.capture, self.labels, self.scope = fixture(self.root, "lamp")
        self.out = self.root / "analysis"

    def run_analysis(self, window=200):
        return analyze(self.capture, self.labels, self.scope, self.out, window)

    def driver(self):
        source = (self.out / "driver.py").read_text(encoding="utf8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                self.assertTrue(all(alias.name in {"json","binascii"} for alias in node.names))
            if isinstance(node, ast.ImportFrom):
                self.assertIn(node.module, {"fractions", "functools", "operator"})
        namespace = {}
        exec(source, namespace)
        return namespace["encode"]

    def report(self):
        return (self.out / "report.md").read_text(encoding="utf8")

    def packets(self, bodies):
        self.capture.write_bytes(pcap([((BASE+i)*1000000+30000, ethernet(self.scope, body))
                                       for i, body in enumerate(bodies)]))

    def test_window_and_previous_driver(self):
        self.run_analysis(30)
        self.assertEqual(verify("lamp", self.driver()), (4, 8))
        with self.assertRaisesRegex(Reject, "no forward match"):
            self.run_analysis(29)
        self.assertIn("frame 1", self.report())
        with self.assertRaises(ValueError):
            self.driver()("brightness", 0, sequence=2)

    def test_prior_only(self):
        with self.assertRaisesRegex(Reject, "frame 11"):
            match([(2,1,"a",1)], [Record(Fraction(199,100), (11,), b"x")], 100, [])

    def test_reused(self):
        with self.assertRaisesRegex(Reject, "reuses.*frame 3"):
            match([(1,1,"a",0),(1,2,"a",1)], [Record(1,(3,),b"")], 1, [])

    def test_two_candidates(self):
        data = self.capture.read_bytes()
        self.capture.write_bytes(data[:24]+data[24:86]+data[24:])
        with self.assertRaisesRegex(Reject, "ambiguous.*frame 1, frame 2"):
            self.run_analysis()

    def test_tied_checksums(self):
        self.scope = replace(self.scope, prefix=b"\x80")
        self.packets([bytes([128, x, 128+x]) for x in (0,75,20,100,10,75,40,90)])
        with self.assertRaisesRegex(Reject, "tied.*SUM8, XOR8"):
            self.run_analysis()
        self.assertIn("frame 8", self.report())

    def test_ambiguous_fields(self):
        self.packets([bytes([165, x, x*2, (165+3*x) % 256])
                      for x in (0,75,20,100,10,75,40,90)])
        with self.assertRaisesRegex(Reject, "ambiguous field"):
            self.run_analysis()
        self.assertEqual(self.report().count("leave-one-out 8/8"), 2)

    def test_do_not_replay_unknowns(self):
        self.scope = replace(self.scope, prefix=b"")
        with self.assertRaisesRegex(Reject, "unresolved"):
            self.run_analysis()
        self.assertIn("unexplained constant", self.report())
        self.assertNotIn("165", (self.out / "driver.py").read_text())

    def test_corrupt_observation(self):
        data = bytearray(self.capture.read_bytes())
        data[-1] ^= 16
        self.capture.write_bytes(data)
        with self.assertRaisesRegex(Reject, "no supported"):
            self.run_analysis()
        self.assertIn("SUM8 rejected by [frame 8]", self.report())

    def test_no_state_or_private_values_in_report(self):
        self.run_analysis()
        for text in ("192.168", "brightness", "1700000000", "45000", "0xa5", "a515", "lamp.pcap"):
            self.assertNotIn(text, self.report())

    def test_unsafe_json(self):
        self.scope = replace(self.scope, format="json", prefix=b"", keys=("level",))
        for raw in (b'{"level":42,"user":"TEST_PRIVATE"}', b'{"level":true}',
                    b'{"level":1,"level":2}', b'{"level":"TEST_PRIVATE"}',
                    b'{"level":1,"password":"TEST_PRIVATE"}', b'{"level":1.5}'):
            self.packets([raw])
            with self.assertRaises(Reject):
                self.run_analysis()
            self.assertIn("frame 1", self.report())
            self.assertNotIn("TEST_PRIVATE", self.report())

    def test_distinct_actions(self):
        self.labels.write_text(self.labels.read_text().replace("brightness", "other", 1))
        with self.assertRaisesRegex(Reject, "multiple action"):
            self.run_analysis()

    def test_label_errors(self):
        for content in ("", "timestamp,value,action\n1,1,x\n1.1,hello,x",
                        "timestamp,action,value\n1,secret,5", "timestamp,action,value\n1,x,1,2"):
            self.labels.write_text(content)
            with self.assertRaisesRegex(Reject, "invalid label"):
                self.run_analysis()

    def test_exact_sorted_json_labels(self):
        label = self.root / "test.json"
        label.write_text('[{"timestamp":1700000000.000000001,"value":1,"action":"x"},'
                         '{"timestamp":1700000000,"value":2,"action":"x"}]')
        first, second = load_labels(label)
        self.assertEqual(second[0]-first[0], Fraction(1,10**9))
        self.assertEqual(first[1], 2)

    def test_wrong_encode_parameters(self):
        self.run_analysis()
        encode = self.driver()
        for args in [("brightness",True,5), ("brightness",1,False), ("other",1,5),
                     ("brightness", -2, 10), ("brightness",4,None), ("brightness",1,256)]:
            with self.assertRaises(ValueError):
                encode(*args[:2],sequence=args[2])

    def test_fan_and_bad_driver(self):
        self.capture, self.labels, self.scope = fixture(self.root,"fan")
        self.run_analysis()
        encode = self.driver()
        self.assertEqual(verify("fan",encode), (4,8))
        self.assertIn("frame 15, frame 16", self.report())
        with self.assertRaises(RuntimeError):
            verify("fan",lambda a,v,sequence: encode(a,0,sequence=sequence))
        with self.assertRaises(RuntimeError):
            verify("lamp",lambda a,v,sequence: b"\xa5\x00\x00\xa5")

    def test_malformed_receiver_input(self):
        fan = Receiver("fan",90)
        for payload in (b'[["seq",90],["speed",0]]\n', b'{"seq":90,"speed":0,"speed":25}\n',
                        b'{"speed":true,"seq":90}\n', b'{"seq":90,"speed":16}\n'):
            self.assertFalse(fan.accept(payload))
            self.assertEqual(fan.state,(90,None))

    def test_deterministic_artifacts(self):
        self.run_analysis()
        def snapshot():
            return {p.name:p.read_bytes() for p in self.out.rglob("*") if p.is_file()}
        before = snapshot()
        self.run_analysis()
        self.assertEqual(snapshot(),before)

    def test_identical_values_rejected(self):
        self.labels.write_text("timestamp,action,value\n" +
                               "".join(f"{BASE+i},brightness,7\n" for i in range(8)))
        with self.assertRaisesRegex(Reject, "insufficient distinct.*frame 1"):
            self.run_analysis()

    def test_cli(self):
        args = ["analyze","--capture",str(self.capture),"--labels",str(self.labels),
                "--source",self.scope.src,"--target",self.scope.dst,"--source-port","45000",
                "--target-port","7000","--format","binary","--protocol","udp",
                "--prefix","a5","--out",str(self.out)]
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(args)
            self.assertEqual(main(args+["--known-plaintext"]),0)
            self.assertEqual(main(args+["--known-plaintext","--window-ms","1"]),2)
            for name in ("fan","lamp"):
                self.assertEqual(main(["demo","--device",name,"--out",str(self.root/name)]),0)
