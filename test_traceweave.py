import unittest
import tempfile
from pathlib import Path
from traceweave import analyze, correlate, demo, verify
from gap_carver import carve, layout, sample


class TestCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "data"
        self.out = self.root / "result"
        demo(self.source)
        self.logs = [self.source / "db.txt", self.source / "app.txt"]

    def run_case(self):
        return analyze(self.source / "disk.raw", self.logs, self.out)

    def test_layouts(self):
        for seed in (18, 19, 20):
            png = sample(seed)
            for split in range(1, 5):
                for gap in (1, 2, 4, 8):
                    for kind in ("forward", "reverse", "corrupt"):
                        disk = layout(png, kind, 512*split, gap, seed)
                        for mode in ("contiguous", "forward", "both"):
                            hits, _ = carve(disk, mode)
                            possible = (kind == "forward" and mode != "contiguous" or
                                        kind == "reverse" and mode == "both")
                            self.assertEqual([x[0] for x in hits], [png] if possible else [])
            for mode in ("contiguous", "forward", "both"):
                self.assertEqual(carve(layout(png, "contiguous", 512, 0, seed), mode)[0][0][0], png)

    def test_replay(self):
        before = {p:p.read_bytes() for p in self.source.iterdir()}
        case = self.run_case()
        self.assertTrue(all(p.read_bytes() == data for p, data in before.items()))
        disk = before[self.source / "disk.raw"]
        self.assertEqual(b"".join(disk[a:b] for a,b in case["files"][0]["ranges"]), sample(37))
        self.assertEqual([op["status"] for op in case["operations"]], ["ROLLBACK","COMMIT"])
        verify(self.out)

    def test_tamper(self):
        self.run_case()
        (self.out / "recovery-000.png").write_bytes(b"x")
        with self.assertRaises(ValueError):
            verify(self.out)

    def test_conflict(self):
        case = self.run_case()
        events = case["events"]
        self.assertEqual(correlate(events[:1],case["table"])[0]["status"],"unresolved")
        extra = dict(events[1], message="Saved (COMMIT)")
        self.assertEqual(correlate(events+[extra],case["table"])[0]["status"],"conflict")

    def test_malformed(self):
        self.logs[0].write_text("bad row")
        with self.assertRaises(ValueError):
            self.run_case()
        self.assertFalse(self.out.exists())

    def test_no_overwrite(self):
        self.run_case()
        with self.assertRaises(FileExistsError):
            self.run_case()

    def test_empty_and_truncated(self):
        for disk in (b"",bytes(2048),sample(18)[:-1]):
            self.assertEqual(carve(disk)[0],[])

    def test_multiple(self):
        disk = bytes(layout(sample(12),"forward",512,1,12) +
                     layout(sample(15),"reverse",1024,2,15))
        self.assertEqual([x[0] for x in carve(disk)[0]], [sample(12),sample(15)])


if __name__ == "__main__":
    unittest.main()
