"""Run one warmup and seven measured cases per image size."""
import csv
from pathlib import Path
import statistics
import tempfile
from time import perf_counter
from traceweave import analyze, demo, verify, digest
from gap_carver import sha, sample


def benchmark():
    with tempfile.TemporaryDirectory() as tmp, open("timings.csv","x",newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["MiB","trial","seconds","MiB_per_second"])
        root = Path(tmp)
        demo(root / "demo")
        image = root / "demo/disk.raw"
        logs = list((root / "demo").glob("*.txt"))
        for size in [1, 8, 32]:
            with image.open("ab") as f:
                f.truncate(size * 1024**2)
            original = digest(image)
            times = []
            for trial in range(8):
                with tempfile.TemporaryDirectory(dir=root) as tmpout:
                    start = perf_counter()
                    case = analyze(image, logs, Path(tmpout) / "case")
                    elapsed = perf_counter() - start
                    if [f["sha256"] for f in case["files"]] != [sha(sample(37))]:
                        raise RuntimeError("Recovery failed")
                    if digest(image) != original or len(case["operations"]) != 2:
                        raise RuntimeError("Input or timeline mismatch")
                    if trial:
                        times.append(elapsed)
                        writer.writerow([size,trial,elapsed,size/elapsed])
            median = statistics.median(times)
            print(size, "MiB: min / median / max (ms)",
                  [round(t*1000,2) for t in (min(times),median,max(times))],
                  "MiB/s", round(size/median,2))


if __name__ == "__main__":
    benchmark()
