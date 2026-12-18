"""Two-fragment PNG carving lab. Run with Python 3.9+; no third-party packages."""
import argparse
import csv
import hashlib
from pathlib import Path
import random
import struct
import zlib

BLOCK = 512
SIGNATURE = bytes.fromhex("89504e470d0a1a0a")
END = bytes.fromhex("0000000049454e44ae426082")


def chunk(kind, payload):
    checksum = zlib.crc32(kind + payload)
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", checksum)


def sample(seed):
    rng = random.Random(seed)
    rows = b"".join(b"\x00" + rng.randbytes(48) for _ in range(48))
    header = struct.pack(">IIBBBBB", 48, 48, 8, 0, 0, 0, 0)
    return SIGNATURE + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows, 0)) + END


def valid(data):
    """Strict lab profile: 8-bit grayscale, one IDAT, filter 0, no extra chunks."""
    if not data.startswith(SIGNATURE) or len(data) < 57:
        return False
    width, height = struct.unpack_from(">II", data, 16)
    if not (1 <= width <= 1024 and 1 <= height <= 1024):
        return False
    if data[24:29] != bytes([8, 0, 0, 0, 0]) or data[8:33] != chunk(b"IHDR", data[16:29]):
        return False
    if data[33:-12] != chunk(b"IDAT", data[41:-16]) or not data.endswith(END):
        return False
    expected = (width + 1) * height
    decoder = zlib.decompressobj()
    try:
        rows = decoder.decompress(data[41:-16], expected + 1)
    except zlib.error:
        return False
    return (decoder.eof and not decoder.unused_data and len(rows) == expected
            and not any(rows[::width + 1]))


def carve(disk, mode="both"):
    """Return (validated bytes, header offset, prefix length, suffix offset), attempts."""
    ends = []
    pos = disk.find(END)
    while pos >= 0:
        ends.append(pos + len(END))
        pos = disk.find(END, pos + 1)
    attempts = 0
    hits = []
    for h in range(0, len(disk) - 40, BLOCK):
        if disk[h:h+8] != SIGNATURE or disk[h+37:h+41] != b"IDAT":
            continue
        size = 57 + struct.unpack_from(">I", disk, h+33)[0]
        if size > len(disk):
            continue
        if h + size <= len(disk):
            attempts += 1
            whole = disk[h:h+size]
            if valid(whole):
                hits.append((whole, h, size, None))
                continue
        if mode == "contiguous":
            continue
        for end in ends:
            for cut in range(BLOCK, min(size, len(disk)-h+1), BLOCK):
                tail = end - (size - cut)
                if tail < 0 or tail % BLOCK:
                    continue
                forward = tail > h + cut
                reverse = end <= h and mode == "both"
                if not (forward or reverse):
                    continue
                attempts += 1
                candidate = disk[h:h+cut] + disk[tail:end]
                if valid(candidate):
                    hits.append((candidate, h, cut, tail))
    return hits, attempts


def layout(original, case, cut, gap, seed):
    disk = bytearray(random.Random(seed + 100).randbytes(BLOCK * 32))
    head = 2 * BLOCK
    tail = head + cut + gap * BLOCK
    if case == "contiguous":
        tail = head + cut
    if case == "reverse":
        tail = 2 * BLOCK
        head = tail + ((len(original)-cut+BLOCK-1)//BLOCK + gap) * BLOCK
    disk[head:head+cut] = original[:cut]
    disk[tail:tail+len(original)-cut] = original[cut:]
    if case == "corrupt":
        disk[tail+5] ^= 1
    return bytes(disk)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def experiment(folder):
    folder.mkdir(parents=True, exist_ok=False)
    records = []
    for seed in (18, 19, 20):
        original = sample(seed)
        assert len(original) == 2420 and valid(original)
        for case in ("contiguous", "forward", "reverse", "corrupt"):
            cuts = (1,) if case == "contiguous" else range(1, 5)
            gaps = (0,) if case == "contiguous" else (1, 2, 4, 8)
            for split in cuts:
                for gap in gaps:
                    disk = layout(original, case, split*BLOCK, gap, seed)
                    for mode in ("contiguous", "forward", "both"):
                        hits, tries = carve(disk, mode)
                        exact = sum(sha(hit[0]) == sha(original) for hit in hits)
                        records.append([seed, case, split, gap, mode, tries, exact,
                                        len(hits)-exact, sha(original)])
                        if (seed, case, split, gap, mode) == (18, "reverse", 2, 4, "both"):
                            (folder / "example.raw").write_bytes(disk)
                            (folder / "original.png").write_bytes(original)
                            (folder / "recovered.png").write_bytes(hits[0][0])
                            print("Example h, cut, tail:", hits[0][1:], sha(original))
    with (folder / "results.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["seed","case","split_blocks","gap_blocks","mode","tests",
                         "exact","wrong","original_sha256"])
        writer.writerows(records)
    for case in ("contiguous", "forward", "reverse", "corrupt"):
        for mode in ("contiguous", "forward", "both"):
            rows = [r for r in records if r[1] == case and r[4] == mode]
            print(case, mode, "cases", len(rows), "exact", sum(r[6] for r in rows),
                  "wrong", sum(r[7] for r in rows), "tests", sum(r[5] for r in rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New output directory")
    parser.add_argument("--image", type=Path, help="Read a small lab image instead of running the suite")
    args = parser.parse_args()
    if args.image is None:
        experiment(args.output)
    else:
        hits, attempts = carve(args.image.read_bytes())
        args.output.mkdir(parents=True, exist_ok=False)
        for index, (data, h, cut, tail) in enumerate(hits):
            (args.output / f"hit-{index}.png").write_bytes(data)
            print("Header, prefix length, suffix, SHA-256:", h, cut, tail, sha(data))
        print(len(hits), "matches in", attempts, "tests")
