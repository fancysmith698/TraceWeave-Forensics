"""TraceWeave: read-only analysis of classroom raw images and transaction logs."""
import argparse
import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
import re
import shutil
import tempfile

from gap_carver import carve, layout, sample, sha


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def events_from(path):
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) not in (4, 5):
            raise ValueError(f"Invalid field count at {path.name}:{number}")
        label, time, actor = parts[:3]
        datetime.strptime(time, "%H:%M:%S")
        op = ""
        if len(parts) == 5:
            match = re.fullmatch(r"Operation ([\w.-]+)", parts[3])
            if not match:
                raise ValueError(f"Invalid operation at {path.name}:{number}")
            op = match[1]
        yield dict(source=path.name, line=number, label=label, time=time,
                   actor=actor, operation=op, message=parts[-1])


def correlate(events, table):
    groups = defaultdict(list)
    for event in events:
        if event["operation"]:
            groups[event["operation"]].append(event)
    results = []
    for op, group in sorted(groups.items()):
        requests = [e for e in group if e["actor"] != table and
                    e["message"].rstrip(".") == "Requested deletion of all records in " + table]
        outcomes = set()
        for event in group:
            if event["actor"] == table:
                outcomes.update(re.findall(r"\((COMMIT|ROLLBACK)\)", event["message"]))
        status = "unresolved"
        if len(outcomes) > 1 or len(requests) > 1:
            status = "conflict"
        elif len(requests) == 1 and outcomes:
            status = next(iter(outcomes))
        results.append(dict(operation=op, requester=", ".join(e["actor"] for e in requests),
                            status=status, refs=[e["label"] for e in group]))
    return results


def html_table(rows, keys):
    head = "".join(f"<th>{escape(key.title())}</th>" for key in keys)
    cells = []
    for row in rows:
        values = "".join(f"<td>{escape(str(row[key]))}</td>" for key in keys)
        cells.append("<tr>" + values + "</tr>")
    return "<table><tr>" + head + "</tr>" + "".join(cells) + "</table>"


def render(case):
    page = ['<!doctype html><meta charset="utf-8"><title>TraceWeave case</title>',
            '<style>body{max-width:1080px;margin:40px auto;padding:0 25px;font:16px/1.55 '
            'Segoe UI,sans-serif;color:#173148}table{border-collapse:collapse;width:100%;'
            'font-size:14px}th,td{padding:9px;text-align:left;border-bottom:1px solid #ccd7df;'
            'overflow-wrap:anywhere}th{background:#e3f1ef}h2{margin-top:32px;color:#086b64}'
            'td:last-child{max-width:400px}</style>', '<h1>TraceWeave case report</h1>',
            escape(case["utc"]) + " &nbsp; / &nbsp; " + escape(case["mode"]) + " search"]
    for title, field, keys in [
        ("Transaction findings", "operations", ["operation","requester","status","refs"]),
        ("Recovered files", "files", ["file","ranges","sha256"]),
        ("Timeline", "events", ["time","label","source","line","actor","operation","message"]),
        ("Verified input copies", "inputs", ["name","bytes","sha256"])]:
        page.append(f"<h2>{title}</h2>")
        page.append(html_table(case[field], keys) if case[field] else "<p>No entries.</p>")
    page.append(f"<p>Candidate validations: {case['tests']}. Ranges use exclusive end offsets. "
                "Events use the supplied clock. Equal timestamps do not establish order.</p>")
    return "\n".join(page)


def analyze(image, logs, output, mode="both", table="contacts_db.contacts"):
    sources = [image, *logs]
    if output.exists():
        raise FileExistsError(output)
    if len({x.name.casefold() for x in sources}) != len(sources):
        raise ValueError("Use unique source basenames")
    if any(not path.is_file() for path in sources):
        raise ValueError("Only regular input files are supported")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        case_dir = Path(temp) / "case"
        inputs = case_dir / "inputs"
        inputs.mkdir(parents=True)
        case = dict(utc=datetime.now(timezone.utc).isoformat(), mode=mode, table=table,
                    inputs=[], events=[], files=[])
        for src in sources:
            before = digest(src)
            copied = inputs / src.name
            shutil.copyfile(src, copied)
            if digest(copied) != before or digest(src) != before:
                raise ValueError("Acquisition mismatch: " + src.name)
            case["inputs"].append(dict(name=src.name, bytes=copied.stat().st_size, sha256=before))
        for src in logs:
            case["events"].extend(events_from(inputs / src.name))
        case["events"].sort(key=lambda e: (e["time"], e["source"], e["line"]))
        case["operations"] = correlate(case["events"], table)
        disk = (inputs / image.name).read_bytes()
        hits, case["tests"] = carve(disk, mode)
        for index, (data, start, cut, tail) in enumerate(hits):
            name = f"recovery-{index:03}.png"
            (case_dir / name).write_bytes(data)
            ranges = [[start, start + cut]]
            if tail is not None:
                ranges.append([tail, tail + len(data) - cut])
            case["files"].append(dict(file=name, ranges=ranges, sha256=sha(data)))
        (case_dir / "case.json").write_text(json.dumps(case, indent=2), encoding="utf-8")
        (case_dir / "report.html").write_text(render(case), encoding="utf-8")
        hashes = {p.relative_to(case_dir).as_posix(): digest(p)
                  for p in sorted(case_dir.rglob("*")) if p.is_file()}
        for entry in case["inputs"]:
            if hashes["inputs/" + entry["name"]] != entry["sha256"]:
                raise ValueError("Working copy changed")
        (case_dir / "manifest.json").write_text(json.dumps(hashes, indent=2), encoding="utf-8")
        case_dir.rename(output)
    return case


def verify(folder):
    manifest = folder / "manifest.json"
    expected = json.loads(manifest.read_text(encoding="utf-8"))
    actual = {p.relative_to(folder).as_posix(): digest(p) for p in folder.rglob("*")
              if p.is_file() and p != manifest}
    if not expected or expected != actual:
        raise ValueError("Case contents differ from manifest")
    print("Verified", len(actual), "files. Manifest SHA-256:", digest(manifest))


def demo(folder):
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "disk.raw").write_bytes(layout(sample(37), "reverse", 1024, 4, 37))
    (folder / "app.txt").write_text(
        "A1 | 12:01:01 | Agent | Operation Q1 | Requested deletion of all records in contacts_db.contacts.\n"
        "J1 | 12:01:03 | Batch | Operation Q2 | Requested deletion of all records in contacts_db.contacts.\n",
        encoding="utf-8")
    (folder / "db.txt").write_text(
        "D1 | 12:01:02 | contacts_db.contacts | Operation Q1 | Cancelled (ROLLBACK).\n"
        "D2 | 12:01:04 | contacts_db.contacts | Operation Q2 | Saved (COMMIT).\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for cmd in ("demo", "verify"):
        commands.add_parser(cmd).add_argument("folder", type=Path)
    scan = commands.add_parser("analyze")
    scan.add_argument("image", type=Path)
    scan.add_argument("output", type=Path)
    scan.add_argument("logs", nargs="*", type=Path)
    scan.add_argument("--mode", choices=("contiguous","forward","both"), default="both")
    scan.add_argument("--table", default="contacts_db.contacts")
    args = parser.parse_args()
    try:
        if args.command == "demo":
            demo(args.folder)
        elif args.command == "verify":
            verify(args.folder)
        else:
            case = analyze(args.image, args.logs, args.output, args.mode, args.table)
            print(len(case["files"]), "recovered files.", case["operations"])
            verify(args.output)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
