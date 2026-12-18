# TraceWeave Forensics

TraceWeave is a small, offline Python tool for verified file copies, two-fragment PNG recovery and transaction-log review. Use Python 3.11 or later. No third-party packages are needed.

## Run the synthetic demonstration

From the directory containing the scripts, use new names for the demo and case directories.

    python traceweave.py demo demo
    python traceweave.py analyze demo/disk.raw case01 demo/app.txt demo/db.txt
    python traceweave.py verify case01

Open case01/report.html locally. Expect one recovered PNG, Q1 rolled back and Q2 committed. The generated logs and PNG are independent teaching fixtures. The tool does not infer a causal link between them.

## Examine your own lab files

    python traceweave.py analyze sample.raw case02 --mode both

Pass optional UTF-8 logs after the output path and before options. Modes are contiguous, forward and both. Use --table to change the exact database actor name (default contacts_db.contacts). The pipe-delimited log format is:

    A1 | 12:01:01 | Agent | Operation Q1 | Requested deletion of all records in contacts_db.contacts.
    D1 | 12:01:02 | contacts_db.contacts | Operation Q1 | Cancelled (ROLLBACK).
    D2 | 12:01:03 | contacts_db.contacts | State check: 120 records.

Use one shared clock, one day and unique operation IDs. Only the documented request wording is recognized. Parenthesized COMMIT or ROLLBACK markers must come from the specified table actor. Conflicting outcomes or multiple matching requests are flagged. Records without an operation stay in the timeline. The database actor and labels are supplied by the logs and require independent authentication.

## Evidence and limits

Use static regular files with unique basenames. The program copies inputs into a new case, checks SHA-256 and writes recovered files, case.json, report.html and manifest.json. Ranges are zero-based with exclusive ends, in reconstruction order. Save the printed manifest digest separately and compare it on later verification. The manifest is unsigned and cannot by itself detect wholesale replacement. Preserve original evidence separately.

Use small lab images only. The image and hits are held in memory. Each PNG begins on a 512-byte boundary and occupies one or two runs. The supported profile is 8-bit non-interlaced grayscale, up to 1024 by 1024, filter 0, one IHDR, one IDAT and IEND. Both fragment starts must be aligned. The tool does not parse file systems or establish deletion status. Many candidate markers can make the exhaustive search slow. A structurally valid result can still have uncertain provenance.

## Tests and performance

    python -m unittest -v
    python gap_carver.py layouts
    python benchmark.py

The layout generator writes a new directory with a CSV of 441 mode runs and a reversed example. The benchmark creates timings.csv in the working directory and refuses to replace it. It times analyze() including copying, hashing, recovery and export. Each size uses one excluded warmup and seven measured trials. Reference measurements are in reference_timings.csv. Results depend on the host and cache state.

The carving method extends the bifragment gap search described in S. Garfinkel, Carving Contiguous and Fragmented Files with Fast Object Validation (2007), section 5.2.1. PNG structure follows https://www.w3.org/TR/2025/REC-png-3-20250624/.
