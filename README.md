# fslite — Integrity Verification and File Carving

A small digital forensics command-line tool built for the *Advanced Digital
Forensics* course.  It implements two functions, both drawn directly from the
lecture material:

1. **Integrity verification** — SHA-256 hashing, forensic acquisition with a
   provenance record, image re-verification, and content comparison between a
   recovered object and a reference file.
2. **File carving** — header/footer signature carving with structural
   validation, plus **bi-fragmentation gap carving (BGC)** for files broken
   into exactly two pieces.

Python 3, standard library only.  Pillow is needed only by the sample-data
generator, not by the tool itself.

> All data under `data/` is **synthetic teaching data** produced by
> `tests/make_data.py`.  It is not real case evidence.

## Repository

Public repository URL: <https://github.com/pdEufiDK72Ep/forensics-lite>

## Quick start

```bash
# 1. generate the synthetic evidence
python tests/make_data.py

# 2. run the tests
python -m unittest discover -s tests

# 3. reproduce the full demonstration (writes out/run_transcript.txt)
python tests/run_demo.py
```

## Commands

### verify — integrity verification

```bash
python fslite.py verify hash --file data/source_document.txt
python fslite.py verify acquire --input data/source_document.txt --output out/source.img
python fslite.py verify image --image out/source.img --sha256 <recorded-digest>
python fslite.py verify compare --reference data/originals/original.png \
                                --candidate out/bgc/bgc_png_00047200.png
```

`acquire` copies sequentially, hashes while reading, then re-hashes the
destination independently; a mismatch aborts the operation.  A
`.provenance.json` sidecar records source, destination, block size, digest,
timestamp, and method.  `compare` reports a match together with an explicit
statement of what a match does and does not support.

### carve — file carving

```bash
python fslite.py carve signatures --image data/exam_image.img --out out/carved
python fslite.py carve bgc --image data/exam_image.img --out out/bgc \
                           --type png --block-size 512 --max-gap-blocks 6
```

`signatures` recovers contiguous files and writes `carve_report.json`.
`bgc` removes *G* whole blocks at each block-aligned position between a header
and a footer, re-validates the reassembled candidate, and writes
`bgc_report.json`.  Neither mode emits a file unless a structural validator
accepts it.

## Structure

```
fslite.py              CLI entry point
core/integrity.py      hashing, acquisition, verification, comparison
core/carving.py        validators, signature carving, gap carving
tests/make_data.py     synthetic evidence generator
tests/test_fslite.py   regression tests
tests/run_demo.py      reproducible demonstration transcript
data/                  generated synthetic evidence + originals
out/                   reports and recovered files
report/                report source (HTML) and PDF
```

## What a result does and does not establish

A matching SHA-256 value shows that two files have identical content.  It does
not establish who created the content, when it was created, how it reached the
examined medium, or whether it is admissible.  A carved object that passes
structural validation is a recovered candidate whose internal structure is
intact; recovery does not by itself prove that the object is the original file
from the case.  Both limits are stated in the JSON output and in the report.
