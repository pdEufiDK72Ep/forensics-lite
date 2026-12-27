# fslite

A small digital forensics command-line tool in Python 3.10+ (standard library only). It implements four functions: integrity verification, file-system and volume analysis, file carving (including bi-fragmentation gap carving), and timeline construction. Pillow is used only by the sample generator in `tests/`.

All data under `data/` is synthetic and produced by `tests/make_data.py`. Copies of the objects embedded in the images are kept in `data/originals/` so recovered bytes can be checked by hash.

Source: https://github.com/pdEufiDK72Ep/forensics-lite

## Run

```bash
python -m unittest discover -s tests
python tests/run_demo.py            # writes out/run_transcript.txt
python tests/bench.py               # writes out/bench_results.json
```

Regenerate the synthetic images with `python tests/make_data.py` (needs Pillow).

## Commands

```bash
python fslite.py verify hash --file data/source_document.txt
python fslite.py verify acquire --input data/source_document.txt --output out/source.img
python fslite.py verify image --image out/source.img --sha256 <digest>
python fslite.py verify compare --reference data/originals/original.png \
                                --candidate out/bgc/bgc_png_00047200.png

python fslite.py fs volume --image data/gpt.img --out out/volume.json
python fslite.py fs fat --image data/fat32.img --out out/fat.json
python fslite.py fs ntfs --image data/ntfs.img --out out/ntfs.json

python fslite.py carve signatures --image data/exam_image.img --out out/carved
python fslite.py carve bgc --image data/exam_image.img --out out/bgc \
                           --type png --block-size 512 --max-gap-blocks 6

python fslite.py timeline build --inputs out/fat.json out/ntfs.json \
                                --out out/timeline.json --csv out/timeline.csv
```

`verify acquire` reads sequentially, hashes while copying, checks the byte count and re-hashes the destination before writing a `.provenance.json` sidecar. It refuses to overwrite an existing image unless `--force` is passed. `fs` parses MBR/GPT headers and CRCs (512-byte and 4Kn sectors), FAT32 directory entries (including deleted entries, LFN checksums and FAT chains), and NTFS $MFT FILE records with fixups, $SI/$FN timestamps, data runs and timestomp indicators. `carve` validates file structure before writing any candidate; `carve bgc` removes whole blocks at aligned positions between a header and footer and re-validates the reassembly. `timeline` expands all available MACE timestamps from the module outputs, resolves time-only values against a reference date, and supports `--skew`, `--source-skew basename=seconds` and `--naive-offset seconds`; unparseable timestamps are counted in `unparsed_count`.

## Layout

```
fslite.py              CLI
core/integrity.py      hashing, acquisition, verification, comparison
core/volume.py         MBR and GPT
core/fat.py            FAT32 BPB, FAT chains, directory entries
core/ntfs.py           $MFT records, attributes, data runs
core/carving.py        validators, signature carving, gap carving
core/timeline.py       merged timeline
core/util.py           JSON and timestamp helpers
data/                  synthetic images, originals, source document
tests/                 generator, unit tests, demo runner, benchmark
out/                   command outputs, transcript, benchmark results
```

A matching SHA-256 proves identical content between the two files compared, not authorship, timing, or admissibility. A carved object that passes validation is a structurally intact candidate, not proof of its original name or deletion time.
