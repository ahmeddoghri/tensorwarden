# tensorwarden

[![tests](https://github.com/ahmeddoghri/tensorwarden/actions/workflows/tests.yml/badge.svg)](https://github.com/ahmeddoghri/tensorwarden/actions/workflows/tests.yml) [![case study](https://img.shields.io/badge/case%20study-adoghri.com-e0703e)](https://adoghri.com/project-57.html)

**ML checkpoint supply-chain scanner.**

Inspect SafeTensors, pickle opcodes, and checkpoint archives before model artifacts reach a loader.

![tensorwarden cover](demo/cover.png)

![tensorwarden workbench](demo/dashboard.png)

## What ships

- SafeTensors header, dtype, shape, offset, overlap, and duplicate-name checks
- Static pickle opcode disassembly that never calls `pickle.load`
- ZIP/PyTorch-like archive traversal, expansion-ratio, and nested-pickle checks
- Real-file CLI scanner, JSON API, visual workbench, Docker, tests

## Run it end to end

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -e .
tensorwarden demo
tensorwarden scan model.safetensors
tensorwarden serve
```

Open <http://127.0.0.1:8090>.

## Demo result

Three real byte streams enter the scanner. The valid SafeTensors file is accepted; a pickle containing global-call and reduce opcodes and a ZIP checkpoint with a traversal member are quarantined.

## Current basis

- [PyTorch SafeTensors project](https://pytorch.org/projects/safetensors/)
- [Hugging Face SafeTensors documentation](https://huggingface.co/docs/safetensors/main/index)

## Update: fixed a backslash-based zip-slip bypass

The archive path-traversal check parsed ZIP member names with
`PurePosixPath`, which only splits paths on forward slashes. A zip-slip
payload using backslashes instead — exactly how real zip-slip exploits
routinely target Windows extractors, and how `.pt`/`.pth` checkpoint
consumers can actually run — parsed as a single, harmless-looking path
component and slipped past both the `".."` check and the absolute-path
check completely undetected.

Verified directly: a ZIP member named `..\..\..\outside.bin` scanned as
`accept` with zero findings, and a Windows drive-letter absolute path
(`C:\Windows\System32\evil.dll`) did too — both were the exact class of
archive-escape attack this scanner exists to catch.

Fixed by normalizing backslashes to forward slashes before path parsing
and adding an explicit check for a drive-letter prefix. Forward-slash
traversal and legitimate nested archive members are unaffected.
`tests/test_zip_slip_backslash.py` covers all four cases; all
pre-existing tests and the published demo output are unaffected.

## Scope

Static preflight reduces risk but does not replace cryptographic hashes, signed provenance, sandboxed conversion, least-privilege loading, or runtime isolation.

## Test

```bash
python -m unittest discover -s tests -v
```

MIT licensed.
