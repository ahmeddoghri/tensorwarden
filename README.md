# tensorwarden

**ML checkpoint supply-chain scanner.**

Inspect SafeTensors, pickle opcodes, and checkpoint archives before model artifacts reach a loader.

![tensorwarden cover](demo/cover.png)

![tensorwarden workbench](demo/dashboard.png)

## What ships

- SafeTensors header, dtype, shape, offset, overlap, and duplicate-name checks
- Static pickle opcode disassembly that never calls `pickle.load`
- ZIP/PyTorch-like archive traversal, expansion-ratio, and nested-pickle checks
- Real-file CLI scanner, JSON API, visual workbench, Docker, tests, and CI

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

## Scope

Static preflight reduces risk but does not replace cryptographic hashes, signed provenance, sandboxed conversion, least-privilege loading, or runtime isolation.

## Test

```bash
python -m unittest discover -s tests -v
```

MIT licensed.
