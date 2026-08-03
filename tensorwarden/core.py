from __future__ import annotations

import base64
import io
import json
import math
import pickletools
import re
import struct
import zipfile
from pathlib import Path, PurePosixPath

_WINDOWS_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:[\\/]")


def _demo_artifacts() -> list[dict[str, str]]:
    header = json.dumps({"weight": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}).encode()
    safe = struct.pack("<Q", len(header)) + header + struct.pack("<ff", 1.0, 2.0)
    dangerous_pickle = b"cos\nsystem\n(S'echo blocked'\ntR."
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("../outside.bin", b"not allowed")
    return [
        {"name": "weights.safetensors", "data": base64.b64encode(safe).decode()},
        {"name": "legacy.pkl", "data": base64.b64encode(dangerous_pickle).decode()},
        {"name": "bundle.pt", "data": base64.b64encode(archive_buffer.getvalue()).decode()},
    ]


DEMO = {"artifacts": _demo_artifacts(), "max_bytes": 2_000_000}

DANGEROUS_PICKLE_OPS = {"GLOBAL", "STACK_GLOBAL", "REDUCE", "BUILD", "OBJ", "INST", "EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID"}
DTYPE_BYTES = {"BOOL": 1, "U8": 1, "I8": 1, "I16": 2, "U16": 2, "F16": 2, "BF16": 2, "I32": 4, "U32": 4, "F32": 4, "I64": 8, "U64": 8, "F64": 8}


def _finding(code: str, severity: str, message: str, location: str = "") -> dict:
    return {"code": code, "severity": severity, "message": message, "location": location}


def _scan_safetensors(data: bytes) -> tuple[list[dict], dict]:
    findings = []
    if len(data) < 8:
        return [_finding("truncated_header", "critical", "SafeTensors file is shorter than its length prefix")], {}
    header_length = struct.unpack("<Q", data[:8])[0]
    if header_length > 100_000_000 or 8 + header_length > len(data):
        return [_finding("invalid_header_length", "critical", "SafeTensors header length is outside the file")], {}
    duplicates = []

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                duplicates.append(key)
            result[key] = value
        return result

    try:
        header = json.loads(data[8 : 8 + header_length], object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return [_finding("invalid_json_header", "critical", str(error))], {}
    for key in duplicates:
        findings.append(_finding("duplicate_tensor_name", "high", "Duplicate JSON key in tensor header", key))
    data_size = len(data) - 8 - header_length
    intervals = []
    tensor_count = 0
    parameter_count = 0
    for name, spec in header.items():
        if name == "__metadata__":
            continue
        tensor_count += 1
        try:
            dtype = spec["dtype"]
            shape = spec["shape"]
            start, end = spec["data_offsets"]
            elements = math.prod(shape)
            expected = elements * DTYPE_BYTES[dtype]
            if start < 0 or end < start or end > data_size:
                findings.append(_finding("offset_out_of_bounds", "critical", "Tensor byte range escapes the data section", name))
            if end - start != expected:
                findings.append(_finding("shape_byte_mismatch", "high", "Tensor shape does not match its byte range", name))
            intervals.append((start, end, name))
            parameter_count += elements
        except (KeyError, TypeError, ValueError):
            findings.append(_finding("invalid_tensor_metadata", "high", "Tensor metadata is incomplete or invalid", name))
    for previous, current in zip(sorted(intervals), sorted(intervals)[1:]):
        if current[0] < previous[1]:
            findings.append(_finding("overlapping_tensors", "critical", "Tensor byte ranges overlap", f"{previous[2]} / {current[2]}"))
    return findings, {"format": "safetensors", "tensors": tensor_count, "parameters": parameter_count, "data_bytes": data_size}


def _scan_pickle(data: bytes, location: str = "") -> tuple[list[dict], dict]:
    findings = []
    opcodes = []
    try:
        for opcode, argument, position in pickletools.genops(data):
            opcodes.append(opcode.name)
            if opcode.name in DANGEROUS_PICKLE_OPS:
                detail = f"{opcode.name} {argument or ''}".strip()
                findings.append(_finding("executable_pickle_opcode", "critical", detail, f"{location}@{position}"))
    except ValueError as error:
        findings.append(_finding("malformed_pickle", "high", str(error), location))
    return findings, {"format": "pickle", "opcodes": len(opcodes), "dangerous_opcodes": sum(op in DANGEROUS_PICKLE_OPS for op in opcodes)}


def _scan_zip(data: bytes) -> tuple[list[dict], dict]:
    findings = []
    members = 0
    expanded = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                members += 1
                expanded += info.file_size
                # ZIP member names use "/" per spec, but zip-slip payloads
                # routinely use "\" instead, since Windows extractors (and
                # zipfile itself, when writing) treat backslash as a path
                # separator too. PurePosixPath never splits on backslash, so
                # a member like "..\\..\\outside.bin" or a drive-letter path
                # like "C:\\Windows\\..." would parse as a single, harmless-
                # looking path component and slip past an is_absolute()/".."
                # check that only looks at forward slashes.
                normalized = info.filename.replace("\\", "/")
                path = PurePosixPath(normalized)
                if path.is_absolute() or ".." in path.parts or _WINDOWS_DRIVE_PREFIX.match(info.filename):
                    findings.append(_finding("archive_path_traversal", "critical", "Archive member escapes the extraction root", info.filename))
                if info.compress_size and info.file_size / info.compress_size > 200:
                    findings.append(_finding("extreme_compression_ratio", "high", "Archive member exceeds 200:1 expansion", info.filename))
                if info.filename.endswith((".pkl", ".pickle", "data.pkl")) and info.file_size <= 10_000_000:
                    nested, _ = _scan_pickle(archive.read(info), info.filename)
                    findings.extend(nested)
    except zipfile.BadZipFile as error:
        findings.append(_finding("malformed_archive", "critical", str(error)))
    return findings, {"format": "zip_checkpoint", "members": members, "expanded_bytes": expanded}


def scan_bytes(name: str, data: bytes) -> dict:
    suffix = Path(name).suffix.lower()
    if suffix == ".safetensors":
        findings, metadata = _scan_safetensors(data)
    elif suffix in {".pkl", ".pickle"}:
        findings, metadata = _scan_pickle(data)
    elif suffix in {".pt", ".pth", ".ckpt", ".zip"} or zipfile.is_zipfile(io.BytesIO(data)):
        findings, metadata = _scan_zip(data)
    else:
        findings, metadata = [_finding("unknown_model_format", "medium", "Artifact format is not allowlisted")], {"format": "unknown"}
    blocked = any(item["severity"] in {"critical", "high"} for item in findings)
    return {"name": name, "bytes": len(data), "decision": "quarantine" if blocked else "accept", "metadata": metadata, "findings": findings}


def scan_path(path: str | Path) -> dict:
    artifact = Path(path)
    return scan_bytes(artifact.name, artifact.read_bytes())


def analyze(payload: dict) -> dict:
    max_bytes = int(payload.get("max_bytes", 50_000_000))
    reports = []
    for artifact in payload["artifacts"]:
        try:
            data = base64.b64decode(artifact["data"], validate=True)
        except ValueError as error:
            raise ValueError(f"invalid base64 for {artifact.get('name', 'artifact')}: {error}") from error
        if len(data) > max_bytes:
            reports.append({"name": artifact["name"], "bytes": len(data), "decision": "quarantine", "metadata": {}, "findings": [_finding("size_limit", "high", "Artifact exceeds configured byte limit")]})
        else:
            reports.append(scan_bytes(str(artifact["name"]), data))
    quarantined = sum(report["decision"] == "quarantine" for report in reports)
    return {
        "artifact_count": len(reports),
        "accepted": len(reports) - quarantined,
        "quarantined": quarantined,
        "critical_findings": sum(item["severity"] == "critical" for report in reports for item in report["findings"]),
        "reports": reports,
        "scope": "Static preflight only; sandboxed loading, signatures, hashes, provenance, and runtime isolation remain required.",
    }
