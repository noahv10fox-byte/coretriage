"""Human-readable and JSON reports for coretriage."""

from __future__ import annotations

from typing import Any

from .core import CoreInfo, diagnose

AUXV_LABELS: tuple[tuple[int, str], ...] = (
    (6, "pagesz"),
    (11, "uid"),
    (12, "euid"),
    (13, "gid"),
    (14, "egid"),
    (23, "secure"),
)


def _auxv_summary(info: CoreInfo) -> str:
    values = dict(info.auxv)
    parts = [f"{label}={values[code]}" for code, label in AUXV_LABELS if code in values]
    return ", ".join(parts) if parts else "none"


def render_text(path: str, info: CoreInfo) -> str:
    pid = str(info.pid) if info.pid is not None else "unknown"
    ppid = str(info.ppid) if info.ppid is not None else "unknown"
    process = info.process_name or "unknown"
    lines = [
        f"core: {path}",
        f"format: {info.class_name} {info.endian}-endian {info.machine_name}",
        f"process: {process} (pid {pid}, ppid {ppid})",
    ]
    if info.command:
        lines.append(f"command: {info.command}")
    if info.build_id:
        lines.append(f"build id: {info.build_id}")
    if info.signal is None:
        lines.append("signal: not present")
    else:
        signal_line = f"signal: {info.signal_name} ({info.signal})"
        if info.signal_code is not None:
            code_label = info.signal_code_name or str(info.signal_code)
            signal_line += f", code {code_label} ({info.signal_code})"
        lines.append(signal_line)
    if info.fault_address is None:
        lines.append("fault address: not present")
    else:
        lines.append(f"fault address: 0x{info.fault_address:x}")
    if info.fault_location is None:
        lines.append("fault location: not resolved")
    else:
        location = info.fault_location
        line = (
            f"fault location: segment {location.segment_index} {location.perms} "
            f"0x{location.start:x}-0x{location.end:x}"
        )
        if location.file_path is not None:
            line += f" in {location.file_path}"
            if location.file_offset is not None:
                line += f" at offset 0x{location.file_offset:x}"
        lines.append(line)
    lines.extend(
        [
            f"threads: {len(info.threads)}",
            f"segments: {len(info.segments)} PT_LOAD",
            f"mappings: {len(info.mappings)} NT_FILE",
            f"auxv: {_auxv_summary(info)}",
            f"notes: {', '.join(info.notes) if info.notes else 'none'}",
            f"diagnosis: {', '.join(diagnose(info)) if diagnose(info) else 'none'}",
        ]
    )
    return "\n".join(lines)


def report_to_dict(path: str, info: CoreInfo) -> dict[str, Any]:
    location: dict[str, Any] | None = None
    if info.fault_location is not None:
        found = info.fault_location
        location = {
            "segment_index": found.segment_index,
            "start": found.start,
            "end": found.end,
            "perms": found.perms,
            "file_path": found.file_path,
            "file_offset": found.file_offset,
        }
    return {
        "file": path,
        "format": {
            "class": info.class_name,
            "endian": info.endian,
            "machine": info.machine_name,
            "build_id": info.build_id,
        },
        "process": {
            "name": info.process_name,
            "command": info.command,
            "pid": info.pid,
            "ppid": info.ppid,
        },
        "signal": {
            "number": info.signal,
            "name": info.signal_name,
            "code": info.signal_code,
            "code_name": info.signal_code_name,
            "fault_address": info.fault_address,
        },
        "threads": [{"pid": thread.pid, "signal": thread.signal} for thread in info.threads],
        "segments": [
            {
                "index": segment.index,
                "start": segment.vaddr,
                "end": segment.vaddr + segment.memsz,
                "memsz": segment.memsz,
                "filesz": segment.filesz,
                "offset": segment.offset,
                "perms": segment.perms,
            }
            for segment in info.segments
        ],
        "mappings": [
            {
                "start": mapping.start,
                "end": mapping.end,
                "file_offset_pages": mapping.file_offset_pages,
                "path": mapping.path,
            }
            for mapping in info.mappings
        ],
        "fault_location": location,
        "auxv": {str(key): value for key, value in info.auxv},
        "notes": list(info.notes),
        "diagnosis": list(diagnose(info)),
    }
