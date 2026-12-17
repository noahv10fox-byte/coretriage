"""Command-line interface for coretriage."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .core import CoreError, CoreInfo, parse_core
from .report import render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coretriage",
        description="Triage Linux ELF core dumps for process, signal and fault context.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="+",
        metavar="path",
        help="ELF core dump file, directory of core dumps, or - for stdin",
    )
    parser.add_argument("--json", action="store_true", help="emit the triage as JSON")
    return parser


def _is_core_name(name: str) -> bool:
    return name == "core" or name.startswith("core.") or name.endswith(".core")


def _collect_files(
    paths: Sequence[str],
) -> tuple[list[tuple[str, Path | None]], list[str]]:
    inputs: list[tuple[str, Path | None]] = []
    errors: list[str] = []
    for raw in paths:
        if raw == "-":
            inputs.append(("-", None))
            continue
        path = Path(raw)
        if path.is_dir():
            found = sorted(
                item
                for item in path.rglob("*")
                if item.is_file() and not item.is_symlink() and _is_core_name(item.name)
            )
            if not found:
                errors.append(f"error: directory {raw} contains no core dump files")
            for item in found:
                inputs.append((str(item), item))
        elif path.is_file():
            inputs.append((raw, path))
        else:
            errors.append(f"error: cannot read {raw}: no such file or directory")
    return inputs, errors


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    inputs, errors = _collect_files(args.paths)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)

    results: list[tuple[str, CoreInfo]] = []
    for label, path in inputs:
        try:
            if path is None:
                buffer = getattr(sys.stdin, "buffer", None)
                data = buffer.read() if buffer is not None else sys.stdin.read().encode()
            else:
                data = path.read_bytes()
        except OSError as exc:
            print(f"error: cannot read {label}: {exc.strerror or exc}", file=sys.stderr)
            had_error = True
            continue
        try:
            info = parse_core(data)
        except CoreError as exc:
            print(f"error: {label}: {exc}", file=sys.stderr)
            had_error = True
            continue
        results.append((label, info))

    single = len(args.paths) == 1 and (args.paths[0] == "-" or Path(args.paths[0]).is_file())
    if args.json:
        if single and len(results) == 1:
            print(json.dumps(report_to_dict(results[0][0], results[0][1]), indent=2))
        else:
            payload = {
                "file_count": len(results),
                "cores": [report_to_dict(label, info) for label, info in results],
            }
            print(json.dumps(payload, indent=2))
    elif single and len(results) == 1:
        print(render_text(results[0][0], results[0][1]))
    else:
        for index, (label, info) in enumerate(results):
            if index:
                print()
            print(f"== {label}")
            print(render_text(label, info))
        print()
        print(f"total cores: {len(results)}")

    return 1 if had_error else 0
