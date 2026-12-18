"""Tests for 0.3.0 features."""

from __future__ import annotations

import struct

from coregen import make_core

from coretriage.core import NT_X86_XSTATE, _parse_notes, diagnose, parse_core


def test_v030_diagnosis_and_extra_note_names() -> None:
    info = parse_core(make_core(fault_addr=0x400020))
    tags = diagnose(info)
    assert "signal-sigsegv" in tags
    assert "mapped-address" in tags
    assert "multi-threaded" in tags
    null_info = parse_core(make_core(fault_addr=0))
    assert "null-deref" in diagnose(null_info)
    unmapped = parse_core(make_core(fault_addr=0xDEADBEEF000))
    assert "unmapped-address" in diagnose(unmapped)

    note = struct.pack("<III", 4, 8, NT_X86_XSTATE) + b"CORE" + b"\0" * 8
    parsed = _parse_notes(note, [(0, len(note))], 64, "<", "Q")
    notes = parsed[11]
    assert notes == ["NT_X86_XSTATE"]
    build = parse_core(make_core(build_id=b"\xaa\xbb\xcc\xdd"))
    assert "build-id-present" in diagnose(build)
