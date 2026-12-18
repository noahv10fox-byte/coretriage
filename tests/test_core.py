from __future__ import annotations

import contextlib
import io
import json
import random
import struct
import sys

import pytest
from coregen import (
    NT_FILE,
    NT_PRPSINFO,
    NT_PRSTATUS,
    NT_SIGINFO,
    _pack_note,
    make_core,
)

from coretriage.cli import main
from coretriage.core import CoreError, parse_core
from coretriage.report import render_text, report_to_dict


def test_full_64bit_core() -> None:
    info = parse_core(make_core())
    assert info.class_name == "ELF64"
    assert info.endian == "little"
    assert info.machine == 62
    assert info.machine_name == "x86-64"
    assert info.process_name == "crash_demo"
    assert info.command == "./crash_demo --boom"
    assert info.pid == 4242
    assert info.ppid == 4000
    assert info.signal == 11
    assert info.signal_name == "SIGSEGV"
    assert info.signal_code == 1
    assert info.signal_code_name == "SEGV_MAPERR"
    assert info.fault_address == 0x400020
    assert [thread.pid for thread in info.threads] == [4242, 4243]
    assert [thread.signal for thread in info.threads] == [11, 11]
    assert [segment.perms for segment in info.segments] == ["r-x", "rw-"]
    assert [mapping.path for mapping in info.mappings] == [
        "/usr/bin/crash_demo",
        "/lib/libc.so.6",
    ]
    assert info.fault_location is not None
    location = info.fault_location
    assert location.segment_index == 0
    assert location.start == 0x400000
    assert location.end == 0x401000
    assert location.perms == "r-x"
    assert location.file_path == "/usr/bin/crash_demo"
    assert location.file_offset == 0x20
    assert info.auxv == (
        (6, 4096),
        (11, 1000),
        (12, 1000),
        (13, 1000),
        (14, 1000),
        (23, 0),
    )
    assert info.notes == (
        "NT_PRPSINFO",
        "NT_SIGINFO",
        "NT_PRSTATUS",
        "NT_FILE",
        "NT_AUXV",
    )


def test_32bit_big_endian_core() -> None:
    data = make_core(
        bits=32,
        endian_name="big",
        machine=40,
        pid=77,
        ppid=1,
        process_name="armbox",
        command="/bin/armbox -v",
        fault_addr=0x400123,
        segments=((0x400000, 0x1000, 5), (0xBFFF0000, 0x2000, 6)),
        mappings=(
            (0x400000, 0x401000, 0, "/usr/bin/crash_demo"),
            (0xB0000000, 0xB0001000, 1, "/lib/libc.so.6"),
        ),
    )
    info = parse_core(data)
    assert info.class_name == "ELF32"
    assert info.endian == "big"
    assert info.machine_name == "ARM"
    assert info.process_name == "armbox"
    assert info.command == "/bin/armbox -v"
    assert info.pid == 77
    assert info.ppid == 1
    assert info.signal == 11
    assert info.fault_address == 0x400123
    assert info.fault_location is not None
    assert info.fault_location.file_offset == 0x123
    assert info.threads[0].pid == 4242
    assert info.auxv[0] == (6, 4096)


def test_siginfo_absent_falls_back_to_thread_signal() -> None:
    info = parse_core(
        make_core(
            include_siginfo=False,
            signal=6,
            signal_code=0,
            threads=(900,),
        )
    )
    assert info.signal == 6
    assert info.signal_name == "SIGABRT"
    assert info.signal_code is None
    assert info.signal_code_name is None
    assert info.fault_address is None
    assert info.fault_location is None
    assert info.threads[0].pid == 900


def test_non_fault_signal_has_no_fault_address() -> None:
    info = parse_core(make_core(signal=6, signal_code=0x80, fault_addr=0x400020))
    assert info.signal == 6
    assert info.signal_name == "SIGABRT"
    assert info.signal_code == 0x80
    assert info.signal_code_name == "SI_KERNEL"
    assert info.fault_address is None
    assert info.fault_location is None


def test_signal_code_maps_and_unknown_names() -> None:
    segv = parse_core(make_core(signal=11, signal_code=2, fault_addr=0x400000))
    assert segv.signal_code_name == "SEGV_ACCERR"
    assert segv.fault_location is not None
    assert segv.fault_location.file_offset == 0
    bus = parse_core(make_core(signal=7, signal_code=2, fault_addr=0x400010))
    assert bus.signal_name == "SIGBUS"
    assert bus.signal_code_name == "BUS_ADRERR"
    trap = parse_core(make_core(signal=5, signal_code=2, fault_addr=0x400010))
    assert trap.signal_name == "SIGTRAP"
    assert trap.signal_code_name == "TRAP_TRACE"
    ill = parse_core(make_core(signal=4, signal_code=2, fault_addr=0x400010))
    assert ill.signal_code_name == "ILL_ILLOPN"
    fpe = parse_core(make_core(signal=8, signal_code=3, fault_addr=0x400010))
    assert fpe.signal_code_name == "FPE_FLTDIV"
    user = parse_core(make_core(signal=11, signal_code=0, fault_addr=0x400010))
    assert user.signal_code_name == "SI_USER"
    unknown = parse_core(make_core(signal=64, signal_code=9, fault_addr=0x400010))
    assert unknown.signal_name == "SIG64"
    assert unknown.signal_code_name is None
    assert unknown.fault_address is None


def test_fault_address_not_in_segments_or_mappings() -> None:
    info = parse_core(make_core(fault_addr=0xDEADBEEF))
    assert info.fault_address == 0xDEADBEEF
    assert info.fault_location is None
    mapped_without_file = parse_core(
        make_core(
            fault_addr=0x500010,
            segments=((0x500000, 0x1000, 6),),
            mappings=((0x600000, 0x601000, 0, "/other"),),
        )
    )
    assert mapped_without_file.fault_location is not None
    assert mapped_without_file.fault_location.file_path is None
    assert mapped_without_file.fault_location.file_offset is None
    no_files = parse_core(make_core(fault_addr=0x400010, include_file=False))
    assert no_files.fault_location is not None
    assert no_files.fault_location.file_path is None


def test_minimal_core_and_no_notes() -> None:
    data = make_core(
        include_notes=True,
        include_prpsinfo=False,
        include_siginfo=False,
        include_prstatus=False,
        include_file=False,
        include_auxv=False,
    )
    info = parse_core(data)
    assert info.process_name == ""
    assert info.pid is None
    assert info.signal is None
    assert info.threads == ()
    assert info.notes == ()
    text = render_text("empty.core", info)
    assert "process: unknown (pid unknown, ppid unknown)" in text
    assert "signal: not present" in text
    assert "fault address: not present" in text
    assert "fault location: not resolved" in text
    assert "notes: none" in text

    no_note_segment = parse_core(make_core(include_notes=False))
    assert no_note_segment.notes == ()
    assert len(no_note_segment.segments) == 2


def test_unknown_machine_and_note_names() -> None:
    raw = _pack_note("<", 77, b"ignored", name=b"OTHER")
    data = make_core(notes_override=raw, machine=999)
    info = parse_core(data)
    assert info.machine_name == "UNKNOWN-0x3e7"
    assert info.notes == ()
    assert info.process_name == ""


def test_note_without_terminating_null_node_and_short_auxv() -> None:
    prps = bytearray(136)
    struct.pack_into("<ii", prps, 24, 55, 44)
    prps[40:46] = b"nonull"
    prps[56:60] = b"cmd\0"
    auxv = struct.pack("<QQQ", 6, 4096, 0)
    notes = _pack_note("<", NT_PRPSINFO, bytes(prps)) + _pack_note("<", 6, auxv[:4])
    info = parse_core(make_core(notes_override=notes))
    assert info.pid == 55
    assert info.ppid == 44
    assert info.process_name == "nonull"
    assert info.command == "cmd"
    assert info.auxv == ()
    assert info.notes == ("NT_PRPSINFO", "NT_AUXV")


def test_file_note_with_zero_count_and_file_offset_unavailable() -> None:
    zero_file = struct.pack("<QQ", 0, 0)
    notes = _pack_note("<", NT_FILE, zero_file) + _pack_note("<", NT_SIGINFO, b"\0" * 12)
    info = parse_core(make_core(notes_override=notes))
    assert info.mappings == ()
    assert info.notes == ("NT_FILE", "NT_SIGINFO")
    assert info.signal == 0
    assert info.fault_location is None


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x7fELF",
        b"GIF89a-not-an-elf",
    ],
)
def test_too_small_or_bad_magic(data: bytes) -> None:
    with pytest.raises(CoreError):
        parse_core(data)


def test_header_errors() -> None:
    good = make_core()
    with pytest.raises(CoreError, match="too small"):
        parse_core(b"\x7fELF" + b"\0" * 4)
    with pytest.raises(CoreError, match="bad magic"):
        parse_core(b"BAD!" + good[4:])
    bad_class = bytearray(good)
    bad_class[4] = 3
    with pytest.raises(CoreError, match="unsupported ELF class"):
        parse_core(bytes(bad_class))
    bad_data = bytearray(good)
    bad_data[5] = 0
    with pytest.raises(CoreError, match="unsupported ELF data encoding"):
        parse_core(bytes(bad_data))
    with pytest.raises(CoreError, match="truncated ELF header"):
        parse_core(good[:40])
    bad_type = bytearray(good)
    struct.pack_into("<H", bad_type, 16, 2)
    with pytest.raises(CoreError, match="not an ELF core file"):
        parse_core(bytes(bad_type))
    no_phdrs = bytearray(good)
    struct.pack_into("<H", no_phdrs, 56, 0)
    with pytest.raises(CoreError, match="no program headers"):
        parse_core(bytes(no_phdrs))
    bad_phentsize = bytearray(good)
    struct.pack_into("<H", bad_phentsize, 54, 8)
    with pytest.raises(CoreError, match="invalid program header entry size"):
        parse_core(bytes(bad_phentsize))
    bad_phoff = bytearray(good)
    struct.pack_into("<Q", bad_phoff, 32, 0x100000)
    with pytest.raises(CoreError, match="program header table extends"):
        parse_core(bytes(bad_phoff))
    bad_note_offset = bytearray(good)
    struct.pack_into("<Q", bad_note_offset, 64 + 8, 0x100000)
    with pytest.raises(CoreError, match="extends beyond end of file"):
        parse_core(bytes(bad_note_offset))


def test_truncated_note_errors() -> None:
    with pytest.raises(CoreError, match="truncated note header"):
        parse_core(make_core(notes_override=b"\x01\x00\x00"))
    bad_name = struct.pack("<III", 16, 0, 1) + b"abc"
    with pytest.raises(CoreError, match="truncated note name"):
        parse_core(make_core(notes_override=bad_name))
    bad_desc = struct.pack("<III", 5, 100, 1) + b"CORE\0" + b"\0\0\0" + b"abcd"
    with pytest.raises(CoreError, match="truncated note descriptor"):
        parse_core(make_core(notes_override=bad_desc))
    short_fixed = struct.pack("<III", 5, 4, 1) + b"CORE\0" + b"\0\0\0" + b"\0" * 4
    for ntype, message in (
        (NT_PRPSINFO, "truncated NT_PRPSINFO"),
        (NT_PRSTATUS, "truncated NT_PRSTATUS"),
        (NT_SIGINFO, "truncated NT_SIGINFO"),
    ):
        raw = struct.pack("<III", 5, 4, ntype) + b"CORE\0" + b"\0\0\0" + b"\0" * 4
        with pytest.raises(CoreError, match=message):
            parse_core(make_core(notes_override=raw))
    short_file = struct.pack("<III", 5, 4, NT_FILE) + b"CORE\0" + b"\0\0\0" + b"\0" * 4
    with pytest.raises(CoreError, match="truncated NT_FILE"):
        parse_core(make_core(notes_override=short_file))
    bad_count = struct.pack("<III", 5, 16, NT_FILE)
    bad_count += b"CORE\0" + b"\0\0\0" + struct.pack("<QQ", 2, 4096)
    with pytest.raises(CoreError, match="truncated NT_FILE"):
        parse_core(make_core(notes_override=bad_count))
    huge_count = struct.pack("<III", 5, 16, NT_FILE)
    huge_count += b"CORE\0" + b"\0\0\0" + struct.pack("<QQ", 1_000_001, 4096)
    with pytest.raises(CoreError, match="unreasonable NT_FILE"):
        parse_core(make_core(notes_override=huge_count))
    missing_name = struct.pack("<III", 5, 40, NT_FILE)
    missing_name += b"CORE\0" + b"\0\0\0" + struct.pack("<QQQQQ", 1, 4096, 0, 4096, 0)
    with pytest.raises(CoreError, match="truncated NT_FILE filename"):
        parse_core(make_core(notes_override=missing_name))
    _ = short_fixed


def test_render_text_and_dict() -> None:
    info = parse_core(make_core())
    text = render_text("sample.core", info)
    assert "core: sample.core" in text
    assert "format: ELF64 little-endian x86-64" in text
    assert "process: crash_demo (pid 4242, ppid 4000)" in text
    assert "command: ./crash_demo --boom" in text
    assert "signal: SIGSEGV (11), code SEGV_MAPERR (1)" in text
    assert "fault address: 0x400020" in text
    assert (
        "fault location: segment 0 r-x 0x400000-0x401000 in /usr/bin/crash_demo at offset 0x20"
    ) in text
    assert "threads: 2" in text
    assert "segments: 2 PT_LOAD" in text
    assert "mappings: 2 NT_FILE" in text
    assert "auxv: pagesz=4096, uid=1000, euid=1000, gid=1000, egid=1000, secure=0" in text
    assert "notes: NT_PRPSINFO, NT_SIGINFO, NT_PRSTATUS, NT_FILE, NT_AUXV" in text

    data = report_to_dict("sample.core", info)
    assert data["file"] == "sample.core"
    assert data["format"] == {
        "class": "ELF64",
        "endian": "little",
        "machine": "x86-64",
        "build_id": None,
    }
    assert data["process"] == {
        "name": "crash_demo",
        "command": "./crash_demo --boom",
        "pid": 4242,
        "ppid": 4000,
    }
    assert data["signal"] == {
        "number": 11,
        "name": "SIGSEGV",
        "code": 1,
        "code_name": "SEGV_MAPERR",
        "fault_address": 0x400020,
    }
    assert data["threads"] == [{"pid": 4242, "signal": 11}, {"pid": 4243, "signal": 11}]
    assert data["segments"][0] == {
        "index": 0,
        "start": 0x400000,
        "end": 0x401000,
        "memsz": 0x1000,
        "filesz": 0,
        "offset": 0,
        "perms": "r-x",
    }
    assert data["mappings"][0]["path"] == "/usr/bin/crash_demo"
    assert data["fault_location"]["file_offset"] == 0x20
    assert data["auxv"]["6"] == 4096
    assert data["notes"] == [
        "NT_PRPSINFO",
        "NT_SIGINFO",
        "NT_PRSTATUS",
        "NT_FILE",
        "NT_AUXV",
    ]

    no_fault = parse_core(make_core(include_siginfo=False, include_prstatus=False))
    no_fault_data = report_to_dict("nofault.core", no_fault)
    assert no_fault_data["fault_location"] is None
    assert no_fault_data["signal"]["fault_address"] is None
    no_notes = parse_core(make_core(include_notes=False))
    assert report_to_dict("plain.core", no_notes)["fault_location"] is None


def test_cli_human_json_and_errors(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    core_file = tmp_path / "sample.core"
    core_file.write_bytes(make_core())
    assert main([str(core_file)]) == 0
    out = capsys.readouterr().out
    assert "process: crash_demo (pid 4242, ppid 4000)" in out
    assert "signal: SIGSEGV (11), code SEGV_MAPERR (1)" in out
    assert "fault location: segment 0 r-x" in out

    assert main([str(core_file), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file"] == str(core_file)
    assert data["signal"]["name"] == "SIGSEGV"
    assert data["fault_location"]["file_offset"] == 0x20

    assert main([str(tmp_path / "missing.core")]) == 1
    assert "cannot read" in capsys.readouterr().err

    bad = tmp_path / "bad.core"
    bad.write_bytes(b"not a core")
    assert main([str(bad)]) == 1
    assert "error:" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "coretriage 0.3.0"


def test_build_id_note_and_32bit_little_endian() -> None:
    info = parse_core(
        make_core(
            bits=32,
            endian_name="little",
            machine=3,
            build_id=bytes.fromhex("a1b2c3d4e5f60718"),
            segments=((0x400000, 0x1000, 5),),
            mappings=((0x400000, 0x401000, 0, "/usr/bin/crash_demo"),),
        )
    )
    assert info.class_name == "ELF32"
    assert info.machine_name == "x86"
    assert info.build_id == "a1b2c3d4e5f60718"
    assert info.notes == (
        "NT_PRPSINFO",
        "NT_SIGINFO",
        "NT_PRSTATUS",
        "NT_FILE",
        "NT_GNU_BUILD_ID",
        "NT_AUXV",
    )
    text = render_text("x.core", info)
    assert "build id: a1b2c3d4e5f60718" in text
    data = report_to_dict("x.core", info)
    assert data["format"]["build_id"] == "a1b2c3d4e5f60718"
    empty_id = parse_core(make_core(build_id=b""))
    assert empty_id.build_id is None
    unknown_gnu = _pack_note("<", 99, b"ignored", name=b"GNU")
    assert parse_core(make_core(notes_override=unknown_gnu)).build_id is None
    too_big = _pack_note("<", 3, b"x" * 129, name=b"GNU")
    with pytest.raises(CoreError, match="unreasonable GNU build-id"):
        parse_core(make_core(notes_override=too_big))


def test_multi_core_directory_and_stdin(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cores = tmp_path / "cores"
    nested = cores / "nested"
    nested.mkdir(parents=True)
    (cores / "core.4242").write_bytes(make_core())
    (nested / "crash.core").write_bytes(make_core(process_name="second", pid=99))
    (cores / "notes.txt").write_text("ignore me", encoding="utf-8")
    bad = cores / "core.bad"
    bad.write_bytes(b"not a core")

    assert main([str(cores)]) == 1
    captured = capsys.readouterr()
    assert "core.4242" in captured.out
    assert "crash.core" in captured.out
    assert "notes.txt" not in captured.out
    assert "error:" in captured.err
    assert "total cores: 2" in captured.out

    bad.unlink()
    assert main([str(cores), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file_count"] == 2
    assert {core["process"]["name"] for core in data["cores"]} == {"crash_demo", "second"}

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 1
    assert "contains no core dump files" in capsys.readouterr().err

    stdin = io.BytesIO(make_core(process_name="piped"))
    monkeypatch.setattr(sys, "stdin", type("FakeStdin", (), {"buffer": stdin})())
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["file"] == "-"
    assert stdin_data["process"]["name"] == "piped"


def test_fuzz_corrupted_cores_only_raise_core_error() -> None:
    good = bytearray(make_core(build_id=b"12345678"))
    rng = random.Random(4242)
    for _ in range(250):
        mutated = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            position = rng.randrange(len(mutated))
            mutated[position] = rng.randrange(256)
        try:
            info = parse_core(bytes(mutated))
        except CoreError:
            continue
        assert info.class_name in {"ELF32", "ELF64"}
    for size in range(0, 80):
        with contextlib.suppress(CoreError):
            parse_core(bytes(good[:size]))
