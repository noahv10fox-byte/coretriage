from __future__ import annotations

import struct
from collections.abc import Sequence

ET_CORE = 4
PT_LOAD = 1
PT_NOTE = 4
NT_PRSTATUS = 1
NT_PRPSINFO = 3
NT_AUXV = 6
NT_SIGINFO = 0x53494749
NT_FILE = 0x46494C45

DEFAULT_SEGMENTS: tuple[tuple[int, int, int], ...] = (
    (0x400000, 0x1000, 5),
    (0x7FFF0000, 0x2000, 6),
)
DEFAULT_MAPPINGS: tuple[tuple[int, int, int, str], ...] = (
    (0x400000, 0x401000, 0, "/usr/bin/crash_demo"),
    (0x7F0000000000, 0x7F0000001000, 1, "/lib/libc.so.6"),
)
DEFAULT_AUXV: tuple[tuple[int, int], ...] = (
    (6, 4096),
    (11, 1000),
    (12, 1000),
    (13, 1000),
    (14, 1000),
    (23, 0),
)


def _pack_note(endian: str, note_type: int, desc: bytes, name: bytes = b"CORE") -> bytes:
    name_bytes = name + b"\0"
    header = struct.pack(f"{endian}III", len(name_bytes), len(desc), note_type)
    name_pad = b"\0" * ((-len(name_bytes)) % 4)
    desc_pad = b"\0" * ((-len(desc)) % 4)
    return header + name_bytes + name_pad + desc + desc_pad


def make_core(
    *,
    bits: int = 64,
    endian_name: str = "little",
    machine: int = 62,
    pid: int = 4242,
    ppid: int = 4000,
    process_name: str = "crash_demo",
    command: str = "./crash_demo --boom",
    signal: int = 11,
    signal_code: int = 1,
    fault_addr: int = 0x400020,
    threads: Sequence[int] = (4242, 4243),
    include_notes: bool = True,
    include_prpsinfo: bool = True,
    include_siginfo: bool = True,
    include_prstatus: bool = True,
    include_file: bool = True,
    include_auxv: bool = True,
    segments: Sequence[tuple[int, int, int]] = DEFAULT_SEGMENTS,
    mappings: Sequence[tuple[int, int, int, str]] = DEFAULT_MAPPINGS,
    auxv_pairs: Sequence[tuple[int, int]] = DEFAULT_AUXV,
    notes_override: bytes | None = None,
    build_id: bytes | None = None,
) -> bytes:
    endian = "<" if endian_name == "little" else ">"
    word = "Q" if bits == 64 else "I"
    word_size = 8 if bits == 64 else 4
    notes = bytearray() if notes_override is None else bytearray(notes_override)

    if notes_override is None:
        if include_prpsinfo:
            size = 136 if bits == 64 else 128
            buf = bytearray(size)
            pid_off = 24 if bits == 64 else 16
            fname_off = 40 if bits == 64 else 32
            args_off = 56 if bits == 64 else 48
            struct.pack_into(f"{endian}ii", buf, pid_off, pid, ppid)
            fname = process_name.encode("utf-8")[:16].ljust(16, b"\0")
            args = command.encode("utf-8")[:80].ljust(80, b"\0")
            buf[fname_off : fname_off + 16] = fname
            buf[args_off : args_off + 80] = args
            notes.extend(_pack_note(endian, NT_PRPSINFO, bytes(buf)))
        if include_siginfo:
            size = 24 if bits == 64 else 16
            buf = bytearray(size)
            struct.pack_into(f"{endian}iii", buf, 0, signal, 0, signal_code)
            if bits == 64:
                struct.pack_into(f"{endian}Q", buf, 16, fault_addr)
            else:
                struct.pack_into(f"{endian}I", buf, 12, fault_addr)
            notes.extend(_pack_note(endian, NT_SIGINFO, bytes(buf)))
        if include_prstatus:
            for thread_pid in threads:
                size = 48 if bits == 64 else 40
                buf = bytearray(size)
                struct.pack_into(f"{endian}i", buf, 0, signal)
                struct.pack_into(f"{endian}h", buf, 12, signal)
                pid_off = 32 if bits == 64 else 24
                struct.pack_into(f"{endian}i", buf, pid_off, thread_pid)
                notes.extend(_pack_note(endian, NT_PRSTATUS, bytes(buf)))
        if include_file:
            header = struct.pack(f"{endian}{word}{word}", len(mappings), 4096)
            entries = b"".join(
                struct.pack(f"{endian}{word}{word}{word}", start, end, pages)
                for start, end, pages, _path in mappings
            )
            names = b"".join(path.encode("utf-8") + b"\0" for *_rest, path in mappings)
            notes.extend(_pack_note(endian, NT_FILE, header + entries + names))
        if build_id is not None:
            notes.extend(_pack_note(endian, 3, build_id, name=b"GNU"))
        if include_auxv:
            desc = b"".join(
                struct.pack(f"{endian}{word}{word}", key, value) for key, value in auxv_pairs
            )
            desc += struct.pack(f"{endian}{word}{word}", 0, 0)
            notes.extend(_pack_note(endian, NT_AUXV, desc))

    elf_class = 1 if bits == 32 else 2
    elf_data = 1 if endian_name == "little" else 2
    ident = b"\x7fELF" + bytes([elf_class, elf_data, 1]) + b"\0" * 9
    phentsize = 56 if bits == 64 else 32
    header_size = 64 if bits == 64 else 52
    ph_count = len(segments) + (1 if include_notes else 0)
    note_offset = header_size + ph_count * phentsize

    phdrs = bytearray()
    if include_notes:
        if bits == 64:
            phdrs.extend(
                struct.pack(
                    f"{endian}IIQQQQQQ",
                    PT_NOTE,
                    0,
                    note_offset,
                    0,
                    0,
                    len(notes),
                    0,
                    4,
                )
            )
        else:
            phdrs.extend(
                struct.pack(
                    f"{endian}IIIIIIII",
                    PT_NOTE,
                    note_offset,
                    0,
                    0,
                    len(notes),
                    0,
                    0,
                    4,
                )
            )
    for vaddr, memsz, flags in segments:
        if bits == 64:
            phdrs.extend(
                struct.pack(
                    f"{endian}IIQQQQQQ",
                    PT_LOAD,
                    flags,
                    0,
                    vaddr,
                    0,
                    0,
                    memsz,
                    0x1000,
                )
            )
        else:
            phdrs.extend(
                struct.pack(
                    f"{endian}IIIIIIII",
                    PT_LOAD,
                    0,
                    vaddr,
                    0,
                    0,
                    memsz,
                    flags,
                    0x1000,
                )
            )

    if bits == 64:
        header = struct.pack(
            f"{endian}16sHHIQQQIHHHHHH",
            ident,
            ET_CORE,
            machine,
            1,
            0,
            header_size,
            0,
            0,
            64,
            phentsize,
            ph_count,
            0,
            0,
            0,
        )
    else:
        header = struct.pack(
            f"{endian}16sHHIIIIIHHHHHH",
            ident,
            ET_CORE,
            machine,
            1,
            0,
            header_size,
            0,
            0,
            52,
            phentsize,
            ph_count,
            0,
            0,
            0,
        )

    _ = word_size
    return header + bytes(phdrs) + (bytes(notes) if include_notes else b"")
