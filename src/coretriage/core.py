"""Parse Linux ELF core dump headers and PT_NOTE records."""

from __future__ import annotations

import struct
from dataclasses import dataclass

ELF_MAGIC = b"\x7fELF"
ET_CORE = 4
PT_LOAD = 1
PT_NOTE = 4
PF_X = 1
PF_W = 2
PF_R = 4

NT_PRSTATUS = 1
NT_FPREGSET = 2
NT_PRPSINFO = 3
NT_PRXFPREG = 0x46E62B7F
NT_X86_XSTATE = 0x202
NT_ARM_VFP = 0x400
NT_AUXV = 6
NT_SIGINFO = 0x53494749
NT_FILE = 0x46494C45

FAULT_SIGNALS = frozenset({4, 5, 7, 8, 11})

SIGNAL_NAMES: dict[int, str] = {
    1: "SIGHUP",
    2: "SIGINT",
    3: "SIGQUIT",
    4: "SIGILL",
    5: "SIGTRAP",
    6: "SIGABRT",
    7: "SIGBUS",
    8: "SIGFPE",
    9: "SIGKILL",
    10: "SIGUSR1",
    11: "SIGSEGV",
    12: "SIGUSR2",
    13: "SIGPIPE",
    14: "SIGALRM",
    15: "SIGTERM",
    31: "SIGSYS",
}

MACHINE_NAMES: dict[int, str] = {
    3: "x86",
    8: "MIPS",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}

SEGV_CODES = {1: "SEGV_MAPERR", 2: "SEGV_ACCERR"}
BUS_CODES = {1: "BUS_ADRALN", 2: "BUS_ADRERR", 3: "BUS_OBJERR"}
FPE_CODES = {
    1: "FPE_INTDIV",
    2: "FPE_INTOVF",
    3: "FPE_FLTDIV",
    4: "FPE_FLTOVF",
    5: "FPE_FLTUND",
    6: "FPE_FLTRES",
    7: "FPE_FLTINV",
    8: "FPE_FLTSUB",
}
ILL_CODES = {
    1: "ILL_ILLOPC",
    2: "ILL_ILLOPN",
    3: "ILL_ILLADR",
    4: "ILL_ILLTRP",
    5: "ILL_PRVOPC",
    6: "ILL_PRVREG",
    7: "ILL_COPROC",
    8: "ILL_BADSTK",
}
TRAP_CODES = {1: "TRAP_BRKPT", 2: "TRAP_TRACE"}
GENERIC_CODES = {0: "SI_USER", 0x80: "SI_KERNEL", -6: "SI_TKILL"}


class CoreError(ValueError):
    """Raised when the input is not a supported ELF core dump."""


@dataclass(frozen=True)
class ThreadInfo:
    pid: int | None
    signal: int


@dataclass(frozen=True)
class Segment:
    index: int
    vaddr: int
    memsz: int
    filesz: int
    offset: int
    flags: int

    @property
    def perms(self) -> str:
        text = "r" if self.flags & PF_R else "-"
        text += "w" if self.flags & PF_W else "-"
        text += "x" if self.flags & PF_X else "-"
        return text


@dataclass(frozen=True)
class Mapping:
    start: int
    end: int
    file_offset_pages: int
    path: str


@dataclass(frozen=True)
class FaultLocation:
    segment_index: int
    start: int
    end: int
    perms: str
    file_path: str | None
    file_offset: int | None


@dataclass(frozen=True)
class CoreInfo:
    class_name: str
    endian: str
    machine: int
    machine_name: str
    process_name: str
    command: str
    pid: int | None
    ppid: int | None
    signal: int | None
    signal_name: str | None
    signal_code: int | None
    signal_code_name: str | None
    fault_address: int | None
    build_id: str | None
    threads: tuple[ThreadInfo, ...]
    segments: tuple[Segment, ...]
    mappings: tuple[Mapping, ...]
    fault_location: FaultLocation | None
    auxv: tuple[tuple[int, int], ...]
    notes: tuple[str, ...]


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _signal_name(number: int | None) -> str | None:
    if number is None:
        return None
    return SIGNAL_NAMES.get(number, f"SIG{number}")


def _signal_code_name(signal: int, code: int) -> str | None:
    if signal == 11:
        return SEGV_CODES.get(code, GENERIC_CODES.get(code))
    if signal == 7:
        return BUS_CODES.get(code, GENERIC_CODES.get(code))
    if signal == 8:
        return FPE_CODES.get(code, GENERIC_CODES.get(code))
    if signal == 4:
        return ILL_CODES.get(code, GENERIC_CODES.get(code))
    if signal == 5:
        return TRAP_CODES.get(code, GENERIC_CODES.get(code))
    return GENERIC_CODES.get(code)


def _text(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", errors="replace")


def _parse_notes(
    data: bytes,
    note_ranges: list[tuple[int, int]],
    bits: int,
    endian: str,
    word: str,
) -> tuple[
    str,
    str,
    int | None,
    int | None,
    list[ThreadInfo],
    list[Mapping],
    int,
    list[tuple[int, int]],
    int | None,
    int | None,
    int | None,
    list[str],
    str | None,
]:
    process_name = ""
    command = ""
    pid: int | None = None
    ppid: int | None = None
    threads: list[ThreadInfo] = []
    mappings: list[Mapping] = []
    page_size = 0
    auxv: list[tuple[int, int]] = []
    siginfo_signal: int | None = None
    siginfo_code: int | None = None
    siginfo_addr: int | None = None
    notes: list[str] = []
    seen_notes: set[str] = set()
    build_id: str | None = None

    def mark(name: str) -> None:
        if name not in seen_notes:
            seen_notes.add(name)
            notes.append(name)

    word_size = 8 if bits == 64 else 4
    prpsinfo_size = 136 if bits == 64 else 128
    prpsinfo_pid_offset = 24 if bits == 64 else 16
    prpsinfo_fname_offset = 40 if bits == 64 else 32
    prpsinfo_args_offset = 56 if bits == 64 else 48
    prstatus_size = 48 if bits == 64 else 40
    prstatus_pid_offset = 32 if bits == 64 else 24

    for start, size in note_ranges:
        end = start + size
        pos = start
        while pos < end:
            if end - pos < 12:
                raise CoreError("truncated note header")
            namesz, descsz, ntype = struct.unpack_from(f"{endian}III", data, pos)
            pos += 12
            if namesz > end - pos or pos + _align4(namesz) > end:
                raise CoreError("truncated note name")
            raw_name = data[pos : pos + namesz]
            pos += _align4(namesz)
            if descsz > end - pos or pos + _align4(descsz) > end:
                raise CoreError("truncated note descriptor")
            desc = data[pos : pos + descsz]
            pos += _align4(descsz)
            name = _text(raw_name)
            if name == "GNU":
                if ntype == 3:
                    if len(desc) > 128:
                        raise CoreError("unreasonable GNU build-id note")
                    if build_id is None and desc:
                        build_id = desc.hex()
                    mark("NT_GNU_BUILD_ID")
                continue
            if name not in {"", "CORE", "LINUX"}:
                continue

            if ntype == NT_PRPSINFO:
                if len(desc) < prpsinfo_size:
                    raise CoreError("truncated NT_PRPSINFO note")
                if pid is None:
                    pid, ppid = struct.unpack_from(f"{endian}ii", desc, prpsinfo_pid_offset)
                    process_name = _text(desc[prpsinfo_fname_offset : prpsinfo_fname_offset + 16])
                    command = _text(desc[prpsinfo_args_offset : prpsinfo_args_offset + 80])
                mark("NT_PRPSINFO")
            elif ntype == NT_PRSTATUS:
                if len(desc) < prstatus_size:
                    raise CoreError("truncated NT_PRSTATUS note")
                signo = struct.unpack_from(f"{endian}i", desc, 0)[0]
                cursig = struct.unpack_from(f"{endian}h", desc, 12)[0]
                thread_pid = struct.unpack_from(f"{endian}i", desc, prstatus_pid_offset)[0]
                threads.append(
                    ThreadInfo(
                        pid=thread_pid if thread_pid != 0 else None,
                        signal=signo if signo != 0 else cursig,
                    )
                )
                mark("NT_PRSTATUS")
            elif ntype == NT_SIGINFO:
                if len(desc) < 12:
                    raise CoreError("truncated NT_SIGINFO note")
                signo, _errno, code = struct.unpack_from(f"{endian}iii", desc, 0)
                siginfo_signal = signo
                siginfo_code = code
                if signo in FAULT_SIGNALS:
                    address_offset = 16 if bits == 64 else 12
                    address_size = 8 if bits == 64 else 4
                    if len(desc) >= address_offset + address_size:
                        siginfo_addr = struct.unpack_from(f"{endian}{word}", desc, address_offset)[
                            0
                        ]
                mark("NT_SIGINFO")
            elif ntype == NT_FILE:
                if len(desc) < 2 * word_size:
                    raise CoreError("truncated NT_FILE note")
                count, page_size = struct.unpack_from(f"{endian}{word}{word}", desc, 0)
                if count > 1_000_000:
                    raise CoreError("unreasonable NT_FILE mapping count")
                entries_end = 2 * word_size + count * 3 * word_size
                if entries_end > len(desc):
                    raise CoreError("truncated NT_FILE note")
                name_pos = entries_end
                for index in range(count):
                    entry_pos = 2 * word_size + index * 3 * word_size
                    map_start, map_end, file_pages = struct.unpack_from(
                        f"{endian}{word}{word}{word}", desc, entry_pos
                    )
                    nul = desc.find(b"\0", name_pos)
                    if nul == -1:
                        raise CoreError("truncated NT_FILE filename")
                    path = desc[name_pos:nul].decode("utf-8", errors="replace")
                    name_pos = nul + 1
                    mappings.append(
                        Mapping(
                            start=map_start,
                            end=map_end,
                            file_offset_pages=file_pages,
                            path=path,
                        )
                    )
                mark("NT_FILE")
            elif ntype in {NT_FPREGSET, NT_PRXFPREG, NT_X86_XSTATE, NT_ARM_VFP}:
                extra_notes = {
                    NT_FPREGSET: "NT_FPREGSET",
                    NT_PRXFPREG: "NT_PRXFPREG",
                    NT_X86_XSTATE: "NT_X86_XSTATE",
                    NT_ARM_VFP: "NT_ARM_VFP",
                }
                mark(extra_notes[ntype])
            elif ntype == NT_AUXV:
                aux_pos = 0
                while aux_pos + 2 * word_size <= len(desc):
                    aux_type, aux_value = struct.unpack_from(f"{endian}{word}{word}", desc, aux_pos)
                    aux_pos += 2 * word_size
                    if aux_type == 0:
                        break
                    auxv.append((aux_type, aux_value))
                mark("NT_AUXV")

    return (
        process_name,
        command,
        pid,
        ppid,
        threads,
        mappings,
        page_size,
        auxv,
        siginfo_signal,
        siginfo_code,
        siginfo_addr,
        notes,
        build_id,
    )


def parse_core(data: bytes) -> CoreInfo:
    """Parse an ELF core dump from bytes."""

    if len(data) < 16:
        raise CoreError("file is too small to be an ELF core")
    if data[:4] != ELF_MAGIC:
        raise CoreError("not an ELF file: bad magic")
    elf_class = data[4]
    if elf_class not in (1, 2):
        raise CoreError(f"unsupported ELF class: {elf_class}")
    elf_data = data[5]
    if elf_data not in (1, 2):
        raise CoreError(f"unsupported ELF data encoding: {elf_data}")
    endian = "<" if elf_data == 1 else ">"
    bits = 32 if elf_class == 1 else 64
    header_size = 64 if bits == 64 else 52
    if len(data) < header_size:
        raise CoreError("truncated ELF header")

    if bits == 64:
        (
            _ident,
            elf_type,
            machine,
            _version,
            _entry,
            phoff,
            _shoff,
            _flags,
            _ehsize,
            phentsize,
            phnum,
            _shentsize,
            _shnum,
            _shstrndx,
        ) = struct.unpack_from(f"{endian}16sHHIQQQIHHHHHH", data, 0)
        expected_phentsize = 56
    else:
        (
            _ident,
            elf_type,
            machine,
            _version,
            _entry,
            phoff,
            _shoff,
            _flags,
            _ehsize,
            phentsize,
            phnum,
            _shentsize,
            _shnum,
            _shstrndx,
        ) = struct.unpack_from(f"{endian}16sHHIIIIIHHHHHH", data, 0)
        expected_phentsize = 32

    if elf_type != ET_CORE:
        raise CoreError(f"not an ELF core file (e_type={elf_type})")
    if phoff == 0 or phnum == 0:
        raise CoreError("core file has no program headers")
    if phentsize < expected_phentsize:
        raise CoreError(f"invalid program header entry size: {phentsize}")
    if phoff + phnum * phentsize > len(data):
        raise CoreError("program header table extends beyond end of file")

    segments: list[Segment] = []
    note_ranges: list[tuple[int, int]] = []
    for index in range(phnum):
        entry_offset = phoff + index * phentsize
        if bits == 32:
            (
                p_type,
                p_offset,
                p_vaddr,
                _p_paddr,
                p_filesz,
                p_memsz,
                p_flags,
                _p_align,
            ) = struct.unpack_from(f"{endian}IIIIIIII", data, entry_offset)
        else:
            (
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                _p_paddr,
                p_filesz,
                p_memsz,
                _p_align,
            ) = struct.unpack_from(f"{endian}IIQQQQQQ", data, entry_offset)
        if p_offset + p_filesz > len(data):
            raise CoreError(f"segment {index} extends beyond end of file")
        if p_type == PT_LOAD:
            segments.append(
                Segment(
                    index=len(segments),
                    vaddr=p_vaddr,
                    memsz=p_memsz,
                    filesz=p_filesz,
                    offset=p_offset,
                    flags=p_flags,
                )
            )
        elif p_type == PT_NOTE:
            note_ranges.append((p_offset, p_filesz))

    word = "Q" if bits == 64 else "I"
    (
        process_name,
        command,
        pid,
        ppid,
        threads,
        mappings,
        page_size,
        auxv,
        siginfo_signal,
        siginfo_code,
        siginfo_addr,
        notes,
        build_id,
    ) = _parse_notes(data, note_ranges, bits, endian, word)

    if siginfo_signal is not None:
        signal: int | None = siginfo_signal
        signal_code: int | None = siginfo_code
    else:
        signal = next((thread.signal for thread in threads if thread.signal != 0), None)
        signal_code = None
    fault_address = (
        siginfo_addr if siginfo_signal is not None and siginfo_signal in FAULT_SIGNALS else None
    )

    fault_location: FaultLocation | None = None
    if fault_address is not None:
        for segment in segments:
            if segment.vaddr <= fault_address < segment.vaddr + segment.memsz:
                file_path: str | None = None
                file_offset: int | None = None
                for mapping in mappings:
                    if mapping.start <= fault_address < mapping.end:
                        file_path = mapping.path
                        if page_size:
                            file_offset = (
                                mapping.file_offset_pages * page_size
                                + fault_address
                                - mapping.start
                            )
                        break
                fault_location = FaultLocation(
                    segment_index=segment.index,
                    start=segment.vaddr,
                    end=segment.vaddr + segment.memsz,
                    perms=segment.perms,
                    file_path=file_path,
                    file_offset=file_offset,
                )
                break

    return CoreInfo(
        class_name=f"ELF{bits}",
        endian="little" if elf_data == 1 else "big",
        machine=machine,
        machine_name=MACHINE_NAMES.get(machine, f"UNKNOWN-0x{machine:x}"),
        process_name=process_name,
        command=command,
        pid=pid,
        ppid=ppid,
        signal=signal,
        signal_name=_signal_name(signal),
        signal_code=signal_code,
        signal_code_name=(
            _signal_code_name(signal, signal_code)
            if signal is not None and signal_code is not None
            else None
        ),
        fault_address=fault_address,
        build_id=build_id,
        threads=tuple(threads),
        segments=tuple(segments),
        mappings=tuple(mappings),
        fault_location=fault_location,
        auxv=tuple(auxv),
        notes=tuple(notes),
    )


def diagnose(info: CoreInfo) -> tuple[str, ...]:
    """Return short triage tags that classify the crash context."""

    tags: list[str] = []
    if info.signal_name is not None:
        tags.append(f"signal-{info.signal_name.lower()}")
    if info.fault_address is not None:
        if info.fault_address == 0:
            tags.append("null-deref")
        elif info.fault_address < 0x1000:
            tags.append("null-page-deref")
        elif info.fault_address < 0x10000:
            tags.append("low-address-fault")
        if info.fault_location is None:
            tags.append("unmapped-address")
        else:
            tags.append("mapped-address")
            tags.append(
                "file-backed-mapping" if info.fault_location.file_path else "anonymous-mapping"
            )
            if "w" not in info.fault_location.perms:
                tags.append("not-writable-mapping")
    if len(info.threads) > 1:
        tags.append("multi-threaded")
    if info.build_id is not None:
        tags.append("build-id-present")
    return tuple(tags)
