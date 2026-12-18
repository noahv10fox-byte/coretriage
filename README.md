# coretriage

[![CI](https://github.com/noahv10fox-byte/coretriage/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/coretriage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`coretriage` reads Linux ELF core dumps offline and answers the first triage
questions: which process crashed, with which signal and `si_code`, at which
fault address, in which mapping or file offset, with which build ID and
threads. It parses ELF32 and ELF64 cores, little- and big-endian, without
`gdb` or `libbfd`.

## Installation

```sh
python -m pip install -e .
coretriage --version
```

## Showcase

Run on a generated ELF64 core with `NT_PRPSINFO`, `NT_SIGINFO`, `NT_PRSTATUS`,
`NT_FILE`, `NT_GNU_BUILD_ID` and `NT_AUXV`:

```console
$ coretriage demo-coretriage.core
core: demo-coretriage.core
format: ELF64 little-endian x86-64
process: crash_demo (pid 4242, ppid 4000)
command: ./crash_demo --boom
build id: a1b2c3d4e5f60718
signal: SIGSEGV (11), code SEGV_MAPERR (1)
fault address: 0x400020
fault location: segment 0 r-x 0x400000-0x401000 in /usr/bin/crash_demo at offset 0x20
threads: 2
segments: 2 PT_LOAD
mappings: 2 NT_FILE
auxv: pagesz=4096, uid=1000, euid=1000, gid=1000, egid=1000, secure=0
notes: NT_PRPSINFO, NT_SIGINFO, NT_PRSTATUS, NT_FILE, NT_GNU_BUILD_ID, NT_AUXV
```

Batch and machine-readable use:

```sh
coretriage /var/crash/                     # scans for core, core.* and *.core files
coretriage core.4242 core.4243 --json      # {"file_count": 2, "cores": [...]}
cat core.4242 | coretriage - --json
```

- A directory is scanned recursively for files named `core`, `core.*` or
  `*.core`; symlinks and other names are skipped. A single file argument is
  always parsed, whatever its name.
- One input gives the 0.1 report shape (`file`, `format`, `process`, ...).
  Multiple inputs or a directory give `file_count` and `cores`.
- Errors are printed to stderr per input; the other inputs still get audited.
  Exit code is 1 when any input could not be read or parsed, else 0.

## What is parsed

- **ELF header**: magic, class (ELF32/ELF64), data encoding (little/big
  endian), `e_type == ET_CORE`, program header size and bounds. Unknown
  machines are shown as `UNKNOWN-0x...`; known names cover x86, x86-64, ARM,
  AArch64, MIPS and RISC-V.
- **`PT_LOAD` segments**: virtual address, size, file size, flags (`rwx`).
- **`PT_NOTE` records** with owner `CORE`, `LINUX`, empty or `GNU`:
  - `NT_PRPSINFO`: process name, command line, pid, ppid. The first note wins.
  - `NT_PRSTATUS`: one thread per note (pid and signal).
  - `NT_SIGINFO`: signal number, `si_code` and, for fault signals (SIGILL,
    SIGTRAP, SIGBUS, SIGFPE, SIGSEGV), the fault address.
  - `NT_FILE`: file mappings with start, end, page offset and path.
  - `NT_AUXV`: key/value pairs (pagesz, uid, euid, gid, egid, secure shown).
  - `NT_GNU_BUILD_ID`: hex build ID of the main executable.
- **Derived fields**: signal name, per-signal `si_code` names, fault
  location (segment, permissions, mapped file path and file offset when the
  fault address falls in a mapping), and thread count.
- **Fallbacks**: without `NT_SIGINFO`, the signal comes from the first
  `NT_PRSTATUS` with a non-zero signal and no fault address is reported.
- **Strict structure**: truncated note headers, names, descriptors, filenames
  or fixed-size notes; segment data or program header tables beyond the end
  of the file; unreasonably large `NT_FILE` counts or GNU build IDs raise
  `CoreError` instead of guessing.

## Triage diagnosis (0.3.0)

`coretriage` now adds a `diagnosis` list to text and JSON output. Tags classify
the signal and fault address: `null-deref` (address 0), `null-page-deref`
(below 0x1000), `low-address-fault` (below 0x10000), `unmapped-address`,
`mapped-address`, `file-backed-mapping`, `anonymous-mapping`,
`not-writable-mapping`, `multi-threaded` and `build-id-present`.

Extra ELF notes are recognised by name in the `notes` list: `NT_FPREGSET`,
`NT_PRXFPREG`, `NT_X86_XSTATE` and `NT_ARM_VFP`.

```console
$ coretriage core.4242 --json | python -m json.tool | grep diagnosis -A6
  "diagnosis": [
    "signal-sigsegv",
    "mapped-address",
    "file-backed-mapping",
    "multi-threaded",
    "build-id-present"
  ]
```

## Limits

- Only note types above are interpreted. Register sets, FP/XSAVE state,
  `NT_PRFPREG`, `NT_PRXFPREG`, `NT_SIGINFO` extra fields, `NT_ARM_*`,
  `NT_X86_XSTATE`, `NT_386_*`, `NT_PPC_*` and NT_PRSTATUS layouts other than
  the x86/ARM-style offsets used here are not decoded. `NT_PRPSINFO` offsets
  are the Linux x86/x86-64/ARM/AArch64 layout; other architectures may give
  wrong names.
- Thread info is only `pid` and `signal`. The crashing thread is not
  identified; without `NT_SIGINFO` the first thread with a signal is used.
- The fault location is resolved only against `PT_LOAD` ranges and `NT_FILE`
  mappings. Anonymous memory is reported as a segment with no file path;
  stack/heap names are not inferred. A fault address outside every `PT_LOAD`
  segment is not resolved.
- `NT_FILE` filenames are decoded as UTF-8 with replacement characters, so
  non-UTF-8 paths are shown lossily. A 32-bit core with 64-bit-sized notes is
  not supported; note alignment is 4 bytes.
- The whole file is read into memory without a size limit. Compressed cores
  (systemd-coredump `.zst`, lz4) and Windows minidumps are not supported.
- No disassembly, backtraces, symbolization or heap analysis is performed.

- - Diagnoses are heuristic tags based on the signal, fault address and
  `NT_FILE` mappings; register state is not decoded, so the tool does not say
  whether the fault was a read or a write.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
