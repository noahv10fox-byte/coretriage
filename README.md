# coretriage

[![CI](https://github.com/noahv10fox-byte/coretriage/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/coretriage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`coretriage` reads a Linux ELF core dump offline and prints fast context for
triage: format, process name and command line, crash signal and code, fault
address and its ELF segment or file mapping, thread count, NT_FILE mappings,
selected auxiliary vector values and the note types found. It can also emit
JSON. It never loads memory images into a debugger and never executes target
code.

## Installation

```sh
python -m pip install -e .
coretriage --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

The repository tests build a small synthetic core with one process, two
threads, a `SIGSEGV` at `0x400020` and two file mappings. Running the tool on
that file prints:

```text
$ coretriage demo.core
core: demo.core
format: ELF64 little-endian x86-64
process: crash_demo (pid 4242, ppid 4000)
command: ./crash_demo --boom
signal: SIGSEGV (11), code SEGV_MAPERR (1)
fault address: 0x400020
fault location: segment 0 r-x 0x400000-0x401000 in /usr/bin/crash_demo at offset 0x20
threads: 2
segments: 2 PT_LOAD
mappings: 2 NT_FILE
auxv: pagesz=4096, uid=1000, euid=1000, gid=1000, egid=1000, secure=0
notes: NT_PRPSINFO, NT_SIGINFO, NT_PRSTATUS, NT_FILE, NT_AUXV
```

Emit JSON:

```sh
coretriage demo.core --json
```

The JSON object contains `file`, `format`, `process`, `signal`, `threads`,
`segments`, `mappings`, `fault_location`, `auxv` (numeric keys as strings)
and `notes`.

## What is parsed

- **ELF header**: class (ELF32/ELF64), endianness, type (must be `ET_CORE`),
  machine name and program headers.
- **PT_LOAD segments**: index, virtual range, memory and file sizes, offset
  and `rwx` permissions.
- **PT_NOTE records** with name `CORE`, `LINUX` or empty:
  - `NT_PRPSINFO`: process name, command line, PID and PPID.
  - `NT_SIGINFO`: crash signal, signal code and fault address for `SIGILL`,
    `SIGTRAP`, `SIGBUS`, `SIGFPE` and `SIGSEGV`.
  - `NT_PRSTATUS`: one thread per note, with PID and signal. If `NT_SIGINFO`
    is absent, the first non-zero thread signal becomes the crash signal.
  - `NT_FILE`: mappings (start, end, file page offset, path) and page size.
  - `NT_AUXV`: key/value pairs up to `AT_NULL`.
- **Fault resolution**: the fault address is matched against `PT_LOAD`
  segments and then against `NT_FILE` mappings, giving segment permissions,
  mapped path and byte offset when available.
- **Signal names and codes**: common signals plus `SEGV_*`, `BUS_*`, `FPE_*`,
  `ILL_*`, `TRAP_*` and generic `SI_*` codes. Other values use numeric
  fallbacks.

## Limits

- This is an ELF core metadata reader, not a debugger. It does not disassemble,
  unwind stacks, read process memory, resolve symbols, or process debug links.
- `NT_PRPSINFO`, `NT_PRSTATUS` and `NT_SIGINFO` layouts follow the common
  Linux 64-bit and 32-bit generic layouts. Unusual architectures or old
  kernels can use different register or structure layouts; only the shared
  leading fields are read, and results can be incomplete.
- Notes are read with 4-byte alignment, as Linux core dumps write them. Core
  files with different note alignment or compressed/encrypted containers are
  not supported.
- The fault address is reported only for fault signals. For other signals the
  `si_addr` union can hold unrelated data and is ignored.
- Auxiliary vector strings and pointers are not followed. Only numeric entries
  are shown; command-line and environment memory are not read.
- Signal code names cover common cases only. Unknown signals show `SIG<number>`
  and unknown codes show the raw number.
- Truncated headers, program tables, segments or known notes stop the parse
  with an error. Unknown note types and non-standard note names are ignored.
- The tool reads one core file and works fully offline. It does not inspect
  kernel `coredump_filter` behavior or system core patterns.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
