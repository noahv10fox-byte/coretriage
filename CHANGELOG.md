# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added `diagnosis` tags in text and JSON reports: signal tag, null/near-null
  / low-address / unmapped / mapped fault, file-backed or anonymous mapping,
  non-writable mapping, multi-threaded and build-id-present.
- Recognises `NT_FPREGSET`, `NT_PRXFPREG`, `NT_X86_XSTATE` and `NT_ARM_VFP`
  notes by name.
- New regression tests for diagnosis tags and extra note parsing.

## [0.2.0] - 2026-12-17

### Added

- GNU build-ID note parsing (`NT_GNU_BUILD_ID`, owner `GNU`), exposed as
  `build_id` in text and JSON output.
- Multi-file and directory triage for core dumps (`core`, `core.*`, `*.core`),
  stdin input with `-`, and combined JSON output with `file_count` and
  `cores`.

### Changed

- Per-input errors no longer stop the run; remaining inputs are still
  processed and the exit code is 1 when any input fails.

### Tests

- Added tests for build IDs, ELF32 little-endian cores, multi-file and
  directory runs, stdin input and a 250-case corrupted-core fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- ELF32/ELF64, little/big-endian core parsing: PT_LOAD segments, NT_PRPSINFO,
  NT_PRSTATUS, NT_SIGINFO, NT_FILE, NT_AUXV, signal and `si_code` names, fault
  location resolution.
- Human-readable report, `--json` output and strict error handling.
- Tests, CI, tag-driven release workflow and MIT license.
