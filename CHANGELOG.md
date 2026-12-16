# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- ELF32 and ELF64 core dump parser for little- and big-endian files with
  bounds checks for headers, program headers, segments and notes.
- Parsing of `NT_PRPSINFO`, `NT_SIGINFO`, `NT_PRSTATUS`, `NT_FILE` and
  `NT_AUXV` notes, including multiple threads and file mappings.
- Fault address resolution against `PT_LOAD` segments and `NT_FILE` mappings.
- Human-readable triage output and `--json` output with process, signal,
  thread, segment, mapping, auxv and note details.
- Tests with synthetic 64-bit and 32-bit cores plus malformed and truncated
  inputs, CI, tag-driven release workflow and MIT license.
