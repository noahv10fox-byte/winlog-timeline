# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Load Windows event exports from JSON (list, `Events` wrapper, single event, nested `Event`/`System`/`EventData`) and CSV (including `#TYPE` headers).
- Normalize common field aliases and parse ISO-8601, epoch, and `/Date(ms)/` timestamps.
- Build a time-sorted timeline with human-readable summaries.
- Detect failed logon bursts, password spray, brute force followed by success, account creation followed by logon, log clearing, suspicious PowerShell indicators, and service installations.
- Configurable window, burst, brute-force, and spray thresholds.
- JSON report with timeline, findings, options, and summary.
- CLI entry point `winlog-timeline`.

[0.1.0]: https://github.com/noahv10fox-byte/winlog-timeline/releases/tag/v0.1.0
