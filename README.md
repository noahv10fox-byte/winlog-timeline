# winlog-timeline

`winlog-timeline` is a small offline Python tool that builds a time-ordered
timeline from Windows event exports in JSON or CSV and flags suspicious
sequences. Version **0.1.0**.

It is defensive and analytical: it reads local files, never contacts the
network, never modifies its inputs, and has no third-party dependencies.

## What it does

- Loads JSON exports as a list of events, an object with an `Events` list, or
  a single event object. Handles nested `Event` / `System` / `EventData`
  records (including `EventData` as a list of name/value pairs) and flat
  objects.
- Loads CSV exports, including PowerShell `Export-Csv` files that start with a
  `#TYPE` line. The first row must contain headers.
- Normalizes common field aliases (case-insensitive): `TimeCreated` /
  `TimeGenerated` / `timestamp` / `Date and Time`, `EventID` / `EventId` /
  `Id`, `Computer` / `Hostname`, `TargetUserName` / `SubjectUserName` /
   `UserName`, `IpAddress` / `SourceIp`, `LogonType`, `CommandLine`,
  `ServiceName`, `Message`.
- Parses timestamps as ISO-8601 (UTC assumed when no zone), epoch seconds,
  epoch milliseconds, and PowerShell `/Date(ms)/` values.
- Sorts events by time. Records without a parsable timestamp or event ID are
  skipped and counted.
- Emits a timeline with one entry per event and a readable summary line.
- Detects suspicious sequences and atomic events (see below).
- Prints a JSON report with timeline, findings, options, and a summary.

### Detection rules

| Rule | Severity | Signal |
| --- | --- | --- |
| `failed_logon_burst` | high | `--fail-threshold` (default 5) failed logons (4625) from one source IP within `--window-minutes` (default 15) |
| `password_spray` | high | failed logons (4625) from one source IP for `--spray-threshold` (default 4) distinct users within the window |
| `bruteforce_then_success` | high | `--brute-threshold` (default 3) failed logons (4625) from one source IP in the window before a successful logon (4624) from the same IP |
| `account_created_then_logon` | high | account creation (4720) followed by a successful logon (4624) for the same account within the window |
| `log_cleared` | high | Security log cleared (1102) or System log cleared (104) |
| `suspicious_powershell` | high | process creation (4688 / Sysmon 1) or PowerShell script block (4104) with `-EncodedCommand`/`-enc`, `FromBase64String`, `Invoke-Expression`/`iex`, a download cradle, or a hidden window flag |
| `service_installed` | medium | service installation (7045) |

Windows are inclusive: an event exactly `--window-minutes` after the first
event is still inside the window. Failed-logon counts for
`bruteforce_then_success` use failures at or before the successful logon time
within the preceding window.

## Install

Python 3.10 or newer is required.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
winlog-timeline events.json
winlog-timeline security.csv
winlog-timeline part1.json part2.csv --window-minutes 10
winlog-timeline events.json --fail-threshold 8 --spray-threshold 5
python -m winlog_timeline events.json
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--window-minutes N` | `15` | Correlation window in minutes |
| `--fail-threshold N` | `5` | Failed logons from one IP for `failed_logon_burst` |
| `--brute-threshold N` | `3` | Failed logons before a success for `bruteforce_then_success` |
| `--spray-threshold N` | `4` | Distinct failed-logon users from one IP for `password_spray` |

Exit codes: `0` when the report is written, `2` when a file cannot be read,
JSON is invalid, the export shape is unsupported, or an option is invalid. The
report goes to stdout as JSON; errors go to stderr.

### Real output example

Input `events.json` contains 11 flat events: five failed logons (4625) from
`203.0.113.5` for `admin`, one successful logon (4624) from the same IP, an
account creation (4720) for `svc-backup` followed by a logon (4624) for it,
Security log clear (1102), an encoded PowerShell process creation (4688), and
a service installation (7045).

Command:

```bash
winlog-timeline events.json
```

Real output:

```json
{
  "tool": "winlog-timeline",
  "version": "0.1.0",
  "inputs": [
    "events.json"
  ],
  "options": {
    "window_minutes": 15,
    "fail_threshold": 5,
    "brute_threshold": 3,
    "spray_threshold": 4
  },
  "timeline": [
    {
      "timestamp": "2026-12-15T21:00:00.000Z",
      "host": "DC01",
      "event_id": 4625,
      "event": "failed logon",
      "user": "admin",
      "source_ip": "203.0.113.5",
      "summary": "failed logon user=admin src=203.0.113.5 logon_type=3"
    },
    {
      "timestamp": "2026-12-15T21:01:00.000Z",
      "host": "DC01",
      "event_id": 4625,
      "event": "failed logon",
      "user": "admin",
      "source_ip": "203.0.113.5",
      "summary": "failed logon user=admin src=203.0.113.5 logon_type=3"
    },
    {
      "timestamp": "2026-12-15T21:02:00.000Z",
      "host": "DC01",
      "event_id": 4625,
      "event": "failed logon",
      "user": "admin",
      "source_ip": "203.0.113.5",
      "summary": "failed logon user=admin src=203.0.113.5 logon_type=3"
    },
    {
      "timestamp": "2026-12-15T21:03:00.000Z",
      "host": "DC01",
      "event_id": 4625,
      "event": "failed logon",
      "user": "admin",
      "source_ip": "203.0.113.5",
      "summary": "failed logon user=admin src=203.0.113.5 logon_type=3"
    },
    {
      "timestamp": "2026-12-15T21:04:00.000Z",
      "host": "DC01",
      "event_id": 4625,
      "event": "failed logon",
      "user": "admin",
      "source_ip": "203.0.113.5",
      "summary": "failed logon user=admin src=203.0.113.5 logon_type=3"
    },
    {
      "timestamp": "2026-12-15T21:05:00.000Z",
      "host": "DC01",
      "event_id": 4624,
      "event": "successful logon",
      "user": "admin",
      "source_ip": "203.0.113.5",
      "summary": "successful logon user=admin src=203.0.113.5 logon_type=3"
    },
    {
      "timestamp": "2026-12-15T21:06:00.000Z",
      "host": "DC01",
      "event_id": 4720,
      "event": "user account created",
      "user": "svc-backup",
      "source_ip": null,
      "summary": "user account created user=svc-backup"
    },
    {
      "timestamp": "2026-12-15T21:08:00.000Z",
      "host": "DC02",
      "event_id": 4624,
      "event": "successful logon",
      "user": "svc-backup",
      "source_ip": "10.0.0.20",
      "summary": "successful logon user=svc-backup src=10.0.0.20 logon_type=3"
    },
    {
      "timestamp": "2026-12-15T21:10:00.000Z",
      "host": "DC01",
      "event_id": 1102,
      "event": "security log cleared",
      "user": "admin",
      "source_ip": null,
      "summary": "security log cleared user=admin"
    },
    {
      "timestamp": "2026-12-15T21:11:00.000Z",
      "host": "WS01",
      "event_id": 4688,
      "event": "process creation",
      "user": "alice",
      "source_ip": null,
      "summary": "process creation user=alice cmd=powershell.exe -NoP -EncodedCommand SQBFAFgA"
    },
    {
      "timestamp": "2026-12-15T21:12:00.000Z",
      "host": "DC01",
      "event_id": 7045,
      "event": "service installed",
      "user": null,
      "source_ip": null,
      "summary": "service installed service=RemoteHelper"
    }
  ],
  "findings": [
    {
      "rule": "bruteforce_then_success",
      "severity": "high",
      "detail": "5 failed logons from 203.0.113.5 before a successful logon within 15 minutes for admin",
      "first_seen": "2026-12-15T21:00:00.000Z",
      "last_seen": "2026-12-15T21:05:00.000Z",
      "source_ip": "203.0.113.5",
      "failures": 5,
      "user": "admin",
      "host": "DC01"
    },
    {
      "rule": "failed_logon_burst",
      "severity": "high",
      "detail": "5 failed logons from 203.0.113.5 within 15 minutes",
      "first_seen": "2026-12-15T21:00:00.000Z",
      "last_seen": "2026-12-15T21:04:00.000Z",
      "source_ip": "203.0.113.5",
      "count": 5,
      "hosts": [
        "DC01"
      ]
    },
    {
      "rule": "account_created_then_logon",
      "severity": "high",
      "detail": "account svc-backup was created and then logged on within 15 minutes",
      "first_seen": "2026-12-15T21:06:00.000Z",
      "last_seen": "2026-12-15T21:08:00.000Z",
      "user": "svc-backup",
      "host": "DC02",
      "created_host": "DC01"
    },
    {
      "rule": "log_cleared",
      "severity": "high",
      "detail": "Security log cleared on DC01 (event 1102)",
      "first_seen": "2026-12-15T21:10:00.000Z",
      "last_seen": "2026-12-15T21:10:00.000Z",
      "host": "DC01",
      "event_id": 1102,
      "user": "admin"
    },
    {
      "rule": "suspicious_powershell",
      "severity": "high",
      "detail": "PowerShell command matched -EncodedCommand: -EncodedCommand",
      "first_seen": "2026-12-15T21:11:00.000Z",
      "last_seen": "2026-12-15T21:11:00.000Z",
      "host": "WS01",
      "event_id": 4688,
      "user": "alice",
      "indicator": "-EncodedCommand"
    },
    {
      "rule": "service_installed",
      "severity": "medium",
      "detail": "service RemoteHelper installed on DC01",
      "first_seen": "2026-12-15T21:12:00.000Z",
      "last_seen": "2026-12-15T21:12:00.000Z",
      "host": "DC01",
      "service": "RemoteHelper"
    }
  ],
  "summary": {
    "records_total": 11,
    "events": 11,
    "skipped": 0,
    "findings": 6,
    "by_severity": {
      "high": 5,
      "medium": 1,
      "low": 0
    },
    "by_rule": {
      "account_created_then_logon": 1,
      "bruteforce_then_success": 1,
      "failed_logon_burst": 1,
      "log_cleared": 1,
      "service_installed": 1,
      "suspicious_powershell": 1
    },
    "first_event": "2026-12-15T21:00:00.000Z",
    "last_event": "2026-12-15T21:12:00.000Z"
  }
}
```

## Development and tests

```bash
python -m pytest
ruff check .
ruff format --check .
python -m mypy src
```

The tests cover timestamp formats, flat and nested JSON shapes, CSV with
`#TYPE` and BOM, skipped records, timeline sorting and summaries, each
detection rule with window boundaries, option validation, and CLI output and
errors. CI runs Python 3.10, 3.11, and 3.12 with coverage gating at 85%.

## Honest limits

- This is a helper for exported events, not a live collector and not a parser
  for binary `.evtx` files. Export JSON or CSV first.
- Timestamps must be ISO-8601, epoch numbers, or PowerShell `/Date(ms)/`
  values. Locale formats such as `12/16/2026 1:22:47 AM` are not parsed; those
  records are counted as skipped.
- Field lookup uses a fixed alias list. Custom event data fields or unusual
  export layouts may be missed; nested `EventData` name/value lists and flat
  records are the supported shapes.
- The JSON object column of a CSV export (for example a raw `Event` blob) is
  not expanded recursively; CSV columns must be top-level fields.
- Correlations run over events from all given files together and use only
  event IDs, source IPs, account names, hosts, and simple text patterns.
  They do not check whether a logon actually succeeded beyond event ID 4624,
  do not resolve usernames across domains, and do not whitelist known
  administrative activity.
- Thresholds and windows are global. A finding is a lead to review, not proof
  of compromise. Text patterns can be evaded by obfuscation and can match
  benign scripts.
- Only one finding per rule per source IP (or per created account for
  `account_created_then_logon`) is emitted; repeated windows are not listed
  separately.
- All input is loaded into memory; split very large exports by host or time.
