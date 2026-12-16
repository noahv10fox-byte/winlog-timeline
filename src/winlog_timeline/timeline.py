"""Load Windows event CSV/JSON exports, build a timeline and flag sequences."""

from __future__ import annotations

import bisect
import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from winlog_timeline import __version__

EVENT_NAMES: dict[int, str] = {
    104: "system log cleared",
    1102: "security log cleared",
    4624: "successful logon",
    4625: "failed logon",
    4648: "explicit credential logon",
    4688: "process creation",
    4720: "user account created",
    7045: "service installed",
    4104: "powershell script block",
    1: "process creation (sysmon)",
}

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)
_DOTNET_DATE_RE = re.compile(r"^\\?/Date\((-?\d+)(?:[+-]\d{4})?\)\\?/$")

TIME_FIELDS = (
    "timecreated",
    "timegenerated",
    "timestamp",
    "date and time",
    "date",
    "time",
    "systemtime",
    "@systemtime",
)
EVENT_ID_FIELDS = ("eventid", "event_id", "event id", "id")
HOST_FIELDS = ("computer", "hostname", "host", "pscomputername", "machinename")
USER_FIELDS = ("targetusername", "subjectusername", "username", "user", "accountname")
SOURCE_IP_FIELDS = ("ipaddress", "source_ip", "sourceip", "clientaddress", "ip")
LOGON_TYPE_FIELDS = ("logontype", "logon_type", "logontypeid")
TARGET_USER_FIELDS = ("targetusername", "target_user", "accountname")
COMMAND_FIELDS = ("commandline", "command_line", "command")
SERVICE_FIELDS = ("servicename", "service", "service_name")
MESSAGE_FIELDS = ("message", "description", "rawmessage")

POWERSHELL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-enc(?:odedcommand)?\b", re.IGNORECASE), "-EncodedCommand"),
    (re.compile(r"frombase64string", re.IGNORECASE), "FromBase64String"),
    (re.compile(r"invoke-expression|\biex\b", re.IGNORECASE), "Invoke-Expression"),
    (re.compile(r"downloadstring|downloadfile|net\.webclient", re.IGNORECASE), "download cradle"),
    (re.compile(r"(?:-windowstyle|-w)\s+hidden", re.IGNORECASE), "hidden window"),
)


class InputError(Exception):
    """Raised when inputs or options cannot be processed."""


@dataclass(frozen=True)
class Options:
    """Sequence analysis settings."""

    window_minutes: int = 15
    fail_threshold: int = 5
    brute_threshold: int = 3
    spray_threshold: int = 4


@dataclass(frozen=True)
class Event:
    """A normalized Windows event."""

    timestamp: datetime
    event_id: int
    host: str | None
    user: str | None
    source_ip: str | None
    logon_type: int | None
    target_user: str | None
    command_line: str | None
    service_name: str | None
    message: str | None


def parse_timestamp(value: Any) -> datetime | None:
    """Parse ISO-8601, epoch (seconds or milliseconds), or ``/Date(ms)/``."""

    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            return None
        if abs(number) >= 1e11:
            number /= 1000.0
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    dotnet = _DOTNET_DATE_RE.match(text)
    if dotnet is not None:
        try:
            return datetime.fromtimestamp(int(dotnet.group(1)) / 1000.0, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if text.lstrip("-").replace(".", "", 1).isdigit():
        return parse_timestamp(float(text))
    match = _ISO_RE.match(text)
    if match is None:
        return None
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    micro = int((fraction or "0").ljust(6, "0")[:6])
    try:
        parsed = datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second), micro
        )
    except ValueError:
        return None
    offset = timezone.utc
    if zone and zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        hours, minutes = int(digits[:2]), int(digits[2:4])
        if hours > 23 or minutes > 59:
            return None
        offset = timezone(sign * timedelta(hours=hours, minutes=minutes))
    return parsed.replace(tzinfo=offset).astimezone(timezone.utc)


def format_timestamp(moment: datetime) -> str:
    """Format an aware datetime as UTC with milliseconds."""

    utc = moment.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def _lower_keys(mapping: dict[str, Any]) -> dict[str, Any]:
    return {str(key).lower(): value for key, value in mapping.items()}


def _eventdata_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return _lower_keys(value)
    if isinstance(value, list):
        result: dict[str, Any] = {}
        for entry in value:
            if not isinstance(entry, dict):
                continue
            lowered = _lower_keys(entry)
            name = lowered.get("@name") or lowered.get("name")
            if isinstance(name, str) and name.strip():
                result[name.strip().lower()] = lowered.get(
                    "#text", lowered.get("value", lowered.get("text"))
                )
        return result
    return {}


def _flatten_event(item: dict[str, Any]) -> dict[str, Any]:
    nested = item.get("Event")
    raw: dict[str, Any] = nested if isinstance(nested, dict) else item
    flat: dict[str, Any] = {}
    system = raw.get("System")
    if isinstance(system, dict):
        for key, value in _lower_keys(system).items():
            if isinstance(value, dict):
                for sub_key, sub_value in _lower_keys(value).items():
                    flat[sub_key] = sub_value
                flat[key] = value.get("#text", value)
            else:
                flat[key] = value
    flat.update(_eventdata_dict(raw.get("EventData")))
    for key, value in _lower_keys(raw).items():
        if key in ("event", "system", "eventdata"):
            continue
        flat.setdefault(key, value.get("#text", value) if isinstance(value, dict) else value)
    return flat


def _first(flat: dict[str, Any], names: tuple[str, ...]) -> str | None:
    for name in names:
        value = flat.get(name)
        if value is None or isinstance(value, (dict, list)):
            continue
        text = str(value).strip()
        if text:
            return text
    return None


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def event_from_record(record: dict[str, Any]) -> Event | None:
    """Normalize one JSON/CSV event record; return None when unusable."""

    flat = _flatten_event(record)
    moment: datetime | None = None
    for name in TIME_FIELDS:
        moment = parse_timestamp(_scalar(flat.get(name)))
        if moment is not None:
            break
    event_id: int | None = None
    for name in EVENT_ID_FIELDS:
        event_id = _to_int(_scalar(flat.get(name)))
        if event_id is not None:
            break
    if moment is None or event_id is None:
        return None
    logon_type: int | None = None
    for name in LOGON_TYPE_FIELDS:
        logon_type = _to_int(_scalar(flat.get(name)))
        if logon_type is not None:
            break
    return Event(
        timestamp=moment,
        event_id=event_id,
        host=_first(flat, HOST_FIELDS),
        user=_first(flat, USER_FIELDS),
        source_ip=_first(flat, SOURCE_IP_FIELDS),
        logon_type=logon_type,
        target_user=_first(flat, TARGET_USER_FIELDS),
        command_line=_first(flat, COMMAND_FIELDS),
        service_name=_first(flat, SERVICE_FIELDS),
        message=_first(flat, MESSAGE_FIELDS),
    )


def _scalar(value: Any) -> Any:
    if isinstance(value, dict):
        return value.get("#text")
    if isinstance(value, list):
        return None
    return value


def _load_csv(text: str) -> list[dict[str, Any]]:
    if text.startswith("#TYPE"):
        _, _, text = text.partition("\n")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or all(not (name or "").strip() for name in reader.fieldnames):
        raise InputError("CSV file has no header row")
    rows: list[dict[str, Any]] = []
    for row in reader:
        values = [value for key, value in row.items() if key is not None]
        if all(not isinstance(value, str) or not value.strip() for value in values):
            continue
        rows.append({str(key): value for key, value in row.items() if key is not None})
    return rows


def load_records(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Load raw event records from a CSV or JSON export."""

    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    stripped = text.lstrip()
    if not stripped:
        return [], 0
    if path.suffix.lower() == ".json" or stripped[0] in "[{":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise InputError(f"{path}: invalid JSON: {exc}") from exc
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)], len(data)
        if isinstance(data, dict) and isinstance(data.get("Events"), list):
            events = data["Events"]
            return [item for item in events if isinstance(item, dict)], len(events)
        if isinstance(data, dict):
            return [data], 1
        raise InputError(f"{path}: unsupported JSON event export shape")
    rows = _load_csv(text)
    return rows, len(rows)


def load_events(path: Path) -> tuple[list[Event], int, int]:
    """Load normalized events plus total and skipped record counts."""

    records, total = load_records(path)
    events: list[Event] = []
    skipped = total - len(records)
    for record in records:
        event = event_from_record(record)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return events, total, skipped


def _summary(event: Event) -> str:
    parts = [EVENT_NAMES.get(event.event_id, f"event {event.event_id}")]
    if event.user:
        parts.append(f"user={event.user}")
    if event.source_ip:
        parts.append(f"src={event.source_ip}")
    if event.logon_type is not None:
        parts.append(f"logon_type={event.logon_type}")
    if event.service_name:
        parts.append(f"service={event.service_name}")
    if event.command_line:
        command = event.command_line
        if len(command) > 80:
            command = command[:77] + "..."
        parts.append(f"cmd={command}")
    return " ".join(parts)


def timeline_entry(event: Event) -> dict[str, Any]:
    """Build one timeline entry."""

    return {
        "timestamp": format_timestamp(event.timestamp),
        "host": event.host,
        "event_id": event.event_id,
        "event": EVENT_NAMES.get(event.event_id, f"event {event.event_id}"),
        "user": event.user,
        "source_ip": event.source_ip,
        "summary": _summary(event),
    }


def _finding(
    rule: str,
    severity: str,
    detail: str,
    first: datetime,
    last: datetime,
    **extra: Any,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "rule": rule,
        "severity": severity,
        "detail": detail,
        "first_seen": format_timestamp(first),
        "last_seen": format_timestamp(last),
    }
    finding.update(extra)
    return finding


def _burst(
    times: list[datetime], window: timedelta, threshold: int
) -> tuple[int, datetime, datetime] | None:
    for index, start in enumerate(times):
        end_index = index
        while end_index + 1 < len(times) and times[end_index + 1] - start <= window:
            end_index += 1
        count = end_index - index + 1
        if count >= threshold:
            return count, times[index], times[end_index]
    return None


def _spray(
    events: list[Event], window: timedelta, threshold: int
) -> tuple[list[str], int, datetime, datetime] | None:
    for index, start in enumerate(events):
        window_events = [start]
        next_index = index + 1
        while next_index < len(events) and events[next_index].timestamp - start.timestamp <= window:
            window_events.append(events[next_index])
            next_index += 1
        names: dict[str, str] = {}
        for event in window_events:
            name = event.target_user or event.user
            if name:
                names.setdefault(name.casefold(), name)
        if len(names) >= threshold:
            return (
                sorted(names.values()),
                len(window_events),
                window_events[0].timestamp,
                window_events[-1].timestamp,
            )
    return None


def detect_findings(events: list[Event], options: Options) -> list[dict[str, Any]]:
    """Detect suspicious sequences in time-ordered events."""

    window = timedelta(minutes=options.window_minutes)
    events = sorted(events, key=lambda event: event.timestamp)
    findings: list[dict[str, Any]] = []
    failed: dict[str, list[Event]] = {}
    successes: dict[str, list[Event]] = {}
    for event in events:
        if event.event_id == 4625 and event.source_ip:
            failed.setdefault(event.source_ip, []).append(event)
        elif event.event_id == 4624 and event.source_ip:
            successes.setdefault(event.source_ip, []).append(event)

    for ip in sorted(failed):
        group = failed[ip]
        burst = _burst([event.timestamp for event in group], window, options.fail_threshold)
        if burst is not None:
            count, first, last = burst
            hosts = sorted({event.host for event in group if event.host})
            findings.append(
                _finding(
                    "failed_logon_burst",
                    "high",
                    f"{count} failed logons from {ip} within {options.window_minutes} minutes",
                    first,
                    last,
                    source_ip=ip,
                    count=count,
                    hosts=hosts,
                )
            )
        spray = _spray(group, window, options.spray_threshold)
        if spray is not None:
            users, failures, first, last = spray
            findings.append(
                _finding(
                    "password_spray",
                    "high",
                    f"{len(users)} distinct users failed logon from {ip} "
                    f"within {options.window_minutes} minutes",
                    first,
                    last,
                    source_ip=ip,
                    users=users,
                    distinct_users=len(users),
                    failures=failures,
                )
            )

    for ip in sorted(successes):
        failure_times = [event.timestamp for event in failed.get(ip, [])]
        for success in successes[ip]:
            low = bisect.bisect_left(failure_times, success.timestamp - window)
            high = bisect.bisect_right(failure_times, success.timestamp)
            if high - low < options.brute_threshold:
                continue
            account = success.target_user or success.user
            detail = (
                f"{high - low} failed logons from {ip} before a successful logon "
                f"within {options.window_minutes} minutes"
            )
            if account:
                detail += f" for {account}"
            findings.append(
                _finding(
                    "bruteforce_then_success",
                    "high",
                    detail,
                    failure_times[low],
                    success.timestamp,
                    source_ip=ip,
                    failures=high - low,
                    user=account,
                    host=success.host,
                )
            )
            break

    for creation in events:
        if creation.event_id != 4720:
            continue
        account = creation.target_user or creation.user
        if not account:
            continue
        deadline = creation.timestamp + window
        for event in events:
            if event.timestamp < creation.timestamp:
                continue
            if event.timestamp > deadline:
                break
            if event.event_id != 4624:
                continue
            logon_account = event.target_user or event.user
            if logon_account and logon_account.casefold() == account.casefold():
                findings.append(
                    _finding(
                        "account_created_then_logon",
                        "high",
                        f"account {account} was created and then logged on "
                        f"within {options.window_minutes} minutes",
                        creation.timestamp,
                        event.timestamp,
                        user=account,
                        host=event.host,
                        created_host=creation.host,
                    )
                )
                break

    for event in events:
        if event.event_id in (104, 1102):
            label = "Security" if event.event_id == 1102 else "System"
            findings.append(
                _finding(
                    "log_cleared",
                    "high",
                    f"{label} log cleared on {event.host or 'unknown host'} "
                    f"(event {event.event_id})",
                    event.timestamp,
                    event.timestamp,
                    host=event.host,
                    event_id=event.event_id,
                    user=event.user,
                )
            )
        if event.event_id in (1, 4688, 4104):
            text = " ".join(part for part in (event.command_line, event.message) if part)
            if not text:
                continue
            for pattern, label in POWERSHELL_PATTERNS:
                match = pattern.search(text)
                if match is not None:
                    findings.append(
                        _finding(
                            "suspicious_powershell",
                            "high",
                            f"PowerShell command matched {label}: {match.group(0)}",
                            event.timestamp,
                            event.timestamp,
                            host=event.host,
                            event_id=event.event_id,
                            user=event.user,
                            indicator=label,
                        )
                    )
                    break
        if event.event_id == 7045:
            service = event.service_name or "unknown"
            findings.append(
                _finding(
                    "service_installed",
                    "medium",
                    f"service {service} installed on {event.host or 'unknown host'}",
                    event.timestamp,
                    event.timestamp,
                    host=event.host,
                    service=event.service_name,
                )
            )

    findings.sort(key=lambda item: (item["first_seen"], item["rule"], item["last_seen"]))
    return findings


def analyze_files(paths: list[Path], options: Options | None = None) -> dict[str, Any]:
    """Load all files, build the timeline and detect suspicious sequences."""

    if not paths:
        raise InputError("no input files given")
    settings = options or Options()
    if settings.window_minutes < 1:
        raise InputError("window-minutes must be at least 1")
    if settings.fail_threshold < 1:
        raise InputError("fail-threshold must be at least 1")
    if settings.brute_threshold < 1:
        raise InputError("brute-threshold must be at least 1")
    if settings.spray_threshold < 1:
        raise InputError("spray-threshold must be at least 1")
    events: list[Event] = []
    records_total = 0
    skipped = 0
    for path in paths:
        file_events, total, file_skipped = load_events(path)
        events.extend(file_events)
        records_total += total
        skipped += file_skipped
    ordered = sorted(events, key=lambda event: event.timestamp)
    findings = detect_findings(ordered, settings)
    timeline = [timeline_entry(event) for event in ordered]
    by_severity = {"high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding["severity"]] += 1
        by_rule[finding["rule"]] = by_rule.get(finding["rule"], 0) + 1
    return {
        "tool": "winlog-timeline",
        "version": __version__,
        "inputs": [str(path) for path in paths],
        "options": {
            "window_minutes": settings.window_minutes,
            "fail_threshold": settings.fail_threshold,
            "brute_threshold": settings.brute_threshold,
            "spray_threshold": settings.spray_threshold,
        },
        "timeline": timeline,
        "findings": findings,
        "summary": {
            "records_total": records_total,
            "events": len(ordered),
            "skipped": skipped,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
            "first_event": timeline[0]["timestamp"] if timeline else None,
            "last_event": timeline[-1]["timestamp"] if timeline else None,
        },
    }
