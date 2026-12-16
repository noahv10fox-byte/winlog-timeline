"""Tests for the winlog-timeline command line interface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from winlog_timeline.cli import main


def _write_events(path: Path) -> Path:
    records = [
        {
            "TimeCreated": "2026-12-15T21:00:00Z",
            "EventID": 4625,
            "Computer": "DC01",
            "TargetUserName": "admin",
            "IpAddress": "203.0.113.5",
            "LogonType": 3,
        },
        {
            "TimeCreated": "2026-12-15T21:01:00Z",
            "EventID": 4625,
            "Computer": "DC01",
            "TargetUserName": "admin",
            "IpAddress": "203.0.113.5",
            "LogonType": 3,
        },
        {
            "TimeCreated": "2026-12-15T21:02:00Z",
            "EventID": 4624,
            "Computer": "DC01",
            "TargetUserName": "admin",
            "IpAddress": "203.0.113.5",
            "LogonType": 3,
        },
        {"TimeCreated": "2026-12-15T21:03:00Z", "EventID": 1102, "Computer": "DC01"},
        {"TimeCreated": "bad", "EventID": 4625},
    ]
    path.write_text(json.dumps(records), encoding="utf-8")
    return path


def test_cli_outputs_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_events(tmp_path / "events.json")
    exit_code = main([str(path), "--brute-threshold", "2"])
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["tool"] == "winlog-timeline"
    assert report["options"]["brute_threshold"] == 2
    assert report["summary"]["events"] == 4
    assert report["summary"]["skipped"] == 1
    assert report["summary"]["findings"] == 2
    assert [finding["rule"] for finding in report["findings"]] == [
        "bruteforce_then_success",
        "log_cleared",
    ]
    assert report["timeline"][0]["summary"] == (
        "failed logon user=admin src=203.0.113.5 logon_type=3"
    )


def test_cli_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main([str(tmp_path / "missing.json")])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "error: cannot read" in captured.err


def test_cli_bad_inputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{nope", encoding="utf-8")
    assert main([str(bad_json)]) == 2
    captured = capsys.readouterr()
    assert "error:" in captured.err and "invalid JSON" in captured.err

    path = _write_events(tmp_path / "events.json")
    assert main([str(path), "--window-minutes", "0"]) == 2
    captured = capsys.readouterr()
    assert "window-minutes must be at least 1" in captured.err
