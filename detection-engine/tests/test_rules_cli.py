"""The command line: python -m soc_engine.rules FILE [--json] [--rule RULE_ID]."""

import json

from soc_engine.rules.__main__ import main

GUEST_FILE = "Network_Service_Guest_added_to_admins_4732.evtx"


def test_cli_prints_nothing_for_a_benign_file(fixtures_dir, capsys):
    exit_code = main([str(fixtures_dir / "otrf_sample.json")])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert captured.out == ""
    assert "otrf_sample.json: 0 alert(s)" in captured.err


def test_cli_prints_one_line_per_alert(dataset_file, capsys):
    exit_code = main([str(dataset_file(GUEST_FILE))])

    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert exit_code == 0
    assert len(lines) == 2
    assert all("PY-ACCT-001" in line and "critical" in line for line in lines)
    assert "2 alert(s)" in captured.err


def test_cli_json_output_and_rule_filter(dataset_file, capsys):
    path = str(dataset_file(GUEST_FILE))

    assert main([path, "--json", "--rule", "py-acct-001"]) == 0
    alerts = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [alert["rule_id"] for alert in alerts] == ["PY-ACCT-001", "PY-ACCT-001"]

    assert main([path, "--rule", "PY-NET-001"]) == 0
    assert capsys.readouterr().out == ""


def test_cli_reports_errors_without_a_traceback(tmp_path, capsys):
    assert main([str(tmp_path / "missing.evtx")]) == 1
    assert "error:" in capsys.readouterr().err

    assert main([str(tmp_path / "missing.evtx"), "--rule", "PY-NOPE-999"]) == 2
    assert "unknown rule ID: PY-NOPE-999" in capsys.readouterr().err
