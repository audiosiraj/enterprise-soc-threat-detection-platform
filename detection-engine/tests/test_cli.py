import json

from soc_engine.parser.__main__ import main


# capsys is a built-in pytest fixture that captures what the code prints.
def test_cli_prints_json_lines(fixtures_dir, capsys):
    exit_code = main([str(fixtures_dir / "otrf_sample.json"), "--limit", "2"])

    lines = capsys.readouterr().out.splitlines()
    assert exit_code == 0
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["event_id"] == 1
    assert first["timestamp_utc"] == "2026-12-01T09:00:01Z"


def test_cli_summary_counts_events(fixtures_dir, capsys):
    exit_code = main([str(fixtures_dir / "otrf_sample.json"), "--summary"])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "logon_success" in output
    assert "scheduled_task_created" in output
    assert len(output.splitlines()) == 5  # five different Event IDs


def test_cli_reports_errors_without_a_traceback(tmp_path, capsys):
    exit_code = main([str(tmp_path / "missing.evtx")])

    assert exit_code == 1
    assert "error:" in capsys.readouterr().err
