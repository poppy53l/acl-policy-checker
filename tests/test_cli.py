from __future__ import annotations

import json

import pytest

from acl_policy_checker.cli import main


def data_args(root):
    return [
        "--topology",
        str(root / "network" / "topology.json"),
        "--policy",
        str(root / "network" / "policy.json"),
    ]


def test_check_correct_returns_zero(root, capsys):
    code = main(["check", str(root / "configs" / "correct.json"), *data_args(root)])
    output = capsys.readouterr().out
    assert code == 0
    assert "100 checks | 0 violations | 0 outages" in output
    assert "Result: PASS" in output


def test_check_bug_returns_one(root, capsys):
    code = main(["check", str(root / "configs" / "bug_broad_permit.json"), *data_args(root)])
    output = capsys.readouterr().out
    assert code == 1
    assert "VIOLATION" in output
    assert "Result: FAIL (3 mismatches)" in output


def test_exit_zero_overrides_failure_code(root):
    code = main(
        [
            "check",
            str(root / "configs" / "bug_broad_permit.json"),
            *data_args(root),
            "--exit-zero",
        ]
    )
    assert code == 0


def test_show_all_includes_matching_flows(root, capsys):
    main(
        [
            "check",
            str(root / "configs" / "correct.json"),
            *data_args(root),
            "--show-all",
        ]
    )
    output = capsys.readouterr().out
    assert output.count("OK") >= 100


def test_json_output_is_machine_readable(root, capsys):
    code = main(
        [
            "check",
            str(root / "configs" / "bug_missing_permit.json"),
            *data_args(root),
            "--format",
            "json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["result"] == "fail"
    assert payload["summary"] == {
        "checks": 100,
        "violations": 0,
        "outages": 1,
        "mismatches": 1,
    }
    assert payload["findings"][0]["outcome"] == "OUTAGE"
    assert payload["findings"][0]["dst"] == "db-server"


def test_json_show_all_contains_every_check(root, capsys):
    main(
        [
            "check",
            str(root / "configs" / "correct.json"),
            *data_args(root),
            "--format",
            "json",
            "--show-all",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["findings"]) == 100


def test_default_paths_work_from_project_root(root, monkeypatch):
    monkeypatch.chdir(root)
    assert main(["check", "configs/correct.json"]) == 0


def test_legacy_positional_invocation_still_works(root, monkeypatch):
    monkeypatch.chdir(root)
    assert main(["configs/correct.json"]) == 0


def test_legacy_all_flag_runs_the_suite(root, monkeypatch):
    monkeypatch.chdir(root)
    assert main(["--all"]) == 0


def test_options_before_the_config_are_still_checked(root, monkeypatch):
    monkeypatch.chdir(root)
    assert main(["--show-all", "configs/correct.json"]) == 0


def test_validate_accepts_a_good_configuration(root, capsys):
    code = main(["validate", str(root / "configs" / "correct.json"), *data_args(root)])
    output = capsys.readouterr().out
    assert code == 0
    assert output.startswith("valid:")
    assert "5 ACLs" in output


def test_validate_rejects_a_bad_configuration(root, tmp_path, capsys):
    path = tmp_path / "broken.json"
    path.write_text(
        json.dumps(
            {
                "acls": {},
                "bindings": [{"interface": "Gi9/9", "direction": "in", "acl": "X"}],
            }
        ),
        encoding="utf-8",
    )
    code = main(["validate", str(path), *data_args(root)])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err.startswith("error:")
    assert "unknown interface" in captured.err


def test_suite_runs_and_passes(root, capsys):
    code = main(["suite", "--suite", str(root / "suite.json")])
    output = capsys.readouterr().out
    assert code == 0
    assert "6 passed, 0 failed" in output
    assert "PASS  correct" in output


def test_suite_json_output(root, capsys):
    code = main(["suite", "--suite", str(root / "suite.json"), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["result"] == "pass"
    assert payload["passed"] == 6
    assert payload["failed"] == 0
    assert len(payload["scenarios"]) == 6


def test_suite_fails_when_expectations_do_not_hold(root, tmp_path, capsys):
    suite = {
        "topology": str(root / "network" / "topology.json"),
        "policy": str(root / "network" / "policy.json"),
        "scenarios": [
            {
                "config": str(root / "configs" / "correct.json"),
                "violations": 999,
                "outages": 0,
            }
        ],
    }
    path = tmp_path / "suite.json"
    path.write_text(json.dumps(suite), encoding="utf-8")

    code = main(["suite", "--suite", str(path)])
    output = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in output
    assert "1 failed" in output


def test_version_exits_cleanly(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "1.0.0" in capsys.readouterr().out


def test_missing_command_is_a_usage_error():
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
