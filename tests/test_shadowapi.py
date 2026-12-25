"""shadowapi tests: normalization, traffic/spec drift, dual-format consistency."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from shadowapi import audit, normalize_path, passes, render_json, render_text  # noqa: E402


SPEC = {"paths": {"/users": {"GET": {"security": True, "responses": ["200"]}}}}


def setup(tmp_path: Path, log: str, spec: dict | None = None):
    s = tmp_path / "spec.json"
    l = tmp_path / "access.log"
    s.write_text(json.dumps(spec or SPEC), encoding="utf-8")
    l.write_text(log, encoding="utf-8")
    return str(s), str(l)


def test_normalize_path():
    assert normalize_path("/users/123?x=1") == "/users/{id}"
    assert normalize_path("/users/550e8400-e29b-41d4-a716-446655440000") == "/users/{id}"
    assert normalize_path("/health/") == "/health"


def test_clean_traffic(tmp_path):
    s, l = setup(tmp_path, "GET /users 200 auth=yes\n")
    report = audit(s, l)
    assert not report.findings


def test_undocumented_endpoint(tmp_path):
    s, l = setup(tmp_path, "GET /internal/debug 200 auth=yes\n")
    report = audit(s, l)
    assert "SA001" in {f.rule for f in report.findings}


def test_method_drift(tmp_path):
    s, l = setup(tmp_path, "DELETE /users 200 auth=yes\n")
    report = audit(s, l)
    assert "SA002" in {f.rule for f in report.findings}


def test_security_not_enforced(tmp_path):
    s, l = setup(tmp_path, "GET /users 200 auth=no\n")
    report = audit(s, l)
    assert "SA003" in {f.rule for f in report.findings}


def test_undeclared_status(tmp_path):
    s, l = setup(tmp_path, "GET /users 418 auth=yes\n")
    report = audit(s, l)
    assert "SA004" in {f.rule for f in report.findings}


def test_spec_path_never_observed(tmp_path):
    spec = {"paths": {"/users": {"GET": {}}, "/health": {"GET": {}}}}
    s, l = setup(tmp_path, "GET /users 200 auth=yes\n", spec)
    report = audit(s, l)
    assert "SA005" in {f.rule for f in report.findings}


def test_text_json_and_gate(tmp_path):
    s, l = setup(tmp_path, "GET /users 200 auth=no\nGET /ghost 200 auth=no\n")
    report = audit(s, l)
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("shadowapi.__main__")
    assert cli.main(['--spec', str(tmp_path / "missing-input"), '--log', str(tmp_path / "missing-input")]) == 2
