"""shadowapi - shadow API discovery from traffic vs declared spec.

Zero dependency. Compares an OpenAPI-lite JSON inventory with an HTTP access
log, finding undocumented endpoints, method drift, unenforced security and
undeclared status codes. Every finding carries the log line and raw evidence.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
LOG_RE = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<status>\d{3})\b(?P<rest>.*)$", re.I)
ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,})$", re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("SA001", "undocumented endpoint", "high", "traffic reaches a path absent from the spec"),
    Rule("SA002", "method drift", "high", "method is not declared for a known path"),
    Rule("SA003", "security not enforced", "critical", "spec declares security but traffic shows no auth"),
    Rule("SA004", "undeclared status code", "medium", "response status is not declared in the spec"),
    Rule("SA005", "spec path never observed", "info", "declared path saw no traffic in this log"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {
            "source": self.source, "line": self.line, "rule": self.rule,
            "title": self.title, "severity": self.severity, "why": self.why,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    requests: int = 0
    spec_paths: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {
            "findings": [f.as_dict() for f in self.sorted()],
            "finding_count": len(self.findings),
            "counts": self.counts(),
            "requests": self.requests,
            "spec_paths": self.spec_paths,
            "notes": self.notes,
            "errors": self.errors,
        }


def normalize_path(path: str) -> str:
    """Collapse concrete ids to {id}; strip query string and trailing slash."""
    clean = path.split("?", 1)[0].split("#", 1)[0]
    parts = [p for p in clean.split("/") if p]
    norm = ["{id}" if ID_SEGMENT.match(p) else p for p in parts]
    out = "/" + "/".join(norm)
    return out if len(out) > 1 else "/"


def _load_spec(path: str) -> tuple[dict, list[str]]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return {}, [f"{path}: {exc}"]
    return (data if isinstance(data, dict) else {}), []


def audit(spec_path: str, log_path: str) -> Report:
    report = Report()
    spec, errors = _load_spec(spec_path)
    report.errors.extend(errors)
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    report.spec_paths = len(paths)
    seen: set[str] = set()

    def add(rule_id: str, line: int, evidence: str) -> None:
        rule = RULE_BY_ID[rule_id]
        report.findings.append(Finding("access.log", line, rule.id, rule.title,
                                       rule.severity, rule.why, evidence[:200]))

    try:
        with open(log_path, encoding="utf-8") as fh:
            lines = list(enumerate(fh, 1))
    except OSError as exc:
        report.errors.append(f"{log_path}: {exc}")
        return report

    for lineno, raw in lines:
        text = raw.strip()
        if not text:
            continue
        match = LOG_RE.match(text)
        if not match:
            report.errors.append(f"{log_path}:{lineno}: unparseable line")
            continue
        report.requests += 1
        method = match.group("method").upper()
        path = match.group("path")
        status = match.group("status")
        rest = match.group("rest")
        norm = normalize_path(path)
        seen.add(norm)
        entry = paths.get(norm)
        if not isinstance(entry, dict):
            add("SA001", lineno, text)
            continue
        operations = {k.upper(): v for k, v in entry.items() if isinstance(k, str)}
        op = operations.get(method)
        if not isinstance(op, dict):
            add("SA002", lineno, text)
            continue
        declared_status = {str(s) for s in (op.get("responses") or [])}
        if declared_status and status not in declared_status:
            add("SA004", lineno, f"{text} declared={','.join(sorted(declared_status))}")
        if op.get("security") and re.search(r"auth=(?:no|false|none|0)\b", rest, re.I):
            add("SA003", lineno, f"{text} spec_security=true")

    for name in sorted(set(paths) - seen):
        add("SA005", 0, f"spec_path={name} never observed")

    if not report.findings:
        report.notes.append("traffic matched the declared spec; absence of findings is not proof of safety")
    report.notes.append("path normalization is heuristic; review each undocumented endpoint before blocking")
    if report.errors:
        report.notes.append(f"{len(report.errors)} input error(s); see errors")
    return report


def render_text(report: Report) -> str:
    lines = [
        "shadowapi report",
        f"  spec paths  : {report.spec_paths}",
        f"  requests    : {report.requests}",
        f"  findings    : {len(report.findings)}",
    ]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    for e in report.errors:
        lines.append(f"  error: {e}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    order = {s: i for i, s in enumerate(SEVERITIES)}
    limit = order.get(fail_on, len(SEVERITIES))
    return all(order[f.severity] > limit for f in report.findings)
