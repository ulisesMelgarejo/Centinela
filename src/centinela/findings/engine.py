"""Motor de hallazgos: reglas declarativas YAML → hallazgos con estado epistémico.

Filosofía: una observación no es una conclusión. Cada regla declara su estado
(observed / hypothesis / confirmed) y exige evidencia para disparar.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from centinela.core.models import Finding, FindingStatus, Observation, Severity, SEVERITY_RANK
from centinela.probes.netutil import semver_lt

RULES_DIR = Path(__file__).parent / "rules"


@dataclass
class Condition:
    key: str
    op: str
    value: Any = None


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    status: FindingStatus
    probe: str
    conditions: list[Condition]
    group_by: list[str] = field(default_factory=lambda: ["host", "port"])
    evidence_required: bool = True
    interpretation: str = ""
    remediation: str | None = None
    note: str | None = None
    refs: dict = field(default_factory=dict)


def load_rules(directory: Path = RULES_DIR) -> list[Rule]:
    """Carga todas las reglas YAML del directorio (orden estable por nombre)."""
    rules: list[Rule] = []
    for f in sorted(directory.glob("*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or []
        for item in data:
            match = item.get("match", {})
            conds = [
                Condition(c["key"], c["op"], c.get("value"))
                for c in match.get("conditions", [])
            ]
            rules.append(
                Rule(
                    id=item["id"],
                    title=item["title"],
                    severity=Severity(item.get("severity", "info")),
                    status=FindingStatus(item.get("status", "observed")),
                    probe=match["probe"],
                    conditions=conds,
                    group_by=list(item.get("group_by", ["host", "port"])),
                    evidence_required=bool(item.get("evidence_required", True)),
                    interpretation=item.get("interpretation", ""),
                    remediation=item.get("remediation"),
                    note=item.get("note"),
                    refs=item.get("refs", {}) or {},
                )
            )
    return rules


def _eval_condition(cond: Condition, ctx: dict) -> bool:
    actual = ctx.get(cond.key)
    op = cond.op
    if op == "exists":
        return (actual is not None) == bool(cond.value)
    if op == "eq":
        return actual is not None and (actual == cond.value or str(actual) == str(cond.value))
    if op == "ne":
        return actual is None or (actual != cond.value and str(actual) != str(cond.value))
    if actual is None:
        return False
    if op == "in":
        try:
            return actual in cond.value
        except TypeError:
            return str(actual) in [str(v) for v in (cond.value or [])]
    if op == "contains":
        if isinstance(actual, (list, tuple)):
            return cond.value in actual
        return str(cond.value) in str(actual)
    if op in ("lt", "gt"):
        try:
            return float(actual) < float(cond.value) if op == "lt" else float(actual) > float(cond.value)
        except (TypeError, ValueError):
            return False
    if op == "semver_lt":
        return semver_lt(str(actual), str(cond.value))
    return False


class _SafeDict(dict):
    def __missing__(self, key):  # los placeholders ausentes no rompen el título
        return "{" + key + "}"


def evaluate(observations: list[Observation], rules: list[Rule] | None = None) -> list[Finding]:
    """Cruza observaciones con reglas y deduplica por (regla, claves de grupo)."""
    rules = rules if rules is not None else load_rules()
    findings: dict[tuple, Finding] = {}
    for obs in observations:
        ctx = {"probe": obs.probe, "host": obs.host, "kind": obs.kind, **obs.data}
        for rule in rules:
            if rule.probe != obs.probe:
                continue
            if not all(_eval_condition(c, ctx) for c in rule.conditions):
                continue
            if rule.evidence_required and not obs.evidence:
                continue
            key = (rule.id, tuple(str(ctx.get(k) if ctx.get(k) is not None else "*") for k in rule.group_by))
            title = rule.title.format_map(_SafeDict(ctx))
            if key in findings:
                for ev in obs.evidence:
                    if ev not in findings[key].evidence:
                        findings[key].evidence.append(ev)
                continue
            gid = "-".join(str(ctx.get(k) if ctx.get(k) is not None else "*") for k in rule.group_by)
            findings[key] = Finding(
                id=f"{rule.id}@{gid}",
                rule_id=rule.id,
                title=title,
                severity=rule.severity,
                status=rule.status,
                probe=obs.probe,
                host=str(ctx.get("host", obs.host)),
                port=ctx.get("port") if isinstance(ctx.get("port"), int) else None,
                evidence=list(obs.evidence),
                data=dict(obs.data),
                interpretation=rule.interpretation,
                remediation=rule.remediation,
                note=rule.note,
                refs=rule.refs,
            )
    return sorted(
        findings.values(),
        key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.host, f.port or 0),
    )
