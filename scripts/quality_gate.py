#!/usr/bin/env python3
"""Quality Gates: читает отчёты сканеров и решает, проходит ли сборка.

Запуск: quality_gate.py --config .github/quality-gates.toml --reports reports
Код возврата: 0 означает успех, 1 превышение порога или отсутствие отчёта, 2 ошибку в настройках.
"""

import argparse
import datetime as dt
import json
import os
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

TFSEC_SCORES = {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 4.0, "LOW": 1.0}
TFSEC_FAILED = 0  # остальные статусы означают «проверка пройдена» и «исключено в коде»


class ConfigError(Exception):
    """Ошибка в файле порогов."""


@dataclass(frozen=True)
class Finding:
    id: str
    where: str
    score: float | None  # None, если у находки нет оценки
    fixed: bool = True  # есть ли исправленная версия


def parse_sarif(report):
    findings = set()
    for run in report["runs"]:
        tool = run["tool"]
        components = [tool["driver"], *tool.get("extensions", [])]
        rules = {r["id"]: r for c in components for r in c.get("rules", [])}
        for result in run.get("results") or []:
            if result.get("suppressions"):
                continue
            rule_id = result.get("ruleId") or result["rule"]["id"]
            props = rules.get(rule_id, {}).get("properties", {})
            score = props.get("security-severity")
            place = result["locations"][0]["physicalLocation"]
            where = place["artifactLocation"]["uri"]
            if line := place.get("region", {}).get("startLine"):
                where += f":{line}"
            if purls := props.get("purls"):
                where = purls[0].split("?")[0]
            findings.add(
                Finding(
                    id=rule_id,
                    where=where,
                    score=float(score) if score else None,
                    fixed=props.get("fixed_version") != "not fixed",
                )
            )
    return findings


def parse_dependency_check(report):
    findings = set()
    for dep in report["dependencies"]:
        for vuln in dep.get("vulnerabilities", []):
            scores = [
                (vuln.get("cvssv4") or {}).get("baseScore"),
                (vuln.get("cvssv3") or {}).get("baseScore"),
                (vuln.get("cvssv2") or {}).get("score"),
            ]
            score = next((float(s) for s in scores if s is not None), None)
            findings.add(Finding(id=vuln["name"], where=dep["fileName"], score=score))
    return findings


def parse_tfsec(report):
    return {
        Finding(
            id=r["long_id"],
            where=f'{Path(r["location"]["filename"]).name}:{r["location"]["start_line"]}',
            score=TFSEC_SCORES[r["severity"]],
        )
        for r in report["results"] or []
        if r.get("status", TFSEC_FAILED) == TFSEC_FAILED
    }


PARSERS = {
    "sarif": parse_sarif,
    "dependency-check": parse_dependency_check,
    "tfsec": parse_tfsec,
}


def active_exceptions(config, today):
    active = set()
    for exc in config.get("exceptions", []):
        missing = [k for k in ("gate", "id", "reason", "expires") if not exc.get(k)]
        if missing:
            raise ConfigError(f"исключение {exc.get('id', '?')}: не заданы поля {', '.join(missing)}")
        if exc["gate"] not in config["gates"]:
            raise ConfigError(f"исключение {exc['id']}: нет проверки {exc['gate']}")
        if exc["expires"] >= today:
            active.add((exc["gate"], exc["id"]))
    return active


def check_gate(name, gate, reports_dir, exceptions):
    """Возвращает (причина отказа или None, все находки, блокирующие находки)."""
    paths = sorted({p for pattern in gate["reports"] for p in reports_dir.glob(pattern)})
    if len(paths) < gate["min_reports"]:
        return f"отчётов {len(paths)} из {gate['min_reports']}", [], []

    findings = set()
    for path in paths:
        try:
            findings |= PARSERS[gate["format"]](json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as err:
            return f"отчёт {path.name} не разобран: {err!r}", [], []

    def blocks(f):
        if (name, f.id) in exceptions or (gate.get("only_fixed") and not f.fixed):
            return False
        if f.score is None:
            return gate.get("block_unscored", False)
        return f.score >= gate["min_score"]

    ordered = sorted(findings, key=lambda f: (-(f.score or 0), f.id, f.where))
    blocking = [f for f in ordered if blocks(f)]
    failed = len(blocking) > gate["max_blocking"]
    return ("порог превышен" if failed else None), ordered, blocking


def render(rows):
    lines = [
        "## Quality Gates",
        "",
        "| Проверка | Порог | Находок | Блокируют | Допустимо | Итог |",
        "|---|---|---|---|---|---|",
    ]
    for gate, reason, found, blocking in rows:
        verdict = f"❌ {reason}" if reason else "✅ пройдено"
        lines.append(
            f"| {gate['title']} | ≥ {gate['min_score']} | {len(found)} | {len(blocking)} "
            f"| {gate['max_blocking']} | {verdict} |"
        )
    for gate, _, _, blocking in rows:
        if blocking:
            lines += ["", f"### {gate['title']}", "", "| Находка | Оценка | Где |", "|---|---|---|"]
            lines += [f"| {f.id} | {'нет' if f.score is None else f.score} | `{f.where}` |" for f in blocking]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Quality Gates по отчётам сканеров")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--reports", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        config = tomllib.loads(args.config.read_text(encoding="utf-8"))
        exceptions = active_exceptions(config, dt.date.today())
    except (ConfigError, tomllib.TOMLDecodeError, OSError) as err:
        print(f"Ошибка настроек: {err}", file=sys.stderr)
        return 2

    rows = [(gate, *check_gate(name, gate, args.reports, exceptions)) for name, gate in config["gates"].items()]
    text = render(rows)
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            out.write(text)
    return 1 if any(reason for _, reason, _, _ in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
