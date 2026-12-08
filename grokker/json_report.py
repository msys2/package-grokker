from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

from grokker.models import Finding, ImportMatch, PackageFailure, RemovedExports

# Bump when a key is removed or changes meaning; adding keys does not need a bump.
SCHEMA_VERSION = 1


def _text(raw: bytes) -> str:
    return raw.decode("ascii", errors="replace")


def _import_to_json(match: ImportMatch) -> dict[str, object]:
    return {"dll": match.dll, "entire_dll": not match.symbols, "symbols": sorted(match.symbols)}


def _finding_to_json(finding: Finding) -> dict[str, object]:
    return {
        "package": finding.name,
        "pkgbase": finding.base or finding.name,
        "binary": finding.member,
        "imports": [_import_to_json(m) for m in finding.matches],
    }


def build_report(
    *,
    repo: str,
    command: str,
    removed: RemovedExports,
    start_packages: Iterable[str],
    affected_pkgbases: Iterable[str],
    findings: Iterable[Finding],
    failures: Iterable[PackageFailure],
    exit_code: int,
) -> dict[str, object]:
    """Everything is sorted so two runs over the same input produce the same file."""
    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo,
        "command": command,
        "removed": {
            _text(dll): {"entire_dll": not symbols, "symbols": sorted(_text(s) for s in symbols)}
            for dll, symbols in sorted(removed.by_dll.items())
        },
        "start_packages": sorted(start_packages),
        "affected_pkgbases": sorted(affected_pkgbases),
        "findings": [_finding_to_json(f) for f in sorted(findings, key=lambda f: (f.base or f.name, f.name, f.member))],
        "failures": [{"package": f.package, "reason": f.reason} for f in sorted(failures, key=lambda f: f.package)],
        "exit_code": exit_code,
    }


def write_report(path: Path, report: dict[str, object]) -> None:
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
