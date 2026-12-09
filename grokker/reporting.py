from __future__ import annotations

import os
import sys
from collections.abc import Generator, Iterable
from contextlib import contextmanager

from grokker.models import Finding, ImportMatch, PackageFailure, RemovedExports

REBUILD_ERROR_PREVIEW_LIMIT = 20
# Symbols shown at each end of a DLL's removed list; the full list is in the JSON report
REMOVED_SYMBOLS_SHOWN_PER_END = 3


def _is_github_actions() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true"


def _escape_gha_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def emit_error(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)

    if _is_github_actions():
        print(f"::error::{_escape_gha_data(message)}")


def report_failures(failures: list[PackageFailure]) -> None:
    if not failures:
        return

    sorted_failures = sorted(failures, key=lambda f: f.package)

    print(f"\nFailed to grok {len(sorted_failures)} package(s):", file=sys.stderr)
    for failure in sorted_failures:
        print(f"  - {failure.package}: {failure.reason}", file=sys.stderr)

        if _is_github_actions():
            msg = _escape_gha_data(f"Failed to grok {failure.package}: {failure.reason}")
            print(f"::error::{msg}")


def report_rebuilds_needed(affected_pkgbases: list[str], repo_name: str) -> None:
    shown = ", ".join(affected_pkgbases[:REBUILD_ERROR_PREVIEW_LIMIT])

    if len(affected_pkgbases) > REBUILD_ERROR_PREVIEW_LIMIT:
        shown += f", ... (+{len(affected_pkgbases) - REBUILD_ERROR_PREVIEW_LIMIT} more)"

    emit_error(f"{len(affected_pkgbases)} package(s) need rebuilding in '{repo_name}': {shown}")


def _describe_match(match: ImportMatch) -> str:
    if not match.symbols:
        return f"removed DLL {match.dll}"
    return f"removed symbol(s) from {match.dll}: {', '.join(match.symbols)}"


def format_findings(findings: Iterable[Finding]) -> list[str]:
    """One line per removed import, so each line stays greppable on its own."""
    lines: list[str] = []
    for finding in sorted(findings, key=lambda f: (f.base or f.name, f.name, f.member)):
        if not finding.matches:
            lines.append(f"  {finding.name}: {finding.member}")
        lines.extend(f"  {finding.name}: {finding.member} imports {_describe_match(m)}" for m in finding.matches)
    return lines


def print_findings(findings: Iterable[Finding]) -> None:
    """To stderr on purpose: stdout is one pkgbase per line and must stay that way."""
    lines = format_findings(findings)
    if lines:
        print("\nWhy packages were flagged:", file=sys.stderr)
        print("\n".join(lines), file=sys.stderr)


@contextmanager
def log_group(title: str) -> Generator[None]:
    if _is_github_actions():
        print(f"::group::{title}")
    else:
        print(f"=== {title} ===")
    try:
        yield
    finally:
        if _is_github_actions():
            print("::endgroup::")


def print_removed_exports(removed: RemovedExports) -> None:
    if not removed:
        print("(none)")
        return

    for dll in sorted(removed.by_dll):
        dll_name = dll.decode("ascii", errors="replace")
        symbols = removed.by_dll[dll]

        if not symbols:
            print(f"{dll_name}: <entire DLL removed>")
        else:
            print(f"{dll_name} ({len(symbols)} removed symbol(s)):")

            names = [sym.decode("ascii", errors="replace") for sym in sorted(symbols)]
            hidden = len(names) - 2 * REMOVED_SYMBOLS_SHOWN_PER_END

            # Hiding one symbol saves nothing: the "... (1 more)" line is as long as the symbol.
            if hidden >= 2:
                names = [
                    *names[:REMOVED_SYMBOLS_SHOWN_PER_END],
                    f"... ({hidden} more)",
                    *names[-REMOVED_SYMBOLS_SHOWN_PER_END:],
                ]

            for name in names:
                print(f"  {name}")
