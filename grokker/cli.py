from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from pathlib import Path

from grokker.abi_diff import removed_exports
from grokker.io.errors import PackageError
from grokker.io.repo import open_repo, package_url
from grokker.json_report import build_report, write_report
from grokker.models import Finding, PackageFailure, PackageRepo, RemovedExports, RepoPackage
from grokker.reporting import (
    emit_error,
    log_group,
    print_findings,
    print_removed_exports,
    report_failures,
    report_rebuilds_needed,
)
from grokker.scanner import ImportScanner, find_affected_pkgbases

# Exit codes are part of the action.yml contract
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_REBUILD_NEEDED = 2


def _ascii_bytes(text: str) -> bytes:
    try:
        return text.encode("ascii")
    except UnicodeEncodeError:
        raise argparse.ArgumentTypeError(f"must be ASCII: {text!r}") from None


def dll_spec(text: str) -> tuple[bytes, tuple[bytes, ...]]:
    """Parse `NAME` or `NAME:SYM1,SYM2` into (lowercase dll name, symbols); no symbols means the whole DLL."""
    name, has_symbols, symbol_list = text.partition(":")
    if not name:
        raise argparse.ArgumentTypeError(f"missing DLL name in {text!r}")

    symbols = tuple(_ascii_bytes(s) for s in symbol_list.split(",") if s) if has_symbols else ()
    if has_symbols and not symbols:
        raise argparse.ArgumentTypeError(f"no symbols after ':' in {text!r}")

    return _ascii_bytes(name).lower(), symbols


@dataclass
class ScanPlan:
    """What to look for (`removed`), starting from which packages, and which local artifacts replace repo builds."""

    removed: RemovedExports = field(default_factory=RemovedExports)
    start_packages: list[str] = field(default_factory=list)
    artifacts: dict[str, Path] | None = None
    failures: list[PackageFailure] = field(default_factory=list)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="package-grokker", description="Search packages for problematic imports")
    parser.add_argument("-e", "--repo", default="ucrt64", help="pacman repo name to search")
    parser.add_argument("-l", "--local-mirror", type=Path, help="root directory of local mirror")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="output additional information")
    parser.add_argument(
        "--fail-on-rebuild",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="emit an error and exit non-zero when reverse dependencies need rebuilding (default: on, off for search)",
    )
    parser.add_argument(
        "--explain",
        action="store_true",
        help="after the scan, say on stderr which binary imports what for each flagged package (stdout is unchanged)",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        metavar="PATH",
        help="also write the removed exports, flagged packages and failures to PATH as JSON (stdout is unchanged)",
    )
    subparser = parser.add_subparsers(title="subcommands", dest="cmd", required=True)

    sub = subparser.add_parser("compare_urls", help="Compare two versions from 2 URLs")
    sub.add_argument("-p", "--package", required=True, help="package from which to find dependents")
    sub.add_argument("url", nargs=2, help="url to old and new packages")

    sub = subparser.add_parser(
        "artifact_dir",
        help="Check a directory full of updated packages against versions in the repo",
    )
    sub.add_argument("dir", type=Path, help="path to artifact directory")

    sub = subparser.add_parser(
        "search",
        help="Find reverse dependencies importing given DLL(s), optionally only specific symbols",
    )
    sub.add_argument("-p", "--package", required=True, help="package from which to find dependents")
    sub.add_argument(
        "-d",
        "--dll",
        required=True,
        action="append",
        type=dll_spec,
        metavar="DLL[:SYM1,SYM2]",
        help="dll from which problematic symbols are imported, optionally with its own symbol list; repeatable",
    )
    sub.add_argument(
        "symbol",
        nargs="*",
        type=_ascii_bytes,
        help="problematic symbol(s) for every -d DLL given without its own list; if omitted, any import matches",
    )

    return parser


def _warn_unknown_package(name: str) -> None:
    print(f"WARNING: package does not exist in sync db: {name}, skipping", file=sys.stderr)


def plan_compare_urls(
    options: argparse.Namespace, repo: PackageRepo[RepoPackage], local_mirror: Path | None
) -> ScanPlan | None:
    """None when `@PKG@` names a package missing from the sync db: nothing to compare, not an error."""
    plan = ScanPlan(start_packages=[options.package])
    urls: list[str] = list(options.url)

    for i, url in enumerate(urls):
        if url == "@PKG@":
            pkg = repo.get_pkg(options.package)

            if pkg is None:
                _warn_unknown_package(options.package)
                return None

            urls[i] = package_url(pkg, local_mirror)

    try:
        plan.removed = removed_exports(urls[0], urls[1], verbose=options.verbose)
    except PackageError as exc:
        plan.failures.append(PackageFailure(options.package, str(exc)))

    return plan


def plan_artifact_dir(
    options: argparse.Namespace, repo: PackageRepo[RepoPackage], local_mirror: Path | None
) -> ScanPlan:
    artifacts: dict[str, Path] = {}
    plan = ScanPlan(artifacts=artifacts)
    removed_parts: list[RemovedExports] = []

    for artifact in sorted(options.dir.glob("*.pkg.tar.*")):
        if artifact.suffix == ".sig":
            continue

        pkgname = artifact.name.rsplit("-", 3)[0]
        pkg = repo.get_pkg(pkgname)

        if pkg is None:
            _warn_unknown_package(pkgname)
            continue

        artifacts[pkgname] = artifact

        try:
            removed = removed_exports(
                package_url(pkg, local_mirror), artifact.resolve().as_uri(), verbose=options.verbose
            )
        except PackageError as exc:
            plan.failures.append(PackageFailure(pkgname, f"export diff failed: {exc}"))
            continue

        # Rebuilds that remove nothing must not widen the scan to every reverse dependency.
        if removed:
            plan.start_packages.append(pkgname)
            removed_parts.append(removed)

    plan.removed = RemovedExports.combine(removed_parts)

    return plan


def plan_search(options: argparse.Namespace) -> ScanPlan:
    shared_symbols: list[bytes] = options.symbol
    # An empty symbol set means any import of the DLL matches.
    parts = [RemovedExports({dll: own_symbols or shared_symbols}) for dll, own_symbols in options.dll]

    return ScanPlan(removed=RemovedExports.combine(parts), start_packages=[options.package])


def run(options: argparse.Namespace, plan: ScanPlan, repo: PackageRepo[RepoPackage], local_mirror: Path | None) -> int:
    if options.verbose:
        with log_group("Removed DLLs/Symbols"):
            print_removed_exports(plan.removed)

    affected_pkgbases: list[str] = []
    findings: list[Finding] = []
    if plan.removed:
        scanner = ImportScanner(
            plan.removed,
            local_mirror,
            plan.artifacts,
            verbose=options.verbose,
            explain=options.explain or options.json_report is not None,
        )
        for pkgbase in find_affected_pkgbases(
            repo, plan.start_packages, scanner, failures=plan.failures, on_flagged=findings.append
        ):
            if options.verbose and not affected_pkgbases:
                print()
            print(pkgbase)
            affected_pkgbases.append(pkgbase)

    if affected_pkgbases and options.fail_on_rebuild:
        report_rebuilds_needed(affected_pkgbases, options.repo)

    if options.explain:
        print_findings(findings)

    if plan.failures:
        report_failures(plan.failures)
        exit_code = EXIT_FAILED
    elif affected_pkgbases and options.fail_on_rebuild:
        exit_code = EXIT_REBUILD_NEEDED
    else:
        exit_code = EXIT_OK

    if options.json_report is not None:
        report = build_report(
            repo=options.repo,
            command=options.cmd,
            removed=plan.removed,
            start_packages=plan.start_packages,
            affected_pkgbases=affected_pkgbases,
            findings=findings,
            failures=plan.failures,
            exit_code=exit_code,
        )
        try:
            write_report(options.json_report, report)
        except OSError as exc:
            emit_error(f"Failed to write JSON report '{options.json_report}': {exc}")
            return EXIT_FAILED

    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    options = parser.parse_args(argv)

    if options.fail_on_rebuild is None:
        options.fail_on_rebuild = options.cmd != "search"

    try:
        repo, local_mirror = open_repo(options.repo, options.local_mirror)
    except PackageError as exc:
        emit_error(f"Failed to open repo '{options.repo}': {exc}")
        return EXIT_FAILED

    plan: ScanPlan | None
    match options.cmd:
        case "compare_urls":
            plan = plan_compare_urls(options, repo, local_mirror)
        case "artifact_dir":
            if not options.dir.is_dir():
                parser.error("dir does not exist or is not a directory")
            plan = plan_artifact_dir(options, repo, local_mirror)
        case "search":
            plan = plan_search(options)
        case _:
            raise AssertionError(f"unhandled subcommand: {options.cmd}")

    if plan is None:
        return EXIT_OK

    return run(options, plan, repo, local_mirror)
