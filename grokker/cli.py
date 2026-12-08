from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from grokker.abi_diff import diff_package_exports, merge_problem_dll_symbols
from grokker.models import PackageFailure
from grokker.repo import PackageGrokError, open_repo
from grokker.scanner import ProblematicImportSearcher, grok_dependency_tree

REBUILD_ERROR_PREVIEW_LIMIT = 20


def _escape_gha_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def emit_error(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::error::{_escape_gha_data(message)}")


def report_failures(failures: list[PackageFailure]) -> None:
    if not failures:
        return

    is_gha = os.environ.get("GITHUB_ACTIONS") == "true"
    sorted_failures = sorted(failures, key=lambda f: f.package)

    print(
        f"\nFailed to grok {len(sorted_failures)} package(s):",
        file=sys.stderr,
    )
    for failure in sorted_failures:
        print(f"  - {failure.package}: {failure.reason}", file=sys.stderr)
        if is_gha:
            msg = _escape_gha_data(f"Failed to grok {failure.package}: {failure.reason}")
            print(f"::error::{msg}")


@contextmanager
def gha_group(title: str) -> Generator[None]:
    is_gha = os.environ.get("GITHUB_ACTIONS") == "true"
    if is_gha:
        print(f"::group::{title}")
    else:
        print(f"=== {title} ===")
    try:
        yield
    finally:
        if is_gha:
            print("::endgroup::")


def print_removed_symbols(problem_dll_symbols: dict[bytes, set[bytes]]) -> None:
    if not problem_dll_symbols:
        print("(none)")
        return

    for dll in sorted(problem_dll_symbols):
        dll_name = dll.decode("ascii", errors="replace")
        symbols = problem_dll_symbols[dll]
        if not symbols:
            print(f"{dll_name}: <entire DLL removed>")
        else:
            print(f"{dll_name} ({len(symbols)} removed symbol(s)):")
            for sym in sorted(symbols):
                print(f"  {sym.decode('ascii', errors='replace')}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="package-grokker", description="Search packages for problematic imports")
    parser.add_argument("-e", "--repo", default="ucrt64", help="pacman repo name to search")
    parser.add_argument("-l", "--local-mirror", type=Path, help="root directory of local mirror")
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="output additional information",
    )
    parser.add_argument(
        "--fail-on-rebuild",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="emit an error and exit non-zero when reverse dependencies need rebuilding (default: on, off for search)",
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
        help="dll(s) from which problematic symbols are imported",
    )
    sub.add_argument("symbol", nargs="*", help="problematic symbol(s); if omitted, any import of the DLL(s) matches")

    options = parser.parse_args(argv)
    if options.fail_on_rebuild is None:
        options.fail_on_rebuild = options.cmd != "search"

    try:
        repo, local_mirror = open_repo(options.repo, options.local_mirror)
    except PackageGrokError as exc:
        emit_error(f"Failed to open repo '{options.repo}': {exc}")
        return 1

    artifacts: dict[str, Path] | None = None
    failures: list[PackageFailure] = []
    problem_dll_symbols: dict[bytes, set[bytes]] = {}
    packages: list[str] = []

    if options.cmd == "compare_urls":
        packages = [options.package]
        for i, url in enumerate(options.url):
            if url == "@PKG@":
                pkg = repo.get_pkg(options.package)
                if pkg is None:
                    print(
                        f"WARNING: package does not exist in sync db: {options.package}, skipping",
                        file=sys.stderr,
                    )
                    return 0

                if local_mirror is not None:
                    options.url[i] = (local_mirror / pkg.filename).as_uri()
                else:
                    options.url[i] = f"{pkg.db.url}/{pkg.filename}"

        try:
            problem_dll_symbols = diff_package_exports(*options.url, verbose=options.verbose)
        except PackageGrokError as exc:
            failures.append(PackageFailure(options.package, str(exc)))
    elif options.cmd == "artifact_dir":
        if not options.dir.is_dir():
            parser.error("dir does not exist or is not a directory")
        artifacts = {}
        for f in sorted(options.dir.glob("*.pkg.tar.*")):
            if f.suffix == ".sig":
                continue
            pkgname = f.name.rsplit("-", 3)[0]
            pkg = repo.get_pkg(pkgname)
            if pkg is None:
                print(
                    f"WARNING: package does not exist in sync db: {pkgname}, skipping",
                    file=sys.stderr,
                )
                continue
            artifacts[pkgname] = f

            if local_mirror is not None:
                old_url = (local_mirror / pkg.filename).as_uri()
            else:
                old_url = f"{pkg.db.url}/{pkg.filename}"

            new_url = f.resolve().as_uri()
            try:
                diff = diff_package_exports(old_url, new_url, verbose=options.verbose)
            except PackageGrokError as exc:
                failures.append(PackageFailure(pkgname, f"export diff failed: {exc}"))
                continue

            if diff:
                packages.append(pkgname)
                merge_problem_dll_symbols(problem_dll_symbols, diff)
    elif options.cmd == "search":
        packages = [options.package]
        symbols = {sym.encode("ascii") for sym in options.symbol}
        # An empty symbol set means the whole DLL counts as removed.
        problem_dll_symbols = {dll.encode("ascii").lower(): set(symbols) for dll in options.dll}

    if options.verbose:
        with gha_group("Removed DLLs/Symbols"):
            print_removed_symbols(problem_dll_symbols)

    affected_pkgbases: list[str] = []
    if problem_dll_symbols:
        package_handler = ProblematicImportSearcher(
            problem_dll_symbols,
            local_mirror,
            artifacts,
            verbose=options.verbose,
        )

        for pkgbase in grok_dependency_tree(repo, packages, package_handler, failures=failures):
            if options.verbose and not affected_pkgbases:
                print()
            print(pkgbase)
            affected_pkgbases.append(pkgbase)

    if affected_pkgbases and options.fail_on_rebuild:
        shown = ", ".join(affected_pkgbases[:REBUILD_ERROR_PREVIEW_LIMIT])
        if len(affected_pkgbases) > REBUILD_ERROR_PREVIEW_LIMIT:
            shown += f", ... (+{len(affected_pkgbases) - REBUILD_ERROR_PREVIEW_LIMIT} more)"
        emit_error(f"{len(affected_pkgbases)} package(s) need rebuilding in '{options.repo}': {shown}")

    if failures:
        report_failures(failures)
        return 1

    if affected_pkgbases and options.fail_on_rebuild:
        return 2

    return 0
