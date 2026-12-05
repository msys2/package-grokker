from __future__ import annotations

import argparse
import faulthandler
import os
import sys
from contextlib import contextmanager
from pathlib import Path

import grokkermod

faulthandler.dump_traceback_later(120, repeat=True, file=sys.stderr)
REBUILD_ERROR_PREVIEW_LIMIT = 20


@contextmanager
def gha_group(title: str):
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
    parser = argparse.ArgumentParser(
        description="Search packages for problematic imports"
    )
    parser.add_argument(
        "-e", "--repo", default="mingw64", help="pacman repo name to search"
    )
    parser.add_argument(
        "-l", "--local-mirror", type=Path, help="root directory of local mirror"
    )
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
        default=False,  # DEBUG: temporarily False
        help="emit an error and exit non-zero when reverse dependencies need rebuilding",
    )
    subparser = parser.add_subparsers(title="subcommands", dest="cmd", required=True)

    sub = subparser.add_parser("compare_urls", help="Compare two versions from 2 URLs")
    sub.add_argument(
        "-p", "--package", required=True, help="package from which to find dependents"
    )
    sub.add_argument("url", nargs=2, help="url to old and new packages")

    sub = subparser.add_parser(
        "artifact_dir",
        help="Check a directory full of updated packages against versions in the repo",
    )
    sub.add_argument("dir", type=Path, help="path to artifact directory")

    options = parser.parse_args(argv)

    try:
        repo, local_mirror = grokkermod.open_repo(options.repo, options.local_mirror)
    except grokkermod.PackageGrokError as exc:
        grokkermod.emit_error(f"Failed to open repo '{options.repo}': {exc}")
        return 1

    artifacts: dict[str, Path] | None = None
    failures: list[grokkermod.PackageFailure] = []
    problem_dll_symbols: dict[bytes, set[bytes]] = {}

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
            problem_dll_symbols = grokkermod.diff_package_exports(
                *options.url, verbose=options.verbose
            )
        except grokkermod.PackageGrokError as exc:
            failures.append(grokkermod.PackageFailure(options.package, str(exc)))
    elif options.cmd == "artifact_dir":
        if not options.dir.is_dir():
            parser.error("dir does not exist or is not a directory")
        packages = []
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
                diff = grokkermod.diff_package_exports(
                    old_url, new_url, verbose=options.verbose
                )
            except grokkermod.PackageGrokError as exc:
                failures.append(
                    grokkermod.PackageFailure(pkgname, f"export diff failed: {exc}")
                )
                continue

            if diff:
                packages.append(pkgname)
                grokkermod.merge_problem_dll_symbols(problem_dll_symbols, diff)

    if options.verbose:
        with gha_group("Removed DLLs/Symbols"):
            print_removed_symbols(problem_dll_symbols)

    affected_pkgbases: list[str] = []
    if problem_dll_symbols:
        package_handler = grokkermod.ProblematicImportSearcher(
            problem_dll_symbols,
            local_mirror,
            artifacts,
            verbose=options.verbose,
        )

        for pkgbase in grokkermod.grok_dependency_tree(
            repo, packages, package_handler, failures=failures
        ):
            if options.verbose and not affected_pkgbases:
                print()
            print(pkgbase)
            affected_pkgbases.append(pkgbase)

    if affected_pkgbases and options.fail_on_rebuild:
        shown = ", ".join(affected_pkgbases[:REBUILD_ERROR_PREVIEW_LIMIT])
        if len(affected_pkgbases) > REBUILD_ERROR_PREVIEW_LIMIT:
            shown += (
                f", ... (+{len(affected_pkgbases) - REBUILD_ERROR_PREVIEW_LIMIT} more)"
            )
        grokkermod.emit_error(
            f"{len(affected_pkgbases)} package(s) need rebuilding in '{options.repo}': {shown}"
        )

    if failures:
        grokkermod.report_failures(failures)
        return 1

    if affected_pkgbases and options.fail_on_rebuild:
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
