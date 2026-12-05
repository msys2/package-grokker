from __future__ import annotations

import argparse
import sys
from pathlib import Path

import grokkermod


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Search packages for problematic imports"
    )
    parser.add_argument(
        "-e", "--repo", default="mingw64", help="pacman repo name to search"
    )
    parser.add_argument(
        "-p", "--package", required=True, help="package from which to find dependents"
    )
    parser.add_argument(
        "-d",
        "--dll",
        required=True,
        action="append",
        help="dll(s) from which problematic symbols are imported",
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
    parser.add_argument("symbol", nargs="*", help="problematic symbol(s)")

    options = parser.parse_args()

    try:
        repo, local_mirror = grokkermod.open_repo(options.repo, options.local_mirror)
    except grokkermod.PackageGrokError as exc:
        grokkermod.emit_error(f"Failed to open repo '{options.repo}': {exc}")
        return 1

    # TODO: revamp args to allow specifying per-dll symbol list
    bytes_symbols = {sym.encode("ascii") for sym in options.symbol}
    package_handler = grokkermod.ProblematicImportSearcher(
        {dll.encode("ascii").lower(): bytes_symbols for dll in options.dll},
        local_mirror,
        verbose=options.verbose,
    )

    failures: list[grokkermod.PackageFailure] = []
    for pkgbase in grokkermod.grok_dependency_tree(
        repo, options.package, package_handler, failures=failures
    ):
        print(pkgbase)

    if failures:
        grokkermod.report_failures(failures)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
