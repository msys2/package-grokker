*k*# Package Grokker

Package Grokker inspects MSYS2 and MinGW pacman packages to find reverse dependencies affected by removed DLLs or removed exported symbols.
It compares PE exports across package versions and scans dependent packages' PE binaries (`.dll`, `.exe`, `.pyd`, `.so`, `.oct`) for broken imports, printing each affected `pkgbase` so maintainers know what needs rebuilding.

> [!NOTE]
> Requires **Python 3.15+** for standard-library `zstd` support in `tarfile` (`.pkg.tar.zst`).

## Overview of general idea

1. Extracts PE export tables from old and new package archives to find removed DLLs and removed symbols.
2. Walks the repository sync database for reverse dependencies (`requiredby`) as well as direct `makedepends` of the target package(s).
3. Scans PE import tables concurrently across those dependents and outputs unique affected `pkgbase` names, one per line.

Removed non-`.dll` binaries (such as `.exe`, `.pyd`, `.so`, or `.oct`) that exported no symbols are ignored to avoid unnecessary full-tree scans.

Binaries are matched by file name, not path, because Windows resolves an import by name. A DLL that only moved to another directory (for example a version directory such as `lib/zsh/5.9.2/` becoming `5.9.3/`) is not reported as removed; a renamed one is.

> [!NOTE]
> Only import tables are inspected. A DLL that is loaded at runtime by a full path (a plugin, for example) is not seen, so moving or renaming one can still break something that grokker does not report.

## Usage

```yaml
- uses: msys2/package-grokker/grok-artifacts@v0.1.0
  with:
    # Sync database to search for reverse dependencies
    # Case-insensitive (automatically lowercased, e.g. UCRT64 -> ucrt64)
    # Default: 'ucrt64'
    repo: ''

    # Directory containing updated packages to grok
    # Required
    path: ''

    # Emit an error annotation and fail the step when any reverse dependency needs rebuilding
    # Accepted values: 'true', 'false'
    # Default: 'true'
    fail-on-rebuild: ''

    # Upload the JSON report as an artifact with this name (see "JSON report" below).
    # Must be unique within the workflow run, e.g. include the repo name in a matrix.
    # Default: '', so no report is written or uploaded
    report-artifact: ''
```

### Common scenario

Run the action after building or downloading MINGW package artifacts in CI.
This action uses free-threaded Python 3.15t automatically via `setup-python` action.

```yaml
name: Grok artifacts

on:
  workflow_dispatch:

jobs:
  grok:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        repo: [ucrt64, clang64]
    steps:
      - uses: actions/download-artifact@v8
        with:
          name: packages-${{ matrix.repo }}
          path: artifacts

      - uses: msys2/package-grokker/grok-artifacts@v0.1.0
        with:
          repo: ${{ matrix.repo }}
          path: artifacts

```

> [!TIP]
> The action runs `python -m grokker` with `-v`. In GitHub Actions, the removed DLL/symbol listing is automatically collapsed into a `Removed DLLs/Symbols` log group, leaving the list of affected `pkgbase` names directly visible in the step output.

By default, if one or more reverse dependencies need rebuilding, the action emits a `::error::` annotation summarizing affected packages and fails the step with exit status 2. Set `fail-on-rebuild: 'false'` to list affected packages without failing the job.

Per-package download or archive failures do not abort the rest of the scan; all failures are summarized at the end with `::error::` annotations and the step exits with status `1`.

### Saving the report

Set `report-artifact` to keep the [JSON report](#json-report) of each run. It is uploaded even when the scan fails or flags packages, because that is when it is needed:

```yaml
      - uses: msys2/package-grokker/grok-artifacts@v0.1.0
        with:
          repo: ${{ matrix.repo }}
          path: artifacts
          report-artifact: grokker-report-${{ matrix.repo }}
```

Without `report-artifact` the action runs exactly as before and writes nothing extra.

## CLI Usage

### `python -m grokker`

Compares updated package archives against existing repository versions, computes removed DLLs/symbols, and reports affected `pkgbase` names.

```shell
python -m grokker [options] <subcommand> ...
```

Installing the package also provides a `package-grokker` command that is equivalent to `python -m grokker`.

**Global options:**

* `-e`, `--repo` - pacman repository name to search (default: `ucrt64`; e.g. `ucrt64`, `clang64`, `clangarm64`, `msys`)
* `-l`, `--local-mirror` - root directory of a local MSYS2 mirror (`<mirror>/msys/x86_64` for `msys`, `<mirror>/mingw/<repo>` otherwise)
* `-v`, `--verbose` - repeatable; `-v` prints removed DLLs and, for each, its first and last 3 removed symbols (the full list is in the `--json-report` file), `-vv` also prints `pefile` parse warnings to `stderr`
* `--fail-on-rebuild`, `--no-fail-on-rebuild` - emit an error and exit with status 2 when reverse dependencies need rebuilding (enabled by default, except for `search`)
* `--explain` - after the scan, print to `stderr` which binary of each flagged package imports which removed DLL or symbols. `stdout` and the exit code are unchanged
* `--json-report PATH` - also write the removed exports, flagged packages (with the importing binary and what it imports) and failures to `PATH` as JSON. `stdout`, `stderr` and the exit code are unchanged

#### JSON report

```json
{
  "schema_version": 1,
  "repo": "ucrt64",
  "command": "artifact_dir",
  "removed": {"libfoo-1.dll": {"entire_dll": false, "symbols": ["foo_removed"]}},
  "start_packages": ["mingw-w64-ucrt-x86_64-libfoo"],
  "affected_pkgbases": ["mingw-w64-consumer"],
  "findings": [
    {
      "package": "mingw-w64-ucrt-x86_64-consumer",
      "pkgbase": "mingw-w64-consumer",
      "binary": "ucrt64/bin/consumer.exe",
      "imports": [{"dll": "libfoo-1.dll", "entire_dll": false, "symbols": ["foo_removed"]}]
    }
  ],
  "failures": [],
  "exit_code": 2
}
```

Keys are sorted and lists are ordered, so two runs over the same input write the same file. A split package that is flagged through several binaries appears once per package in `findings`.

#### Check a directory of built artifacts

Compares every `*.pkg.tar.*` file in a directory (ignoring `.sig` files) against the current version in the sync database:

```shell
python -m grokker -e ucrt64 -v artifact_dir ./artifacts
```

#### Compare two package URLs

Compares two specific package archives for a given package. Use `@PKG@` as a placeholder for the version currently in the sync database (or local mirror):

```shell
python -m grokker -e ucrt64 -v compare_urls \
  -p mingw-w64-ucrt-x86_64-libfoo \
  @PKG@ \
  https://example.invalid/mingw-w64-ucrt-x86_64-libfoo-2.0.0-1-any.pkg.tar.zst
```

> [!TIP]
> Both `http(s)://` and `file://` URLs are supported. When `--local-mirror` is provided, `@PKG@` and dependency downloads read directly from disk instead of fetching over the network.

#### Search for importers of specific DLLs/symbols

Searches reverse dependencies of a package for binaries importing specific DLLs and, optionally, specific symbols, without comparing package versions. Exits `0` after listing matches unless `--fail-on-rebuild` is given before the subcommand.

```shell
python -m grokker [options] search -p <package> -d <dll>[:<symbol>,...] [symbol ...]
```

* `-p`, `--package` - package from which to find reverse dependents (required)
* `-d`, `--dll` - DLL name to check; repeatable, case-insensitive (required). Add `:sym1,sym2` to match only those symbols of that DLL; without it, any import of the DLL matches
* `symbol` - zero or more symbol names, applied to every `-d` DLL that has no list of its own

Each DLL keeps its own symbols, so `-d libfoo-1.dll:foo_init -d libbar.dll` means "`foo_init` from `libfoo-1.dll`, or anything from `libbar.dll`".

Find every package in `clang64` that imports `libfoo-1.dll` (e.g. before a soname bump):

```shell
python -m grokker -e clang64 search -p mingw-w64-clang-x86_64-foo -d libfoo-1.dll
```

Find packages importing specific removed symbols from a DLL using a local mirror:

```shell
python -m grokker -e ucrt64 -l /srv/msys2-mirror search \
  -p mingw-w64-ucrt-x86_64-foo \
  -d libfoo-1.dll:foo_old_init,foo_deprecated_call
```

The older form still works: bare symbols after the options apply to every `-d` DLL without its own list:

```shell
python -m grokker -e ucrt64 search -p mingw-w64-ucrt-x86_64-foo -d libfoo-1.dll foo_old_init
```

## Development

### Requirements

* Python 3.15+
* uv 0.13+
* prek 0.6+

### Setup pre-commit hooks

You can install hooks to automatically run the validation checks:

```shell
prek install
```

### Install dependencies

This will install project's dependencies

```bash
uv sync
```

### Basic workflow

```bash
# Run pre-commit checks for changed files
prek

# Run all pre-commit checks
prek --all-files

# Run format
uv run ruff format --check .

# Run lint
uv run ruff check .

# Run typecheck
uv run ty check

# Run tests
uv run pytest
```

### Building

Build both sdist and wheel package:

```bash
uv run build
```

The output will be in the `dist/` directory.
