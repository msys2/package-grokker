# Package Grokker

Package Grokker inspects MSYS2 and MinGW pacman packages to find reverse dependencies affected by removed DLLs or removed exported symbols.
It compares PE exports across package versions and scans dependent packages' PE binaries (`.dll`, `.exe`, `.pyd`, `.so`, `.oct`) for broken imports, printing each affected `pkgbase` so maintainers know what needs rebuilding.

> [!NOTE]
> Requires **Python 3.14+** for standard-library `zstd` support in `tarfile` (`.pkg.tar.zst`).

## Overview of general idea

1. Extracts PE export tables from old and new package archives to find removed DLLs and removed symbols.
2. Walks the repository sync database for reverse dependencies (`requiredby`) as well as direct `makedepends` of the target package(s).
3. Scans PE import tables concurrently across those dependents and outputs unique affected `pkgbase` names, one per line.

Removed non-`.dll` binaries (such as `.exe`, `.pyd`, `.so`, or `.oct`) that exported no symbols are ignored to avoid unnecessary full-tree scans.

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
```

### Common scenario

Run the action after building or downloading MINGW package artifacts in CI. Make sure Python 3.14+ is available on `PATH` before invoking the action.
When using `ubuntu-latest` runner, Python 3.14 is the default as of writing this.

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
> The action runs `package-update-check.py` with `-v`. In GitHub Actions, the removed DLL/symbol listing is automatically collapsed into a `Removed DLLs/Symbols` log group, leaving the list of affected `pkgbase` names directly visible in the step output.

By default, if one or more reverse dependencies need rebuilding, the action emits a `::error::` annotation summarizing affected packages and fails the step with exit status 2. Set `fail-on-rebuild: 'false'` to list affected packages without failing the job.

Per-package download or archive failures do not abort the rest of the scan; all failures are summarized at the end with `::error::` annotations and the step exits with status `1`.

## CLI Usage

### `package-update-check.py`

Compares updated package archives against existing repository versions, computes removed DLLs/symbols, and reports affected `pkgbase` names.

```shell
python package-update-check.py [options] <subcommand> ...
```

**Global options:**

* `-e`, `--repo` - pacman repository name to search (default: `ucrt64`; e.g. `ucrt64`, `clang64`, `clangarm64`, `msys`)
* `-l`, `--local-mirror` - root directory of a local MSYS2 mirror (`<mirror>/msys/x86_64` for `msys`, `<mirror>/mingw/<repo>` otherwise)
* `-v`, `--verbose` - repeatable; `-v` prints removed DLLs and symbols, `-vv` also prints `pefile` parse warnings to `stderr`
* `--fail-on-rebuild`, `--no-fail-on-rebuild` - emit an error and exit with status 2 when reverse dependencies need rebuilding (enabled by default)

#### Check a directory of built artifacts

Compares every `*.pkg.tar.*` file in a directory (ignoring `.sig` files) against the current version in the sync database:

```shell
python package-update-check.py -e ucrt64 -v artifact_dir ./artifacts
```

#### Compare two package URLs

Compares two specific package archives for a given package. Use `@PKG@` as a placeholder for the version currently in the sync database (or local mirror):

```shell
python package-update-check.py -e ucrt64 -v compare_urls \
  -p mingw-w64-ucrt64-x86_64-libfoo \
  @PKG@ \
  https://example.invalid/mingw-w64-ucrt64-x86_64-libfoo-2.0.0-1-any.pkg.tar.zst
```

> [!TIP]
> Both `http(s)://` and `file://` URLs are supported. When `--local-mirror` is provided, `@PKG@` and dependency downloads read directly from disk instead of fetching over the network.

---

### `package-grokker.py`

Searches reverse dependencies of a package for binaries importing specific DLLs and, optionally, specific symbols.

```shell
python package-grokker.py [options] -p <package> -d <dll> [symbol ...]
```

**Options:**

* `-e`, `--repo` - pacman repository name to search (default: `ucrt64`)
* `-p`, `--package` - package from which to find reverse dependents (required)
* `-d`, `--dll` - DLL name to check; repeatable, case-insensitive (required)
* `-l`, `--local-mirror` - root directory of a local MSYS2 mirror
* `-v`, `--verbose` - repeatable; `-vv` prints `pefile` parse warnings to `stderr`
* `symbol` - zero or more exported symbol names to match; if omitted, matches any binary that imports the specified DLL(s)

#### Examples

Find every package in `clang64` that imports `libfoo-1.dll` (e.g. before a soname bump):

```shell
python package-grokker.py -e clang64 -p mingw-w64-clang-x86_64-foo -d libfoo-1.dll
```

Find packages importing specific removed symbols from a DLL using a local mirror:

```shell
python package-grokker.py \
  -e ucrt64 \
  -l /srv/msys2-mirror \
  -p mingw-w64-ucrt64-x86_64-foo \
  -d libfoo-1.dll \
  foo_old_init foo_deprecated_call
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
