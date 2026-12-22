# grok-artifacts

GitHub Action that runs [Package Grokker](https://github.com/msys2/package-grokker) on a directory of freshly built MSYS2 packages and reports the reverse dependencies that need a rebuild.

## Usage

```yaml
- uses: msys2/package-grokker/grok-artifacts@v0.5.0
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

    # Upload the JSON report as an artifact with this name.
    # Must be unique within the workflow run, e.g. include the repo name in a matrix.
    # Default: '', so no report is written or uploaded
    report-artifact: ''
```

## Common scenario

Run the action after building or downloading MINGW package artifacts in CI.
The action uses free-threaded Python 3.15t automatically via `setup-python`.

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

      - uses: msys2/package-grokker/grok-artifacts@v0.5.0
        with:
          repo: ${{ matrix.repo }}
          path: artifacts
```

The action runs `python -m grokker` with `-v`. In GitHub Actions, the removed DLL/symbol listing is collapsed into a `Removed DLLs/Symbols` log group, leaving the affected `pkgbase` names directly visible in the step output.

## Failure behaviour

By default, if one or more reverse dependencies need rebuilding, the action emits a `::error::` annotation summarizing affected packages and fails the step with exit status 2. Set `fail-on-rebuild: 'false'` to list affected packages without failing the job.

Per-package download or archive failures do not abort the rest of the scan; all failures are summarized at the end with `::error::` annotations and the step exits with status `1`.

## Saving the report

Set `report-artifact` to keep the [JSON report](https://github.com/msys2/package-grokker#json-report) of each run. It is uploaded even when the scan fails or flags packages, because that is when it is needed:

```yaml
      - uses: msys2/package-grokker/grok-artifacts@v0.5.0
        with:
          repo: ${{ matrix.repo }}
          path: artifacts
          report-artifact: ${{ matrix.msystem }}-report
```

Without `report-artifact` the action writes nothing extra.
