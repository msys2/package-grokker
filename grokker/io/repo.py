from __future__ import annotations

import http.client
import os
from pathlib import Path

import pacdb

from grokker.io.errors import ARCHIVE_ERRORS, PackageError, format_exception

REPO_OPEN_ERRORS = (
    OSError,
    http.client.HTTPException,
    KeyError,
    ValueError,
    *ARCHIVE_ERRORS,
)


def open_repo(
    repo_name: str,
    local_mirror: str | os.PathLike[str] | None = None,
) -> tuple[pacdb.Database, Path | None]:
    """Open the pacman `.files` database; also returns the resolved mirror directory, if any."""
    resolved_mirror: Path | None = None

    try:
        if local_mirror is not None:
            base = Path(local_mirror).resolve()

            if repo_name == "msys":
                resolved_mirror = base / repo_name / "x86_64"
            else:
                resolved_mirror = base / "mingw" / repo_name

            repo = pacdb.Database(
                repo_name,
                filename=str(resolved_mirror / f"{repo_name}.files"),
            )
        elif repo_name == "msys":
            repo = pacdb.msys_db_by_arch("x86_64", "files")
        else:
            repo = pacdb.mingw_db_by_name(repo_name, "files")
    except REPO_OPEN_ERRORS as exc:
        raise PackageError(format_exception(exc)) from exc
    return repo, resolved_mirror


def package_url(pkg: pacdb.Package, local_mirror: Path | None) -> str:
    """URL of the repository's current build of `pkg`: the local mirror file if given, else the sync db URL."""
    if local_mirror is not None:
        return (local_mirror / pkg.filename).as_uri()

    if pkg.db is None or pkg.db.url is None:
        raise PackageError(f"Package {pkg.name} has no database URL")

    return f"{pkg.db.url}/{pkg.filename}"
