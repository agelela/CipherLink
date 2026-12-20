"""Small helpers for local file storage: atomic writes and owner-only secrets."""

import getpass
import json
import os
import subprocess
from pathlib import Path


class StorageError(Exception):
    """A stored file is missing or corrupted."""


def restrict_to_owner(path: Path) -> None:
    """Best effort: make `path` readable and writable by the current user only."""
    if os.name == "nt":
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{getpass.getuser()}:F"],
            capture_output=True,
            check=False,
        )
    else:
        path.chmod(0o600)


def write_text(path: Path, text: str, secret: bool = False) -> None:
    """Write via a temporary file and rename, so a crash cannot leave half a file behind."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text, encoding="utf-8")
    if secret:
        restrict_to_owner(temp)
    os.replace(temp, path)


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise StorageError(f"cannot read {path.name}") from None


def write_json(path: Path, value: object, secret: bool = False) -> None:
    write_text(path, json.dumps(value, indent=2), secret=secret)


def read_json(path: Path) -> dict:
    try:
        value = json.loads(read_text(path))
    except json.JSONDecodeError:
        raise StorageError(f"{path.name} is corrupted (invalid JSON)") from None
    if not isinstance(value, dict):
        raise StorageError(f"{path.name} is corrupted (expected a JSON object)")
    return value
