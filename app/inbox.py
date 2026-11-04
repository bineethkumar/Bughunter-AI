"""Optional local evidence drop-folder importer.

Reads only JSON files from a dedicated local directory; sends NO network traffic.
Drops do not bypass the program/scope/policy gates in main.add_artifact().
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .main import DATA_DIR, ArtifactIn, add_artifact, event, connect

MAX_BYTES = 1024 * 1024  # 1 MiB local JSON drop


def inbox_directory() -> Path:
    path = DATA_DIR / 'incoming'
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def ingest_folder(limit: int = 25) -> dict[str, Any]:
    """Only processes regular, non-symlink .json files. Successful drops are deleted.

    Invalid drops remain in the folder for local manual correction. Sanitized errors
    are returned (no body or credentials). Add files via atomic rename if possible.
    """
    folder = inbox_directory()
    imported = 0
    errors = []
    for path in sorted(folder.glob('*.json'))[:limit]:
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError('Only regular non-symlink JSON files are allowed')
            if path.stat().st_size > MAX_BYTES:
                raise ValueError('JSON file exceeds 1 MiB limit')
            item = json.loads(path.read_text(encoding='utf-8'))
            if not isinstance(item, dict):
                raise ValueError('Expected a JSON object')
            # Pydantic verifies mandatory fields before policy checks.
            parsed = ArtifactIn.model_validate(item)
            add_artifact(parsed)  # Same scope/policy gate as the browser.
            # This deletes only the imported local drop, not any original source.
            path.unlink()
            imported += 1
        except Exception as exc:
            # Do not surface or persist exception text that might contain source data.
            errors.append({'file': path.name[:120], 'error': type(exc).__name__})
    if imported:
        with connect() as c:
            event(c, 'watcher', f'Offline inbox imported {imported} authorized evidence files')
    return {'imported': imported, 'failed': len(errors), 'errors': errors[:5]}
