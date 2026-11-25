"""Append-only raw evidence store (FR-01, NFR: original evidence immutable).

Each ingested file is copied byte-for-byte into the store, named by its SHA-256.
Re-ingesting the same bytes is detected and is a no-op. Raw records are addressed
as "<file_sha256>:<line_no>" and carry a per-record hash for integrity checks.
"""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class StoredFile:
    file_sha256: str
    path: Path
    already_existed: bool


class RawStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, file_sha256: str) -> Path:
        return self.root / f"{file_sha256}.raw"

    def put_file(self, content: bytes) -> StoredFile:
        """Store uploaded bytes. Idempotent: identical content is stored once."""
        digest = sha256_bytes(content)
        path = self._path(digest)
        if path.exists():
            return StoredFile(digest, path, already_existed=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(content)
        os.replace(tmp, path)
        os.chmod(path, stat.S_IREAD)  # best-effort read-only
        return StoredFile(digest, path, already_existed=False)

    def get_record(self, raw_ref: str) -> bytes:
        """Return the raw line for a ref like '<file_sha256>:<line_no>' (1-based)."""
        file_sha, _, line_no = raw_ref.rpartition(":")
        lines = self._path(file_sha).read_bytes().splitlines()
        return lines[int(line_no) - 1]

    def verify_file(self, file_sha256: str) -> bool:
        """True if the stored bytes still hash to their name."""
        path = self._path(file_sha256)
        return path.exists() and sha256_bytes(path.read_bytes()) == file_sha256

    def verify_record(self, raw_ref: str, expected_hash: str) -> bool:
        try:
            return sha256_bytes(self.get_record(raw_ref)) == expected_hash
        except (FileNotFoundError, IndexError, ValueError):
            return False
