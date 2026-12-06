from __future__ import annotations

import sqlite3
from collections.abc import Iterator

from fastapi import Request

from app.db import connect
from app.raw_store import RawStore


def get_conn(request: Request) -> Iterator[sqlite3.Connection]:
    """One SQLite connection per request (sqlite3 connections are not thread-shareable)."""
    conn = connect(request.app.state.db_path)
    try:
        yield conn
    finally:
        conn.close()


def get_store(request: Request) -> RawStore:
    return request.app.state.store
