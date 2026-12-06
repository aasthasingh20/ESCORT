"""Demo data loader: ingests the built-in synthetic scenarios and runs the pipeline.

Handy for trying the dashboard without log files. Idempotent (re-ingesting is detected).
"""
from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends

from app.api.deps import get_conn, get_store
from app.correlate.engine import run_correlation
from app.detect.engine import run_detection
from app.ingest_service import ingest_file
from app.raw_store import RawStore
from app.schema import Source
from app.synthetic.scenarios import powershell_chain, ssh_bruteforce

router = APIRouter(prefix="/api/v1/demo", tags=["demo"])


@router.post("/load")
def load_demo(conn: Annotated[sqlite3.Connection, Depends(get_conn)],
              store: Annotated[RawStore, Depends(get_store)]):
    ssh, _ = ssh_bruteforce(1)
    ps, _ = powershell_chain(1)
    runs = [
        ingest_file(conn, store, "demo_auth.log", ssh, Source.LINUX_AUTH, default_year=2026),
        ingest_file(conn, store, "demo_sysmon.jsonl", ps, Source.SYSMON),
    ]
    return {"ingestion": [r.to_dict() for r in runs], "detection": run_detection(conn),
            "correlation": run_correlation(conn)}
