"""App factory. Run from backend/: uv run uvicorn app.api.main:create_app --factory --reload"""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI

from app.api import demo, detections, events, incidents
from app.api.errors import install_error_handlers
from app.db import connect, init_db
from app.raw_store import RawStore


def create_app(data_dir: Path | str | None = None) -> FastAPI:
    data = Path(data_dir or os.environ.get("ESCORTX_DATA_DIR", "var"))
    data.mkdir(parents=True, exist_ok=True)

    app = FastAPI(title="EscortX", version="0.1.0")
    app.state.db_path = data / "escortx.db"
    app.state.store = RawStore(data / "raw")
    conn = connect(app.state.db_path)
    init_db(conn)
    conn.close()

    install_error_handlers(app)
    app.include_router(events.router)
    app.include_router(detections.router)
    app.include_router(detections.rules_router)
    app.include_router(incidents.router)
    app.include_router(demo.router)

    @app.get("/health", tags=["meta"])
    def health():
        return {"status": "ok"}

    return app
