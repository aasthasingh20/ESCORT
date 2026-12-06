from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.db import connect, init_db
from app.raw_store import RawStore, sha256_bytes
from app.schema import Event, Severity, Source

SAMPLE = b'{"a":1}\n{"a":2}\nnot json\n'


@pytest.fixture
def store(tmp_path):
    return RawStore(tmp_path / "raw")


def test_put_file_is_idempotent(store):
    first = store.put_file(SAMPLE)
    second = store.put_file(SAMPLE)
    assert not first.already_existed
    assert second.already_existed
    assert first.file_sha256 == second.file_sha256 == sha256_bytes(SAMPLE)
    assert len(list(store.root.glob("*.raw"))) == 1


def test_get_record_returns_exact_bytes(store):
    f = store.put_file(SAMPLE)
    assert store.get_record(f"{f.file_sha256}:2") == b'{"a":2}'
    assert store.get_record(f"{f.file_sha256}:3") == b"not json"


def test_verify_record_detects_match_and_mismatch(store):
    f = store.put_file(SAMPLE)
    ref = f"{f.file_sha256}:1"
    assert store.verify_record(ref, sha256_bytes(b'{"a":1}'))
    assert not store.verify_record(ref, sha256_bytes(b"tampered"))
    assert not store.verify_record(f"{f.file_sha256}:99", "x")
    assert not store.verify_record("missing:1", "x")


def test_verify_file_detects_tampering(store):
    f = store.put_file(SAMPLE)
    assert store.verify_file(f.file_sha256)
    f.path.chmod(0o666)
    f.path.write_bytes(b"tampered")
    assert not store.verify_file(f.file_sha256)


def _event(**kw):
    base = {
        "event_id": "e1",
        "timestamp": datetime(2026, 1, 1, tzinfo=UTC),
        "timestamp_original": "2026-01-01T05:30:00+05:30",
        "source": Source.LINUX_AUTH,
        "event_type": "auth.failure",
        "raw_ref": "abc:1",
        "raw_hash": "deadbeef",
    }
    return Event(**base | kw)


def test_event_defaults_make_missing_fields_explicit():
    e = _event()
    assert e.username is None and e.process is None and e.network is None
    assert e.severity == Severity.INFO


def test_event_is_immutable():
    with pytest.raises(ValidationError):
        _event().username = "root"


def test_event_requires_provenance():
    with pytest.raises(ValidationError):
        Event(event_id="e", timestamp=datetime.now(UTC), timestamp_original="x",
              source=Source.CSV, event_type="t")


def test_db_schema_initialises_and_enforces_foreign_keys(tmp_path):
    import sqlite3

    conn = connect(tmp_path / "t.db")
    init_db(conn)
    init_db(conn)  # idempotent
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO rejected_records(run_id, raw_ref, reason) VALUES ('nope','r','bad')"
        )


def test_connection_is_usable_from_another_thread(tmp_path):
    """Regression: FastAPI runs a request's dependency and endpoint on different threads."""
    from concurrent.futures import ThreadPoolExecutor

    conn = connect(tmp_path / "t.db")
    init_db(conn)
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(lambda: conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]).result() == 0
