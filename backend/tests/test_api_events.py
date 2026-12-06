import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.synthetic.scenarios import powershell_chain, ssh_bruteforce


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(tmp_path), raise_server_exceptions=False)


def _ingest(client, content, source, **data):
    return client.post("/api/v1/events/ingest", files={"file": ("t.log", content)},
                       data={"source": source, **data})


@pytest.fixture
def loaded(client):
    ssh, _ = ssh_bruteforce(1)
    ps, _ = powershell_chain(1)
    assert _ingest(client, ssh, "linux_auth", default_year=2026).status_code == 201
    assert _ingest(client, ps, "sysmon").status_code == 201
    return client


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_ingest_summary_and_duplicate(client):
    ps, truth = powershell_chain(1)
    r = _ingest(client, ps, "sysmon")
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "completed" and body["accepted"] == truth["total_lines"]
    dup = _ingest(client, ps, "sysmon").json()
    assert dup["status"] == "duplicate" and dup["duplicate_of_run"] == body["run_id"]


def test_ingest_validation_errors_are_structured(client):
    r = _ingest(client, b"x\n", "not_a_source")
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = _ingest(client, b"x\n", "linux_auth")
    assert r.status_code == 422 and r.json()["error"]["code"] == "missing_default_year"
    r = _ingest(client, b"   \n", "sysmon")
    assert r.status_code == 422 and r.json()["error"]["code"] == "empty_file"
    assert client.post("/api/v1/events/ingest").json()["error"]["code"] == "validation_error"


def test_ingest_too_large(client, monkeypatch):
    monkeypatch.setattr("app.api.events.MAX_UPLOAD_BYTES", 10)
    r = _ingest(client, b"x" * 50, "sysmon")
    assert r.status_code == 413 and r.json()["error"]["code"] == "file_too_large"


def test_malformed_records_reported_not_crashing(client):
    r = _ingest(client, b'{"EventID":1,"UtcTime":"2026-03-01 10:00:00"}\nnot json\n', "sysmon")
    assert r.status_code == 201
    assert (r.json()["accepted"], r.json()["rejected"]) == (1, 1)


def test_list_pagination_and_ordering(loaded):
    page1 = loaded.get("/api/v1/events", params={"limit": 10}).json()
    assert page1["total"] == 73 + 44 and len(page1["items"]) == 10
    page2 = loaded.get("/api/v1/events", params={"limit": 10, "offset": 10}).json()
    assert {e["event_id"] for e in page1["items"]}.isdisjoint(e["event_id"] for e in page2["items"])
    ts = [e["timestamp"] for e in page1["items"]]
    assert ts == sorted(ts)


def test_list_filters(loaded):
    g = lambda **p: loaded.get("/api/v1/events", params={"limit": 200, **p}).json()
    assert all(e["source"] == "sysmon" for e in g(source="sysmon")["items"])
    fails = g(event_type="auth.failure")
    assert fails["total"] >= 25 and all(e["event_type"] == "auth.failure" for e in fails["items"])
    assert g(username="deploy")["total"] >= 2
    assert g(hostname="WS01")["total"] == 44
    assert g(q="203.0.113.45")["total"] == 26  # attacker IP: 25 failures + 1 login (sudo has no IP)
    assert g(q="%")["total"] == 0  # LIKE wildcards are escaped, not interpreted
    window = g(start="2026-03-01T13:00:00Z", end="2026-03-01T14:00:00Z")
    assert 0 < window["total"] < 117


def test_list_rejects_bad_params(loaded):
    for params in ({"limit": 0}, {"limit": 1000}, {"offset": -1}, {"severity": "bogus"},
                   {"start": "not-a-date"}):
        r = loaded.get("/api/v1/events", params=params)
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"


def test_event_detail_includes_verified_raw(loaded):
    first = loaded.get("/api/v1/events", params={"limit": 1}).json()["items"][0]
    d = loaded.get(f"/api/v1/events/{first['event_id']}").json()
    assert d["event"]["event_id"] == first["event_id"]
    assert d["integrity_verified"] is True and d["raw_record"]


def test_event_detail_detects_tampering(loaded, tmp_path):
    first = loaded.get("/api/v1/events", params={"limit": 1}).json()["items"][0]
    path = next((tmp_path / "raw").glob("*.raw"))
    for p in (tmp_path / "raw").glob("*.raw"):
        p.chmod(0o666)
        p.write_bytes(b"tampered\n" * 200)
    d = loaded.get(f"/api/v1/events/{first['event_id']}").json()
    assert d["integrity_verified"] is False and path.exists()


def test_event_not_found(client):
    r = client.get("/api/v1/events/ev_missing")
    assert r.status_code == 404 and r.json()["error"]["code"] == "event_not_found"
    assert client.get("/api/v1/nope").json()["error"]["code"] == "not_found"
