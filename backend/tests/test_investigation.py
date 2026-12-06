import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.db import connect
from app.synthetic.scenarios import powershell_chain, ssh_bruteforce


@pytest.fixture
def client(tmp_path):
    c = TestClient(create_app(tmp_path), raise_server_exceptions=False)
    ssh, _ = ssh_bruteforce(1)
    ps, _ = powershell_chain(1)
    assert c.post("/api/v1/events/ingest", files={"file": ("a.log", ssh)},
                  data={"source": "linux_auth", "default_year": 2026}).status_code == 201
    assert c.post("/api/v1/events/ingest", files={"file": ("p.jsonl", ps)},
                  data={"source": "sysmon"}).status_code == 201
    c.post("/api/v1/detections/run")
    c.post("/api/v1/correlation/run")
    return c


def investigation(client, host):
    for i in client.get("/api/v1/incidents").json()["items"]:
        if host in i["entities"]["hosts"]:
            r = client.get(f"/api/v1/incidents/{i['incident_id']}/investigation")
            assert r.status_code == 200
            return r.json()
    raise AssertionError(host)


def by_id(inv, suffix):
    return next(h for h in inv["hypotheses"] if h["hypothesis_id"].endswith(suffix))


def all_findings(h):
    return [*h["supporting"], *h["contradicting"], *h["gaps"]]


def test_unknown_incident_404(client):
    assert client.get("/api/v1/incidents/nope/investigation").status_code == 404


def test_ssh_compromise_ranks_above_typo(client):
    inv = investigation(client, "web01")
    cred, typo = by_id(inv, "_cred"), by_id(inv, "_typo")
    assert cred["verdict"] == "likely" and cred["confidence"] > typo["confidence"]
    assert typo["verdict"] == "unlikely"
    checks = {f["check_id"] for f in cred["supporting"]}
    assert {"failure_volume", "new_source", "privileged_followup"} <= checks
    assert inv["hypotheses"][0]["kind"] == "malicious"


def test_powershell_chain_collects_followup_evidence(client):
    inv = investigation(client, "WS01")
    execs = [h for h in inv["hypotheses"] if h["hypothesis_id"].endswith("_exec")]
    assert execs
    top = max(execs, key=lambda h: h["confidence"])
    assert top["verdict"] == "likely"
    beacon = next(f for f in top["supporting"] if f["check_id"] == "external_beacon")
    assert "198.51.100.23" in beacon["statement"]
    persist = [h for h in inv["hypotheses"] if h["hypothesis_id"].endswith("_persist")]
    assert persist and any(f["check_id"] == "dropped_target" for f in persist[0]["supporting"])


def test_every_finding_cites_events_that_exist(client, tmp_path):
    conn = connect(tmp_path / "escortx.db")
    known = {r["event_id"] for r in conn.execute("SELECT event_id FROM events")}
    conn.close()
    for host in ("web01", "WS01"):
        for h in investigation(client, host)["hypotheses"]:
            assert h["detection_ids"]
            for f in all_findings(h):
                assert f["event_ids"], f["check_id"]
                assert set(f["event_ids"]) <= known


def test_deterministic_and_bounded(client):
    a, b = investigation(client, "web01"), investigation(client, "web01")
    assert a == b
    assert all(0.05 <= h["confidence"] <= 0.95 for h in a["hypotheses"])
    assert "not a probability" in a["method"]


def test_benign_history_weakens_compromise(tmp_path):
    """A source that logged in successfully before the failures is a known source."""
    c = TestClient(create_app(tmp_path), raise_server_exceptions=False)
    lines = [f"Mar  1 10:00:0{i} web01 sshd[1{i}]: Failed password for deploy from 10.0.0.9 port 4000{i} ssh2"
             for i in range(1, 7)]
    lines.insert(0, "Mar  1 08:00:00 web01 sshd[1]: Accepted password for deploy from 10.0.0.9 port 40000 ssh2")
    lines.append("Mar  1 10:00:30 web01 sshd[9]: Accepted password for deploy from 10.0.0.9 port 40009 ssh2")
    r = c.post("/api/v1/events/ingest", files={"file": ("a.log", "\n".join(lines).encode())},
               data={"source": "linux_auth", "default_year": 2026})
    assert r.status_code == 201
    c.post("/api/v1/detections/run")
    c.post("/api/v1/correlation/run")
    inv = investigation(c, "web01")
    cred, typo = by_id(inv, "_cred"), by_id(inv, "_typo")
    assert any(f["check_id"] == "known_source" for f in cred["contradicting"])
    assert typo["confidence"] > cred["confidence"]
