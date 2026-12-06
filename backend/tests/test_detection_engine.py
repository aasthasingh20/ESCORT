import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.db import connect, init_db
from app.detect.engine import build_rules, run_rules
from app.detect.evaluate import evaluate_scenarios
from app.ingest_service import ingest_file
from app.raw_store import RawStore
from app.schema import Source
from app.synthetic.scenarios import powershell_chain, ssh_bruteforce


# ---- ground-truth evaluation (the measurable P/R targets) -------------------
def test_scenarios_meet_detection_targets():
    report = evaluate_scenarios(range(1, 4))
    for r in report["scenarios"]:
        assert r["expected_rules_missed"] == [], r
        assert r["unexpected_rules_fired"] == [], r
        assert r["events"]["precision"] == 1.0, r  # benign noise never flagged
        assert r["events"]["recall"] >= 0.75, r
    ps = [r for r in report["scenarios"] if r["scenario"].startswith("powershell")]
    assert all(r["missed_roles"] == ["payload_drop"] for r in ps)  # known gap, no file rule yet
    assert report["micro"]["recall"] >= 0.95


def test_detection_is_reproducible(tmp_path):
    def ids():
        conn = connect(tmp_path / f"{len(list(tmp_path.glob('*.db')))}.db")
        init_db(conn)
        content, _ = ssh_bruteforce(2)
        ingest_file(conn, RawStore(tmp_path / "raw"), "a.log", content, Source.LINUX_AUTH,
                    default_year=2026)
        return sorted(d.detection_id for _, d in run_rules(conn, build_rules()))
    assert ids() == ids() and len(ids()) > 0


def test_config_override_changes_behavior_and_rejects_unknown():
    assert build_rules({"multiple_failed_logins": {"threshold": 3}})[0].params["threshold"] == 3
    with pytest.raises(ValueError):
        build_rules({"no_such_rule": {}})


# ---- API --------------------------------------------------------------------
@pytest.fixture
def client(tmp_path):
    c = TestClient(create_app(tmp_path), raise_server_exceptions=False)
    ssh, _ = ssh_bruteforce(1)
    ps, _ = powershell_chain(1)
    c.post("/api/v1/events/ingest", files={"file": ("a.log", ssh)},
           data={"source": "linux_auth", "default_year": 2026})
    c.post("/api/v1/events/ingest", files={"file": ("p.jsonl", ps)}, data={"source": "sysmon"})
    return c


def test_run_is_idempotent_and_lists(client):
    first = client.post("/api/v1/detections/run").json()
    assert first["new"] == first["detections_found"] > 0
    second = client.post("/api/v1/detections/run").json()
    assert second["new"] == 0 and second["already_existing"] == first["detections_found"]
    listing = client.get("/api/v1/detections").json()
    assert listing["total"] == first["detections_found"]
    sev = [d["severity"] for d in listing["items"]]
    order = ["critical", "high", "medium", "low", "info"]
    assert [order.index(s) for s in sev] == sorted(order.index(s) for s in sev)


def test_detection_detail_cites_real_events(client):
    client.post("/api/v1/detections/run")
    det = client.get("/api/v1/detections", params={"rule_id": "success_after_failures"}).json()
    (item,) = det["items"]
    d = client.get(f"/api/v1/detections/{item['detection_id']}").json()
    assert len(d["events"]) == item["event_count"] >= 6
    assert d["events"][-1]["event_type"] == "auth.success"
    assert d["mitre"] and d["explanation"] and d["rule_params"]["min_failures"] == 5
    # reverse navigation: event detail lists the detections that cite it
    ev = client.get(f"/api/v1/events/{d['events'][-1]['event_id']}").json()
    assert item["detection_id"] in {x["detection_id"] for x in ev["detections"]}


def test_filters(client):
    client.post("/api/v1/detections/run")
    crit = client.get("/api/v1/detections", params={"severity": "critical"}).json()
    assert crit["total"] >= 1 and all(d["severity"] == "critical" for d in crit["items"])
    eid = crit["items"][0]
    detail = client.get(f"/api/v1/detections/{eid['detection_id']}").json()
    by_event = client.get("/api/v1/detections",
                          params={"event_id": detail["events"][0]["event_id"]}).json()
    assert eid["detection_id"] in {d["detection_id"] for d in by_event["items"]}
    assert client.get("/api/v1/detections", params={"status": "bogus"}).status_code == 422


def test_false_positive_review_survives_rerun(client):
    client.post("/api/v1/detections/run")
    did = client.get("/api/v1/detections").json()["items"][0]["detection_id"]
    r = client.patch(f"/api/v1/detections/{did}/review",
                     json={"status": "false_positive", "note": "admin maintenance window"})
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    assert r.json()["reviewed_at"]
    client.post("/api/v1/detections/run")  # re-run must not reset the analyst's verdict
    kept = client.get(f"/api/v1/detections/{did}").json()
    assert kept["status"] == "false_positive" and kept["review_note"] == "admin maintenance window"
    fp = client.get("/api/v1/detections", params={"status": "false_positive"}).json()
    assert fp["total"] == 1  # stored and reviewable, not deleted


def test_review_validation_and_not_found(client):
    client.post("/api/v1/detections/run")
    did = client.get("/api/v1/detections").json()["items"][0]["detection_id"]
    bad = client.patch(f"/api/v1/detections/{did}/review", json={"status": "nope"})
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "validation_error"
    missing = client.patch("/api/v1/detections/det_x/review", json={"status": "open"})
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "detection_not_found"
    assert client.get("/api/v1/detections/det_x").status_code == 404


def test_rule_catalog_endpoint(client):
    items = client.get("/api/v1/detection-rules").json()["items"]
    assert {i["rule_id"] for i in items} >= {"multiple_failed_logins", "privilege_change"}


def test_run_on_empty_database(tmp_path):
    c = TestClient(create_app(tmp_path))
    assert c.post("/api/v1/detections/run").json()["detections_found"] == 0
    assert c.get("/api/v1/detections").json()["total"] == 0


# ---- superseded detections --------------------------------------------------
def _ingest(c, content, year=2026):
    return c.post("/api/v1/events/ingest", files={"file": ("a.log", content)},
                  data={"source": "linux_auth", "default_year": year})


def test_rerun_prunes_superseded_unreviewed_detections(tmp_path):
    c = TestClient(create_app(tmp_path))
    _ingest(c, ssh_bruteforce(1)[0])
    first = c.post("/api/v1/detections/run").json()
    assert first["removed_superseded"] == 0
    _ingest(c, ssh_bruteforce(2)[0])  # same attacker/time window: bursts merge into one
    again = c.post("/api/v1/detections/run").json()
    assert again["removed_superseded"] >= 1
    bursts = c.get("/api/v1/detections", params={"rule_id": "multiple_failed_logins"}).json()
    assert bursts["total"] == 1 and bursts["items"][0]["event_count"] == 50
    # nothing left behind pointing at deleted detections
    total = c.get("/api/v1/detections", params={"limit": 200}).json()["total"]
    assert total == again["detections_found"]


def test_reviewed_detections_survive_pruning(tmp_path):
    c = TestClient(create_app(tmp_path))
    _ingest(c, ssh_bruteforce(1)[0])
    c.post("/api/v1/detections/run")
    old = c.get("/api/v1/detections", params={"rule_id": "multiple_failed_logins"}).json()["items"][0]
    c.patch(f"/api/v1/detections/{old['detection_id']}/review",
            json={"status": "confirmed", "note": "real attack"})
    _ingest(c, ssh_bruteforce(2)[0])
    c.post("/api/v1/detections/run")
    bursts = c.get("/api/v1/detections", params={"rule_id": "multiple_failed_logins"}).json()
    assert {d["event_count"] for d in bursts["items"]} == {25, 50}  # reviewed one kept
    kept = c.get(f"/api/v1/detections/{old['detection_id']}").json()
    assert kept["status"] == "confirmed" and kept["review_note"] == "real attack"


def test_partial_rule_run_does_not_prune_other_rules(tmp_path):
    from app.db import connect, init_db
    from app.detect.engine import run_detection
    conn = connect(tmp_path / "p.db")
    init_db(conn)
    ingest_file(conn, RawStore(tmp_path / "raw"), "a.log", ssh_bruteforce(1)[0],
                Source.LINUX_AUTH, default_year=2026)
    run_detection(conn)
    before = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
    run_detection(conn, build_rules()[:1])  # only multiple_failed_logins
    assert conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0] == before
