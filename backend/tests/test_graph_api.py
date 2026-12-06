import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.graph.builder import build_graph, graph_to_dict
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


def incident_by_host(client, host):
    for i in client.get("/api/v1/incidents").json()["items"]:
        if host in i["entities"]["hosts"]:
            return i
    raise AssertionError(host)


def graph(client, host):
    return client.get(f"/api/v1/incidents/{incident_by_host(client, host)['incident_id']}/graph").json()


def edge_set(g):
    nodes = {n["id"]: n for n in g["nodes"]}
    return {(nodes[e["source"]]["label"], e["type"], nodes[e["target"]]["label"]) for e in g["edges"]}


# ---- graph content ----------------------------------------------------------
def test_ssh_graph_entities_and_relationships(client):
    g = graph(client, "web01")
    edges = edge_set(g)
    assert ("203.0.113.45", "associated with", "deploy") in edges
    assert ("deploy", "logged into", "web01") in edges
    assert ("deploy", "executed", "sudo (None)") in edges or any(
        e[0] == "deploy" and e[1] == "executed" for e in edges)
    types = g["stats"]["node_types"]
    assert types["incident"] == 1 and types["host"] == 1 and types["event"] == 27
    assert "ip" in types and "user" in types


def test_powershell_graph_shows_process_chain_ip_and_file(client):
    edges = edge_set(graph(client, "WS01"))
    assert ("WINWORD.EXE (6500)", "executed", "powershell.exe (7001)") in edges
    assert ("powershell.exe (7001)", "executed", "schtasks.exe (7044)") in edges
    assert ("powershell.exe (7001)", "connected to", "198.51.100.23") in edges
    assert ("powershell.exe (7001)", "created", "update.exe") in edges


def test_every_node_and_edge_is_backed_by_incident_evidence(client):
    for host in ("web01", "WS01"):
        inc = incident_by_host(client, host)
        detail = client.get(f"/api/v1/incidents/{inc['incident_id']}").json()
        member_ids = {e["event_id"] for e in detail["events"]}
        g = graph(client, host)
        for n in g["nodes"]:
            if n["type"] == "event":
                assert n["raw_ref"] and n["raw_hash"] and n["event_id"] in member_ids
            elif n["type"] != "incident":
                assert n["evidence_event_ids"] and set(n["evidence_event_ids"]) <= member_ids
        for e in g["edges"]:
            assert e["evidence_event_ids"] and set(e["evidence_event_ids"]) <= member_ids
            assert e["derivation"] and e["explanation"]
            assert e["kind"] in ("observed", "inferred")
            if e["kind"] == "inferred":
                assert e["score"] >= 0.5 and e["reasons"]
            else:
                assert e["score"] is None


def test_graph_is_deterministic(client, tmp_path):
    inc = incident_by_host(client, "WS01")["incident_id"]
    conn = client.app.state.db_path
    from app.db import connect
    c = connect(conn)
    a = graph_to_dict(build_graph(c, inc), inc)
    b = graph_to_dict(build_graph(c, inc), inc)
    assert a == b


def test_unknown_incident_graph(client):
    r = client.get("/api/v1/incidents/inc_nope/graph")
    assert r.status_code == 404 and r.json()["error"]["code"] == "incident_not_found"


# ---- incident endpoints -----------------------------------------------------
def test_incident_list_sorted_and_filtered(client):
    data = client.get("/api/v1/incidents").json()
    assert data["total"] == 2
    assert [i["severity"] for i in data["items"]] == ["critical", "high"]
    assert client.get("/api/v1/incidents", params={"severity": "high"}).json()["total"] == 1
    assert client.get("/api/v1/incidents", params={"status": "dismissed"}).json()["total"] == 0
    assert client.get("/api/v1/incidents", params={"status": "bogus"}).status_code == 422


def test_incident_detail_has_events_detections_and_relationship_reasons(client):
    inc = incident_by_host(client, "WS01")
    d = client.get(f"/api/v1/incidents/{inc['incident_id']}").json()
    assert d["event_count"] == len(d["events"]) == 4
    assert {e["role"] for e in d["events"]} == {"detected", "context"}
    ctx = next(e for e in d["events"] if e["role"] == "context")
    assert ctx["detection_ids"] == []
    assert d["detections"] and all(x["mitre"] and x["explanation"] for x in d["detections"])
    assert d["relationships"] and all(r["reasons"] and r["score"] >= 0.5 for r in d["relationships"])
    ts = [e["timestamp"] for e in d["events"]]
    assert ts == sorted(ts)


def test_update_incident_status(client):
    iid = incident_by_host(client, "web01")["incident_id"]
    r = client.patch(f"/api/v1/incidents/{iid}", json={"status": "investigating", "notes": "on it"})
    assert r.status_code == 200 and r.json()["status"] == "investigating"
    client.post("/api/v1/correlation/run")
    assert client.get(f"/api/v1/incidents/{iid}").json()["notes"] == "on it"
    assert client.patch(f"/api/v1/incidents/{iid}", json={"status": "nope"}).status_code == 422
    assert client.patch("/api/v1/incidents/inc_x", json={"status": "new"}).status_code == 404


def test_correlation_run_is_idempotent(client):
    r = client.post("/api/v1/correlation/run").json()
    assert r["incidents"] == 2 and r["new"] == 0 and r["updated"] == 2


def test_overview(client):
    o = client.get("/api/v1/overview").json()
    assert o["total_events"] == 73 + 44
    assert o["events_by_source"] == {"linux_auth": 73, "sysmon": 44}
    assert o["active_incidents"] == 2 and o["critical_detections"] >= 1
    assert len(o["recent_ingestions"]) == 2 and len(o["recent_incidents"]) == 2


def test_overview_on_empty_database(tmp_path):
    o = TestClient(create_app(tmp_path)).get("/api/v1/overview").json()
    assert o["total_events"] == 0 and o["active_incidents"] == 0 and o["recent_incidents"] == []


# ---- derived event severity + demo loader -----------------------------------
def test_event_list_exposes_derived_severity_and_filters_by_it(client):
    items = client.get("/api/v1/events", params={"limit": 200}).json()["items"]
    assert {i["detection_severity"] for i in items} >= {"info", "critical", "high"}
    assert all(i["severity"] == "info" for i in items)  # stored events stay immutable
    crit = client.get("/api/v1/events", params={"severity": "critical", "limit": 200}).json()
    assert crit["total"] >= 1 and all(e["detection_severity"] == "critical" for e in crit["items"])
    assert all(e["detection_count"] >= 1 for e in crit["items"])
    info = client.get("/api/v1/events", params={"severity": "info", "limit": 200}).json()
    assert info["total"] == 73 + 44 - sum(
        1 for i in items if i["detection_severity"] != "info")


def test_false_positive_detection_stops_raising_event_severity(client):
    client.post("/api/v1/detections/run")
    dets = client.get("/api/v1/detections", params={"limit": 200}).json()["items"]
    for d in dets:
        client.patch(f"/api/v1/detections/{d['detection_id']}/review",
                     json={"status": "false_positive"})
    items = client.get("/api/v1/events", params={"limit": 200}).json()["items"]
    assert {i["detection_severity"] for i in items} == {"info"}


def test_demo_load_is_idempotent(tmp_path):
    c = TestClient(create_app(tmp_path))
    first = c.post("/api/v1/demo/load").json()
    assert [r["status"] for r in first["ingestion"]] == ["completed", "completed"]
    assert first["correlation"]["incidents"] == 2
    second = c.post("/api/v1/demo/load").json()
    assert [r["status"] for r in second["ingestion"]] == ["duplicate", "duplicate"]
    assert c.get("/api/v1/overview").json()["total_events"] == 73 + 44
