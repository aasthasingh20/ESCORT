import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.db import connect
from app.reports.builder import md
from app.synthetic.scenarios import powershell_chain, ssh_bruteforce


@pytest.fixture
def client(tmp_path):
    c = TestClient(create_app(tmp_path), raise_server_exceptions=False)
    ssh, _ = ssh_bruteforce(1)
    ps, _ = powershell_chain(1)
    c.post("/api/v1/events/ingest", files={"file": ("a.log", ssh)},
           data={"source": "linux_auth", "default_year": 2026})
    c.post("/api/v1/events/ingest", files={"file": ("p.jsonl", ps)}, data={"source": "sysmon"})
    c.post("/api/v1/detections/run")
    c.post("/api/v1/correlation/run")
    return c


def incident_id(client, host):
    return next(i["incident_id"] for i in client.get("/api/v1/incidents").json()["items"]
                if host in i["entities"]["hosts"])


def test_markdown_report_contents(client):
    iid = incident_id(client, "web01")
    r = client.get(f"/api/v1/incidents/{iid}/report")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    text = r.text
    for section in ("## Summary", "## Detections and ATT&CK", "## Hypotheses", "## Timeline",
                    "## Evidence appendix", "## Method and limits"):
        assert section in text
    assert "203.0.113.45" in text and "not probabilities" in text
    assert "attack.mitre.org/techniques/T1110" in text


def test_every_cited_event_is_in_the_appendix_with_a_hash(client, tmp_path):
    iid = incident_id(client, "WS01")
    data = client.get(f"/api/v1/incidents/{iid}/report?format=json").json()
    ids = {x["event_id"] for x in data["evidence"]}
    assert {t["event_id"] for t in data["timeline"]} <= ids
    for h in data["hypotheses"]:
        for f in (*h["supporting"], *h["contradicting"], *h["gaps"]):
            assert set(f["event_ids"]) <= ids
    conn = connect(tmp_path / "escortx.db")
    for x in data["evidence"]:
        row = conn.execute("SELECT raw_ref, raw_hash FROM events WHERE event_id=?",
                           (x["event_id"],)).fetchone()
        assert (x["raw_ref"], x["raw_hash"]) == (row["raw_ref"], row["raw_hash"])
    conn.close()


def test_html_report_is_locked_down_and_download_names_file(client):
    iid = incident_id(client, "WS01")
    r = client.get(f"/api/v1/incidents/{iid}/report?format=html&download=true")
    assert r.status_code == 200 and r.text.startswith("<!doctype html>")
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert f'filename="report-{iid}.html"' in r.headers["content-disposition"]


def test_untrusted_log_content_is_escaped(tmp_path):
    c = TestClient(create_app(tmp_path), raise_server_exceptions=False)
    evil = "<script>alert(1)</script>"
    lines = [f"Mar  1 10:00:0{i} web01 sshd[1{i}]: Failed password for {evil} from 203.0.113.9 "
             f"port 4000{i} ssh2" for i in range(1, 10)]
    lines.append("Mar  1 10:00:30 web01 sshd[9]: Accepted password for [x](http://evil) "
                 "from 203.0.113.9 port 40009 ssh2")
    c.post("/api/v1/events/ingest", files={"file": ("a.log", "\n".join(lines).encode())},
           data={"source": "linux_auth", "default_year": 2026})
    c.post("/api/v1/detections/run")
    c.post("/api/v1/correlation/run")
    iid = incident_id(c, "web01")
    html = c.get(f"/api/v1/incidents/{iid}/report?format=html").text
    assert "<script>alert" not in html
    text = c.get(f"/api/v1/incidents/{iid}/report").text
    assert "<script>" not in text and "[x](http://evil)" not in text


def test_md_escape_helper():
    assert md("a|b\nc `x` <i>") == "a\\|b c \\`x\\` \\<i\\>"


def test_unknown_incident_and_bad_format(client):
    assert client.get("/api/v1/incidents/nope/report").status_code == 404
    iid = incident_id(client, "web01")
    assert client.get(f"/api/v1/incidents/{iid}/report?format=pdf").status_code == 422
