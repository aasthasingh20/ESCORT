import json

import pytest

from app.db import connect, init_db
from app.ingest import get_parser
from app.ingest.base import ParseError, parse_timestamp
from app.ingest_service import ingest_file
from app.raw_store import RawStore
from app.schema import Event, Source
from app.synthetic.scenarios import powershell_chain, ssh_bruteforce


@pytest.fixture
def env(tmp_path):
    conn = connect(tmp_path / "t.db")
    init_db(conn)
    return conn, RawStore(tmp_path / "raw")


def _parse(parser, text):
    return next(iter(parser.parse([(1, text.encode())])))[1]


# ---- timestamps -------------------------------------------------------------
def test_timestamp_with_offset_is_converted_to_utc_and_original_kept():
    dt, orig, assumed = parse_timestamp("2026-01-01T05:30:00+05:30")
    assert dt.isoformat() == "2026-01-01T00:00:00+00:00"
    assert orig == "2026-01-01T05:30:00+05:30" and not assumed


def test_naive_timestamp_is_flagged_as_assumed():
    _, _, assumed = parse_timestamp("2026-01-01 10:00:00")
    assert assumed


def test_bad_timestamp_raises():
    with pytest.raises(ParseError):
        parse_timestamp("yesterday")


# ---- parsers ----------------------------------------------------------------
def test_linux_failed_password():
    p = get_parser(Source.LINUX_AUTH, default_year=2026)
    r = _parse(p, "Mar  1 13:17:04 web01 sshd[5000]: Failed password for invalid user test "
                  "from 203.0.113.45 port 40000 ssh2")
    assert r.event_type == "auth.failure" and r.username == "test"
    assert r.network.src_ip == "203.0.113.45" and r.extra["invalid_user"] is True
    assert r.extra["timestamp_tz_assumed_utc"] is True


def test_linux_sudo_and_unknown_line():
    p = get_parser(Source.LINUX_AUTH, default_year=2026)
    r = _parse(p, "Mar  1 13:20:00 web01 sudo[1]: deploy : TTY=pts/1 ; PWD=/ ; USER=root ; "
                  "COMMAND=/bin/bash")
    assert r.event_type == "privilege.sudo" and r.process.command_line == "/bin/bash"
    assert isinstance(_parse(p, "Mar  1 13:20:00 web01 CRON[1]: session opened"), ParseError)
    assert isinstance(_parse(p, "garbage"), ParseError)


def test_linux_requires_year():
    with pytest.raises(ValueError):
        get_parser(Source.LINUX_AUTH)


def test_sysmon_process_and_network():
    p = get_parser(Source.SYSMON)
    r = _parse(p, json.dumps({
        "EventID": 1, "UtcTime": "2026-03-01 14:02:00.000", "Computer": "WS01",
        "User": "CORP\\alice", "Image": "C:\\Windows\\System32\\powershell.exe",
        "ParentImage": "C:\\Program Files\\WINWORD.EXE", "CommandLine": "powershell -enc AAA",
        "ProcessId": "7001"}))
    assert r.event_type == "process.create" and r.process.name == "powershell.exe"
    assert r.process.parent_name == "WINWORD.EXE" and r.process.pid == 7001
    n = _parse(p, json.dumps({"EventID": 3, "UtcTime": "2026-03-01 14:02:03.000",
                              "DestinationIp": "198.51.100.23", "DestinationPort": 443}))
    assert n.network.dst_ip == "198.51.100.23" and n.hostname is None


def test_sysmon_rejects_missing_event_id():
    assert isinstance(_parse(get_parser(Source.SYSMON), '{"UtcTime":"2026-03-01 10:00:00"}'),
                      ParseError)


def test_generic_json_aliases_and_extra():
    r = _parse(get_parser(Source.GENERIC_JSON),
               '{"time":"2026-03-01T10:00:00Z","action":"login","host":"h1","user":"u",'
               '"src":"10.0.0.1","color":"blue"}')
    assert (r.event_type, r.hostname, r.username) == ("login", "h1", "u")
    assert r.network.src_ip == "10.0.0.1" and r.extra["color"] == "blue"


def test_generic_json_rejects_bad_records():
    p = get_parser(Source.GENERIC_JSON)
    assert isinstance(_parse(p, "{not json"), ParseError)
    assert isinstance(_parse(p, "[1,2]"), ParseError)
    assert isinstance(_parse(p, '{"time":"2026-03-01T10:00:00Z"}'), ParseError)  # no type


def test_csv_parser_header_and_bad_rows():
    data = (b"timestamp,event_type,user,src_ip,src_port\n"
            b"2026-03-01T10:00:00Z,login,alice,10.0.0.1,22\n"
            b"2026-03-01T10:00:01Z,login,bob\n"
            b"2026-03-01T10:00:02Z,login,eve,10.0.0.2,notaport\n")
    out = list(get_parser(Source.CSV).parse(enumerate(data.splitlines(), 1)))
    assert [ln for ln, _ in out] == [2, 3, 4]
    assert out[0][1].network.src_port == 22
    assert isinstance(out[1][1], ParseError) and isinstance(out[2][1], ParseError)


# ---- ingest service ---------------------------------------------------------
def test_ingest_reports_rejects_and_preserves_raw(env):
    conn, store = env
    content = (b'{"time":"2026-03-01T10:00:00Z","type":"login","user":"a"}\n'
               b"broken line\n\n"
               b'{"time":"2026-03-01T10:01:00Z","type":"login","user":"b"}\n')
    s = ingest_file(conn, store, "x.jsonl", content, Source.GENERIC_JSON)
    assert (s.status, s.total_records, s.accepted, s.rejected) == ("completed", 3, 2, 1)
    rej = conn.execute("SELECT raw_ref, reason FROM rejected_records").fetchall()
    assert len(rej) == 1 and rej[0]["raw_ref"].endswith(":2")
    for row in conn.execute("SELECT raw_ref, raw_hash FROM events"):
        assert store.verify_record(row["raw_ref"], row["raw_hash"])


def test_reingest_is_detected_as_duplicate(env):
    conn, store = env
    c = b'{"time":"2026-03-01T10:00:00Z","type":"login"}\n'
    first = ingest_file(conn, store, "a.jsonl", c, Source.GENERIC_JSON)
    second = ingest_file(conn, store, "renamed.jsonl", c, Source.GENERIC_JSON)
    assert second.status == "duplicate" and second.duplicate_of_run == first.run_id
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_event_ids_unique_and_stored_events_validate(env):
    conn, store = env
    log, _ = ssh_bruteforce(1)
    ingest_file(conn, store, "auth.log", log, Source.LINUX_AUTH, default_year=2026)
    ids = [r[0] for r in conn.execute("SELECT event_id FROM events")]
    assert len(ids) == len(set(ids))
    for (body,) in conn.execute("SELECT body FROM events"):
        Event.model_validate_json(body)


def test_unreadable_csv_header_records_failed_run(env):
    conn, store = env
    s = ingest_file(conn, store, "bad.csv", b"\xff\xfe\x00bad\n1,2\n", Source.CSV)
    assert s.status == "failed" and s.error
    row = conn.execute("SELECT status FROM ingestion_runs WHERE run_id=?", (s.run_id,)).fetchone()
    assert row["status"] == "failed"
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_invalid_options_store_nothing(env):
    conn, store = env
    with pytest.raises(ValueError):
        ingest_file(conn, store, "a.log", b"x\n", Source.LINUX_AUTH)
    assert not list(store.root.glob("*.raw"))


# ---- synthetic scenarios ----------------------------------------------------
@pytest.mark.parametrize("gen,source,opts", [
    (ssh_bruteforce, Source.LINUX_AUTH, {"default_year": 2026}),
    (powershell_chain, Source.SYSMON, {}),
])
def test_scenario_is_deterministic_and_fully_parseable(env, gen, source, opts):
    assert gen(7) == gen(7) and gen(7)[0] != gen(8)[0]
    conn, store = env
    content, truth = gen(1)
    s = ingest_file(conn, store, "s.log", content, source, **opts)
    assert s.rejected == 0 and s.accepted == truth["total_lines"]
    assert len(truth["attack_lines"]) > 0 and truth["benign_lines"] > 0
    # every ground-truth attack line resolves to an ingested event
    refs = {r["raw_ref"] for r in conn.execute("SELECT raw_ref FROM events")}
    for a in truth["attack_lines"]:
        assert f"{s.file_sha256}:{a['line']}" in refs


def test_ssh_truth_lines_match_event_content(env):
    conn, store = env
    content, truth = ssh_bruteforce(1)
    s = ingest_file(conn, store, "a.log", content, Source.LINUX_AUTH, default_year=2026)
    for a in truth["attack_lines"]:
        row = conn.execute("SELECT event_type, body FROM events WHERE raw_ref=?",
                           (f"{s.file_sha256}:{a['line']}",)).fetchone()
        body = json.loads(row["body"])
        expected = {"brute_force_failure": "auth.failure", "success_after_failures": "auth.success",
                    "privilege_escalation": "privilege.sudo"}[a["role"]]
        assert row["event_type"] == expected
        if a["role"] != "privilege_escalation":
            assert body["network"]["src_ip"] == truth["attacker_ip"]

