import json
from datetime import UTC, datetime, timedelta

import pytest

from app.correlate.engine import correlate, run_correlation
from app.correlate.evaluate import evaluate_correlation
from app.correlate.relations import Relations, combine, merge_params
from app.db import connect, init_db
from app.detect.engine import run_detection
from app.ingest_service import ingest_file, make_event_id
from app.raw_store import RawStore
from app.schema import Event, FileInfo, NetworkInfo, ProcessInfo, Source
from app.synthetic.scenarios import powershell_chain, ssh_bruteforce

T0 = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)
_n = 0


def ev(event_type="process.create", sec=0, *, host="h1", user=None, proc=None, net=None, file=None):
    global _n
    _n += 1
    return Event(event_id=f"e{_n}", timestamp=T0 + timedelta(seconds=sec), timestamp_original="x",
                 source=Source.SYNTHETIC, event_type=event_type, hostname=host, username=user,
                 process=proc, network=net, file=file, raw_ref=f"r:{_n}", raw_hash="h")


def edges(events, seeds, detections=(), **overrides):
    rel = Relations(events, {e.event_id for e in seeds}, [list(d) for d in detections],
                    merge_params(overrides))
    return rel.compute()


def types(edge_map, a, b):
    for k, v in edge_map.items():
        if set(k) == {a.event_id, b.event_id}:
            return {r["type"] for r in v}
    return set()


# ---- relationship rules -----------------------------------------------------
def test_time_proximity_alone_never_links():
    a = ev(host="h1", user="alice", proc=ProcessInfo(pid=1, name="a.exe"))
    b = ev(host="h2", user="bob", proc=ProcessInfo(pid=2, name="b.exe"))
    assert edges([a, b], [a, b]) == {}  # same second, different host/user/process


def test_same_process_and_parent_child():
    parent = ev(proc=ProcessInfo(pid=10, name="powershell.exe"), sec=0)
    conn = ev("network.connect", 5, proc=ProcessInfo(pid=10, name="powershell.exe"))
    child = ev(sec=9, proc=ProcessInfo(pid=20, ppid=10, name="schtasks.exe",
                                       parent_name="powershell.exe"))
    liar = ev(sec=9, proc=ProcessInfo(pid=21, ppid=10, name="x.exe", parent_name="chrome.exe"))
    m = edges([parent, conn, child, liar], [parent])
    assert types(m, parent, conn) == {"same_process"}
    assert "parent_child" in types(m, parent, child)
    assert types(m, parent, liar) == set()  # parent name mismatch: pid reuse, not a child


def test_pid_reuse_outside_window_not_linked():
    a = ev(proc=ProcessInfo(pid=10, name="x.exe"), sec=0)
    b = ev(proc=ProcessInfo(pid=10, name="x.exe"), sec=5000)
    assert edges([a, b], [a, b]) == {}


def test_file_reference_links_drop_to_command_line():
    drop = ev("file.create", 0, file=FileInfo(path=r"C:\Users\Public\update.exe"),
              proc=ProcessInfo(pid=1, name="p.exe"))
    task = ev(sec=20, proc=ProcessInfo(pid=2, name="schtasks.exe",
                                       command_line=r"schtasks /tr C:\USERS\PUBLIC\update.exe"))
    unrelated = ev(sec=20, proc=ProcessInfo(pid=3, name="x.exe", command_line="notepad a.txt"))
    m = edges([drop, task, unrelated], [task])
    assert types(m, drop, task) == {"file_reference"}
    assert types(m, drop, unrelated) == set()


def test_shared_external_ip_links_but_internal_does_not():
    ext = [ev("auth.failure", i, user=f"u{i}", net=NetworkInfo(src_ip="203.0.113.5"))
           for i in range(3)]
    internal = [ev("auth.failure", i, user=f"v{i}", net=NetworkInfo(src_ip="10.0.0.5"))
                for i in range(3)]
    m = edges(ext + internal, ext + internal)
    assert types(m, ext[0], ext[1]) == {"shared_src_ip"}
    assert not any(types(m, a, b) for a in internal for b in internal if a is not b)


def test_user_host_weak_for_context_strong_for_two_seeds():
    s1 = ev("auth.success", 0, user="deploy", host="web")
    s2 = ev("privilege.sudo", 30, user="deploy", host="web")
    ctx = ev("auth.success", 60, user="deploy", host="web")
    m = edges([s1, s2, ctx], [s1, s2])
    scores = {tuple(sorted(k)): combine([r["weight"] for r in v]) for k, v in m.items()}
    assert scores[tuple(sorted((s1.event_id, s2.event_id)))] == 0.5
    assert scores[tuple(sorted((s2.event_id, ctx.event_id)))] == 0.3  # below default threshold


def test_edges_require_a_seed_endpoint():
    a = ev(proc=ProcessInfo(pid=1, name="x.exe"))
    b = ev("network.connect", 1, proc=ProcessInfo(pid=1, name="x.exe"))
    assert edges([a, b], []) == {}


def test_every_reason_has_an_explanation():
    a = ev(proc=ProcessInfo(pid=1, name="x.exe"))
    b = ev("network.connect", 1, proc=ProcessInfo(pid=1, name="x.exe"))
    for reasons in edges([a, b], [a]).values():
        assert all(r["explanation"] and 0 < r["weight"] <= 1 for r in reasons)


def test_combine_and_params_validation():
    assert combine([0.5, 0.5]) == 0.75 and combine([]) == 0.0
    assert merge_params({"weights": {"same_process": 0.1}})["weights"]["same_process"] == 0.1
    with pytest.raises(ValueError):
        merge_params({"bogus": 1})
    with pytest.raises(ValueError):
        merge_params({"weights": {"bogus": 1}})


# ---- engine on real scenarios -----------------------------------------------
def load(tmp_path, *cases):
    conn = connect(tmp_path / "t.db")
    init_db(conn)
    store = RawStore(tmp_path / "raw")
    sha = {}
    for name, (content, truth) in cases:
        opts = {"default_year": 2026} if truth["source"] == "linux_auth" else {}
        s = ingest_file(conn, store, name, content, Source(truth["source"]), **opts)
        sha[truth["scenario_id"]] = (s.file_sha256, truth)
    run_detection(conn)
    return conn, sha


def attack_ids(sha, truth):
    return {make_event_id(f"{sha}:{a['line']}") for a in truth["attack_lines"]}


def test_ssh_attack_becomes_one_incident_without_benign_events(tmp_path):
    conn, sha = load(tmp_path, ("a.log", ssh_bruteforce(1)))
    (file_sha, truth), = sha.values()
    (inc,) = correlate(conn)
    assert set(inc.events) == attack_ids(file_sha, truth)
    assert inc.severity == "high" and "web01" in inc.title
    assert inc.entities["hosts"] == ["web01"] and "203.0.113.45" in inc.entities["ips"]
    assert all(e["score"] >= 0.5 and e["reasons"] for e in inc.edges)


def test_powershell_incident_recovers_undetected_payload_drop(tmp_path):
    conn, sha = load(tmp_path, ("p.jsonl", powershell_chain(1)))
    (file_sha, truth), = sha.values()
    (inc,) = correlate(conn)
    assert set(inc.events) == attack_ids(file_sha, truth)
    drop = next(a for a in truth["attack_lines"] if a["role"] == "payload_drop")
    drop_id = make_event_id(f"{file_sha}:{drop['line']}")
    assert inc.events[drop_id] == "context"  # no detection cites it; correlation found it
    assert inc.severity == "critical"  # Office -> encoded PowerShell


def test_two_attacks_on_different_hosts_stay_separate(tmp_path):
    conn, _ = load(tmp_path, ("a.log", ssh_bruteforce(1)), ("p.jsonl", powershell_chain(1)))
    incs = correlate(conn)
    assert len(incs) == 2
    assert not set(incs[0].events) & set(incs[1].events)


def test_correlation_is_deterministic(tmp_path):
    conn, _ = load(tmp_path, ("a.log", ssh_bruteforce(3)), ("p.jsonl", powershell_chain(3)))
    first = [(c.incident_id, sorted(c.events.items()), c.edges) for c in correlate(conn)]
    second = [(c.incident_id, sorted(c.events.items()), c.edges) for c in correlate(conn)]
    assert first == second


def test_false_positive_detections_do_not_seed_incidents(tmp_path):
    conn, _ = load(tmp_path, ("a.log", ssh_bruteforce(1)))
    conn.execute("UPDATE detections SET status='false_positive'")
    conn.commit()
    assert correlate(conn) == []


def test_no_detections_no_incidents(tmp_path):
    conn = connect(tmp_path / "e.db")
    init_db(conn)
    assert correlate(conn) == [] and run_correlation(conn)["incidents"] == 0


def test_rerun_preserves_analyst_status_and_removes_untouched_stale(tmp_path):
    conn, _ = load(tmp_path, ("a.log", ssh_bruteforce(1)), ("p.jsonl", powershell_chain(1)))
    first = run_correlation(conn)
    assert first["new"] == 2
    ids = [r[0] for r in conn.execute("SELECT incident_id FROM incidents ORDER BY first_seen")]
    conn.execute("UPDATE incidents SET status='investigating', notes='looking' WHERE incident_id=?",
                 (ids[0],))
    conn.commit()
    again = run_correlation(conn)
    assert again["new"] == 0 and again["updated"] == 2
    row = conn.execute("SELECT status, notes FROM incidents WHERE incident_id=?", (ids[0],)).fetchone()
    assert (row["status"], row["notes"]) == ("investigating", "looking")
    # Mark the powershell detections false positive: its untouched incident is removed, the
    # reviewed one stays.
    conn.execute("UPDATE detections SET status='false_positive' WHERE rule_id IN "
                 "('suspicious_powershell','unusual_process_execution',"
                 "'unusual_outbound_connection','scheduled_task_creation')")
    conn.commit()
    last = run_correlation(conn)
    assert last["removed_stale"] == 1
    assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1


# ---- H1 comparison ----------------------------------------------------------
def test_entity_correlation_beats_time_window_when_environment_is_busy():
    r = evaluate_correlation(range(1, 4), busy_levels=(0, 25))["summary"]
    assert r["busy=0/entity_graph"]["precision"] == 1.0
    assert r["busy=0/entity_graph"]["recall"] == 1.0
    assert r["busy=25/entity_graph"]["precision"] == 1.0
    assert r["busy=25/entity_graph"]["recall"] == 1.0
    assert r["busy=25/time_window"]["precision"] < 0.6  # swamped by concurrent benign events
    assert r["busy=25/entity_graph"]["f1"] > r["busy=25/time_window"]["f1"]


def test_busy_zero_scenarios_are_unchanged_and_busy_adds_only_benign_lines():
    for gen in (ssh_bruteforce, powershell_chain):
        base_content, base_truth = gen(1)
        assert gen(1, busy=0) == (base_content, base_truth)
        _content, truth = gen(1, busy=25)
        assert truth["benign_lines"] == base_truth["benign_lines"] + 25
        assert len(truth["attack_lines"]) == len(base_truth["attack_lines"])
        assert json.loads(json.dumps(truth))["scenario_id"].endswith("_busy25")
