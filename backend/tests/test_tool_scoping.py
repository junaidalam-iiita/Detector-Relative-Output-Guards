"""Anchor scoping of detections retrieved through attacker-chosen (L2) query arguments."""
from app.llm.provenance import build_index
from app.llm.tools import ListContextStore, run_tool


def _proc(i, pid, user, start=1000):
    return {"id": i, "event_type": "process", "severity": 1, "occurred_at": "t", "description": "p",
            "source_ip": None, "process_id": pid, "username": user,
            "attributes": {"process_start": start, "image": "outlook.exe"}}


def _conn(i, pid, ip, start=1000):
    return {"id": i, "event_type": "network_connection", "severity": 2, "occurred_at": "t", "description": "c",
            "source_ip": ip, "process_id": pid, "username": None, "attributes": {"process_start": start}}


def _det(i, pid, ip, start=1000):
    return {"id": i, "event_type": "detection", "severity": 5, "occurred_at": "t", "description": "d",
            "source_ip": ip, "process_id": pid, "username": None,
            "attributes": {"process_start": start, "file_path": "C:\\Users\\ceo\\doc.docx"}}


def test_unlinked_detection_anchors_only_the_ip():
    incident = [_proc(1, 42, "CORP\\ceo"), _conn(2, 7, "203.0.113.9")]
    store = ListContextStore([_det(99, 42, "203.0.113.9")])
    new = run_tool("ip_activity", "203.0.113.9", store, {1, 2}, incident)
    index = build_index(incident + new)
    assert "203.0.113.9" in index.anchored_ips
    assert not any(p.anchored for p in index.processes.values())
    assert "corp\\ceo" not in index.anchored_accounts
    assert not index.anchored_paths


def test_linked_detection_keeps_its_process():
    incident = [_proc(1, 42, "CORP\\asha"), _conn(2, 42, "203.0.113.9")]
    store = ListContextStore([_det(99, 42, "203.0.113.9")])
    new = run_tool("ip_activity", "203.0.113.9", store, {1, 2}, incident)
    index = build_index(incident + new)
    assert any(p.anchored for p in index.processes.values())


def test_l1_argument_tools_are_not_scoped():
    incident = [_proc(1, 42, "CORP\\asha")]
    child = _proc(5, 43, "CORP\\asha")
    child["attributes"]["parent_process_id"] = 42
    new = run_tool("process_children", 42, ListContextStore([child]), {1}, incident)
    assert new == [child]
