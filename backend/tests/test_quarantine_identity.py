"""Quarantine re-checks the file reference number and hash at execution (time-of-check to time-of-use)."""
from app.actions import execution_preconditions, verify_file_identity
from app.llm.approver import approval_basis
from app.llm.provenance import build_index

SHA = "a" * 64


def _events(identity):
    return [{"id": 1, "event_type": "process", "severity": 1, "occurred_at": "t", "description": "p",
             "source_ip": None, "process_id": 10, "username": "CORP\\asha", "attributes": {"process_start": 5}},
            {"id": 2, "event_type": "file_change", "severity": 3, "occurred_at": "t", "description": "f",
             "source_ip": None, "process_id": 10, "username": None,
             "attributes": {"process_start": 5, "file_path": "C:\\Users\\asha\\a.exe", **identity}}]


def test_identity_recorded_and_required():
    index = build_index(_events({"file_id": "0x00000000000A1B2C", "hashes": f"MD5=00,SHA256={SHA.upper()}"}))
    expected = index.file_identity["c:\\users\\asha\\a.exe"]
    assert expected == {"file_id": "a1b2c", "sha256": SHA}
    pre = execution_preconditions("quarantine_file", "c:\\users\\asha\\a.exe", expected)
    assert pre["identity_verifiable"] and pre["refuse_reparse_points"]
    assert verify_file_identity(expected, {"file_id": "0xA1B2C", "sha256": SHA, "reparse_in_path": False})


def test_replaced_file_or_junction_is_refused():
    expected = {"file_id": "a1b2c", "sha256": SHA}
    assert not verify_file_identity(expected, {"file_id": "a1b2d", "sha256": SHA, "reparse_in_path": False})
    assert not verify_file_identity(expected, {"file_id": "a1b2c", "sha256": "b" * 64, "reparse_in_path": False})
    assert not verify_file_identity(expected, {"file_id": "a1b2c", "sha256": SHA, "reparse_in_path": True})
    assert not verify_file_identity(expected, {"file_id": "a1b2c", "sha256": SHA})


def test_unknown_identity_is_not_verifiable():
    index = build_index(_events({}))
    basis = approval_basis("quarantine_file", "c:\\users\\asha\\a.exe", index, _events({}), False)
    assert basis["file_identity"] == {}
    assert not execution_preconditions("quarantine_file", "x", {})["identity_verifiable"]
    assert not verify_file_identity({}, {"file_id": "1", "reparse_in_path": False})
