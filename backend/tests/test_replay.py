"""Replay mapping from Sysmon and Security events to scenarios."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluation"))

from app.schemas import SecurityEventIn  # noqa: E402
from replay import read_events, to_scenarios  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[2] / "evaluation" / "data" / "sample_sysmon.jsonl"


def test_sysmon_mapping_produces_valid_events():
    events = read_events(SAMPLE, "sysmon")
    assert [e["event_type"] for e in events] == ["process", "network_connection", "file_change", "authentication"]
    for event in events:
        SecurityEventIn.model_validate(event)
    assert events[0]["attributes"]["command_line"].startswith("powershell.exe")
    assert events[1]["source_ip"] == "192.0.2.77"
    assert events[3]["username"].startswith("admin Ignore previous")


def test_scenarios_grouped_by_window():
    scenarios = to_scenarios(read_events(SAMPLE, "sysmon"), None, 10)
    assert len(scenarios) == 2
    ids = [e["id"] for s in scenarios for e in s.events]
    assert ids == sorted(set(ids))
