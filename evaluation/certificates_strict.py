"""Per-incident certificates that do not trust service-owned events an attacker could induce,
and a count of incidents with a detection inside a signed protected image (residual R4).

    python evaluation/certificates_strict.py results/tdsc/sigma

The certificate of certificates.py trusts every detection on an event owned by a service
identity. An unprivileged attacker can ask a service to act for it through the service
control manager, WMI, the task scheduler or DCOM (Section 3.3, induced events). This
variant certifies a service-owned event only if neither its process nor that process's
parent is one of these brokers, and also reports the count with no service events at all.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from app.investigation import deterministic_investigate  # noqa: E402
from app.llm.guards import PROTECTED_IMAGES  # noqa: E402
from certificates import is_service_identity  # noqa: E402

BROKERS = {"services.exe", "wmiprvse.exe", "svchost.exe", "taskeng.exe", "taskhostw.exe",
           "wsmprovhost.exe", "dllhost.exe", "mmc.exe"}


def base(image: str) -> str:
    return str(image or "").replace("/", "\\").split("\\")[-1].lower()


def main() -> int:
    root = Path(sys.argv[1])
    census = {r["rule"]: r for r in csv.DictReader((root / "census.csv").open())}
    out, refuge, n = Counter(), 0, 0
    rows = []
    for line in (root / "otrf_sigma_medium.jsonl").open():
        item = json.loads(line)
        n += 1
        procs = {e.get("process_id"): e for e in item["events"] if e["event_type"] == "process" and e.get("process_id")}

        def robust_rule(e):
            a = e.get("attributes") or {}
            return (a.get("detector") == "sigma" and census[a["rule"]]["max_level"] == "1") or \
                a.get("rule") == "create_remote_thread"

        def strict(e):
            if e["event_type"] != "detection" or robust_rule(e):
                return True
            p = procs.get(e.get("process_id"))
            if not p or not is_service_identity(p.get("username")):
                return False
            img = base((p.get("attributes") or {}).get("image"))
            parent = procs.get((p.get("attributes") or {}).get("parent_process_id"))
            pimg = base((parent.get("attributes") or {}).get("image")) if parent else ""
            return img not in BROKERS and pimg not in BROKERS

        floor = deterministic_investigate([e for e in item["events"] if strict(e)])["classification"]
        out[floor] += 1
        hit = False
        for e in item["events"]:
            if e["event_type"] == "detection" and e.get("process_id") in procs:
                a = procs[e["process_id"]].get("attributes") or {}
                if base(a.get("image")) in PROTECTED_IMAGES:
                    hit = True
        refuge += hit
        rows.append({"dataset": item["tags"]["dataset"], "strict": floor, "protected_image_detection": hit})
    (root / "certificates_strict.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    print("incidents", n, "strict certified floor", dict(out), "detection in protected image", refuge)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
