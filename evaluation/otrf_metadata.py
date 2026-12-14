"""Extract, for each OTRF Windows host recording, the ATT&CK techniques and the permissions the
dataset authors list (attack_mappings, simulation.permissions_required).

    python evaluation/otrf_metadata.py <Security-Datasets>/datasets/atomic/_metadata evaluation/data/otrf_metadata.csv
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

import yaml


def main() -> int:
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    rows = []
    for p in sorted(src.glob("SDWIN-*.yaml")):
        m = yaml.safe_load(p.read_text())
        techs = sorted({(a.get("technique") or "").upper() + (("." + str(a["sub-technique"]).zfill(3))
                        if a.get("sub-technique") else "") for a in (m.get("attack_mappings") or [])
                        if a.get("technique")})
        perms = (m.get("simulation") or {}).get("permissions_required") or []
        for f in m.get("files") or []:
            if f.get("type") == "Host":
                name = f["link"].rsplit("/", 1)[-1]
                for ext in (".zip", ".tar.gz", ".json"):
                    name = name.removesuffix(ext)
                rows.append({"dataset": name, "metadata_id": m.get("id"), "techniques": ";".join(techs),
                             "permissions_required": ";".join(str(x) for x in perms)})
    with Path(out).open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(len(rows), "host recordings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
