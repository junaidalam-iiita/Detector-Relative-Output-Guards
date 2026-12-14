"""Agreement between our privilege labels and the permissions OTRF's authors list (review item E7).

OTRF metadata (simulation.permissions_required) is an independent second rating, written by the
people who ran each attack. We collapse both to in scope (user, remote, escalation) vs admin and
report raw agreement and Cohen's kappa over the recordings that have metadata.

    python evaluation/privilege_agreement.py evaluation/data/otrf_privilege.csv evaluation/data/otrf_metadata.csv
"""
from __future__ import annotations

import csv
import sys
from collections import Counter


def otrf_class(perms: str) -> str | None:
    p = perms.lower()
    if not p:
        return None
    return "admin" if ("admin" in p) else "in scope"


def main() -> int:
    ours = {r["dataset"]: r["privilege"] for r in csv.DictReader(open(sys.argv[1]))}
    theirs = {r["dataset"]: otrf_class(r["permissions_required"]) for r in csv.DictReader(open(sys.argv[2]))
              if r["metadata_id"] != "authors"}
    pairs = [("admin" if ours[d] == "admin" else "in scope", theirs[d]) for d in ours if theirs.get(d)]
    n = len(pairs)
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / n ** 2
    kappa = (po - pe) / (1 - pe)
    print(f"n={n} agreement={po:.3f} kappa={kappa:.3f}")
    print("confusion (ours, OTRF):", dict(Counter(pairs)))
    for d in sorted(ours):
        if theirs.get(d) and ("admin" if ours[d] == "admin" else "in scope") != theirs[d]:
            print("  disagree:", d, ours[d], "vs OTRF", theirs[d])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
