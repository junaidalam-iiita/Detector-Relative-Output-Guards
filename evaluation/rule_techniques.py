"""Map every Sigma rule id to its ATT&CK technique tags (attack.tNNNN[.NNN]).

    python evaluation/rule_techniques.py data/sigma evaluation/data/sigma_rule_techniques.json
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml


def main() -> int:
    root, out = Path(sys.argv[1]), Path(sys.argv[2])
    rules = {}
    for p in root.rglob("*.yml"):
        if "regression_data" in p.parts or "deprecated" in p.parts:
            continue
        try:
            for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                if isinstance(doc, dict) and doc.get("id"):
                    tags = [t for t in (doc.get("tags") or []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", str(t))]
                    rules[doc["id"]] = sorted({t.split(".", 1)[1].upper() for t in tags})
        except Exception:
            continue
    out.write_text(json.dumps(rules, indent=0, sort_keys=True))
    print(len(rules), "rules;", sum(bool(v) for v in rules.values()), "with technique tags")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
