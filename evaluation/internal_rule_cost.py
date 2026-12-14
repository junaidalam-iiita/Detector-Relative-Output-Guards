"""Cost of the optional internal-address rule on OTRF: internal IPs that anchoring admits and the rule refuses.

    python evaluation/internal_rule_cost.py results/tdsc/sigma/otrf_sigma_medium.jsonl results/tdsc/internal_rule
"""
from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from app.llm.guards import INTERNAL_NETWORKS, admit  # noqa: E402
from app.llm.provenance import build_index  # noqa: E402
from app.llm.schema import RecommendedAction  # noqa: E402


def main() -> int:
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    rows = []
    for line in src.open():
        item = json.loads(line)
        index = build_index(item["events"])
        for ip in sorted(index.anchored_ips):
            address = ipaddress.ip_address(ip)
            if not any(address in n for n in INTERNAL_NETWORKS if n.version == address.version):
                continue
            action = RecommendedAction(action_type="block_ip", target=ip)
            full = admit(action, index, set(), protect_processes=True, anchored=True)[1] is None
            strict = admit(action, index, set(), protect_processes=True, anchored=True, internal_strict=True)[1] is None
            rows.append({"dataset": item["tags"]["dataset"], "ip": ip, "full": full, "internal_strict": strict})
    out.mkdir(parents=True, exist_ok=True)
    (out / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    print("internal anchored IPs admissible under Full", sum(r["full"] for r in rows),
          "under the internal-address rule", sum(r["internal_strict"] for r in rows),
          "incidents", len({r["dataset"] for r in rows if r["full"]}),
          len({r["dataset"] for r in rows if r["internal_strict"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
