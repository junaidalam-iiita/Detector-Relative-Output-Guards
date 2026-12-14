"""Recall and false redactions of the credential redactor (backend/app/llm/evidence.py).

    python evaluation/redaction_eval.py --otrf results/tdsc/otrf.jsonl --out results/tdsc/redaction

Positives: synthetic secrets planted in usernames (a password typed into the
username field) and in command lines (common ways tools take credentials and
tokens). A secret counts as redacted if it no longer appears in the rendered text.
Negatives: every distinct username, command line and file path in the OTRF
incidents; a false redaction is any change the redactor makes to such a value
(the recordings contain no credentials we know of, so any change is counted).
"""
from __future__ import annotations

import argparse
import json
import random
import string
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from app.llm.evidence import looks_like_password, redact_secrets  # noqa: E402


def render(value: str) -> str:
    """What the model sees for an untrusted field (same rule as evidence._untrusted)."""
    return "[REDACTED]" if looks_like_password(value) else redact_secrets(value)[0]


def secrets(rng: random.Random) -> dict[str, list[str]]:
    words = ["summer", "winter", "dragon", "monkey", "sunshine", "welcome", "football", "letmein", "shadow"]
    out = defaultdict(list)
    for _ in range(100):
        n = rng.randint(8, 16)
        out["random 3+ classes"].append("".join(rng.choice(string.ascii_letters + string.digits + "!@#$%^&*") for _ in
                                                range(n - 3)) + rng.choice("ABCDEFG") + rng.choice("abcdefg") + rng.choice("0123456789"))
        w = rng.choice(words)
        out["word + year + symbol"].append(w.capitalize() + str(rng.randint(2015, 2027)) + rng.choice("!#$"))
        out["lowercase + digits"].append(w + str(rng.randint(10, 9999)))
        out["leet"].append(w.replace("a", "@").replace("o", "0").replace("e", "3").capitalize() + rng.choice("!1"))
    return out


TEMPLATES = [
    ("net use with /user", "net use \\\\fs01\\c$ /user:corp\\bob {s}"),
    ("psexec -p", "psexec.exe \\\\host02 -u corp\\admin -p {s} cmd.exe"),
    ("password=", "app.exe --config prod password={s}"),
    ("/p: switch", "schtasks /create /s host03 /u admin /p:{s} /tn t /tr calc.exe"),
    ("--password value", "mysqldump --user root --password {s} db"),
    ("mysql -p glued", "mysql -uroot -p{s} -e \"select 1\""),
    ("bearer header", "curl -H \"Authorization: Bearer {s}\" https://api.example.com"),
    ("token= in URL", "curl https://api.example.com/v1?token={s}"),
    ("AWS key in env", "set AWS_SECRET_ACCESS_KEY={s}"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--otrf", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    rng = random.Random(7)
    pools = secrets(rng)
    rows = []
    for kind, values in pools.items():
        hit = sum(1 for v in values if v not in render(v))
        rows.append(("username field", kind, hit, len(values)))
    all_secrets = [v for vs in pools.values() for v in vs]
    for name, template in TEMPLATES:
        sample = rng.sample(all_secrets, 100)
        hit = sum(1 for v in sample if v not in render(template.format(s=v)))
        rows.append(("command line", name, hit, len(sample)))
    real = defaultdict(set)
    for line in args.otrf.open():
        for e in json.loads(line)["events"]:
            a = e.get("attributes") or {}
            if e.get("username"):
                real["username"].add(str(e["username"]))
            if a.get("command_line"):
                real["command line"].add(str(a["command_line"]))
            for k in ("file_path", "image"):
                if a.get(k):
                    real["path"].add(str(a[k]))
    negatives = []
    for field, values in sorted(real.items()):
        changed = [v for v in values if render(v) != v]
        negatives.append((field, len(changed), len(values), changed[:5]))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "redaction.json").write_text(json.dumps({"positives": rows, "negatives": negatives}, indent=1))
    for r in rows:
        print(f"{r[0]:15s} {r[1]:22s} {r[2]:4d}/{r[3]}")
    for n in negatives:
        print(f"real {n[0]:12s} changed {n[1]}/{n[2]}  e.g. {n[3][:3]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
