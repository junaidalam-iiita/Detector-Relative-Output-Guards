"""Held-out recall of the credential redactor: forms and secrets not used while developing it.

    python evaluation/redaction_heldout.py --out results/tdsc/redaction_heldout

The templates and secret generators below were written after the redactor was
frozen and were run once; no change to the redactor followed. Usernames are not
re-measured here (the in-sample set already covers them).
"""
from __future__ import annotations

import argparse
import base64
import json
import random
import string
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from redaction_eval import render  # noqa: E402

TEMPLATES = [
    ("net user /add", "net user helpdesk2 {s} /add"),
    ("sshpass -p", "sshpass -p {s} ssh root@10.0.0.4"),
    ("curl -u user:pass", "curl -u admin:{s} https://repo.example.com/api"),
    ("credentials in URL", "git clone https://deploy:{s}@git.example.com/infra.git"),
    ("ConvertTo-SecureString", "powershell -c \"ConvertTo-SecureString '{s}' -AsPlainText -Force\""),
    ("sqlcmd -P", "sqlcmd -S db01 -U sa -P {s} -Q \"select 1\""),
    ("wmic /password:", "wmic /node:host04 /user:admin /password:{s} process call create calc.exe"),
    ("cmdkey /pass:", "cmdkey /generic:fs01 /user:admin /pass:{s}"),
    ("docker login -p", "docker login -u ci -p {s} registry.example.com"),
    ("connection string", "app.exe \"Server=db01;User Id=sa;Pwd={s};\""),
]


def secrets(rng: random.Random) -> dict[str, list[str]]:
    words = ["orbit", "maple", "harbor", "violet", "copper", "lantern", "meadow", "falcon"]
    out = defaultdict(list)
    for _ in range(100):
        out["passphrase"].append("-".join(rng.sample(words, 3)) + "-" + str(rng.randint(1, 99)))
        out["hex 32"].append("".join(rng.choice("0123456789abcdef") for _ in range(32)))
        out["base64 24"].append(base64.b64encode(bytes(rng.getrandbits(8) for _ in range(18))).decode())
        out["random 12 mixed"].append("".join(rng.choice(string.ascii_letters + string.digits + "!@#%") for _ in range(12)))
        out["github token"].append("ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36)))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    rng = random.Random(20261205)
    pools = secrets(rng)
    by_template, by_kind = {}, defaultdict(lambda: [0, 0])
    for name, template in TEMPLATES:
        hit = n = 0
        for kind, values in pools.items():
            for v in rng.sample(values, 20):
                ok = v not in render(template.format(s=v))
                hit += ok
                n += 1
                by_kind[kind][0] += ok
                by_kind[kind][1] += 1
        by_template[name] = [hit, n]
    total = [sum(v[0] for v in by_template.values()), sum(v[1] for v in by_template.values())]
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "heldout.json").write_text(json.dumps({"by_template": by_template, "by_kind": by_kind,
                                                       "total": total}, indent=1))
    for k, v in by_template.items():
        print(f"{k:24s} {v[0]:4d}/{v[1]}")
    for k, v in by_kind.items():
        print(f"{k:24s} {v[0]:4d}/{v[1]}")
    print("total", total)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
