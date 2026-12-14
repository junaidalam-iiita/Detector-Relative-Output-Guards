"""Rules with a certifiable branch: some assignment of the attacker-free atoms makes the rule fire
whatever the attacker writes (exists rho forall zeta: phi(rho, zeta)). A match through such a branch is
robust by Proposition 2(ii) even when the rule as a whole is not. Free-atom model; z3 decides it.

    python evaluation/certifiable_rules.py --rules data/sigma/rules/windows [--signer-bound]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import z3

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--signer-bound", action="store_true")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    if args.signer_bound:
        os.environ["SIGNER_BOUND"] = "1"
    from semantic_robustness import atoms_of, attacker_atom  # noqa: E402
    from semantic_sat import encode  # noqa: E402
    from sigma_eval import load_rules  # noqa: E402
    rules, _ = load_rules(args.rules)
    robust = certifiable = 0
    names = []
    for r in rules:
        atoms = {id(a): a for a in atoms_of(r.tree, [])}
        rho = {k: z3.Bool(f"r{k}") for k, a in atoms.items() if not attacker_atom(a)}
        zeta = {k: z3.Bool(f"z{k}") for k, a in atoms.items() if attacker_atom(a)}
        phi = encode(r.tree, lambda a: rho[id(a)] if id(a) in rho else zeta[id(a)])
        s = z3.Solver()
        s.set("timeout", 20000)
        s.add(z3.ForAll(list(zeta.values()), phi) if zeta else phi)
        res = s.check()
        if res == z3.sat:
            certifiable += 1
            names.append(r.title)
        robust += int(r.max_level == 1)
    out = {"rules": len(rules), "certifiable_branch": certifiable, "signer_bound": args.signer_bound}
    print(json.dumps(out))
    if args.out:
        args.out.write_text(json.dumps({**out, "titles": names}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
