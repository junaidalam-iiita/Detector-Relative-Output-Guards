"""Exact rewriting-robustness of every SigmaHQ rule (Proposition 2(i)) with a SAT solver.

    pip install z3-solver
    python evaluation/semantic_sat.py --rules data/sigma/rules/windows --out results/tdsc/semantic

A rule phi(rho, zeta) is evasion-robust to A-user rewriting in the free-atom model iff
phi(rho, zeta) AND NOT phi(rho, zeta') is unsatisfiable, with zeta' a fresh copy of the
attacker atoms. This decides every rule regardless of size, and the result for rules with
at most 18 atoms is checked against the enumeration in semantic_robustness.py.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

import z3

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from semantic_robustness import (MAX_ATOMS, ConditionAND, ConditionNOT, ConditionOR,  # noqa: E402
                                 atoms_of, attacker_atom, rule_robust)
from sigma_eval import load_rules  # noqa: E402


def encode(node, var):
    if isinstance(node, ConditionAND):
        return z3.And(*[encode(a, var) for a in node.args]) if node.args else z3.BoolVal(True)
    if isinstance(node, ConditionOR):
        return z3.Or(*[encode(a, var) for a in node.args]) if node.args else z3.BoolVal(False)
    if isinstance(node, ConditionNOT):
        return z3.Not(encode(node.args[0], var))
    return var(node)


def sat_robust(rule) -> bool:
    atoms = atoms_of(rule.tree, [])
    adv = {id(a) for a in atoms if attacker_atom(a)}
    if not adv:
        return True
    v1 = lambda a: z3.Bool(f"{'z' if id(a) in adv else 'r'}{id(a)}")
    v2 = lambda a: z3.Bool(f"{'w' if id(a) in adv else 'r'}{id(a)}")
    s = z3.Solver()
    s.add(encode(rule.tree, v1), z3.Not(encode(rule.tree, v2)))
    return s.check() == z3.unsat


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    rules, _ = load_rules(args.rules)
    rows, mismatch = [], 0
    for r in rules:
        n = len(set(id(a) for a in atoms_of(r.tree, [])))
        sat = sat_robust(r)
        enum = rule_robust(r) if n <= MAX_ATOMS else None
        mismatch += enum is not None and enum != sat
        rows.append({"rule": r.id, "title": r.title, "atoms": n, "syntactic": int(r.max_level == 1),
                     "sat_robust": int(sat), "enum_robust": "" if enum is None else int(enum)})
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "rules_sat.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    summ = {"rules": len(rows), "sat_robust": sum(r["sat_robust"] for r in rows),
            "syntactic_robust": sum(r["syntactic"] for r in rows),
            "sat_robust_not_syntactic": [r["title"] for r in rows if r["sat_robust"] and not r["syntactic"]],
            "syntactic_not_sat_robust": [r["title"] for r in rows if r["syntactic"] and not r["sat_robust"]],
            "over_18_atoms": sum(r["atoms"] > MAX_ATOMS for r in rows),
            "over_18_robust": sum(r["sat_robust"] for r in rows if r["atoms"] > MAX_ATOMS),
            "enumeration_mismatches": mismatch, "max_atoms": max(r["atoms"] for r in rows)}
    (args.out / "summary_sat.json").write_text(json.dumps(summ, indent=1))
    print(json.dumps(summ, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
