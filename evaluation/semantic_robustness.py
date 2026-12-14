"""Semantic evasion-robustness of Sigma rules to rewriting by an A-user.

    python evaluation/semantic_robustness.py --rules data/sigma/rules/windows \
        --input <OTRF archive dir> --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl \
        --out results/tdsc/semantic

A Sigma condition is a Boolean formula over atoms, each a predicate on one field (or a
keyword over all fields). An A-user rewrites the L2 and L3 fields of its own events, so
we treat every atom on such a field, and every keyword atom, as a free Boolean variable
the attacker sets; atoms on L1-raw fields keep their observed value. This gives the
attacker at least its real power (real atoms on one field are correlated, and some
strings are constrained by function), so whatever we classify as robust is robust.

Rule level: a rule is evasion-robust to rewriting iff, for every assignment of its
L1-raw atoms under which some attacker assignment satisfies the condition, every
attacker assignment does. Decided by enumeration when the rule has at most 18 atoms;
larger rules are robust only if they read no attacker-controlled field (the syntactic test).

Match level: a detection on a given event is evasion-robust iff the condition, with
L1-raw atoms fixed to that event's values, is valid over the attacker atoms. This is the
per-incident refinement Theorem 1(iii) needs, and it can certify detections of rules that
are not robust in general (for example a disjunction whose L1-raw branch matched).
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR, ConditionValueExpression  # noqa: E402
from sigma_eval import BASE_MAP, SEC4688, load_rules, level_of, records_of  # noqa: E402

MAX_ATOMS = 18


def atoms_of(node: Any, out: list) -> list:
    if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
        for a in node.args:
            atoms_of(a, out)
    else:
        out.append(node)
    return out


# Signer-bound refinement (review item E11): with SIGNER_BOUND=1, PE version-resource fields count
# as L1-raw, which holds only for binaries with a trusted Authenticode signature (the signature
# covers the version resource, so renaming the file does not change them).
PE_METADATA = {"originalfilename", "description", "product", "company", "fileversion"}


def attacker_atom(node: Any) -> bool:
    if isinstance(node, ConditionValueExpression):
        return True
    if os.environ.get("SIGNER_BOUND") == "1" and str(node.field or "").lower() in PE_METADATA:
        return False
    return level_of(node.field) >= 2


def evaluate(node: Any, val: dict[int, bool]) -> bool:
    if isinstance(node, ConditionAND):
        return all(evaluate(a, val) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(evaluate(a, val) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], val)
    return val[id(node)]


def valid_over(tree: Any, fixed: dict[int, bool], free: list[int]) -> bool | None:
    """True if the condition holds for every assignment of `free`. Enumerates up to MAX_ATOMS
    free atoms and decides larger cases with z3 when it is installed (None otherwise)."""
    if len(free) > MAX_ATOMS:
        try:
            import z3
        except ImportError:
            return None
        def enc(node):
            if isinstance(node, ConditionAND):
                return z3.And(*[enc(a) for a in node.args]) if node.args else z3.BoolVal(True)
            if isinstance(node, ConditionOR):
                return z3.Or(*[enc(a) for a in node.args]) if node.args else z3.BoolVal(False)
            if isinstance(node, ConditionNOT):
                return z3.Not(enc(node.args[0]))
            return z3.BoolVal(fixed[id(node)]) if id(node) in fixed else z3.Bool(f"a{id(node)}")
        solver = z3.Solver()
        solver.add(z3.Not(enc(tree)))
        return solver.check() == z3.unsat
    for bits in itertools.product((False, True), repeat=len(free)):
        if not evaluate(tree, {**fixed, **dict(zip(free, bits))}):
            return False
    return True


def rule_robust(rule) -> bool:
    atoms = atoms_of(rule.tree, [])
    ids = list(dict.fromkeys(id(a) for a in atoms))
    adv = [i for i in ids if attacker_atom(next(a for a in atoms if id(a) == i))]
    raw = [i for i in ids if i not in adv]
    if not adv:
        return True
    if len(ids) > MAX_ATOMS:
        return False
    for bits in itertools.product((False, True), repeat=len(raw)):
        fixed = dict(zip(raw, bits))
        sat = any(evaluate(rule.tree, {**fixed, **dict(zip(adv, b))})
                  for b in itertools.product((False, True), repeat=len(adv)))
        if sat and not valid_over(rule.tree, fixed, adv):
            return False
    return True


def match_robust(rule, rec: dict, mapping: dict) -> bool | None:
    atoms = atoms_of(rule.tree, [])
    fixed, free = {}, []
    for a in atoms:
        if id(a) in fixed or id(a) in free:
            continue
        if attacker_atom(a):
            free.append(id(a))
        else:
            fixed[id(a)] = rule._eval(a, rec, mapping)
    return valid_over(rule.tree, fixed, free)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--scenarios", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rules, _ = load_rules(args.rules)
    by_id = {r.id: r for r in rules}
    with (args.out / "rules.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["rule", "level", "max_level", "atoms", "syntactic_robust", "semantic_robust"])
        for r in rules:
            n = len(set(id(a) for a in atoms_of(r.tree, [])))
            w.writerow([r.id, r.level, r.max_level, n, int(r.max_level == 1), int(rule_robust(r))])
    # match level: re-run the rules that fired on each recording and decide each match
    scenarios = [json.loads(l) for l in args.scenarios.open()]
    archives = {a.name.split(".")[0]: a for a in args.input.rglob("*")
                if a.suffix == ".zip" or a.name.endswith((".tar.gz", ".tgz"))}
    from replay import _timestamp
    with tempfile.TemporaryDirectory() as tmp, (args.out / "matches.jsonl").open("w") as out:
        for sc in scenarios:
            name = sc["tags"]["dataset"]
            fired = {(e.get("attributes") or {}).get("rule") for e in sc["events"]
                     if e["event_type"] == "detection" and (e.get("attributes") or {}).get("detector") == "sigma"}
            fired_rules = [by_id[i] for i in fired if i in by_id]
            for rec in records_of(archives[name], Path(tmp)):
                channel = str(rec.get("Channel") or "").lower()
                try:
                    event_id = int(rec.get("EventID") or rec.get("EventId") or 0)
                except (TypeError, ValueError):
                    continue
                mapping = SEC4688 if (channel == "security" and event_id == 4688) else BASE_MAP
                for rule in fired_rules:
                    if rule.applies(channel, event_id) and rule.match(rec, mapping):
                        guid = rec.get("ProcessGuid") or rec.get("SourceProcessGUID") or rec.get("SourceProcessGuid")
                        out.write(json.dumps({"dataset": name, "rule": rule.id, "occurred_at": _timestamp(rec),
                                              "process_guid": str(guid) if guid else None,
                                              "robust": match_robust(rule, rec, mapping)}) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
