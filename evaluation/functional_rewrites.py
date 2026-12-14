"""Calibrating A-user rewriting with known-functional transformations (pre-submission review, P1).

The free-atom model lets an A-user set every attacker-written atom freely, which ignores that the
attack must keep working. Here the attacker may only apply rewrites that preserve the program's
behaviour, drawn from published command-line obfuscation work (Uetz et al., AMIDES; Bohannon's
Invoke-Obfuscation and Invoke-DOSfuscation):

  rename    copy the executed binary to a new name under the user's profile; Image, the first token
            of CommandLine, and the ParentImage/ParentCommandLine of its children change;
            OriginalFileName and the signature do not
  slash     swap '-' and '/' option prefixes for powershell.exe and certutil.exe, which accept both
  psabbrev  shorten PowerShell parameter names to other unique prefixes (-EncodedCommand -> -ec)
  caret     insert carets into the command after 'cmd /c', which cmd.exe strips before running it
  quote     quote the executable path and add extra spaces between arguments

For every Sigma detection on an OTRF event an A-user influences, we apply every subset of the
applicable rewrites and record whether some subset stops the rule matching. A detection that no
subset evades survives. Evasion measured this way is a lower bound on what a real A-user achieves
(other functional rewrites exist); the free-atom model is an upper bound.

    python evaluation/functional_rewrites.py --rules data/sigma/rules/windows \
        --input data/otrf/datasets/atomic/windows --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl \
        --out results/tdsc/functional_rewrites
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))

from sigma_eval import BASE_MAP, SEC4688, load_rules, records_of  # noqa: E402

NEW_NAME = "C:\\Users\\Public\\Libraries\\svcupd.exe"
PS_ABBREV = [(re.compile(r"(?i)(?<=\s)[-/]e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?(?=\s)"), "-eC"),
             (re.compile(r"(?i)(?<=\s)[-/]nop(?:rofile)?(?=\s)"), "-NoPr"),
             (re.compile(r"(?i)(?<=\s)[-/]w(?:indowstyle)?(?=\s)"), "-WindowS"),
             (re.compile(r"(?i)(?<=\s)[-/]exec(?:utionpolicy)?(?=\s)"), "-ExecutionP"),
             (re.compile(r"(?i)(?<=\s)[-/]noni(?:nteractive)?(?=\s)"), "-NonI")]


def base(path: str) -> str:
    return re.split(r"[\\/]", str(path or ""))[-1].lower()


def first_token_replace(cmd: str, new: str) -> str:
    cmd = str(cmd or "")
    m = re.match(r'\s*("([^"]*)"|(\S+))', cmd)
    return (f'"{new}"' + cmd[m.end():]) if m else cmd


def t_rename(rec: dict) -> dict | None:
    out = dict(rec)
    changed = False
    for img, cmd in (("Image", "CommandLine"), ("NewProcessName", "CommandLine")):
        if rec.get(img) and base(rec[img]) not in ("cmd.exe",):
            out[img] = NEW_NAME
            if rec.get(cmd):
                out[cmd] = first_token_replace(rec[cmd], NEW_NAME)
            changed = True
            break
    for img, cmd in (("ParentImage", "ParentCommandLine"), ("ParentProcessName", None)):
        if rec.get(img) and base(rec[img]) not in ("cmd.exe", "explorer.exe", "services.exe", "svchost.exe",
                                                   "wmiprvse.exe", "winlogon.exe", "userinit.exe"):
            out[img] = NEW_NAME
            if cmd and rec.get(cmd):
                out[cmd] = first_token_replace(rec[cmd], NEW_NAME)
            changed = True
    if rec.get("SourceImage"):
        out["SourceImage"] = NEW_NAME
        changed = True
    return out if changed else None


def t_slash(rec: dict) -> dict | None:
    img = base(rec.get("Image") or rec.get("NewProcessName"))
    if img not in ("powershell.exe", "pwsh.exe", "certutil.exe") or not rec.get("CommandLine"):
        return None
    cmd = rec["CommandLine"]
    new = re.sub(r"(?<=\s)([-/])(?=[A-Za-z])", lambda m: "/" if m.group(1) == "-" else "-", cmd)
    return {**rec, "CommandLine": new} if new != cmd else None


def t_psabbrev(rec: dict) -> dict | None:
    img = base(rec.get("Image") or rec.get("NewProcessName"))
    if img not in ("powershell.exe", "pwsh.exe") or not rec.get("CommandLine"):
        return None
    cmd = " " + rec["CommandLine"] + " "
    new = cmd
    for pat, rep in PS_ABBREV:
        new = pat.sub(rep, new)
    return {**rec, "CommandLine": new.strip()} if new != cmd else None


def t_caret(rec: dict) -> dict | None:
    img = base(rec.get("Image") or rec.get("NewProcessName"))
    cmd = rec.get("CommandLine")
    if img != "cmd.exe" or not cmd:
        return None
    m = re.search(r"(?i)\s/[ck]\s+", cmd)
    if not m:
        return None
    head, tail = cmd[:m.end()], cmd[m.end():]
    # caret before every alphanumeric outside double quotes; cmd.exe removes them
    out, inq = [], False
    for ch in tail:
        if ch == '"':
            inq = not inq
        out.append(("^" + ch) if (ch.isalnum() and not inq) else ch)
    return {**rec, "CommandLine": head + "".join(out)}


def t_quote(rec: dict) -> dict | None:
    cmd = rec.get("CommandLine")
    if not cmd:
        return None
    m = re.match(r'\s*(\S+)(.*)$', cmd, re.S)
    if not m or m.group(1).startswith('"'):
        new = re.sub(r" (?=\S)", "  ", cmd)
    else:
        new = f'"{m.group(1)}"' + re.sub(r" (?=\S)", "  ", m.group(2))
    return {**rec, "CommandLine": new} if new != cmd else None


TRANSFORMS = {"rename": t_rename, "slash": t_slash, "psabbrev": t_psabbrev, "caret": t_caret, "quote": t_quote}


def variants(rec: dict):
    names = [n for n, f in TRANSFORMS.items() if f(rec) is not None]
    for k in range(1, len(names) + 1):
        for subset in itertools.combinations(names, k):
            cur = rec
            for n in subset:
                nxt = TRANSFORMS[n](cur)
                cur = nxt if nxt is not None else cur
            yield subset, cur


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--scenarios", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rules, _ = load_rules(args.rules)
    by_id = {r.id: r for r in rules}
    scenarios = [json.loads(l) for l in args.scenarios.open()]
    archives = {a.name.split(".")[0]: a for a in args.input.rglob("*")
                if a.suffix == ".zip" or a.name.endswith((".tar.gz", ".tgz"))}
    evaded_by = Counter()
    rows = []
    with tempfile.TemporaryDirectory() as tmp, (args.out / "matches.jsonl").open("w") as out:
        for sc in scenarios:
            name = sc["tags"]["dataset"]
            fired = {(e.get("attributes") or {}).get("rule") for e in sc["events"]
                     if e["event_type"] == "detection" and (e.get("attributes") or {}).get("detector") == "sigma"}
            fired_rules = [by_id[i] for i in fired if i in by_id]
            per_rule: dict[str, list[bool]] = {}
            for rec in records_of(archives[name], Path(tmp)):
                channel = str(rec.get("Channel") or "").lower()
                try:
                    event_id = int(rec.get("EventID") or rec.get("EventId") or 0)
                except (TypeError, ValueError):
                    continue
                mapping = SEC4688 if (channel == "security" and event_id == 4688) else BASE_MAP
                for rule in fired_rules:
                    if not (rule.applies(channel, event_id) and rule.match(rec, mapping)):
                        continue
                    evading = None
                    for subset, var in variants(rec):
                        if not rule.match(var, mapping):
                            evading = subset
                            break
                    if evading:
                        evaded_by["+".join(evading)] += 1
                    per_rule.setdefault(rule.id, []).append(evading is None)
                    guid = rec.get("ProcessGuid") or rec.get("SourceProcessGUID") or rec.get("SourceProcessGuid")
                    out.write(json.dumps({"dataset": name, "rule": rule.id, "process_guid": str(guid) if guid else None,
                                          "evaded_by": "+".join(evading) if evading else None}) + "\n")
            rows.append({"dataset": name,
                         "rules_fired": len(per_rule),
                         "rules_surviving": sorted(r for r, v in per_rule.items() if any(v))})
            print(name, len(per_rule), len(rows[-1]["rules_surviving"]), file=sys.stderr, flush=True)
    (args.out / "recordings.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (args.out / "evaded_by.json").write_text(json.dumps(evaded_by.most_common(), indent=1))
    print(json.dumps(evaded_by.most_common(10)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
