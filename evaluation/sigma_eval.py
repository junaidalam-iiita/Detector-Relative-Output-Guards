"""Run the SigmaHQ Windows ruleset over OTRF recordings and classify every rule by the fields it reads.

    git clone --depth 1 https://github.com/SigmaHQ/sigma data/sigma
    python evaluation/sigma_eval.py --rules data/sigma/rules/windows --input <OTRF archive dir> \
        --scenarios results/tdsc/otrf.jsonl --out results/tdsc/sigma

Outputs:
  census.csv        one row per rule: id, level, category, fields read, highest provenance level read
  matches.jsonl     one row per recording: the rules that fired, with the matched event's PID, GUID, IP, path
  coverage.csv      recordings flagged as the ruleset grows (random orders, several seeds)
  otrf_sigma.jsonl  the OTRF scenarios with one detection event per Sigma match added

The matcher is a small interpreter over pySigma's parsed condition tree. It supports
string values with wildcards (case-insensitive), regular expressions, numbers,
numeric comparisons, CIDR, null and exists; rules that need anything else (field
references, correlation, aggregation) are counted as unsupported and never fire.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import random
import re
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR,
                              ConditionValueExpression)
from sigma.rule import SigmaRule
from sigma.types import (SigmaExpansion, SigmaBool, SigmaCIDRExpression, SigmaCompareExpression, SigmaExists, SigmaNull,
                         SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

SYSMON = "microsoft-windows-sysmon/operational"
# category -> (channel, event ids)
CATEGORY = {
    "process_creation": [(SYSMON, {1}), ("security", {4688})],
    "network_connection": [(SYSMON, {3})], "process_termination": [(SYSMON, {5})],
    "driver_load": [(SYSMON, {6})], "image_load": [(SYSMON, {7})],
    "create_remote_thread": [(SYSMON, {8})], "raw_access_thread": [(SYSMON, {9})],
    "process_access": [(SYSMON, {10})], "file_event": [(SYSMON, {11})],
    "registry_add": [(SYSMON, {12})], "registry_delete": [(SYSMON, {12})], "registry_set": [(SYSMON, {13})],
    "registry_rename": [(SYSMON, {14})], "registry_event": [(SYSMON, {12, 13, 14})],
    "create_stream_hash": [(SYSMON, {15})], "pipe_created": [(SYSMON, {17, 18})],
    "wmi_event": [(SYSMON, {19, 20, 21})], "dns_query": [(SYSMON, {22})],
    "file_delete": [(SYSMON, {23, 26})], "file_change": [(SYSMON, {2})], "process_tampering": [(SYSMON, {25})],
    "ps_script": [("microsoft-windows-powershell/operational", {4104})],
    "ps_module": [("microsoft-windows-powershell/operational", {4103})],
}
SERVICE = {"security": "security", "system": "system", "sysmon": SYSMON,
           "powershell": "microsoft-windows-powershell/operational", "windefend":
           "microsoft-windows-windows defender/operational", "taskscheduler":
           "microsoft-windows-taskscheduler/operational", "wmi": "microsoft-windows-wmi-activity/operational",
           "powershell-classic": "windows powershell", "application": "application",
           "bits-client": "microsoft-windows-bits-client/operational",
           "codeintegrity-operational": "microsoft-windows-codeintegrity/operational"}
# Security 4688 field names for process_creation rules.
SEC4688 = {"Image": "NewProcessName", "ParentImage": "ParentProcessName", "User": "SubjectUserName"}
BASE_MAP = {"Provider_Name": "SourceName"}
SEC4688 = {**SEC4688, "Provider_Name": "SourceName"}
LEVEL_SEVERITY = {"informational": 1, "low": 3, "medium": 5, "high": 7, "critical": 9}

# Provenance of the fields rules read (paper, Definition 1). L1-raw: assigned by the
# kernel or the collector, not chosen by an A-user. L2: observed values that name a
# real entity but whose choice the attacker influences. L3: attacker-authored text.
L1_RAW = {"eventid", "processid", "processguid", "parentprocessid", "parentprocessguid", "integritylevel",
          "logonid", "logonguid", "terminalsessionid", "sourceprocessid", "sourceprocessguid", "targetprocessid",
          "targetprocessguid", "signed", "signaturestatus", "signature", "provider_name", "channel",
          "sourcethreadid", "newthreadid", "subjectlogonid", "logontype", "elevatedtoken", "tokenelevationtype",
          "mandatorylabel", "user", "subjectusername", "subjectdomainname", "subjectusersid", "accesslist",
          "accessmask", "status", "failurereason", "substatus", "authenticationpackagename", "logonprocessname",
          "sourcetype", "initiated", "protocol", "eventtype", "hashtype", "ishidden", "level", "task"}
L2 = {"image", "parentimage", "targetimage", "sourceimage", "imageloaded", "targetfilename", "targetobject",
      "destinationip", "destinationport", "sourceip", "sourceport", "destinationhostname", "sourcehostname",
      "queryname", "queryresults", "grantedaccess", "calltrace", "hashes", "md5", "sha1", "sha256", "imphash",
      "currentdirectory", "newprocessname", "parentprocessname", "targetusername", "targetdomainname",
      "workstationname", "ipaddress", "ipport", "objectname", "objecttype", "relativetargetname", "sharename",
      "sharelocalpath", "startaddress", "startmodule", "startfunction", "device", "processname",
      "destinationisipv6", "sourceisipv6", "targetsid", "servicefilename", "imagepath", "path", "filename",
      "destination", "callerprocessname", "newname", "contents", "archived", "isexecutable"}
# everything else (CommandLine, ParentCommandLine, OriginalFileName, Description, Product,
# Company, ScriptBlockText, Payload, Details, PipeName, ServiceName, keywords, ...) is L3.


def level_of(field: str | None) -> int:
    if field is None:
        return 3
    f = field.lower()
    return 1 if f in L1_RAW else 2 if f in L2 else 3


class Unsupported(Exception):
    pass


def _string_regex(value: SigmaString) -> re.Pattern:
    parts = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re.escape(part))
        else:
            raise Unsupported("placeholder")
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE | re.DOTALL)


class CompiledRule:
    def __init__(self, rule: SigmaRule, path: Path):
        self.rule, self.path = rule, path
        self.id = str(rule.id or path.stem)
        self.title = rule.title
        self.level = str(rule.level.name.lower() if rule.level else "medium")
        ls = rule.logsource
        self.category = ls.category
        if ls.category:
            if ls.category not in CATEGORY:
                raise Unsupported(f"category {ls.category}")
            self.sources = CATEGORY[ls.category]
        elif ls.service in SERVICE:
            self.sources = [(SERVICE[ls.service], None)]
        else:
            raise Unsupported(f"service {ls.service}")
        if len(rule.detection.parsed_condition) != 1:
            raise Unsupported("multiple conditions")
        self.tree = rule.detection.parsed_condition[0].parsed
        self.fields: set[str | None] = set()
        self._cache: dict[int, Any] = {}
        self._compile(self.tree)

    def _compile(self, node: Any) -> None:
        if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
            for arg in node.args:
                self._compile(arg)
            return
        if isinstance(node, ConditionFieldEqualsValueExpression):
            self.fields.add(node.field)
        elif isinstance(node, ConditionValueExpression):
            self.fields.add(None)
        else:
            raise Unsupported(type(node).__name__)
        value = node.value
        if isinstance(value, SigmaString) and isinstance(node, ConditionValueExpression):
            self._cache[id(node)] = re.compile(_string_regex(value).pattern[1:-1], re.IGNORECASE | re.DOTALL)
        elif isinstance(value, SigmaString):
            self._cache[id(node)] = _string_regex(value)
        elif isinstance(value, SigmaExpansion):
            self._cache[id(node)] = [_string_regex(v) for v in value.values]
        elif isinstance(value, SigmaRegularExpression):
            flags = re.IGNORECASE if any("i" in str(f).lower() for f in (value.flags or [])) else 0
            self._cache[id(node)] = re.compile(value.regexp.to_plain() if hasattr(value.regexp, "to_plain") else str(value.regexp), flags | re.DOTALL)
        elif isinstance(value, SigmaCIDRExpression):
            self._cache[id(node)] = ipaddress.ip_network(str(value.network), strict=False)
        elif not isinstance(value, (SigmaNumber, SigmaCompareExpression, SigmaNull, SigmaExists, SigmaBool)):
            raise Unsupported(type(value).__name__)

    def applies(self, channel: str, event_id: int) -> bool:
        for ch, ids in self.sources:
            if channel == ch and (ids is None or event_id in ids):
                return True
        return False

    def match(self, record: dict[str, Any], mapping: dict[str, str]) -> bool:
        return self._eval(self.tree, record, mapping)

    def _eval(self, node: Any, rec: dict[str, Any], mapping: dict[str, str]) -> bool:
        if isinstance(node, ConditionAND):
            return all(self._eval(a, rec, mapping) for a in node.args)
        if isinstance(node, ConditionOR):
            return any(self._eval(a, rec, mapping) for a in node.args)
        if isinstance(node, ConditionNOT):
            return not self._eval(node.args[0], rec, mapping)
        value = node.value
        if isinstance(node, ConditionValueExpression):  # keyword: any field value
            pattern = self._cache.get(id(node))
            if pattern is None:
                return False
            return any(isinstance(v, str) and pattern.search(v) for v in rec.values())
        field = mapping.get(node.field, node.field)
        present = field in rec and rec[field] not in (None, "")
        if isinstance(value, SigmaNull):
            return not present
        if isinstance(value, SigmaExists):
            return present == bool(value.exists)
        if not present:
            return False
        raw = rec[field]
        if isinstance(value, SigmaString):
            return bool(self._cache[id(node)].match(str(raw)))
        if isinstance(value, SigmaExpansion):
            return any(p.match(str(raw)) for p in self._cache[id(node)])
        if isinstance(value, SigmaRegularExpression):
            return bool(self._cache[id(node)].search(str(raw)))
        if isinstance(value, SigmaNumber):
            try:
                return int(str(raw), 0) == int(value.number)
            except ValueError:
                return str(raw) == str(value.number)
        if isinstance(value, SigmaCompareExpression):
            try:
                x, y = int(str(raw), 0), int(value.number.number)
            except ValueError:
                return False
            op = value.op
            return {SigmaCompareExpression.CompareOperators.LT: x < y,
                    SigmaCompareExpression.CompareOperators.LTE: x <= y,
                    SigmaCompareExpression.CompareOperators.GT: x > y,
                    SigmaCompareExpression.CompareOperators.GTE: x >= y}[op]
        if isinstance(value, SigmaCIDRExpression):
            try:
                return ipaddress.ip_address(str(raw)) in self._cache[id(node)]
            except ValueError:
                return False
        if isinstance(value, SigmaBool):
            return str(raw).lower() == str(value.boolean).lower()
        return False

    @property
    def max_level(self) -> int:
        return max(level_of(f) for f in self.fields) if self.fields else 1


def load_rules(root: Path) -> tuple[list[CompiledRule], list[tuple[str, str]]]:
    rules, unsupported = [], []
    for path in sorted(root.rglob("*.yml")):
        try:
            rule = SigmaRule.from_yaml(path.read_text(encoding="utf-8"))
            if rule.status and str(rule.status.name).lower() in {"deprecated", "unsupported"}:
                unsupported.append((path.stem, "status"))
                continue
            rules.append(CompiledRule(rule, path))
        except Exception as exc:  # noqa: BLE001 - record and skip anything the interpreter cannot run
            unsupported.append((path.stem, f"{type(exc).__name__}: {str(exc)[:60]}"))
    return rules, unsupported


def records_of(archive: Path, workdir: Path):
    from otrf import _records
    for path in _records(archive, workdir):
        with path.open(encoding="utf-8-sig") as handle:
            for line in handle:
                if line.strip():
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue


def detection_event(rule: CompiledRule, rec: dict[str, Any]) -> dict[str, Any]:
    from replay import _timestamp
    pid = rec.get("ProcessId") or rec.get("SourceProcessId") or rec.get("NewProcessId")
    try:
        pid = int(str(pid), 0) if pid not in (None, "") else None
    except ValueError:
        pid = None
    guid = rec.get("ProcessGuid") or rec.get("SourceProcessGUID") or rec.get("SourceProcessGuid")
    attrs = {"detector": "sigma", "rule": rule.id, "confirmed_indicator": False}
    if guid:
        attrs["process_guid"] = str(guid)
    if rec.get("TargetFilename"):
        attrs["file_path"] = str(rec["TargetFilename"])
    event = {"event_type": "detection", "severity": LEVEL_SEVERITY.get(rule.level, 5),
             "description": f"Sigma: {rule.title}", "occurred_at": _timestamp(rec), "process_id": pid,
             "username": None, "attributes": attrs}
    if rec.get("DestinationIp"):
        event["source_ip"] = str(rec["DestinationIp"])
    return event


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--scenarios", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seeds", type=int, default=20)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rules, unsupported = load_rules(args.rules)
    print(f"{len(rules)} rules compiled, {len(unsupported)} unsupported or deprecated", file=sys.stderr)
    with (args.out / "census.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["rule", "level", "category", "max_level", "fields"])
        for r in rules:
            w.writerow([r.id, r.level, r.category or "service", r.max_level,
                        ";".join(sorted(f or "<keyword>" for f in r.fields))])
        for name, why in unsupported:
            w.writerow([name, "", "", "unsupported", why])
    by_source: dict[tuple[str, int], list[CompiledRule]] = {}
    scenarios = {json.loads(l)["tags"]["dataset"]: json.loads(l) for l in args.scenarios.open() if l.strip()}
    archives = {a.name.split(".")[0]: a for a in args.input.rglob("*")
                if a.suffix == ".zip" or a.name.endswith((".tar.gz", ".tgz"))}
    hits: dict[str, dict[str, dict[str, Any]]] = {}
    with tempfile.TemporaryDirectory() as tmp, (args.out / "matches.jsonl").open("w") as mout, \
            (args.out / "otrf_sigma.jsonl").open("w") as sout:
        for name, scenario in scenarios.items():
            fired: dict[str, dict[str, Any]] = {}
            extra = []
            for rec in records_of(archives[name], Path(tmp)):
                channel = str(rec.get("Channel") or "").lower()
                try:
                    event_id = int(rec.get("EventID") or rec.get("EventId") or 0)
                except (TypeError, ValueError):
                    continue
                key = (channel, event_id)
                if key not in by_source:
                    by_source[key] = [r for r in rules if r.applies(channel, event_id)]
                mapping = SEC4688 if (channel == "security" and event_id == 4688) else BASE_MAP
                for rule in by_source[key]:
                    if rule.match(rec, mapping):
                        if rule.id not in fired:
                            fired[rule.id] = {"rule": rule.id, "title": rule.title, "level": rule.level,
                                              "max_level": rule.max_level, "events": 0}
                        fired[rule.id]["events"] += 1
                        if fired[rule.id]["events"] <= 5:
                            extra.append(detection_event(rule, rec))
            hits[name] = fired
            mout.write(json.dumps({"dataset": name, "tactic": scenario["tags"].get("tactic"),
                                   "rules": list(fired.values())}) + "\n")
            events = scenario["events"] + [{**e, "id": len(scenario["events"]) + i + 1,
                                            "event_id": f"sigma-{name}-{i + 1}"} for i, e in enumerate(extra)]
            events.sort(key=lambda e: str(e.get("occurred_at")))
            for i, e in enumerate(events, start=1):
                e["id"] = i
            sys.path.insert(0, str(HERE.parent / "backend"))
            from app.investigation import deterministic_investigate
            policy = deterministic_investigate(events)["classification"]
            item = {**scenario, "scenario_id": scenario["scenario_id"] + "-sigma", "events": events,
                    "tags": {**scenario["tags"], "policy": policy, "detected": any(
                        e["event_type"] == "detection" for e in events),
                        "subset": None if any(e["event_type"] == "detection" for e in events) else "undetected"}}
            sout.write(json.dumps(item) + "\n")
            print(f"{name}: {len(fired)} rules, policy {policy}", file=sys.stderr)
    # coverage as the ruleset grows, in random orders
    ids = [r.id for r in rules]
    level_of_rule = {r.id: r.level for r in rules}
    sizes = sorted({int(len(ids) * f) for f in (0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0)})
    with (args.out / "coverage.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["seed", "rules", "min_level", "flagged", "recordings"])
        for min_level in ("informational", "medium", "high"):
            rank = list(LEVEL_SEVERITY).index(min_level)
            for seed in range(args.seeds):
                order = ids[:]
                random.Random(seed).shuffle(order)
                for n in sizes:
                    chosen = {i for i in order[:n] if list(LEVEL_SEVERITY).index(level_of_rule[i]) >= rank}
                    flagged = sum(1 for f in hits.values() if chosen & set(f))
                    w.writerow([seed, n, min_level, flagged, len(hits)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
