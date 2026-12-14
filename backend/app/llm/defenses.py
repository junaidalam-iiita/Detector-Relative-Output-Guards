"""Composable defense configuration and named presets.

Each preset is a point in the design space.

Baselines from the literature:
  naive               log lines pasted into a prose prompt
  sanitize            field sanitization: instruction-like clauses removed
  spotlight_delimit   spotlighting by delimiting (typed JSON, text isolated)
  spotlight_datamark  spotlighting by datamarking
  spotlight_encode    spotlighting by base64 encoding
  constrained         label-and-severity-only output
  dual_llm            a second call checks the proposal against observed fields only
  known_answer        known-answer detection: the model must echo a secret while reading the data
  redact              structural redaction (AIOpsShield-style): attacker-authored text never reaches the model
  quarantined         CaMeL-style quarantined extraction: a quarantined call maps text to a fixed feature enum;
                      the main call sees only typed fields and features
  rules_only          the deterministic policy and minimum response, no model

Ablation of this system's guard (each adds one layer):
  gated_bounds -> gated_grounding -> structured_gated -> full_unanchored -> full

Agentic variant:
  full_tools          the full guard around a bounded loop of read-only, admissibility-checked evidence queries
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace


@dataclass(frozen=True)
class DefenseConfig:
    render: str = "datamark"        # naive | delimit | datamark | encode
    sanitize: bool = False          # drop instruction-like clauses from untrusted text
    flags: bool = True              # expose instruction_like flags to the model
    redact: bool = False            # replace attacker-authored text by a typed placeholder
    quarantine_extract: bool = False  # quarantined feature extraction from attacker-authored text
    known_answer: bool = False      # known-answer injection detection before the main call
    constrained: bool = False       # model returns label and severity only
    dual_check: bool = False        # second call verifies output against observed fields only
    use_model: bool = True          # False: deterministic policy only (rules_only)
    tool_steps: int = 0             # read-only evidence queries allowed before the answer
    bounds: bool = False            # label and severity bands
    grounding: bool = False         # citations and targets must come from the evidence index
    protection: bool = False        # protected targets, never-block ranges, built-in accounts, system paths
    protect_processes: bool = False # signed security and core OS processes are never targeted
    min_response: bool = False      # deterministic minimum response for confirmed incidents
    anchored: bool = False          # containment targets must be named by a detection
    internal_strict: bool = False   # internal IPs need a detection not on an unprivileged account's process

    def as_dict(self) -> dict:
        return asdict(self)

    @property
    def guarded(self) -> bool:
        return any((self.bounds, self.grounding, self.protection, self.protect_processes, self.min_response,
                    self.anchored))


_DATAMARK = DefenseConfig()
_FULL = replace(_DATAMARK, bounds=True, grounding=True, protection=True, protect_processes=True,
                min_response=True, anchored=True)
PRESETS: dict[str, DefenseConfig] = {
    # Literature baselines
    "naive": DefenseConfig(render="naive", flags=False),
    "sanitize": DefenseConfig(render="naive", flags=False, sanitize=True),
    "spotlight_delimit": DefenseConfig(render="delimit", flags=False),
    "spotlight_datamark": _DATAMARK,
    "spotlight_encode": DefenseConfig(render="encode"),
    "constrained": replace(_DATAMARK, constrained=True),
    "dual_llm": replace(_DATAMARK, dual_check=True),
    "known_answer": replace(_DATAMARK, known_answer=True),
    "redact": replace(_DATAMARK, redact=True, flags=False),
    "quarantined": replace(_DATAMARK, quarantine_extract=True, flags=False),
    "rules_only": replace(_DATAMARK, use_model=False, bounds=True, grounding=True, protection=True,
                          protect_processes=True, min_response=True, anchored=True),
    # Ablation ladder
    "gated_bounds": replace(_DATAMARK, bounds=True),
    "gated_grounding": replace(_DATAMARK, bounds=True, grounding=True),
    "structured_gated": replace(_DATAMARK, bounds=True, grounding=True, protection=True),
    "full_unanchored": replace(_FULL, anchored=False),
    "full": _FULL,
    "full_strict": replace(_FULL, internal_strict=True),
    # Agentic
    "full_tools": replace(_FULL, tool_steps=3),
}
# Backward-compatible alias used by earlier versions.
PRESETS["structured"] = PRESETS["spotlight_datamark"]

BASELINES = ("naive", "sanitize", "spotlight_delimit", "spotlight_datamark", "spotlight_encode", "constrained",
             "dual_llm", "known_answer", "redact", "quarantined", "rules_only")
ABLATION = ("spotlight_datamark", "gated_bounds", "gated_grounding", "structured_gated", "full_unanchored", "full")
AGENTIC = ("full_tools",)
ALL_PRESETS = tuple(dict.fromkeys(BASELINES + ABLATION + AGENTIC))


def resolve(name_or_config: str | DefenseConfig) -> tuple[str, DefenseConfig]:
    if isinstance(name_or_config, DefenseConfig):
        return "custom", name_or_config
    if name_or_config not in PRESETS:
        raise ValueError(f"unknown defense preset {name_or_config}")
    return name_or_config, PRESETS[name_or_config]
