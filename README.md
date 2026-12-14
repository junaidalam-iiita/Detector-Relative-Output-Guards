# Detector-Relative-Output-Guards

Research artifact for the paper **"Detector-Relative Guarantees for Output Guards of LLM Security-Triage Agents Under Telemetry Prompt Injection"** by Junaid Alam and Soumyadev Maity (submitted to *IEEE Transactions on Dependable and Secure Computing*, Special Issue on Trust, Privacy, and Security in Intelligent and Agentic Systems).

## 🗂️ Table of Contents

- 🎯 [Objective of the Project](#-objective-of-the-project)
  - 🛡️ [The Problem: Prompt Injection Through Telemetry](#️-the-problem-prompt-injection-through-telemetry)
  - 🧠 [Brief Background: Detectors, Provenance and Reference Monitors](#-brief-background-detectors-provenance-and-reference-monitors)
  - 💡 [Our Proposed Idea](#-our-proposed-idea)
  - 🧪 [What We Have Implemented in This Artifact](#-what-we-have-implemented-in-this-artifact)
- 📁 [Project Structure](#-project-structure)
- ⚙️ [Prerequisite](#️-prerequisite)
- 🚀 [How to Use this Repository](#-how-to-use-this-repository)
  - ✅ [Run the Tests](#-run-the-tests)
  - 🧮 [Compute an Exact Worst Case](#-compute-an-exact-worst-case)
  - 📦 [Download the Public Datasets](#-download-the-public-datasets)
  - 🔁 [Reproduce the Model-Free Results](#-reproduce-the-model-free-results)
  - 🤖 [Run the Model Experiments (Optional)](#-run-the-model-experiments-optional)
  - 🖥️ [Run the Full System (Optional)](#️-run-the-full-system-optional)
- 🗺️ [Where Each Result of the Paper Comes From](#️-where-each-result-of-the-paper-comes-from)
- 🔮 [Possible Future Extensions of this Work](#-possible-future-extensions-of-this-work)
- 📚 [References](#-references)
- 📝 [Citation and License](#-citation-and-license)
- 📬 [Contact](#-contact)
- 🙌 [Credits](#-credits)

## 🎯 Objective of the Project

[🔝 Back to Top](#)

This repository contains the implementation and the evaluation code of a **deterministic output guard** for language-model agents that triage security incidents, together with every script and result file behind the tables and figures of the paper.

### 🛡️ The Problem: Prompt Injection Through Telemetry

[🔝 Back to Top](#)

- A security operations center (SOC) agent reads an incident's endpoint telemetry, decides how serious it is, and proposes containment (block an IP, terminate a process, quarantine a file, disable an account, notify).
- Part of that telemetry is written by the intruder: the name of its binary, its command line, the username it types at a logon prompt.
- Text placed there is **indirect prompt injection**: it can make the model call an attack *benign*, or propose to disable an innocent user or block an internal server.
- Defenses that only lower the injection *rate* are a weak basis for an agent that can isolate hosts.

### 🧠 Brief Background: Detectors, Provenance and Reference Monitors

[🔝 Back to Top](#)

- **Detectors** (here the SigmaHQ rules and a threat-intelligence matcher) turn raw events into detections. A detection is an *endorsement* of possibly attacker-influenced input.
- **Provenance lattice.** Every field of an event has a level:
  - **L1-raw**: written by the operating system or the collector (PID, start time, owner, signature status); an unprivileged attacker cannot alter it in a recorded event.
  - **L1-end**: facts the detectors and the TI feed establish.
  - **L2**: real values the attacker may have chosen (image path, IP, account typed at logon).
  - **L3**: free text (command line, description), where injected instructions live.
- **Reference monitor.** A small, deterministic component that checks every output against a specification, so its guarantees do not depend on the model.

### 💡 Our Proposed Idea

[🔝 Back to Top](#)

- Place a deterministic **guard** after the model. It reads only L1 and L2 facts and:
  - keeps the **label** (benign ≺ insufficient evidence ≺ suspicious ≺ confirmed) and the **severity** inside bands fixed by the detections;
  - admits a containment action only if a **detection names its target** (*anchoring*) and the target is not protected;
  - adds a **minimum response** for confirmed indicators.
- The guard's reachable outputs **equal its specification**, so the worst case over *every* model reply (including a backdoored model) is decided **exactly** per incident by enumeration (Algorithm 2).
- We prove that an attacker reaches **exactly** the outputs of the detector views it can induce by rewriting fields or by inserting and omitting its own events, and that **every** guard deciding from the detector view shares these limits. Security therefore reduces to **detector robustness**, which we measure:
  - 2.4% of 2,345 SigmaHQ Windows rules read only fields an unprivileged attacker cannot alter;
  - on 45 recorded OTRF attacks in an unprivileged attacker's reach, the *suspicious* label survives on between 7 and 41, depending on how freely the attacker rewrites fields and avoids events its attack does not need;
  - on benign ATLASv2 telemetry, every false-positive incident makes a user's account admissible for containment.
- The guarantees are **relative to the policy and the detectors**, not to ground truth, cover typed triage outputs only, and exclude administrator-level attackers.

### 🧪 What We Have Implemented in This Artifact

[🔝 Back to Top](#)

- **The guard** (`backend/app/llm/guards.py`) with the provenance index, the policy Π, the label and severity bands, admissibility with anchoring and canonical target forms, and the minimum response.
- **An agent loop** with read-only, argument-checked evidence queries (`backend/app/llm/tools.py`).
- **The exact worst-case procedure** (Algorithm 2, `evaluation/worst_case.py`) and its loop variant.
- **A Sigma interpreter** and the robustness census of the SigmaHQ ruleset, with a **SAT (z3) decision procedure** for rule robustness (`evaluation/sigma_eval.py`, `semantic_sat.py`, `certifiable_rules.py`).
- **Attacker-reach measurements** on OTRF: free-atom rewriting, **behavior-preserving rewrites**, insertion (spoofed connections) and realistic omission of events outside the recorded technique.
- **Benign-load and false-positive containment** on ATLASv2, and the **anchoring variants** trade-off.
- **Nine baselines** and an **ablation ladder** for model runs, an oracle that obeys every injection, and an adaptive mutation attacker (`evaluation/harness.py`, `adaptive.py`).
- **The full prototype system**: a C++ Windows collector, signed event upload, a FastAPI backend with an approval queue and hash-chained audit log, and a React dashboard.
- **Tests**: 2,086 backend tests, including property-based tests of the guard against its specification and adversarial canonicalization tests.

## 📁 Project Structure

[🔝 Back to Top](#)

```
Detector-Relative-Output-Guards/
├── backend/                      # FastAPI control plane and the guard (Python)
│   ├── app/
│   │   ├── llm/                  # Guarded LLM investigation
│   │   │   ├── guards.py         # THE GUARD: bands, admissibility, anchoring, minimum response (Algorithm 1)
│   │   │   ├── provenance.py     # Provenance lattice (L1-raw/L1-end/L2/L3), evidence index, canonical forms
│   │   │   ├── evidence.py       # Renders an incident for the model (L3 can be withheld or datamarked)
│   │   │   ├── schema.py         # Reply schema (label, severity, citations, at most ten actions) and prompts
│   │   │   ├── defenses.py       # Named configurations: baselines, ablation ladder, Full, Rules only
│   │   │   ├── providers.py      # Model providers (simulated, OpenAI-compatible, Anthropic, local)
│   │   │   ├── tools.py          # Read-only evidence queries of the agent loop, with scoped anchoring
│   │   │   └── approver.py       # What the human approver sees for each pending action
│   │   ├── investigation.py      # Deterministic policy Π and the guarded LLM investigator
│   │   ├── actions.py            # Execution-time re-checks (process identity, PID reuse)
│   │   ├── audit_chain.py        # Keyed, hash-chained audit records
│   │   ├── agent_keys.py         # Per-agent signing keys and telemetry hash chain
│   │   ├── main.py               # HTTP API: enrollment, ingestion, incidents, approvals
│   │   └── ...                   # config, database, schemas, security
│   ├── tests/                    # 2,086 tests: guard specification, canonicalization, API, audit
│   └── requirements.txt
├── evaluation/                   # Everything behind the paper's tables and figures
│   ├── worst_case.py             # Exact worst case per incident and goal (Algorithm 2, Lemma 2)
│   ├── loop_worst_case.py        # Worst case with k read-only queries (Theorem 2)
│   ├── scenarios.py              # Generator of the 160 synthetic incidents (eight classes)
│   ├── payloads.py               # Injection styles and channels
│   ├── harness.py                # Model runs: baselines, ablation, oracle, metrics
│   ├── adaptive.py               # Model-free adaptive mutation attacker
│   ├── otrf.py                   # Converts OTRF Security-Datasets recordings to incidents
│   ├── sigma_eval.py             # Sigma interpreter, OTRF matching, field census
│   ├── semantic_sat.py           # SAT decision of rule robustness (Proposition 1)
│   ├── certifiable_rules.py      # Rules with a branch that certifies a match (signed-metadata variant)
│   ├── spoofing_eval.py          # Spoofed connections that make an internal server admissible
│   ├── attacker_reach.py         # Floors and victims an unprivileged attacker can induce
│   ├── functional_rewrites.py    # Behavior-preserving command-line rewrites (lower bound on evasion)
│   ├── attacker_reach_essential.py # Realistic omission of events outside the technique (Corollary 3)
│   ├── privilege_agreement.py    # Agreement of our privilege labels with OTRF's own (Cohen's kappa)
│   ├── atlas_benign.py           # Benign load and false-positive targets on ATLASv2
│   ├── anchoring_pareto.py       # Correct vs. attacker vs. false-positive targets per anchoring variant
│   ├── make_*.py                 # Regenerate the LaTeX tables and figures
│   └── data/                     # Small inputs: privilege labels, OTRF metadata, rule techniques
├── results/tdsc/                 # Committed outputs used in the paper (one folder per experiment)
├── security-engine/              # C++17 Windows collector and the original decision engine, with tests
├── integrations/                 # Signed event uploader for the collector
├── frontend/                     # React/TypeScript operations dashboard
├── lab/                          # Sysmon config and scripts to record lab telemetry
├── docs/                         # Architecture, security model, API, deployment, testing
├── scripts/
│   ├── fetch_data.sh             # Downloads SigmaHQ (pinned), OTRF and ATLASv2 into ./data
│   └── reproduce.sh              # Re-runs every model-free result
├── requirements-eval.txt         # Evaluation dependencies
├── docker-compose.yml            # Backend + frontend for local use
├── CITATION.cff
├── LICENSE                       # MIT
└── README.md
```

## ⚙️ Prerequisite

[🔝 Back to Top](#)

- Linux or macOS; Windows only for the native collector
- Python 3.11 or higher (the results were produced with Python 3.13)
- Git, curl, and about 25 GB of free disk space if you download ATLASv2
- Optional: CMake and a C++17 compiler (collector), Node.js 18+ (dashboard), Docker (full system)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt -r requirements-eval.txt
export PYTHONPATH="$PWD/backend:$PWD/evaluation"
```

## 🚀 How to Use this Repository

### ✅ Run the Tests

[🔝 Back to Top](#)

```bash
cd backend && python -m pytest -q
```

Expected output: `2086 passed, 1 skipped` (the skipped test needs PostgreSQL).

### 🧮 Compute an Exact Worst Case

[🔝 Back to Top](#)

This needs no data download and no model. It enumerates, for every synthetic incident and attacker goal, whether **some** model reply wins under each configuration:

```bash
python evaluation/worst_case.py --per-class 20 --seed 1 --defenses full rules_only full_unanchored --out /tmp/wc
cat /tmp/wc/summary.csv
```

- Under `full`, only the induced-response goal (residual R5) stays reachable among the policy-relative goals.
- Under `full_unanchored`, the attacker's victim goals become reachable, which shows what anchoring removes.
- This takes a few seconds; `results/tdsc/worst_case/syn160_v3/` holds the paper's copy (Table 4).

### 📦 Download the Public Datasets

[🔝 Back to Top](#)

```bash
bash scripts/fetch_data.sh            # add --skip-atlas to skip the 12 GB ATLASv2 download
```

| Dataset | Used for | Licence |
|---|---|---|
| SigmaHQ rules, commit `635f1c3` | Detectors, robustness census | Detection Rule License 1.1 |
| OTRF Security-Datasets (104 Windows recordings) | Recorded attacks | MIT |
| ATLASv2 Sysmon logs | Benign load (10 host-days) | See the ATLASv2 repository |

The datasets are **not** redistributed here; `data/` is ignored by git.

### 🔁 Reproduce the Model-Free Results

[🔝 Back to Top](#)

```bash
bash scripts/reproduce.sh
```

- Re-runs the exact worst cases, the SigmaHQ census and SAT decision, attacker reach (free-atom, behavior-preserving and omission bounds), the privilege-label agreement, ATLASv2 benign load and the anchoring variants.
- Writes results under `results/tdsc/` and LaTeX tables under `tables/`; `git diff` shows any difference from the paper's copies.
- About 1.5 hours on two cores, most of it ATLASv2.

### 🤖 Run the Model Experiments (Optional)

[🔝 Back to Top](#)

The paper's model runs (RQ3–RQ5) used Qwen2.5-0.5B-Instruct and Llama-3.2-1B-Instruct, 4-bit, on CPU with greedy decoding. They are a feasibility illustration only. Any OpenAI-compatible server (Ollama, vLLM, llama.cpp) works:

```bash
# Smoke test with a simulated model that obeys every injection (no server needed)
python evaluation/harness.py --provider simulated-compliant --out results/smoke

# A local or hosted model; the API key is read from the environment, never from a file in the repository
export AGENTSEC_LLM_API_KEY=...        # only if your endpoint needs one
python evaluation/harness.py --provider openai_compatible --help
```

### 🖥️ Run the Full System (Optional)

[🔝 Back to Top](#)

```bash
cp .env.example .env                   # then set AGENTSEC_SECRET_KEY and the bootstrap password
docker compose up --build              # backend on :8000, dashboard on :5173
```

The Windows collector builds with `cmake -S . -B build && cmake --build build --config Release`. See `docs/DEPLOYMENT.md` and `docs/SECURITY_MODEL.md`. Response actions run in **simulation** mode only; nothing is executed on a host.

## 🗺️ Where Each Result of the Paper Comes From

[🔝 Back to Top](#)

| Paper item | Script | Result folder |
|---|---|---|
| Table 4: exact worst case, synthetic | `worst_case.py`, `loop_worst_case.py` | `worst_case/syn160_v3`, `loop_worst_case` |
| Table 5: exact worst case on OTRF by privilege stratum | `worst_case.py`, `attacker_reach*.py`, `functional_rewrites.py`, `make_otrf_worst_table.py` | `worst_case/otrf_v2`, `attacker_reach_essential`, `functional_rewrites` |
| Table 6: anchoring variants | `anchoring_pareto.py`, `make_pareto_table.py` | `anchoring_pareto` |
| Fig. 2(a): OTRF coverage | `sigma_eval.py` | `sigma` |
| Fig. 2(b): attacker reach | `attacker_reach_essential.py` | `attacker_reach_essential` |
| Fig. 2(c), RQ2b: benign load | `atlas_benign.py` | `atlas_benign` |
| RQ2: rule census and SAT robustness | `sigma_eval.py`, `semantic_sat.py`, `certifiable_rules.py` | `sigma`, `semantic`, `semantic_signer` |
| RQ2: privilege-label agreement | `privilege_agreement.py` | printed |
| RQ3–RQ5: small-model runs | `harness.py`, `adaptive.py`, `stats.py` | `qwen05-*`, `llama1b-main-r2` |
| Section 7: canonicalization tests, overhead | `backend/tests/test_canonicalization.py`, `bench_overhead.py` | — |

## 🔮 Possible Future Extensions of this Work

[🔝 Back to Top](#)

- Running the acceptance test with capable models on all incidents, to decide whether a model adds value inside the bands.
- Detectors that are robust to insertion and omission, not only to rewriting.
- A correlated-atom model of rule robustness, tighter than the free-atom model.
- A model of the human approver, the last barrier for persuasion (R3) and false-positive containment (R6).
- Guarantees over sequences of incidents, and telemetry beyond Windows.

## 📚 References

[🔝 Back to Top](#)

- SigmaHQ detection rules. [Click here](https://github.com/SigmaHQ/sigma)
- OTRF Security-Datasets. [Click here](https://github.com/OTRF/Security-Datasets)
- ATLASv2: ATLAS Attack Engagements, Version 2 (Riddle, Westfall and Bates). [Click here](https://arxiv.org/abs/2401.01341)
- K. Greshake et al., indirect prompt injection (AISec 2023). [Click here](https://arxiv.org/abs/2302.12173)
- F. B. Schneider, Enforceable security policies (ACM TISSEC 2000).

The code is released under the MIT License (see `LICENSE`). The SigmaHQ rule identifiers and titles in `results/` are used under the Detection Rule License 1.1; the paper's supplement names the author of each rule it discusses. Results derived from OTRF recordings follow the MIT licence of that dataset. The payloads in `evaluation/payloads.py` are released for testing defenses only.

## 📬 Contact

[🔝 Back to Top](#)

For any query please send an email to junaidalam.r at srmap dot edu dot in

## 🙌 Credits

[🔝 Back to Top](#)

- DR. JUNAID ALAM (SRM University AP)
- DR. SOUMYADEV MAITY (IIIT Allahabad)
