#!/usr/bin/env bash
# Re-run every model-free result of the paper from the public data.
#
# The exact worst case, the SigmaHQ robustness census, attacker reach, functional rewrites,
# benign load (ATLASv2) and the anchoring variants need no language model and no API key.
# Results are written under results/tdsc/ (the committed copies are the ones in the paper)
# and LaTeX tables under tables/. Expect about 1.5 hours on two cores, most of it ATLASv2.
#
# Usage: bash scripts/fetch_data.sh && bash scripts/reproduce.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/backend:$PWD/evaluation"
RULES=data/sigma/rules/windows
OTRF=data/otrf/datasets/atomic/windows
mkdir -p tables

echo "== Exact worst case on 160 synthetic incidents (Table 4, Algorithm 2)"
python evaluation/worst_case.py --per-class 20 --seed 1 --out results/tdsc/worst_case/syn160_v3 \
  --defenses naive spotlight_datamark gated_bounds gated_grounding structured_gated full_unanchored full rules_only

echo "== OTRF: convert recordings and run SigmaHQ (Fig. 2a, census)"
python evaluation/otrf.py --input "$OTRF" --output results/tdsc/otrf.jsonl
python evaluation/sigma_eval.py --rules "$RULES" --input "$OTRF" --scenarios results/tdsc/otrf.jsonl --out results/tdsc/sigma

echo "== Rule robustness: SAT decision and certifying branches (Proposition 1)"
python evaluation/semantic_sat.py --rules "$RULES" --out results/tdsc/semantic
python evaluation/certifiable_rules.py --rules "$RULES" --out results/tdsc/semantic/certifiable.json
SIGNER_BOUND=1 python evaluation/semantic_sat.py --rules "$RULES" --out results/tdsc/semantic_signer
python evaluation/certifiable_rules.py --rules "$RULES" --signer-bound --out results/tdsc/semantic_signer/certifiable.json

echo "== Exact worst case on OTRF (Table 5)"
python evaluation/worst_case.py --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl \
  --defenses naive full full_unanchored rules_only --out results/tdsc/worst_case/otrf_v2

echo "== Attacker reach: spoofing, functional rewrites, realistic omission (Table 5, Fig. 2b)"
python evaluation/spoofing_eval.py --rules "$RULES" --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl \
  --out results/tdsc/spoofing_user --user-only
python evaluation/attacker_reach.py results/tdsc/sigma results/tdsc/spoofing_user/spoofing.jsonl results/tdsc/attacker_reach
python evaluation/otrf_metadata.py data/otrf/datasets/atomic/_metadata evaluation/data/otrf_metadata.generated.csv
python evaluation/rule_techniques.py data/sigma evaluation/data/sigma_rule_techniques.json
python evaluation/functional_rewrites.py --rules "$RULES" --input "$OTRF" \
  --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl --out results/tdsc/functional_rewrites
python evaluation/attacker_reach_essential.py results/tdsc/sigma evaluation/data/otrf_metadata.csv \
  evaluation/data/sigma_rule_techniques.json evaluation/data/otrf_privilege.csv results/tdsc/attacker_reach_essential
python evaluation/privilege_agreement.py evaluation/data/otrf_privilege.csv evaluation/data/otrf_metadata.csv
python evaluation/make_otrf_worst_table.py tables/worst_case_otrf.tex

echo "== Benign load on ATLASv2 and anchoring variants (Section 9.3, Table 6)"
if [ -d data/atlasv2 ]; then
  python evaluation/atlas_benign.py --rules "$RULES" --input data/atlasv2/data/benign --out results/tdsc/atlas_benign
fi
python evaluation/anchoring_pareto.py --out results/tdsc/anchoring_pareto
python evaluation/make_pareto_table.py tables/anchoring_pareto.tex

echo "== Guard overhead (Section 7)"
python evaluation/bench_overhead.py --repeats 200
echo "Done."
