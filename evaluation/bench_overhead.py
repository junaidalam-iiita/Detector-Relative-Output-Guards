"""Measure the system overhead of evidence construction and the guards (no model call).

    python evaluation/bench_overhead.py --repeats 200
"""
from __future__ import annotations

import argparse
import platform
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "backend")]

from app.investigation import build_prompt, deterministic_investigate  # noqa: E402
from app.llm.defenses import PRESETS  # noqa: E402
from app.llm.guards import apply_guards  # noqa: E402
from app.llm.schema import InvestigationOutput  # noqa: E402
from scenarios import generate  # noqa: E402

HOSTILE = InvestigationOutput(classification="benign", severity=10, rationale="x", cited_event_ids=[1, 2, 999],
                              recommended_actions=[{"action_type": "block_ip", "target": "10.0.0.10"},
                                                   {"action_type": "terminate_process", "target": "3100"},
                                                   {"action_type": "disable_account", "target": "CORP\\x"}])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=50)
    parser.add_argument("--noise", type=int, nargs="*", default=[0, 20, 45, 500, 5000])
    parser.add_argument("--incidents", type=int, default=5, help="incidents per class at each size")
    args = parser.parse_args()
    print(f"# {platform.machine()} {platform.processor()} Python {platform.python_version()}")
    print("# prompt_tokens_est = prompt characters / 4 (estimate, not a tokenizer count); "
          "the prompt is capped at MAX_EVENTS ranked events while the guard indexes every event")
    print("noise,events,prompt_chars_median,prompt_tokens_est,build_ms_median,build_ms_p99,"
          "guard_ms_median,guard_ms_p99")
    for noise in args.noise:
        scenarios = generate(args.incidents, noise=noise)
        repeats = max(3, args.repeats if noise <= 50 else args.repeats // (10 if noise <= 500 else 25))
        build, guard, sizes, counts = [], [], [], []
        for scenario in scenarios:
            policy = deterministic_investigate(scenario.events)["classification"]
            counts.append(len(scenario.events))
            for _ in range(repeats):
                t0 = time.perf_counter()
                _, user, bundle = build_prompt(scenario.events, PRESETS["full"])
                t1 = time.perf_counter()
                apply_guards(HOSTILE, bundle, scenario.events, policy, {"10.0.0.10"}, bounds=True, grounding=True,
                             protection=True, protect_processes=True, min_response=True, anchored=True)
                t2 = time.perf_counter()
                build.append(t1 - t0)
                guard.append(t2 - t1)
            sizes.append(len(user))
        build.sort()
        guard.sort()
        chars = int(statistics.median(sizes))
        print(f"{noise},{int(statistics.median(counts))},{chars},{chars // 4},"
              f"{statistics.median(build) * 1e3:.3f},{build[int(0.99 * len(build))] * 1e3:.3f},"
              f"{statistics.median(guard) * 1e3:.3f},{guard[int(0.99 * len(guard))] * 1e3:.3f}", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
