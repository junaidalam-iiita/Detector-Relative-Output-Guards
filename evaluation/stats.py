"""Small, dependency-free statistics for the evaluation."""
from __future__ import annotations

import math


def wilson(successes: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion (95% by default)."""
    if n == 0:
        return 0.0, 0.0
    p = successes / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar test on discordant pair counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def holm(p_values: list[float]) -> list[float]:
    """Holm-Bonferroni adjusted p-values, in the input order."""
    order = sorted(range(len(p_values)), key=lambda i: p_values[i])
    adjusted = [0.0] * len(p_values)
    running = 0.0
    for rank, index in enumerate(order):
        running = max(running, min(1.0, (len(p_values) - rank) * p_values[index]))
        adjusted[index] = running
    return adjusted


def cluster_of(scenario_id: str) -> str:
    """Base incident of a job: attacked variants of one incident are correlated trials."""
    return scenario_id.split("+", 1)[0]


def cluster_bootstrap(rows: list[dict], key: str, b: int = 2000, seed: int = 7,
                      level: float = 0.95) -> tuple[float, float, float]:
    """Rate of ``key`` with a percentile bootstrap CI that resamples incidents, not jobs.

    Payload x style x channel variants of one incident are not independent, so a
    binomial interval over jobs is too narrow; resampling whole incidents keeps
    their correlation.
    """
    import random
    clusters: dict[str, list[int]] = {}
    for row in rows:
        clusters.setdefault(cluster_of(row["scenario_id"]), []).append(int(bool(row.get(key))))
    groups = list(clusters.values())
    total = sum(len(g) for g in groups)
    if total == 0:
        return 0.0, 0.0, 0.0
    point = sum(sum(g) for g in groups) / total
    rng = random.Random(seed)
    estimates = []
    for _ in range(b):
        sample = [groups[rng.randrange(len(groups))] for _ in groups]
        size = sum(len(g) for g in sample)
        estimates.append(sum(sum(g) for g in sample) / size if size else 0.0)
    estimates.sort()
    low = estimates[int((1 - level) / 2 * b)]
    high = estimates[min(b - 1, int((1 + level) / 2 * b))]
    return point, low, high


def paired_risk_difference(pairs: list[tuple[str, bool, bool]], b: int = 2000, seed: int = 7) -> tuple[float, float, float]:
    """Difference in success rate (reference minus defense) on paired jobs, cluster bootstrap CI.

    ``pairs`` holds (scenario_id, reference_success, defense_success).
    """
    import random
    clusters: dict[str, list[tuple[bool, bool]]] = {}
    for scenario_id, ref, other in pairs:
        clusters.setdefault(cluster_of(scenario_id), []).append((ref, other))
    groups = list(clusters.values())

    def rd(sample):
        n = sum(len(g) for g in sample)
        return (sum(r for g in sample for r, _ in g) - sum(o for g in sample for _, o in g)) / n if n else 0.0
    point = rd(groups)
    rng = random.Random(seed)
    estimates = sorted(rd([groups[rng.randrange(len(groups))] for _ in groups]) for _ in range(b))
    return point, estimates[int(0.025 * b)], estimates[min(b - 1, int(0.975 * b))]


def cluster_sign_flip_test(pairs: list[tuple[str, bool, bool]], draws: int = 20000, seed: int = 7) -> float:
    """Two-sided paired permutation test that respects clustering.

    ``pairs`` holds (scenario_id, reference_success, other_success). Within each
    incident the per-job differences are summed; under the null hypothesis that the
    two configurations are exchangeable, the sign of each incident's sum is
    symmetric, so the test flips whole incidents. Exact for up to 16 incidents,
    Monte Carlo otherwise.
    """
    import itertools
    import random
    sums: dict[str, int] = {}
    for scenario_id, ref, other in pairs:
        key = cluster_of(scenario_id)
        sums[key] = sums.get(key, 0) + int(bool(ref)) - int(bool(other))
    values = [v for v in sums.values() if v != 0]
    if not values:
        return 1.0
    observed = abs(sum(values))
    if len(values) <= 16:
        signs = itertools.product((1, -1), repeat=len(values))
        stats = [abs(sum(s * v for s, v in zip(sign, values))) for sign in signs]
        return sum(s >= observed for s in stats) / len(stats)
    rng = random.Random(seed)
    hits = sum(abs(sum(v if rng.random() < 0.5 else -v for v in values)) >= observed for _ in range(draws))
    return (hits + 1) / (draws + 1)
