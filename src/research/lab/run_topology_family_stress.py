"""Stress-test the frozen evidence gates across structured topology families."""
from __future__ import annotations

import json
import random
import sys
from collections import deque, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from app.services.risk_policy import determine_risk


FAMILIES = ("chain", "diamond", "outward_star", "inward_star", "ring", "segmented", "sparse_random", "dense_random")
QUALITY = (("high", 0.99, 0.995), ("moderate", 0.95, 0.98), ("noisy", 0.90, 0.95))
CONDITIONS = ("synchronized", "missing_edge", "extra_edge", "stale_snapshot")
PROBE_MODES = ("independent", "source_timeout_burst", "target_timeout_burst")
TIMEOUT_BURST_PROBABILITY = 0.10
POSTERIOR_SAMPLES = 200
RISK_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _reachable(nodes: tuple[int, ...], edges: set[tuple[int, int]], source: int, target: int) -> bool:
    adjacency = {node: [] for node in nodes}
    for left, right in edges:
        adjacency[left].append(right)
    queue, seen = deque([source]), {source}
    while queue:
        current = queue.popleft()
        if current == target:
            return True
        for neighbor in adjacency[current]:
            if neighbor not in seen:
                seen.add(neighbor)
                queue.append(neighbor)
    return False


def _path_state(nodes: tuple[int, ...], edges: set[tuple[int, int]], roles: tuple[int, int, int]) -> tuple[bool, bool]:
    entry, vulnerable, critical = roles
    return (_reachable(nodes, edges, entry, vulnerable), _reachable(nodes, edges, vulnerable, critical))


def _topology(family: str, n: int, rng: random.Random) -> set[tuple[int, int]]:
    edges: set[tuple[int, int]] = set()
    if family == "chain":
        edges.update((i, i + 1) for i in range(n - 1))
        extra_probability = 0.035
    elif family == "diamond":
        # Four forward layers with parallel alternatives; works for n >= 6.
        layers = [[0], list(range(1, n // 3 + 1)), list(range(n // 3 + 1, 2 * n // 3)), list(range(2 * n // 3, n))]
        for left, right in zip(layers, layers[1:]):
            edges.update((a, b) for a in left for b in right)
        extra_probability = 0.025
    elif family == "outward_star":
        edges.update((0, i) for i in range(1, n))
        extra_probability = 0.015
    elif family == "inward_star":
        edges.update((i, 0) for i in range(1, n))
        extra_probability = 0.015
    elif family == "ring":
        edges.update((i, (i + 1) % n) for i in range(n))
        extra_probability = 0.035
    elif family == "segmented":
        split = n // 2
        edges.update((i, i + 1) for i in range(split - 1))
        edges.update((i, i + 1) for i in range(split, n - 1))
        extra_probability = 0.04
    elif family == "sparse_random":
        extra_probability = 0.08
    elif family == "dense_random":
        extra_probability = 0.30
    else:
        raise ValueError(f"Unknown family: {family}")

    for source in range(n):
        for target in range(n):
            if source != target and (source, target) not in edges and rng.random() < extra_probability:
                edges.add((source, target))
    return edges


def _mutate(edges: set[tuple[int, int]], n: int, condition: str, rng: random.Random) -> set[tuple[int, int]]:
    model = set(edges)
    all_edges = {(a, b) for a in range(n) for b in range(n) if a != b}
    if condition in {"missing_edge", "stale_snapshot"} and model:
        model.remove(rng.choice(sorted(model)))
    if condition in {"extra_edge", "stale_snapshot"}:
        absent = sorted(all_edges - model)
        if absent:
            model.add(rng.choice(absent))
    return model


def _risk(state: tuple[bool, bool]) -> str:
    return determine_risk(
        cvss_score=5.0,
        asset_criticality="medium",
        internet_exposed=False,
        exploit_available=False,
        attack_path_detected=state[0],
        downstream_critical_asset=state[1],
    )[0]


def _probe(actual: set[tuple[int, int]], n: int, sensitivity: float, specificity: float,
           mode: str, rng: random.Random) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    result = set()
    unknown = set()
    for source in range(n):
        for target in range(n):
            if source == target:
                continue
            exists = (source, target) in actual
            edge = (source, target)
            draw = rng.random()
            if exists:
                if draw < sensitivity:
                    result.add(edge)
                else:
                    # A missed true edge is not evidence of absence.
                    unknown.add(edge)
            elif draw < 1 - specificity:
                # A false-positive observation remains positive evidence.
                result.add(edge)
    if mode == "source_timeout_burst" and rng.random() < TIMEOUT_BURST_PROBABILITY:
        failed_source = rng.randrange(n)
        unknown = {(failed_source, target) for target in range(n) if target != failed_source}
        result -= unknown
    elif mode == "target_timeout_burst" and rng.random() < TIMEOUT_BURST_PROBABILITY:
        failed_target = rng.randrange(n)
        unknown = {(source, failed_target) for source in range(n) if source != failed_target}
        result -= unknown
    return result, unknown


def _three_valued_path_state(
    nodes: tuple[int, ...], positive: set[tuple[int, int]], unknown: set[tuple[int, int]],
    roles: tuple[int, int, int],
) -> tuple[bool | None, bool | None]:
    entry, vulnerable, critical = roles
    possible = positive | unknown
    def state(source: int, target: int) -> bool | None:
        if _reachable(nodes, positive, source, target):
            return True
        if _reachable(nodes, possible, source, target):
            return None
        return False
    return state(entry, vulnerable), state(vulnerable, critical)


def _possible_risks(state: tuple[bool | None, bool | None]) -> set[str]:
    choices = [([value] if value is not None else [False, True]) for value in state]
    return {_risk((left, right)) for left in choices[0] for right in choices[1]}


def _uncertain_graph_medium_probability(
    nodes: tuple[int, ...], observed: set[tuple[int, int]], unknown: set[tuple[int, int]], prior: float,
    sensitivity: float, specificity: float, rng: random.Random,
) -> float:
    probabilities = {}
    for source in nodes:
        for target in nodes:
            if source == target:
                continue
            if (source, target) in unknown:
                probabilities[(source, target)] = prior
                continue
            if (source, target) in observed:
                numerator = sensitivity * prior
                denominator = numerator + (1 - specificity) * (1 - prior)
            else:
                numerator = (1 - sensitivity) * prior
                denominator = numerator + specificity * (1 - prior)
            probabilities[(source, target)] = numerator / denominator
    medium = 0
    pairs = tuple(probabilities)
    for _ in range(POSTERIOR_SAMPLES):
        sampled = {edge for edge in pairs if rng.random() < probabilities[edge]}
        medium += _risk(_path_state(nodes, sampled, (0, len(nodes) // 2, len(nodes) - 1))) == "medium"
    return medium / POSTERIOR_SAMPLES


def _outcome(predicted: str, truth: str) -> tuple[bool, bool, bool]:
    return (predicted == truth, RISK_ORDER[predicted] < RISK_ORDER[truth], RISK_ORDER[predicted] > RISK_ORDER[truth])


def run(replicates_per_family: int = 100, seed: int = 20261223) -> dict:
    rng = random.Random(seed)
    cases = []
    for family in FAMILIES:
        for replicate in range(replicates_per_family):
            n = (6, 8, 10, 12)[replicate % 4]
            nodes = tuple(range(n))
            roles = (0, n // 2, n - 1)
            actual = _topology(family, n, random.Random(seed + replicate * 97 + FAMILIES.index(family) * 100003))
            truth_state = _path_state(nodes, actual, roles)
            truth_risk = _risk(truth_state)
            for q_index, (quality, sensitivity, specificity) in enumerate(QUALITY):
                for p_index, probe_mode in enumerate(PROBE_MODES):
                    probes, unknown_probes = _probe(
                        actual, n, sensitivity, specificity, probe_mode,
                        random.Random(seed * 1000003 + replicate * 31 + FAMILIES.index(family) * 1009 + q_index * 7 + p_index),
                    )
                    # This baseline receives the actual graph's edge density as a
                    # benchmark-known prior; it is not available in deployment.
                    prior = len(actual) / (n * (n - 1))
                    uncertain_probability = _uncertain_graph_medium_probability(
                        nodes, probes, unknown_probes, prior, sensitivity, specificity,
                        random.Random(seed * 15485863 + replicate * 37 + FAMILIES.index(family) * 1013 + q_index * 11 + p_index),
                    )
                    uncertain_risk = "medium" if uncertain_probability >= 0.5 else "low"
                    for c_index, condition in enumerate(CONDITIONS):
                        model = _mutate(actual, n, condition,
                                        random.Random(seed * 7919 + replicate * 43 + FAMILIES.index(family) * 103 + c_index))
                        model_state = _path_state(nodes, model, roles)
                        probe_state = _three_valued_path_state(nodes, probes, unknown_probes, roles)
                        model_risk = _risk(model_state)
                        probe_risks = _possible_risks(probe_state)
                        probe_risk = next(iter(probe_risks)) if len(probe_risks) == 1 else None
                        path_mismatch = any(value is None for value in probe_state) or model_state != probe_state
                        decision_mismatch = len(probe_risks) != 1 or model_risk != probe_risk
                        cases.append({
                            "family": family,
                            "replicate": replicate,
                            "n": n,
                            "quality": quality,
                            "probe_mode": probe_mode,
                            "condition": condition,
                            "truth_state": list(truth_state),
                            "model_state": list(model_state),
                            "probe_state": list(probe_state),
                            "probe_unknown_edges": len(unknown_probes),
                            "truth_risk": truth_risk,
                            "model_risk": model_risk,
                            "probe_risk": probe_risk,
                            "uncertain_graph_probability_medium": uncertain_probability,
                            "uncertain_graph_risk": uncertain_risk,
                            "model_correct": model_risk == truth_risk,
                            "probe_correct": probe_risk == truth_risk if probe_risk is not None else False,
                            "uncertain_graph_correct": uncertain_risk == truth_risk,
                            "uncertain_graph_brier": (uncertain_probability - int(truth_risk == "medium")) ** 2,
                            "model_false_low": RISK_ORDER[model_risk] < RISK_ORDER[truth_risk],
                            "model_false_high": RISK_ORDER[model_risk] > RISK_ORDER[truth_risk],
                            "strict_abstain": path_mismatch,
                            "decision_abstain": decision_mismatch,
                        })

    def aggregate(subset: list[dict], gate_key: str) -> dict:
        released = [case for case in subset if not case[gate_key]]
        withheld = [case for case in subset if case[gate_key]]
        return {
            "n": len(subset),
            "coverage": round(len(released) / len(subset), 4),
            "released_agreement": round(sum(case["model_correct"] for case in released) / len(released), 4) if released else None,
            "released_false_low": sum(case["model_false_low"] for case in released),
            "released_false_high": sum(case["model_false_high"] for case in released),
            "model_errors_withheld": sum(not case["model_correct"] for case in withheld),
            "correct_model_outputs_withheld": sum(case["model_correct"] for case in withheld),
        }

    grouped = defaultdict(list)
    for case in cases:
        grouped[(case["family"], case["quality"], case["probe_mode"], case["condition"])].append(case)
    return {
        "study": "Independent topology-family evidence-gate stress test",
        "version": "v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "replicates_per_family": replicates_per_family,
        "families": list(FAMILIES),
        "sizes": [6, 8, 10, 12],
        "conditions": list(CONDITIONS),
        "probe_quality_assumptions": [{"name": name, "sensitivity": sensitivity, "specificity": specificity} for name, sensitivity, specificity in QUALITY],
        "probe_modes": {
            "independent": "Independent per-edge false-negative/false-positive draws.",
            "source_timeout_burst": f"Independent errors plus a {TIMEOUT_BURST_PROBABILITY:.0%} chance that one source's scan batch is marked unknown.",
            "target_timeout_burst": f"Independent errors plus a {TIMEOUT_BURST_PROBABILITY:.0%} chance that one target's scan batch is marked unknown.",
            "unknown_policy": "Timed-out edge observations are unknown and excluded from path-negative inference; gates abstain if unknown edges make the risk band non-unique.",
        },
        "uncertain_graph_baseline": {
            "method": "Independent-edge Bayesian posterior using probe results, assumed sensor rates, and actual generated graph density as prior; timed-out edges remain at the prior.",
            "prior_note": "The density is oracle-known from the generated graph; this is an optimistic benchmark assumption, not deployment-ready calibration.",
            "posterior_samples_per_topology_quality_mode": POSTERIOR_SAMPLES,
            "decision_threshold": 0.5,
        },
        "cases": len(cases),
        "overall_by_quality_and_probe_mode": {
            f"{quality}__{probe_mode}": {
                "n": sum(c["quality"] == quality and c["probe_mode"] == probe_mode for c in cases),
                "model_only_agreement": round(sum(c["model_correct"] for c in cases if c["quality"] == quality and c["probe_mode"] == probe_mode) / sum(c["quality"] == quality and c["probe_mode"] == probe_mode for c in cases), 4),
                "probe_only_agreement": round(sum(c["probe_correct"] for c in cases if c["quality"] == quality and c["probe_mode"] == probe_mode) / sum(c["quality"] == quality and c["probe_mode"] == probe_mode for c in cases), 4),
                "uncertain_graph_agreement": round(sum(c["uncertain_graph_correct"] for c in cases if c["quality"] == quality and c["probe_mode"] == probe_mode) / sum(c["quality"] == quality and c["probe_mode"] == probe_mode for c in cases), 4),
                "uncertain_graph_mean_brier": round(sum(c["uncertain_graph_brier"] for c in cases if c["quality"] == quality and c["probe_mode"] == probe_mode) / sum(c["quality"] == quality and c["probe_mode"] == probe_mode for c in cases), 6),
                "strict_any_path_disagreement_gate": aggregate([c for c in cases if c["quality"] == quality and c["probe_mode"] == probe_mode], "strict_abstain"),
                "decision_band_disagreement_gate": aggregate([c for c in cases if c["quality"] == quality and c["probe_mode"] == probe_mode], "decision_abstain"),
            }
            for quality, _, _ in QUALITY for probe_mode in PROBE_MODES
        },
        "by_family_quality_condition": {
            f"{family}__{quality}__{probe_mode}__{condition}": {
                "strict_any_path_disagreement_gate": aggregate(items, "strict_abstain"),
                "decision_band_disagreement_gate": aggregate(items, "decision_abstain"),
            }
            for (family, quality, probe_mode, condition), items in grouped.items()
        },
        "limitations": [
            "Synthetic edge faults and probe rates; no real scanner calibration.",
            "The family templates are deliberately selected and do not constitute a representative network sample.",
            "The current risk policy and topology-derived reference are not validated ground-truth organizational risk.",
            "The Bayesian baseline is given oracle-known generated graph density and assumes independent edges; it is not deployment-ready calibration.",
            "Timeout bursts are stylized, all-or-nothing source/target batches rather than measured timing distributions.",
            "Missed true edges are marked unknown; non-detected absent edges are treated as negative under the assumed specificity model.",
        ],
    }


def main() -> None:
    replicates = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 20261223
    name = Path(sys.argv[3]).name if len(sys.argv) > 3 else "topology_family_stress_v1.json"
    out = Path(__file__).parents[1] / "results" / name
    result = run(replicates, seed)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "by_family_quality_condition"}, indent=2))
    print(f"Saved: {out}")


if __name__ == "__main__":
    main()
