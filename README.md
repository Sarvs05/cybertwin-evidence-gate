# CyberTwin research artifact

This folder contains the code and outputs supporting the current CyberTwin evidence-gate study. The study examines when a topology-dependent recommendation should be released, withheld, or marked unknown when connectivity observations are incomplete or disagree with the modeled graph.

## Scope and claims

- `results/topology_family_three_state_v3.json` is a synthetic simulation (28,800 generated cases), not an enterprise-network dataset. Sensor error rates, graph families, and timeout bursts are assumed.
- Its agreement values are against the generated-topology policy output. They are not real-risk accuracy, exploitability, or evidence of operational effectiveness.
- `results/docker/` contains raw outputs from the isolated, benign Docker TCP lab. The lab checks connectivity-state handling only; it does not test attacks or exploitability.
- The lab's “unreachable” state means all configured probes explicitly failed. A timeout is recorded as `unknown`.
- The protocol and interpretation are documented in `results/three_state_lab_protocol.md` and `results/topology_family_three_state_v3.md`.
- The Docker and synthetic evaluations address different questions: repeatability of the implemented probe-state handling versus a simulated release/withhold tradeoff under assumed probe quality.
- The gate is not a live production control. “Agreement” and “withheld” refer to the generated-topology policy reference, not observed security outcomes.

## Reproduction

Requires Python 3.10+ for the synthetic simulation. From this folder:

```powershell
cd src
python -m research.lab.run_topology_family_stress 100 20261225 topology_family_three_state_v3.json
```

The simulation uses Python's standard library. It writes the generated output under `src/research/results/`.

The Docker lab additionally requires Docker Desktop with Docker Compose available. From `src`:

```powershell
python -m research.lab.run_connectivity_experiment --rebuilds 10
```

This starts only the included project-owned containers on internal Docker networks. Do not substitute external or third-party targets.

## Contents

- `src/research/lab/run_topology_family_stress.py`: synthetic evaluation implementation.
- `src/app/services/risk_policy.py`: deterministic policy called by the simulation.
- `src/research/lab/`: isolated connectivity-lab source and configuration.
- `results/`: reports and raw outputs used for the manuscript's current evaluation.

## Prior work and limits

Evidence-to-attack-graph mapping has prior art, including Liu, Singhal, and Wijesekera (IEEE WIFS 2012), https://doi.org/10.1109/WIFS.2012.6412636. Saint-Hilaire et al. (2025) describe alert-enriched attack-defense graphs and countermeasure playbooks, https://doi.org/10.1016/j.jisa.2025.104266. EviGuard (2026) uses supported / contradicted / unknown evidence verification, network-reachability evidence, and an action gate, https://doi.org/10.3390/app16188925. These works rule out broad claims that evidence-to-graph mapping, three-state evidence, or action gating alone are new.

The candidate distinction is narrower: this artifact evaluates a fixed active-probe aggregation rule that preserves timeout outcomes as unknown, then measures both policy-disagreeing outputs withheld and policy-agreeing outputs withheld in a synthetic study. Whether this exact combination is sufficiently distinct is unconfirmed. The work does not establish real-world risk accuracy or operational benefit.

The literature review is targeted, not exhaustive or PRISMA-compliant. We could not locate publicly accessible full texts for Bánáti and Kail (2026), https://doi.org/10.1109/MIPRO70003.2026.11591792, or Joshi et al. (2026), https://doi.org/10.1109/ICBDML68582.2026.11544400; only their abstracts/metadata were checked. No detailed method comparison is claimed for them. Manual adjudication of all candidate records and complete citation chaining remain outstanding. See `results/literature_review_status.md` for the bounded screening record.

No license is granted in this repository. Public visibility permits inspection; ask the author before reusing or redistributing its code or materials.
