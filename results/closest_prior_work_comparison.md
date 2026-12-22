# Full-text comparison of two close papers

This note compares the two supplied conference papers with the CyberTwin artifact's implemented probe-state and synthetic policy-gate evaluations. It describes the papers' stated scope and reported work; it does not make a priority claim.

## Bánáti and Kail (2026)

**Paper:** “Enriched Attack Graphs as a Research Backbone for Cyber Ranges,” 49th MIPRO ICT and Electronics Convention, pp. 782–787. DOI: [10.1109/MIPRO70003.2026.11591792](https://doi.org/10.1109/MIPRO70003.2026.11591792).

The paper proposes aligning design-time attack graphs with cyber-range exercise traces, telemetry, and defensive actions. Its graph model is time-dependent; patching, isolation, and access-control changes may update transition feasibility and reachability. It also proposes evaluation measures including reachability reduction and path-suppression effectiveness.

The paper explicitly states that its attack-graph and cyber-range systems currently operate independently and that an automated execution-to-graph feedback loop is not yet implemented. Its contribution is a framework and research direction, not a reported implementation of timeout-aware active probing or a measured recommendation release/withhold gate. Its proposed path-suppression measures are relevant conceptual prior work, so CyberTwin should describe its own evaluation narrowly as probe-state handling and the paired cost of withholding policy outputs.

## Joshi et al. (2026)

**Paper:** “Contextual Zero Day Attack Simulation and QoS Driven Resilience Engineering for Multi Cloud Systems,” 2nd International Conference on Big Data and Machine Learning, pp. 1–5. DOI: [10.1109/ICBDML68582.2026.11544400](https://doi.org/10.1109/ICBDML68582.2026.11544400).

The paper presents a five-part multi-cloud framework: contextual zero-day attack-graph generation using identity, network reachability, orchestration policy, and service dependencies; telemetry-based validation; a QoS digital twin; CVaR-based resilience optimization; and an explainability/provenance ledger. It reports a controlled testbed with three cloud environments and 142 services, along with attack-path, QoS, tail-risk, and explainability metrics. The conclusion calls for production-telemetry and longer-duration deployment studies.

The full text does not specify a repeated active-probe protocol or a reachable / explicit-unreachable / timeout-as-unknown state mapping. Its central question is simulated zero-day impact on multi-cloud QoS and resilience; CyberTwin's evaluated question is how active TCP probe outcomes affect release or withholding of a modeled risk band. The Joshi paper reports numerical results, but its five-page description does not provide enough testbed, attack-case, and comparator detail for this artifact to independently reproduce those values; refer to them as the paper's reported results, not as independently validated facts.

## Implication for this artifact

These papers cover exercise-enriched attack-graph concepts, dynamic reachability under defense, and context-aware multi-cloud zero-day/QoS analysis. The artifact's stated evidence remains narrower: ten isolated Docker rebuilds and a 28,800-case synthetic study of a fixed probe aggregation and output-gating policy. Synthetic agreement is against generated-topology policy labels, not operational or exploitability ground truth. Do not claim real-world risk accuracy or imply that the papers' broader research areas are absent from prior work.
