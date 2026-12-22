# Literature review status

Review question: how have cyber-twin and attack-graph studies represented measured or uncertain reachability, and how have those observations affected security recommendations, including the cost of withholding them?

## Scope and status

This is a targeted review, not an exhaustive systematic review and not a PRISMA review. The Scopus files available for screening contain 153 records: 31 were advanced as potentially relevant and 122 were provisionally excluded using title/abstract screening. The exact query, filters, and search-results provenance were not retained, and the exclusions have not all been manually checked. Full Web of Science and complete cross-database citation-chain exports are unavailable. Do not interpret these counts as a complete search or a verified no-match result.

## Closest checked prior work

- Liu, Singhal, and Wijesekera (2012), “Mapping Evidence Graphs to Attack Graphs,” DOI [10.1109/WIFS.2012.6412636](https://doi.org/10.1109/WIFS.2012.6412636): direct prior work on evidence-to-attack-graph mapping.
- Saint-Hilaire et al. (2025), “A real-time automated attack-defense graph generation approach,” DOI [10.1016/j.jisa.2025.104266](https://doi.org/10.1016/j.jisa.2025.104266): full text checked. It maps monitored alerts to logical attack graphs and selects/instantiates countermeasure playbooks. Its two-use-case evaluation and reported limits are summarized in the project literature review; it does not establish CyberTwin's exact active-probe aggregation experiment.
- Zhou, Lei, and Yang (2026), “EviGuard: Machine-Verifiable Evidence Grounding for LLM-Based Industrial Incident Reasoning,” DOI [10.3390/app16188925](https://doi.org/10.3390/app16188925): full text checked. It uses supported / contradicted / unknown claim verification, network-reachability evidence, and an action gate. Three-state evidence handling and action withholding are therefore prior art in general.
- Augustin et al. (2015), “Timeouts: Beware Surprisingly High Delay,” [IMC paper](https://conferences.sigcomm.org/imc/2015/papers/p303.pdf): supports treating a timeout as ambiguous rather than conclusive evidence of unreachability.

## Abstract-only records

We could not locate publicly accessible full texts of the following close 2026 papers during screening. Only publisher/public metadata and abstracts were checked; no detailed method comparison or statement about absent features is made:

- Bánáti and Kail, “Enriched Attack Graphs as a Research Backbone for Cyber Ranges,” DOI [10.1109/MIPRO70003.2026.11591792](https://doi.org/10.1109/MIPRO70003.2026.11591792).
- Joshi et al., “Contextual Zero Day Attack Simulation and QoS Driven Resilience Engineering for Multi Cloud Systems,” DOI [10.1109/ICBDML68582.2026.11544400](https://doi.org/10.1109/ICBDML68582.2026.11544400).

## Bounded interpretation

The candidate evaluation question is whether a fixed active-probe aggregation rule that maps timeout outcomes to unknown can be characterized together with both policy-disagreeing outputs withheld and policy-agreeing outputs withheld. This is a possible narrow distinction, not confirmed novelty. The synthetic agreement is against generated-topology policy labels, not real-world risk outcomes. No “first,” “unique,” or exhaustive-review claim is supported.

## Remaining review work

1. Retrieve and compare the two abstract-only full texts if lawful access becomes available.
2. Manually adjudicate candidate records and check provisional exclusions for false negatives.
3. Complete backward/forward citation chaining with a consistent source and record exact search provenance.
4. Have an independent reviewer check screening if the manuscript is to claim a systematic review.

Until those steps are completed, describe the review as targeted and state the full-text access limitation.
