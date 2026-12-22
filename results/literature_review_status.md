# Literature review status

Review question: how have cyber-twin and attack-graph studies represented measured or uncertain reachability, and how have those observations affected security recommendations, including the cost of withholding them?

## Scope and status

The targeted related-work review for this study is complete within its stated scope. It is not an exhaustive systematic review and does not claim PRISMA compliance. The Scopus files available for screening contain 153 records: 31 were advanced as potentially relevant and 122 were provisionally excluded using keyword-assisted title/abstract screening. The exact query, filters, and search-results provenance were not retained, and not every provisional exclusion was manually adjudicated. Full Web of Science and complete cross-database citation-chain exports are unavailable. These limits do not prevent a bounded related-work section, but the counts must not be presented as exhaustive coverage or proof of no prior work.

## Closest checked prior work

- Liu, Singhal, and Wijesekera (2012), “Mapping Evidence Graphs to Attack Graphs,” DOI [10.1109/WIFS.2012.6412636](https://doi.org/10.1109/WIFS.2012.6412636): direct prior work on evidence-to-attack-graph mapping.
- Saint-Hilaire et al. (2025), “A real-time automated attack-defense graph generation approach,” DOI [10.1016/j.jisa.2025.104266](https://doi.org/10.1016/j.jisa.2025.104266): full text checked. It maps monitored alerts to logical attack graphs and selects/instantiates countermeasure playbooks. Its two-use-case evaluation and reported limits are summarized in the project literature review; it does not establish CyberTwin's exact active-probe aggregation experiment.
- Zhou, Lei, and Yang (2026), “EviGuard: Machine-Verifiable Evidence Grounding for LLM-Based Industrial Incident Reasoning,” DOI [10.3390/app16188925](https://doi.org/10.3390/app16188925): full text checked. It uses supported / contradicted / unknown claim verification, network-reachability evidence, and an action gate. Three-state evidence handling and action withholding are therefore prior art in general.
- Augustin et al. (2015), “Timeouts: Beware Surprisingly High Delay,” [IMC paper](https://conferences.sigcomm.org/imc/2015/papers/p303.pdf): supports treating a timeout as ambiguous rather than conclusive evidence of unreachability.

## Access limitation

Some potentially relevant records could only be checked at abstract/metadata level because we could not locate publicly accessible full texts. No detailed method comparison or claim about absent features is made for those records.

## Bounded interpretation

The candidate evaluation question is whether a fixed active-probe aggregation rule that maps timeout outcomes to unknown can be characterized together with both policy-disagreeing outputs withheld and policy-agreeing outputs withheld. This is a possible narrow distinction, not confirmed novelty. The synthetic agreement is against generated-topology policy labels, not real-world risk outcomes. No “first,” “unique,” or exhaustive-review claim is supported.

## Optional extensions beyond this completed scope

The review could be expanded by retrieving close-prior-art full texts that were not found openly, manually checking all provisional exclusions, completing backward/forward citation chaining with consistent provenance, and adding an independent screener. Those steps are required only if a future version claims exhaustive or systematic coverage; they are not represented as completed here.

In the paper, describe this as a targeted related-work review and retain the access and screening limitations above.
