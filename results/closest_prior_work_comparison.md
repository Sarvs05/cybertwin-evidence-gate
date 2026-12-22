# Close Prior-Work Comparison

This note summarizes the implications of the seven Scopus close candidates for the CyberTwin study. Candidate-level methods and access limitations are detailed in `scopus_close_candidate_review.md`.

The full-text review confirmed that evidence-to-attack-graph mapping and three-valued evidence/action gating already have prior art. Al-Araji et al. simulate policy-aware attack graphs using firewall, RBAC, and IDS/IPS semantics. Kövesi et al. generate STIX/Neo4j attack graphs alongside Terraform-based cyber-range infrastructure and conservatively assume reachability when configuration is ambiguous. Mohammed evaluates offline communication-flow graph rankings and explicitly limits operational claims. These are close relationships for the paper's framing.

The comparison did not identify repeated active TCP probes aggregated as reachable, explicitly unreachable, or timeout-as-unknown together with separate counts for disagreeing and agreeing policy outputs withheld. That observation is limited by missing Scopus query/filter provenance and incomplete forward citation chains; it does not establish priority or absence of prior work.
