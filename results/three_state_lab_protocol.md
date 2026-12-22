# Executed Docker protocol and result scope: three-state reachability evidence gate

Status: completed implementation-reproducibility experiment. This document preserves the original protocol intent and records how the completed experiment differed from it. It evaluates relay-reported reachability states in a controlled Docker lab; it does not test exploitability or real-world asset risk.

## Overall study question and estimands

The following question describes the broader study. The Docker experiment below checks whether the relay observations are classified as intended; the synthetic experiment separately evaluates gate coverage and agreement. The Docker runs do not estimate the gate's real-world effect.

For a recommendation generated from a known lab topology, does a gate based on timestamped reachability probes reduce recommendations contradicted by the measured topology, and what fraction of reference-supported recommendations does it withhold?

Report these separately:

- **Unsupported recommendation release rate:** released recommendations whose required path is absent in the ground-truth lab topology / all released recommendations.
- **Supported recommendation withholding rate:** withheld recommendations whose required path exists in ground truth / all recommendations supported by ground truth.
- **Coverage:** released recommendations / all candidate recommendations.
- Also report probe state counts, contradictions, timeout/unknown rates, and results by topology/failure condition. Do not call a path “exploitable.”

The reference here is only the explicitly configured lab topology and the deterministic policy output. “Supported” means consistent with that reference, not verified security risk.

## Evidence states

Store each probe attempt as one of:

- `reachable`: the expected end-to-end challenge/response completed before the fixed deadline.
- `unreachable`: an explicit, complete negative response was received from the probe service. A timeout, missing process, Docker exec error, or malformed output is never negative evidence.
- `unknown`: deadline exceeded, process/container failure, malformed/missing response, or otherwise incomplete observation.

For one directed pair, run five attempts in a randomized order within each condition. Aggregate to `reachable` only when at least four attempts succeed and none are unknown; aggregate to `unreachable` only when all five return explicit negative responses; otherwise aggregate to `unknown`. Preserve raw attempt results. If a condition-level health check fails, mark its affected pairs unknown and rerun the whole condition only as a separately recorded replicate; never silently replace failed observations.

## Gate definition used by the synthetic evaluation

For each candidate recommendation, enumerate the modeled path(s) and probe-required directed edges. Release only when every required edge is `reachable`. Withhold and label `contradicted` if any required edge is `unreachable`; withhold and label `insufficient evidence` if no edge is unreachable but at least one is `unknown`. Keep these outcomes distinct. This gate is deliberately conservative and must not be tuned using evaluation outcomes.

## Earlier planned design

Use only the isolated, internal Docker Compose lab. Conditions: baseline known topology; each individual edge removed in turn; a reproducible timeout-burst condition; and a clean recovery condition. Run at least 10 independent full lab rebuilds per condition. Randomize pair order with a recorded seed. Record Compose/image hashes, topology, probe deadline, attempt outcomes, timestamps, and cleanup status. Measure whether baseline and each intentional change are classified as expected; report all replicates and uncertainty intervals across rebuilds. Do not count repeated probes from one container instance as independent lab rebuilds.

## Completed Docker experiment

Ten independent full Compose rebuilds were completed. Each rebuild recorded the baseline, one deterministic 16-second delay against a 15-second probe deadline, removal of one adjacency while an alternate route remained, and a controlled split-relay condition. Each condition used five attempts per ordered pair. All ten rebuilds reproduced the same aggregate outcomes: baseline, 12 reachable pairs; injected delay, one unknown pair; alternate-route condition, 12 reachable pairs; split-relay condition, six reachable and six explicitly unreachable pairs, with no unknown pairs. Direct probes of the removed adjacency were unknown in both directions because no completed explicit negative response was returned.

The split-relay condition blocked selected relay requests while the relay containers stayed running. It was not a physical network partition. The “unreachable” outcome therefore means explicit negative response under this fixture's relay protocol, not general network or service unreachability.

The raw outputs for the ten rebuilds are in `results/docker/`. They retain the probe attempts and per-run creation time. The runner probes ordered pairs in its fixed iteration order; it does not randomize probe order or record per-probe timestamps. The completed run set did not test every edge removal, a separate clean-recovery condition, or the synthetic recommendation gate. It does not report uncertainty intervals across rebuilds. Those items in the earlier planned design were not completed and must not be inferred from these results.

The synthetic experiment separately evaluates policy agreement and gate coverage under stipulated graph and probe models. The Docker run does not calibrate those simulated probe rates or validate the synthetic gate against production risk.

## Decision rule for interpretation

A successful controlled result supports only that the implementation classifies this lab's engineered connectivity changes under the stated failure injection. It does not show risk-ranking accuracy, attack prediction, organizational benefit, novelty, or publication likelihood. If unknown handling fails to improve unsupported-release rate without unacceptable supported-withholding, revise or abandon the gate before making a research claim.
