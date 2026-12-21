# Frozen lab protocol: three-state reachability evidence gate

Status: protocol draft, not executed. Freeze this before collecting evaluation observations. This evaluates whether a decision rule handles measured reachability evidence in a controlled network; it does not test exploitability or real-world asset risk.

## Question and estimand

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

## Frozen gate

For each candidate recommendation, enumerate the modeled path(s) and probe-required directed edges. Release only when every required edge is `reachable`. Withhold and label `contradicted` if any required edge is `unreachable`; withhold and label `insufficient evidence` if no edge is unreachable but at least one is `unknown`. Keep these outcomes distinct. This gate is deliberately conservative and must not be tuned using evaluation outcomes.

## Design

Use only the isolated, internal Docker Compose lab. Conditions: baseline known topology; each individual edge removed in turn; a reproducible timeout-burst condition; and a clean recovery condition. Run at least 10 independent full lab rebuilds per condition. Randomize pair order with a recorded seed. Record Compose/image hashes, topology, probe deadline, attempt outcomes, timestamps, and cleanup status. Measure whether baseline and each intentional change are classified as expected; report all replicates and uncertainty intervals across rebuilds. Do not count repeated probes from one container instance as independent lab rebuilds.

## Current implementation gap

The probe runner and relay preserve timeout, command failure, malformed output, and mixed evidence as `unknown`; repeated observations are retained and summarized conservatively. Ten independent Compose rebuilds completed with a 15-second deadline, deterministic 16-second delay, one-edge alternate-route condition, and split relay-graph condition. All ten reproduced baseline 12 reachable, timeout 1 unknown, one-edge 12 reachable, and split 6 reachable / 6 unreachable / 0 unknown. The split is a controlled relay-graph condition, not a physical production-network partition. Historical results remain distinct and must not be relabeled.

## Decision rule for interpretation

A successful controlled result supports only that the implementation classifies this lab's engineered connectivity changes under the stated failure injection. It does not show risk-ranking accuracy, attack prediction, organizational benefit, novelty, or publication likelihood. If unknown handling fails to improve unsupported-release rate without unacceptable supported-withholding, revise or abandon the gate before making a research claim.
