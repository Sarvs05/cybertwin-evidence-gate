# Three-state topology-family stress test v3

Run from `backend/`:

```powershell
..\venv\Scripts\python.exe -m research.lab.run_topology_family_stress 100 20261225 topology_family_three_state_v3.json
```

Raw output: [topology_family_three_state_v3.json](results/topology_family_three_state_v3.json).

## Change from v2

The simulator now labels every missed true edge as `unknown`, including independent false negatives outside timeout bursts. A non-detected absent edge is negative under the assumed specificity model; false-positive observations remain positive. This is a synthetic observation model, not calibration of a real scanner. The run contains 28,800 cases across eight selected graph families, 100 realizations per family, four model conditions, three assumed probe qualities, and three probe modes.

## Moderate assumed probe quality

Each row has 3,200 cases. Coverage is the share of model outputs released; agreement is with the generated-topology policy output among released cases.

| Probe mode | Model agreement | Probe-only agreement | Bayesian agreement | Strict gate coverage / agreement | Decision gate coverage / agreement | Model errors withheld / correct outputs withheld |
|---|---:|---:|---:|---:|---:|---:|
| Independent errors | 96.03% | 95.75% | 95.13% | 75.69% / 99.92% | 92.19% / 99.90% | 124 / 126 |
| Source timeout batch | 96.03% | 95.13% | 96.25% | 72.28% / 99.87% | 91.53% / 99.90% | 124 / 147 |
| Target timeout batch | 96.03% | 95.37% | 95.25% | 72.88% / 99.96% | 91.69% / 99.93% | 125 / 141 |

The decision gate withheld both incorrect outputs and correct outputs. These agreement values compare policies against generated topology passed through the existing policy, not real risk or exploitability. Probe sensitivity/specificity, graph families, and timeout bursts are assumed. The Bayesian baseline uses oracle-known generated graph density as its prior. No result establishes real-world utility, novelty, or superiority to calibrated methods.

## Interpretation

Compared with v2, the corrected false-negative semantics reduce released coverage at moderate quality from 91.78–92.41% to 91.53–92.19%, while reported released agreement remains 99.90–99.93% for the decision gate. This is a change within the same synthetic setup, not independent validation. Real scanner calibration, genuine network observations, external expert assessment, and stronger prior-art screening remain outstanding.
