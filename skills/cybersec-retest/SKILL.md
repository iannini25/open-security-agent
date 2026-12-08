---
name: cybersec-retest
description: "Validate approved corrections and separately assess detection coverage."
---

# Detection and regression retest

1. Record the revision, evidence, control property and normal test identifier. Compare equivalent conditions before and after a change.
2. Use supplied synthetic events to check intended detection behavior and report telemetry gaps. Keep the application control and alerting result distinct.
3. Record which observations still require review. A missing scanner candidate alone does not close a finding.

## Reference material

- [Detection contract for portable SIEM rules](references/detection-detection-contract.md)
- [Sigma, SIEM and telemetry quality](references/detection-sigma-quality.md)
- [Timelines from disk, memory, and logs](references/forensics-timeline.md)
- [Residual risk reports, retests and coverage metrics](references/governance-evidence-reporting.md)
- [Ransomware resilience and incident response](references/detection-ransomware-resilience-incident-response.md)
- [Agentic SOC triage: OCSF alert fusion, hash-chained ledgers and human-gated containment](references/detection-agentic-soc-alert-fusion-and-auto-defense.md)
- [Telemetry for every offensive step: what a defender must see](references/detection-offensive-step-telemetry.md)
