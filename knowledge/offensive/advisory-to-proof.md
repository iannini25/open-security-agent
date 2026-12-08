---
id: "offensive-advisory-to-proof"
domain: "offensive"
title: "From advisory to proof: N-day research without false positives"
source_url: "https://www.first.org/cvss/v4.0/specification-document"
source_version: "CVSS v4.0 / EPSS / CISA KEV / OSV / GHSA"
retrieved_at: "2026-12-08"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1395"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V15"]
attack_ids: ["T1190", "T1210"]
related_ids: ["governance-cve-prioritization", "offensive-active-enumeration-service-discovery", "offensive-blackbox-candidate-verification-oracles", "offensive-reporting-severity-retest", "supply-chain-advisory-freshness"]
---
# From advisory to proof: N-day research without false positives

## Control objective

A version banner is not a vulnerability. The gap between "the host reports product X 1.2.3" and "CVE-2026-0000 is present and reachable" is where most scanner noise is born: backported fixes, a component present but unused, a vulnerable function never reached, or a version string that does not match the advisory's affected range.

The objective: every N-day candidate is promoted only when the **advisory**, the **effective version**, the **prerequisite** and the **reachability** all line up, and a **non-destructive oracle** shows the condition in this configuration.

## The chain

1. **Fingerprint** the product and the *effective* version: banner, headers, error pages, file hashes, package metadata, SBOM. Distinguish the base version from the distribution build (`1.2.3-1ubuntu2`).
2. **Match the advisory**: NVD, OSV, GHSA, vendor advisory, distro tracker. Read the affected range and the fixed version. A CPE match alone is not proof.
3. **Check the fix was not backported**: distro security trackers and changelogs state whether the CVE patch was applied to the shipped build.
4. **Check the prerequisite**: authentication, configuration flag, module enabled, network exposure, feature in use. The advisory's "affected" is conditional on these.
5. **Check reachability**: is the vulnerable function reachable from the observed surface? A library present but never called is not a finding.
6. **Review the public proof**: read the PoC or advisory test to design a **safe, minimal** oracle (differential, state/canary, OOB, timing). Do not run destructive or weaponized payloads.
7. **Run the oracle** and record the verdict: `confirmed`, `refuted` (which prerequisite failed) or `unresolved` (what evidence is missing).
8. **Score honestly**: CVSS v4.0 vector with the environmental metrics that apply; add EPSS/KEV only as context, never as severity.

## False-positive gates

| Gate | Disproof |
| --- | --- |
| CPE match only | effective version not in the affected range, or build includes the fix |
| Version string from a header | version confirmed by package metadata/SBOM or an authenticated read |
| Component present | function not called, module disabled, or endpoint unreachable |
| Prerequisite absent | authentication/configuration required but not available; record as `unresolved` |
| Scanner signature | the signature is generic (a banner regex) and reproduces on a patched build |

## Evidence to keep

Advisory identifier and URL, affected range, fixed version, effective version read, prerequisite observation, oracle command and output, timestamp, and the verdict. A finding without the advisory reference and the effective version is a hypothesis.

## Related

- Prioritization with CVSS/EPSS/KEV/SSVC: `governance-cve-prioritization`.
- Verification oracle execution: `offensive-oracle-execution-toolkit`.
- Candidate ledger: `offensive-blackbox-scanner-surface-ledger`.

## Referências

- [NVD](https://nvd.nist.gov/)
- [OSV](https://osv.dev/)
- [GitHub Advisory Database](https://github.com/advisories)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/)
