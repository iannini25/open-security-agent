---
name: cybersec-offensive
description: "Plan and run an authorized penetration test: scope, recon, enumeration, exploitation methodology, Active Directory and cloud paths, and evidence-based reporting."
---

# Offensive security and penetration testing (authorized)

1. **Confirm authorization first.** Run no active step without a written authorization that names the in-scope assets, the window and the permitted techniques. Treat a missing, expired or ambiguous authorization, or an out-of-scope target, as a hard stop, and record the authorization reference against every action.
2. **Work the engagement lifecycle.** Map the attack surface by passive recon, enumerate and validate rather than only scan, then test each applicable technique class against the notes below: web, credential access, privilege escalation, lateral movement, Active Directory and cloud identity. Separate proving a weakness exists from exploiting it, and get explicit approval before any destructive or data-changing step.
3. **Keep evidence, not payloads.** Capture the minimal, non-destructive proof for each finding (a reachable path, a misconfiguration, a safe request and response), never a raw secret or a destructive payload. Map each finding to CWE, MITRE ATT&CK and OWASP, and score it with CVSS v4.0.
4. **Pair every offensive note with its defensive controls.** Each note carries detection and mitigation; cross-reference the review skills (`cybersec-web-api`, `cybersec-infrastructure`, `cybersec-ai-mcp`) and the detection notes so a finding ships with its fix and its detection.
5. **Report and retest.** Write each finding as a reproducible claim with remediation, re-run the exact reproduction after the fix, and keep the whole deliverable tied to the authorization record.

**Black-box execution loop.** After scope is set and scanners start returning candidates, switch to [`cybersec-blackbox-pentest`](../cybersec-blackbox-pentest/SKILL.md): it turns each candidate into an oracle-verified verdict, expands confirmed steps into chains, and closes the surface ledger with evidence. A scanner hit is a hypothesis there, never a finding.

## Reference material

- [Authorized penetration testing: scope, rules of engagement and safety](references/offensive-engagement-authorization-scope.md)
- [Reconnaissance and attack-surface mapping](references/offensive-reconnaissance-attack-surface.md)
- [Active enumeration, service discovery and vulnerability validation](references/offensive-active-enumeration-service-discovery.md)
- [Web application assessment: the OWASP testing methodology](references/offensive-web-application-assessment.md)
- [Broken access control: route-table extraction and neighbour-difference auditing](references/offensive-access-control-route-auditing.md)
- [Source-to-sink taint slicing for injection review](references/offensive-source-to-sink-taint-slicing.md)
- [Credential access: password attacks, dumping and relay](references/offensive-credential-access-password-attacks.md)
- [Privilege escalation on Linux and Windows](references/offensive-privilege-escalation.md)
- [Lateral movement, pivoting and network segmentation](references/offensive-lateral-movement-pivoting.md)
- [Active Directory and Entra ID attack paths](references/offensive-active-directory-attack-paths.md)
- [Cloud identity and privilege escalation paths](references/offensive-cloud-identity-escalation.md)
- [Penetration test reporting: evidence, severity and retest](references/offensive-reporting-severity-retest.md)
- [Architecture of a safe autonomous penetration-testing agent](references/offensive-autonomous-pentest-agent-architecture.md)
- [White-box reachability analysis, hypothesis task trees and disproof gates](references/offensive-white-box-reachability-hypothesis-trees.md)
- [Using public offensive-security reference corpora responsibly](references/offensive-reference-corpora.md)
- [From advisory to proof: N-day research without false positives](references/offensive-advisory-to-proof.md)
