---
id: "detection-offensive-step-telemetry"
domain: "detection"
title: "Telemetry for every offensive step: what a defender must see"
source_url: "https://github.com/SigmaHQ/sigma-specification"
source_version: "Sigma v2 / OCSF / ECS / MITRE ATT&CK v20.1"
retrieved_at: "2026-12-08"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1046", "T1110", "T1190", "T1021.002"]
related_ids: ["detection-detection-contract", "detection-sigma-logsource-validation", "offensive-tool-orchestration-matrix", "offensive-kali-toolchain-integration", "purple-control-countermeasures"]
---
# Telemetry for every offensive step: what a defender must see

## Control objective

An offensive step that leaves no telemetry is a blind spot, and a step whose telemetry exists but has no rule is an unobserved control. This note is the defensive counterpart of the offensive tool matrix: for each step the orchestrator can run, state the source that records it, the detection that should fire and the expected signal, so the Purple phase can test coverage instead of assuming it.

## Step to telemetry

| Offensive step | Telemetry source | Detection family | Expected signal |
| --- | --- | --- | --- |
| `nmap` / `masscan` port sweep | firewall or VPC flow logs, IDS | port-scan | many SYNs across ports from one source in a short window |
| `httpx` / `whatweb` / `wafw00f` | web access log, WAF | web-fingerprint | sequential probes with tool user-agent, low rate, many 404 |
| `nuclei` | web access log, WAF, app log | web-scan | template user-agent, known payload paths, burst of 4xx |
| `ffuf` / `feroxbuster` / `gobuster` | web access log, WAF | content-discovery | high rate of 404/403 across paths; stable user-agent |
| `nikto` | web access log | web-scan | scan paths and user-agent, sequential 404 |
| `katana` crawl | web access log | web-scan | breadth-first navigation, many distinct URLs per session |
| `sqlmap` | WAF, web log, DB audit | sqli | boolean/time payloads, repeated parameter probes, error patterns |
| `hydra` / `medusa` | auth log, IdP, app log | brute-force | failed logins per user/IP above baseline; lockout events |
| `nxc` / `impacket` / `smbclient` | DC and server logs (4624, 4625, 4672, service creation) | smb-lateral | network logons with NTLM, service creation, admin share access |
| `subfinder` / `amass` (passive) | DNS resolver logs, CT monitors | dns-enum | may be entirely passive; monitor CT and resolver cache |
| TLS scan (`sslscan`/`testssl`) | TLS handshake metrics, WAF | tls-scan | repeated handshakes with varied ciphers/protocols |

## Detection contract per family

For each family, the rule must name its logsource (`category`/`product`/`service`), required fields, baseline, threshold and owner. A family with no rule is a **detection gap** that belongs in the report next to the finding it failed to observe.

## Testing coverage

Feed the orchestrator ledger to `tools/defense/coverage.py`: each observation is mapped to a family and checked against the rule inventory. The output is a covered/gap matrix — the Purple phase retest.

## Referências

- [Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [OCSF](https://schema.ocsf.io/)
- [MITRE ATT&CK v20.1](https://attack.mitre.org/)
