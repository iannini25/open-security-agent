---
id: "offensive-autonomous-multi-phase-orchestration"
domain: "offensive"
title: "Autonomous multi-phase orchestration: black, grey and white box in one loop"
source_url: "https://csrc.nist.gov/pubs/sp/800/115/final"
source_version: "NIST SP 800-115 / OWASP WSTG 4.2 / MITRE ATT&CK v20.1"
retrieved_at: "2026-12-08"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1059", "CWE-284"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1190", "T1078"]
related_ids: ["offensive-autonomous-pentest-agent-architecture", "offensive-tool-orchestration-matrix", "offensive-blackbox-candidate-verification-oracles", "offensive-oracle-execution-toolkit", "detection-detection-contract"]
---
# Autonomous multi-phase orchestration: black, grey and white box in one loop

## Control objective

The engagement should not depend on the operator remembering the next tool. The orchestrator plans each phase from what is installed, runs every step through the scope-enforcing runner, and leaves a ledger that closes. The three phases answer different questions and must not be mixed:

| Phase | Question | Input | Tools |
| --- | --- | --- | --- |
| **Black box** | what is reachable and observable from outside? | scope + target | nmap, httpx, nuclei, ffuf, nikto, katana, whatweb, wafw00f |
| **Grey box** | what changes when a valid identity is used? | black-box evidence + credentials | authenticated ffuf/curl, authz differential |
| **White box** | what is reachable in the code and configuration? | repository/artifacts | `assess`, `route-audit`, `taint-slice`, `crypto-inventory` |

## The loop

1. **Plan** — read the installed-tool map (`tools/arsenal/kali_map.py`) and emit only the steps whose tool exists. A missing tool is a gap in the report, not a crash.
2. **Gate** — every step passes the runner (`tools/arsenal/runner.py`): scope check, tool allowlist, per-tool argument allowlist for intrusive tools, flag denylist, budget, kill file, timeout.
3. **Run** — capture stdout/stderr, hash the output, append to the append-only audit log.
4. **Normalize** — turn tool output into ledger rows with asset, observation, hypothesis.
5. **Verify** — a `pending` row is only closed by an oracle (`offensive-oracle-execution-toolkit`), never by the tool's own claim.
6. **Expand** — a confirmed capability unlocks adjacent tests (chain catalog), within the depth budget.
7. **Close** — every in-scope surface ends `confirmed`, `refuted` or `unresolved` with evidence.

## Phase transitions

- Black → grey requires a valid identity supplied by the owner and a written statement of what the identity may access. The grey phase reuses the black-box surface and replays it with the credential; the differential between anonymous and authenticated responses is the evidence.
- Grey → white requires the repository or an exported configuration. The white-box phase answers reachability questions the black box cannot: is the vulnerable function called? Is the route authorized? Is the crypto primitive used?
- A finding may move between phases; the ledger keeps the phase reference so the retest repeats the same steps.

## Safety invariants

- The authorization record is the boundary; the orchestrator refuses a target outside it before the first socket.
- Intrusive tools (sqlmap, hydra, impacket, nxc) are opt-in and capped; the default profile is recon and discovery.
- Credentials are kept out of the report and redacted in the audit log.
- The kill file stops the loop before the next step; the budget stops it after N runs.
- No destructive verb is implemented in the runner; a data-changing test requires an explicit, separate approval.

## Implementation

- `tools/arsenal/runner.py` — scope, allowlist, denylist, audit, evidence hash.
- `tools/arsenal/kali_map.py` — installed-tool inventory and capability map.
- `tools/arsenal/orchestrator.py` — phase planner and loop (`--mode recon|black|grey|white|full`).
- `tools/oracles/oracle.py` — the verification step.

## Referências

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE ATT&CK](https://attack.mitre.org/)
