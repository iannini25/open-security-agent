---
id: "offensive-kali-toolchain-integration"
domain: "offensive"
title: "Kali toolchain integration: inventory, capability map and safe execution"
source_url: "https://www.kali.org/tools/"
source_version: "Kali Linux rolling (2026)"
retrieved_at: "2026-12-08"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1059"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1190"]
related_ids: ["offensive-tool-orchestration-matrix", "offensive-autonomous-multi-phase-orchestration", "offensive-oracle-execution-toolkit"]
---
# Kali toolchain integration: inventory, capability map and safe execution

## Control objective

Kali ships the offensive toolkit a Windows workstation does not. The orchestrator must know what is present before planning, and must execute each tool through one policy layer. `tools/arsenal/kali_map.py` inventories the host; `tools/arsenal/runner.py` is the only path to a process.

## Inventory

The map records name, phase, capability, path and version for every tool in the catalog, so a plan can skip absent tools and the report can state the coverage gap. Two hosts with different installs produce different plans — and that difference is part of the evidence.

## Execution policy

| Rule | Implementation |
| --- | --- |
| Scope is fail-closed | every target token in the arguments is resolved and checked against domains/CIDRs |
| Allowlist | only catalogued tools run; anything else is refused |
| Intrusive opt-in | sqlmap, hydra, medusa, nxc, impacket, smbclient and ssh-audit need `--allow-intrusive` and a cap |
| Intrusive argument allowlist | an intrusive tool may only use the flags listed for it in `INTRUSIVE_ARGS`; anything else is refused, and a tool with no entry (such as `impacket-*`) does not run at all |
| Flag denylist | second layer: `--dump`, `--os-shell`, `--file-write`, `-T5`, flood and bulk verbs are refused in any tool |

### What the intrusive path may be told to do

Denylists lose: a destructive flag nobody listed (or an alias, or `-c`/`@file` indirection) passes a denylist. The intrusive path therefore runs only allowlisted invocations, and the denylist stays as a second layer.

| Tool | Allowed without a value | Allowed with one value | Bare words |
| --- | --- | --- | --- |
| `sqlmap` | `--batch`, `--flush-session` | `-u`/`--url`/`--data` (the target), `--level=1`, `--risk=1`, `--technique=B/BE/BES/BT`, `--threads=1..4` | 0 |
| `hydra` | `-f`, `-V`, `-q` | `-l`, `-p`, `-s`, `-t=1..2`, `-w=1/5/10` | 2 (host, service) |
| `medusa` | `-f`, `-v` | `-h`, `-u`, `-p`, `-M`, `-n`, `-t=1..2` | 0 |
| `nxc`, `crackmapexec` | — | `-u`, `-p`, `-H`, `-d`, `--local-auth` | 2 (protocol, target) |
| `smbclient` | — | `-U`, `-c=ls/dir` | 1 |
| `ssh-audit` | `-1`, `-2`, `-j`, `-n`, `-v` | `-p`, `-t` | 1 |

Refused this way: `--tamper`, `--sql-query`, `--eval`, `--os-cmd`, `-c` config files, `@file` response files, hydra `-P` wordlists, and any flag added to a tool after this list was written. Every refusal is written to `audit.jsonl` with the same shape as a scope refusal, and its `refusals` entry names the tool and the argument.
| Budget | `--max-runs`, `--time-budget`, kill file checked before each step |
| Evidence | stdout/stderr captured, hashed, appended to `audit.jsonl` with timestamp, command and refusals |
| Redaction | credential headers redacted before writing |

## Platform note

The same orchestrator runs on a host without the Kali tools: the map reports them missing, the plan omits their steps, and the report records the gap. This is preferable to a hard failure and keeps the engagement reproducible on another host.

## Referências

- [Kali tools](https://www.kali.org/tools/)
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
