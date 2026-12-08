---
id: "offensive-oracle-execution-toolkit"
domain: "offensive"
title: "Oracle execution toolkit: running the verification step safely"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG v4.2 / NIST SP 800-115 / CVSS v4.0"
retrieved_at: "2026-12-08"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-697", "CWE-1164"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1190"]
related_ids: ["offensive-blackbox-candidate-verification-oracles", "offensive-blackbox-scanner-surface-ledger", "offensive-blackbox-test-matrix", "offensive-blackbox-false-positive-elimination"]
---
# Oracle execution toolkit: running the verification step safely

## Control objective

`offensive-blackbox-candidate-verification-oracles` defines the oracle classes; this note defines the **execution** step. A ledger row is `pending` until an operator runs a deterministic test. `tools/oracles/oracle.py` implements the common classes with the Python standard library only, so the loop can be closed without a third-party tool and without the model producing the verdict.

The objective: every pending row can be run, repeated and attached to evidence — with the safety gates applied by code, not by the operator's discipline.

## What the toolkit implements

| Command | Oracle class | Decides | Minimal proof |
| --- | --- | --- | --- |
| `diff` | differential / control-comparison | the response changes when one variable changes | baseline vs variant: status, length, body hash, time; volatile tokens normalized |
| `timing` | timing | execution time depends on the injected condition | N samples, median, spread; compare with a control |
| `oob` | out-of-band | the target processed the payload | loopback listener, unique token per test, callback correlation |
| `authz` | differential (two identities) | object/function authorization differs between principals | two authorized headers, same request |
| `redirect` | control-comparison | a redirect leaves the scope | hop-by-hop trace, out-of-scope hop flagged |
| `tls` | inventory | protocol, cipher and certificate posture | handshake read only |
| `banner` | inventory | service identity | connect and read banner only |
| `dispatch` | workflow | which oracle command a pending ledger row needs | reads the ledger, prints the command |

## Safety gates enforced by the code

1. `--authorized` is a required attestation on every active command.
2. `--scope` names the allowed hosts; out-of-scope URLs and non-HTTP schemes are refused before any socket is opened.
3. `--max-requests` and `--rate` bound the run; the loop refuses an unbounded test.
4. Only `GET`/`HEAD`/`OPTIONS` are accepted by default. No destructive verb is implemented.
5. Credential headers are redacted unless `--show-secrets` is passed.
6. `oob` binds the callback listener to loopback by default; the token is unique per run.
7. `redirect` stops and flags any hop that leaves the scope instead of following it.

## Evidence format

Each command prints JSON so the operator can attach it to the ledger row without rewriting:

```json
{"baseline": {"status": 200, "length": 4, "digest": "..."},
 "variant": {"status": 200, "length": 23, "digest": "..."},
 "verdict": "differential", "time_delta_s": -0.0012}
```

Store the command, the JSON and the timestamp with the row. A row is closed only when the verdict is `confirmed`, `refuted` or `unresolved` with the missing environment named.

## Limitations

- Timing alone is weak evidence; corroborate with a differential or state check.
- `oob` proves processing only when a callback arrives; its absence does not prove safety (egress may be blocked).
- The toolkit performs no exploitation. A confirmed capability is reported as a capability, not as an intrusive action.
- Cache/CDN variation can fake a differential; disable cache where the scope permits and normalize volatile tokens.

## Referências

- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
- [FIRST CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document)
