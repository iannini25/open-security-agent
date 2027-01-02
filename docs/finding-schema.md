# Finding evidence contract

## Collect and normalize

Use a previously generated JSON report from Checkov, Gitleaks, OSV-Scanner, pip-audit, or npm-audit. Place it in a private evidence folder. Use the same scanner version, profile, and review scope for before and after exports.

```sh
python3 -m open_security_agent scan checkov checkov.json --scope examples/scanner-exports
python3 -m open_security_agent scan gitleaks gitleaks.json --scope examples/scanner-exports --format sarif
python3 -m open_security_agent replay-demo
```

`scan` reads data. It does not call a scanner, open a source file named by the report, or access a target. The scoped reader accepts a regular file inside the supplied directory. It rejects symbolic links and Windows junctions at or below that root, special files, absolute report paths and upward traversal. On POSIX each path component is opened without following links. Windows has no equivalent call, so the reader checks each component, opens the file, and then asks the system for the final path of the opened handle and refuses a file that is outside the root. Root and parent directory trust remain the caller's responsibility. A document with a repeated JSON key is rejected. The input limit is 8 MiB per document.

Each finding contains an ID, scanner and rule, optional relative location, optional package component, an `unresolved` state, and one or more evidence references. An evidence reference consists of an RFC 6901 JSON pointer and SHA-256 of the unmodified export. The ID is deterministic for a source location, rule, and component. Duplicate observations for that identity preserve all input pointers. The ID never depends on the position of an entry in the export, so removing or reordering other entries does not change it. A location the toolkit does not echo back, such as an absolute or non-ASCII path, is represented in the ID by a digest of the reported string and the `path` field stays `null`. Observations with no location at all share one ID per rule and component and keep every pointer as evidence. A line move can produce a new ID. Cross-scanner findings remain separate until a reviewer establishes that they refer to the same property.

Normalized output intentionally omits raw matches, token values, messages, snippets, and source contents. Identifier fields can still disclose internal paths or package names. Keep original reports and any sensitive normalized output private.

### npm-audit exports

`scan npm-audit report.json` normalizes the v2 JSON report format of `npm audit --json` without running `npm`. The top-level document must be a JSON object with a `vulnerabilities` object; if `auditReportVersion` is present, it must be integer `2`. Each package key must be a valid scanner identifier; if `name` is present inside the entry, it must match the key. Each entry must include a `via` array containing either nonempty strings (transitive dependency references, intentionally skipped and never echoed) or advisory objects with a `source` identifier (nonnegative integer or valid string identifier).

Each advisory keeps only its `source` as the rule and the package name as `npm:<package>`, with RFC 6901 JSON pointer `/vulnerabilities/<escaped-package>/via/<j>` (`~` escaped as `~0` and `/` escaped as `~1`, e.g., `@scope~1demo-lib`) and the SHA-256 of the unmodified export. Grouping is per package, with no path, line, or location surrogate. `title`, `url`, `severity`, `cwe`, `range`, `nodes`, `effects`, `fixAvailable`, and `metadata` are never imported or echoed. Missing, non-object, non-array, empty-string `via`, mismatched `name`, unsupported `auditReportVersion`, or invalid `source` values raise `ValueError` and are never treated as clean.

### pip-audit exports

`scan pip-audit report.json` normalizes the JSON formatter output of [pip-audit](https://github.com/pypa/pip-audit) (`pip-audit -f json`) without running it. The report must be an object with a `dependencies` array. Each entry is either an audited dependency — a `name`, a `version` (a required nonempty string), and a `vulns` array — or a skipped dependency with a string `skip_reason` and no `version` or `vulns`. Skipped entries are left out intentionally and the reason is never echoed; a skipped entry does not imply the absence of vulnerabilities. An audited entry with a missing, empty, or non-string `version`, or a missing or non-array `vulns`, is malformed and rejected, never treated as clean.

A vulnerability keeps only its `id` as the rule and the package name as the component, written `PyPI:<name>` to match the OSV-Scanner PyPI convention, with the evidence pointer `/dependencies/<i>/vulns/<j>` and the SHA-256 of the unmodified export. Grouping is per package: one finding ID per advisory ID and package name, so repeated observations of the same advisory on one package merge into one finding that keeps every pointer, while the same advisory on a different package is a separate finding. There is no path, line, or location surrogate — pip-audit reports package advisories, not source locations. `fix_versions`, `aliases`, `description`, and the top-level `fixes` list are never imported or echoed, and no version or severity is invented. The public formatter always emits a `version` for a resolved dependency, so it is required to be a nonempty string; any nonempty string is accepted without a format regex, so valid PEP 440 versions (epochs, pre-releases, local labels) are never restricted. The version text is never echoed and is not part of the finding identity.

## Run Gitleaks locally

Install an official [Gitleaks 8.30.0](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.0) release and supply its absolute executable path. Before running it, the wrapper hashes the executable and refuses it unless its SHA-256 matches the `gitleaks` or `gitleaks.exe` executable from one of the official 8.30.0 release archives; it then also checks the reported version. The result records the digest as `scanner_sha256` and the matched platform as `scanner_build`. A self-built Gitleaks is refused by the command line; Python callers can pass `allow_unverified_binary=True` to `secret_scan.scan()`, which skips the digest check and reports `scanner_build` as `unverified`. Select one scoped text file up to 256 KiB.

```bash
open-security-agent scan-secrets config/settings.env --scope "$PWD" --gitleaks /usr/local/bin/gitleaks
```

Gitleaks receives the bounded input on stdin. The wrapper uses a fresh working directory, a cleared environment, and a deadline. It keeps only rule ID, relative file path, and line. The result carries the input hash and a projected JSON export whose hash is referenced by the normalized report. Use `--format sarif` to emit only SARIF. Findings remain `unresolved` until reviewed. Checkov and OSV-Scanner use report import.

## Verify and retest

1. Use `verify` with the normalized report and the original JSON. It regenerates the normalized report and checks exact equality. A successful hash check validates provenance and reproducibility from the supplied bytes.
2. Have a reviewer confirm the relevant local call path, configuration and control requirements. Record missing scope or runtime evidence. Keep those findings unresolved.
3. In the ordinary project test suite, write a regression test for the intended defensive property using synthetic inputs. Record the test identifier, build or commit, and observed before/after results. Apply an approved fix and rerun the same test.
4. Use `compare-findings` or MCP `compare` to see which candidates appeared or disappeared. Use `retest` to record a reviewer-supplied fail/pass pair. The `review-ready` state signals that the reviewer can inspect closure. This tool cannot validate the supplied test outcome, prove reachability, or assert that the target is secure.

```sh
open-security-agent verify normalized.json original.json --scope ./private-evidence
open-security-agent compare-findings before.json after.json --scope ./private-evidence
open-security-agent retest before.json after.json FINDING_ID --scope ./private-evidence --before-result fail --after-result pass
```

The MCP server accepts JSON strings for `scan`, `verify`, `compare`, and `retest`. None of those methods accepts filesystem paths, target URLs, or executable test instructions. In an installed environment with the mcp extra, run open-security-agent-mcp. From a source checkout, install the existing MCP requirements in an isolated environment, then run `python3 integrations/mcp_server.py` from the checkout. `scan` supports JSON and SARIF 2.1.0; verification, comparison and retest records are JSON.

## Use from CI

Use [.github/actions/normalize-evidence](../.github/actions/normalize-evidence/action.yml) after a trusted stage provides a report. The [PR workflow](../.github/workflows/evidence.yml) runs against checked-in synthetic examples with read-only repository permissions. Keep real scanner execution, secret handling and artifact retention under the owning team's workflow.

[Checkov](https://github.com/bridgecrewio/checkov) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [OSV-Scanner](https://github.com/google/osv-scanner) · [pip-audit](https://github.com/pypa/pip-audit) · [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)
