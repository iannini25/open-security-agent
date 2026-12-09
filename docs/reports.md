# Findings and fixes reports

Open Security Agent produces two reports for a piece of software:

- **Findings report** — everything the analyzers found in one revision, with counts, severity, the types of problem in plain language, the files most affected, and each finding's location and fix.
- **Fixes report** — what changed between two revisions: fix rate, fixed, still open and new findings, progress by severity and by type, and for every fix the evidence that the code actually changed.

Both are single HTML files in the [project site](https://opensec.bernardoiannini.com/) design. They open offline, make no network request, run no script, print cleanly to PDF, and are available in English and Portuguese (`--lang pt`).

Live examples, generated from public intentionally vulnerable applications:

- [OWASP Juice Shop — findings](https://opensec.bernardoiannini.com/reports/juice-shop-findings.html) · [em português](https://opensec.bernardoiannini.com/reports/juice-shop-findings-pt.html)
- [dvpwa — fixes after one SQL injection fix](https://opensec.bernardoiannini.com/reports/dvpwa-fixes.html) · [em português](https://opensec.bernardoiannini.com/reports/dvpwa-fixes-pt.html)

## Run it on your software

```bash
pip install "open-security-agent[yaml]"

# 1. Assess the current revision. --out must be outside --scope.
open-security-agent assess --scope ./my-app --out ./reports/before --name "My App" --revision "$(git -C my-app rev-parse --short HEAD)"

# 2. Fix what the findings report lists, then assess the new revision.
open-security-agent assess --scope ./my-app --out ./reports/after --name "My App" --revision "$(git -C my-app rev-parse --short HEAD)"

# 3. Compare the two.
open-security-agent fixes-report --before reports/before/assessment.json --after reports/after/assessment.json --out reports/fixes-report.html
```

`assess` writes `assessment.json` and `findings-report.html` into `--out` and prints a short summary. Re-render the HTML in another language with `open-security-agent findings-report reports/before/assessment.json --out findings-pt.html --lang pt`.

To include results from scanners you already run, pass their exports: `--scanner trivy=trivy.json --scanner gitleaks=gitleaks.json`. Supported: Checkov, Gitleaks, Kubescape, Nuclei, OSV-Scanner, Semgrep and Trivy. Their findings appear with severity *Unrated*, because the import keeps the rule and location but not the scanner's own rating.

## What runs

| Analyzer | What it looks for |
| --- | --- |
| `route-audit` | Routes that change data or reach a record by ID with no authorization check while similar routes next to them have one (Python, Express, NestJS, Next.js). |
| `taint-slice` | Request data, route parameters and AI-tool arguments that reach SQL, shell commands, `eval`, unsafe deserialization, outbound HTTP, file paths or templates, across functions (Python) and within files (JavaScript/TypeScript). |
| `crypto-inventory` | Private keys in the repository, disabled TLS checks, unsafe JWT settings, weak keys and algorithms, and cryptography that needs a post-quantum migration. |
| `review-manifests` | Kubernetes workloads and cluster objects (privileged containers, root users, wildcard RBAC, exposed Secrets). |
| `skill-audit` | AI-agent skills, rules and MCP configuration only (`.claude`, `.cursor`, `skills/`, `AGENTS.md`, `mcp.json`, …): download-and-run steps, hidden instructions, unpinned launchers. |
| `agent-config` | Agent hooks, permission rules and MCP server definitions parsed as data (Claude, Cursor, VS Code, Gemini, OpenCode, Codex). In a file it parses, its structural rules replace `skill-audit`'s line patterns, so one hook is not counted twice. Credentials are named by key, never by value. |
| `sigma-check` | Sigma detection rules, when the repository has any. |
| `discover` | The technology stack, shown in the report header. |

Tests, documentation, translations, lockfiles, vendored and built files are skipped where they would only add noise.

## Reading the numbers

- **Findings to act on** counts every finding except *Planning* items. Planning items are post-quantum migration candidates: safe today, but on the NIST IR 8547 retirement path (2030–2035).
- **Severity** is the analyzer's rating. *High* means untrusted data reaches a dangerous operation without a matching sanitizer, a route lacks the guard its neighbours have, or a secret is exposed. *Low* includes flows that pass a sanitizer for that category and outdated algorithms whose use needs checking (an MD5 cache key is harmless).
- **Fix these first** lists the three types with the highest severity and count, with what they mean and how to fix them.
- **What was analysed** shows every analyzer, how many files it read and whether it finished. An incomplete analyzer is also reported on the command line.

## How a fix is counted

Every finding has an identifier built from what it is and where it is (file, route, function chain, algorithm), not from its line number. Adding or moving code does not make a finding look fixed or new.

Static closure requires a finding to disappear and the same path to have different recorded hashes. Missing hashes, deleted files and unchanged files go to the unverified list. A different target name, analyzer set or toolkit version withholds closure credit and the rate for every finding. Use the same declared project root and scanner settings for both runs.

Completeness is judged per analyzer. When one analyzer stops at a limit, only its own findings become *not verifiable*; fixes found by the analyzers that finished still count. The JSON carries a `verification` block (`verified`, `partial` or `not-verifiable`, the reasons, and how many actionable findings could be checked), and the report headline says *Not verifiable: the scan was incomplete* with the analyzer and limit instead of showing 0 fixed. *Still open* and *New* count actionable findings only; planning items are listed but not counted.

## Work confirmed by hand

Most real problems in the pilots were found by reviewers working through the method, outside what the analyzers see. `fixes-report --manual ledger.md` counts that work. Write one finding per line:

```markdown
- [x] M1 | medium | src/app/api/admin/users/[id]/route.ts:35 | role check missing on user creation | commit 4f2a9c1
- [ ] M2 | low | infra/nginx/nginx.conf | session tickets without key rotation
- [~] M3 | low | src/app/api/invites/route.ts | resend invite has no role check | owner decision
```

`[x]` is fixed, `[ ]` open, `[~]` accepted by the owner; severity and location may be left empty, and a markdown table with id, severity, status, location, title and evidence columns works too. `ledger-import ledger.md --out manual.json` turns it into `manual-findings@1` JSON. The report then shows two numbers: the analyzers' own rate, verified by file hashes, and a combined rate where reviewer-attested fixes count too. Owner-accepted items leave the denominator, and a fix attested without evidence (commit, PR or test) is counted with a warning. The tool does not re-check attested fixes.

## Project guards

`route-audit` reads each handler and the functions it calls. A function that reads the caller's identity (`auth()`, `getServerSession`, a JWT verify, the `Authorization` header, `request.user`) and denies with 401/403 or a login redirect is a guard; so is any function that calls a guard. A route that calls one is guarded, and a Next.js `middleware.ts` whose matcher covers the route counts as app-level protection (low). A name counts only when every definition of it qualifies, so a like-named helper elsewhere cannot hide a gap. With `--split`, guards are learned across the whole repository, so a helper in `packages/auth` protects routes in `apps/web`.

Severity follows what the reader could see. *High*: a write next to guarded routes whose body never reads identity. *Medium, needs validation*: the handler reads identity without denying, or the reader did not inspect the body (Go, Spring). If the project authorizes through a helper the reader cannot follow, name it with `--guards name1,name2` or in `.osa.toml`:

```toml
[route-audit]
guards = ["requireTenantAdmin", "withOwner"]
```

The JSON lists the learned and declared guards under `project_guards`, so a reviewer can check what was trusted.

## Local files and mirrors

Paths excluded by the repository's `.gitignore` files and `.git/info/exclude` are not analyzed; the assessment lists them under `local_only` and the plan names them. `--include-ignored` analyzes them. An agent skill installed in two places (`.claude/skills` and `.agents/skills`) is audited once and the copy is named on its findings; limits count distinct files. A discovery listing cap (`listed-sinks>500`) shortens the sample shown, not the analysis, so it no longer makes a run partial.

## PDF output

Every report is also written as a PDF next to its HTML or markdown: `findings-report.pdf` and `remediation-plan.pdf` from `assess`, a PDF next to the `fixes-report`, `remediation-plan` and `final-report --out` outputs. The PDF uses the standard PDF fonts and needs no extra package. `--no-pdf` skips it.

## Limits, monorepos and parts

Each analyzer reads within fixed budgets so a scan always ends. When a budget is reached, the analyzer is marked incomplete and `limits_reached` names it, for example `review-manifests: kubernetes-files>2000`. The command line prints the same list.

- `--max-manifest-files N` raises the Kubernetes file budget. Only files with a `kind` or `apiVersion` key count toward it; `package.json`, translations and CI files are set aside by a byte check.
- `--max-skill-files N` raises the number of distinct agent skill files read (default 500).
- `--max-skill-file-kb N` raises the largest agent skill file read. A larger file becomes an `unaudited-large-file` finding to split or pin, not an incomplete scan.
- `--split 'apps/*,packages,infra'` assesses each part on its own and merges them into one report, with an agent-harness pass on the repository root. A limit in one part stays in that part.
- `--path-prefix apps/api` is for scanning one part by hand: paths and finding IDs then match a whole-repository scan, so accepted-risk exceptions keep applying.

## The plan and the approval gate

`assess` also writes `remediation-plan.md` (`--lang pt` for Portuguese): every actionable finding grouped by severity and type with its location, ID and fix; the planning items and accepted risks; what this scan does not cover; the delivery targets it detected (GitHub Actions, Dockerfiles, Compose, Kubernetes or Helm, Terraform, nginx, deploy scripts); and the steps that follow. It ends by asking the owner to approve. A coding agent following the Red Team brief presents this plan and waits for the answer before changing code, and asks again before each production step. Re-render it with `open-security-agent remediation-plan assessment.json --out plan.md`.

## Host evidence

The static analyzers do not see the running server. Collect read-only output on the host and parse it locally:

```bash
# on the server
sshd -T > sshd.txt; ufw status verbose > ufw.txt; ss -tlnH > listening.txt
# on your machine
open-security-agent host-evidence --sshd sshd.txt --ufw ufw.txt --listening listening.txt --host prod > host.json
open-security-agent assess --scope ./my-app --out ./reports/before --host-evidence host.json
```

It reports password and root SSH logins, keyboard-interactive and empty-password logins, an inactive or allow-by-default firewall, and data stores (PostgreSQL, Redis, MongoDB, Elasticsearch and others) listening on every interface. Each finding names the setting and the line it came from. A host finding counts as fixed only when the collected output changed and the setting is gone.

Static closure percentage = 100 × actionable findings meeting these conditions / actionable findings at baseline. A zero denominator produces no percentage. A regression that passes on the fixed revision and fails on the baseline supplies separate behavioral evidence. Keep both outputs.

## What the reports contain

Locations (relative path and line), types, severity, CWE, counts and fix guidance. Review report metadata before sharing. Names, paths, rule identifiers and imported labels may identify a customer. The HTML sets a Content Security Policy that blocks every external request.

## Limits

The analyzers read source code; they do not run it. A finding is a candidate with a location to review, not proof that an attack succeeds against the deployed system, and an empty report does not prove the software is safe. The [static benchmark](case-studies/static-access-control-and-taint.md) lists what the analyzers find and miss on public applications. Confirm each finding at its location and cover the fix with a regression test.

## Accepted risk

When the owner decides not to fix a finding now, record the decision instead of hiding the finding. An exceptions file names each finding by its ID, or one category in one file, with an owner, a reason and an expiry no more than a year away:

```json
{
  "schema": "open-security-agent/exceptions@1",
  "exceptions": [
    {"finding": "3f9c0a1b2d4e5f607182", "owner": "platform-team", "ticket": "SEC-412",
     "reason": "Internal mirror pins this package; removal tracked in SEC-412", "expires": "2027-03-31"}
  ]
}
```

Run `assess --exceptions exceptions.json`. An excepted finding stays in the findings report with an *Accepted risk until* label, leaves *Findings to act on* and is shown in its own counter. When the date passes it counts again. An exception for a whole category with no file is refused, and an exception that matches no current finding is listed as stale. The fixes report never counts an accepted finding as fixed.

