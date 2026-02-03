# actionaudit

**GitHub Actions Workflow Security Auditor** — Zero-dependency Python CLI that scans `.github/workflows/*.yml` files for security vulnerabilities.

Catches unpinned actions, script injection, excessive permissions, dangerous triggers, secret exfiltration, and more. Based on the weakness taxonomy from ["Unpacking Security Scanners for GitHub Actions Workflows"](https://arxiv.org/html/2601.14455v1) (2026).

## Why?

Every existing GitHub Actions security scanner requires Go ([actionlint](https://github.com/rhysd/actionlint), [zizmor](https://github.com/woodruffw/zizmor), [poutine](https://github.com/boostsecurityio/poutine)), Rust, or cloud APIs. **actionaudit** is a single Python file with zero dependencies — runs anywhere Python does.

- 🔒 **15 security rules** across 10 weakness categories
- 🏗️ **Zero dependencies** — just Python 3.9+
- 🎯 **A-F grading** with severity-based scoring
- 🔧 **Fix suggestions** for every finding
- 📊 **CI mode** — exit code 1 on findings
- 📋 **JSON output** for automation

## Install

```bash
# Just download it
curl -O https://raw.githubusercontent.com/kriskimmerle/actionaudit/main/actionaudit.py
chmod +x actionaudit.py

# Or clone
git clone https://github.com/kriskimmerle/actionaudit
cd actionaudit
```

## Usage

```bash
# Scan current repo
python3 actionaudit.py

# Scan specific repo
python3 actionaudit.py /path/to/repo

# Scan single workflow
python3 actionaudit.py .github/workflows/ci.yml

# Show fix suggestions
python3 actionaudit.py -v

# CI mode (exit 1 if findings)
python3 actionaudit.py --check

# JSON output
python3 actionaudit.py --json

# Filter by severity
python3 actionaudit.py --severity high

# Ignore specific rules
python3 actionaudit.py --ignore R14,R11
```

## Rules

| Rule | Category | Severity | Description |
|------|----------|----------|-------------|
| R01 | Supply Chain | HIGH/MED | Unpinned actions (not using commit SHA) |
| R02 | Injection | CRITICAL | Script injection via `${{ }}` in `run:` blocks |
| R03 | Permissions | HIGH/MED | Excessive or missing GITHUB_TOKEN permissions |
| R04 | Triggers | HIGH/MED | Dangerous event triggers (pull_request_target, workflow_run) |
| R05 | Secrets | HIGH/MED | Secrets exposed in environment or passed to untrusted actions |
| R06 | Infrastructure | MEDIUM | Self-hosted runner security risks |
| R07 | Code Exec | CRITICAL | Untrusted PR code checkout in privileged context |
| R08 | Artifacts | MEDIUM | Artifact download without integrity verification |
| R09 | Defaults | LOW | Insecure default settings (persist-credentials) |
| R10 | Cache | MEDIUM | Cache poisoning via fork PRs |
| R11 | Supply Chain | LOW | Third-party actions from unknown owners |
| R12 | Exfiltration | CRITICAL | Secret exfiltration via network calls or outputs |
| R13 | Supply Chain | HIGH/LOW | Actions pinned to mutable tags or branches |
| R14 | Reliability | LOW | Missing job timeout-minutes |
| R15 | Token | HIGH/MED | GITHUB_TOKEN misuse (logged, sent to untrusted endpoints) |

## Examples

### Vulnerable Workflow → Grade F

```
actionaudit — GitHub Actions Workflow Security Auditor

  Files scanned: 1
  Findings:      31
  Severity:      4 critical, 10 high, 10 medium, 7 low

  Grade: F (0/100)

  ── vulnerable.yml ──
    [CRITICAL]   R02: Script Injection
               Script injection via '${{ github.event.pull_request.title }}'
               in job 'process-pr' step 1.

    [CRITICAL]   R07: Untrusted Checkout
               Untrusted code checkout in 'pull_request_target' workflow.
               Job 'process-pr' checks out untrusted ref.

    [CRITICAL]   R12: Secret Exfiltration
               Network command used with secrets context.
    ...
```

### Secure Workflow → Grade A+

```
actionaudit — GitHub Actions Workflow Security Auditor

  Files scanned: 1
  Findings:      0

  Grade: A+ (100/100)

  ✓ No security issues found
```

### Real-World: Flask

```bash
$ python3 actionaudit.py ~/flask
```
Finds: missing workflow-level permissions, cache poisoning risks in fork-accessible workflows, missing timeouts, third-party actions to review. All actions properly SHA-pinned (no R01 findings).

## CI Integration

### GitHub Actions

```yaml
- name: Audit workflows
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/actionaudit/main/actionaudit.py
    python3 actionaudit.py --check --severity medium
```

### Pre-commit

```yaml
- repo: local
  hooks:
    - id: actionaudit
      name: actionaudit
      entry: python3 actionaudit.py --check
      language: system
      files: \.github/workflows/.*\.ya?ml$
```

## Weakness Categories

Based on the academic taxonomy from the 2026 paper analyzing 9 GitHub Actions security scanners:

1. **Injection** — User-controlled data in shell commands
2. **Unpinned Dependencies** — Actions not pinned to commit SHA
3. **Excessive Permissions** — Overly broad GITHUB_TOKEN access
4. **Insecure Triggers** — Triggers that run with elevated privileges
5. **Secrets Exposure** — Secrets in wrong scope or passed to untrusted code
6. **Self-Hosted Risks** — Persistent runner state across runs
7. **Untrusted Checkout** — PR code in privileged workflow context
8. **Artifact Poisoning** — Unverified downloaded artifacts
9. **Insecure Defaults** — Default settings that weaken security
10. **Cache Poisoning** — Shared cache exploited via fork PRs

## Background

The [tj-actions/changed-files supply chain attack](https://www.stepsecurity.io/blog/harden-runner-detection-tj-actions-changed-files-attack) (March 2025) compromised tens of thousands of workflows through a single unpinned action. The [ReversingLabs 2026 report](https://www.reversinglabs.com/blog/2026-software-supply-chain-security-report) identified a 73% increase in malicious open-source packages, with GitHub Actions manipulation as a key attack vector.

actionaudit helps catch these issues before they reach production.

## License

MIT
