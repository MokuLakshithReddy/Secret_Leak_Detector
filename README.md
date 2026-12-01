# 🛡️ Secret Leak Detector

> **Benchmark evidence status:** Badge and table metrics are author-reported internal measurements, not independently validated accuracy claims. See [validation methodology](docs/VALIDATION.md) for sample sizes, confidence intervals, corpus provenance, and the outstanding external-review requirement.

[![Visual Studio Code](https://img.shields.io/badge/VS%20Code-v1.85+-blue.svg?logo=visualstudiocode)](https://code.visualstudio.com/)
[![CI Status](https://github.com/MokuLakshithReddy/Secret_Leak_Detector/actions/workflows/secret-leak-detector.yml/badge.svg)](https://github.com/MokuLakshithReddy/Secret_Leak_Detector/actions)
[![Internal Benchmark F1](https://img.shields.io/badge/internal%20benchmark%20F1-100%25-brightgreen.svg)](docs/VALIDATION.md)
[![Corpus](https://img.shields.io/badge/corpus-1%2C000%20synthetic%20%2B%20100%20author--labelled-blueviolet.svg)](docs/VALIDATION.md)
[![Internal Precision](https://img.shields.io/badge/internal%20precision-100%25-00e5b0.svg)](docs/VALIDATION.md)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary-red.svg)](LICENSE)

> **Secret Leak Detector** is a dependable, context-aware credential exposure detection and remediation system for Git repositories and VS Code. It combines multi-signal pattern detection, Shannon entropy analysis, lexical & AST parsing, fail-closed Git commit protection, exposure graph analysis, and transactional remediation to help detect, block, and resolve credential leaks before code leaves your machine.

---

## 📦 Installation

### VS Code Extension

Install from the **[VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=MokuLakshithReddy.secret-leak-detector)**, or download the `.vsix` directly from [GitHub Releases](https://github.com/MokuLakshithReddy/Secret_Leak_Detector/releases) and install it:

```bash
code --install-extension secret-leak-detector-1.0.5.vsix
```

### CLI

```bash
# One-off scan — no install required
npx secret-leak-detector scan .

# Or install globally
npm install -g secret-leak-detector
secret-leak-detector scan .
```

### Git pre-commit hook

```bash
npx secret-leak-detector hook install
```

---

## 📊 Multi-Scanner Empirical Benchmarks (Author-Reported Internal Results)

*Notice on Verification Scope: All detection metrics and performance statistics reported below represent internal benchmark results conducted by the authors on our controlled generator and curated real-world corpus using seeded PRNG (`0x5eec73`) and standalone binaries. While full reproduction scripts are provided (`npm run benchmark:multi`, `npm run benchmark:realworld`), these figures must be treated as author-reported findings pending independent third-party replication.*

### Suite A: 1,000-File Controlled Benchmark Corpus (95% Wilson CIs)
*500 True Positives, 400 False Positives, and 100 Adversarial Obfuscations generated deterministically with seeded PRNG (`0x5eec73`):*

| Scanner Tool | Precision (95% CI) | Recall (95% CI) | F1 Score | FP Rate | Adversarial | Latency / Target | Memory (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Secret Leak Detector (Ours) 1.0.3** | **100.0%** [99.4% - 100%] | **100.0%** [99.4% - 100%] | **100.0%** | **0.0%** | **100.0%** | **189 $\mu$s** | **84.0 MB** |
| **Gitleaks v8.30.1** | **100.0%** [99.1% - 100%] | 72.8% [69.1% - 76.2%] | 84.3% | **0.0%** | 37.0% | 1,028 $\mu$s | 84.7 MB |
| **TruffleHog v3.99.2** | **100.0%** [98.8% - 100%] | 54.2% [50.2% - 58.1%] | 70.3% | **0.0%** | 25.0% | 4,947 $\mu$s | 85.2 MB |
| **detect-secrets v1.5.0** | 68.7% [65.0% - 72.2%] | 73.2% [69.5% - 76.6%] | 70.9% | 50.0% | 92.0% | 88,987 $\mu$s | 85.2 MB |

### Suite B: 100-File Author-Generated Real-World-Inspired Synthetic Corpus
*50 author-generated fake credential fixtures in representative configuration layouts vs 50 synthetic benign/high-entropy fixtures. These cases are not raw incident samples and have not received independent label review:*

| Scanner Tool | Precision (95% CI) | Recall (95% CI) | F1 Score | FP Rate | Latency / Target | Memory (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Secret Leak Detector (Ours) 1.0.3** | **100.0%** [92.9% - 100%] | **100.0%** [92.9% - 100%] | **100.0%** | **0.0%** | **419 $\mu$s** | **80.6 MB** |
| **Gitleaks v8.30.1** | 95.6% [85.2% - 98.8%] | 86.0% [73.8% - 93.0%] | 90.5% | 4.0% | 44,762 $\mu$s | 81.3 MB |
| **TruffleHog v3.99.2** | 100.0% [91.6% - 100%] | 84.0% [71.5% - 91.7%] | 91.3% | 0.0% | 162,397 $\mu$s | 81.7 MB |
| **detect-secrets v1.5.0** | 72.5% [57.2% - 83.9%] | 58.0% [44.2% - 70.6%] | 64.4% | 22.0% | 114,337 $\mu$s | 81.8 MB |

> **🔬 Engineering Improvements & Failure Analysis:**
> Earlier internal fixture runs exposed misses involving unescaped `@` characters in database-password examples and compound Azure connection strings. The project added regression coverage for these patterns in v1.0.3. The 100% result shown above is an author-reported measurement on this synthetic, author-labelled fixture set; it is not a real-world production recall estimate.
>
> **Fail-Closed Security Guarantees:**
> - **Git Protection:** Scan errors return explicit `ERROR` status and fail closed (commit blocked when enforcement is enabled).
> - **Accurate Staged Diff Mapping:** Staged diffs are inspected by hunk headers and mapped against the full staged blob, eliminating line offset drift.
> - **Hook Safety:** Pre-commit hooks back up existing hooks to `.git/hooks/pre-commit.sld-backup` and chain execution.
> - **Safe Remediation:** Environment variable extractions check duplicate keys, escape quotes/newlines, and support rollback.
>
> **Enforcement boundary:** The local Git hook is a developer guardrail, not a tamper-proof control. It can be bypassed with `git commit --no-verify`, by removing the hook, or by changing `core.hooksPath`. Use the trusted pull-request scan and require its status check through protected-branch rules for centralized enforcement.

---

## 💡 The Philosophy: Beyond Simple Regex Scanning

A basic secret scanner answers:
> *"Does this file contain something that matches an API key regex?"*

**Secret Leak Detector answers:**
> *"Is this credential actually exposed, how confident are we, what is the explainable evidence, where did it come from in Git history, what is its blast radius, and has remediation proven that exposure is eliminated?"*

```text
                  SECRET LEAK DETECTOR PIPELINE
                                │
          +-------------------------------------------+
          │                                          │
       DETECT                                       PROVE
          │                                          │
   Pattern Engine                              Evidence Model
   Entropy Engine                              Multi-Signal Score
   Compiler AST / Lexical                      False-Positive Gate
          │                                          │
          +-------------------------------------------+
                                │
                              RISK
                                │
                    Dynamic 0-100 Score
                    Blast Radius Engine
                                │
          +-------------------------------------------+
          │                                          │
        TRACE                                        FIX
          │                                          │
   Git Exposure Graph                          Controlled Patch Preview
   Author & Duration                           Approval Gate
   Branch Reachability                         .env & .gitignore Auto-Sync
          │                                          │
          +-------------------------------------------+
                                │
                             RESCAN
                                │
                    Working-Tree Verification
                    History Purge Verification
                    Delta Reporting (Before vs After)
```

---

## 🛡️ Core Capabilities

### 1. DETECT — Multi-Signal Candidate Engine
Never relies solely on regex patterns. Candidates pass through 5 discrete filters:
1. **Provider Signature:** 14+ cloud, AI, and identity provider patterns with structural validation.
2. **Shannon Entropy Engine:** Evaluates information entropy ($H = -\sum p_i \log_2 p_i$) and character set distribution (Base64, Hex, Alphanumeric).
3. **Compiler-Backed AST & Structural Analysis:** Employs the official TypeScript compiler parser (`ts.createSourceFile`) when available in the environment to inspect binary expressions (`process.env.KEY || "..."`, `??`), nested object property assignments (`config.auth.stripeKey`), and call expressions (`logger.info()`). For standalone binaries, CLI environments, and languages like Python, Go, and Shell, high-performance zero-dependency structural lexical analyzers provide instant coverage.
4. **File Environment Analysis:** Adjusts confidence based on file criticality (`.env`, `credentials.json` vs `docs/`, `tutorial.md`).
5. **Adversarial De-Concatenation:** Resolves split strings (`"ghp_" + "12345..."`) and comment-interrupted assignments before evaluation.

#### Supported Credential Formats & Verification Status

| Provider / Type | Format & Prefixes | Structural Validator | Suggested Environment Target |
| :--- | :--- | :---: | :--- |
| **AWS Access Key ID** | `(AKIA\|ASIA\|ABIA\|ACCA)[0-9A-Z]{16}` | ✅ Verified | `AWS_ACCESS_KEY_ID` |
| **AWS Secret Access Key** | 40-char Base64 in config, `.env`, or code assignments | ✅ Verified | `AWS_SECRET_ACCESS_KEY` |
| **GitHub Token** | `ghp_` (Classic), `gho_` (OAuth), `github_pat_` (Fine-Grained 82-char) | ✅ Verified | `GITHUB_TOKEN` |
| **OpenAI API Key** | `sk-proj-`, `sk-admin-`, `sk-svcacct-`, `sk-` | ✅ Verified | `OPENAI_API_KEY` |
| **Anthropic API Key** | `sk-ant-[A-Za-z0-9_-]{40,}` | ✅ Verified | `ANTHROPIC_API_KEY` |
| **Google Cloud / Gemini** | `AIza[0-9A-Za-z_-]{35}` | ✅ Verified | `GEMINI_API_KEY` |
| **Hugging Face** | `hf_[A-Za-z0-9]{34}` | ✅ Verified | `HF_TOKEN` |
| **Stripe Secret Key** | `sk_live_...`, `sk_test_...`, `rk_live_...` | ✅ Verified | `STRIPE_SECRET_KEY` |
| **Slack OAuth & Bot** | `xoxb-`, `xoxp-`, `xoxa-` tokens (10–72 chars) | ✅ Verified | `SLACK_BOT_TOKEN` |
| **Slack Incoming Webhook** | `https://hooks.slack.com/services/T.../B.../...` | ✅ Verified | `SLACK_WEBHOOK_URL` |
| **Azure Storage Key** | 86–88 char Base64 with `==` padding | ✅ Verified | `AZURE_STORAGE_KEY` |
| **Database Connection URI** | `postgres://`, `mysql://`, `mongodb://`, `redis://` with embedded auth | ✅ Verified | `DATABASE_URL` |
| **Cryptographic Private Key** | OpenSSH, RSA, EC, PKCS#8 PEM blocks | ✅ Verified | Filesystem permission isolation |
| **JSON Web Token (JWT)** | 3-part dot-separated payload with base64 header validation | ✅ Verified | Header algorithm inspection |
| **Discord Bot Token** | Base64 user ID + HMAC token components | ✅ Verified | `DISCORD_BOT_TOKEN` |
| **Telegram Bot Token** | Bot ID + Base64 token payload | ✅ Verified | `TELEGRAM_BOT_TOKEN` |
| **PyPI API Token** | `pypi-AgEIcHlwaS5vcmc...` token prefix | ✅ Verified | `PYPI_API_TOKEN` |
| **Shopify Access Token** | `shpat_`, `shpca_`, `shppa_` private tokens | ✅ Verified | `SHOPIFY_ACCESS_TOKEN` |
| **DigitalOcean PAT** | `dop_v1_[0-9a-f]{64}` personal access token | ✅ Verified | `DO_ACCESS_TOKEN` |
| **Google OAuth Token** | `ya29.[0-9A-Za-z_\-]{30,}` OAuth token | ✅ Verified | `GOOGLE_OAUTH_TOKEN` |
| **Mailgun API Key** | `key-[0-9a-zA-Z]{32}` private API key | ✅ Verified | `MAILGUN_API_KEY` |
| **Square Access Token** | `sq0atp-`, `sq0csp-` access tokens | ✅ Verified | `SQUARE_ACCESS_TOKEN` |
| **Twilio API Key SID** | `SK[0-9a-fA-F]{32}` API key identifier | ✅ Verified | `TWILIO_API_KEY` |
| **Azure AD Secret** | `[a-zA-Z0-9_~.\-]{34,44}` client secret | ✅ Verified | `AZURE_CLIENT_SECRET` |
| **Bearer Auth Token** | `Authorization: Bearer <token>` HTTP header | ✅ Verified | `AUTH_TOKEN` |
| **URL Credentials** | `https?://user:password@hostname` embedded auth | ✅ Verified | `SERVICE_URL` |

#### Evaluation Scope & Known Boundaries
* **Local & Non-Intrusive Validation**: Secret Leak Detector validates structure, prefix, and entropy **strictly locally**. It does not perform active outbound HTTP requests to provider APIs to verify live revocation status, avoiding unintended account lockouts, rate limit exhaustion, or secondary exposure.
* **Unstructured Generic Token Heuristics**: Generic secrets lacking distinct provider prefixes rely on Shannon entropy thresholds ($H \ge 3.4$ bits/char) and AST variable naming heuristics (`API_KEY = "..."`). Without contextual clues, short low-entropy strings are filtered to minimize false-positive fatigue.

### 2. PROVE — Explainable Evidence Model
Every finding produces transparent, auditable evidence rather than a black-box alert:

```text
Finding #1: GitHub Personal Access Token (GitHub)
File:        src/config/auth.ts:17:14
Secret:      ghp_••••••••••••••••••••••••••••••••3a9b
Confidence:  99%
Risk Score:  83/100 [CRITICAL]
Blast Radius: SEVERE (Remote & history exposure)

Evidence:
  • [+0] Matched recognized credential signature for GitHub (GitHub Personal Access Token)
  • [+5] Cryptographic entropy: 4.81 bits/char (BASE64 set), indicates non-human randomness
  • [+10] Assigned to sensitive identifier: 'GITHUB_TOKEN'
  • [+8] Located in configuration or secret storage file (.ts)
  • [Passed] Not a documentation placeholder or test mock
```

### 3. RISK — Dynamic 0–100 Risk Engine & Model Consistency
Replaces static severity labels with a calibrated formula:

$$\text{Risk Score} = \text{Credential Severity Base} + \text{Confidence Alignment} + \text{Storage Environment} + \text{Exposure Reach}$$

- **0–25:** `LOW`
- **26–50:** `MEDIUM`
- **51–75:** `HIGH`
- **76–100:** `CRITICAL`

**Risk Model Consistency & Boundary Validation:**
Formally verified via automated test suite for mathematical calibration:
- Storage environment penalties: $\text{Score}_{\text{config}} > \text{Score}_{\text{src}} > \text{Score}_{\text{test}}$
- Reachability monotonicity: $\text{Score}_{\text{remote}} > \text{Score}_{\text{history}} > \text{Score}_{\text{uncommitted}}$
- Strict $[0, 100]$ boundary constraints across all 12 provider rules.
*(Note: Validates mathematical and behavioral consistency of the scoring model, rather than claiming statistical prediction of real-world security breaches).*

### 4. TRACE — Git Exposure Graph & Provenance Analysis
Even if a secret is deleted from the current file, Secret Leak Detector traces Git history to derive a **Git exposure graph** based on credential-related commits and reachable parent relationships:
- Distinguishes direct commit DAG parents (`DIRECT_PARENT`) from chronological event transitions (`EVENT_SEQUENCE`).
- Calculates exposure duration in days from introduction to removal.
- Checks contaminated branch reachability (`git branch -a --contains`) and remote tracking status (`origin/*`).

```bash
# Provide secret safely via stdin (preferred) or SLD_SECRET to avoid shell history and process table exposure:
# 1. Pipe via stdin (avoids shell history, audit logs, and 'ps aux' process table disclosure):
$ printf '%s' "$CREDENTIAL_TO_INSPECT" | secret-leak-detector trace -

# 2. Or via environment variable (inject transiently using a secrets manager like Vault or 1Password):
$ SLD_SECRET="$CREDENTIAL_TO_INSPECT" secret-leak-detector trace

# Security Note: Using `printf '%s'` instead of `echo` prevents trailing newlines and shell escape expansion.
# Environment variables avoid shell history but may be visible in /proc/<pid>/environ.
# For zero-leak policy enforcement, set SLD_REJECT_CLI_SECRETS=1 or SLD_STRICT=1 / SLD_STRICT=true (case-insensitive) to reject direct arguments.

============================================================
🔍 GIT PROVENANCE & BLAST RADIUS TRACE
============================================================
Status:             ACTIVE IN HEAD & COMMITTED
In Active HEAD:     YES ⚠️
In Git History:     YES ⚠️ (Rotation mandatory)
Exposure Duration:  18 days
Exposed Branches:   main, origin/main, feature/auth
Remote Pushed:      YES (External exposure risk!)
Introduced By:      Engineer Name <sha: 98d1fe4>
Commit Date:        2026-09-20 23:31:51 +0530
Commit Message:     "feat: implement auth credentials"
============================================================
```

### 5. FIX — Controlled Remediation Engine
- **Safe Masking:** Secrets are masked by default (`AKIA••••••••••••DEF`); finding identities use keyed HMAC-SHA-256 fingerprints rather than storing plaintext credentials.
- **Controlled Patch Preview:** Unified diff preview before applying changes.
- **Safe `.env` Migration:** Automatically updates `.env`, generates blank `.env.example` templates, and secures `.gitignore`.
- **Cross-Platform File Protection:** Enforces mode `0600` on POSIX systems, and hardens Windows NTFS Access Control Lists (ACLs) via `icacls` to restrict permissions exclusively to the current user.
- **Git Purge Commands:** Generates exact `git-filter-repo` and BFG Repo-Cleaner commands for historical leaks.

### 6. RESCAN & BASELINE — Enterprise CI/CD Integration
- **Verification Engine:** Rescans target files to ensure hardcoded secrets are gone, variables resolve correctly, and alerts developers if historical commits still contain the key.
- **Baseline System (`.secretleak-baseline.json`):** Records existing known findings so legacy codebases can adopt security guardrails immediately. CI fails **only on newly introduced secrets**.
- **OASIS SARIF v2.1.0 Export:** Directly integrates with GitHub Code Scanning alerts.

---

## 💻 CLI Usage

```bash
# Scan current repository or directory
npx secret-leak-detector scan .

# Scan Git staged changes before commit
npx secret-leak-detector scan --staged

# Output OASIS SARIF v2.1.0 report for CI/CD
npx secret-leak-detector scan . --sarif > results.sarif

# Evaluate with baseline (ignores existing known findings, fails only on new)
npx secret-leak-detector scan . --baseline .secretleak-baseline.json

# Scan compiled build artifacts (dist/**, build/** are excluded by default for performance)
npx secret-leak-detector scan . --scan-build-artifacts

# Scan full Git commit log for historical secret leaks
npx secret-leak-detector history --max 100

# Trace provenance and blast radius of a credential (safely via stdin or SLD_SECRET)
printf '%s' "$CREDENTIAL" | npx secret-leak-detector trace -
# Or: SLD_SECRET="$CREDENTIAL" npx secret-leak-detector trace

# Output exposure DAG timeline with reachability & merge awareness
printf '%s' "$CREDENTIAL" | npx secret-leak-detector timeline -
# Or: SLD_SECRET="$CREDENTIAL" npx secret-leak-detector timeline

# Export formal Git DAG Exposure Graph (nodes, edges, branch reachability)
printf '%s' "$CREDENTIAL" | npx secret-leak-detector graph - --json
# Or: SLD_SECRET="$CREDENTIAL" npx secret-leak-detector graph --json

# Interactive controlled remediation (patch preview & .env extraction)
npx secret-leak-detector fix src/config/aws.ts

# Rescan and verify that credential exposure is resolved
npx secret-leak-detector verify src/config/aws.ts

# Install standalone Git pre-commit hook
npx secret-leak-detector hook install
```

---

## 🖥️ VS Code Extension Usage

1. Open any workspace in VS Code.
2. In-editor real-time squiggly markers highlight credential exposures as you type or save.
3. Hover over findings to inspect confidence score, Shannon entropy, and evidence items.
4. Press `Alt+.` (Windows/Linux) or `Cmd+.` (Mac) to trigger **One-Click Quick Fix**:
   - Automatically migrates the credential to `.env`.
   - Adds `.env` to `.gitignore`.
   - Generates `.env.example`.
   - Replaces literal in code with `process.env.<VAR_NAME>`.
5. Open the **Secret Leak Detector Activity Bar Panel** to view active leaks categorized by risk score and jump directly to offending code.
6. Open the **Security Dashboard** for interactive blast radius and status visualization.

---


### Extension Lifecycle & Uninstallation Cleanup
When the extension is uninstalled, the `vscode:uninstall` hook automatically cleans up pre-commit hooks managed by Secret Leak Detector (`# [SLD_HOOK_MANAGED]`). It inspects repositories registered in `~/.sld/installed-hooks.json`, global storage history (`storage.json`), and common workspace directories (`Projects`, `Documents`, `Desktop`, `workspace`, `repos`, `src`, `dev`, `code`). Only hooks marked with `# [SLD_HOOK_MANAGED]` are touched; custom user hooks are preserved or restored from backup. In addition, hooks feature an auto-recovery mechanism: if the extension is uninstalled while an unindexed hook remains, the hook detects the missing scanner on next commit, cleans itself up, and unblocks the commit.

### Private Repository Salt (`.sld/salt`)
New baseline entries use full 256-bit HMAC-SHA-256 fingerprints keyed with a randomly generated 256-bit repository secret stored in `.sld/salt` (ignored by Git). Run `secret-leak-detector salt init` to initialize the key. For a shared baseline, distribute the same key to authorized developers through an approved secret manager and configure `SLD_SALT` in each developer environment and GitHub Actions. Never commit the key or place it in an issue, PR, log, or chat.

Existing metadata-free v1 baselines remain readable only through a legacy compatibility path. After coordinating the private key across the team and CI, run `secret-leak-detector baseline update` to migrate still-present known findings to the private fingerprint scheme. Old public-salt fingerprints remain vulnerable to offline guessing; rotate affected credentials and remove resolved legacy entries. The validated key is cached for the lifetime of a process, so restart the CLI or VS Code extension after rotating the local key.

## 🛡️ Threat Model

Secret Leak Detector is engineered against 6 primary security threats:
- **T1: Accidental Working-Tree Commit:** Reduced through real-time editor diagnostics and the local pre-commit guardrail; centralized enforcement belongs in the required protected-branch CI scan because local hooks can be bypassed.
- **T2: Zombie Git History Exposure:** Captured via `history` commit log scanner, `timeline`, and `graph` DAG analysis.
- **T3: False Positive Alert Fatigue:** Mitigated via Shannon entropy thresholds and placeholder suppression.
- **T4: Adversarial Obfuscation Evasion:** Neutralized via string de-concatenation, comment stripping, and real compiler AST analysis.
- **T5: Secondary Secret Leakage by Scanner:** Mitigated through masked displays and private-key HMAC-SHA-256 fingerprints.
- **T6: Destructive Remediation Regressions:** Prevented by diff previews, approval gates, and rescan verification.

*For complete threat trees and verification criteria, see [docs/threat-model.md](docs/threat-model.md).*

---

## 🧪 Testing & Verification

Run the comprehensive security engineering test suites (the main regression suite, Git-hook integration tests, and VS Code manifest/architecture tests). Each command prints the exact number of passing tests for the checked-out revision:

```bash
npm test
npm run test:git-hook
npm run test:manifest
npm run test:vscode
```

Execute the 1,000-case comparative multi-scanner benchmark (SLD vs Gitleaks vs TruffleHog vs detect-secrets):

```bash
npm run benchmark:multi
```

Execute the 100-case curated real-world benchmark suite:

```bash
npm run benchmark:realworld
```

Execute large-scale performance benchmarking across payloads up to 1GB:

```bash
npm run benchmark:scale
```

Run the automated CI regression gate (enforcing $F1 \ge 99\%$, $FPR \le 1\%$, $Latency \le 1,000\ \mu\text{s}$):

```bash
npm run benchmark:gate
```

Build the extension and standalone CLI:

```bash
npm run build
```

---

## 📄 License

Proprietary License. All rights reserved © 2026 Moku Lakshith Reddy. See [LICENSE](LICENSE) for full license terms and conditions.


## Security Boundaries and CI Trust Model

Pull-request credential checks run the trusted scanner from the target branch and inspect PR Git blobs without checking out or executing PR code. Main-branch pushes perform a full repository scan using the private baseline key. Local Git hooks are developer guardrails and can be bypassed; protected-branch CI is the centralized enforcement point. See [Security Boundaries and CI Trust Model](SECURITY.md#enforcement-and-coverage-boundaries) for exclusions, trusted CI behavior, and the independent-evaluation requirement.
