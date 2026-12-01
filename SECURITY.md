# Security Policy

## Reporting Security Vulnerabilities

The Secret Leak Detector team takes the security of our software and our users' codebases extremely seriously. If you discover a vulnerability or security flaw in Secret Leak Detector, please report it privately and responsibly so we can resolve it before public disclosure.

### How to Report

Please **do not** report security vulnerabilities through public GitHub issues or discussions.

Instead, please send an encrypted or private report to:
- **Email:** `security@secretleakdetector.dev` (or open a GitHub Security Advisory at [github.com/MokuLakshithReddy/Secret_Leak_Detector/security/advisories/new](https://github.com/MokuLakshithReddy/Secret_Leak_Detector/security/advisories/new))

### What to Include

To help us triage and resolve the issue quickly, please provide:
1. A description of the vulnerability, including attack vector, impact, and affected components.
2. Minimal steps to reproduce the issue (proof of concept, repository structure, or sample payload).
3. The environment in which the issue was discovered (Node.js version, OS, VS Code version, extension version).
4. Any proposed remediations or patches if available.

### Response Time & Policy

- **Initial Response:** Within 48 hours of receipt.
- **Triage & Reproduction:** Within 5 business days.
- **Patch & Advisory:** High-severity issues are prioritized with a patched release and coordinated disclosure window.

---

## Security Architecture & Guarantees

Secret Leak Detector operates under strict security engineering constraints:
1. **Local-Only Execution:** Secret detection, entropy calculation, and structural validation are performed strictly on local files. No outbound network requests are made to third-party endpoints or LLMs.
2. **Fail-Closed Commit Enforcement:** Pre-commit hooks and CI gates block execution when the scanner encounters operational errors or missing dependencies, preventing unverified commits from leaving the local machine.
3. **Secondary Leak Prevention:** Raw secret values are never printed to terminal scrollbacks, serialized in SARIF exports, or forwarded to webview DOMs. All credentials are masked with strict length-bounded redaction ($\le 20\%$ revealed characters).
4. **Crash-Safe Transactional Remediation:** Moving secrets to `.env` enforces atomic backups, file permissions (`0o600`), and `.gitignore` index verification before any disk write.
5. **Private Baseline Fingerprints:** New fingerprints use HMAC-SHA-256 with a randomly generated 256-bit repository key stored in `.sld/salt` (ignored by Git). The file is owner-only on POSIX and has inherited Windows ACLs removed. Run `secret-leak-detector salt init` to initialize it explicitly. For shared baselines, distribute the same key through an approved secret manager and set `SLD_SALT` in every authorized developer environment and as a GitHub Actions repository/environment secret. Do not commit the key or paste it into issues, PRs, logs, or chat. Baselines record a non-secret key identifier so a mismatched key fails clearly instead of making known findings appear new. Pre-metadata v1 baselines are recognized through a legacy-only public-salt compatibility path; `baseline update` migrates still-present known findings to the private scheme and does not whitelist new leaks. Rotate old credentials and remove resolved legacy entries from baselines because their historical fingerprints remain susceptible to offline guessing. The validated private key is cached for the process lifetime; restart the CLI or VS Code extension after rotating the local key.


6. **Safe Extension Lifecycle & Hook Hygiene:** On extension uninstallation, `vscode:uninstall` cleans up pre-commit hooks marked with `# [SLD_HOOK_MANAGED]` across registered repositories (`~/.sld/installed-hooks.json`), global storage history, and standard local workspace roots. Custom unmanaged user hooks are strictly preserved and restored from backups. Pre-commit hooks strictly fail closed by default if the scanner CLI is missing, blocking unverified commits and providing actionable recovery commands. When opted in via `--allow-self-heal`, `SLD_ALLOW_SELF_HEAL=1`, or git config `secret-leak-detector.allow-self-heal true`, hooks safely self-heal by restoring original user backups or removing stranded hooks.


## Enforcement and coverage boundaries

The local pre-commit hook is a developer guardrail and can be bypassed with `git commit --no-verify`, by removing the hook, or by changing `core.hooksPath`. Protected-branch CI is the centralized enforcement point. Pull-request scanning uses a trusted base-branch scanner over Git blobs and does not execute pull-request code. Default directory scans exclude generated `dist/**` and `build/**` trees; use `scan . --scan-build-artifacts` when release artifacts must be included. Binary, unreadable, oversized, unsupported, or LFS content must fail closed or be reported incomplete rather than silently treated as clean.

The trusted PR workflow uses `pull_request_target`, so its code must remain trusted and must never check out, install, or execute code from the PR. The scanner and workflow are built from the target-branch commit. The initial PR that adds the trusted workflow is a bootstrap exception: it cannot run that workflow until the workflow is merged. Require maintainer review for this bootstrap change.

**Required `main` branch rules (repository administrator action):**
1. Require pull requests before merging; disallow direct pushes except a documented emergency process.
2. Require at least one approval and **Require review from Code Owners** so changes to `.github/workflows/**`, the trusted scanner, detector rules, ignore policy, and remediation receive maintainer review.
3. Require the **Trusted PR Secret Scan** status check before merging. Confirm the exact check name displayed by GitHub after the workflow has completed on `main`.
4. Dismiss stale approvals when new commits are pushed and require the branch to be up to date before merging where practical.
5. Do not configure an administrator bypass that silently skips the trusted scan. If an emergency bypass is retained, document and audit its use.

The GitHub integration used for this patch cannot administer branch-protection settings. These rules must be enabled and verified in GitHub repository Settings; documenting them does not mean they are already active.

The committed evaluation corpus is synthetic and author-labelled. It is useful for reproducibility and regression testing, but it is not independent production-accuracy validation. [Issue #46](https://github.com/MokuLakshithReddy/Secret_Leak_Detector/issues/46) remains open until an independent reviewer completes and signs the protocol. Local scans do not contact providers to prove that a credential is currently active or revoked; rotate any exposed credential.


## Trusted pull-request scan coverage

The trusted PR scan resolves the base and head commits, enumerates changed paths, reads each target blob with Git object commands, and passes decoded content directly to `scanContent` from the trusted base-branch scanner. It does not check out PR files, execute PR code, load `.sldignore`, or apply the interactive CLI's directory ignore globs; changed lockfiles and generated build artifacts are therefore inspected. Unsupported dense binary content, Git LFS pointers, symlinks, submodules, unreadable blobs, unsafe paths, and file/total-size limit violations fail closed rather than being silently treated as clean.
