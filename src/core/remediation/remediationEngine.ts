import * as fs from 'fs';
import * as cp from 'child_process';
import * as path from 'path';
import * as os from 'os';
import * as crypto from 'crypto';
import { RuleDefinition, RemediationPlan, SecretFinding } from '../types';
import { redactSecret } from '../redactor/redactor';

export function escapeEnvValue(val: string): string {
  return val
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\$/g, '\\$')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r');
}

/**
 * Returns language-appropriate environment variable accessor syntax.
 */
export function getLanguageReplacement(filePath: string, varName: string): string {
  const ext = path.extname(filePath).toLowerCase();
  switch (ext) {
    case '.py':
      return `os.environ.get("${varName}")`;
    case '.go':
      return `os.Getenv("${varName}")`;
    case '.rb':
      return `ENV['${varName}']`;
    case '.php':
      return `getenv('${varName}')`;
    case '.java':
    case '.kt':
      return `System.getenv("${varName}")`;
    case '.rs':
      return `std::env::var("${varName}").unwrap()`;
    case '.sh':
    case '.bash':
    case '.zsh':
      return `"\${${varName}}"`;
    case '.yaml':
    case '.yml':
    case '.toml':
    case '.env':
      return `\${${varName}}`;
    case '.js':
    case '.jsx':
    case '.ts':
    case '.tsx':
    case '.mjs':
    case '.cjs':
    default:
      return `process.env.${varName}`;
  }
}

/**
 * Returns true only when the source explicitly loads .env at runtime.
 * Moving a literal into .env without a loader silently breaks applications,
 * so unknown runtimes intentionally do not receive the automatic quick fix.
 */
export function supportsDotEnvMigration(source: string, filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  switch (ext) {
    case '.js':
    case '.jsx':
    case '.ts':
    case '.tsx':
    case '.mjs':
    case '.cjs': {
      const directLoader = /(?:import\s*['"]dotenv\/config['"]|require\s*\(\s*['"]dotenv\/config['"]\s*\)|require\s*\(\s*['"]dotenv['"]\s*\)\s*\.\s*config\s*\()/m.test(source);
      const dotenvBinding = /(?:import\s+[^;\n]+\s+from\s+['"]dotenv['"]|(?:const|let|var)\s+dotenv\s*=\s*require\s*\(\s*['"]dotenv['"]\s*\))/m.test(source);
      return directLoader || (dotenvBinding && /\bdotenv\s*\.\s*config\s*\(/m.test(source));
    }
    case '.py': {
      const importsOs = /^\s*import\s+os(?:\s|$)/m.test(source);
      const importsLoader = /(?:^\s*from\s+dotenv\s+import\s+[^\n]*\bload_dotenv\b|^\s*import\s+dotenv\s*$)/m.test(source);
      const callsLoader = /(?:\bload_dotenv|\bdotenv\s*\.\s*load_dotenv)\s*\(/m.test(source);
      return importsOs && importsLoader && callsLoader;
    }
    case '.go': {
      const importBlock = source.match(/import\s*\(([\s\S]*?)\)/m)?.[1] || '';
      const importsOs = /(?:^|\s)"os"/m.test(importBlock) || /^\s*import\s+"os"\s*$/m.test(source);
      const importsGodotenv = /(?:^|\s)(?:[A-Za-z_][A-Za-z0-9_]*\s+)?"github\.com\/joho\/godotenv"/m.test(importBlock) ||
        /^\s*import\s+(?:[A-Za-z_][A-Za-z0-9_]*\s+)?"github\.com\/joho\/godotenv"\s*$/m.test(source);
      return importsOs && importsGodotenv && /godotenv\s*\.\s*Load\s*\(/m.test(source);
    }
    case '.rb':
      return /(?:require\s*['"]dotenv\/(?:load|rails)['"]|Dotenv\s*\.\s*load\s*\()/m.test(source);
    case '.php':
      return /Dotenv::create(?:Immutable|Mutable)\s*\([^;]*\)\s*->\s*(?:load|safeLoad)\s*\(/m.test(source);
    case '.rs':
      return /(?:dotenv|dotenvy)::dotenv\s*\(/m.test(source);
    case '.sh':
    case '.bash':
    case '.zsh':
      return /(?:^|\n)\s*(?:source|\.)\s+['"]?\.env(?:['"])?(?:\s|$)/m.test(source);
    default:
      return false;
  }
}

export function buildRemediationPlan(
  rule: RuleDefinition,
  rawSecret: string,
  filePath: string,
  line: number,
  inferredVarName?: string
): RemediationPlan {
  const envVarName = rule.suggestedEnvName(inferredVarName);
  const replacementCode = getLanguageReplacement(filePath, envVarName);
  const redacted = redactSecret(rawSecret);
  const escapedSecret = escapeEnvValue(rawSecret);

  const steps = [
    `1. Revoke / rotate credential immediately with provider: ${rule.provider}`,
    `2. Migrate secret value to local .env file (${envVarName})`,
    `3. Replace hardcoded literal in ${filePath} with ${replacementCode}`,
    `4. Verify .env is listed in .gitignore so it is never committed`,
    `5. If committed previously, purge from Git history using git-filter-repo or BFG`,
    `6. Rescan file and commit to verify exposure is eliminated`,
  ];

  const envFileSnippet = `${envVarName}="${escapedSecret}"`;
  const envExampleSnippet = `${envVarName}=your_${envVarName.toLowerCase()}_here`;

  const gitHistoryPurgeCommand =
    `# WARNING: Use BFG Repo Cleaner to purge secrets from history (safer than filter-repo --invert-paths):\n` +
    `#   java -jar bfg.jar --replace-text secrets.txt <repo-dir>\n` +
    `# Where secrets.txt lists the exact literal to redact (one per line).\n` +
    `# Then force-push: git push --force --all && git push --force --tags\n` +
    `# Alternatively with git-filter-repo (rewrites content, not paths):\n` +
    `#   git filter-repo --replace-text secrets.txt`;

  // Create unified diff preview
  const diffPreview = `--- a/${filePath}
+++ b/${filePath}
@@ -${line},1 +${line},1 @@
- ... "${redacted}" ...
+ ... ${replacementCode} ...`;

  return {
    steps,
    envVarName,
    replacementCode,
    envFileSnippet,
    envExampleSnippet,
    gitHistoryPurgeCommand,
    diffPreview,
  };
}

export interface ApplyRemediationResult {
  success: boolean;
  message: string;
  envPath: string;
  modifiedFile: string;
  envProtection?: {
    enforced: boolean;
    isUnsupportedFs?: boolean;
    details?: string;
  };
  degradedSecurity?: boolean;
  warning?: string;
}

function resolveSafeWorkspacePath(
  filePath: string, workspaceRoot: string, purpose: string, fsModule: typeof fs, allowMissing = false
): string {
  const rootReal = fsModule.realpathSync(workspaceRoot);
  const candidate = path.resolve(filePath);
  // Accept either the caller's lexical workspace path (which may traverse a
  // root symlink such as /tmp on macOS) or a previously canonicalized path.
  let relative = path.relative(rootReal, candidate);
  if (relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
    relative = path.relative(path.resolve(workspaceRoot), candidate);
  }
  if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
    throw new Error('Refusing to modify ' + purpose + ': path is outside the workspace.');
  }
  const parts = relative.split(path.sep);
  const fileName = parts.pop();
  if (!fileName || fileName === '.' || fileName === '..') throw new Error('Invalid workspace destination path.');
  let parentReal = rootReal;
  for (const part of parts) {
    parentReal = path.join(parentReal, part);
    const parentStat = fsModule.lstatSync(parentReal);
    if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
      throw new Error('Refusing to modify ' + purpose + ': parent path contains a symlink or non-directory.');
    }
    const resolvedParent = fsModule.realpathSync(parentReal);
    const parentRelative = path.relative(rootReal, resolvedParent);
    if (parentRelative === '..' || parentRelative.startsWith('..' + path.sep) || path.isAbsolute(parentRelative)) {
      throw new Error('Refusing to modify ' + purpose + ': parent directory resolves outside the workspace.');
    }
    parentReal = resolvedParent;
  }
  const canonicalPath = path.join(parentReal, fileName);
  let stat: fs.Stats;
  try { stat = fsModule.lstatSync(canonicalPath); }
  catch (err: any) {
    if (allowMissing && err?.code === 'ENOENT') return canonicalPath;
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isFile() || stat.nlink > 1) {
    throw new Error('Refusing to modify ' + purpose + ': expected a regular, non-symlink file with a single hard link.');
  }
  const fileReal = fsModule.realpathSync(canonicalPath);
  const fileRelative = path.relative(rootReal, fileReal);
  if (fileRelative === '..' || fileRelative.startsWith('..' + path.sep) || path.isAbsolute(fileRelative)) {
    throw new Error('Refusing to modify ' + purpose + ': resolved path is outside the workspace.');
  }
  return canonicalPath;
}

function assertSafeWorkspaceFile(filePath: string, workspaceRoot: string, purpose: string, fsModule: typeof fs): void {
  resolveSafeWorkspacePath(filePath, workspaceRoot, purpose, fsModule, false);
}

export interface AtomicWorkspaceWriteOptions {
  mode?: number;
  protectAsSecret?: boolean;
  fsModule?: typeof fs;
  targetPlatform?: string;
  cpModule?: typeof cp;
}

/**
 * Atomic same-directory replacement with a randomized exclusive temp file.
 * Secret-file ACLs are applied to the temp file before credential bytes are written.
 */
export function atomicWriteWorkspaceFile(
  filePath: string, content: string, workspaceRoot: string, options: AtomicWorkspaceWriteOptions = {}
): { enforced: boolean; details?: string; isUnsupportedFs?: boolean } {
  const fsModule = options.fsModule || fs;
  const targetPlatform = options.targetPlatform || process.platform;
  const cpModule = options.cpModule || cp;
  const targetPath = resolveSafeWorkspacePath(filePath, workspaceRoot, 'file destination', fsModule, true);
  let originalStat: fs.Stats | undefined;
  try {
    originalStat = fsModule.lstatSync(targetPath);
    if (originalStat.isSymbolicLink() || !originalStat.isFile() || originalStat.nlink > 1) {
      throw new Error('Refusing atomic write: destination must be a regular file with a single hard link.');
    }
  } catch (err: any) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const mode = options.mode !== undefined ? options.mode : (originalStat ? originalStat.mode & 0o777 : 0o666);
  const directory = path.dirname(targetPath);
  const temporaryPath = path.join(directory, '.' + path.basename(targetPath) + '.sld-' + crypto.randomBytes(16).toString('hex') + '.tmp');
  const noFollow = targetPlatform === 'win32' ? 0 : ((fsModule.constants as any).O_NOFOLLOW || 0);
  const flags = fsModule.constants.O_WRONLY | fsModule.constants.O_CREAT | fsModule.constants.O_EXCL | noFollow;
  let fd: number | null = null;
  let secretProtection: { enforced: boolean; details?: string; isUnsupportedFs?: boolean } | undefined;
  try {
    fd = fsModule.openSync(temporaryPath, flags, mode);
    const openedStat = fsModule.fstatSync(fd);
    if (!openedStat.isFile() || openedStat.nlink > 1) throw new Error('Temporary file is not a regular single-link file.');
    if (options.protectAsSecret) {
      secretProtection = enforceEnvFilePermissions(temporaryPath, fsModule, targetPlatform, cpModule);
      if (!secretProtection.enforced) {
        throw new Error(
          'Could not enforce private .env permissions (' +
          (secretProtection.details || 'unsupported filesystem') +
          '). No credential was written.'
        );
      }
    }
    fsModule.writeFileSync(fd, content, 'utf8');
    fsModule.fsyncSync(fd);
    fsModule.closeSync(fd);
    fd = null;

    resolveSafeWorkspacePath(temporaryPath, workspaceRoot, 'temporary file', fsModule, false);
    const currentTarget = resolveSafeWorkspacePath(targetPath, workspaceRoot, 'file destination', fsModule, true);
    let currentStat: fs.Stats | undefined;
    try { currentStat = fsModule.lstatSync(currentTarget); }
    catch (err: any) { if (err?.code !== 'ENOENT') throw err; }
    if (Boolean(originalStat) !== Boolean(currentStat)) {
      throw new Error('Refusing atomic write: destination appeared or disappeared during replacement.');
    }
    if (originalStat && currentStat && (
      originalStat.dev !== currentStat.dev || originalStat.ino !== currentStat.ino ||
      originalStat.size !== currentStat.size || originalStat.mtimeMs !== currentStat.mtimeMs ||
      originalStat.ctimeMs !== currentStat.ctimeMs
    )) {
      throw new Error('Refusing atomic write: destination changed during replacement; rescan and retry.');
    }

    fsModule.renameSync(temporaryPath, targetPath);
    const writtenStat = fsModule.lstatSync(targetPath);
    if (writtenStat.isSymbolicLink() || !writtenStat.isFile() || writtenStat.nlink > 1) {
      throw new Error('Atomic write postcondition failed: destination is not a regular single-link file.');
    }
    const rootReal = fsModule.realpathSync(workspaceRoot);
    const writtenReal = fsModule.realpathSync(targetPath);
    const writtenRelative = path.relative(rootReal, writtenReal);
    if (writtenRelative === '..' || writtenRelative.startsWith('..' + path.sep) || path.isAbsolute(writtenRelative)) {
      throw new Error('Atomic write postcondition failed: destination resolves outside the workspace.');
    }
    if (options.protectAsSecret) {
      secretProtection = enforceEnvFilePermissions(targetPath, fsModule, targetPlatform, cpModule);
      if (!secretProtection.enforced) {
        throw new Error(
          'Could not retain private .env permissions after atomic replacement (' +
          (secretProtection.details || 'unsupported filesystem') + ').'
        );
      }
    }
    try {
      const dirFd = fsModule.openSync(directory, fsModule.constants.O_RDONLY);
      try { fsModule.fsyncSync(dirFd); } finally { fsModule.closeSync(dirFd); }
    } catch { /* best effort */ }
    return secretProtection || { enforced: true, details: 'Atomic file replacement completed.' };
  } catch (err: any) {
    if (fd !== null) { try { fsModule.closeSync(fd); } catch { /* best effort */ } }
    try { if (fsModule.existsSync(temporaryPath)) fsModule.unlinkSync(temporaryPath); } catch { /* best effort */ }
    throw err;
  }
}



/**
 * Resolves a unique environment variable name, avoiding collisions
 * or reusing existing key if the secret value matches.
 */
export function resolveUniqueEnvVarName(
  envContent: string,
  suggestedName: string,
  rawSecret: string
): { varName: string; isReused: boolean } {
  const lines = envContent.split(/\r?\n/);
  const existingVars = new Map<string, string>();

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx !== -1) {
      const key = trimmed.substring(0, eqIdx).trim();
      let val = trimmed.substring(eqIdx + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.substring(1, val.length - 1);
      }
      existingVars.set(key, val);
    }
  }

  // If suggested name exists with identical secret value, safely reuse it
  if (existingVars.has(suggestedName)) {
    const existingVal = existingVars.get(suggestedName);
    if (existingVal === escapeEnvValue(rawSecret) || existingVal === rawSecret) {
      return { varName: suggestedName, isReused: true };
    }
    // Conflict: variable exists with different value, create unique suffix
    let suffix = 2;
    while (existingVars.has(`${suggestedName}_${suffix}`)) {
      if (existingVars.get(`${suggestedName}_${suffix}`) === rawSecret) {
        return { varName: `${suggestedName}_${suffix}`, isReused: true };
      }
      suffix++;
    }
    return { varName: `${suggestedName}_${suffix}`, isReused: false };
  }

  return { varName: suggestedName, isReused: false };
}

/**
 * Safely updates .gitignore to ensure .env is strictly protected.
 * The update is atomic and refuses symlinked parent paths.
 */
export function ensureGitignoreProtectsEnv(workspaceRoot: string, fsModule: typeof fs = fs): void {
  const gitignorePath = path.join(workspaceRoot, '.gitignore');
  const safePath = resolveSafeWorkspacePath(gitignorePath, workspaceRoot, '.gitignore file', fsModule, true);
  const exists = fsModule.existsSync(safePath);
  const content = exists ? fsModule.readFileSync(safePath, 'utf8') : '';
  const lines = content.split(/\r?\n/);
  const hasExactEnv = lines.some((line) => /^\s*\.env(?:\s|$)/.test(line));
  if (!hasExactEnv) {
    const prefix = content.endsWith('\n') || content.length === 0 ? '' : '\n';
    atomicWriteWorkspaceFile(safePath, content + prefix + '# Credentials\n.env\n.env.*.local\n', workspaceRoot, { fsModule });
  }

  try {
    const { execFileSync } = require('child_process');
    try {
      execFileSync('git', ['rev-parse', '--is-inside-work-tree'], { cwd: workspaceRoot, stdio: 'ignore' });
    } catch { return; }
    try {
      execFileSync('git', ['ls-files', '--error-unmatch', '.env'], { cwd: workspaceRoot, stdio: 'ignore' });
      throw new Error('.env is already tracked in Git index. Run "git rm --cached .env" to untrack it before storing secrets.');
    } catch (lsErr: any) {
      if (lsErr.message && lsErr.message.includes('already tracked in Git index')) throw lsErr;
    }
    try {
      execFileSync('git', ['check-ignore', '-q', '.env'], { cwd: workspaceRoot, stdio: 'ignore' });
    } catch {
      throw new Error('.env is not ignored by Git according to git check-ignore.');
    }
  } catch (err: any) {
    if (err.message && (err.message.includes('already tracked') || err.message.includes('not ignored by Git'))) throw err;
  }
}

/**
 * Enforces strict filesystem permissions on .env files to ensure credentials are protected.
 * - On POSIX systems, enforces octal mode 0600 (owner read/write only).
 * - On Windows (NTFS), hardens the Access Control List (ACL) via `icacls`, removing inherited
 *   permissions and restricting explicit access to the current executing user only.
 *   On non-NTFS volumes (e.g. FAT32/exFAT) where Windows ACLs are not supported, verifies read/write access.
 */
export interface SecurityPrincipal {
  username: string;
  domain?: string;
  qualifiedName: string;
  userSid?: string;
}

/**
 * Discovers the current user's security principal on Windows (or fallback environments),
 * querying whoami /user to obtain the authoritative domain, username, and account SID.
 */
export function getCurrentSecurityPrincipal(
  cpModule: typeof cp = cp,
  targetPlatform: string = process.platform
): SecurityPrincipal {
  let username = process.env.USERNAME || process.env.USER;
  if (!username) {
    try {
      username = os.userInfo().username;
    } catch {}
  }
  if (!username) {
    username = 'unknown';
  }

  let domain = process.env.USERDOMAIN;
  let qualifiedName = domain ? `${domain}\\${username}` : username;
  let userSid: string | undefined = process.env.USER_SID;

  if (targetPlatform === 'win32') {
    try {
      const whoamiOut = cpModule
        .execFileSync('whoami', ['/user', '/fo', 'csv'], {
          encoding: 'utf8',
          stdio: 'pipe',
          windowsHide: true,
        })
        .toString();

      const lines = whoamiOut.split(/\r?\n/).filter((l) => l.trim().length > 0);
      for (const line of lines) {
        if (/User Name.*SID/i.test(line)) continue;
        const match = line.match(/"([^"]+)"\s*,\s*"([^"]+)"/);
        if (match) {
          qualifiedName = match[1].trim();
          userSid = match[2].trim();
          if (qualifiedName.includes('\\')) {
            const parts = qualifiedName.split('\\');
            domain = parts[0];
            username = parts.slice(1).join('\\');
          }
          break;
        }
      }
    } catch {
      // whoami not available or mocked; fall back to environment / os values
    }
  }

  return { username, domain, qualifiedName, userSid };
}

/**
 * Strictly verifies whether an Access Control Entry (ACE) principal matches the current user or SYSTEM.
 * Never matches on bare username suffixes when a domain prefix differs (preventing OTHERDOMAIN\user from
 * matching CURRENTDOMAIN\user), and checks the account SID when available.
 */
export function isPrincipalAuthorized(rawAccount: string, principal: SecurityPrincipal): boolean {
  const accountTrim = rawAccount.trim();
  const accountLower = accountTrim.toLowerCase();
  const accountBare = accountTrim.split('\\').pop()?.toLowerCase() || '';

  // SYSTEM account check (NT AUTHORITY\SYSTEM, SID S-1-5-18)
  if (
    accountLower === 'nt authority\\system' ||
    accountBare === 'system' ||
    accountLower === 's-1-5-18' ||
    accountLower === '*s-1-5-18'
  ) {
    return true;
  }

  // Exact SID check
  const sidCandidate = accountLower.startsWith('*') ? accountLower.slice(1) : accountLower;
  if (principal.userSid && sidCandidate === principal.userSid.toLowerCase()) {
    return true;
  }

  // Domain-qualified account check (e.g. "DOMAIN\username")
  if (accountTrim.includes('\\')) {
    // If account has a domain prefix, it MUST match the current user's fully qualified domain\username.
    // Accounts with differing domain prefixes (e.g. "OTHERDOMAIN\Lakshith") will NEVER match!
    return accountLower === principal.qualifiedName.toLowerCase();
  }

  // Bare account check without domain prefix (e.g. "testuser", "runner", or local account)
  // Bare name matches ONLY if bare username matches the current user's username
  return accountBare === principal.username.toLowerCase();
}

/**
 * Enforces strict 0600 file permissions on POSIX, and user-exclusive ACLs on Windows:
 * - On POSIX: sets mode to 0600 (owner read/write only, zero permissions for group/others)
 *   and verifies the resulting mode using statSync.
 * - On Windows (NTFS):
 *   1. Strips inherited permissions and explicitly grants the current user Full Control (:F).
 *   2. Queries existing explicit Access Control Entries (ACEs) via icacls.
 *   3. Actively strips any broad or unsafe explicit permissions granted to other accounts/groups
 *      (e.g. Everyone, BUILTIN\Users, Guest, secondary accounts).
 *   4. Verifies effective ACLs, ensuring only the current user (and SYSTEM) retains access.
 *   5. Distinguishes genuinely unsupported filesystems (e.g. FAT32/exFAT) from security or
 *      operational errors, throwing descriptive errors when ACL protection cannot be enforced.
 */
export function enforceEnvFilePermissions(
  envPath: string,
  fsModule: typeof fs = fs,
  targetPlatform: string = process.platform,
  cpModule: typeof cp = cp
): { enforced: boolean; isUnsupportedFs?: boolean; details?: string } {
  if (targetPlatform === 'win32') {
    fsModule.accessSync(envPath, fs.constants.R_OK | fs.constants.W_OK);
    const principal = getCurrentSecurityPrincipal(cpModule, targetPlatform);
    if (!principal.username || principal.username === 'unknown') {
      throw new Error('Failed to enforce Windows ACLs: neither USERNAME nor USER environment variable is set');
    }

    try {
      // 1. Remove inherited ACLs and grant exclusive Full Control to the current user principal
      const grantTarget = principal.qualifiedName || principal.username;
      cpModule.execFileSync('icacls', [envPath, '/inheritance:r', '/grant:r', `${grantTarget}:F`], {
        stdio: 'pipe',
        windowsHide: true,
      });

      // 2. Query effective ACLs to discover any explicit permissions granted to other accounts
      const queryOut = cpModule
        .execFileSync('icacls', [envPath], {
          encoding: 'utf8',
          stdio: 'pipe',
          windowsHide: true,
        })
        .toString();

      const lines = queryOut.split(/\r?\n/).filter((l: string) => l.trim().length > 0);
      const unsafeAccounts: string[] = [];

      for (const line of lines) {
        if (/successfully processed|failed processing|processed file/i.test(line)) continue;
        const match = line.match(/(?:^|[^\\]\s+|^.+?\s+)([A-Za-z0-9_\\\-\.\$@\* ]+?):(\([^\)]+\)+)/);
        if (match) {
          const rawAccount = match[1].trim();
          if (!isPrincipalAuthorized(rawAccount, principal)) {
            unsafeAccounts.push(rawAccount);
          }
        }
      }

      // 3. Remove all discovered unsafe explicit accounts
      for (const unsafeAcc of unsafeAccounts) {
        try {
          cpModule.execFileSync('icacls', [envPath, '/remove', unsafeAcc], {
            stdio: 'pipe',
            windowsHide: true,
          });
        } catch (removeErr: any) {
          throw new Error(`Failed to remove unsafe explicit ACL for account '${unsafeAcc}': ${removeErr?.message || removeErr}`);
        }
      }

      // 4. Verify effective permissions after cleanup
      const verifyOut = cpModule
        .execFileSync('icacls', [envPath], {
          encoding: 'utf8',
          stdio: 'pipe',
          windowsHide: true,
        })
        .toString();

      const remainingUnsafe: string[] = [];
      for (const line of verifyOut.split(/\r?\n/).filter(Boolean)) {
        if (/successfully processed|failed processing|processed file/i.test(line)) continue;
        const match = line.match(/(?:^|[^\\]\s+|^.+?\s+)([A-Za-z0-9_\\\-\.\$@\* ]+?):(\([^\)]+\)+)/);
        if (match) {
          const rawAccount = match[1].trim();
          if (!isPrincipalAuthorized(rawAccount, principal)) {
            remainingUnsafe.push(rawAccount);
          }
        }
      }

      if (remainingUnsafe.length > 0) {
        throw new Error(
          `Security error: Windows ACL enforcement failed on '${envPath}'. Unsafe explicit permissions remain for: ${remainingUnsafe.join(', ')}`
        );
      }

      return { enforced: true, details: `ACL hardened exclusively for ${principal.qualifiedName}` };
    } catch (err: any) {
      const errMsg = err?.message || String(err);
      const isUnsupportedFs =
        /does not support ACL|not supported|Incorrect function|No security ID|0x80070001|The volume does not support/i.test(errMsg);

      if (isUnsupportedFs) {
        return {
          enforced: false,
          isUnsupportedFs: true,
          details: `Volume does not support ACLs (FAT32/exFAT): ${errMsg}`,
        };
      }

      // Operational or security failure on supported volume: do NOT swallow!
      throw new Error(`Failed to enforce Windows ACL protection on '${envPath}': ${errMsg}`);
    }
  } else {
    try {
      fsModule.chmodSync(envPath, 0o600);
    } catch (err: any) {
      throw new Error(`Failed to chmod .env to 0600: ${err?.message || err}`);
    }
    const stat = fsModule.statSync(envPath);
    const mode = stat.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new Error(`Permission enforcement failed: .env file mode is 0o${mode.toString(8)}, expected 0o600`);
    }
    return { enforced: true, details: 'POSIX mode set to 0600' };
  }
}

/**
 * Replace only the exact source span that produced the finding. A repeated
 * credential elsewhere in the file must not be rewritten as a side effect.
 * Findings from the direct scanner point at the secret characters; findings
 * produced by deobfuscation point at the complete source expression.
 */
export function replaceFindingSource(
  content: string,
  finding: Pick<SecretFinding, 'line' | 'column' | 'length' | 'rawSecret' | 'sourceExpression'>,
  replacementCode: string
): string {
  if (!Number.isInteger(finding.line) || finding.line < 1 ||
      !Number.isInteger(finding.column) || finding.column < 1 ||
      !Number.isInteger(finding.length) || finding.length < 1) {
    throw new Error('Cannot safely remediate a finding with invalid source coordinates.');
  }

  let lineStart = 0;
  for (let line = 1; line < finding.line; line++) {
    const newline = content.indexOf('\n', lineStart);
    if (newline === -1) {
      throw new Error('Cannot safely remediate: finding line is outside the current source file.');
    }
    lineStart = newline + 1;
  }

  const sourceStart = lineStart + finding.column - 1;
  if (sourceStart > content.length) {
    throw new Error('Cannot safely remediate: finding column is outside the current source line.');
  }

  if (finding.sourceExpression !== undefined) {
    const sourceEnd = sourceStart + finding.length;
    const actualExpression = content.slice(sourceStart, sourceEnd);
    if (actualExpression !== finding.sourceExpression) {
      throw new Error('Cannot safely remediate: the detected source expression has changed. Rescan before retrying.');
    }

    const leadingWhitespace = actualExpression.match(/^\s*/)?.[0] || '';
    const trailingWhitespace = actualExpression.match(/\s*$/)?.[0] || '';
    if (leadingWhitespace.length + trailingWhitespace.length >= actualExpression.length) {
      throw new Error('Cannot safely remediate: the detected source expression is empty or ambiguous.');
    }

    return content.slice(0, sourceStart) + leadingWhitespace + replacementCode +
      trailingWhitespace + content.slice(sourceEnd);
  }

  const secretEnd = sourceStart + finding.rawSecret.length;
  if (content.slice(sourceStart, secretEnd) !== finding.rawSecret) {
    throw new Error('Cannot safely remediate: the detected credential has moved or changed. Rescan before retrying.');
  }

  let replaceStart = sourceStart;
  let replaceEnd = secretEnd;
  const quoteBefore = content[replaceStart - 1];
  const quoteAfter = content[replaceEnd];
  if ((quoteBefore === '"' || quoteBefore === "'" || quoteBefore === '`') &&
      quoteAfter === quoteBefore) {
    replaceStart--;
    replaceEnd++;
  }

  return content.slice(0, replaceStart) + replacementCode + content.slice(replaceEnd);
}

export function applyControlledRemediation(
  finding: SecretFinding,
  workspaceRoot: string,
  fsModule: typeof fs = fs,
  targetPlatform: string = process.platform,
  cpModule: typeof cp = cp
): ApplyRemediationResult {
  const targetFile = finding.fullPath;
  let safeTargetFile = targetFile;
  let safeEnvPath = path.join(workspaceRoot, '.env');
  let safeGitignorePath = path.join(workspaceRoot, '.gitignore');
  let safeEnvExamplePath = path.join(workspaceRoot, '.env.example');
  let originalFileContent: string | null = null;
  let originalEnvContent: string | null = null;
  let originalGitignoreContent: string | null = null;
  let originalEnvExampleContent: string | null = null;
  // Track whether each file was newly created by this function
  let envWasNewlyCreated = false;
  let gitignoreWasNewlyCreated = false;
  let envExampleWasNewlyCreated = false;
  const envPath = path.join(workspaceRoot, '.env');
  const gitignorePath = path.join(workspaceRoot, '.gitignore');
  const envExamplePath = path.join(workspaceRoot, '.env.example');

  try {
    if (!fsModule.existsSync(targetFile)) {
      return {
        success: false,
        message: `Target file not found: ${targetFile}`,
        envPath: '',
        modifiedFile: targetFile,
      };
    }

    safeTargetFile = resolveSafeWorkspacePath(targetFile, workspaceRoot, 'source file', fsModule, false);
    originalFileContent = fsModule.readFileSync(safeTargetFile, 'utf8');
    if (!supportsDotEnvMigration(originalFileContent, safeTargetFile)) {
      return {
        success: false,
        message: 'Automatic .env migration is unavailable: no supported .env runtime loader was detected in this file. Configure the environment loader first, then retry.',
        envPath: '',
        modifiedFile: targetFile,
      };
    }
    const secretToSearch = finding.sourceExpression || finding.rawSecret;
    if (!originalFileContent.includes(secretToSearch) && !originalFileContent.includes(finding.rawSecret)) {
      return {
        success: false,
        message: 'Secret no longer found in target file (may have already been modified).',
        envPath: '',
        modifiedFile: targetFile,
      };
    }

    // 1. Read existing .env if present and determine unique variable name
    let envContent = '';
    safeEnvPath = resolveSafeWorkspacePath(envPath, workspaceRoot, '.env file', fsModule, true);
    if (fsModule.existsSync(safeEnvPath)) {
      safeEnvPath = resolveSafeWorkspacePath(envPath, workspaceRoot, '.env file', fsModule, false);
      originalEnvContent = fsModule.readFileSync(safeEnvPath, 'utf8');
      envContent = originalEnvContent;
    } else {
      atomicWriteWorkspaceFile(safeEnvPath, '', workspaceRoot, {
        fsModule, targetPlatform, cpModule, mode: 0o600, protectAsSecret: true,
      });
      envWasNewlyCreated = true;
    }
    safeEnvPath = resolveSafeWorkspacePath(envPath, workspaceRoot, '.env file', fsModule, false);

    safeGitignorePath = resolveSafeWorkspacePath(gitignorePath, workspaceRoot, '.gitignore file', fsModule, true);
    if (fsModule.existsSync(safeGitignorePath)) {
      safeGitignorePath = resolveSafeWorkspacePath(gitignorePath, workspaceRoot, '.gitignore file', fsModule, false);
      originalGitignoreContent = fsModule.readFileSync(safeGitignorePath, 'utf8');
    } else {
      gitignoreWasNewlyCreated = true;
    }

    const suggestedName = finding.remediation?.envVarName || 'API_KEY';
    const { varName, isReused } = resolveUniqueEnvVarName(envContent, suggestedName, finding.rawSecret);
    const replacementCode = getLanguageReplacement(safeTargetFile, varName);
    // Validate the exact source span before mutating .env or any configuration file.
    const newContent = replaceFindingSource(originalFileContent, finding, replacementCode);
    const escapedValue = escapeEnvValue(finding.rawSecret);
    const envLine = `${varName}="${escapedValue}"\n`;

    // 2. Ensure .gitignore protects .env BEFORE writing credentials to disk.
    ensureGitignoreProtectsEnv(workspaceRoot, fsModule);

    // 3. Atomically replace .env. The temp file is ACL-hardened before secrets are written.
    let envProtection: { enforced: boolean; details?: string; isUnsupportedFs?: boolean };
    if (!isReused) {
      const prefix = envContent.endsWith('\n') || envContent.length === 0 ? '' : '\n';
      envProtection = atomicWriteWorkspaceFile(
        safeEnvPath, envContent + prefix + envLine, workspaceRoot,
        { fsModule, targetPlatform, cpModule, mode: 0o600, protectAsSecret: true }
      );
    } else {
      envProtection = enforceEnvFilePermissions(safeEnvPath, fsModule, targetPlatform, cpModule);
      if (!envProtection.enforced) {
        throw new Error(`Could not enforce private .env permissions (${envProtection.details || 'unsupported filesystem'}).`);
      }
    }
    const degradedSecurity = false;
    const warning: string | undefined = undefined;
    const message = `Successfully migrated ${finding.type} to .env (${varName}) and replaced in ${finding.file}.`;

    // 4. Update .env.example
    const exampleLine = `${varName}=your_${varName.toLowerCase()}_here\n`;
    safeEnvExamplePath = resolveSafeWorkspacePath(envExamplePath, workspaceRoot, '.env.example file', fsModule, true);
    const envExampleExists = fsModule.existsSync(safeEnvExamplePath);
    let envExampleContent = '';
    if (!envExampleExists) {
      envExampleWasNewlyCreated = true;
    } else {
      safeEnvExamplePath = resolveSafeWorkspacePath(envExamplePath, workspaceRoot, '.env.example file', fsModule, false);
      originalEnvExampleContent = fsModule.readFileSync(safeEnvExamplePath, 'utf8');
      envExampleContent = originalEnvExampleContent;
    }
    if (!envExampleExists || !envExampleContent.includes(varName)) {
      const exPrefix = envExampleContent.endsWith('\n') || envExampleContent.length === 0 ? '' : '\n';
      atomicWriteWorkspaceFile(safeEnvExamplePath, envExampleContent + exPrefix + exampleLine, workspaceRoot, {
        fsModule, targetPlatform, cpModule,
      });
    }

    // 5. Replace the source through the same atomic, path-validated writer.
    atomicWriteWorkspaceFile(safeTargetFile, newContent, workspaceRoot, { fsModule, targetPlatform, cpModule });

    return {
      success: true,
      message,
      envPath,
      modifiedFile: targetFile,
      envProtection,
      degradedSecurity,
      warning,
    };
  } catch (err: any) {
    // Transactional Rollback: restore all mutated files to their pre-call state.
    const rollbackFailures: string[] = [];

    // Rollback uses the same randomized exclusive temp file and path validation.
    const atomicWrite = (filePath: string, content: string, protectAsSecret = false): void => {
      atomicWriteWorkspaceFile(filePath, content, workspaceRoot, {
        fsModule, targetPlatform, cpModule,
        mode: protectAsSecret ? 0o600 : undefined,
        protectAsSecret,
      });
    };

    // Source file
    if (originalFileContent !== null) {
      try {
        let currentContent: string | null = null;
        try { currentContent = fsModule.readFileSync(safeTargetFile, 'utf8'); }
        catch (readErr: any) { if (readErr?.code !== 'ENOENT') throw readErr; }
        if (currentContent !== originalFileContent) atomicWrite(safeTargetFile, originalFileContent);
        const restored = fsModule.readFileSync(safeTargetFile, 'utf8');
        if (restored !== originalFileContent) {
          rollbackFailures.push(`source file restored with mismatched content (${targetFile})`);
        }
      } catch (rbErr: any) {
        rollbackFailures.push(`source file restore failed (${targetFile}): ${rbErr.message}`);
      }
    }

    // .env: delete if newly created, restore if pre-existing
    if (envWasNewlyCreated && fsModule.existsSync(envPath)) {
      try {
        const safeCreatedEnv = resolveSafeWorkspacePath(envPath, workspaceRoot, '.env rollback target', fsModule, false);
        fsModule.unlinkSync(safeCreatedEnv);
        if (fsModule.existsSync(safeCreatedEnv)) rollbackFailures.push(`.env delete did not take effect`);
      } catch (rbErr: any) {
        rollbackFailures.push(`.env delete failed: ${rbErr.message}`);
      }
    } else if (originalEnvContent !== null) {
      try {
        let currentContent: string | null = null;
        try { currentContent = fsModule.readFileSync(safeEnvPath, 'utf8'); }
        catch (readErr: any) { if (readErr?.code !== 'ENOENT') throw readErr; }
        if (currentContent !== originalEnvContent) atomicWrite(safeEnvPath, originalEnvContent, true);
      } catch (rbErr: any) {
        rollbackFailures.push(`.env restore failed: ${rbErr.message}`);
      }
    }

    // .gitignore: delete if newly created, restore if pre-existing
    if (gitignoreWasNewlyCreated && fsModule.existsSync(gitignorePath)) {
      try {
        const safeCreatedGitignore = resolveSafeWorkspacePath(gitignorePath, workspaceRoot, '.gitignore rollback target', fsModule, false);
        fsModule.unlinkSync(safeCreatedGitignore);
        if (fsModule.existsSync(safeCreatedGitignore)) rollbackFailures.push(`.gitignore delete did not take effect`);
      } catch (rbErr: any) {
        rollbackFailures.push(`.gitignore delete failed: ${rbErr.message}`);
      }
    } else if (originalGitignoreContent !== null) {
      try {
        let currentContent: string | null = null;
        try { currentContent = fsModule.readFileSync(safeGitignorePath, 'utf8'); }
        catch (readErr: any) { if (readErr?.code !== 'ENOENT') throw readErr; }
        if (currentContent !== originalGitignoreContent) atomicWrite(safeGitignorePath, originalGitignoreContent);
      } catch (rbErr: any) {
        rollbackFailures.push(`.gitignore restore failed: ${rbErr.message}`);
      }
    }

    // .env.example: delete if newly created, restore if pre-existing
    const envExamplePath = path.join(workspaceRoot, '.env.example');
    if (envExampleWasNewlyCreated && fsModule.existsSync(envExamplePath)) {
      try {
        const safeCreatedExample = resolveSafeWorkspacePath(envExamplePath, workspaceRoot, '.env.example rollback target', fsModule, false);
        fsModule.unlinkSync(safeCreatedExample);
        if (fsModule.existsSync(safeCreatedExample)) rollbackFailures.push(`.env.example delete did not take effect`);
      } catch (rbErr: any) {
        rollbackFailures.push(`.env.example delete failed: ${rbErr.message}`);
      }
    } else if (originalEnvExampleContent !== null) {
      try {
        let currentContent: string | null = null;
        try { currentContent = fsModule.readFileSync(safeEnvExamplePath, 'utf8'); }
        catch (readErr: any) { if (readErr?.code !== 'ENOENT') throw readErr; }
        if (currentContent !== originalEnvExampleContent) atomicWrite(safeEnvExamplePath, originalEnvExampleContent);
      } catch (rbErr: any) {
        rollbackFailures.push(`.env.example restore failed: ${rbErr.message}`);
      }
    }

    const rollbackStatus =
      rollbackFailures.length === 0
        ? 'Rollback completed successfully.'
        : `ROLLBACK INCOMPLETE — manual inspection required: ${rollbackFailures.join('; ')}`;

    return {
      success: false,
      message: `Remediation failed: ${err.message}. ${rollbackStatus}`,
      envPath: '',
      modifiedFile: finding.fullPath,
    };
  }
}

function escapeRegExp(string: string): string {
  return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
