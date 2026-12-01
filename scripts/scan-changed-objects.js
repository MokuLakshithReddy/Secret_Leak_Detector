#!/usr/bin/env node
'use strict';
// Trusted PR scanner: reads Git objects only; never checks out or executes PR code.
const cp = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const MAX_CHANGED_FILES = 2000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const MAX_DIFF_BYTES = 64 * 1024 * 1024;
const MAX_SCAN_OUTPUT_BYTES = 32 * 1024 * 1024;
function git(args, cwd, options = {}) {
  return cp.execFileSync('git', args, { cwd: cwd, encoding: options.encoding, maxBuffer: options.maxBuffer || MAX_DIFF_BYTES, stdio: ['ignore', 'pipe', 'pipe'] });
}
function resolveCommit(ref, cwd) {
  const sha = String(git(['rev-parse', '--verify', '--quiet', '--end-of-options', String(ref) + '^{commit}'], cwd, { encoding: 'utf8' })).trim();
  if (!/^[0-9a-f]{40,64}$/i.test(sha)) throw new Error('Git did not resolve a valid commit.');
  return sha;
}
function parseTree(treeBuffer) {
  const entries = new Map();
  const records = treeBuffer.toString('utf8').split('\0').filter(Boolean);
  for (const record of records) {
    const tab = record.indexOf('\t');
    if (tab < 0) throw new Error('Git returned a malformed tree entry.');
    const meta = record.slice(0, tab).split(' ');
    const filePath = record.slice(tab + 1);
    if (meta.length !== 3 || !filePath || entries.has(filePath) || filePath.includes('\uFFFD')) throw new Error('Git returned an ambiguous or non-UTF-8 tree entry.');
    entries.set(filePath, { mode: meta[0], type: meta[1], sha: meta[2] });
  }
  return entries;
}
function emptySarif() {
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'Secret Leak Detector', informationUri: 'https://github.com/MokuLakshithReddy/Secret_Leak_Detector', rules: [] } }, results: [] }] };
}
function parseSarif(stdout, filePath) {
  let report;
  try { report = JSON.parse(stdout); } catch (_) { throw new Error('Trusted scanner returned invalid SARIF for: ' + filePath); }
  if (!report || report.version !== '2.1.0' || !Array.isArray(report.runs) || report.runs.length !== 1 || !report.runs[0] || !report.runs[0].tool || !report.runs[0].tool.driver || !Array.isArray(report.runs[0].results)) throw new Error('Trusted scanner returned incomplete SARIF for: ' + filePath);
  return report;
}
function scanChangedObjects(options = {}) {
  const workspaceRoot = path.resolve(options.workspaceRoot || process.cwd());
  const baseRef = options.baseRef;
  const headRef = options.headRef || 'HEAD';
  const cliPath = path.resolve(options.cliPath || path.join(__dirname, '..', 'dist', 'cli.js'));
  if (typeof baseRef !== 'string' || !baseRef.trim()) throw new Error('A pull-request base commit is required.');
  if (!fs.existsSync(cliPath)) throw new Error('Trusted scanner CLI is missing: ' + cliPath);
  const baseSha = resolveCommit(baseRef, workspaceRoot);
  const headSha = resolveCommit(headRef, workspaceRoot);
  const diff = git(['diff', '--name-only', '-z', '--diff-filter=ACMRT', baseSha + '...' + headSha, '--'], workspaceRoot);
  const changedPaths = diff.toString('utf8').split('\0').filter(Boolean);
  if (changedPaths.length > MAX_CHANGED_FILES) throw new Error('Pull request exceeds changed-file limit; refusing incomplete scan.');
  const tree = parseTree(git(['ls-tree', '-rz', '--full-tree', headSha], workspaceRoot));
  const scanRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sld-trusted-pr-scan-'));
  const sarif = emptySarif();
  const mergedRules = new Map();
  const childEnv = { ...process.env };
  ['SLD_SALT','SLD_FINGERPRINT_SALT','SLD_BASE_REF','SLD_ISOLATE_BASELINE_TESTS','GITHUB_BASE_REF','GITHUB_EVENT_BEFORE','GITHUB_ACTIONS','GITLAB_CI'].forEach((key) => { delete childEnv[key]; });
  childEnv.CI = 'true';
  childEnv.SLD_DISALLOW_INLINE_IGNORE = '1';
  let scannedFiles = 0;
  let totalBytes = 0;
  let blockingFinding = false;
  try {
    for (const repoPath of changedPaths) {
      if (repoPath.includes('\\') || path.posix.isAbsolute(repoPath) || path.win32.isAbsolute(repoPath) || repoPath.split('/').some((part) => !part || part === '.' || part === '..')) throw new Error('Unsafe repository-relative path: ' + JSON.stringify(repoPath));
      const entry = tree.get(repoPath);
      if (!entry) continue;
      if (entry.type !== 'blob' || (entry.mode !== '100644' && entry.mode !== '100755')) throw new Error('Changed path is not a regular file (symlink/submodule): ' + JSON.stringify(repoPath));
      const size = Number(String(git(['cat-file', '-s', entry.sha], workspaceRoot, { encoding: 'utf8' })).trim());
      if (!Number.isSafeInteger(size) || size < 0 || size > MAX_FILE_BYTES) throw new Error('Changed file exceeds size limit: ' + JSON.stringify(repoPath));
      totalBytes += size;
      if (totalBytes > MAX_TOTAL_BYTES) throw new Error('Pull request exceeds total blob scan limit.');
      const blob = git(['cat-file', 'blob', entry.sha], workspaceRoot, { maxBuffer: MAX_FILE_BYTES + 1024 });
      if (!Buffer.isBuffer(blob) || blob.length !== size) throw new Error('Could not read complete Git blob: ' + JSON.stringify(repoPath));
      const lfsHeader = 'version https://git-lfs.github.com/spec/v1';
      if (blob.subarray(0, Buffer.byteLength(lfsHeader)).toString('utf8') === lfsHeader) throw new Error('Changed file is a Git LFS pointer; content not inspected: ' + JSON.stringify(repoPath));
      const targetPath = path.resolve(scanRoot, ...repoPath.split('/'));
      const relative = path.relative(scanRoot, targetPath);
      if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) throw new Error('Changed path escapes scan workspace: ' + JSON.stringify(repoPath));
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      const fd = fs.openSync(targetPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, entry.mode === '100755' ? 0o700 : 0o600);
      try { fs.writeFileSync(fd, blob); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      let stdout = '';
      let status = 0;
      try {
        stdout = cp.execFileSync(process.execPath, [cliPath, 'scan', './' + repoPath, '--sarif', '--fail-on', 'HIGH'], { cwd: scanRoot, env: childEnv, encoding: 'utf8', maxBuffer: MAX_SCAN_OUTPUT_BYTES, stdio: ['ignore', 'pipe', 'pipe'] });
      } catch (error) {
        status = Number.isInteger(error.status) ? error.status : 2;
        stdout = error.stdout ? String(error.stdout) : '';
        if (status !== 1) {
          const diagnostic = error.stderr ? String(error.stderr).trim() : '';
          throw new Error('Trusted scanner failed for ' + JSON.stringify(repoPath) + ' (exit ' + status + ')' + (diagnostic ? ': ' + diagnostic.slice(0, 1200) : '.'));
        }
      }
      const report = parseSarif(stdout, repoPath);
      const run = report.runs[0];
      if (scannedFiles === 0) sarif.runs[0].tool.driver = { ...run.tool.driver, rules: [] };
      for (const rule of (run.tool.driver.rules || [])) if (rule.id && !mergedRules.has(rule.id)) mergedRules.set(rule.id, rule);
      for (const result of run.results) for (const location of (result.locations || [])) {
        const physical = location && location.physicalLocation;
        if (physical && physical.artifactLocation) physical.artifactLocation.uri = repoPath;
      }
      sarif.runs[0].results.push(...run.results);
      if (status === 1) blockingFinding = true;
      scannedFiles++;
    }
    sarif.runs[0].tool.driver.rules = Array.from(mergedRules.values());
    return { sarif: sarif, exitCode: blockingFinding ? 1 : 0, changedFiles: changedPaths.length, scannedFiles: scannedFiles, baseSha: baseSha, headSha: headSha };
  } finally { fs.rmSync(scanRoot, { recursive: true, force: true }); }
}
function selfTest() {
  const cliPath = path.resolve(__dirname, '..', 'dist', 'cli.js');
  if (!fs.existsSync(cliPath)) throw new Error('Build trusted CLI before changed-object scanner self-test.');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sld-changed-object-self-test-'));
  try {
    git(['init', '-q'], root);
    git(['config', 'user.name', 'SLD Trusted Scanner Test'], root);
    git(['config', 'user.email', 'sld-trusted-test@example.invalid'], root);
    fs.writeFileSync(path.join(root, 'README.txt'), 'clean baseline\n', 'utf8');
    git(['add', '--', 'README.txt'], root);
    git(['commit', '-m', 'baseline'], root);
    const baseSha = resolveCommit('HEAD', root);
    const synthetic = String.fromCharCode(65, 75, 73, 65, 49, 50, 51, 52, 53, 54, 55, 56, 57, 48, 65, 66, 67, 68, 69, 70);
    fs.mkdirSync(path.join(root, 'folder with spaces'), { recursive: true });
    fs.writeFileSync(path.join(root, 'folder with spaces', 'credential.fixture.ts'), 'const AWS_ACCESS_KEY_ID = "' + synthetic + '";\n', 'utf8');
    git(['add', '--', 'folder with spaces/credential.fixture.ts'], root);
    git(['commit', '-m', 'synthetic credential fixture'], root);
    const found = scanChangedObjects({ workspaceRoot: root, baseRef: baseSha, headRef: 'HEAD', cliPath: cliPath });
    if (found.exitCode !== 1 || found.scannedFiles !== 1 || found.sarif.runs[0].results.length < 1) throw new Error('Trusted scanner did not detect synthetic fixture.');
    if (JSON.stringify(found.sarif).includes(synthetic)) throw new Error('Trusted SARIF exposed credential value.');
    const currentSha = resolveCommit('HEAD', root);
    const clean = scanChangedObjects({ workspaceRoot: root, baseRef: currentSha, headRef: 'HEAD', cliPath: cliPath });
    if (clean.exitCode !== 0 || clean.scannedFiles !== 0 || clean.sarif.runs[0].results.length !== 0) throw new Error('Empty diff should produce clean SARIF.');
    console.log('Trusted changed-object scanner self-test passed: blob-only scanning, safe paths, redaction, empty diffs.');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
}
if (require.main === module) {
  try {
    if (process.argv.includes('--self-test')) selfTest();
    else {
      const result = scanChangedObjects({ baseRef: process.argv[2], headRef: process.argv[3] || 'HEAD' });
      process.stdout.write(JSON.stringify(result.sarif, null, 2) + '\n');
      process.exitCode = result.exitCode;
    }
  } catch (error) {
    console.error('Trusted changed-object scan failed closed: ' + (error.message || String(error)));
    process.exitCode = 2;
  }
}
module.exports = { emptySarif, parseSarif, scanChangedObjects };
