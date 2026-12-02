#!/usr/bin/env node
'use strict';

// Trusted PR scanner: reads Git objects only; never checks out or executes PR code.
// Call the scanner core directly so no default directory/file ignore globs can hide
// secrets in changed lockfiles, generated artifacts, or build output.
const cp = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

require('ts-node').register({
  project: path.resolve(__dirname, '..', 'tsconfig.json'),
  transpileOnly: true,
  compilerOptions: { module: 'commonjs' },
});

const { scanContent } = require('../src/core/scanner/scanner');
const { decodeTextBuffer } = require('../src/core/encoding/textDecoder');
const { formatAsSarif } = require('../src/core/sarif/sarifFormatter');
const { shouldBlock } = require('../src/core/policy');

const MAX_CHANGED_FILES = 2000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const MAX_DIFF_BYTES = 64 * 1024 * 1024;

function git(args, cwd, options = {}) {
  return cp.execFileSync('git', args, {
    cwd,
    encoding: options.encoding,
    maxBuffer: options.maxBuffer || MAX_DIFF_BYTES,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function resolveCommit(ref, cwd) {
  const sha = String(git([
    'rev-parse', '--verify', '--quiet', '--end-of-options', String(ref) + '^{commit}',
  ], cwd, { encoding: 'utf8' })).trim();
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
    if (meta.length !== 3 || !filePath || entries.has(filePath) || filePath.includes('\uFFFD')) {
      throw new Error('Git returned an ambiguous or non-UTF-8 tree entry.');
    }
    entries.set(filePath, { mode: meta[0], type: meta[1], sha: meta[2] });
  }
  return entries;
}

function scanChangedObjects(options = {}) {
  const workspaceRoot = path.resolve(options.workspaceRoot || process.cwd());
  const baseRef = options.baseRef;
  const headRef = options.headRef || 'HEAD';
  if (typeof baseRef !== 'string' || !baseRef.trim()) {
    throw new Error('A pull-request base commit is required.');
  }

  const baseSha = resolveCommit(baseRef, workspaceRoot);
  const headSha = resolveCommit(headRef, workspaceRoot);
  const diff = git([
    'diff', '--name-only', '-z', '--diff-filter=ACMRT',
    baseSha + '...' + headSha, '--',
  ], workspaceRoot);
  const changedPaths = diff.toString('utf8').split('\0').filter(Boolean);
  if (changedPaths.length > MAX_CHANGED_FILES) {
    throw new Error('Pull request exceeds changed-file limit; refusing incomplete scan.');
  }

  const tree = parseTree(git(['ls-tree', '-rz', '--full-tree', headSha], workspaceRoot));
  const scanRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sld-trusted-pr-scan-'));
  const findings = [];
  let totalBytes = 0;
  let scannedFiles = 0;

  try {
    for (const repoPath of changedPaths) {
      if (
        repoPath.includes('\\') ||
        path.posix.isAbsolute(repoPath) ||
        path.win32.isAbsolute(repoPath) ||
        repoPath.split('/').some((part) => !part || part === '.' || part === '..')
      ) {
        throw new Error('Unsafe repository-relative path: ' + JSON.stringify(repoPath));
      }

      const entry = tree.get(repoPath);
      // Deleted paths are no longer present in the target tree.
      if (!entry) continue;
      if (entry.type !== 'blob' || (entry.mode !== '100644' && entry.mode !== '100755')) {
        throw new Error('Changed path is not a regular file (symlink/submodule): ' + JSON.stringify(repoPath));
      }

      const size = Number(String(git(
        ['cat-file', '-s', entry.sha],
        workspaceRoot,
        { encoding: 'utf8' }
      )).trim());
      if (!Number.isSafeInteger(size) || size < 0 || size > MAX_FILE_BYTES) {
        throw new Error('Changed file exceeds size limit: ' + JSON.stringify(repoPath));
      }
      totalBytes += size;
      if (totalBytes > MAX_TOTAL_BYTES) {
        throw new Error('Pull request exceeds total blob scan limit.');
      }

      const blob = git(['cat-file', 'blob', entry.sha], workspaceRoot, {
        maxBuffer: MAX_FILE_BYTES + 1024,
      });
      if (!Buffer.isBuffer(blob) || blob.length !== size) {
        throw new Error('Could not read complete Git blob: ' + JSON.stringify(repoPath));
      }

      const lfsHeader = 'version https://git-lfs.github.com/spec/v1';
      if (blob.subarray(0, Buffer.byteLength(lfsHeader)).toString('utf8') === lfsHeader) {
        throw new Error('Changed file is a Git LFS pointer; content not inspected: ' + JSON.stringify(repoPath));
      }

      const scanPath = path.resolve(scanRoot, ...repoPath.split('/'));
      const relative = path.relative(scanRoot, scanPath);
      if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
        throw new Error('Changed path escapes scan workspace: ' + JSON.stringify(repoPath));
      }

      const decoded = decodeTextBuffer(blob);
      if (decoded === null) {
        throw new Error('Changed file contains unsupported dense binary content; refusing to skip: ' + JSON.stringify(repoPath));
      }

      // Bypasses interactive directory/file ignore globs. Every changed
      // regular-file blob is scanned, including lockfiles and build artifacts.
      findings.push(...scanContent(decoded, scanPath, {
        workspaceRoot: scanRoot,
        disallowInlineIgnore: true,
      }));
      scannedFiles++;
    }

    const sarif = formatAsSarif(findings);
    return {
      sarif,
      exitCode: shouldBlock(findings, 'HIGH') ? 1 : 0,
      changedFiles: changedPaths.length,
      scannedFiles,
      baseSha,
      headSha,
    };
  } finally {
    fs.rmSync(scanRoot, { recursive: true, force: true });
  }
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sld-changed-object-self-test-'));
  try {
    git(['init', '-q'], root);
    git(['config', 'user.name', 'SLD Trusted Scanner Test'], root);
    git(['config', 'user.email', 'sld-trusted-test@example.invalid'], root);
    fs.writeFileSync(path.join(root, 'README.txt'), 'clean baseline\n', 'utf8');
    git(['add', '--', 'README.txt'], root);
    git(['commit', '-m', 'baseline'], root);
    const baseSha = resolveCommit('HEAD', root);

    // Construct a provider-shaped synthetic key at runtime; never embed a
    // statically detectable credential in the scanner's own source.
    const synthetic = 'AKIA' + crypto.randomBytes(12).toString('hex').toUpperCase().slice(0, 16);
    const fixtures = [
      ['folder with spaces/credential.fixture.ts', 'const AWS_ACCESS_KEY_ID = "' + synthetic + '";\n'],
      ['dist/generated-credential.js', 'const AWS_ACCESS_KEY_ID = "' + synthetic + '";\n'],
      ['package-lock.json', '{"credentials":{"AWS_ACCESS_KEY_ID":"' + synthetic + '"}}\n'],
    ];
    for (const [name, fixtureContent] of fixtures) {
      const target = path.join(root, ...name.split('/'));
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, fixtureContent, 'utf8');
    }
    git(['add', '--', 'folder with spaces/credential.fixture.ts', 'dist/generated-credential.js', 'package-lock.json'], root);
    git(['commit', '-m', 'add synthetic credential fixtures'], root);

    const found = scanChangedObjects({ workspaceRoot: root, baseRef: baseSha, headRef: 'HEAD' });
    const serialized = JSON.stringify(found.sarif);
    if (found.exitCode !== 1 || found.scannedFiles !== 3 || found.sarif.runs[0].results.length < 3) {
      throw new Error('Trusted scanner failed to inspect/detect credential fixtures in all changed paths.');
    }
    if (serialized.includes(synthetic)) {
      throw new Error('Trusted SARIF exposed the synthetic credential value.');
    }

    const currentSha = resolveCommit('HEAD', root);
    const clean = scanChangedObjects({ workspaceRoot: root, baseRef: currentSha, headRef: 'HEAD' });
    if (clean.exitCode !== 0 || clean.scannedFiles !== 0 || clean.sarif.runs[0].results.length !== 0) {
      throw new Error('Empty diff should produce clean SARIF.');
    }
    console.log('Trusted changed-object scanner self-test passed: blob-only scanning, ignored-path coverage, redaction, and empty diffs.');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

if (require.main === module) {
  try {
    if (process.argv.includes('--self-test')) {
      selfTest();
    } else {
      const result = scanChangedObjects({
        baseRef: process.argv[2],
        headRef: process.argv[3] || 'HEAD',
      });
      process.stdout.write(JSON.stringify(result.sarif, null, 2) + '\n');
      process.exitCode = result.exitCode;
    }
  } catch (error) {
    console.error('Trusted changed-object scan failed closed: ' + (error.message || String(error)));
    process.exitCode = 2;
  }
}

module.exports = { scanChangedObjects };
