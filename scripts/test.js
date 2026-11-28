'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseTrufflehog,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/trufflehog');
const { TrufflehogViewModel } = require('../src/view');

const SAMPLE1 = path.join(__dirname, '..', 'samples', 'repo_secrets.trufflehog.ndjson');
const SAMPLE2 = path.join(__dirname, '..', 'samples', 'repo_secrets_v2.trufflehog.ndjson');

test('parses TruffleHog NDJSON sample cleanly', () => {
  const parsed = parseTrufflehog(fs.readFileSync(SAMPLE1), 'repo_secrets.trufflehog.ndjson');
  assert.equal(parsed.meta.findingCount, 6);
  assert.equal(parsed.meta.verifiedCount, 3);
  assert.equal(parsed.meta.highUnverifiedCount, 2);
  assert.equal(parsed.meta.warnCount, 1);
  assert.equal(parsed.meta.gitCount, 3);
  assert.equal(parsed.meta.fileCount, 5);
  assert.equal(parsed.meta.detectorCount, 6);
});

test('ranks verified credentials first and masks secret previews', () => {
  const parsed = parseTrufflehog(fs.readFileSync(SAMPLE1), 'repo_secrets.trufflehog.ndjson');
  const aws = parsed.rows.find((r) => r.detector === 'AWS');
  assert.ok(aws);
  assert.equal(aws.verified, true);
  assert.equal(aws.badge, 'CRIT');
  assert.equal(aws.masked, 'AKIA***PLE1');
  assert.equal(aws.sourceKind, 'git');
});

test('detects verified secrets, high-risk unverified, git history, and multi-secret files', () => {
  const parsed = parseTrufflehog(fs.readFileSync(SAMPLE1), 'repo_secrets.trufflehog.ndjson');
  assert.equal(parsed.hotspots.length, 5);
  assert.ok(parsed.findings.some((f) => f.code === 'VERIFIED_ACTIVE_SECRETS'));
  assert.ok(parsed.findings.some((f) => f.code === 'HIGH_RISK_UNVERIFIED_SECRETS'));
  assert.ok(parsed.findings.some((f) => f.code === 'GIT_HISTORY_EXPOSURES'));
  assert.ok(parsed.findings.some((f) => f.code === 'MULTI_SECRET_FILES'));
});

test('rejects empty or non-TruffleHog JSON cleanly', () => {
  assert.throws(() => parseTrufflehog('', 'empty.json'), /empty/i);
  assert.throws(() => parseTrufflehog('{"foo":"bar"}', 'other.json'), /Unrecognized TruffleHog/i);
});

test('TrufflehogViewModel filters by kind and text and returns detail', () => {
  const parsed = parseTrufflehog(fs.readFileSync(SAMPLE1), 'repo_secrets.trufflehog.ndjson');
  const vm = new TrufflehogViewModel(parsed, 'repo_secrets.trufflehog.ndjson', 2048);
  assert.equal(vm.setFilter({ kind: 'verified', text: '' }), 3);
  assert.equal(vm.setFilter({ kind: 'git', text: 'stripe' }), 1);
  const first = vm.rows(0, 1)[0];
  assert.ok(first);
  assert.equal(vm.detail(first.index).detector, 'Stripe');
});

test('builds redacted Markdown security audit report', () => {
  const parsed = parseTrufflehog(fs.readFileSync(SAMPLE1), 'repo_secrets.trufflehog.ndjson');
  const md = buildAuditMarkdown([{ fileName: 'repo_secrets.trufflehog.ndjson', parsed }]);
  assert.match(md, /TruffleHog Secret Security Audit/);
  assert.match(md, /VERIFIED_ACTIVE_SECRETS/);
  assert.match(md, /AKIA\*\*\*PLE1/);
});

test('builds redacted Markdown diff between v1 and v2 TruffleHog scans', () => {
  const p1 = parseTrufflehog(fs.readFileSync(SAMPLE1), 'repo_secrets.trufflehog.ndjson');
  const p2 = parseTrufflehog(fs.readFileSync(SAMPLE2), 'repo_secrets_v2.trufflehog.ndjson');
  const md = buildDiffMarkdown('repo_secrets.trufflehog.ndjson', p1, 'repo_secrets_v2.trufflehog.ndjson', p2);
  assert.match(md, /TruffleHog Secret Scan Diff/);
  assert.match(md, /OpenAI/);
  assert.match(md, /Stripe/);
});

test('builds redacted Markdown and CSV secret inventories', () => {
  const parsed = parseTrufflehog(fs.readFileSync(SAMPLE1), 'repo_secrets.trufflehog.ndjson');
  const md = buildInventoryMarkdown(parsed, 'repo_secrets.trufflehog.ndjson');
  const csv = buildInventoryCsv(parsed);
  assert.match(md, /TruffleHog Secret Inventory/);
  assert.match(csv, /^badge,severity,verified,detector,decoder,redacted,source,file,line,commit,author/);
  assert.match(csv, /AKIA\*\*\*PLE1/);
});
