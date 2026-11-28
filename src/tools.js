'use strict';
// Pro tools for TruffleHog Report Viewer.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseTrufflehog,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('./trufflehog');

const MATCH_RE = /(?:^trufflehog(?:-report)?\.(?:nd)?json$|\.trufflehog\.(?:nd)?json$)/i;

function uniquePath(p) {
  if (!fs.existsSync(p)) return p;
  const ext = path.extname(p);
  const stem = p.slice(0, p.length - ext.length);
  for (let i = 1; i < 10000; i += 1) {
    const cand = `${stem}-${i}${ext}`;
    if (!fs.existsSync(cand)) return cand;
  }
  return `${stem}-${Date.now()}${ext}`;
}

async function resolveTargetUri(uri, provider, openLabel = 'Select TruffleHog JSON/NDJSON file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document.uri) {
    return vscode.window.activeTextEditor.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: { 'TruffleHog JSON/NDJSON': ['json', 'ndjson'] },
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listFilesInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git' || e.name === 'target') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && MATCH_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach: initialReach }) {
  let reach = initialReach;

  async function auditTrufflehog(uri, opts = {}) {
    if (!(await pro.allowed('auditTrufflehog', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No TruffleHog JSON/NDJSON reports were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      const label = isDir ? path.relative(targetPath, f) : path.basename(f);
      entries.push({ fileName: label, parsed: parseTrufflehog(buf, path.basename(f)) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditTrufflehog');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffTrufflehog(uri, opts = {}) {
    if (!(await pro.allowed('diffTrufflehog', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline TruffleHog JSON/NDJSON file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { 'TruffleHog JSON/NDJSON': ['json', 'ndjson'] },
        openLabel: 'Select second TruffleHog JSON/NDJSON file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const p1 = parseTrufflehog(leftBuf, path.basename(left.fsPath));
    const p2 = parseTrufflehog(rightBuf, path.basename(right.fsPath));
    const md = buildDiffMarkdown(path.basename(left.fsPath), p1, path.basename(right.fsPath), p2);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffTrufflehog');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportTrufflehogInventory(uri, opts = {}) {
    if (!(await pro.allowed('exportTrufflehogInventory', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;
    const buf = Buffer.from(await vscode.workspace.fs.readFile(target));
    const baseName = path.basename(target.fsPath);
    const parsed = parseTrufflehog(buf, baseName);
    const dir = path.dirname(target.fsPath);
    const stem = baseName.replace(/\.(?:nd)?json$/i, '');
    const mdPath = uniquePath(path.join(dir, `${stem}-inventory.md`));
    const csvPath = uniquePath(path.join(dir, `${stem}-inventory.csv`));
    fs.writeFileSync(mdPath, buildInventoryMarkdown(parsed, baseName), 'utf8');
    fs.writeFileSync(csvPath, buildInventoryCsv(parsed), 'utf8');
    await pro.produced('exportTrufflehogInventory');
    if (reach) reach.refresh();
    vscode.window.showInformationMessage(`Exported ${path.basename(mdPath)} and ${path.basename(csvPath)}.`);
    return { mdPath, csvPath };
  }

  return {
    auditTrufflehog,
    diffTrufflehog,
    exportTrufflehogInventory,
    setReach: (r) => { reach = r; },
  };
}

module.exports = { createTools };
