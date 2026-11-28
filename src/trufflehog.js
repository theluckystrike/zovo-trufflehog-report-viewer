'use strict';
// Pure JS parser and report builder for TruffleHog JSON and NDJSON secret scan reports.

const HIGH_RISK_DETECTORS = new Set([
  'aws', 'gcp', 'azure', 'stripe', 'github', 'gitlab', 'postgres', 'mysql',
  'mongodb', 'redis', 'privatekey', 'sshprivatekey', 'openai', 'anthropic',
  'jwt', 'twilio', 'sendgrid', 'datadog', 'cloudflare', 'vault', 'kubernetes',
]);

const SEV_RANK = { critical: 4, high: 3, moderate: 2, low: 1, info: 0 };

function csvEscape(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function normPath(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function maskSecret(raw, redacted) {
  const r = String(redacted || '').trim();
  if (r && r.includes('*')) return r.slice(0, 48);
  const s = String(raw || r || '').trim();
  if (!s) return '[redacted]';
  if (s.length <= 8) return `${s.slice(0, 2)}***`;
  return `${s.slice(0, 4)}***${s.slice(-4)}`;
}

function extractSource(item) {
  const meta = item && item.SourceMetadata && item.SourceMetadata.Data;
  if (meta && typeof meta === 'object') {
    if (meta.Git && typeof meta.Git === 'object') {
      const g = meta.Git;
      return {
        sourceKind: 'git',
        path: normPath(g.file || g.repository || 'git-repo'),
        line: Number(g.line) || 0,
        commit: String(g.commit || '').slice(0, 12),
        fullCommit: String(g.commit || ''),
        author: String(g.email || g.author || ''),
        repository: String(g.repository || ''),
        timestamp: String(g.timestamp || ''),
      };
    }
    if (meta.Filesystem && typeof meta.Filesystem === 'object') {
      const f = meta.Filesystem;
      return {
        sourceKind: 'filesystem',
        path: normPath(f.file || 'filesystem'),
        line: Number(f.line) || 0,
        commit: '',
        fullCommit: '',
        author: '',
        repository: '',
        timestamp: '',
      };
    }
    if (meta.Github && typeof meta.Github === 'object') {
      const gh = meta.Github;
      return {
        sourceKind: 'github',
        path: normPath(gh.file || gh.link || 'github'),
        line: Number(gh.line) || 0,
        commit: String(gh.commit || '').slice(0, 12),
        fullCommit: String(gh.commit || ''),
        author: String(gh.email || ''),
        repository: String(gh.repository || ''),
        timestamp: String(gh.timestamp || ''),
      };
    }
    const firstKey = Object.keys(meta)[0];
    if (firstKey && meta[firstKey] && typeof meta[firstKey] === 'object') {
      const d = meta[firstKey];
      return {
        sourceKind: firstKey.toLowerCase(),
        path: normPath(d.file || d.key || d.bucket || d.link || firstKey),
        line: Number(d.line) || 0,
        commit: String(d.commit || '').slice(0, 12),
        fullCommit: String(d.commit || ''),
        author: String(d.email || ''),
        repository: String(d.repository || d.bucket || ''),
        timestamp: String(d.timestamp || ''),
      };
    }
  }
  return {
    sourceKind: String((item && item.SourceName) || 'unknown').toLowerCase(),
    path: normPath((item && (item.file || item.path)) || 'unknown'),
    line: Number(item && item.line) || 0,
    commit: '',
    fullCommit: '',
    author: '',
    repository: '',
    timestamp: '',
  };
}

function parseRawRecords(raw, fileName) {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error(`File "${fileName}" is empty.`);

  // Try standard JSON first (array or wrapped object or single finding object)
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) return parsed;
      if (parsed && typeof parsed === 'object') {
        if (Array.isArray(parsed.findings)) return parsed.findings;
        if (Array.isArray(parsed.results)) return parsed.results;
        if ('DetectorName' in parsed || 'SourceMetadata' in parsed) return [parsed];
        throw new Error(`Unrecognized TruffleHog JSON format in "${fileName}": missing DetectorName/SourceMetadata fields.`);
      }
    } catch (e) {
      if (e.message.startsWith('Unrecognized TruffleHog')) throw e;
      // Fall through to NDJSON parsing
    }
  }

  // NDJSON (one JSON object per line, ignoring non-finding log lines if DetectorName absent)
  const lines = trimmed.split(/\r?\n/);
  const records = [];
  let jsonLines = 0;
  for (const line of lines) {
    const s = line.trim();
    if (!s || !s.startsWith('{')) continue;
    let obj;
    try {
      obj = JSON.parse(s);
      jsonLines += 1;
    } catch (e) {
      continue;
    }
    if (obj && typeof obj === 'object' && ('DetectorName' in obj || 'SourceMetadata' in obj)) {
      records.push(obj);
    }
  }
  if (!jsonLines) {
    throw new Error(`Invalid JSON or NDJSON in "${fileName}".`);
  }
  if (!records.length) {
    throw new Error(`Unrecognized TruffleHog JSON format in "${fileName}": no TruffleHog finding objects found.`);
  }
  return records;
}

function parseTrufflehog(input, fileName = 'trufflehog.json') {
  const raw = Buffer.isBuffer(input) ? input.toString('utf8') : String(input == null ? '' : input);
  const records = parseRawRecords(raw, fileName);
  const totalLines = raw.split(/\r?\n/).length;

  const rows = [];
  const detectors = new Map();
  const fileCounts = new Map();
  let verifiedCount = 0;
  let highUnverifiedCount = 0;
  let warnCount = 0;
  let gitCount = 0;

  for (const item of records) {
    if (!item || typeof item !== 'object') continue;
    const detector = String(item.DetectorName || 'UnknownDetector');
    const detectorKey = detector.toLowerCase();
    const verified = Boolean(item.Verified);
    const src = extractSource(item);
    const masked = maskSecret(item.Raw || item.RawV2, item.Redacted);
    const decoder = String(item.DecoderName || 'PLAIN');
    const extra = item.ExtraData && typeof item.ExtraData === 'object' ? item.ExtraData : {};
    const rotationGuide = String(extra.rotation_guide || '');
    const account = String(extra.account || extra.arn || extra.org || '');

    let severity = 'moderate';
    let badge = 'WARN';
    if (verified) {
      severity = 'critical';
      badge = 'CRIT';
      verifiedCount += 1;
    } else if (HIGH_RISK_DETECTORS.has(detectorKey)) {
      severity = 'high';
      badge = 'HIGH';
      highUnverifiedCount += 1;
    } else {
      warnCount += 1;
    }

    if (src.sourceKind === 'git' || src.commit) gitCount += 1;
    fileCounts.set(src.path, (fileCounts.get(src.path) || 0) + 1);

    const detEntry = detectors.get(detector) || { name: detector, count: 0, verified: 0, unverified: 0 };
    detEntry.count += 1;
    if (verified) detEntry.verified += 1;
    else detEntry.unverified += 1;
    detectors.set(detector, detEntry);

    const key = `${detector}::${src.path}::${src.line}::${masked}`;
    const summary = `${verified ? 'Verified active' : 'Unverified'} ${detector} secret in ${src.path}${src.line ? `:${src.line}` : ''}${src.commit ? ` (${src.commit})` : ''}`;
    const detailLines = [
      `Detector: ${detector} (${decoder})`,
      `Verified Live: ${verified ? 'YES (rotate immediately)' : 'No'}`,
      `Redacted Preview: ${masked}`,
      `Source: ${src.sourceKind} -> ${src.path}${src.line ? `:${src.line}` : ''}`,
    ];
    if (src.fullCommit) detailLines.push(`Commit: ${src.fullCommit}`);
    if (src.author) detailLines.push(`Author: ${src.author}`);
    if (src.timestamp) detailLines.push(`Timestamp: ${src.timestamp}`);
    if (account) detailLines.push(`Account / Target: ${account}`);
    if (rotationGuide) detailLines.push(`Rotation Guide: ${rotationGuide}`);

    rows.push({
      index: 0,
      kind: severity === 'critical' || severity === 'high' ? 'hotspot' : 'standard',
      severity,
      badge,
      verified,
      detector,
      decoder,
      masked,
      sourceKind: src.sourceKind,
      path: src.path,
      line: src.line,
      commit: src.commit,
      fullCommit: src.fullCommit,
      author: src.author,
      account,
      rotationGuide,
      key,
      name: `${detector} (${verified ? 'VERIFIED' : 'unverified'})`,
      summary,
      details: detailLines.join('\n'),
    });
  }

  rows.sort((a, b) => (
    (SEV_RANK[b.severity] - SEV_RANK[a.severity])
    || (Number(b.verified) - Number(a.verified))
    || a.detector.localeCompare(b.detector)
    || a.path.localeCompare(b.path)
    || (a.line - b.line)
  ));
  rows.forEach((r, idx) => { r.index = idx + 1; });

  const hotspots = rows.filter((r) => r.kind === 'hotspot');
  const categories = Array.from(detectors.values())
    .sort((a, b) => b.verified - a.verified || b.count - a.count || a.name.localeCompare(b.name));

  const findings = [];
  if (verifiedCount > 0) {
    findings.push({
      severity: 'error',
      code: 'VERIFIED_ACTIVE_SECRETS',
      message: `${verifiedCount} live-verified credential(s) detected and require immediate revocation and rotation.`,
    });
  }
  if (highUnverifiedCount > 0) {
    findings.push({
      severity: 'warn',
      code: 'HIGH_RISK_UNVERIFIED_SECRETS',
      message: `${highUnverifiedCount} unverified secret(s) matched high-impact cloud, database, or private-key detectors.`,
    });
  }
  if (gitCount > 0) {
    findings.push({
      severity: 'warn',
      code: 'GIT_HISTORY_EXPOSURES',
      message: `${gitCount} finding(s) exist in git commit history and need history scrubbing after rotation.`,
    });
  }
  const multiFiles = Array.from(fileCounts.entries()).filter(([, c]) => c >= 2);
  if (multiFiles.length > 0) {
    findings.push({
      severity: 'warn',
      code: 'MULTI_SECRET_FILES',
      message: `${multiFiles.length} file(s) contain 2 or more leaked secrets (top: ${multiFiles[0][0]}).`,
    });
  }

  return {
    meta: {
      findingCount: rows.length,
      verifiedCount,
      highUnverifiedCount,
      warnCount,
      gitCount,
      fileCount: fileCounts.size,
      detectorCount: categories.length,
    },
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      categoryCount: categories.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warn').length,
    },
    totalLines,
    rows,
    hotspots,
    categories,
    findings,
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# TruffleHog Secret Security Audit (Redacted)', ''];
  for (const { fileName, parsed } of entries) {
    const m = parsed.meta;
    lines.push(`## ${fileName}`, '');
    lines.push(`- Total findings: ${m.findingCount}`);
    lines.push(`- Verified live credentials: ${m.verifiedCount}`);
    lines.push(`- High-risk unverified secrets: ${m.highUnverifiedCount}`);
    lines.push(`- Git history exposures: ${m.gitCount}`);
    lines.push(`- Affected files: ${m.fileCount}`);
    lines.push(`- Distinct detectors: ${m.detectorCount}`, '');
    if (parsed.findings.length) {
      lines.push('### Key Findings', '');
      for (const f of parsed.findings) {
        lines.push(`- [${f.severity.toUpperCase()}] ${f.code}: ${f.message}`);
      }
      lines.push('');
    }
    if (parsed.hotspots.length) {
      lines.push('### Priority Rotation Queue', '');
      lines.push('| Badge | Detector | Verified | Redacted | Source | File | Commit |');
      lines.push('| --- | --- | --- | --- | --- | --- | --- |');
      for (const r of parsed.hotspots.slice(0, 25)) {
        lines.push(`| ${r.badge} | ${r.detector} | ${r.verified ? 'YES' : 'No'} | ${r.masked} | ${r.sourceKind} | ${r.path}${r.line ? `:${r.line}` : ''} | ${r.commit || '-'} |`);
      }
      lines.push('');
    }
  }
  return `${lines.join('\n').trim()}\n`;
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.rows.map((r) => [r.key, r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [r.key, r]));
  const introduced = [];
  const resolved = [];
  const persisting = [];

  for (const [k, r] of rightMap.entries()) {
    if (!leftMap.has(k)) introduced.push(r);
    else persisting.push(r);
  }
  for (const [k, r] of leftMap.entries()) {
    if (!rightMap.has(k)) resolved.push(r);
  }

  const lines = [
    '# TruffleHog Secret Scan Diff (Redacted)',
    '',
    `- Baseline: ${leftName} (${leftParsed.meta.findingCount} findings, ${leftParsed.meta.verifiedCount} verified)`,
    `- Comparison: ${rightName} (${rightParsed.meta.findingCount} findings, ${rightParsed.meta.verifiedCount} verified)`,
    `- Newly introduced secrets: ${introduced.length}`,
    `- Resolved / rotated secrets: ${resolved.length}`,
    `- Persisting secrets: ${persisting.length}`,
    '',
  ];

  if (introduced.length) {
    lines.push('## Newly Introduced Secrets', '');
    for (const r of introduced) {
      lines.push(`- [${r.badge}] ${r.detector} (${r.verified ? 'VERIFIED' : 'unverified'}) in ${r.path}:${r.line} (${r.masked})`);
    }
    lines.push('');
  }
  if (resolved.length) {
    lines.push('## Resolved / Rotated Secrets', '');
    for (const r of resolved) {
      lines.push(`- [${r.badge}] ${r.detector} in ${r.path}:${r.line} (${r.masked})`);
    }
    lines.push('');
  }
  if (persisting.length) {
    lines.push('## Persisting Secrets', '');
    for (const r of persisting.slice(0, 20)) {
      lines.push(`- [${r.badge}] ${r.detector} in ${r.path}:${r.line} (${r.masked})`);
    }
    lines.push('');
  }
  return `${lines.join('\n').trim()}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# TruffleHog Secret Inventory (Redacted, ${fileName})`,
    '',
    '| Badge | Verified | Detector | Redacted | Source | File | Line | Commit |',
    '| --- | --- | --- | --- | --- | --- | ---: | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.badge} | ${r.verified ? 'YES' : 'No'} | ${r.detector} | ${r.masked} | ${r.sourceKind} | ${r.path} | ${r.line} | ${r.commit || '-'} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = 'badge,severity,verified,detector,decoder,redacted,source,file,line,commit,author';
  const body = parsed.rows.map((r) => [
    r.badge,
    r.severity,
    r.verified ? 'true' : 'false',
    r.detector,
    r.decoder,
    r.masked,
    r.sourceKind,
    r.path,
    r.line,
    r.commit,
    r.author,
  ].map(csvEscape).join(','));
  return `${[header, ...body].join('\n')}\n`;
}

module.exports = {
  parseTrufflehog,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
