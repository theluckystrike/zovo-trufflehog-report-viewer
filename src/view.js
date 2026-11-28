'use strict';
// View model for TruffleHog Report Viewer.
class TrufflehogViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', kind: '' };
    this.filtered = parsed.rows.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      meta: p.meta,
      totalLines: p.totalLines,
      rowCount: s.rowCount,
      hotspotCount: s.hotspotCount,
      categoryCount: s.categoryCount,
      findingErrors: s.findingErrors,
      findingWarnings: s.findingWarnings,
      hotspots: p.hotspots,
      categories: p.categories,
      findings: p.findings,
    };
  }

  totalCount() { return this.parsed.rows.length; }
  count() { return this.filtered.length; }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const kind = f && typeof f.kind === 'string' ? f.kind.trim().toLowerCase() : '';
    this.filter = { text, kind };
    this.filtered = this.parsed.rows.filter((r) => {
      if (kind === 'hotspot' && r.kind !== 'hotspot') return false;
      if (kind === 'verified' && !r.verified) return false;
      if (kind === 'unverified' && r.verified) return false;
      if (kind === 'git' && r.sourceKind !== 'git') return false;
      if (kind === 'filesystem' && r.sourceKind !== 'filesystem') return false;
      if (kind && !['hotspot', 'verified', 'unverified', 'git', 'filesystem'].includes(kind) && r.badge.toLowerCase() !== kind) return false;
      if (text) {
        const hay = `${r.detector} ${r.path} ${r.commit} ${r.author} ${r.sourceKind} ${r.badge} ${r.masked} ${r.summary}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n);
  }

  detail(index) {
    const i = Number(index);
    return this.parsed.rows.find((r) => r.index === i) || null;
  }
}

module.exports = { TrufflehogViewModel };
