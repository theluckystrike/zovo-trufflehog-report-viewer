(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');
  const state = { summary: null, pageSize: 100, from: 0, total: 0, rows: [], tab: 'items', req: 0, selected: null };

  const esc = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

  function send(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    app.innerHTML = `
      <div class="top">
        <div class="bar">
          <div class="title">${esc(s.name)}</div>
          <div class="meta">
            <span>${m.findingCount || 0} secrets</span>
            <span>${m.verifiedCount || 0} verified</span>
            <span>${m.highUnverifiedCount || 0} high-risk</span>
            <span>${m.gitCount || 0} git leaks</span>
            <span>${m.fileCount || 0} files</span>
            <span>${m.detectorCount || 0} detectors</span>
            <span>${fmtBytes(s.fileSize || 0)}</span>
          </div>
          <button id="openRaw" type="button">Raw Report</button>
        </div>
        <div class="controls">
          <input id="search" type="search" placeholder="Filter by detector, file path, commit hash, author, or redacted token..." />
          <select id="kind">
            <option value="">All Secrets</option>
            <option value="hotspot">Hotspots (CRIT/HIGH)</option>
            <option value="verified">Verified Live Only</option>
            <option value="unverified">Unverified Only</option>
            <option value="git">Git History</option>
            <option value="filesystem">Filesystem</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">Secrets (${s.rowCount})</button>
          <button class="tab" data-tab="hotspots" type="button">Hotspots (${s.hotspotCount})</button>
          <button class="tab" data-tab="categories" type="button">Detectors (${s.categoryCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="split">
        <div class="left">
          <div id="leftPane"></div>
          <div class="pager">
            <button id="prev" type="button">Previous</button>
            <span id="pageInfo" class="muted"></span>
            <button id="next" type="button">Next</button>
          </div>
        </div>
        <div id="detail" class="right"><p class="muted pad">Select a secret finding to inspect redacted token preview, verification status, commit metadata, and rotation guidance.</p></div>
      </div>
    `;
    document.getElementById('openRaw').addEventListener('click', () => send({ type: 'openRaw' }));
    const runFilter = () => send({ type: 'filter', text: document.getElementById('search').value, kind: document.getElementById('kind').value, n: state.pageSize });
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    document.getElementById('search').addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    document.getElementById('kind').addEventListener('change', runFilter);
    document.getElementById('prev').addEventListener('click', () => {
      const nextFrom = Math.max(0, state.from - state.pageSize);
      send({ type: 'page', from: nextFrom, n: state.pageSize });
    });
    document.getElementById('next').addEventListener('click', () => {
      if (state.from + state.pageSize < state.total) send({ type: 'page', from: state.from + state.pageSize, n: state.pageSize });
    });
    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.tab = btn.dataset.tab;
        document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('on', b === btn));
        renderLeft();
      });
    });
    renderLeft();
  }

  function renderRows(list) {
    if (!list.length) return '<p class="muted pad">No matching secret findings.</p>';
    return `<table><thead><tr><th>Badge</th><th>Detector</th><th>Verified</th><th>Redacted</th><th>Source</th><th>File</th><th>Commit</th></tr></thead><tbody>${
      list.map((r) => `<tr data-idx="${r.index}" class="${state.selected === r.index ? 'sel' : ''}">
        <td><span class="badge b-${esc(r.badge.toLowerCase())}">${esc(r.badge)}</span></td>
        <td class="mono">${esc(r.detector)}</td>
        <td class="mono">${r.verified ? 'YES' : 'No'}</td>
        <td class="mono">${esc(r.masked)}</td>
        <td class="mono">${esc(r.sourceKind)}</td>
        <td class="mono">${esc(r.path)}${r.line ? `:${esc(r.line)}` : ''}</td>
        <td class="mono">${esc(r.commit || '-')}</td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  function renderLeft() {
    const pane = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    if (state.tab === 'items') {
      pane.innerHTML = renderRows(state.rows);
      pager.style.display = 'flex';
      const end = Math.min(state.total, state.from + state.rows.length);
      document.getElementById('pageInfo').textContent = state.total ? `${state.from + 1}-${end} of ${state.total}` : '0 of 0';
      document.getElementById('prev').disabled = state.from <= 0;
      document.getElementById('next').disabled = end >= state.total;
    } else if (state.tab === 'hotspots') {
      pane.innerHTML = renderRows(state.summary.hotspots || []);
      pager.style.display = 'none';
    } else if (state.tab === 'categories') {
      const cats = state.summary.categories || [];
      pane.innerHTML = cats.length ? `<table><thead><tr><th>Detector</th><th>Findings</th><th>Verified</th><th>Unverified</th></tr></thead><tbody>${
        cats.map((c) => `<tr><td class="mono">${esc(c.name)}</td><td>${c.count}</td><td>${c.verified}</td><td>${c.unverified}</td></tr>`).join('')
      }</tbody></table>` : '<p class="muted pad">No detectors.</p>';
      pager.style.display = 'none';
    } else if (state.tab === 'findings') {
      const f = state.summary.findings || [];
      pane.innerHTML = f.length ? `<ul class="findings">${f.map((x) => `<li class="f-${esc(x.severity)}"><strong>${esc(x.code)}</strong> ${esc(x.message)}</li>`).join('')}</ul>` : '<p class="muted pad">No audit findings.</p>';
      pager.style.display = 'none';
    }
    pane.querySelectorAll('tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        state.selected = Number(tr.dataset.idx);
        pane.querySelectorAll('tr.sel').forEach((el) => el.classList.remove('sel'));
        tr.classList.add('sel');
        send({ type: 'detail', index: state.selected });
      });
    });
  }

  function renderDetail(r) {
    const el = document.getElementById('detail');
    if (!r) { el.innerHTML = '<p class="muted pad">No details.</p>'; return; }
    el.innerHTML = `
      <div class="dhead"><span class="badge b-${esc(r.badge.toLowerCase())}">${esc(r.badge)}</span> <strong>${esc(r.detector)}</strong></div>
      <dl class="kv">
        <dt>Verified Live</dt><dd class="mono">${r.verified ? 'YES (rotate immediately)' : 'No'}</dd>
        <dt>Redacted Secret</dt><dd class="mono">${esc(r.masked)}</dd>
        <dt>Source</dt><dd class="mono">${esc(r.sourceKind)}</dd>
        <dt>File</dt><dd class="mono">${esc(r.path)}${r.line ? `:${esc(r.line)}` : ''}</dd>
        ${r.fullCommit ? `<dt>Commit</dt><dd class="mono">${esc(r.fullCommit)}</dd>` : ''}
        ${r.author ? `<dt>Author</dt><dd class="mono">${esc(r.author)}</dd>` : ''}
        ${r.account ? `<dt>Account</dt><dd class="mono">${esc(r.account)}</dd>` : ''}
      </dl>
      <h4>Finding Details</h4>
      <pre class="code">${esc(r.details)}</pre>
    `;
  }

  window.addEventListener('message', (e) => {
    const m = e.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) { app.innerHTML = `<p class="err pad">${esc(m.error)}</p>`; return; }
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.from = 0;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderShell();
    } else if (m.type === 'page') {
      state.from = m.from || 0;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderLeft();
    } else if (m.type === 'detail') {
      renderDetail(m.row);
    } else if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  send({ type: 'ready' });
})();
