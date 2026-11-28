'use strict';
const crypto = require('crypto');
const { footerHtml, FOOTER_CSS } = require('./support');
const PREFIX = 'zovoTrufflehog';
const attr = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const csp = (src, n) => `default-src 'none'; img-src ${src} data:; style-src ${src} 'nonce-${n}'; script-src 'nonce-${n}'; font-src ${src};`;

function editorHtml(p) {
  const n = crypto.randomBytes(18).toString('base64url');
  const footer = footerHtml(PREFIX, p.showSupportLinks !== false, 'zovo-support-fixed');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${csp(p.cspSource, n)}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="stylesheet" href="${attr(p.styleUri)}" nonce="${n}">
${footer ? `<style nonce="${n}">${FOOTER_CSS}</style>` : ''}
${typeof p.head === 'function' ? p.head(n) : ''}
<title>${attr(p.title)}</title>
</head>
<body>
<div id="app"><p class="loading">Opening ${attr(p.title)}...</p></div>
${footer}
<script nonce="${n}" src="${attr(p.script)}"></script>
</body>
</html>`;
}

module.exports = { editorHtml, csp };
