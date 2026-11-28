# TruffleHog Report Viewer

Inspect `trufflehog git --json` and `trufflehog filesystem --json` secret scan reports locally with zero network calls. Works 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Running TruffleHog across repositories writes a stream of NDJSON or JSON objects packed with nested `SourceMetadata`, commit hashes, and raw tokens. Reading raw scan logs slows down incident response and risks exposing active credentials on screen. This viewer parses TruffleHog reports in pure JavaScript, masks secret values automatically, and puts verified live credentials at the top. Your scan output never leaves your machine.

![TruffleHog Report Viewer showing verified active secrets, detector hotspots, git commit exposures, and redacted tokens](https://github.com/theluckystrike/zovo-trufflehog-report-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- TruffleHog JSON and NDJSON reports saved as `trufflehog.json`, `trufflehog-report.json`, `*.trufflehog.json`, or `*.trufflehog.ndjson`.
- Any TruffleHog `.json` or `.ndjson` output via right-click Open in TruffleHog Report Viewer.

## The free part

- Summary bar displays total secrets, verified active credentials, high-risk unverified detectors, git commit leaks, affected files, and distinct detectors.
- Secrets table ranks every finding with severity badges (`CRIT`, `HIGH`, `WARN`, `INFO`), verification status, detector name, redacted token preview, file path, and commit hash.
- Hotspots view isolates verified live credentials and high-impact cloud, database, and private-key detectors.
- Detectors view groups leaks by detector class (`AWS`, `Stripe`, `GitHub`, `Postgres`, `PrivateKey`, `Slack`) with verified counts.
- Findings view flags verified active secrets, high-risk unverified leaks, git history exposures, and multi-secret files.

## The Pro tools, with 1 free try

Pro adds audit, diff, and export actions inside the viewer toolbar and Command Palette. Generate a redacted Markdown secret audit for one report or a whole folder, compare two TruffleHog scans in Markdown to verify rotated keys and catch new leaks, or export redacted Markdown and CSV inventories locally. Your first try of each Pro tool is free. One Zovo Pro key covers all 400+ offline extensions, $19 Personal or $59 Team of 5 (11.80 per seat) with a PDF receipt for company expense budgets (`https://license.zovo.one/buy`).

Open VSX / PayPal & Cards (29 USD one-time via GitHub Sponsors): https://github.com/sponsors/theluckystrike?frequency=one-time&amount=29

## Why not open trufflehog.json as raw text

A TruffleHog NDJSON file mixes verified live credentials with unverified noise across deeply nested `SourceMetadata.Data` blocks and unredacted `Raw` fields. Opening it here masks secrets immediately and sorts active rotation targets to the top.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-trufflehog-report-viewer/](https://vscode.zovo.one/extensions/zovo-trufflehog-report-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [Gitleaks Report Viewer](https://open-vsx.org/extension/zovo/zovo-gitleaks-report-viewer)
- [Checkov Report Viewer](https://open-vsx.org/extension/zovo/zovo-checkov-report-viewer)
- [Grype Report Viewer](https://open-vsx.org/extension/zovo/zovo-grype-report-viewer)
