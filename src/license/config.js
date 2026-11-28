'use strict';
// Zovo Pro config for TruffleHog Report Viewer.
module.exports = {
  "gumroad_pro": "",
  "gumroad_pro_url": "",
  "gumroad_team": "",
  "pro_extensions": 22,
  "card_buy_url": "https://license.zovo.one/buy/zovo-pro",
  "listing": "trufflehog",
  "pro_info": {
    "triesKey": "zovoTrufflehog.proTrial",
    "tools": [
      {
        "id": "auditTrufflehog",
        "title": "Audit TruffleHog secret report",
        "line": "Generates a redacted Markdown secret-rotation audit covering verified live credentials, high-risk detectors, git commit leaks, and multi-secret files for one report or a folder."
      },
      {
        "id": "diffTrufflehog",
        "title": "Compare two TruffleHog reports",
        "line": "Compares two TruffleHog JSON or NDJSON scans in Markdown to confirm rotated credentials and isolate newly introduced secret leaks."
      },
      {
        "id": "exportTrufflehogInventory",
        "title": "Export TruffleHog secret inventory",
        "line": "Writes redacted Markdown and CSV inventories of TruffleHog findings, detector classes, verification states, file paths, and commit hashes locally."
      }
    ]
  }
};
