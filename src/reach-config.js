'use strict';
module.exports = {
  prefix: 'zovoTrufflehog',
  sku: 'zovo-pro',
  triesKey: 'zovoTrufflehog.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditTrufflehog', title: 'Audit TruffleHog secret report', command: 'zovoTrufflehog.auditTrufflehog' },
    { id: 'diffTrufflehog', title: 'Compare two TruffleHog reports', command: 'zovoTrufflehog.diffTrufflehog' },
    { id: 'exportTrufflehogInventory', title: 'Export TruffleHog secret inventory', command: 'zovoTrufflehog.exportTrufflehogInventory' },
  ],
};
