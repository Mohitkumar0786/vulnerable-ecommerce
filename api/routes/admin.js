const express = require('express');
const router = express.Router();
const { execSync } = require('child_process');
const http = require('http');
const https = require('https');
const db = require('../db/init');
const { requireAuth, requireAdmin } = require('../middleware/auth');

/**
 * GET /api/admin/users
 * Protected by requireAuth + requireAdmin - BUT requireAdmin only checks the
 * (forgeable) JWT "role" claim, so this is bypassable via the JWT
 * vulnerabilities (none-alg / weak-secret forgery). Also leaks full records.
 */
router.get('/users', requireAuth, requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM users').all(); // passwords, ssn, api_key all included
  res.json(rows);
});

/**
 * GET /api/admin/users-alt
 * VULN-BFLA-02: a "helper" endpoint that forgot the requireAdmin check
 * entirely (only requireAuth) - classic broken function level authorization
 * left in from a refactor.
 */
router.get('/users-alt', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM users').all();
  res.json(rows);
});

/**
 * POST /api/admin/export
 * VULN-CMDI-01: OS command injection. "format" is concatenated directly into
 * a shell command executed via execSync.
 * Try: { "format": "csv; cat /etc/passwd" }
 */
router.post('/export', requireAuth, requireAdmin, (req, res) => {
  const { format } = req.body || {};
  try {
    const output = execSync(`echo Generating export in format: ${format}`).toString();
    res.json({ result: output });
  } catch (e) {
    res.status(500).json({ error: 'export failed', details: e.message });
  }
});

/**
 * POST /api/admin/fetch-product-image
 * VULN-SSRF-01: server-side fetch of an attacker-supplied URL with no
 * allow-list / no blocking of internal ranges (169.254.169.254, localhost,
 * internal service names, etc.).
 */
router.post('/fetch-product-image', requireAuth, requireAdmin, (req, res) => {
  const { url } = req.body || {};
  if (!url) return res.status(400).json({ error: 'url required' });
  const client = url.startsWith('https') ? https : http;
  client
    .get(url, (upstream) => {
      let data = [];
      upstream.on('data', (chunk) => data.push(chunk));
      upstream.on('end', () => {
        res.json({
          status: upstream.statusCode,
          headers: upstream.headers,
          bodyPreview: Buffer.concat(data).toString('utf8').slice(0, 500),
        });
      });
    })
    .on('error', (e) => res.status(500).json({ error: e.message }));
});

module.exports = router;
