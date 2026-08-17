const express = require('express');
const router = express.Router();
const fs = require('fs');
const path = require('path');
const db = require('../db/init');

/**
 * GET /api/products?search=
 * VULN-SQLI-02: search term concatenated directly into LIKE clause.
 * Try: ?search=' UNION SELECT id,username,password,email,role,api_key,ssn FROM users --
 */
router.get('/', (req, res) => {
  const search = req.query.search || '';
  const query = `SELECT * FROM products WHERE name LIKE '%${search}%' OR description LIKE '%${search}%'`;
  try {
    const rows = db.prepare(query).all();
    res.json(rows); // also leaks internal_cost -> VULN-INFOLEAK-03
  } catch (e) {
    res.status(500).json({ error: 'Query failed', details: e.message, query });
  }
});

/**
 * GET /api/products/:id
 * VULN-IDOR-01: no ownership/existence checks beyond raw ID -> trivial enum.
 */
router.get('/:id', (req, res) => {
  const row = db.prepare(`SELECT * FROM products WHERE id = ${req.params.id}`).get(); // VULN-SQLI-03 (numeric, still concatenated)
  if (!row) return res.status(404).json({ error: 'not found' });
  res.json(row);
});

/**
 * GET /api/products/image/:filename
 * VULN-PATHTRAVERSAL-01: filename is joined into a filesystem path without
 * sanitization, allowing ../../ traversal to read arbitrary files.
 * Try: /api/products/image/..%2f..%2f..%2f..%2fetc%2fpasswd
 */
router.get('/image/:filename', (req, res) => {
  const imgDir = path.join(__dirname, '..', 'public', 'img');
  const filePath = path.join(imgDir, req.params.filename); // no sanitization
  fs.readFile(filePath, (err, data) => {
    if (err) return res.status(404).json({ error: 'image not found', details: err.message, path: filePath });
    res.send(data);
  });
});

module.exports = router;
