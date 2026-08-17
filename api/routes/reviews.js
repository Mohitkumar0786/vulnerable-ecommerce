const express = require('express');
const router = express.Router();
const db = require('../db/init');
const { requireAuth } = require('../middleware/auth');

/**
 * POST /api/reviews
 * VULN-XSS-01 (stored): comment is stored raw and rendered without escaping
 * by the frontend (see frontend/js/app.js -> innerHTML). No output encoding,
 * no input sanitization/CSP.
 */
router.post('/', requireAuth, (req, res) => {
  const { product_id, comment } = req.body || {};
  const stmt = db.prepare(`INSERT INTO reviews (product_id, username, comment) VALUES (?, ?, ?)`);
  const info = stmt.run(product_id, req.user.username, comment);
  res.status(201).json({ id: info.lastInsertRowid });
});

router.get('/:productId', (req, res) => {
  const rows = db.prepare(`SELECT * FROM reviews WHERE product_id = ${req.params.productId}`).all(); // VULN-SQLI-04
  res.json(rows);
});

module.exports = router;
