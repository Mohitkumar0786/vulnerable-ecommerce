const express = require('express');
const router = express.Router();
const db = require('../db/init');
const { requireAuth } = require('../middleware/auth');

/**
 * POST /api/orders  - create an order for the logged-in user.
 */
router.post('/', requireAuth, (req, res) => {
  const { product_id, quantity, shipping_address } = req.body || {};
  const stmt = db.prepare(
    `INSERT INTO orders (user_id, product_id, quantity, status, shipping_address) VALUES (?, ?, ?, 'pending', ?)`
  );
  const info = stmt.run(req.user.id, product_id, quantity || 1, shipping_address || '');
  res.status(201).json({ id: info.lastInsertRowid });
});

/**
 * GET /api/orders/:id
 * VULN-BOLA-01 (Broken Object Level Authorization / IDOR): any authenticated
 * user can fetch ANY order by incrementing the id - there is no check that
 * order.user_id === req.user.id.
 */
router.get('/:id', requireAuth, (req, res) => {
  const order = db.prepare(`SELECT * FROM orders WHERE id = ${req.params.id}`).get(); // also VULN-SQLI-05
  if (!order) return res.status(404).json({ error: 'not found' });
  res.json(order);
});

/**
 * GET /api/orders - list ALL orders in the system regardless of caller,
 * as long as they're authenticated (should be admin-only / self-only).
 * VULN-BFLA-01 (Broken Function Level Authorization).
 */
router.get('/', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM orders').all();
  res.json(rows);
});

/**
 * PATCH /api/orders/:id
 * VULN-MASSASSIGN-02: whole body merged into the order row, so a normal
 * user can PATCH someone else's order (no ownership check, see above) and
 * arbitrarily set "status" (e.g. to "refunded" or "shipped"), bypassing
 * business logic.
 */
router.patch('/:id', requireAuth, (req, res) => {
  const existing = db.prepare(`SELECT * FROM orders WHERE id = ?`).get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'not found' });
  const updated = { ...existing, ...req.body };
  db.prepare(
    `UPDATE orders SET user_id=?, product_id=?, quantity=?, status=?, shipping_address=? WHERE id=?`
  ).run(updated.user_id, updated.product_id, updated.quantity, updated.status, updated.shipping_address, req.params.id);
  res.json(updated);
});

module.exports = router;
