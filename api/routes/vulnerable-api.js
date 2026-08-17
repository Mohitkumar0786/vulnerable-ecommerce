/**
 * ============================================================================
 * SEPARATE "VULNERABLE API" SURFACE - authenticated, OWASP API Top 10 focused
 * ============================================================================
 * This router is deliberately kept apart from the main storefront routes so
 * it can be pointed at as its own target/collection in Checkmarx DAST (API
 * scan) - e.g. import openapi/vapi.yaml as the API definition and scan just
 * this base path: /api/vapi
 *
 * All endpoints require a Bearer JWT (see /api/auth/login), so this exercises
 * the SAME vulnerable JWT implementation (utils/jwt.js) - meaning every one
 * of these endpoints is also reachable via the "alg: none" / weak-secret /
 * forged-role attacks described in VULNERABILITIES.md.
 * ============================================================================
 */
const express = require('express');
const router = express.Router();
const db = require('../db/init');
const { requireAuth } = require('../middleware/auth');

/**
 * GET /api/vapi/users/:id/profile
 * VULN-API3-EDE (Excessive Data Exposure) + VULN-BOLA-02:
 * any authenticated user can fetch ANY other user's full profile
 * (password, ssn, api_key included) just by changing :id.
 */
router.get('/users/:id/profile', requireAuth, (req, res) => {
  const user = db.prepare(`SELECT * FROM users WHERE id = ${req.params.id}`).get(); // VULN-SQLI-06
  if (!user) return res.status(404).json({ error: 'not found' });
  res.json(user);
});

/**
 * GET /api/vapi/wallet/:userId
 * POST /api/vapi/wallet/:userId/topup
 * VULN-BOLA-03: wallet balance is derived per-user but never checks that
 * req.user.id === userId, so any authenticated caller can view or credit
 * ANY other account's wallet.
 * VULN-BIZLOGIC-03: top-up "amount" is unvalidated (negative values,
 * non-numeric, huge values all accepted).
 */
const wallets = new Map(); // in-memory demo wallet keyed by userId

router.get('/wallet/:userId', requireAuth, (req, res) => {
  const bal = wallets.get(String(req.params.userId)) || 0;
  res.json({ userId: req.params.userId, balance: bal });
});

router.post('/wallet/:userId/topup', requireAuth, (req, res) => {
  const { amount } = req.body || {};
  const current = wallets.get(String(req.params.userId)) || 0;
  const next = current + Number(amount); // no validation -> negative/NaN/huge accepted
  wallets.set(String(req.params.userId), next);
  res.json({ userId: req.params.userId, balance: next });
});

/**
 * GET /api/vapi/coupons
 * VULN-API3-EDE: returns ALL coupons, including internal-only/high-discount
 * codes that should never be exposed to normal authenticated users
 * (e.g. "INTERNAL_STAFF_90").
 */
router.get('/coupons', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM coupons').all();
  res.json(rows);
});

/**
 * GET /api/vapi/admin/stats
 * VULN-BFLA-03 (Broken Function Level Authorization): declared under an
 * "admin" path but only requireAuth is applied - ANY logged-in user
 * (not just admins) can reach it.
 */
router.get('/admin/stats', requireAuth, (req, res) => {
  const userCount = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  const orderCount = db.prepare('SELECT COUNT(*) c FROM orders').get().c;
  res.json({ userCount, orderCount, env: process.env }); // also leaks full process env -> VULN-INFOLEAK-04
});

/**
 * POST /api/vapi/support/ticket
 * VULN-INJECTION-01 (Log Injection / stored XSS sink): message is written
 * unsanitized into the "server log" (stdout) AND stored for later admin
 * viewing/rendering without encoding.
 */
const tickets = [];
router.post('/support/ticket', requireAuth, (req, res) => {
  const { subject, message } = req.body || {};
  console.log(`[SUPPORT TICKET] from=${req.user.username} subject=${subject} message=${message}`); // log injection sink
  tickets.push({ id: tickets.length + 1, user: req.user.username, subject, message });
  res.status(201).json({ id: tickets.length });
});

router.get('/support/tickets', requireAuth, (req, res) => {
  // VULN-BOLA-04: returns every user's tickets, not just the caller's.
  res.json(tickets);
});

/**
 * GET /api/vapi/search
 * VULN-SSRF-02 / VULN-SQLI-07 style secondary injection point specific to
 * the "API" surface, kept separate from the storefront's /api/products
 * search so it can be scanned/reported on independently.
 */
router.get('/search', requireAuth, (req, res) => {
  const q = req.query.q || '';
  const query = `SELECT id, name, price FROM products WHERE name LIKE '%${q}%'`;
  try {
    res.json(db.prepare(query).all());
  } catch (e) {
    res.status(500).json({ error: e.message, query });
  }
});

module.exports = router;
