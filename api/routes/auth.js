const express = require('express');
const router = express.Router();
const db = require('../db/init');
const { signToken } = require('../utils/jwt');

/**
 * POST /api/auth/login
 * VULN-SQLI-01: username is concatenated directly into the SQL string
 * (classic authentication-bypass SQL injection, e.g. username=admin' -- ).
 * VULN-AUTHN-01: no rate limiting / lockout -> brute-forceable.
 * VULN-AUTHN-02: password compared in plaintext (no hashing).
 */
router.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'username and password required' });
  }

  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  let user;
  try {
    user = db.prepare(query).get();
  } catch (e) {
    // VULN-INFOLEAK-01: raw DB error reflected back to client (stack/query info).
    return res.status(500).json({ error: 'Query failed', details: e.message, query });
  }

  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const token = signToken({ id: user.id, username: user.username, role: user.role });
  // VULN-INFOLEAK-02: full user record (incl. password, ssn, api_key) returned to client.
  res.json({ token, user });
});

/**
 * POST /api/auth/register
 * VULN-MASSASSIGN-01: request body is trusted wholesale, so a client can
 * pass "role": "admin" at registration time and self-elevate.
 */
router.post('/register', (req, res) => {
  const { username, password, email, role, ssn } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'username and password required' });
  }
  try {
    const stmt = db.prepare(
      `INSERT INTO users (username, password, email, role, api_key, ssn) VALUES (?, ?, ?, ?, ?, ?)`
    );
    const apiKey = 'sk-live-' + Math.random().toString(36).slice(2);
    const info = stmt.run(username, password, email || '', role || 'user', apiKey, ssn || null);
    const token = signToken({ id: info.lastInsertRowid, username, role: role || 'user' });
    res.status(201).json({ token, id: info.lastInsertRowid });
  } catch (e) {
    res.status(400).json({ error: 'Registration failed', details: e.message });
  }
});

/**
 * GET /api/auth/whoami
 * Returns whatever the (forgeable) token claims - useful to demonstrate
 * the JWT "none"/weak-secret attacks: forge a token client-side, call this,
 * and see the server accept the forged identity/role.
 */
router.get('/whoami', (req, res) => {
  const { verifyToken } = require('../utils/jwt');
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : req.query.token;
  const payload = verifyToken(token);
  if (!payload) return res.status(401).json({ error: 'invalid token' });
  res.json({ payload });
});

module.exports = router;
