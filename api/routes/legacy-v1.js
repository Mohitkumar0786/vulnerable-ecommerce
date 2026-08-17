/**
 * VULN-API9-IAM (Improper Assets Management): a "deprecated" v1 API that was
 * supposedly replaced by /api/vapi but was never decommissioned or removed
 * from routing, and unlike /api/vapi has NO authentication at all. Shadow /
 * zombie APIs like this are a very common real-world finding and a good
 * target to prove DAST crawl coverage (it's not linked from the frontend).
 */
const express = require('express');
const router = express.Router();
const db = require('../db/init');

router.get('/wallet/:userId', (req, res) => {
  res.json({ userId: req.params.userId, balance: 0, note: 'legacy endpoint - no auth required' });
});

router.get('/users', (req, res) => {
  // No auth, no admin check - dumps every user record.
  res.json(db.prepare('SELECT * FROM users').all());
});

module.exports = router;
