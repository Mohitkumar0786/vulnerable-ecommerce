const { verifyToken } = require('../utils/jwt');

/**
 * requireAuth: accepts a Bearer token and attaches decoded payload to req.user.
 * VULN-JWT-05: role/privilege comes straight from the token payload with no
 * re-check against the DB, so a forged token (via alg:none or a leaked/weak
 * secret) can claim any role, including "admin".
 */
function requireAuth(req, res, next) {
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7)
    : req.query.token || req.cookies?.token; // VULN: also accepts token via query string (leaks via logs/history)

  const payload = verifyToken(token);
  if (!payload) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  req.user = payload; // trusted blindly
  next();
}

/**
 * requireAdmin: only checks req.user.role === 'admin', which itself came
 * straight out of the (forgeable) JWT payload. No server-side lookup.
 */
function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
}

module.exports = { requireAuth, requireAdmin };
