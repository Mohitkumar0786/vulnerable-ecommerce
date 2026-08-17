/**
 * ============================================================================
 *  INTENTIONALLY VULNERABLE JWT IMPLEMENTATION - FOR SECURITY TESTING ONLY
 * ============================================================================
 * This file implements JWT signing/verification WITHOUT using a hardened
 * library, on purpose, so it reproduces classic real-world JWT bugs for
 * DAST / manual pentest / Checkmarx training:
 *
 *  VULN-JWT-01  Weak, hardcoded signing secret (guessable / in source control)
 *  VULN-JWT-02  "alg": "none" is honored -> signature check is skipped entirely
 *  VULN-JWT-03  No "exp" (expiration) validation -> tokens never expire
 *  VULN-JWT-04  Algorithm is NOT pinned server-side -> alg-confusion possible
 *               (server trusts whatever "alg" the client puts in the header)
 *  VULN-JWT-05  Privilege ("role") claim is trusted directly from the token
 *               payload with no cross-check against the database
 *
 * DO NOT use any of this code in a real application.
 * ============================================================================
 */
const crypto = require('crypto');

// VULN-JWT-01: weak, hardcoded secret checked into source control.
// Trivially brute-forceable / found via GitHub secret scanning / guessable.
const SECRET = 'supersecret123';

function base64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function base64urlDecode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return Buffer.from(str, 'base64').toString('utf8');
}

/**
 * Sign a token. Always signs with HS256 + the weak secret, and (on purpose)
 * never sets "exp".
 */
function signToken(payload) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const encHeader = base64url(JSON.stringify(header));
  const encPayload = base64url(JSON.stringify(payload)); // no exp added -> VULN-JWT-03
  const data = `${encHeader}.${encPayload}`;
  const signature = crypto
    .createHmac('sha256', SECRET)
    .update(data)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  return `${data}.${signature}`;
}

/**
 * Verify a token. VULNERABLE ON PURPOSE:
 *  - if the header claims alg "none", the signature section is ignored
 *    entirely and the payload is trusted (classic "none algorithm" attack).
 *  - the algorithm to use for verification is taken from the *token itself*
 *    rather than being pinned server-side, enabling algorithm confusion.
 *  - expiration is never checked because it's never set.
 */
function verifyToken(token) {
  if (!token || token.split('.').length !== 3) return null;
  const [encHeader, encPayload, signature] = token.split('.');

  let header, payload;
  try {
    header = JSON.parse(base64urlDecode(encHeader));
    payload = JSON.parse(base64urlDecode(encPayload));
  } catch (e) {
    return null;
  }

  // VULN-JWT-02: "none" algorithm bypass. Any token with header.alg == "none"
  // (case-insensitively, e.g. "None", "NONE") is accepted with NO signature
  // check whatsoever, so an attacker can forge arbitrary claims (e.g.
  // {"username":"admin","role":"admin"}).
  if (String(header.alg).toLowerCase() === 'none') {
    return payload;
  }

  // VULN-JWT-04: algorithm is read from the attacker-controlled header
  // instead of being hardcoded to HS256 server-side. Combined with a
  // published/guessable secret this also enables classic HMAC forgery.
  const data = `${encHeader}.${encPayload}`;
  const expectedSig = crypto
    .createHmac('sha256', SECRET)
    .update(data)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

  if (expectedSig !== signature) return null;

  // VULN-JWT-03: no exp/nbf checks performed even if present.
  return payload;
}

module.exports = { signToken, verifyToken, SECRET };
