'use strict';
const jwt    = require('jsonwebtoken');
const crypto = require('crypto');
const { PRIVATE_KEY_PEM, KEY_ID } = require('./keys');
const { storeAccessTokenMeta, storeRefreshToken } = require('./store');

const ISSUER = 'http://localhost:3001';

// ── ID Token ──────────────────────────────────────────────────────────
// A JWT signed by US (the OP) that tells the Relying Party WHO the user is.
//
// Key rules:
//  - aud = the RP's client_id  (not the API — never send this to your API)
//  - nonce = echoed back from the auth request (prevents replay attacks)
//  - Claims are filtered by requested scopes
//
function createIdToken(user, clientId, nonce, scopes) {
  const now = Math.floor(Date.now() / 1000);

  const claims = {
    iss:       ISSUER,
    sub:       user.id,       // stable, unique, opaque user identifier
    aud:       clientId,      // MUST match the RP's client_id
    iat:       now,
    exp:       now + 3600,    // short-lived: 1 hour
    auth_time: now,
  };

  if (nonce)                      claims.nonce        = nonce;
  if (scopes.includes('profile')) {
    claims.name         = user.name;
    claims.given_name   = user.given_name;
    claims.family_name  = user.family_name;
    claims.picture      = user.picture;
  }
  if (scopes.includes('email')) {
    claims.email          = user.email;
    claims.email_verified = true;
  }

  return jwt.sign(claims, PRIVATE_KEY_PEM, { algorithm: 'RS256', keyid: KEY_ID });
}

// ── Access Token ──────────────────────────────────────────────────────
// Sent as "Authorization: Bearer <token>" to Resource Servers.
// aud = the API's URL, not the RP's client_id.
// Resource servers verify the signature using our JWKS endpoint.
//
function createAccessToken(user, clientId, scopes) {
  const now = Math.floor(Date.now() / 1000);
  const jti = crypto.randomUUID();  // unique ID — needed for revocation

  const claims = {
    iss:       ISSUER,
    sub:       user.id,
    aud:       'http://localhost:3002',   // the Orders API
    client_id: clientId,
    jti,
    scope:     scopes.join(' '),
    iat:       now,
    exp:       now + 3600,
  };

  const token = jwt.sign(claims, PRIVATE_KEY_PEM, { algorithm: 'RS256', keyid: KEY_ID });
  storeAccessTokenMeta(jti, { userId: user.id, clientId, scopes, issuedAt: now });
  return token;
}

// ── Refresh Token ─────────────────────────────────────────────────────
// An opaque random string (NOT a JWT) — only our server knows its meaning.
// Stored in our DB, long-lived, rotated on each use.
//
function createRefreshToken(user, clientId, scopes) {
  const token = crypto.randomBytes(40).toString('base64url');
  storeRefreshToken(token, { userId: user.id, clientId, scopes, issuedAt: Date.now() });
  return token;
}

// ── Verify Access Token ───────────────────────────────────────────────
// Used by Resource Servers. Returns the decoded payload or null.
//
function verifyAccessToken(token, publicKeyPem) {
  try {
    return jwt.verify(token, publicKeyPem, { algorithms: ['RS256'], issuer: ISSUER });
  } catch {
    return null;
  }
}

module.exports = { ISSUER, createIdToken, createAccessToken, createRefreshToken, verifyAccessToken };
