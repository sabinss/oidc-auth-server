'use strict';
const { Router } = require('express');
const jwt = require('jsonwebtoken');
const { PUBLIC_KEY_PEM } = require('../keys');
const { getUserById }    = require('../store');
const { ISSUER }         = require('../tokens');

const router = Router();

// Returns the authenticated user's profile claims.
// Requires a valid Access Token (not ID Token) in the Authorization header.
//
// Use this when you need fresh user data at runtime, e.g. to check if the
// user's email has changed since the ID Token was issued.
router.get('/userinfo', (req, res) => {
  // Extract Bearer token
  const auth  = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;

  if (!token) {
    res.set('WWW-Authenticate', 'Bearer realm="oidc", error="invalid_token"');
    return res.status(401).json({ error: 'invalid_token', error_description: 'No Bearer token provided' });
  }

  // Verify the JWT (signature, issuer, expiry)
  let payload;
  try {
    payload = jwt.verify(token, PUBLIC_KEY_PEM, { algorithms: ['RS256'], issuer: ISSUER });
  } catch (e) {
    return res.status(401).json({ error: 'invalid_token', error_description: e.message });
  }

  const user = getUserById(payload.sub);
  if (!user)
    return res.status(404).json({ error: 'not_found' });

  // Return only claims that were consented to (based on scope in the token)
  const scopes = (payload.scope || '').split(' ');
  const claims = { sub: user.id };

  if (scopes.includes('profile')) {
    Object.assign(claims, {
      name: user.name, given_name: user.given_name,
      family_name: user.family_name, picture: user.picture,
    });
  }
  if (scopes.includes('email')) {
    claims.email          = user.email;
    claims.email_verified = true;
  }

  return res.json(claims);
});

module.exports = router;
