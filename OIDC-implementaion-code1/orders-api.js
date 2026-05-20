'use strict';
const express = require('express');
const jwt     = require('jsonwebtoken');
// Share the same key module — in a real system you'd fetch from /jwks.json
const { PUBLIC_KEY_PEM } = require('../src/keys');
const { ISSUER }         = require('../src/tokens');

const app  = express();
const PORT = 3002;

// ── Mock Data ─────────────────────────────────────────────────────────
const ORDERS = {
  'user-alice': [
    { id: 'ORD-001', item: 'Wireless Headphones', amount: 89.99,  status: 'delivered',  date: '2026-04-10' },
    { id: 'ORD-002', item: 'Mechanical Keyboard',  amount: 149.00, status: 'shipped',    date: '2026-04-22' },
    { id: 'ORD-003', item: 'USB-C Hub',             amount: 35.50,  status: 'processing', date: '2026-04-25' },
  ],
  'user-bob': [
    { id: 'ORD-004', item: 'Monitor Stand', amount: 45.00, status: 'delivered', date: '2026-04-18' },
  ],
};

// ── Bearer Token Middleware ───────────────────────────────────────────
// This is all any Resource Server needs to do — verify the JWT signature
// using the OP's public key and trust the claims inside.
// No database lookup, no call back to the auth server.

function requireAuth(req, res, next) {
  const auth  = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;

  if (!token) {
    res.set('WWW-Authenticate', 'Bearer realm="orders-api"');
    return res.status(401).json({ error: 'No access token' });
  }

  try {
    const payload = jwt.verify(token, PUBLIC_KEY_PEM, {
      algorithms: ['RS256'],
      issuer:     ISSUER,
      audience:   `http://localhost:${PORT}`,   // must match aud claim in token
    });
    req.tokenClaims = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'invalid_token', detail: e.message });
  }
}

// ── Protected Routes ──────────────────────────────────────────────────

app.get('/api/orders', requireAuth, (req, res) => {
  const userId = req.tokenClaims.sub;
  const orders = ORDERS[userId] || [];
  res.json({ user_id: userId, count: orders.length, orders });
});

app.listen(PORT, () => {
  console.log(`📦 Orders API running at http://localhost:${PORT}`);
});

module.exports = app;
