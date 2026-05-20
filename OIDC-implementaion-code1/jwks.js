'use strict';
const { Router } = require('express');
const { PUBLIC_JWK } = require('../keys');

const router = Router();

// Publishes our RSA public key so any service can verify our JWTs
// locally — no network call to us required after the initial fetch.
//
// The key set format (JWKS) is standardized — any JWT library knows
// how to use it. When we rotate keys, we add the new key here and
// keep the old one briefly (for in-flight tokens).
router.get('/.well-known/jwks.json', (_req, res) => {
  res.json({ keys: [PUBLIC_JWK] });
});

module.exports = router;
