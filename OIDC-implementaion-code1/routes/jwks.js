'use strict';
const { Router } = require('express');
const { PUBLIC_JWK } = require('../keys');

const router = Router();

router.get('/.well-known/jwks.json', (_req, res) => {
  res.json({ keys: [PUBLIC_JWK] });
});

module.exports = router;
