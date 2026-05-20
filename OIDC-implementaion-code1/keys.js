'use strict';
const crypto = require('crypto');

const KEY_ID = 'oidc-key-1';

// Generate RSA-2048 key pair once at startup.
// Private key signs tokens. Public key is published via /jwks.json so
// any service can verify signatures WITHOUT calling us.
const { privateKey: PRIVATE_KEY_PEM, publicKey: PUBLIC_KEY_PEM } =
  crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding:  { type: 'spki',  format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

// Export the public key in JWK format (the format browsers and libraries
// use to verify JWT signatures). Only n and e are needed for verification.
const { n, e } = crypto.createPublicKey(PUBLIC_KEY_PEM).export({ format: 'jwk' });

const PUBLIC_JWK = { kty: 'RSA', use: 'sig', alg: 'RS256', kid: KEY_ID, n, e };

module.exports = { PRIVATE_KEY_PEM, PUBLIC_KEY_PEM, PUBLIC_JWK, KEY_ID };
