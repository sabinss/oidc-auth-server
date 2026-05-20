'use strict';
const { Router } = require('express');
const { ISSUER } = require('../tokens');

const router = Router();

// Every OIDC provider MUST expose this URL. Clients fetch it once
// at startup to discover all endpoints and capabilities.
router.get('/.well-known/openid-configuration', (_req, res) => {
  res.json({
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    userinfo_endpoint: `${ISSUER}/userinfo`,
    jwks_uri: `${ISSUER}/.well-known/jwks.json`,

    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['client_secret_post'],
    claims_supported: [
      'sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce',
      'name', 'given_name', 'family_name', 'email', 'email_verified', 'picture',
    ],
    // Human-readable developer onboarding (not OAuth Dynamic Client Registration / RFC 7591).
    // Third-party apps must register here first so they receive client_id + client_secret.
    developer_registration_uri: `${ISSUER}/developer/register`,
  });
});

module.exports = router;
