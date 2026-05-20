'use strict';
const { Router } = require('express');
const crypto = require('crypto');
const { getClient, consumeAuthCode, getUserById, getRefreshToken, revokeRefreshToken } = require('../store');
const { createIdToken, createAccessToken, createRefreshToken } = require('../tokens');

const router = Router();

// The token endpoint is called server-to-server (never from the browser).
// The client_secret never leaves the RP's backend.
router.post('/token', (req, res) => {
  const { grant_type } = req.body;
  if (grant_type === 'authorization_code') return handleAuthCode(req, res);
  if (grant_type === 'refresh_token')      return handleRefreshToken(req, res);
  return res.status(400).json({ error: 'unsupported_grant_type' });
});

// ── Authorization Code Grant ──────────────────────────────────────────

function handleAuthCode(req, res) {
  const { code, redirect_uri, client_id, client_secret, code_verifier } = req.body;

  // 1. Authenticate the client (RP proves it is who it claims to be)
  const client = getClient(client_id);
  if (!client || client.client_secret !== client_secret)
    return res.status(401).json({ error: 'invalid_client', error_description: 'Bad client credentials' });

  // 2. Consume the authorization code (one-time use — prevents replay)
  const codeData = consumeAuthCode(code);
  if (!codeData)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Code is invalid, expired, or already used' });

  // 3. redirect_uri must exactly match what was used in /authorize
  if (codeData.redirectUri !== redirect_uri)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'redirect_uri mismatch' });

  // 4. PKCE verification — the most important security check here.
  //    We recompute SHA256(code_verifier) and compare to the stored code_challenge.
  //    This proves the party exchanging the code is the same one who started the flow.
  //    Without this, a stolen code can be exchanged by an attacker.
  if (codeData.codeChallengeMethod === 'S256') {
    if (!code_verifier)
      return res.status(400).json({ error: 'invalid_grant', error_description: 'code_verifier required' });

    const computed = crypto.createHash('sha256').update(code_verifier).digest('base64url');
    if (computed !== codeData.codeChallenge)
      return res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
  }

  // 5. Load user
  const user = getUserById(codeData.userId);
  if (!user)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'User not found' });

  // 6. Issue tokens
  const idToken     = createIdToken(user, client_id, codeData.nonce, codeData.scopes);
  const accessToken = createAccessToken(user, client_id, codeData.scopes);
  const wantsRefresh = codeData.scopes.includes('offline_access');
  const refreshToken = wantsRefresh ? createRefreshToken(user, client_id, codeData.scopes) : undefined;

  return res.json({
    access_token:  accessToken,
    token_type:    'Bearer',
    expires_in:    3600,
    id_token:      idToken,
    scope:         codeData.scopes.join(' '),
    ...(refreshToken && { refresh_token: refreshToken }),
  });
}

// ── Refresh Token Grant ───────────────────────────────────────────────
// Lets the RP get a new access token silently — no user interaction needed.

function handleRefreshToken(req, res) {
  const { refresh_token, client_id, client_secret } = req.body;

  // Authenticate client
  const client = getClient(client_id);
  if (!client || client.client_secret !== client_secret)
    return res.status(401).json({ error: 'invalid_client' });

  // Validate refresh token
  const rtData = getRefreshToken(refresh_token);
  if (!rtData || rtData.clientId !== client_id)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Unknown or expired refresh token' });

  const user = getUserById(rtData.userId);
  if (!user)
    return res.status(400).json({ error: 'invalid_grant' });

  // Rotate the refresh token (best practice: each refresh token is single-use)
  revokeRefreshToken(refresh_token);
  const newRefreshToken = createRefreshToken(user, client_id, rtData.scopes);
  const accessToken     = createAccessToken(user, client_id, rtData.scopes);

  return res.json({
    access_token:  accessToken,
    token_type:    'Bearer',
    expires_in:    3600,
    refresh_token: newRefreshToken,   // rotated
    scope:         rtData.scopes.join(' '),
  });
}

module.exports = router;
