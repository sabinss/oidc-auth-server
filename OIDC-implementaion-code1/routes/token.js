'use strict';
const { Router } = require('express');
const crypto = require('crypto');
const { getClient, consumeAuthCode, getUserById, getRefreshToken, revokeRefreshToken } = require('../store');
const { createIdToken, createAccessToken, createRefreshToken } = require('../tokens');

const router = Router();

router.post('/token', (req, res) => {
  const { grant_type } = req.body;
  if (grant_type === 'authorization_code') return handleAuthCode(req, res);
  if (grant_type === 'refresh_token') return handleRefreshToken(req, res);
  return res.status(400).json({ error: 'unsupported_grant_type' });
});

function handleAuthCode(req, res) {
  const { code, redirect_uri, client_id, client_secret, code_verifier } = req.body;

  const client = getClient(client_id);
  if (!client || client.client_secret !== client_secret)
    return res.status(401).json({ error: 'invalid_client', error_description: 'Bad client credentials' });

  const codeData = consumeAuthCode(code);
  if (!codeData)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Code is invalid, expired, or already used' });

  if (codeData.redirectUri !== redirect_uri)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'redirect_uri mismatch' });

  if (codeData.codeChallengeMethod === 'S256') {
    if (!code_verifier)
      return res.status(400).json({ error: 'invalid_grant', error_description: 'code_verifier required' });

    const computed = crypto.createHash('sha256').update(code_verifier).digest('base64url');
    if (computed !== codeData.codeChallenge)
      return res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
  }

  const user = getUserById(codeData.userId);
  if (!user)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'User not found' });

  const idToken = createIdToken(user, client_id, codeData.nonce, codeData.scopes);
  const accessToken = createAccessToken(user, client_id, codeData.scopes);
  const wantsRefresh = codeData.scopes.includes('offline_access');
  const refreshToken = wantsRefresh ? createRefreshToken(user, client_id, codeData.scopes) : undefined;

  return res.json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    id_token: idToken,
    scope: codeData.scopes.join(' '),
    ...(refreshToken && { refresh_token: refreshToken }),
  });
}

function handleRefreshToken(req, res) {
  const { refresh_token, client_id, client_secret } = req.body;

  const client = getClient(client_id);
  if (!client || client.client_secret !== client_secret)
    return res.status(401).json({ error: 'invalid_client' });

  const rtData = getRefreshToken(refresh_token);
  if (!rtData || rtData.clientId !== client_id)
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Unknown or expired refresh token' });

  const user = getUserById(rtData.userId);
  if (!user)
    return res.status(400).json({ error: 'invalid_grant' });

  revokeRefreshToken(refresh_token);
  const newRefreshToken = createRefreshToken(user, client_id, rtData.scopes);
  const accessToken = createAccessToken(user, client_id, rtData.scopes);

  return res.json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    refresh_token: newRefreshToken,
    scope: rtData.scopes.join(' '),
  });
}

module.exports = router;
