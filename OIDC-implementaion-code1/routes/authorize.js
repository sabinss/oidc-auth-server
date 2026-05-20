'use strict';
const { Router } = require('express');
const { getClient, findUserByUsername, storeAuthCode } = require('../store');

const router = Router();

router.get('/authorize', (req, res) => {
  const {
    response_type, client_id, redirect_uri, scope, state,
    nonce, code_challenge, code_challenge_method,
  } = req.query;

  if (response_type !== 'code')
    return res.status(400).json({ error: 'unsupported_response_type' });

  const client = getClient(client_id);
  if (!client)
    return res.status(400).json({ error: 'invalid_client', error_description: `Unknown client: ${client_id}` });

  if (!client.redirect_uris.includes(redirect_uri))
    return res.status(400).json({ error: 'invalid_redirect_uri' });

  const scopes = (scope || '').split(' ');
  if (!scopes.includes('openid'))
    return errorRedirect(res, redirect_uri, 'invalid_scope', 'openid scope is required', state);

  if (!code_challenge)
    return errorRedirect(res, redirect_uri, 'invalid_request', 'code_challenge required', state);
  if (code_challenge_method !== 'S256')
    return errorRedirect(res, redirect_uri, 'invalid_request', 'only S256 is supported', state);

  res.send(renderLoginPage(client, req.query));
});

router.post('/authorize', (req, res) => {
  const {
    username, password,
    client_id, redirect_uri, scope, state,
    nonce, code_challenge, code_challenge_method,
  } = req.body;

  const client = getClient(client_id);
  if (!client || !client.redirect_uris.includes(redirect_uri))
    return res.status(400).json({ error: 'invalid_request' });

  const user = findUserByUsername(username);
  if (!user || user.password !== password) {
    return res.send(renderLoginPage(client, req.body, 'Invalid username or password'));
  }

  const grantedScopes = scope.split(' ').filter(s => client.scopes.includes(s));

  const code = storeAuthCode({
    userId: user.id,
    clientId: client_id,
    scopes: grantedScopes,
    redirectUri: redirect_uri,
    codeChallenge: code_challenge,
    codeChallengeMethod: code_challenge_method,
    nonce,
  });

  return successRedirect(res, redirect_uri, code, state);
});

function successRedirect(res, uri, code, state) {
  const url = new URL(uri);
  url.searchParams.set('code', code);
  if (state) url.searchParams.set('state', state);
  res.redirect(url.toString());
}

function errorRedirect(res, uri, error, desc, state) {
  const url = new URL(uri);
  url.searchParams.set('error', error);
  if (desc) url.searchParams.set('error_description', desc);
  if (state) url.searchParams.set('state', state);
  res.redirect(url.toString());
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderLoginPage(client, params, errorMsg = '') {
  const hiddenFields = [
    'client_id', 'redirect_uri', 'scope', 'state', 'nonce',
    'code_challenge', 'code_challenge_method', 'response_type',
  ].map(k => `<input type="hidden" name="${k}" value="${escapeHtml(params[k] || '')}">`).join('\n      ');

  const clientName = escapeHtml(client.client_name);
  const homeLink = client.client_uri
    ? `<p class="sub"><a href="${escapeHtml(client.client_uri)}" target="_blank" rel="noopener noreferrer">Application website</a></p>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Sign in — ${clientName}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
           background: #f4f4f5; display: flex; align-items: center;
           justify-content: center; min-height: 100vh; margin: 0; }
    .card { background: #fff; padding: 2rem; border-radius: 16px;
            width: 380px; box-shadow: 0 4px 24px rgba(0,0,0,.08); }
    .logo { font-size: 1.5rem; font-weight: 700; color: #1d4ed8; margin-bottom: 4px; }
    .sub  { color: #6b7280; font-size: .875rem; margin: 0 0 1.75rem; }
    .sub a { color: #2563eb; }
    label { display: block; font-size: .875rem; font-weight: 500;
            color: #374151; margin-bottom: 4px; }
    input[type=text], input[type=password] {
      width: 100%; padding: .625rem .875rem; border: 1px solid #d1d5db;
      border-radius: 8px; font-size: 1rem; outline: none;
      transition: border-color .15s; margin-bottom: 1rem; }
    input:focus { border-color: #2563eb; box-shadow: 0 0 0 3px rgba(37,99,235,.15); }
    button { width: 100%; padding: .75rem; background: #2563eb; color: #fff;
             border: none; border-radius: 8px; font-size: 1rem;
             font-weight: 500; cursor: pointer; transition: background .15s; }
    button:hover { background: #1d4ed8; }
    .err { background: #fef2f2; border: 1px solid #fecaca; color: #dc2626;
           padding: .625rem .875rem; border-radius: 8px; font-size: .875rem;
           margin-bottom: 1rem; }
    .hint { font-size: .8rem; color: #9ca3af; text-align: center; margin-top: 1rem; }
  </style>
</head>
<body>
  <div class="card">
    <div class="logo">🔐 Auth Service</div>
    <p class="sub"><strong>${clientName}</strong> is requesting access to your account</p>
    ${homeLink}
    ${errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : ''}
    <form method="POST" action="/authorize">
      ${hiddenFields}
      <label for="u">Username</label>
      <input type="text"     id="u" name="username" placeholder="alice or bob" autocomplete="username" required>
      <label for="p">Password</label>
      <input type="password" id="p" name="password" placeholder="password"     autocomplete="current-password" required>
      <button type="submit">Sign in →</button>
    </form>
    <p class="hint">Demo users: alice/alice123 · bob/bob123</p>
  </div>
</body>
</html>`;
}

module.exports = router;
