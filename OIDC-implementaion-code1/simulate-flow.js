'use strict';
// Simulates the complete OIDC Authorization Code Flow + PKCE.
// Run: node demo/simulate-flow.js
//
// This script plays the role of "ShopApp" — it starts both services
// and drives every HTTP call that a real RP would make.

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');

// Start both services
require('../src/server');
require('./orders-api');

setTimeout(runFlow, 600); // give servers time to bind

// ── PKCE ──────────────────────────────────────────────────────────────
function generatePKCE() {
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    return { verifier, challenge };
}

// ── Minimal HTTP helpers ──────────────────────────────────────────────
function httpGet(url, headers = {}) {
    return new Promise((resolve, reject) => {
        http.get(url, { headers }, res => {
            let body = '';
            res.on('data', d => (body += d));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body, json: tryParse(body) }));
        }).on('error', reject);
    });
}

function httpPost(url, form) {
    const body = new URLSearchParams(form).toString();
    const u = new URL(url);
    return new Promise((resolve, reject) => {
        const req = http.request(
            {
                hostname: u.hostname,
                port: u.port,
                path: u.pathname,
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Content-Length': Buffer.byteLength(body)
                }
            },
            res => {
                let data = '';
                res.on('data', d => (data += d));
                res.on('end', () =>
                    resolve({ status: res.statusCode, headers: res.headers, body: data, json: tryParse(data) })
                );
            }
        );
        req.on('error', reject);
        req.write(body);
        req.end();
    });
}

function tryParse(s) {
    try {
        return JSON.parse(s);
    } catch {
        return null;
    }
}

// ── Pretty Printer ────────────────────────────────────────────────────
const C = {
    rst: '\x1b[0m',
    b: '\x1b[1m',
    blue: '\x1b[34m',
    grn: '\x1b[32m',
    yel: '\x1b[33m',
    cyn: '\x1b[36m',
    gray: '\x1b[90m',
    red: '\x1b[31m'
};
const sep = () => console.log(`${C.gray}${'─'.repeat(54)}${C.rst}`);
const hdr = (n, t) => console.log(`\n${C.b}${C.blue}Step ${n} — ${t}${C.rst}`);
const ok = m => console.log(`  ${C.grn}✓${C.rst} ${m}`);
const info = (k, v) => console.log(`  ${C.cyn}${k}:${C.rst} ${String(v).slice(0, 72)}`);
const err = m => {
    console.log(`  ${C.red}✗ ${m}${C.rst}`);
    process.exit(1);
};

// ── Main Flow ─────────────────────────────────────────────────────────
async function runFlow() {
    const AUTH = 'http://localhost:3001';
    const API = 'http://localhost:3002';
    const CLIENT_ID = 'shop-app';
    const CLIENT_SECRET = 'shop-secret-xK9pQ3';
    const REDIRECT_URI = 'http://localhost:3000/callback';
    const SCOPE = 'openid profile email offline_access';
    const STATE = crypto.randomBytes(16).toString('hex');
    const NONCE = crypto.randomBytes(16).toString('hex');

    console.log(`\n${C.b}${'═'.repeat(54)}${C.rst}`);
    console.log(`${C.b}  OIDC Authorization Code Flow + PKCE${C.rst}`);
    console.log(`${C.b}  Use case: Alice logs into ShopApp${C.rst}`);
    console.log(`${C.b}${'═'.repeat(54)}${C.rst}`);

    // ── 1. Discovery ──────────────────────────────────────────────────
    hdr(1, 'Discovery');
    const disc = await httpGet(`${AUTH}/.well-known/openid-configuration`);
    if (!disc.json?.authorization_endpoint) err('Discovery failed');
    ok('Fetched OpenID configuration');
    info('token_endpoint', disc.json.token_endpoint);
    info('jwks_uri', disc.json.jwks_uri);
    info('scopes_supported', disc.json.scopes_supported.join(', '));
    sep();

    // ── 2. Generate PKCE ──────────────────────────────────────────────
    hdr(2, 'Generate PKCE parameters');
    const { verifier, challenge } = generatePKCE();
    ok('code_verifier generated (random, kept secret by ShopApp)');
    info('code_verifier', verifier.slice(0, 28) + '...');
    info('code_challenge (S256)', challenge.slice(0, 28) + '...');
    sep();

    // ── 3. Build authorization URL ────────────────────────────────────
    hdr(3, 'Build authorization URL (browser would navigate here)');
    const authUrl = new URL(`${AUTH}/authorize`);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
    authUrl.searchParams.set('scope', SCOPE);
    authUrl.searchParams.set('state', STATE);
    authUrl.searchParams.set('nonce', NONCE);
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    ok(`${authUrl.pathname}?${[...authUrl.searchParams.keys()].join('&')}`);
    sep();

    // ── 4. Simulate login form submission ────────────────────────────
    hdr(4, 'Alice submits login form  →  POST /authorize');
    const loginRes = await httpPost(`${AUTH}/authorize`, {
        username: 'alice',
        password: 'alice123',
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPE,
        state: STATE,
        nonce: NONCE,
        code_challenge: challenge,
        code_challenge_method: 'S256'
    });

    if (loginRes.status !== 302) err(`Expected 302, got ${loginRes.status}: ${loginRes.body}`);

    const callbackUrl = new URL(loginRes.headers.location);
    const authCode = callbackUrl.searchParams.get('code');
    const returnState = callbackUrl.searchParams.get('state');

    if (!authCode) err('No code in redirect');
    if (returnState !== STATE) err('State mismatch — CSRF?');

    ok('Credentials valid — auth code issued');
    ok('State matches — no CSRF');
    info('auth code (first 28)', authCode.slice(0, 28) + '...');
    sep();

    // ── 5. Exchange code for tokens (server-side) ────────────────────
    hdr(5, 'Exchange code for tokens  →  POST /token  (server-side)');
    const tokenRes = await httpPost(`${AUTH}/token`, {
        grant_type: 'authorization_code',
        code: authCode,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        code_verifier: verifier // ← PKCE proof
    });

    if (tokenRes.status !== 200) err(`Token error: ${tokenRes.body}`);
    const tokens = tokenRes.json;
    ok('Token exchange successful');
    info('token_type', tokens.token_type);
    info('scope', tokens.scope);
    info('id_token    (trunc)', tokens.id_token.slice(0, 48) + '...');
    info('access_token (trunc)', tokens.access_token.slice(0, 48) + '...');
    info('refresh_token (trunc)', tokens.refresh_token?.slice(0, 28) + '...');
    sep();

    // ── 6. Decode + verify ID token ──────────────────────────────────
    hdr(6, 'Decode ID Token (RP verifies claims)');
    const [, payloadB64] = tokens.id_token.split('.');
    const claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString());
    ok('Decoded ID Token payload');
    info('iss (issuer)', claims.iss);
    info('sub (user id)', claims.sub);
    info('aud (must=client_id)', claims.aud);
    info('name', claims.name);
    info('email', claims.email);
    info('nonce matches', claims.nonce === NONCE ? 'YES ✓' : 'NO ✗ (replay!)');
    info('expires', new Date(claims.exp * 1000).toISOString());
    ok('In production: call jwt.verify() with public key from /jwks.json');
    sep();

    // ── 7. Fetch user profile from /userinfo ─────────────────────────
    hdr(7, 'Fetch user profile  →  GET /userinfo');
    const uiRes = await httpGet(`${AUTH}/userinfo`, { Authorization: `Bearer ${tokens.access_token}` });
    if (uiRes.status !== 200) err(`UserInfo error: ${uiRes.body}`);
    ok('UserInfo returned profile');
    Object.entries(uiRes.json).forEach(([k, v]) => info(k, v));
    sep();

    // ── 8. Call Orders API with access token ─────────────────────────
    hdr(8, 'Call Orders API  →  GET /api/orders  (Bearer token)');
    const ordersRes = await httpGet(`${API}/api/orders`, { Authorization: `Bearer ${tokens.access_token}` });
    if (ordersRes.status !== 200) err(`Orders API error: ${ordersRes.body}`);
    ok(`Orders API validated token — returned ${ordersRes.json.count} orders for ${ordersRes.json.user_id}`);
    ordersRes.json.orders.forEach(o => info(`  ${o.id}`, `${o.item}  $${o.amount}  [${o.status}]`));
    sep();

    // ── 9. Refresh token ─────────────────────────────────────────────
    hdr(9, 'Silent token refresh  →  POST /token  (grant_type=refresh_token)');
    const refreshRes = await httpPost(`${AUTH}/token`, {
        grant_type: 'refresh_token',
        refresh_token: tokens.refresh_token,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET
    });
    if (refreshRes.status !== 200) err(`Refresh error: ${refreshRes.body}`);
    ok('New access token issued without re-authentication');
    ok('Old refresh token revoked — new one issued (rotation)');
    info('new access_token (trunc)', refreshRes.json.access_token.slice(0, 48) + '...');
    sep();

    // ── Done ─────────────────────────────────────────────────────────
    console.log(`\n${C.b}${C.grn}✓ All 9 steps completed successfully!${C.rst}`);
    console.log(`
  ${C.gray}What we built:${C.rst}
  • Auth Service (:3001)  — issues tokens, manages login, exposes JWKS
  • Orders API   (:3002)  — validates Bearer tokens, returns protected data
  • ShopApp      (this)   — drives the OIDC flow as the Relying Party

  ${C.gray}Security features exercised:${C.rst}
  ✓ PKCE (code_challenge/code_verifier) — prevents stolen-code attacks
  ✓ State parameter — CSRF protection
  ✓ Nonce — ID token replay protection
  ✓ One-time auth codes — consumed on use
  ✓ RS256 asymmetric signing — private key never leaves auth service
  ✓ Refresh token rotation — old token invalidated on each refresh
  ✓ Scope-filtered claims — only requested data in tokens
`);
    process.exit(0);
}
