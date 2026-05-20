'use strict';
const crypto = require('crypto');

// ── Seed Data ─────────────────────────────────────────────────────────
// In production: use a database and bcrypt for passwords.

const USERS = {
  'user-alice': {
    id: 'user-alice', username: 'alice', password: 'alice123',
    email: 'alice@example.com', name: 'Alice Smith',
    given_name: 'Alice', family_name: 'Smith',
    picture: 'https://i.pravatar.cc/150?u=alice',
  },
  'user-bob': {
    id: 'user-bob', username: 'bob', password: 'bob123',
    email: 'bob@example.com', name: 'Bob Jones',
    given_name: 'Bob', family_name: 'Jones',
    picture: 'https://i.pravatar.cc/150?u=bob',
  },
};

// Registered Relying Parties (your apps).
// Each client gets a client_id + client_secret issued during registration.
const CLIENTS = {
  'shop-app': {
    client_id:     'shop-app',
    client_secret: 'shop-secret-xK9pQ3',
    client_name:   'ShopApp',
    redirect_uris: ['http://localhost:3000/callback'],
    scopes:        ['openid', 'profile', 'email', 'offline_access'],
  },
};

// ── In-Memory Stores (Maps) ───────────────────────────────────────────
const authCodes     = new Map();   // code   → AuthCodeData
const accessTokens  = new Map();   // jti    → TokenMeta   (for revocation)
const refreshTokens = new Map();   // opaque → RefreshData

// ── Auth Code helpers ─────────────────────────────────────────────────

function storeAuthCode(data) {
  const code = crypto.randomBytes(32).toString('base64url');
  authCodes.set(code, {
    ...data,
    expiresAt: Date.now() + 10 * 60 * 1000,  // 10 minutes
    used: false,
  });
  return code;
}

// One-time use: returns the data and marks code as consumed.
function consumeAuthCode(code) {
  const entry = authCodes.get(code);
  if (!entry)        return null;
  if (entry.used)    return null;
  if (Date.now() > entry.expiresAt) { authCodes.delete(code); return null; }
  entry.used = true;
  return entry;
}

// ── Access Token meta (for revocation) ───────────────────────────────

function storeAccessTokenMeta(jti, meta) {
  accessTokens.set(jti, meta);
}

function revokeAccessToken(jti) {
  accessTokens.delete(jti);
}

// ── Refresh Token helpers ─────────────────────────────────────────────

function storeRefreshToken(token, meta) {
  refreshTokens.set(token, meta);
}

function getRefreshToken(token) {
  return refreshTokens.get(token) || null;
}

function revokeRefreshToken(token) {
  refreshTokens.delete(token);
}

// ── Lookup helpers ────────────────────────────────────────────────────

const findUserByUsername = (username) =>
  Object.values(USERS).find(u => u.username === username) || null;

const getUserById   = (id)       => USERS[id]   || null;
const getClient     = (clientId) => CLIENTS[clientId] || null;

module.exports = {
  storeAuthCode, consumeAuthCode,
  storeAccessTokenMeta, revokeAccessToken,
  storeRefreshToken, getRefreshToken, revokeRefreshToken,
  findUserByUsername, getUserById, getClient,
};
