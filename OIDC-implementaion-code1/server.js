'use strict';
const express = require('express');

const app = express();
app.use(express.urlencoded({ extended: false }));  // for form POSTs
app.use(express.json());

// Mount all OIDC routes
app.use(require('./routes/discovery'));
app.use(require('./routes/jwks'));
app.use(require('./routes/authorize'));
app.use(require('./routes/token'));
app.use(require('./routes/userinfo'));

app.get('/health', (_req, res) => res.json({ status: 'ok', service: 'oidc-auth-service' }));

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`\n🔐 OIDC Auth Service running at http://localhost:${PORT}`);
  console.log(`   Discovery: http://localhost:${PORT}/.well-known/openid-configuration\n`);
});

module.exports = app;
