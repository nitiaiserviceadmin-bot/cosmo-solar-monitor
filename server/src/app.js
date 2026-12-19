'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const config = require('./config');
const auth = require('./auth');
const api = require('./api');
const ingest = require('./ingest');
const line = require('./line');

const INDEX = path.join(__dirname, '..', '..', 'index.html');

/** sha256 hashes of the page's inline scripts, so the CSP can forbid every other script. */
function inlineScriptHashes(html) {
  const out = [];
  for (const m of html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)) {
    out.push(`'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
  }
  return [...new Set(out)];
}

function createApp() {
  const app = express();
  app.set('trust proxy', config.trustProxy);
  app.disable('x-powered-by');

  const html = fs.readFileSync(INDEX, 'utf8');
  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'none'"],
        'script-src': ["'self'", ...inlineScriptHashes(html)],
        'style-src': ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        'font-src': ['https://fonts.gstatic.com'],
        // Map tiles for the site map (only the tile coordinates are sent, never site data).
        'img-src': ["'self'", 'data:', 'blob:', 'https://tile.openstreetmap.org'],
        'connect-src': ["'self'"],
        'base-uri': ["'none'"],
        'form-action': ["'self'"],
        'frame-ancestors': ["'none'"],
        'object-src': ["'none'"],
        ...(config.production ? { 'upgrade-insecure-requests': [] } : {}),
      },
    },
    strictTransportSecurity: config.production ? { maxAge: 31536000, includeSubDomains: true } : false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'no-referrer' },
  }));
  app.use((req, res, next) => {
    // Geolocation only for our own page (the connect page's "use my location").
    res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(self), payment=()');
    next();
  });

  app.get('/healthz', (_req, res) => res.json({ ok: true }));

  // LINE webhook and gateway ingest authenticate with their own signatures/tokens
  // and are mounted before the JSON parser and the browser CSRF check.
  app.use('/line', line.router);
  app.use('/ingest', express.json({ limit: '512kb' }), ingest);

  app.use(cookieParser());
  app.use(express.json({ limit: '64kb' }));

  // CSRF: the session cookie is SameSite=Strict, and on top of that every state
  // changing browser request must be JSON and come from our own origin.
  app.use(['/api', '/auth'], (req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const origin = req.get('origin');
    const ok = origin ? origin === config.publicOrigin : !config.production;
    if (!ok || !req.is('application/json')) return res.status(403).json({ error: 'csrf' });
    next();
  });
  app.use(['/api', '/auth'], (_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  app.use(auth.loadSession);
  app.use('/auth', auth.router);
  app.use('/api', api);

  app.get(['/', '/index.html'], (_req, res) => res.type('html').send(html));
  app.use((_req, res) => res.status(404).json({ error: 'not_found' }));

  // Never leak stack traces or SQL errors to clients.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, _next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid_json' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'too_large' });
    if (err.code === '23505') return res.status(409).json({ error: 'exists' });
    if (err.code === '42501') return res.status(403).json({ error: 'forbidden' });
    if (err.code === '23503' || err.code === '22P02') return res.status(400).json({ error: 'invalid' });
    console.error(`[${req.method} ${req.path}]`, err);
    res.status(500).json({ error: 'server_error' });
  });
  return app;
}

module.exports = { createApp, inlineScriptHashes };
