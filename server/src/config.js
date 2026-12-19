'use strict';
// All configuration comes from environment variables. Nothing secret is ever
// committed to the repository; see ../.env.example for the full list.
const crypto = require('node:crypto');

const env = process.env;
const production = env.NODE_ENV === 'production';

function mfaKey() {
  if (env.MFA_ENC_KEY) {
    const k = Buffer.from(env.MFA_ENC_KEY, 'base64');
    if (k.length !== 32) throw new Error('MFA_ENC_KEY must be 32 bytes, base64 encoded');
    return k;
  }
  if (production) throw new Error('MFA_ENC_KEY is required in production');
  // Development and tests only: a throwaway key per process.
  return crypto.randomBytes(32);
}

module.exports = {
  production,
  port: Number(env.PORT || 8080),
  databaseUrl: env.DATABASE_URL || 'postgres://localhost/cosmo',
  databaseSsl: env.DATABASE_SSL === 'true',
  // The public https origin of the dashboard, used for CSRF origin checks and invite links.
  publicOrigin: (env.PUBLIC_ORIGIN || `http://localhost:${env.PORT || 8080}`).replace(/\/$/, ''),
  sessionHours: Number(env.SESSION_HOURS || 12),
  mfaKey: mfaKey(),
  lineToken: env.LINE_CHANNEL_ACCESS_TOKEN || '',
  lineSecret: env.LINE_CHANNEL_SECRET || '',
  trustProxy: env.TRUST_PROXY || (production ? '1' : 'loopback'),
  // Login attempts per IP per 15 minutes (accounts also lock after 10 wrong passwords).
  loginRateLimit: Number(env.LOGIN_RATE_LIMIT || 20),
  alertIntervalMs: Number(env.ALERT_INTERVAL_MS || 5 * 60 * 1000),
};
