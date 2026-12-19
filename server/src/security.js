'use strict';
const crypto = require('node:crypto');
const argon2 = require('@node-rs/argon2');
const config = require('./config');

const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// TOTP secrets are stored encrypted with AES-256-GCM (key from MFA_ENC_KEY).
function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', config.mfaKey, iv);
  const body = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), body].map((b) => b.toString('base64url')).join('.');
}
function decrypt(blob) {
  const [iv, tag, body] = blob.split('.').map((s) => Buffer.from(s, 'base64url'));
  const d = crypto.createDecipheriv('aes-256-gcm', config.mfaKey, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(body), d.final()]).toString('utf8');
}

const MIN_PASSWORD = 12;
function passwordProblem(pw) {
  if (typeof pw !== 'string' || pw.length < MIN_PASSWORD) return `รหัสผ่านต้องยาวอย่างน้อย ${MIN_PASSWORD} ตัวอักษร`;
  if (pw.length > 200) return 'รหัสผ่านยาวเกินไป';
  return null;
}
const hashPassword = (pw) => argon2.hash(pw);
const verifyPassword = (hash, pw) => argon2.verify(hash, pw).catch(() => false);
// Used when the account does not exist, so a wrong email costs the same time as a wrong password.
let dummyHash;
async function burnPasswordTime(pw) {
  dummyHash ||= await argon2.hash(randomToken());
  await verifyPassword(dummyHash, pw);
}

async function audit(client, { user, orgId, action, target, ip, detail }) {
  await client.query(
    'insert into audit_log (user_id, org_id, action, target, ip, detail) values ($1,$2,$3,$4,$5,$6)',
    [user?.id || null, orgId ?? user?.orgId ?? null, action, target || null, ip || null, detail || {}],
  );
}

module.exports = {
  randomToken, sha256, safeEqual, encrypt, decrypt,
  passwordProblem, hashPassword, verifyPassword, burnPasswordTime, audit,
};
