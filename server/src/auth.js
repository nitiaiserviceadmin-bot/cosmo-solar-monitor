'use strict';
const express = require('express');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const otp = require('otplib');
const { z } = require('zod');
const config = require('./config');
const { asSystem, asUser } = require('./db');
const S = require('./security');

const COOKIE = config.production ? '__Host-cosmo_sid' : 'cosmo_sid';
const MAX_FAILED = 10;
const LOCK_MINUTES = 15;
// Owners and installers can reach every site they manage, so MFA is mandatory for them.
const MFA_REQUIRED = new Set(['owner', 'installer']);

const cookieOpts = () => ({
  httpOnly: true,
  secure: config.production,
  sameSite: 'strict',
  path: '/',
  maxAge: config.sessionHours * 3600 * 1000,
});

const publicUser = (u) => ({
  id: u.id, email: u.email, name: u.name, role: u.role, orgId: u.org_id ?? u.orgId ?? null,
  mfaEnabled: u.mfa_enabled ?? u.mfaEnabled, lineLinked: Boolean(u.line_user_id ?? u.lineLinked),
});

async function createSession(client, user, mfaPassed, req) {
  const token = S.randomToken();
  await client.query(
    `insert into sessions (id_hash, user_id, mfa_passed, expires_at, ip, user_agent)
     values ($1, $2, $3, now() + make_interval(hours => $4), $5, $6)`,
    [S.sha256(token), user.id, mfaPassed, config.sessionHours, req.ip, String(req.get('user-agent') || '').slice(0, 300)],
  );
  return token;
}

/** Reads the session cookie and sets req.user / req.sess. Never rejects on its own. */
async function loadSession(req, _res, next) {
  const token = req.cookies?.[COOKIE];
  if (!token || token.length > 100) return next();
  try {
    const row = await asSystem(async (c) => {
      const r = await c.query(
        `select s.id_hash, s.mfa_passed, s.last_seen, u.*
           from sessions s join users u on u.id = s.user_id
          where s.id_hash = $1 and s.expires_at > now() and not u.disabled`,
        [S.sha256(token)],
      );
      const found = r.rows[0];
      if (found && Date.now() - new Date(found.last_seen).getTime() > 60_000) {
        await c.query('update sessions set last_seen = now() where id_hash = $1', [found.id_hash]);
      }
      return found;
    });
    if (row) {
      req.user = { id: row.id, orgId: row.org_id, role: row.role, email: row.email, name: row.name, mfaEnabled: row.mfa_enabled, lineLinked: Boolean(row.line_user_id) };
      req.sess = { idHash: row.id_hash, mfaPassed: row.mfa_passed };
    }
    next();
  } catch (e) { next(e); }
}

/** Rejects requests without a full (MFA-complete) session. */
function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'unauthenticated' });
  if (!req.sess.mfaPassed) return res.status(403).json({ error: 'mfa_required' });
  next();
}
const requireRole = (...roles) => (req, res, next) =>
  roles.includes(req.user?.role) ? next() : res.status(403).json({ error: 'forbidden' });

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: config.loginRateLimit, standardHeaders: 'draft-8', legacyHeaders: false });
const mfaLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false,
  keyGenerator: (req) => req.sess?.idHash || ipKeyGenerator(req.ip),
});

const router = express.Router();

const LoginBody = z.object({ email: z.string().trim().toLowerCase().max(254), password: z.string().max(200) });
router.post('/login', loginLimiter, async (req, res, next) => {
  const parsed = LoginBody.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid' });
  const { email, password } = parsed.data;
  try {
    const out = await asSystem(async (c) => {
      const { rows } = await c.query('select * from users where email = $1', [email]);
      const u = rows[0];
      if (!u || u.disabled) {
        await S.burnPasswordTime(password);
        await S.audit(c, { action: 'login_failed', target: email, ip: req.ip, detail: { reason: u ? 'disabled' : 'unknown' } });
        return { status: 401 };
      }
      if (u.locked_until && new Date(u.locked_until) > new Date()) {
        await S.audit(c, { user: { id: u.id, orgId: u.org_id }, action: 'login_locked', ip: req.ip });
        return { status: 423 };
      }
      if (!(await S.verifyPassword(u.password_hash, password))) {
        const failed = u.failed_logins + 1;
        await c.query(
          `update users set failed_logins = $2::int,
             locked_until = case when $3::boolean then now() + make_interval(mins => $4::int) else locked_until end
           where id = $1`,
          [u.id, failed >= MAX_FAILED ? 0 : failed, failed >= MAX_FAILED, LOCK_MINUTES],
        );
        await S.audit(c, { user: { id: u.id, orgId: u.org_id }, action: 'login_failed', ip: req.ip, detail: { failed } });
        return { status: failed >= MAX_FAILED ? 423 : 401 };
      }
      await c.query('update users set failed_logins = 0, locked_until = null where id = $1', [u.id]);
      const mfa = u.mfa_enabled ? 'required' : MFA_REQUIRED.has(u.role) ? 'setup' : 'none';
      const token = await createSession(c, u, mfa === 'none', req);
      await S.audit(c, { user: { id: u.id, orgId: u.org_id }, action: 'login', ip: req.ip, detail: { mfa } });
      return { status: 200, token, mfa, user: publicUser(u) };
    });
    if (out.status === 423) return res.status(423).json({ error: 'locked', minutes: LOCK_MINUTES });
    if (out.status !== 200) return res.status(401).json({ error: 'bad_credentials' });
    res.cookie(COOKIE, out.token, cookieOpts());
    res.json({ mfa: out.mfa, user: out.mfa === 'none' ? out.user : undefined });
  } catch (e) { next(e); }
});

// Partial session (password ok, MFA pending): only the MFA routes below accept it.
function requirePartial(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'unauthenticated' });
  next();
}

const Code = z.object({ code: z.string().regex(/^\d{6}$/) });
const checkCode = (secret, code) => otp.verifySync({ secret, token: code, epochTolerance: 30 }).valid;

router.post('/mfa/verify', requirePartial, mfaLimiter, async (req, res, next) => {
  const parsed = Code.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid' });
  try {
    const ok = await asSystem(async (c) => {
      const { rows } = await c.query('select totp_secret_enc, mfa_enabled from users where id = $1', [req.user.id]);
      const u = rows[0];
      const good = u?.mfa_enabled && checkCode(S.decrypt(u.totp_secret_enc), parsed.data.code);
      if (good) await c.query('update sessions set mfa_passed = true where id_hash = $1', [req.sess.idHash]);
      await S.audit(c, { user: req.user, action: good ? 'mfa_ok' : 'mfa_failed', ip: req.ip });
      return good;
    });
    if (!ok) return res.status(401).json({ error: 'bad_code' });
    res.json({ ok: true, user: publicUser(req.user) });
  } catch (e) { next(e); }
});

// Step 1 of MFA enrolment: make a new secret (kept unconfirmed until /mfa/enable).
router.post('/mfa/setup', requirePartial, mfaLimiter, async (req, res, next) => {
  try {
    // Someone who already has MFA must pass it before replacing it.
    if (req.user.mfaEnabled && !req.sess.mfaPassed) return res.status(403).json({ error: 'mfa_required' });
    const secret = otp.generateSecret();
    await asSystem((c) => c.query('update users set totp_secret_enc = $2, mfa_enabled = false where id = $1 and not mfa_enabled', [req.user.id, S.encrypt(secret)]));
    if (req.user.mfaEnabled) return res.status(409).json({ error: 'mfa_already_enabled' });
    res.json({ secret, uri: otp.generateURI({ secret, label: req.user.email, issuer: 'Cosmo Solar Monitor' }) });
  } catch (e) { next(e); }
});

router.post('/mfa/enable', requirePartial, mfaLimiter, async (req, res, next) => {
  const parsed = Code.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid' });
  try {
    const ok = await asSystem(async (c) => {
      const { rows } = await c.query('select totp_secret_enc, mfa_enabled from users where id = $1', [req.user.id]);
      const u = rows[0];
      if (!u?.totp_secret_enc || u.mfa_enabled) return false;
      if (!checkCode(S.decrypt(u.totp_secret_enc), parsed.data.code)) return false;
      await c.query('update users set mfa_enabled = true where id = $1', [req.user.id]);
      await c.query('update sessions set mfa_passed = true where id_hash = $1', [req.sess.idHash]);
      await S.audit(c, { user: req.user, action: 'mfa_enabled', ip: req.ip });
      return true;
    });
    if (!ok) return res.status(401).json({ error: 'bad_code' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

router.post('/logout', async (req, res, next) => {
  try {
    if (req.sess) await asSystem((c) => c.query('delete from sessions where id_hash = $1', [req.sess.idHash]));
    res.clearCookie(COOKIE, { path: '/' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

router.post('/logout-all', requireAuth, async (req, res, next) => {
  try {
    await asSystem(async (c) => {
      await c.query('delete from sessions where user_id = $1', [req.user.id]);
      await S.audit(c, { user: req.user, action: 'logout_all', ip: req.ip });
    });
    res.clearCookie(COOKIE, { path: '/' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

const PwBody = z.object({ current: z.string().max(200), next: z.string().max(200) });
router.post('/password', requireAuth, async (req, res, next) => {
  const parsed = PwBody.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid' });
  const problem = S.passwordProblem(parsed.data.next);
  if (problem) return res.status(400).json({ error: 'weak_password', message: problem });
  try {
    const ok = await asSystem(async (c) => {
      const { rows } = await c.query('select password_hash from users where id = $1', [req.user.id]);
      if (!(await S.verifyPassword(rows[0].password_hash, parsed.data.current))) return false;
      await c.query('update users set password_hash = $2 where id = $1', [req.user.id, await S.hashPassword(parsed.data.next)]);
      // Sign out every other device.
      await c.query('delete from sessions where user_id = $1 and id_hash <> $2', [req.user.id, req.sess.idHash]);
      await S.audit(c, { user: req.user, action: 'password_changed', ip: req.ip });
      return true;
    });
    if (!ok) return res.status(401).json({ error: 'bad_credentials' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

const AcceptBody = z.object({ token: z.string().min(20).max(100), name: z.string().trim().min(1).max(200), password: z.string().max(200) });
router.post('/accept-invite', loginLimiter, async (req, res, next) => {
  const parsed = AcceptBody.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid' });
  const problem = S.passwordProblem(parsed.data.password);
  if (problem) return res.status(400).json({ error: 'weak_password', message: problem });
  try {
    const hash = await S.hashPassword(parsed.data.password);
    const ok = await asSystem(async (c) => {
      const { rows } = await c.query(
        'update invites set used_at = now() where token_hash = $1 and used_at is null and expires_at > now() returning *',
        [S.sha256(parsed.data.token)],
      );
      const inv = rows[0];
      if (!inv) return false;
      const exists = await c.query('select 1 from users where email = $1', [inv.email]);
      if (exists.rowCount) return false;
      const u = await c.query(
        'insert into users (org_id, email, name, role, password_hash) values ($1,$2,$3,$4,$5) returning id, org_id',
        [inv.org_id, inv.email, parsed.data.name, inv.role, hash],
      );
      await S.audit(c, { user: { id: u.rows[0].id, orgId: inv.org_id }, action: 'invite_accepted', ip: req.ip, detail: { role: inv.role } });
      return true;
    });
    if (!ok) return res.status(400).json({ error: 'invite_invalid' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

router.get('/me', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'unauthenticated' });
  if (!req.sess.mfaPassed) return res.status(403).json({ error: 'mfa_required', mfa: req.user.mfaEnabled ? 'required' : 'setup' });
  res.json({ user: publicUser(req.user) });
});

module.exports = { router, loadSession, requireAuth, requireRole, COOKIE, publicUser, MFA_REQUIRED };
// asUser is re-exported for routes that need the request's RLS context.
module.exports.asUser = asUser;
