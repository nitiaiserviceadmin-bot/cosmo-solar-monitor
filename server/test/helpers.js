'use strict';
// Tests run against a real PostgreSQL so row level security is exercised for real.
// TEST_DATABASE_URL must point at a throwaway database owned by the connecting user.
// TEST_DATABASE_URL is the owner (runs the schema); the API itself connects as
// cosmo_api, a login role that is only a member of cosmo_app, as in production.
const OWNER_URL = process.env.TEST_DATABASE_URL || 'postgres://cosmo_owner:devpass@localhost/cosmo_test';
const apiUrl = new URL(OWNER_URL);
apiUrl.username = 'cosmo_api';
apiUrl.password = 'test-api-pass';
process.env.DATABASE_URL = apiUrl.toString();
process.env.LOGIN_RATE_LIMIT = '10000';
process.env.LINE_CHANNEL_SECRET = 'test-line-secret';
const request = require('supertest');
const otp = require('otplib');
const { migrate } = require('../src/migrate');
const { Client } = require('pg');
const { pool, asSystem } = require('../src/db');
const S = require('../src/security');
const { createApp } = require('../src/app');

const PASSWORD = 'correct horse battery';
let app;

/** Runs SQL as the database owner (setup and checks the API role may not do). */
async function ownerQuery(sql, params) {
  const c = new Client({ connectionString: OWNER_URL });
  await c.connect();
  try { return await c.query(sql, params); } finally { await c.end(); }
}

async function reset() {
  await migrate(OWNER_URL);
  await ownerQuery(`do $$ begin
    if not exists (select 1 from pg_roles where rolname = 'cosmo_api') then
      create role cosmo_api login noinherit password 'test-api-pass' in role cosmo_app;
    end if; end $$`);
  await ownerQuery(`truncate orgs, users, sessions, invites, sites, site_assignments, devices, readings,
    alert_settings, alerts, line_link_codes, audit_log cascade`);
  app ||= createApp();
  return app;
}

async function mkUser({ email, role, orgId = null, mfa = false }) {
  const secret = mfa ? otp.generateSecret() : null;
  const hash = await S.hashPassword(PASSWORD);
  const r = await asSystem((c) => c.query(
    `insert into users (email, name, role, org_id, password_hash, totp_secret_enc, mfa_enabled)
     values ($1,$1,$2,$3,$4,$5,$6) returning id`,
    [email, role, orgId, hash, secret && S.encrypt(secret), mfa]));
  return { id: r.rows[0].id, email, role, orgId, secret };
}

async function mkOrg(name) {
  const r = await asSystem((c) => c.query('insert into orgs (name) values ($1) returning id', [name]));
  await asSystem((c) => c.query('insert into alert_settings (org_id) values ($1)', [r.rows[0].id]));
  return r.rows[0].id;
}

async function mkSite(orgId, name, kwp = 10) {
  const r = await asSystem((c) => c.query(
    `insert into sites (org_id, name, type, kwp, battery_kwh) values ($1,$2,'home',$3,10) returning id`, [orgId, name, kwp]));
  return r.rows[0].id;
}

/** Signs in (passing MFA when the user has it) and returns a cookie-keeping agent. */
async function login(user) {
  const agent = request.agent(app);
  const r = await agent.post('/auth/login').send({ email: user.email, password: PASSWORD });
  if (r.status !== 200) throw new Error(`login ${r.status} ${JSON.stringify(r.body)}`);
  if (r.body.mfa === 'required') {
    const v = await agent.post('/auth/mfa/verify').send({ code: otp.generateSync({ secret: user.secret }) });
    if (v.status !== 200) throw new Error(`mfa ${v.status}`);
  }
  return agent;
}

module.exports = { ownerQuery, reset, mkUser, mkOrg, mkSite, login, PASSWORD, pool, request, otp, getApp: () => app };
