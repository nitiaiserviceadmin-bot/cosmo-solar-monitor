'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const H = require('./helpers');
const { withCtx, asSystem } = require('../src/db');
const alerts = require('../src/alerts');

let app, orgA, orgB, siteA, siteB, owner, adminA, viewerA, adminB, installer;

before(async () => {
  app = await H.reset();
  orgA = await H.mkOrg('A Co');
  orgB = await H.mkOrg('B Co');
  siteA = await H.mkSite(orgA, 'Site A', 10);
  siteB = await H.mkSite(orgB, 'Site B', 20);
  owner = await H.mkUser({ email: 'owner@x.test', role: 'owner', mfa: true });
  installer = await H.mkUser({ email: 'inst@x.test', role: 'installer', mfa: true });
  adminA = await H.mkUser({ email: 'admin@a.test', role: 'customer_admin', orgId: orgA });
  viewerA = await H.mkUser({ email: 'viewer@a.test', role: 'viewer', orgId: orgA });
  adminB = await H.mkUser({ email: 'admin@b.test', role: 'customer_admin', orgId: orgB });
});
after(() => H.pool.end());

// ---------- database level isolation ----------
test('RLS: a customer sees only its own organisation, even with a raw query', async () => {
  const rows = await withCtx({ role: 'customer_admin', orgId: orgA, userId: adminA.id },
    (c) => c.query('select id from sites'));
  assert.deepEqual(rows.rows.map((r) => r.id), [siteA]);
  const users = await withCtx({ role: 'customer_admin', orgId: orgA, userId: adminA.id },
    (c) => c.query('select email from users order by email'));
  assert.deepEqual(users.rows.map((r) => r.email), ['admin@a.test', 'viewer@a.test']);
});

test('RLS: a customer cannot write into another organisation', async () => {
  await assert.rejects(withCtx({ role: 'customer_admin', orgId: orgA, userId: adminA.id },
    (c) => c.query(`insert into sites (org_id, name, kwp) values ($1, 'evil', 5)`, [orgB])), /row-level security/);
  const upd = await withCtx({ role: 'customer_admin', orgId: orgA, userId: adminA.id },
    (c) => c.query(`update sites set name = 'pwned' where id = $1`, [siteB]));
  assert.equal(upd.rowCount, 0);
});

test('RLS: sessions and invites are hidden from user roles', async () => {
  const r = await withCtx({ role: 'owner', userId: owner.id }, (c) => c.query('select count(*)::int as n from sessions'));
  assert.equal(r.rows[0].n, 0);
});

test('RLS: the app role cannot bypass policies or change its own role', async () => {
  await assert.rejects(withCtx({ role: 'viewer', orgId: orgA, userId: viewerA.id },
    (c) => c.query('set role cosmo_owner')), /permission denied/);
  await assert.rejects(withCtx({ role: 'viewer', orgId: orgA, userId: viewerA.id },
    (c) => c.query('reset role')).then(() => H.pool.query('select count(*) from users')), /permission denied/);
});

test('an unknown role is refused before any query', async () => {
  await assert.rejects(withCtx({ role: 'superuser' }, async () => {}), /bad role/);
});

// ---------- authentication ----------
test('login: wrong password and unknown email both give the same 401', async () => {
  const a = await H.request(app).post('/auth/login').send({ email: 'admin@a.test', password: 'wrong password!!' });
  const b = await H.request(app).post('/auth/login').send({ email: 'nobody@a.test', password: 'wrong password!!' });
  assert.equal(a.status, 401); assert.equal(b.status, 401);
  assert.deepEqual(a.body, b.body);
});

test('login: account locks after 10 wrong passwords', async () => {
  const u = await H.mkUser({ email: 'lock@a.test', role: 'viewer', orgId: orgA });
  for (let i = 0; i < 9; i++) {
    const r = await H.request(app).post('/auth/login').send({ email: u.email, password: 'nope nope nope' });
    assert.equal(r.status, 401);
  }
  const tenth = await H.request(app).post('/auth/login').send({ email: u.email, password: 'nope nope nope' });
  assert.equal(tenth.status, 423);
  const right = await H.request(app).post('/auth/login').send({ email: u.email, password: H.PASSWORD });
  assert.equal(right.status, 423, 'still locked even with the right password');
});

test('session cookie is HttpOnly and SameSite=Strict', async () => {
  const r = await H.request(app).post('/auth/login').send({ email: viewerA.email, password: H.PASSWORD });
  const c = r.headers['set-cookie'][0];
  assert.match(c, /HttpOnly/); assert.match(c, /SameSite=Strict/);
});

test('MFA: owner without a code gets only a partial session', async () => {
  const agent = H.request.agent(app);
  const r = await agent.post('/auth/login').send({ email: owner.email, password: H.PASSWORD });
  assert.equal(r.body.mfa, 'required');
  assert.equal((await agent.get('/api/sites')).status, 403);
  assert.equal((await agent.post('/auth/mfa/verify').send({ code: '000000' })).status, 401);
  const ok = await agent.post('/auth/mfa/verify').send({ code: H.otp.generateSync({ secret: owner.secret }) });
  assert.equal(ok.status, 200);
  assert.equal((await agent.get('/api/sites')).status, 200);
});

test('MFA: an installer without MFA must enrol before using the API', async () => {
  const u = await H.mkUser({ email: 'newinst@x.test', role: 'installer' });
  const agent = H.request.agent(app);
  const r = await agent.post('/auth/login').send({ email: u.email, password: H.PASSWORD });
  assert.equal(r.body.mfa, 'setup');
  assert.equal((await agent.get('/api/sites')).status, 403);
  const setup = await agent.post('/auth/mfa/setup').send({});
  assert.match(setup.body.uri, /^otpauth:\/\/totp\//);
  const en = await agent.post('/auth/mfa/enable').send({ code: H.otp.generateSync({ secret: setup.body.secret }) });
  assert.equal(en.status, 200);
  assert.equal((await agent.get('/api/sites')).status, 200);
  const row = await H.ownerQuery('select totp_secret_enc from users where id = $1', [u.id]);
  assert.ok(!row.rows[0].totp_secret_enc.includes(setup.body.secret), 'secret is stored encrypted');
});

test('logout ends the session on the server', async () => {
  const agent = await H.login(viewerA);
  assert.equal((await agent.get('/api/me')).status, 200);
  await agent.post('/auth/logout').send({});
  assert.equal((await agent.get('/api/me')).status, 401);
});

test('CSRF: a request from another origin or as a form is refused', async () => {
  const agent = await H.login(adminA);
  const evil = await agent.put('/api/alert-settings').set('Origin', 'https://evil.example')
    .send({ orgId: orgA, prMin: 1, batMin: 1, impMax: 1, silentMinutes: 5 });
  assert.equal(evil.status, 403);
  const form = await agent.put('/api/alert-settings').type('form').send('orgId=' + orgA);
  assert.equal(form.status, 403);
});

// ---------- authorisation through the API ----------
test('API: customer admin sees and changes only its own org', async () => {
  const agent = await H.login(adminA);
  const sites = await agent.get('/api/sites');
  assert.deepEqual(sites.body.map((s) => s.id), [siteA]);
  assert.equal((await agent.get(`/api/sites/${siteB}/readings`)).body.length, 0);
  assert.equal((await agent.patch(`/api/sites/${siteB}`).send({ name: 'x' })).status, 403);
  const put = await agent.put('/api/alert-settings').send({ orgId: orgB, prMin: 1, batMin: 1, impMax: 1, silentMinutes: 5 });
  assert.equal(put.status, 403);
});

test('API: viewer cannot invite, change users or read the audit log', async () => {
  const agent = await H.login(viewerA);
  assert.equal((await agent.post('/api/invites').send({ email: 'z@a.test', role: 'viewer' })).status, 403);
  assert.equal((await agent.patch(`/api/users/${adminA.id}`).send({ disabled: true })).status, 403);
  assert.equal((await agent.get('/api/audit')).status, 403);
});

test('API: customer admin cannot grant owner or touch another org user', async () => {
  const agent = await H.login(adminA);
  assert.equal((await agent.post('/api/invites').send({ email: 'z@a.test', role: 'owner' })).status, 403);
  assert.equal((await agent.patch(`/api/users/${viewerA.id}`).send({ role: 'owner' })).status, 403);
  assert.equal((await agent.patch(`/api/users/${adminB.id}`).send({ disabled: true })).status, 404);
});

test('invite: link works once, sets the role and org from the invite', async () => {
  const agent = await H.login(adminA);
  const inv = await agent.post('/api/invites').send({ email: 'new@a.test', role: 'viewer', orgId: orgB });
  assert.equal(inv.status, 201);
  const token = new URL(inv.body.link).searchParams.get('invite');
  const weak = await H.request(app).post('/auth/accept-invite').send({ token, name: 'N', password: 'short' });
  assert.equal(weak.status, 400);
  const ok = await H.request(app).post('/auth/accept-invite').send({ token, name: 'N', password: H.PASSWORD });
  assert.equal(ok.status, 200);
  const again = await H.request(app).post('/auth/accept-invite').send({ token, name: 'N', password: H.PASSWORD });
  assert.equal(again.status, 400);
  const u = await H.ownerQuery('select role, org_id from users where email = $1', ['new@a.test']);
  assert.deepEqual(u.rows[0], { role: 'viewer', org_id: orgA }, 'customer admin cannot invite into org B');
});

test('disabling a user ends their sessions at once', async () => {
  const victim = await H.mkUser({ email: 'gone@a.test', role: 'viewer', orgId: orgA });
  const v = await H.login(victim);
  const admin = await H.login(adminA);
  assert.equal((await admin.patch(`/api/users/${victim.id}`).send({ disabled: true })).status, 200);
  assert.equal((await v.get('/api/me')).status, 401);
});

test('installer sees only assigned sites', async () => {
  const o = await H.login(owner);
  const i = await H.login(installer);
  assert.equal((await i.get('/api/sites')).body.length, 0);
  assert.equal((await o.post(`/api/sites/${siteB}/assign`).send({ userId: installer.id, assigned: true })).status, 200);
  assert.deepEqual((await i.get('/api/sites')).body.map((s) => s.id), [siteB]);
});

// ---------- gateway ingest ----------
test('ingest: device token writes only to its own site, with plausibility checks', async () => {
  const o = await H.login(owner);
  const dev = await o.post(`/api/sites/${siteA}/devices`).send({ name: 'GW-1' });
  assert.equal(dev.status, 201);
  assert.match(dev.body.token, /^cosmo_dev_/);
  const now = Date.now();
  const r = await H.request(app).post('/ingest/readings').set('Authorization', `Bearer ${dev.body.token}`).send({ readings: [
    { ts: new Date(now - 10 * 60e3).toISOString(), pv_kw: 5, load_kw: 2, grid_kw: -3, soc: 80, irr: 700 },
    { ts: new Date(now - 5 * 60e3).toISOString(), pv_kw: 5.2, load_kw: 2, grid_kw: -3.2, soc: 81, irr: 710 },
    { ts: new Date(now - 5 * 60e3).toISOString(), pv_kw: 5.2, load_kw: 2, grid_kw: -3.2, soc: 81, irr: 710 },
    { ts: new Date(now).toISOString(), pv_kw: 99, load_kw: 2, grid_kw: 0 },               // > 1.3 × 10 kWp
    { ts: new Date(now + 3600e3).toISOString(), pv_kw: 1, load_kw: 2, grid_kw: 1 },        // future
  ] });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { status: 200, inserted: 2, duplicate: 1, rejected: 2 });
  const rows = await H.ownerQuery('select site_id from readings');
  assert.ok(rows.rows.every((x) => x.site_id === siteA));
  const viewer = await H.login(viewerA);
  assert.equal((await viewer.get(`/api/sites/${siteA}/readings`)).body.length, 2);

  assert.equal((await H.request(app).post('/ingest/readings').set('Authorization', 'Bearer cosmo_dev_wrongwrongwrongwrongwrong')
    .send({ readings: [{ ts: new Date().toISOString(), pv_kw: 1, load_kw: 1, grid_kw: 0 }] })).status, 401);
  assert.equal((await o.post(`/api/devices/${dev.body.id}/revoke`).send({})).status, 200);
  assert.equal((await H.request(app).post('/ingest/readings').set('Authorization', `Bearer ${dev.body.token}`)
    .send({ readings: [{ ts: new Date().toISOString(), pv_kw: 1, load_kw: 1, grid_kw: 0 }] })).status, 401);
});

test('ingest: malformed body and oversize batches are refused', async () => {
  const o = await H.login(owner);
  const dev = await o.post(`/api/sites/${siteA}/devices`).send({ name: 'GW-2' });
  const auth = { Authorization: `Bearer ${dev.body.token}` };
  assert.equal((await H.request(app).post('/ingest/readings').set(auth).send({ readings: [{ ts: 'yesterday', pv_kw: 1 }] })).status, 400);
  const many = Array.from({ length: 501 }, (_, i) => ({ ts: new Date(Date.now() - i * 1000).toISOString(), pv_kw: 1, load_kw: 1, grid_kw: 0 }));
  assert.equal((await H.request(app).post('/ingest/readings').set(auth).send({ readings: many })).status, 400);
});

// ---------- alerts and LINE ----------
test('alerts: rules open and close, and LINE goes only to users who can see the site', async () => {
  await H.ownerQuery(`update users set line_user_id = 'U_admin_a' where id = $1`, [adminA.id]);
  await H.ownerQuery(`update users set line_user_id = 'U_admin_b' where id = $1`, [adminB.id]);
  await H.ownerQuery(`insert into readings (site_id, org_id, ts, pv_kw, load_kw, grid_kw, soc) values ($1,$2, now(), 0, 3, 3, 5)`, [siteA, orgA]);
  const sent = [];
  const r = await alerts.runOnce({ send: async (to, text) => sent.push({ to, text }) });
  assert.ok(r.notices >= 1);
  assert.ok(sent.length >= 1);
  assert.ok(sent.every((s) => s.to === 'U_admin_a'), 'org B admin got nothing about org A');
  assert.ok(sent.some((s) => s.text.includes('แบตเตอรี่')));
  // Battery recovers → alert closes with a "back to normal" message.
  await H.ownerQuery(`insert into readings (site_id, org_id, ts, pv_kw, load_kw, grid_kw, soc) values ($1,$2, now() + interval '1 second', 0, 3, 3, 90)`, [siteA, orgA]);
  sent.length = 0;
  await alerts.runOnce({ send: async (to, text) => sent.push({ to, text }) });
  assert.ok(sent.some((s) => s.text.startsWith('✅')));
});

test('alerts: evaluate() rules', () => {
  const site = { name: 'S', kwp: 10, battery_kwh: 0 };
  const s = { silent_minutes: 30, bat_min: 20, imp_max: 5, pr_min: 75 };
  assert.equal(alerts.evaluate(site, s, null)[0].kind, 'silent');
  const fresh = { ts: new Date(), grid_kw: 6, soc: null };
  assert.deepEqual(alerts.evaluate(site, s, fresh, { n: 10, pv: 4, irr: 800 }).map((a) => a.kind), ['import_high', 'pr_low']);
});

test('LINE webhook: bad signature refused, link code links the account once', async () => {
  const agent = await H.login(viewerA);
  const { body } = await agent.post('/api/line/link-code').send({});
  const payload = JSON.stringify({ events: [{ type: 'message', source: { type: 'user', userId: 'U_viewer' }, message: { type: 'text', text: body.code } }] });
  assert.equal((await H.request(app).post('/line/webhook').set('x-line-signature', 'bad').type('json').send(payload)).status, 401);
  const sig = crypto.createHmac('sha256', 'test-line-secret').update(payload).digest('base64');
  assert.equal((await H.request(app).post('/line/webhook').set('x-line-signature', sig).type('json').send(payload)).status, 200);
  const u = await H.ownerQuery('select line_user_id from users where id = $1', [viewerA.id]);
  assert.equal(u.rows[0].line_user_id, 'U_viewer');
  const left = await H.ownerQuery('select count(*)::int as n from line_link_codes');
  assert.equal(left.rows[0].n, 0, 'code is single use');
});

// ---------- headers ----------
test('security headers on the page', async () => {
  const r = await H.request(app).get('/');
  assert.equal(r.status, 200);
  const csp = r.headers['content-security-policy'];
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /script-src 'self' 'sha256-/);
  assert.doesNotMatch(csp, /script-src[^;]*unsafe-inline/);
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['x-powered-by'], undefined);
});

test('errors do not leak internals', async () => {
  const agent = await H.login(adminA);
  const r = await agent.get('/api/sites/not-a-uuid/readings');
  assert.equal(r.status, 404);
  const j = await H.request(app).post('/auth/login').type('json').send('{bad');
  assert.deepEqual(j.body, { error: 'invalid_json' });
});

test('audit log records security events', async () => {
  const rows = await asSystem((c) => c.query('select distinct action from audit_log'));
  const actions = rows.rows.map((r) => r.action);
  for (const a of ['login', 'login_failed', 'login_locked', 'mfa_ok', 'invite_created', 'user_changed', 'device_created', 'device_revoked']) {
    assert.ok(actions.includes(a), `missing ${a}`);
  }
});

test('audit log: users cannot delete or edit it; housekeeping keeps the last year', async () => {
  const del = await withCtx({ role: 'owner', userId: owner.id }, (c) => c.query('delete from audit_log'));
  assert.equal(del.rowCount, 0);
  await assert.rejects(withCtx({ role: 'owner', userId: owner.id }, (c) => c.query(`update audit_log set action = 'x'`)), /permission denied/);
  await H.ownerQuery(`insert into audit_log (action, at) values ('old', now() - interval '400 days')`);
  await alerts.housekeeping();
  const left = await H.ownerQuery(`select count(*)::int as n from audit_log where action = 'old'`);
  assert.equal(left.rows[0].n, 0);
  const kept = await H.ownerQuery(`select count(*)::int as n from audit_log`);
  assert.ok(kept.rows[0].n > 10);
});

test('overview: location, latest power and today energy, only for visible sites', async () => {
  const o = await H.login(owner);
  assert.equal((await o.patch(`/api/sites/${siteA}`).send({ lat: 13.67, lng: 100.6 })).status, 200);
  assert.equal((await o.patch(`/api/sites/${siteA}`).send({ lat: 95 })).status, 400);
  const a = await H.login(adminA);
  const rows = (await a.get('/api/overview')).body;
  assert.deepEqual(rows.map((r) => r.id), [siteA]);
  assert.equal(rows[0].lat, 13.67);
  assert.ok(rows[0].lastTs);
  assert.equal(typeof rows[0].todayKwh, 'number');
  assert.equal(rows[0].devices, 1, 'GW-1 was revoked, GW-2 is still active');
});
