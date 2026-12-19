'use strict';
const express = require('express');
const { z } = require('zod');
const config = require('./config');
const { asUser, asSystem } = require('./db');
const S = require('./security');
const { requireAuth, requireRole, publicUser } = require('./auth');

// Every route here needs a full session; RLS (db/schema.sql) limits the rows each
// role can see, and the role checks below limit what each role can change.
const router = express.Router();
router.use(requireAuth);

const uuid = z.uuid();
const bad = (res, err) => res.status(400).json({ error: 'invalid', issues: err?.issues?.map((i) => i.path.join('.')) });
const wrap = (fn) => (req, res, next) => fn(req, res).catch(next);
const id = (req, res) => {
  const r = uuid.safeParse(req.params.id);
  if (!r.success) { res.status(404).json({ error: 'not_found' }); return null; }
  return r.data;
};

const MANAGE_USERS = ['owner', 'customer_admin'];
const MANAGE_SITES = ['owner', 'installer'];
// Which roles each role may grant.
const GRANTABLE = { owner: ['owner', 'installer', 'customer_admin', 'viewer'], customer_admin: ['customer_admin', 'viewer'] };

router.get('/me', (req, res) => res.json({ user: publicUser(req.user) }));

// ---------- organisations ----------
router.get('/orgs', wrap(async (req, res) => {
  const rows = await asUser(req.user, (c) => c.query('select id, name, created_at from orgs order by name'));
  res.json(rows.rows);
}));

const OrgBody = z.object({ name: z.string().trim().min(1).max(200) });
router.post('/orgs', requireRole('owner'), wrap(async (req, res) => {
  const p = OrgBody.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  const org = await asUser(req.user, async (c) => {
    const r = await c.query('insert into orgs (name) values ($1) returning id, name, created_at', [p.data.name]);
    await c.query('insert into alert_settings (org_id) values ($1)', [r.rows[0].id]);
    await S.audit(c, { user: req.user, orgId: r.rows[0].id, action: 'org_created', target: r.rows[0].id, ip: req.ip });
    return r.rows[0];
  });
  res.status(201).json(org);
}));

// ---------- users and invites ----------
router.get('/users', requireRole(...MANAGE_USERS), wrap(async (req, res) => {
  const r = await asUser(req.user, (c) => c.query(
    `select id, org_id, email, name, role, mfa_enabled, disabled, line_user_id is not null as line_linked, created_at
       from users order by created_at`));
  res.json(r.rows);
}));

const InviteBody = z.object({
  email: z.email().trim().toLowerCase().max(254),
  role: z.enum(['owner', 'installer', 'customer_admin', 'viewer']),
  orgId: uuid.optional(),
});
router.post('/invites', requireRole(...MANAGE_USERS), wrap(async (req, res) => {
  const p = InviteBody.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  const { email, role } = p.data;
  if (!GRANTABLE[req.user.role].includes(role)) return res.status(403).json({ error: 'forbidden' });
  // Customer admins can only invite into their own organisation.
  const orgId = req.user.role === 'customer_admin' ? req.user.orgId : p.data.orgId || null;
  if (['customer_admin', 'viewer'].includes(role) && !orgId) return bad(res);
  if (orgId) {
    const seen = await asUser(req.user, (c) => c.query('select 1 from orgs where id = $1', [orgId]));
    if (!seen.rowCount) return res.status(404).json({ error: 'not_found' });
  }
  const token = S.randomToken();
  await asSystem(async (c) => {
    await c.query(
      `insert into invites (token_hash, org_id, email, role, created_by, expires_at)
       values ($1,$2,$3,$4,$5, now() + interval '72 hours')`,
      [S.sha256(token), ['owner', 'installer'].includes(role) ? null : orgId, email, role, req.user.id],
    );
    await S.audit(c, { user: req.user, orgId, action: 'invite_created', target: email, ip: req.ip, detail: { role } });
  });
  // The link is shown once to the person who made it; only its hash is stored.
  res.status(201).json({ link: `${config.publicOrigin}/?invite=${token}`, expiresInHours: 72 });
}));

const UserPatch = z.object({
  disabled: z.boolean().optional(),
  role: z.enum(['owner', 'installer', 'customer_admin', 'viewer']).optional(),
}).refine((v) => v.disabled !== undefined || v.role !== undefined);
router.patch('/users/:id', requireRole(...MANAGE_USERS), wrap(async (req, res) => {
  const uid = id(req, res); if (!uid) return;
  const p = UserPatch.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  if (uid === req.user.id) return res.status(400).json({ error: 'cannot_change_self' });
  if (p.data.role && !GRANTABLE[req.user.role].includes(p.data.role)) return res.status(403).json({ error: 'forbidden' });
  const out = await asUser(req.user, async (c) => {
    const cur = await c.query('select id, role, org_id from users where id = $1', [uid]);
    const u = cur.rows[0];
    if (!u) return 404;
    if (!GRANTABLE[req.user.role].includes(u.role)) return 403;
    if (p.data.role && ['customer_admin', 'viewer'].includes(p.data.role) && !u.org_id) return 400;
    await c.query(
      'update users set disabled = coalesce($2, disabled), role = coalesce($3, role) where id = $1',
      [uid, p.data.disabled ?? null, p.data.role ?? null],
    );
    await S.audit(c, { user: req.user, orgId: u.org_id, action: 'user_changed', target: uid, ip: req.ip, detail: p.data });
    return 200;
  });
  if (out !== 200) return res.status(out).json({ error: out === 404 ? 'not_found' : out === 403 ? 'forbidden' : 'invalid' });
  // A disabled user or a changed role takes effect now: end their sessions.
  await asSystem((c) => c.query('delete from sessions where user_id = $1', [uid]));
  res.json({ ok: true });
}));

// ---------- sites ----------
const SiteBody = z.object({
  orgId: uuid,
  name: z.string().trim().min(1).max(200),
  type: z.enum(['home', 'shop', 'factory']),
  kwp: z.number().positive().max(100000),
  batteryKwh: z.number().min(0).max(100000).default(0),
  rate: z.number().min(0).max(100).default(4.4),
  exportRate: z.number().min(0).max(100).default(0),
  commissioned: z.iso.date().optional(),
  lat: z.number().min(-90).max(90).nullable().optional(),
  lng: z.number().min(-180).max(180).nullable().optional(),
});
const siteCols = `id, org_id as "orgId", name, type, kwp::float as kwp, battery_kwh::float as "batteryKwh",
  rate::float as rate, export_rate::float as "exportRate", to_char(commissioned, 'YYYY-MM-DD') as commissioned, lat, lng`;

router.get('/sites', wrap(async (req, res) => {
  const r = await asUser(req.user, (c) => c.query(`select ${siteCols} from sites order by name`));
  res.json(r.rows);
}));

router.post('/sites', requireRole('owner'), wrap(async (req, res) => {
  const p = SiteBody.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  const d = p.data;
  const site = await asUser(req.user, async (c) => {
    const r = await c.query(
      `insert into sites (org_id, name, type, kwp, battery_kwh, rate, export_rate, commissioned, lat, lng)
       values ($1,$2,$3,$4,$5,$6,$7, coalesce($8::date, current_date), $9, $10) returning ${siteCols}`,
      [d.orgId, d.name, d.type, d.kwp, d.batteryKwh, d.rate, d.exportRate, d.commissioned ?? null, d.lat ?? null, d.lng ?? null],
    );
    await S.audit(c, { user: req.user, orgId: d.orgId, action: 'site_created', target: r.rows[0].id, ip: req.ip });
    return r.rows[0];
  });
  res.status(201).json(site);
}));

const SitePatch = SiteBody.omit({ orgId: true }).partial();
router.patch('/sites/:id', requireRole(...MANAGE_SITES), wrap(async (req, res) => {
  const sid = id(req, res); if (!sid) return;
  const p = SitePatch.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  const d = p.data;
  const row = await asUser(req.user, async (c) => {
    const r = await c.query(
      `update sites set name = coalesce($2, name), type = coalesce($3, type), kwp = coalesce($4, kwp),
         battery_kwh = coalesce($5, battery_kwh), rate = coalesce($6, rate), export_rate = coalesce($7, export_rate),
         commissioned = coalesce($8::date, commissioned),
         lat = case when $9::boolean then $10 else lat end, lng = case when $9::boolean then $11 else lng end
       where id = $1 returning ${siteCols}`,
      [sid, d.name ?? null, d.type ?? null, d.kwp ?? null, d.batteryKwh ?? null, d.rate ?? null, d.exportRate ?? null, d.commissioned ?? null,
        d.lat !== undefined || d.lng !== undefined, d.lat ?? null, d.lng ?? null],
    );
    if (r.rowCount) await S.audit(c, { user: req.user, orgId: r.rows[0].orgId, action: 'site_changed', target: sid, ip: req.ip, detail: d });
    return r.rows[0];
  });
  if (!row) return res.status(404).json({ error: 'not_found' });
  res.json(row);
}));

router.delete('/sites/:id', requireRole('owner'), wrap(async (req, res) => {
  const sid = id(req, res); if (!sid) return;
  const n = await asUser(req.user, async (c) => {
    const r = await c.query('delete from sites where id = $1 returning org_id', [sid]);
    if (r.rowCount) await S.audit(c, { user: req.user, orgId: r.rows[0].org_id, action: 'site_deleted', target: sid, ip: req.ip });
    return r.rowCount;
  });
  if (!n) return res.status(404).json({ error: 'not_found' });
  res.json({ ok: true });
}));

const AssignBody = z.object({ userId: uuid, assigned: z.boolean() });
router.post('/sites/:id/assign', requireRole(...MANAGE_USERS), wrap(async (req, res) => {
  const sid = id(req, res); if (!sid) return;
  const p = AssignBody.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  const out = await asUser(req.user, async (c) => {
    const site = await c.query('select org_id from sites where id = $1', [sid]);
    const user = await c.query('select role, org_id from users where id = $1', [p.data.userId]);
    if (!site.rowCount || !user.rowCount) return 404;
    // Customer admins may only give their own org's people access to their own org's sites.
    if (req.user.role === 'customer_admin' && user.rows[0].org_id !== req.user.orgId) return 403;
    if (user.rows[0].role !== 'installer' && user.rows[0].org_id !== site.rows[0].org_id) return 400;
    if (p.data.assigned) {
      await c.query('insert into site_assignments (user_id, site_id) values ($1,$2) on conflict do nothing', [p.data.userId, sid]);
    } else {
      await c.query('delete from site_assignments where user_id = $1 and site_id = $2', [p.data.userId, sid]);
    }
    await S.audit(c, { user: req.user, orgId: site.rows[0].org_id, action: p.data.assigned ? 'site_assigned' : 'site_unassigned', target: sid, ip: req.ip, detail: { userId: p.data.userId } });
    return 200;
  });
  if (out !== 200) return res.status(out).json({ error: out === 404 ? 'not_found' : out === 403 ? 'forbidden' : 'invalid' });
  res.json({ ok: true });
}));

// One row per visible site for the map and the connect page: latest power, today's
// energy (Asia/Bangkok day), open alerts and gateway contact.
router.get('/overview', wrap(async (req, res) => {
  const r = await asUser(req.user, (c) => c.query(
    `select s.id, s.name, s.type, s.kwp::float as kwp, s.lat, s.lng,
            last.ts as "lastTs", last.pv_kw as "pvKw", last.load_kw as "loadKw", last.grid_kw as "gridKw", last.soc,
            coalesce(today.kwh, 0)::float as "todayKwh",
            coalesce(al.n, 0)::int as "openAlerts", al.worst,
            coalesce(dv.n, 0)::int as devices, dv.seen as "gatewaySeen"
       from sites s
       left join lateral (select ts, pv_kw, load_kw, grid_kw, soc from readings r
                           where r.site_id = s.id order by ts desc limit 1) last on true
       left join lateral (
         select sum(pv_kw * least(extract(epoch from (nx - ts)) / 3600, 0.25)) as kwh from (
           select ts, pv_kw, lead(ts) over (order by ts) as nx from readings r
            where r.site_id = s.id and ts >= date_trunc('day', now() at time zone 'Asia/Bangkok') at time zone 'Asia/Bangkok') x
          where nx is not null) today on true
       left join lateral (select count(*) as n,
                                 case when bool_or(level = 'bad') then 'bad' when count(*) > 0 then 'warn' end as worst
                            from alerts a where a.site_id = s.id and a.closed_at is null) al on true
       left join lateral (select count(*) as n, max(last_seen) as seen from devices d
                           where d.site_id = s.id and d.revoked_at is null) dv on true
      order by s.name`));
  res.json(r.rows);
}));

// ---------- devices (gateways) ----------
router.get('/sites/:id/devices', requireRole(...MANAGE_SITES, 'customer_admin'), wrap(async (req, res) => {
  const sid = id(req, res); if (!sid) return;
  const r = await asUser(req.user, (c) => c.query(
    `select id, name, created_at, revoked_at, last_seen, last_ip from devices where site_id = $1 order by created_at`, [sid]));
  res.json(r.rows);
}));

const DeviceBody = z.object({ name: z.string().trim().min(1).max(100) });
router.post('/sites/:id/devices', requireRole(...MANAGE_SITES), wrap(async (req, res) => {
  const sid = id(req, res); if (!sid) return;
  const p = DeviceBody.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  const token = `cosmo_dev_${S.randomToken()}`;
  const dev = await asUser(req.user, async (c) => {
    const site = await c.query('select org_id from sites where id = $1', [sid]);
    if (!site.rowCount) return null;
    const r = await c.query(
      'insert into devices (site_id, org_id, name, token_hash) values ($1,$2,$3,$4) returning id, name, created_at',
      [sid, site.rows[0].org_id, p.data.name, S.sha256(token)],
    );
    await S.audit(c, { user: req.user, orgId: site.rows[0].org_id, action: 'device_created', target: r.rows[0].id, ip: req.ip });
    return r.rows[0];
  });
  if (!dev) return res.status(404).json({ error: 'not_found' });
  // Shown once. Only the hash is kept, so a lost token means making a new device.
  res.status(201).json({ ...dev, token });
}));

router.post('/devices/:id/revoke', requireRole(...MANAGE_SITES, 'customer_admin'), wrap(async (req, res) => {
  const did = id(req, res); if (!did) return;
  const n = await asUser(req.user, async (c) => {
    const r = await c.query('update devices set revoked_at = coalesce(revoked_at, now()) where id = $1 returning org_id', [did]);
    if (r.rowCount) await S.audit(c, { user: req.user, orgId: r.rows[0].org_id, action: 'device_revoked', target: did, ip: req.ip });
    return r.rowCount;
  });
  if (!n) return res.status(404).json({ error: 'not_found' });
  res.json({ ok: true });
}));

// ---------- readings ----------
const MAX_RANGE_MS = 31 * 24 * 3600 * 1000;
router.get('/sites/:id/readings', wrap(async (req, res) => {
  const sid = id(req, res); if (!sid) return;
  const to = req.query.to ? new Date(String(req.query.to)) : new Date();
  const from = req.query.from ? new Date(String(req.query.from)) : new Date(to.getTime() - 24 * 3600 * 1000);
  if (Number.isNaN(+from) || Number.isNaN(+to) || to < from || to - from > MAX_RANGE_MS) return bad(res);
  const r = await asUser(req.user, (c) => c.query(
    `select ts, pv_kw, load_kw, grid_kw, soc, irr from readings
      where site_id = $1 and ts >= $2 and ts <= $3 order by ts limit 20000`, [sid, from, to]));
  res.json(r.rows);
}));

// Daily energy (kWh) for the energy page; integrates each reading over the gap to the next one (max 15 min).
router.get('/sites/:id/daily', wrap(async (req, res) => {
  const sid = id(req, res); if (!sid) return;
  const days = Math.min(Math.max(Number(req.query.days) || 30, 1), 400);
  const r = await asUser(req.user, (c) => c.query(
    `with x as (
       select ts, pv_kw, load_kw, grid_kw,
              least(extract(epoch from (lead(ts) over (order by ts) - ts)) / 3600, 0.25) as h
         from readings where site_id = $1 and ts >= now() - make_interval(days => $2))
     select to_char(date_trunc('day', ts at time zone 'Asia/Bangkok'), 'YYYY-MM-DD') as day,
            round(sum(pv_kw * coalesce(h, 0))::numeric, 2)::float as pv,
            round(sum(load_kw * coalesce(h, 0))::numeric, 2)::float as load,
            round(sum(greatest(grid_kw, 0) * coalesce(h, 0))::numeric, 2)::float as import,
            round(sum(greatest(-grid_kw, 0) * coalesce(h, 0))::numeric, 2)::float as export
       from x group by 1 order by 1`, [sid, days]));
  res.json(r.rows);
}));

// ---------- alerts ----------
router.get('/alerts', wrap(async (req, res) => {
  const open = req.query.open === '1';
  const r = await asUser(req.user, (c) => c.query(
    `select a.id, a.site_id as "siteId", s.name as "siteName", a.kind, a.level, a.message, a.opened_at, a.closed_at
       from alerts a join sites s on s.id = a.site_id
      ${open ? 'where a.closed_at is null' : ''}
      order by a.opened_at desc limit 200`));
  res.json(r.rows);
}));

const settingsCols = 'org_id as "orgId", pr_min as "prMin", bat_min as "batMin", imp_max as "impMax", silent_minutes as "silentMinutes"';
router.get('/alert-settings', wrap(async (req, res) => {
  const r = await asUser(req.user, (c) => c.query(`select ${settingsCols} from alert_settings`));
  res.json(r.rows);
}));

const SettingsBody = z.object({
  orgId: uuid,
  prMin: z.number().min(0).max(100),
  batMin: z.number().min(0).max(100),
  impMax: z.number().min(0).max(100000),
  silentMinutes: z.number().int().min(5).max(1440),
});
router.put('/alert-settings', requireRole('owner', 'customer_admin'), wrap(async (req, res) => {
  const p = SettingsBody.safeParse(req.body);
  if (!p.success) return bad(res, p.error);
  const d = p.data;
  if (req.user.role === 'customer_admin' && d.orgId !== req.user.orgId) return res.status(403).json({ error: 'forbidden' });
  const row = await asUser(req.user, async (c) => {
    const r = await c.query(
      `insert into alert_settings (org_id, pr_min, bat_min, imp_max, silent_minutes) values ($1,$2,$3,$4,$5)
       on conflict (org_id) do update set pr_min = $2, bat_min = $3, imp_max = $4, silent_minutes = $5
       returning ${settingsCols}`, [d.orgId, d.prMin, d.batMin, d.impMax, d.silentMinutes]);
    await S.audit(c, { user: req.user, orgId: d.orgId, action: 'alert_settings_changed', ip: req.ip, detail: d });
    return r.rows[0];
  });
  res.json(row);
}));

// ---------- LINE linking: a one-time 6 digit code the user sends to the LINE OA ----------
router.post('/line/link-code', wrap(async (req, res) => {
  const code = String(require('node:crypto').randomInt(0, 1_000_000)).padStart(6, '0');
  await asSystem(async (c) => {
    await c.query('delete from line_link_codes where user_id = $1 or expires_at < now()', [req.user.id]);
    await c.query(`insert into line_link_codes (code_hash, user_id, expires_at) values ($1,$2, now() + interval '10 minutes')`,
      [S.sha256(code), req.user.id]);
  });
  res.json({ code, expiresInMinutes: 10 });
}));

router.delete('/line/link', wrap(async (req, res) => {
  await asSystem(async (c) => {
    await c.query('update users set line_user_id = null where id = $1', [req.user.id]);
    await S.audit(c, { user: req.user, action: 'line_unlinked', ip: req.ip });
  });
  res.json({ ok: true });
}));

// ---------- audit log ----------
router.get('/audit', requireRole('owner', 'customer_admin'), wrap(async (req, res) => {
  const r = await asUser(req.user, (c) => c.query(
    `select l.at, l.action, l.target, l.ip, l.detail, u.email
       from audit_log l left join users u on u.id = l.user_id
      order by l.at desc limit 500`));
  res.json(r.rows);
}));

module.exports = router;
