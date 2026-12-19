'use strict';
// Gateways (the small computer at each site) push readings here over HTTPS.
// Each gateway has its own token; it can only write readings for its own site.
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const { asSystem } = require('./db');
const S = require('./security');

const router = express.Router();

const limiter = rateLimit({
  windowMs: 60 * 1000, limit: 60, standardHeaders: 'draft-8', legacyHeaders: false,
  keyGenerator: (req) => S.sha256(String(req.get('authorization') || '')).slice(0, 32),
});

const Reading = z.object({
  ts: z.iso.datetime({ offset: true }),
  pv_kw: z.number().finite(),
  load_kw: z.number().finite().min(0).max(1e6),
  grid_kw: z.number().finite().min(-1e6).max(1e6),
  soc: z.number().min(0).max(100).nullable().optional(),
  irr: z.number().min(0).max(1600).nullable().optional(),
});
const Body = z.object({ readings: z.array(Reading).min(1).max(500) });

router.post('/readings', limiter, async (req, res, next) => {
  const auth = String(req.get('authorization') || '');
  const m = /^Bearer (cosmo_dev_[A-Za-z0-9_-]{20,100})$/.exec(auth);
  if (!m) return res.status(401).json({ error: 'unauthenticated' });
  const p = Body.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: 'invalid', issues: p.error.issues.slice(0, 5).map((i) => i.path.join('.')) });
  try {
    const out = await asSystem(async (c) => {
      const d = await c.query(
        `select d.id, d.site_id, d.org_id, s.kwp::float as kwp from devices d join sites s on s.id = d.site_id
          where d.token_hash = $1 and d.revoked_at is null`, [S.sha256(m[1])]);
      const dev = d.rows[0];
      if (!dev) return { status: 401 };
      const now = Date.now();
      const rows = [];
      let rejected = 0;
      for (const r of p.data.readings) {
        const t = Date.parse(r.ts);
        // Plausibility checks: refuse readings from the far past or the future, and
        // PV power above what the panels could make (a broken meter or a forged gateway).
        if (t < now - 8 * 864e5 || t > now + 5 * 60e3 || r.pv_kw < 0 || r.pv_kw > dev.kwp * 1.3) { rejected++; continue; }
        rows.push(r);
      }
      let inserted = 0;
      if (rows.length) {
        const ins = await c.query(
          `insert into readings (site_id, org_id, device_id, ts, pv_kw, load_kw, grid_kw, soc, irr)
           select $1, $2, $3, x.ts, x.pv_kw, x.load_kw, x.grid_kw, x.soc, x.irr
             from jsonb_to_recordset($4::jsonb) as x(ts timestamptz, pv_kw real, load_kw real, grid_kw real, soc real, irr real)
           on conflict (site_id, ts) do nothing`,
          [dev.site_id, dev.org_id, dev.id, JSON.stringify(rows)]);
        inserted = ins.rowCount;
      }
      await c.query('update devices set last_seen = now(), last_ip = $2 where id = $1', [dev.id, req.ip]);
      return { status: 200, inserted, duplicate: rows.length - inserted, rejected };
    });
    if (out.status !== 200) return res.status(out.status).json({ error: 'unauthenticated' });
    res.json(out);
  } catch (e) { next(e); }
});

module.exports = router;
