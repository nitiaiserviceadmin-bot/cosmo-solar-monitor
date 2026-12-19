'use strict';
// Alert engine: runs every few minutes, opens and closes alerts per site, and
// sends new and resolved alerts by LINE to the linked users who can see the site.
const { asSystem, withCtx } = require('./db');
const line = require('./line');

const fmt = (n) => Number(n).toLocaleString('th-TH', { maximumFractionDigits: 1 });

/** Pure rule check, exported for tests. Returns the alerts that should be open now. */
function evaluate(site, s, last, prWindow) {
  const out = [];
  const silentMin = last ? (Date.now() - new Date(last.ts).getTime()) / 60000 : Infinity;
  if (silentMin > s.silent_minutes) {
    out.push({ kind: 'silent', level: 'bad', message: `${site.name}: ไม่ได้รับข้อมูลจาก gateway ${last ? `มา ${Math.round(silentMin)} นาที` : 'เลย'}` });
    return out; // other rules need fresh data
  }
  if (site.battery_kwh > 0 && last.soc != null && last.soc < s.bat_min) {
    out.push({ kind: 'battery_low', level: 'warn', message: `${site.name}: แบตเตอรี่เหลือ ${fmt(last.soc)}% (ต่ำกว่า ${fmt(s.bat_min)}%)` });
  }
  if (last.grid_kw > s.imp_max) {
    out.push({ kind: 'import_high', level: 'warn', message: `${site.name}: ดึงไฟจากการไฟฟ้า ${fmt(last.grid_kw)} kW (เกิน ${fmt(s.imp_max)} kW)` });
  }
  // Performance ratio over the last 2 hours of good sun: actual / (kWp × irradiance / 1000).
  if (prWindow && prWindow.n >= 6 && prWindow.irr > 200) {
    const pr = (prWindow.pv / (site.kwp * prWindow.irr / 1000)) * 100;
    if (pr < s.pr_min) out.push({ kind: 'pr_low', level: 'warn', message: `${site.name}: ประสิทธิภาพ (PR) ${fmt(pr)}% ต่ำกว่า ${fmt(s.pr_min)}% ควรตรวจแผงหรืออินเวอร์เตอร์` });
  }
  return out;
}

async function runOnce({ send = line.push } = {}) {
  const sites = await asSystem((c) => c.query(
    `select s.id, s.org_id, s.name, s.kwp::float as kwp, s.battery_kwh::float as battery_kwh,
            coalesce(a.pr_min, 75) as pr_min, coalesce(a.bat_min, 20) as bat_min,
            coalesce(a.imp_max, 150) as imp_max, coalesce(a.silent_minutes, 30) as silent_minutes,
            (select min(created_at) from devices d where d.site_id = s.id and d.revoked_at is null) as first_device
       from sites s left join alert_settings a on a.org_id = s.org_id`));
  const notices = [];
  for (const site of sites.rows) {
    // A site with no gateway yet is not "silent".
    if (!site.first_device) continue;
    await asSystem(async (c) => {
      const last = (await c.query('select * from readings where site_id = $1 order by ts desc limit 1', [site.id])).rows[0];
      const pr = (await c.query(
        `select count(*)::int as n, avg(pv_kw)::float as pv, avg(irr)::float as irr from readings
          where site_id = $1 and ts > now() - interval '2 hours' and irr > 200`, [site.id])).rows[0];
      if (!last && Date.now() - new Date(site.first_device).getTime() < site.silent_minutes * 60000) return;
      const want = evaluate(site, site, last, pr);
      const open = (await c.query('select id, kind, message from alerts where site_id = $1 and closed_at is null', [site.id])).rows;
      for (const a of want) {
        if (open.some((o) => o.kind === a.kind)) continue;
        await c.query(
          `insert into alerts (org_id, site_id, kind, level, message) values ($1,$2,$3,$4,$5) on conflict do nothing`,
          [site.org_id, site.id, a.kind, a.level, a.message]);
        notices.push({ site, text: `⚠️ ${a.message}` });
      }
      for (const o of open) {
        if (want.some((a) => a.kind === o.kind)) continue;
        await c.query('update alerts set closed_at = now() where id = $1', [o.id]);
        notices.push({ site, text: `✅ กลับมาปกติ: ${o.message}` });
      }
    });
  }
  let sent = 0;
  for (const n of notices) {
    // Recipients: linked users who can see the site, found with their own RLS context.
    const users = await asSystem((c) => c.query(
      `select id, role, org_id, line_user_id from users where line_user_id is not null and not disabled`));
    for (const u of users.rows) {
      const visible = await withCtx({ role: u.role, orgId: u.org_id, userId: u.id },
        (c) => c.query('select 1 from sites where id = $1', [n.site.id]));
      if (!visible.rowCount) continue;
      try { await send(u.line_user_id, n.text); sent++; } catch (e) { console.error('alert send failed', e.message); }
    }
  }
  return { notices: notices.length, sent };
}

/** Retention from the security design: readings 2 years, audit log 1 year, stale sessions and codes. */
async function housekeeping() {
  await asSystem(async (c) => {
    await c.query('delete from sessions where expires_at < now()');
    await c.query(`delete from invites where expires_at < now() - interval '30 days'`);
    await c.query('delete from line_link_codes where expires_at < now()');
    await c.query(`delete from readings where ts < now() - interval '2 years'`);
    await c.query(`delete from audit_log where at < now() - interval '1 year'`);
  });
}

function start(intervalMs) {
  let lastClean = 0;
  const tick = async () => {
    try {
      await runOnce();
      if (Date.now() - lastClean > 864e5) { await housekeeping(); lastClean = Date.now(); }
    } catch (e) { console.error('alert job failed', e); }
  };
  const t = setInterval(tick, intervalMs);
  t.unref();
  return t;
}

module.exports = { evaluate, runOnce, housekeeping, start };
