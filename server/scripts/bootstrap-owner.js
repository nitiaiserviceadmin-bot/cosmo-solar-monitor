'use strict';
// First start on a new server: if there is no owner yet and BOOTSTRAP_OWNER_EMAIL is set,
// create a one-time owner invite (72 h) and print its link to the deploy log.
// The owner chooses their own password on that page, so no password is ever stored
// in variables or logs. Does nothing once an owner exists.
const config = require('../src/config');
const { asSystem, pool } = require('../src/db');
const S = require('../src/security');

async function main() {
  const email = String(process.env.BOOTSTRAP_OWNER_EMAIL || '').trim().toLowerCase();
  if (!email) return;
  await asSystem(async (c) => {
    const owners = await c.query(`select 1 from users where role = 'owner' limit 1`);
    if (owners.rowCount) return console.log('bootstrap: owner exists, nothing to do');
    const open = await c.query(`select 1 from invites where role = 'owner' and used_at is null and expires_at > now()`);
    if (open.rowCount) return console.log('bootstrap: an owner invite is already waiting (see an earlier deploy log)');
    const token = S.randomToken();
    await c.query(
      `insert into invites (token_hash, email, role, expires_at) values ($1, $2, 'owner', now() + interval '72 hours')`,
      [S.sha256(token), email]);
    await S.audit(c, { action: 'owner_invite_bootstrapped', target: email });
    console.log(`bootstrap: owner invite for ${email} (single use, 72 h): ${config.publicOrigin}/?invite=${token}`);
  });
}
main().catch((e) => { console.error('bootstrap failed:', e.message); process.exitCode = 1; }).finally(() => pool.end());
