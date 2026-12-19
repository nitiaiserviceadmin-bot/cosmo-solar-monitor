'use strict';
const { Pool } = require('pg');
const config = require('./config');

const pool = new Pool({
  connectionString: config.databaseUrl,
  ssl: config.databaseSsl ? { rejectUnauthorized: true } : undefined,
  max: 10,
});

const ROLES = new Set(['owner', 'installer', 'customer_admin', 'viewer', 'system']);

/**
 * Run fn(client) in a transaction as the restricted cosmo_app role, with the
 * caller's identity set for the row level security policies in db/schema.sql.
 * Every query the API makes goes through here.
 */
async function withCtx(ctx, fn) {
  if (!ROLES.has(ctx.role)) throw new Error('bad role');
  const client = await pool.connect();
  try {
    await client.query('begin');
    await client.query('set local role cosmo_app');
    await client.query(
      "select set_config('app.role', $1, true), set_config('app.org_id', $2, true), set_config('app.user_id', $3, true)",
      [ctx.role, ctx.orgId || '', ctx.userId || ''],
    );
    const result = await fn(client);
    await client.query('commit');
    return result;
  } catch (err) {
    await client.query('rollback').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/** Server-internal work with no user (login lookup, ingest, alert job). */
const asSystem = (fn) => withCtx({ role: 'system' }, fn);

/** The request's own user context. */
const asUser = (user, fn) => withCtx({ role: user.role, orgId: user.orgId, userId: user.id }, fn);

module.exports = { pool, withCtx, asSystem, asUser };
