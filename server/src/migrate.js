'use strict';
// Applies db/schema.sql and (with DB_API_PASSWORD) creates the API's login role.
// Run with a database owner connection:
//   MIGRATE_DATABASE_URL=postgres://owner@host/db DB_API_PASSWORD=... node src/migrate.js
const fs = require('node:fs');
const path = require('node:path');
const { Client } = require('pg');

async function migrate(url = process.env.MIGRATE_DATABASE_URL || process.env.DATABASE_URL) {
  const client = new Client({ connectionString: url, ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: true } : undefined });
  await client.connect();
  try {
    await client.query(fs.readFileSync(path.join(__dirname, '..', 'db', 'schema.sql'), 'utf8'));
    // The API's own login: member of cosmo_app only, NOINHERIT so it has no rights until
    // each request does SET LOCAL ROLE cosmo_app, and no way back to the owner.
    if (process.env.DB_API_PASSWORD) {
      const pw = client.escapeLiteral(process.env.DB_API_PASSWORD);
      const exists = await client.query("select 1 from pg_roles where rolname = 'cosmo_api'");
      await client.query(exists.rowCount
        ? `alter role cosmo_api login noinherit password ${pw}`
        : `create role cosmo_api login noinherit password ${pw} in role cosmo_app`);
    }
  } finally {
    await client.end();
  }
}

if (require.main === module) {
  migrate().then(() => console.log('schema applied'), (e) => { console.error(e.message); process.exit(1); });
}
module.exports = { migrate };
