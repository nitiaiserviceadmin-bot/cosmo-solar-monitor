'use strict';
// Creates the first owner account. The password is read from the terminal, never from argv.
//   node scripts/create-owner.js owner@example.com "ชื่อ"
const readline = require('node:readline');
const { asSystem, pool } = require('../src/db');
const S = require('../src/security');

async function main() {
  const [email, name = ''] = process.argv.slice(2);
  if (!email || !email.includes('@')) throw new Error('usage: node scripts/create-owner.js email [name]');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  rl._writeToOutput = (s) => { if (s.includes('Password')) rl.output.write(s); };
  const pw = await new Promise((r) => rl.question('Password (12+ chars): ', r));
  rl.close();
  process.stdout.write('\n');
  const problem = S.passwordProblem(pw);
  if (problem) throw new Error(problem);
  await asSystem(async (c) => {
    await c.query('insert into users (email, name, role, password_hash) values ($1,$2,$3,$4)',
      [email.toLowerCase(), name, 'owner', await S.hashPassword(pw)]);
    await S.audit(c, { action: 'owner_created', target: email.toLowerCase() });
  });
  console.log('owner created; set up MFA at first sign-in');
}
main().catch((e) => { console.error(e.message); process.exitCode = 1; }).finally(() => pool.end());
