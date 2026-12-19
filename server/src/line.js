'use strict';
// LINE Messaging API (LINE Notify was shut down in March 2025).
// Users link their LINE account by sending the 6 digit code from the dashboard
// to the LINE Official Account; the webhook below matches it.
const crypto = require('node:crypto');
const express = require('express');
const config = require('./config');
const { asSystem } = require('./db');
const S = require('./security');

/** Checks the x-line-signature header: base64 HMAC-SHA256 of the raw body with the channel secret. */
function validSignature(rawBody, signature, secret = config.lineSecret) {
  if (!secret || !signature || !rawBody) return false;
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('base64');
  return S.safeEqual(expected, signature);
}

async function push(to, text) {
  if (!config.lineToken) return { skipped: true };
  const r = await fetch('https://api.line.me/v2/bot/message/push', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${config.lineToken}` },
    body: JSON.stringify({ to, messages: [{ type: 'text', text: text.slice(0, 4900) }] }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!r.ok) throw new Error(`LINE push failed: ${r.status}`);
  return { ok: true };
}

async function reply(replyToken, text) {
  if (!config.lineToken || !replyToken) return;
  await fetch('https://api.line.me/v2/bot/message/reply', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${config.lineToken}` },
    body: JSON.stringify({ replyToken, messages: [{ type: 'text', text }] }),
    signal: AbortSignal.timeout(10_000),
  }).catch(() => {});
}

const router = express.Router();
// The raw body is needed for the signature, so this route parses JSON itself.
router.post('/webhook', express.raw({ type: '*/*', limit: '256kb' }), async (req, res, next) => {
  if (!validSignature(req.body, req.get('x-line-signature'))) return res.status(401).end();
  let events;
  try { events = JSON.parse(req.body.toString('utf8')).events || []; } catch { return res.status(400).end(); }
  try {
    for (const ev of events.slice(0, 50)) {
      const lineUser = ev.source?.type === 'user' ? ev.source.userId : null;
      if (!lineUser || typeof lineUser !== 'string' || lineUser.length > 64) continue;
      if (ev.type === 'unfollow') {
        await asSystem((c) => c.query('update users set line_user_id = null where line_user_id = $1', [lineUser]));
      } else if (ev.type === 'message' && ev.message?.type === 'text') {
        const code = String(ev.message.text).trim();
        if (!/^\d{6}$/.test(code)) {
          await reply(ev.replyToken, 'ส่งรหัส 6 หลักจากหน้า "ตั้งค่า" ใน Cosmo Solar Monitor เพื่อเชื่อมการแจ้งเตือน');
          continue;
        }
        const linked = await asSystem(async (c) => {
          const r = await c.query('delete from line_link_codes where code_hash = $1 and expires_at > now() returning user_id', [S.sha256(code)]);
          if (!r.rowCount) return false;
          await c.query('update users set line_user_id = null where line_user_id = $1', [lineUser]);
          await c.query('update users set line_user_id = $2 where id = $1', [r.rows[0].user_id, lineUser]);
          await S.audit(c, { user: { id: r.rows[0].user_id }, action: 'line_linked' });
          return true;
        });
        await reply(ev.replyToken, linked ? 'เชื่อมบัญชีเรียบร้อย จะได้รับการแจ้งเตือนจาก Cosmo Solar Monitor ทาง LINE นี้' : 'รหัสไม่ถูกต้องหรือหมดอายุ ขอรหัสใหม่จากหน้า "ตั้งค่า"');
      }
    }
    res.json({ ok: true });
  } catch (e) { next(e); }
});

module.exports = { router, push, validSignature };
