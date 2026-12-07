/**
 * Webhook delivery worker.
 *
 * Deliveries are queued in webhook_deliveries and attempted with exponential
 * backoff (1m, 5m, 30m, 2h) up to 5 attempts. Every payload is signed with
 * HMAC-SHA256 of the exact bytes sent, using the webhook's per-hook secret.
 * SSRF protection: only https URLs, and private/loopback addresses are refused
 * unless explicitly allowed in configuration.
 */
import { createHmac } from 'node:crypto';
import { isExternalIp } from '../lib/normalize.js';

const BACKOFF_MINUTES = [1, 5, 30, 120];
const MAX_ATTEMPTS = 5;
const TIMEOUT_MS = 8000;

export function signPayload(secret, body) {
  return `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
}

export function isDeliverableUrl(rawUrl, { allowPrivate = false } = {}) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:') return false;
  const host = url.hostname;
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return false;
  // IP literal in a private range → refuse.
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && isExternalIp(host) === false && !allowPrivate) return false;
  return true;
}

export async function deliverPending({ db, cryptoBox, log, limit = 25 }) {
  const due = await db.query(
    `select d.id, d.payload, d.event, d.attempts, d.webhook_id,
            w.url, w.secret_enc, w.name
     from webhook_deliveries d join webhooks w on w.id = d.webhook_id
     where d.status in ('pending','failed') and d.next_attempt_at <= now() and w.enabled
     order by d.next_attempt_at asc limit $1`,
    [limit]
  );
  if (due.rows.length === 0) return { processed: 0 };

  let delivered = 0;
  let failed = 0;

  for (const row of due.rows) {
    await db.query(`update webhook_deliveries set status = 'delivering' where id = $1`, [row.id]);
    if (!isDeliverableUrl(row.url)) {
      await db.query(
        `update webhook_deliveries set status = 'abandoned', last_error = 'url_not_deliverable' where id = $1`,
        [row.id]
      );
      failed++;
      continue;
    }
    const secret = cryptoBox.decrypt(row.secret_enc);
    if (!secret) {
      await db.query(`update webhook_deliveries set status = 'abandoned', last_error = 'secret_unavailable' where id = $1`, [row.id]);
      failed++;
      continue;
    }
    const body = JSON.stringify({ event: row.event, payload: row.payload, deliveryId: Number(row.id), sentAt: new Date().toISOString() });
    const signature = signPayload(secret, body);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const response = await fetch(row.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'BecettiSOC-Webhooks/1.0',
          'x-becetti-signature': signature,
          'x-becetti-event': row.event,
        },
        body,
        signal: controller.signal,
        redirect: 'error',
      });
      clearTimeout(timer);
      if (response.ok) {
        await db.query(
          `update webhook_deliveries set status = 'delivered', delivered_at = now(),
             attempts = attempts + 1, last_status_code = $2 where id = $1`,
          [row.id, response.status]
        );
        await db.query('update webhooks set last_delivery_at = now(), failure_count = 0 where id = $1', [row.webhook_id]);
        delivered++;
      } else {
        throw Object.assign(new Error(`HTTP ${response.status}`), { statusCode: response.status });
      }
    } catch (err) {
      clearTimeout(timer);
      const attempts = row.attempts + 1;
      const giveUp = attempts >= MAX_ATTEMPTS;
      const backoff = BACKOFF_MINUTES[Math.min(attempts - 1, BACKOFF_MINUTES.length - 1)];
      await db.query(
        `update webhook_deliveries set status = $2, attempts = $3, last_error = $4, last_status_code = $5,
           next_attempt_at = now() + ($6::int * interval '1 minute')
         where id = $1`,
        [row.id, giveUp ? 'abandoned' : 'failed', attempts, String(err.message).slice(0, 500),
         err.statusCode ?? null, backoff]
      );
      await db.query('update webhooks set failure_count = failure_count + 1 where id = $1', [row.webhook_id]);
      failed++;
      log?.warn?.({ webhook: row.name, err: err.message, attempts }, 'webhook delivery failed');
    }
  }
  return { processed: due.rows.length, delivered, failed };
}
