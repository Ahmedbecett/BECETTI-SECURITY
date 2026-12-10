// BECETTI SECURITY — support ticket relay.
//
// This runs on Vercel (server side), never inside the Windows app. The
// email-provider keys (BREVO_API_KEY / RESEND_API_KEY) live only in this
// project's Vercel environment variables and are never shipped inside
// BECETTI SECURITY or committed to source control.
//
// Flow (mirrors the in-app Smart Support widget spec):
//   1. The desktop app POSTs { userEmail, subject, message, diagnostics, appVersion }.
//   2. We validate, rate-limit (3 tickets / hour / IP on top of the shared
//      per-minute guard), and format an HTML email.
//   3. The email is sent to the developer with Reply-To set to the USER's
//      address, so replying from Gmail reaches the user directly.
//   4. We return { success: true, ticketId } — the ticketId is generated
//      here (crypto-random) and is also embedded in the email so both sides
//      can reference the same id.
//
// Honesty rules (same as chat.js): on any real failure we return the real
// error — we never claim a ticket was sent when the provider rejected it.

const crypto = require("crypto");
const { guard, clientIp } = require("./_security");

const DEVELOPER_EMAIL = "ahmedbecetti41@gmail.com";
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const MAX_EMAIL = 320;
const MAX_SUBJECT = 300;
const MAX_MESSAGE = 3000;
const MAX_DIAGNOSTICS = 8000;
const MAX_APP_VERSION = 64;

// Strict per-IP budget from the spec: 3 support tickets per hour.
// Same in-memory, per-instance caveat as _security.js (best effort — pair
// with Vercel's own WAF/rate limiting for hard guarantees).
const HOURLY_LIMIT = 3;
const HOURLY_WINDOW_MS = 60 * 60 * 1000;
const hourlyStore = new Map(); // best-effort local fallback only
const HOURLY_RATE_SCRIPT = "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return {n,redis.call('TTL',KEYS[1])}";

async function hourlyVerdict(ip) {
  // Vercel functions are isolated and may scale horizontally. When a Vercel
  // KV / Upstash REST store is configured, use one atomic Redis Lua operation
  // so the 3/hour budget is shared across instances. The IP itself is never
  // persisted: only a one-way SHA-256-derived key is used.
  const kvUrl = process.env.KV_REST_API_URL;
  const kvToken = process.env.KV_REST_API_TOKEN;
  if (kvUrl && kvToken) {
    const key = `becetti:support-ticket:${crypto.createHash("sha256").update(String(ip)).digest("hex")}`;
    const response = await fetch(`${kvUrl.replace(/\/$/, "")}/pipeline`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${kvToken}` },
      body: JSON.stringify([["EVAL", HOURLY_RATE_SCRIPT, "1", key, String(HOURLY_WINDOW_MS / 1000)]])
    });
    if (!response.ok) throw new Error(`Rate-limit store returned HTTP ${response.status}.`);
    const data = await response.json();
    const result = data && data[0] && data[0].result;
    const count = Array.isArray(result) ? Number(result[0]) : NaN;
    const ttl = Array.isArray(result) ? Number(result[1]) : NaN;
    if (!Number.isFinite(count) || !Number.isFinite(ttl))
      throw new Error("Rate-limit store returned an invalid response.");
    return {
      allowed: count <= HOURLY_LIMIT,
      retryAfterSeconds: Math.max(1, ttl)
    };
  }

  // A per-process map is not a reliable global limit on Vercel because
  // serverless instances are isolated. Fail closed there if the shared KV
  // store is missing; local/self-hosted single-instance development can use
  // this in-memory fallback.
  if (process.env.VERCEL === "1")
    throw new Error("Configure KV_REST_API_URL and KV_REST_API_TOKEN to enforce the 3-per-hour ticket limit on Vercel.");

  const now = Date.now();
  if (hourlyStore.size > 5000) {
    for (const [k, v] of hourlyStore) if (v.resetAt <= now) hourlyStore.delete(k);
  }
  let entry = hourlyStore.get(ip);
  if (!entry || entry.resetAt <= now) {
    entry = { count: 0, resetAt: now + HOURLY_WINDOW_MS };
    hourlyStore.set(ip, entry);
  }
  entry.count += 1;
  return {
    allowed: entry.count <= HOURLY_LIMIT,
    retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000))
  };
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildHtml({ ticketId, userEmail, subject, message, diagnostics, appVersion }) {
  const diagnosticsRow =
    diagnostics && diagnostics.trim()
      ? `<tr><td colspan="2" style="padding:10px 14px;border-top:1px solid #2a2f3a;">
           <div style="color:#8a93a6;font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;">Anonymous technical diagnostics</div>
           <pre style="white-space:pre-wrap;word-break:break-word;background:#14171d;border:1px solid #2a2f3a;border-radius:8px;padding:10px;color:#c9d1e0;font-size:12px;margin:0;">${escapeHtml(diagnostics)}</pre>
         </td></tr>`
      : "";

  return `<!doctype html>
<html>
  <body style="margin:0;padding:24px;background:#0d0f14;font-family:Segoe UI,Arial,sans-serif;color:#e6e9ef;">
    <div style="max-width:640px;margin:0 auto;background:#151922;border:1px solid #262c38;border-radius:12px;overflow:hidden;">
      <div style="background:linear-gradient(90deg,#0b1f3a,#123c6b);padding:16px 20px;">
        <div style="font-size:16px;font-weight:600;">BECETTI SECURITY — Support Ticket ${escapeHtml(ticketId)}</div>
        <div style="font-size:12px;color:#9db4d8;margin-top:2px;">Received from the in-app Support &amp; Assistant widget</div>
      </div>
      <table style="width:100%;border-collapse:collapse;font-size:14px;">
        <tr><td style="padding:10px 14px;color:#8a93a6;width:150px;">From (reply-to)</td>
            <td style="padding:10px 14px;"><a href="mailto:${escapeHtml(userEmail)}" style="color:#5aa9ff;">${escapeHtml(userEmail)}</a></td></tr>
        <tr><td style="padding:10px 14px;color:#8a93a6;border-top:1px solid #262c38;">Subject</td>
            <td style="padding:10px 14px;border-top:1px solid #262c38;">${escapeHtml(subject)}</td></tr>
        <tr><td style="padding:10px 14px;color:#8a93a6;border-top:1px solid #262c38;">App version</td>
            <td style="padding:10px 14px;border-top:1px solid #262c38;">${escapeHtml(appVersion || "unknown")}</td></tr>
        <tr><td colspan="2" style="padding:10px 14px;border-top:1px solid #262c38;">
              <div style="color:#8a93a6;font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;">Message</div>
              <div style="white-space:pre-wrap;word-break:break-word;background:#14171d;border:1px solid #2a2f3a;border-radius:8px;padding:10px;">${escapeHtml(message)}</div>
            </td></tr>
        ${diagnosticsRow}
      </table>
      <div style="padding:12px 20px;border-top:1px solid #262c38;color:#8a93a6;font-size:12px;">
        Reply directly to this email to answer the user — Reply-To is set to their address.
      </div>
    </div>
  </body>
</html>`;
}

async function sendWithBrevo(apiKey, payload) {
  const response = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "Content-Type": "application/json", "api-key": apiKey },
    body: JSON.stringify(payload)
  });
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new Error(`Brevo returned HTTP ${response.status}: ${text.slice(0, 300)}`);
  }
}

async function sendWithResend(apiKey, payload) {
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
    body: JSON.stringify(payload)
  });
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new Error(`Resend returned HTTP ${response.status}: ${text.slice(0, 300)}`);
  }
}

module.exports = async (req, res) => {
  // CORS allowlist + strict per-IP rate limit (shared coarse guard; the
  // hard 3/hour budget is enforced right below).
  if (!guard(req, res, { methods: "POST", bucket: "support-ticket", limit: 10 })) return;

  let body = req.body;
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      body = {};
    }
  }
  body = body || {};

  const userEmail = typeof body.userEmail === "string" ? body.userEmail.trim() : "";
  const subjectRaw = typeof body.subject === "string" ? body.subject.trim() : "";
  const message = typeof body.message === "string" ? body.message.trim() : "";
  const diagnostics = typeof body.diagnostics === "string" ? body.diagnostics.trim() : "";
  const appVersion = typeof body.appVersion === "string" ? body.appVersion.trim() : "";

  if (!userEmail || userEmail.length > MAX_EMAIL || !EMAIL_RE.test(userEmail)) {
    res.status(400).json({ error: "BAD_REQUEST", message: "userEmail must be a valid email address." });
    return;
  }
  if (!message) {
    res.status(400).json({ error: "BAD_REQUEST", message: "message is required." });
    return;
  }
  if (message.length > MAX_MESSAGE) {
    res.status(400).json({ error: "BAD_REQUEST", message: `message must be at most ${MAX_MESSAGE} characters.` });
    return;
  }
  if (subjectRaw.length > MAX_SUBJECT) {
    res.status(400).json({ error: "BAD_REQUEST", message: `subject must be at most ${MAX_SUBJECT} characters.` });
    return;
  }
  if (diagnostics.length > MAX_DIAGNOSTICS) {
    res.status(400).json({ error: "BAD_REQUEST", message: `diagnostics must be at most ${MAX_DIAGNOSTICS} characters.` });
    return;
  }
  if (appVersion.length > MAX_APP_VERSION) {
    res.status(400).json({ error: "BAD_REQUEST", message: `appVersion must be at most ${MAX_APP_VERSION} characters.` });
    return;
  }

  const brevoKey = process.env.BREVO_API_KEY;
  const resendKey = process.env.RESEND_API_KEY;
  const fromAddress = process.env.SUPPORT_MAIL_FROM || DEVELOPER_EMAIL;
  const fromName = "BECETTI SECURITY";

  if (!brevoKey && !resendKey) {
    res.status(503).json({
      error: "NOT_CONFIGURED",
      message: "Ticket delivery is not configured on the server yet (no BREVO_API_KEY or RESEND_API_KEY). Use the manual email fallback instead."
    });
    return;
  }

  // Count only well-formed requests that are ready to be dispatched.
  let verdict;
  try {
    verdict = await hourlyVerdict(clientIp(req));
  } catch (err) {
    // If the distributed store is configured but unavailable, fail closed:
    // silently falling back would make the documented 3/hour budget porous.
    res.status(503).json({
      error: "RATE_LIMIT_UNAVAILABLE",
      message: `Support-ticket rate limiting is temporarily unavailable: ${String((err && err.message) || err)}`
    });
    return;
  }
  if (!verdict.allowed) {
    res.setHeader("Retry-After", String(verdict.retryAfterSeconds));
    res.status(429).json({
      error: "RATE_LIMITED",
      message: `Support-ticket limit reached (${HOURLY_LIMIT} per hour). Wait ${Math.ceil(verdict.retryAfterSeconds / 60)} minute(s) and try again, or email the developer directly.`,
      retryAfterSeconds: verdict.retryAfterSeconds
    });
    return;
  }

  const subject = subjectRaw || "BECETTI SECURITY support request";
  const ticketId = `TKT-${crypto.randomInt(1000, 10000)}`;
  const html = buildHtml({ ticketId, userEmail, subject, message, diagnostics, appVersion });

  try {
    if (brevoKey) {
      await sendWithBrevo(brevoKey, {
        sender: { name: fromName, email: fromAddress },
        to: [{ email: DEVELOPER_EMAIL, name: "Ahmed Becetti" }],
        replyTo: { email: userEmail },
        subject: `[${ticketId}] ${subject}`,
        htmlContent: html
      });
    } else {
      await sendWithResend(resendKey, {
        from: `${fromName} <${fromAddress}>`,
        to: [DEVELOPER_EMAIL],
        reply_to: userEmail,
        subject: `[${ticketId}] ${subject}`,
        html
      });
    }

    res.status(200).json({ success: true, ticketId });
  } catch (err) {
    // Real provider failure — report it truthfully; the app shows its
    // mailto fallback so the user is never stuck.
    res.status(502).json({
      error: "EMAIL_SEND_FAILED",
      message: String((err && err.message) || err)
    });
  }
};
