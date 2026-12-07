// ============================================================
// PayMongo wrapper. Thin REST client over fetch (Node 18+). We use the
// Checkout Sessions flow — a PayMongo-hosted page that handles cards,
// GCash, PayMaya, GrabPay, and (if enabled on your merchant account)
// online banking in one UI.
//
// Flow is: create checkout session (secret key) -> redirect customer to
// session.checkout_url -> they pick a method and pay on PayMongo's page
// -> PayMongo POSTs a SIGNED webhook (checkout_session.payment.paid) ->
// we activate the subscription. The return URL is a UX nicety; the
// webhook is the source of truth. If the webhook is slow, the return
// page falls back to polling /api/subscription/confirm, which re-fetches
// the session from PayMongo and activates if it reports paid.
// ============================================================

const crypto = require('crypto');

const API_BASE       = 'https://api.paymongo.com/v1';
const SECRET_KEY     = process.env.PAYMONGO_SECRET_KEY || '';
const WEBHOOK_SECRET = process.env.PAYMONGO_WEBHOOK_SECRET || '';

// PayMongo requires payment_method_types on the session. Start with the
// methods every merchant has out-of-the-box; add bank-transfer types
// (dob, dob_ubp, brankas_*) once your account is approved for them.
const DEFAULT_METHODS = ['card', 'gcash', 'paymaya', 'grab_pay'];

function basic(key) {
  return 'Basic ' + Buffer.from(key + ':').toString('base64');
}

async function call(method, path, body) {
  if (!SECRET_KEY) throw new Error('PAYMONGO_SECRET_KEY is not set');
  const res = await fetch(API_BASE + path, {
    method,
    headers: {
      'Authorization': basic(SECRET_KEY),
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json;
  try { json = text ? JSON.parse(text) : {}; } catch (_e) { json = { raw: text }; }
  if (!res.ok) {
    const err = new Error(`PayMongo ${method} ${path} -> ${res.status}`);
    err.status = res.status;
    err.body = json;
    throw err;
  }
  return json;
}

// --- Checkout Sessions ---
// https://developers.paymongo.com/reference/the-checkout-session-object

async function createCheckoutSession({
  amountCentavos,
  currency = 'PHP',
  description,
  lineItemName,
  successUrl,
  cancelUrl,
  customerEmail,
  metadata,
  paymentMethodTypes,
}) {
  const data = {
    attributes: {
      description,
      send_email_receipt: true,
      show_description: true,
      show_line_items: true,
      line_items: [{
        name: lineItemName || description,
        quantity: 1,
        amount: amountCentavos,
        currency,
      }],
      payment_method_types: paymentMethodTypes && paymentMethodTypes.length
        ? paymentMethodTypes
        : DEFAULT_METHODS,
      success_url: successUrl,
      cancel_url:  cancelUrl,
    },
  };
  if (customerEmail) data.attributes.customer_email = customerEmail;
  if (metadata)      data.attributes.metadata = metadata;
  return call('POST', '/checkout_sessions', { data });
}

async function retrieveCheckoutSession(id) {
  return call('GET', '/checkout_sessions/' + encodeURIComponent(id));
}

// --- Webhook signature verification ---
// PayMongo sends: Paymongo-Signature: t=<timestamp>,te=<test_sig>,li=<live_sig>
// Signed payload is `<timestamp>.<raw_body>`, HMAC-SHA256 with the webhook
// secret. Compare against `te=` on test keys, `li=` on live keys. Also guard
// the timestamp to limit replay — 5 minutes is the usual window.
function verifyWebhookSignature(headerValue, rawBody, { toleranceSeconds = 300 } = {}) {
  if (!WEBHOOK_SECRET) return { ok: false, reason: 'webhook_secret_missing' };
  if (!headerValue)    return { ok: false, reason: 'signature_header_missing' };

  const parts = String(headerValue).split(',').reduce((acc, p) => {
    const i = p.indexOf('=');
    if (i > 0) acc[p.slice(0, i).trim()] = p.slice(i + 1).trim();
    return acc;
  }, {});
  const ts = parts.t;
  const sigTest = parts.te;
  const sigLive = parts.li;
  if (!ts || (!sigTest && !sigLive)) return { ok: false, reason: 'signature_malformed' };

  // Replay window
  const now = Math.floor(Date.now() / 1000);
  const tsNum = Number(ts);
  if (!Number.isFinite(tsNum) || Math.abs(now - tsNum) > toleranceSeconds) {
    return { ok: false, reason: 'signature_stale' };
  }

  const expected = crypto
    .createHmac('sha256', WEBHOOK_SECRET)
    .update(ts + '.' + rawBody)
    .digest('hex');

  // Try live first (prod), fall back to test (staging/dev). Both use the
  // same HMAC; the difference is which field PayMongo populates based on
  // the mode of the key that created the webhook endpoint.
  const candidates = [sigLive, sigTest].filter(Boolean);
  for (const candidate of candidates) {
    const a = Buffer.from(expected, 'hex');
    const b = Buffer.from(candidate, 'hex');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return { ok: true };
    }
  }
  return { ok: false, reason: 'signature_mismatch' };
}

function isConfigured() {
  return !!SECRET_KEY;
}

function webhookConfigured() {
  return !!WEBHOOK_SECRET;
}

function supportedMethods() {
  return DEFAULT_METHODS.slice();
}

module.exports = {
  isConfigured,
  webhookConfigured,
  supportedMethods,
  createCheckoutSession,
  retrieveCheckoutSession,
  verifyWebhookSignature,
};
