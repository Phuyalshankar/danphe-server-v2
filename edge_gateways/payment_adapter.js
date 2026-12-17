/**
 * edge_gateways/payment_adapter.js — Quarantined EDGE_PAY_WEBHOOK (0x0420)
 *
 * Verifies real third-party Nepali Payment Gateway proofs BEFORE entering Dolphin-Server v2:
 *   - eSewa v2: HMAC-SHA256 over signed_field_names (`total_amount=...,transaction_uuid=...,product_code=...`)
 *   - Khalti epay_v2: Server-side `/epayment/lookup/` confirmation with secret key
 *   - Bridges verified payment as Zero-JSON SISO1 + X-Dolphin-Sig to POST /edge/webhook/pay
 */
'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');

function verifyEsewaV2Payload(payload, esewaSecret) {
  if (!esewaSecret) throw new Error('ESEWA_SECRET_KEY missing');
  if (!payload || !payload.signed_field_names || !payload.signature) return false;
  const fields = String(payload.signed_field_names).split(',').map((s) => s.trim()).filter(Boolean);
  const msg = fields.map((f) => `${f}=${payload[f] !== undefined ? payload[f] : ''}`).join(',');
  const expectedB64 = crypto.createHmac('sha256', esewaSecret).update(msg).digest('base64');
  const a = Buffer.from(String(payload.signature));
  const b = Buffer.from(expectedB64);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function defaultHttpsJson(urlStr, headers, bodyStr) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request({
      hostname: u.hostname,
      port: u.port || 443,
      path: u.pathname + u.search,
      method: 'POST',
      headers: Object.assign({}, headers, { 'Content-Length': Buffer.byteLength(bodyStr) }),
      timeout: 6000,
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode || 0, body: data }));
    });
    req.on('error', reject);
    req.write(bodyStr);
    req.end();
  });
}

async function verifyKhaltiLookup({ pidx, khaltiSecret, apiBase = 'https://a.khalti.com/api/v2', httpPost = defaultHttpsJson }) {
  if (!khaltiSecret) throw new Error('KHALTI_SECRET_KEY missing');
  if (!pidx) return { verified: false };
  const res = await httpPost(`${apiBase}/epayment/lookup/`, {
    'Content-Type': 'application/json',
    Authorization: `Key ${khaltiSecret}`,
  }, JSON.stringify({ pidx }));
  if (res.status !== 200) return { verified: false, status: res.status };
  const parsed = JSON.parse(res.body || '{}');
  return {
    verified: parsed.status === 'Completed',
    amountPaisa: Number(parsed.total_amount || 0),
    txnId: String(parsed.transaction_id || pidx),
  };
}

function forwardVerifiedPaymentToDolphin({ host = '127.0.0.1', port = 8095, tenant = 'sch001', ref, amount, idem, webhookSecret }) {
  if (!webhookSecret) throw new Error('DOLPHIN_WEBHOOK_SECRET missing');
  const body = `K|tenant|${tenant}\nK|ref|${ref}\nN|amount|${Math.round(Number(amount || 0))}\nN|idem|${Number(idem)}\n`;
  const sig = crypto.createHmac('sha256', webhookSecret).update(body).digest('hex');
  return new Promise((resolve, reject) => {
    const req = http.request({
      host, port, method: 'POST', path: `/t/${tenant}/edge/webhook/pay`,
      headers: { 'Content-Type': 'text/x-siso', 'Content-Length': Buffer.byteLength(body), 'X-Dolphin-Sig': sig, Connection: 'close' },
    }, (res) => {
      let txt = '';
      res.on('data', (d) => { txt += d.toString('utf8'); });
      res.on('end', () => resolve({ status: res.statusCode, text: txt }));
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

module.exports = { verifyEsewaV2Payload, verifyKhaltiLookup, forwardVerifiedPaymentToDolphin };
