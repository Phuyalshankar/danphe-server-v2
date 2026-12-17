/**
 * edge_gateways/sms_otp_gateway.js — Quarantined EDGE_SMS_SMTP (0x0430)
 *
 * External HTTP boundary for Nepali SMS providers (Sparrow SMS, Aakash SMS)
 * with strict env-only credentials and zero hardcoded fallback tokens.
 */
'use strict';

const https = require('https');

function normalizeNepaliPhone(raw) {
  const digits = String(raw || '').replace(/[^0-9]/g, '');
  if (digits.length === 13 && digits.startsWith('977')) return digits.slice(3);
  if (digits.length === 10 && digits.startsWith('9')) return digits;
  throw new Error(`Invalid Nepali mobile number: ${raw}`);
}

function defaultPostJson(urlStr, headers, bodyStr, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request({
      hostname: u.hostname,
      port: u.port || 443,
      path: u.pathname + u.search,
      method: 'POST',
      headers: Object.assign({}, headers, { 'Content-Length': Buffer.byteLength(bodyStr) }),
      timeout: timeoutMs,
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode || 0, body: data }));
    });
    req.on('timeout', () => req.destroy(new Error('SMS HTTP timeout')));
    req.on('error', reject);
    req.write(bodyStr);
    req.end();
  });
}

class SmsOtpGatewayEdge {
  constructor(opts = {}) {
    const env = opts.env || process.env;
    this.provider = String(env.SMS_PROVIDER || '').trim().toLowerCase();
    this.sparrowToken = String(env.SMS_SPARROW_TOKEN || '').trim();
    this.sparrowFrom = String(env.SMS_SPARROW_FROM || 'DanpheSMS').trim();
    this.aakashToken = String(env.SMS_AAKASH_TOKEN || '').trim();
    this.httpPost = opts.httpPost || defaultPostJson;
  }

  async sendSms({ to, text }) {
    const phone = normalizeNepaliPhone(to);
    const msg = String(text || '').trim();
    if (!msg) throw new Error('SMS text required');

    if (this.provider === 'sparrow') {
      if (!this.sparrowToken) throw new Error('SMS_SPARROW_TOKEN missing');
      const body = JSON.stringify({ token: this.sparrowToken, from: this.sparrowFrom, to: phone, text: msg });
      const res = await this.httpPost('https://api.sparrowsms.com/v2/sms/', { 'Content-Type': 'application/json' }, body);
      return { ok: res.status >= 200 && res.status < 300, provider: 'sparrow', phone, status: res.status, raw: res.body };
    }
    if (this.provider === 'aakash') {
      if (!this.aakashToken) throw new Error('SMS_AAKASH_TOKEN missing');
      const body = JSON.stringify({ auth_token: this.aakashToken, to: phone, text: msg });
      const res = await this.httpPost('https://sms.aakashsms.com/sms/v3/send', { 'Content-Type': 'application/json' }, body);
      return { ok: res.status >= 200 && res.status < 300, provider: 'aakash', phone, status: res.status, raw: res.body };
    }
    throw new Error('SMS_PROVIDER_UNCONFIGURED (set SMS_PROVIDER=sparrow|aakash)');
  }
}

module.exports = { SmsOtpGatewayEdge, normalizeNepaliPhone };
