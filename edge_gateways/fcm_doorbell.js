/**
 * edge_gateways/fcm_doorbell.js — Quarantined EDGE_FCM_REST (0x0440) + NOTIF_FCM_TOKEN (0x0650)
 *
 * Strictly isolated external OAuth2 RS256 + JSON builder for FCM HTTP v1.
 * Sends a compact SISO1 Base64 doorbell (`data.wire`) to wake killed/Dozed Android clients
 * without leaking external JSON dependencies into Dolphin-Server v2 core.
 */
'use strict';

const crypto = require('crypto');
const https = require('https');
const { SisoTcpClient } = require('../dist-ts/index.js');

const OAUTH_AUD = 'https://oauth2.googleapis.com/token';
const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';

function b64Url(input) {
  const b = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return b.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function loadServiceAccountFromEnv(env = process.env) {
  if (env.FCM_SERVICE_ACCOUNT_B64) {
    try {
      const p = JSON.parse(Buffer.from(env.FCM_SERVICE_ACCOUNT_B64.trim(), 'base64').toString('utf8'));
      if (p && p.project_id && p.client_email && p.private_key) return p;
    } catch (_) {}
  }
  if (env.FCM_SERVICE_ACCOUNT_JSON) {
    try {
      const p = JSON.parse(env.FCM_SERVICE_ACCOUNT_JSON.trim());
      if (p && p.project_id && p.client_email && p.private_key) return p;
    } catch (_) {}
  }
  if (env.FCM_PROJECT_ID && env.FCM_CLIENT_EMAIL && env.FCM_PRIVATE_KEY) {
    return {
      project_id: env.FCM_PROJECT_ID.trim(),
      client_email: env.FCM_CLIENT_EMAIL.trim(),
      private_key: env.FCM_PRIVATE_KEY.replace(/\\n/g, '\n'),
    };
  }
  return null;
}

function defaultHttpsPost(urlStr, headers, bodyStr, timeoutMs = 6000) {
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
    req.on('timeout', () => req.destroy(new Error('HTTPS timeout')));
    req.on('error', reject);
    req.write(bodyStr);
    req.end();
  });
}

class FcmDoorbellEdge {
  constructor(opts = {}) {
    this.creds = opts.creds || loadServiceAccountFromEnv(opts.env);
    this.httpPost = opts.httpPost || defaultHttpsPost;
    this.tokens = new Map(); // tenantHash -> Map<userId, Set<fcmToken>>
    this.accessToken = '';
    this.tokenExpiryMs = 0;
  }

  isConfigured() {
    return Boolean(this.creds && this.creds.project_id && this.creds.client_email && this.creds.private_key);
  }

  registerToken(tenantHash, userId, fcmToken) {
    if (!fcmToken) return;
    const th = Number(tenantHash);
    if (!this.tokens.has(th)) this.tokens.set(th, new Map());
    const uMap = this.tokens.get(th);
    const uid = String(userId);
    if (!uMap.has(uid)) uMap.set(uid, new Set());
    uMap.get(uid).add(String(fcmToken));
  }

  unregisterToken(tenantHash, userId, fcmToken) {
    const uMap = this.tokens.get(Number(tenantHash));
    if (!uMap) return;
    const set = uMap.get(String(userId));
    if (set) set.delete(String(fcmToken));
  }

  async mintAccessToken() {
    if (!this.isConfigured()) throw new Error('FCM_EDGE_UNCONFIGURED');
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.accessToken && Date.now() < this.tokenExpiryMs - 60000) return this.accessToken;

    const hdr = b64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const clm = b64Url(JSON.stringify({
      iss: this.creds.client_email,
      scope: FCM_SCOPE,
      aud: OAUTH_AUD,
      iat: nowSec,
      exp: nowSec + 3600,
    }));
    const signer = crypto.createSign('RSA-SHA256');
    signer.update(`${hdr}.${clm}`);
    const jwt = `${hdr}.${clm}.${b64Url(signer.sign(this.creds.private_key))}`;
    const body = `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${encodeURIComponent(jwt)}`;
    const res = await this.httpPost(OAUTH_AUD, { 'Content-Type': 'application/x-www-form-urlencoded' }, body);
    const parsed = JSON.parse(res.body || '{}');
    if (res.status !== 200 || !parsed.access_token) {
      throw new Error(`FCM OAuth2 failed (${res.status})`);
    }
    this.accessToken = parsed.access_token;
    this.tokenExpiryMs = Date.now() + Number(parsed.expires_in || 3600) * 1000;
    return this.accessToken;
  }

  buildSisoDoorbellWire(tenantSlug, entityName, channelCode, seq) {
    const raw = `S|200|1|doorbell\nN|channel|${Number(channelCode || 1)}\nK|tenant|${tenantSlug}\nK|entity|${entityName}\nN|seq|${Number(seq || 0)}\n`;
    return Buffer.from(raw, 'utf8').toString('base64');
  }

  async sendWakeDoorbell({ tenantHash, tenantSlug, userId, entityName, channelCode = 1, seq = 0 }) {
    const uMap = this.tokens.get(Number(tenantHash));
    const toks = uMap ? Array.from(uMap.get(String(userId)) || []) : [];
    if (!toks.length) return { sent: 0, pruned: 0 };

    const bearer = await this.mintAccessToken();
    const wireB64 = this.buildSisoDoorbellWire(tenantSlug, entityName, channelCode, seq);
    const fcmUrl = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(this.creds.project_id)}/messages:send`;

    let sent = 0;
    let pruned = 0;
    for (const tok of toks) {
      const envJson = JSON.stringify({
        message: {
          token: tok,
          android: { priority: 'HIGH', ttl: '60s' },
          data: { wire: wireB64, ch: String(channelCode) },
        },
      });
      const r = await this.httpPost(fcmUrl, { 'Content-Type': 'application/json', Authorization: `Bearer ${bearer}` }, envJson);
      if (r.status === 200) {
        sent++;
      } else if (r.status === 404 || r.status === 410 || (r.body && r.body.includes('UNREGISTERED'))) {
        this.unregisterToken(tenantHash, userId, tok);
        pruned++;
      }
    }
    return { sent, pruned };
  }
}

module.exports = { FcmDoorbellEdge, loadServiceAccountFromEnv, b64Url, SisoTcpClient };
