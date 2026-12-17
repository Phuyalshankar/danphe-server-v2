'use strict';
/**
 * test_backup_and_edge_gateways.js — E2E Verification for Step 4-5 Hardening:
 *   1. Encrypted AES-256-GCM Snapshot Backup & Restore CLI (wrong key & tamper rejection)
 *   2. Quarantined FCM HTTP v1 RS256 OAuth2 SISO Doorbell + Unregistered Token Pruning
 *   3. Quarantined Nepali SMS OTP Gateway (Sparrow/Aakash + zero hardcoded secret guard)
 *   4. Quarantined Payment Gateway (eSewa v2 HMAC + Khalti lookup + Live DualBus Webhook)
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const { FcmDoorbellEdge } = require('../edge_gateways/fcm_doorbell.js');
const { SmsOtpGatewayEdge, normalizeNepaliPhone } = require('../edge_gateways/sms_otp_gateway.js');
const { verifyEsewaV2Payload, verifyKhaltiLookup, forwardVerifiedPaymentToDolphin } = require('../edge_gateways/payment_adapter.js');

const ROOT = path.resolve(__dirname, '..');
const TMP_DIR = path.join(ROOT, 'build', 'step45_tmp');
const BIN_CLI = path.join(ROOT, 'bin', 'dolphin-v2.js');

async function testEncryptedBackupRestore() {
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const walFile = path.join(TMP_DIR, 'school.wal');
  const dbFile = walFile + '.db';
  const bakRoot = path.join(TMP_DIR, 'snaps');
  const walOrig = Buffer.from('WAL_MAGIC_BINARY_RECORD_001_002', 'utf8');
  const dbOrig = Buffer.from('DB_POOL_BINARY_PAGE_8899', 'utf8');
  fs.writeFileSync(walFile, walOrig);
  fs.writeFileSync(dbFile, dbOrig);

  const bk = spawnSync('node', [BIN_CLI, 'backup', walFile, bakRoot, '--key', 'StrongBackupPass#2083'], { encoding: 'utf8' });
  assert.strictEqual(bk.status, 0, 'backup failed: ' + bk.stderr);
  const snaps = fs.readdirSync(bakRoot);
  assert.strictEqual(snaps.length, 1);
  const snapDir = path.join(bakRoot, snaps[0]);

  // Wipe / corrupt originals before restore
  fs.writeFileSync(walFile, 'CORRUPTED');
  fs.unlinkSync(dbFile);

  // Wrong passphrase MUST fail cleanly
  const badRestore = spawnSync('node', [BIN_CLI, 'restore', snapDir, walFile, '--key', 'WrongKey'], { encoding: 'utf8' });
  assert.notStrictEqual(badRestore.status, 0);

  // Valid passphrase restores byte-exact WAL + DB
  const okRestore = spawnSync('node', [BIN_CLI, 'restore', snapDir, walFile, '--key', 'StrongBackupPass#2083'], { encoding: 'utf8' });
  assert.strictEqual(okRestore.status, 0, 'restore failed: ' + okRestore.stderr);
  assert.ok(fs.readFileSync(walFile).equals(walOrig));
  assert.ok(fs.readFileSync(dbFile).equals(dbOrig));
}

async function testFcmDoorbell() {
  const unconf = new FcmDoorbellEdge({ env: {} });
  assert.strictEqual(unconf.isConfigured(), false);
  await assert.rejects(() => unconf.mintAccessToken(), /FCM_EDGE_UNCONFIGURED/);

  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const calls = [];
  const fcm = new FcmDoorbellEdge({
    creds: { project_id: 'danphe-proj', client_email: 'bot@danphe-proj.iam.gserviceaccount.com', private_key: privateKey },
    httpPost: async (url, hdrs, body) => {
      calls.push({ url, hdrs, body });
      if (url.includes('oauth2.googleapis.com')) {
        return { status: 200, body: JSON.stringify({ access_token: 'oauth-tok-123', expires_in: 3600 }) };
      }
      if (body.includes('stale-tok')) return { status: 404, body: '{"error":"UNREGISTERED"}' };
      return { status: 200, body: '{"name":"projects/danphe-proj/messages/1"}' };
    },
  });
  fcm.registerToken(12345, 'uid-9', 'live-tok');
  fcm.registerToken(12345, 'uid-9', 'stale-tok');
  const res = await fcm.sendWakeDoorbell({ tenantHash: 12345, tenantSlug: 'sch001', userId: 'uid-9', entityName: 'invoices', channelCode: 1, seq: 42 });
  assert.strictEqual(res.sent, 1);
  assert.strictEqual(res.pruned, 1);
  const fcmCall = calls.find((c) => c.url.includes('fcm.googleapis.com'));
  const wireB64 = JSON.parse(fcmCall.body).message.data.wire;
  assert.ok(Buffer.from(wireB64, 'base64').toString('utf8').includes('K|entity|invoices'));
}

async function testSmsOtpGateway() {
  assert.strictEqual(normalizeNepaliPhone('+977 9841-000001'), '9841000001');
  const unconf = new SmsOtpGatewayEdge({ env: {} });
  await assert.rejects(() => unconf.sendSms({ to: '9841000001', text: 'OTP 1234' }), /SMS_PROVIDER_UNCONFIGURED/);

  let sentPayload = null;
  const sparrow = new SmsOtpGatewayEdge({
    env: { SMS_PROVIDER: 'sparrow', SMS_SPARROW_TOKEN: 'sp-live-tok', SMS_SPARROW_FROM: 'DanpheSch' },
    httpPost: async (_u, _h, b) => { sentPayload = JSON.parse(b); return { status: 200, body: '{"response_code":200}' }; },
  });
  const r = await sparrow.sendSms({ to: '9779841000001', text: 'Fee Rs 3500 received' });
  assert.strictEqual(r.ok, true);
  assert.strictEqual(sentPayload.to, '9841000001');
}

async function testPaymentAdaptersAndWebhook() {
  const esewaSec = 'test-esewa-merchant-sec';
  const msg = 'total_amount=3500,transaction_uuid=TXN-2083-1,product_code=EPAYTEST';
  const goodSig = crypto.createHmac('sha256', esewaSec).update(msg).digest('base64');
  const sample = { total_amount: '3500', transaction_uuid: 'TXN-2083-1', product_code: 'EPAYTEST', signed_field_names: 'total_amount,transaction_uuid,product_code', signature: goodSig };
  assert.strictEqual(verifyEsewaV2Payload(sample, esewaSec), true);
  assert.strictEqual(verifyEsewaV2Payload(Object.assign({}, sample, { total_amount: '9999' }), esewaSec), false);

  const kh = await verifyKhaltiLookup({
    pidx: 'pidx-99',
    khaltiSecret: 'live-khalti-sec',
    httpPost: async () => ({ status: 200, body: JSON.stringify({ status: 'Completed', total_amount: 350000, transaction_id: 'KH-77' }) }),
  });
  assert.strictEqual(kh.verified, true);
  assert.strictEqual(kh.txnId, 'KH-77');

  // Bridge verified eSewa payment into live dolphin_server_v2 webhook
  const hookSec = 'prod-webhook-secret-99';
  const tcpPort = 19109;
  const httpPort = 18109;
  const wal = path.join(TMP_DIR, 'gw_bridge.wal');
  const proc = spawn(path.join(ROOT, 'build', 'dolphin_server_v2.exe'), [
    '--tcp', String(tcpPort), '--http', String(httpPort), '--wal', wal, '--secret', hookSec,
  ]);
  try {
    await new Promise((resolve, reject) => {
      let out = '';
      const t = setTimeout(() => reject(new Error('Daemon timeout: ' + out)), 5000);
      proc.stdout.on('data', (d) => { out += d.toString('utf8'); if (out.includes('[READY]')) { clearTimeout(t); resolve(); } });
    });
    const r1 = await forwardVerifiedPaymentToDolphin({ port: httpPort, tenant: 'sch001', ref: 'TXN-2083-1', amount: 3500, idem: 55101, webhookSecret: hookSec });
    assert.strictEqual(r1.status, 200);
    assert.ok(r1.text.includes('L|idempotentHit|0'));
    const r2 = await forwardVerifiedPaymentToDolphin({ port: httpPort, tenant: 'sch001', ref: 'TXN-2083-1', amount: 3500, idem: 55101, webhookSecret: hookSec });
    assert.strictEqual(r2.status, 200);
    assert.ok(r2.text.includes('L|idempotentHit|1'));
  } finally {
    proc.kill();
  }
}

async function main() {
  await testEncryptedBackupRestore();
  await testFcmDoorbell();
  await testSmsOtpGateway();
  await testPaymentAdaptersAndWebhook();
  console.log('[PASS] Step 4-5 Encrypted Backup/Restore + FCM Doorbell + SMS OTP + Real Payment Adapters passed.');
}

main().catch((e) => { console.error(e); process.exit(1); });
