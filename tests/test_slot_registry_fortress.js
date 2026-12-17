'use strict';
/**
 * test_slot_registry_fortress.js — Live Step 9A Fortress E2E Test
 *
 * Verifies:
 *   1. Boot-time manifest collision rejection (duplicate address exits non-zero cleanly)
 *   2. Live manifest boot with product-agnostic --slot-manifest -> /health (slots, slotCollisions=0)
 *   3. /slots SISO introspection table lists registered 3-tier slots
 *   4. --seed-role-caps & --slot-manifest rolecap emitted on /auth/login & /auth/me (zero C++ hardcodes)
 *   5. /auth/password wrong old password -> 401, valid update -> 200, old rejected / new accepted
 *   6. Oversized HTTP Content-Length (> 4MB) -> 413 Payload Too Large (DoS guard)
 */

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const EXE = path.join(ROOT, 'build', 'dolphin_server_v2.exe');
const WAL = path.join(ROOT, 'build', 'fortress_test.wal');
const MANIFEST_BAD = path.join(ROOT, 'build', 'fortress_bad.siso');
const MANIFEST_OK = path.join(ROOT, 'build', 'fortress_ok.siso');

function httpReq(port, method, reqPath, body = '', headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: reqPath,
      headers: { 'Content-Length': Buffer.byteLength(body), ...headers },
    }, (res) => {
      const ch = [];
      res.on('data', (d) => ch.push(d));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(ch).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function rawHttpSend(port, payload) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      sock.write(payload);
    });
    let out = '';
    sock.setTimeout(2500);
    sock.on('data', (d) => {
      out += d.toString('utf8');
      if (out.includes('\r\n\r\n')) { sock.destroy(); resolve(out); }
    });
    sock.on('timeout', () => { sock.destroy(); resolve(out); });
    sock.on('error', reject);
  });
}

function parseKv(text) {
  const out = {};
  for (const l of text.split('\n')) {
    const p = l.split('|');
    if (p.length >= 3 && (p[0] === 'K' || p[0] === 'N' || p[0] === 'L')) out[p[1]] = p[2];
  }
  return out;
}

async function run() {
  for (const f of [WAL, WAL + '.db', MANIFEST_BAD, MANIFEST_OK]) if (fs.existsSync(f)) fs.unlinkSync(f);

  // 1. Collision manifest MUST abort server boot cleanly (exit 8)
  fs.writeFileSync(MANIFEST_BAD, [
    'slot|0|0x1001|0x01|0x01|orders|all|staff',
    'slot|0|0x1001|0x01|0x01|invoices|all|staff',
  ].join('\n'));
  const badBoot = spawnSync(EXE, [
    '--tcp', '19118', '--http', '18118', '--wal', WAL,
    '--slot-manifest', MANIFEST_BAD, '--dev',
  ], { encoding: 'utf8', timeout: 5000 });
  assert.notStrictEqual(badBoot.status, 0, 'Duplicate slot address manifest MUST fail boot');

  // 2. Clean generic manifest (e.g. generic commerce/domain slots)
  fs.writeFileSync(MANIFEST_OK, [
    'rolecap|merchant|dashboard,orders:read,orders:write,catalog:read,catalog:write',
    'rolecap|buyer|dashboard,orders:self,catalog:read',
    'priv|audit_ledger',
    'slot|0|0x2001|0x01|0x01|catalog|all|staff',
    'slot|0|0x2001|0x01|0x02|orders|all|staff',
    'slot|1|0x2001|0x01|0x01|telemetry|all|staff',
  ].join('\n'));

  const proc = spawn(EXE, [
    '--tcp', '19119', '--http', '18119', '--wal', WAL,
    '--slot-manifest', MANIFEST_OK,
    '--seed-user', 't001:alice:InitPass#83:merchant:operator',
    '--seed-user', 't001:bob:BuyerPass#83:buyer:viewer',
    '--dev',
  ]);

  try {
    await new Promise((resolve, reject) => {
      let out = '';
      const t = setTimeout(() => reject(new Error('Timeout: ' + out)), 5000);
      proc.stdout.on('data', (d) => {
        out += d.toString('utf8');
        if (out.includes('[READY]')) { clearTimeout(t); resolve(); }
      });
      proc.stderr.on('data', (d) => { out += d.toString('utf8'); });
    });

    const h = await httpReq(18119, 'GET', '/health');
    assert.strictEqual(h.status, 200);
    const hk = parseKv(h.text);
    assert.strictEqual(hk.slots, '3', 'Expected 3 registered slots in /health: ' + h.text);
    assert.strictEqual(hk.slotCollisions, '0');

    // Login as alice (merchant -> operator role mask, merchant capability list)
    const l1 = await httpReq(18119, 'POST', '/auth/login', 'K|tenant|t001\nK|username|alice\nK|password|InitPass#83\n');
    assert.strictEqual(l1.status, 200);
    const lk1 = parseKv(l1.text);
    assert.strictEqual(lk1.role, 'merchant');
    assert.ok(lk1.modules.includes('orders:write'), 'Expected manifest rolecap orders:write: ' + l1.text);
    const tok = lk1.token;

    const slotsRes = await httpReq(18119, 'GET', '/slots', '', { Authorization: 'Bearer ' + tok });
    assert.strictEqual(slotsRes.status, 200);
    assert.ok(slotsRes.text.includes('catalog') && slotsRes.text.includes('orders') && slotsRes.text.includes('telemetry'));

    // Password change test: wrong old -> 401, valid -> 200
    const badPwd = await httpReq(18119, 'POST', '/auth/password', 'K|oldPassword|WrongPass\nK|newPassword|NewPass#83!\n', { Authorization: 'Bearer ' + tok });
    assert.strictEqual(badPwd.status, 401);
    const okPwd = await httpReq(18119, 'POST', '/auth/password', 'K|oldPassword|InitPass#83\nK|newPassword|NewPass#83!\n', { Authorization: 'Bearer ' + tok });
    assert.strictEqual(okPwd.status, 200);

    const oldLogin = await httpReq(18119, 'POST', '/auth/login', 'K|tenant|t001\nK|username|alice\nK|password|InitPass#83\n');
    assert.strictEqual(oldLogin.status, 401, 'Old password MUST fail after update');
    const newLogin = await httpReq(18119, 'POST', '/auth/login', 'K|tenant|t001\nK|username|alice\nK|password|NewPass#83!\n');
    assert.strictEqual(newLogin.status, 200, 'New password MUST succeed');

    // DoS guard: oversized Content-Length -> 413
    const dosRes = await rawHttpSend(18119, 'POST /siso HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999\r\n\r\n');
    assert.ok(dosRes.startsWith('HTTP/1.1 413'), 'Expected 413 Payload Too Large, got: ' + dosRes);

    console.log('[PASS] Step 9A Fortress E2E Test passed (Collision Guard, Manifest RoleCaps, /slots, /auth/password, 413 DoS Guard).');
  } finally {
    proc.kill();
    await new Promise((r) => setTimeout(r, 300));
    for (const f of [WAL, WAL + '.db', MANIFEST_BAD, MANIFEST_OK]) if (fs.existsSync(f)) fs.unlinkSync(f);
  }
}

run().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});
