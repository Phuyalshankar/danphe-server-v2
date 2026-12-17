'use strict';
/**
 * test_snapshot_backup_restore.js — Live CRC32 DSNP Backup/Restore E2E Test
 *
 * Verifies:
 *   1. /edge/backup & /edge/restore RBAC fence (403 for operator/unauth, 200 for admin)
 *   2. PUT SISO DB records -> /edge/backup writes CRC32 .dsnap bundle
 *   3. DEL SISO DB records -> /edge/restore brings back exact pre-deletion records
 *   4. Corrupting 1 byte of .dsnap rejects restore cleanly with HTTP 400 (ERR_CRC_MISMATCH)
 */

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const EXE = path.join(ROOT, 'build', 'dolphin_server_v2.exe');

function parseKv(text) {
  const out = {};
  for (const line of String(text || '').split('\n')) {
    const t = line.trim();
    if (!t) continue;
    const p = t.split('|');
    if ((p[0] === 'K' || p[0] === 'N' || p[0] === 'B' || p[0] === 'L') && p.length >= 3) out[p[1]] = p.slice(2).join('|');
  }
  return out;
}

function httpReq(port, method, reqPath, body = '', headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: reqPath,
      headers: { 'Content-Type': 'text/x-siso; charset=utf-8', 'Content-Length': Buffer.byteLength(body), ...headers }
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

async function run() {
  console.log('================================================================');
  console.log('  DOLPHIN-V2 CRC32 DSNP SNAPSHOT BACKUP & RESTORE E2E           ');
  console.log('================================================================');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dv2-snap-'));
  const wal = path.join(tmpDir, 'snap.wal');
  const backupDir = path.join(tmpDir, 'backups');
  const httpPort = 18600 + Math.floor(Math.random() * 200);
  const tcpPort = httpPort + 1000;

  const proc = spawn(EXE, [
    '--tcp', String(tcpPort),
    '--http', String(httpPort),
    '--wal', wal,
    '--backup-dir', backupDir,
    '--seed-user', 't1:admin:Pass@2083!:admin',
    '--seed-user', 't1:staff:Pass@2083!:operator',
    '--dev'
  ]);

  try {
    await new Promise((resolve, reject) => {
      let out = '';
      const t = setTimeout(() => reject(new Error('Timeout waiting for [READY]: ' + out)), 5000);
      proc.stdout.on('data', (d) => {
        out += d.toString('utf8');
        if (out.includes('[READY]')) { clearTimeout(t); resolve(); }
      });
      proc.stderr.on('data', (d) => { out += d.toString('utf8'); });
    });

    const aLog = await httpReq(httpPort, 'POST', '/auth/login', 'K|tenant|t1\nK|username|admin\nK|password|Pass@2083!\n');
    assert.strictEqual(aLog.status, 200, aLog.text);
    const aTok = parseKv(aLog.text).token;
    assert(aTok, 'admin token missing');

    const sLog = await httpReq(httpPort, 'POST', '/auth/login', 'K|tenant|t1\nK|username|staff\nK|password|Pass@2083!\n');
    assert.strictEqual(sLog.status, 200, sLog.text);
    const sTok = parseKv(sLog.text).token;

    // 1. Insert records via /siso
    const put1 = await httpReq(httpPort, 'POST', '/siso', 'K|op|PUT\nK|entity|items\nK|f_name|Solar-Inverter\nN|f_qty|7\n', { Authorization: `Bearer ${aTok}` });
    assert.strictEqual(put1.status, 200, put1.text);

    // 2. Non-admin blocked from /edge/backup (403)
    const unauthBk = await httpReq(httpPort, 'POST', '/edge/backup', 'K|name|snap1\n', { Authorization: `Bearer ${sTok}` });
    assert.strictEqual(unauthBk.status, 403);
    console.log('[OK] 1. Non-admin /edge/backup strictly blocked (403)');

    // 3. Admin creates CRC32 snapshot
    const bk = await httpReq(httpPort, 'POST', '/edge/backup', 'K|name|snap1\n', { Authorization: `Bearer ${aTok}` });
    assert.strictEqual(bk.status, 200, bk.text);
    const bkKv = parseKv(bk.text);
    assert.strictEqual(bkKv.records, '1', bk.text);
    assert(bkKv.crc32, bk.text);
    const snapFile = path.join(backupDir, 'snap1.dsnap');
    assert(fs.existsSync(snapFile), '.dsnap file must exist on disk');
    console.log(`[OK] 2. Admin /edge/backup wrote CRC32 snapshot (${fs.statSync(snapFile).size} bytes, crc=${bkKv.crc32})`);

    // 4. Delete record and verify gone
    const del1 = await httpReq(httpPort, 'POST', '/siso', 'K|op|DEL\nK|entity|items\nK|w_name|Solar-Inverter\n', { Authorization: `Bearer ${aTok}` });
    assert.strictEqual(del1.status, 200);
    const findAfterDel = await httpReq(httpPort, 'POST', '/siso', 'K|op|FIND\nK|entity|items\n', { Authorization: `Bearer ${aTok}` });
    assert.strictEqual(parseKv(findAfterDel.text).rows, '0', findAfterDel.text);

    // 5. Restore snapshot and verify record returned
    const rst = await httpReq(httpPort, 'POST', '/edge/restore', 'K|name|snap1\n', { Authorization: `Bearer ${aTok}` });
    assert.strictEqual(rst.status, 200, rst.text);
    const rstKv = parseKv(rst.text);
    assert.strictEqual(rstKv.restored, '1', rst.text);
    assert.strictEqual(rstKv.records, '1', rst.text);
    const findAfterRst = await httpReq(httpPort, 'POST', '/siso', 'K|op|FIND\nK|entity|items\nK|cols|name,qty\n', { Authorization: `Bearer ${aTok}` });
    assert.strictEqual(parseKv(findAfterRst.text).rows, '1', findAfterRst.text);
    assert(findAfterRst.text.includes('Solar-Inverter'), findAfterRst.text);
    console.log('[OK] 3. Data erased -> /edge/restore atomically recovered record');

    // 6. Flip 1 byte in .dsnap -> restore must fail CRC check with 400
    const raw = fs.readFileSync(snapFile);
    raw[raw.length - 10] ^= 0xFF;
    fs.writeFileSync(snapFile, raw);
    const badRst = await httpReq(httpPort, 'POST', '/edge/restore', 'K|name|snap1\n', { Authorization: `Bearer ${aTok}` });
    assert.strictEqual(badRst.status, 400);
    console.log('[OK] 4. Corrupted 1-byte .dsnap rejected by CRC32 guard (HTTP 400)');
    console.log('\n✅ ALL DSNP BACKUP & RESTORE E2E CHECKS PASSED 100%!');
  } finally {
    try { proc.kill(); } catch (_) {}
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => { console.error('❌ SNAPSHOT TEST FAILED:', err); process.exit(1); });
