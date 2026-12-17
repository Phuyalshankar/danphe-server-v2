'use strict';
/**
 * test_step4_auth_media_cron.js — Live Auth (scrypt Login/Refresh/Revoke),
 * Tenant-Fenced Media VDisk SHA-256 Store, and Fencing-Token Lease Locks Proof.
 */

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { spawn } = require('child_process');

const tsReg = require('../dist-ts/reg_symbols.js');
const codec = require('../dist-ts/wire_codec.js');
const { SisoTcpClient } = require('../dist-ts/siso_client.js');

const SECRET = 'step4-auth-media-cron-secret';
const TCP_PORT = 19094;
const HTTP_PORT = 18097;
const WAL_PATH = path.join(__dirname, '..', 'build', 'step4_e2e.wal');
const MEDIA_DIR = path.join(__dirname, '..', 'build', 'step4_media_vdisk');

function httpReq(method, reqPath, body = '', headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: HTTP_PORT,
      method,
      path: reqPath,
      headers: { 'Content-Length': Buffer.byteLength(body), ...headers },
    }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, buf: Buffer.concat(chunks), text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function parseSisoKvText(text) {
  const out = {};
  for (const line of text.split('\n')) {
    const p = line.split('|');
    if (p.length >= 3 && (p[0] === 'K' || p[0] === 'N')) out[p[1]] = p[2];
  }
  return out;
}

function waitReady(proc) {
  return new Promise((resolve, reject) => {
    let out = '';
    const t = setTimeout(() => reject(new Error('Timeout: ' + out)), 5000);
    proc.stdout.on('data', (d) => {
      out += d.toString('utf8');
      if (out.includes('[READY]')) { clearTimeout(t); resolve(); }
    });
    proc.stderr.on('data', (d) => { out += d.toString('utf8'); });
  });
}

async function run() {
  for (const f of [WAL_PATH, WAL_PATH + '.db']) if (fs.existsSync(f)) fs.unlinkSync(f);
  fs.rmSync(MEDIA_DIR, { recursive: true, force: true });

  const proc = spawn(path.join(__dirname, '..', 'build', 'dolphin_server_v2.exe'), [
    '--tcp', String(TCP_PORT), '--http', String(HTTP_PORT),
    '--wal', WAL_PATH,
    '--media-dir', MEDIA_DIR,
    '--seed-user', 'sch001:admin1:StrongPass#2083:admin',
    '--seed-user', 'sch002:admin2:OtherPass#2083:admin',
    '--secret', SECRET,
  ]);

  const cli1 = new SisoTcpClient('127.0.0.1', TCP_PORT);
  const cli2 = new SisoTcpClient('127.0.0.1', TCP_PORT);

  try {
    await waitReady(proc);

    // 1. scrypt Password Login -> Wrong password rejected 401 -> Right password issues Binary Claims Token
    const badLogin = await httpReq('POST', '/auth/login', 'K|tenant|sch001\nK|user|admin1\nK|pass|WrongPass\n');
    assert.strictEqual(badLogin.status, 401);

    const okLogin1 = await httpReq('POST', '/auth/login', 'K|tenant|sch001\nK|user|admin1\nK|pass|StrongPass#2083\n');
    assert.strictEqual(okLogin1.status, 200);
    const kv1 = parseSisoKvText(okLogin1.text);
    const tok1 = kv1.token;
    assert.ok(tok1 && tok1.includes('.'));

    const okLogin2 = await httpReq('POST', '/auth/login', 'K|tenant|sch002\nK|user|admin2\nK|pass|OtherPass#2083\n');
    assert.strictEqual(okLogin2.status, 200);
    const tok2 = parseSisoKvText(okLogin2.text).token;

    // 2. Refresh Token -> Works seamlessly
    const refRes = await httpReq('POST', '/auth/refresh', '', { Authorization: `Bearer ${tok1}` });
    assert.strictEqual(refRes.status, 200);
    const tok1Fresh = parseSisoKvText(refRes.text).token;
    assert.ok(tok1Fresh);

    // 3. Content-Addressed SHA-256 DISK_MEDIA Upload (sch001) + Verify Binary Bytes + Cross-Tenant Block (sch002)
    const sampleImg = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5, 6]);
    const upRes = await httpReq('POST', '/media/upload', sampleImg, { Authorization: `Bearer ${tok1Fresh}` });
    assert.strictEqual(upRes.status, 200);
    const shaHex = parseSisoKvText(upRes.text).sha256;
    assert.strictEqual(shaHex.length, 64);

    const getOwn = await httpReq('GET', `/media/get/${shaHex}`, '', { Authorization: `Bearer ${tok1Fresh}` });
    assert.strictEqual(getOwn.status, 200);
    assert.deepStrictEqual(getOwn.buf, sampleImg);

    const getOther = await httpReq('GET', `/media/get/${shaHex}`, '', { Authorization: `Bearer ${tok2}` });
    assert.strictEqual(getOther.status, 403, 'Cross-tenant DISK_MEDIA access MUST fail 403!');

    // Also test TCP DISK_MEDIA read via SisoTcpClient
    await Promise.all([cli1.connect(), cli2.connect()]);
    assert.strictEqual(await cli1.authenticate(tok1Fresh), tsReg.ErrCode.OK);
    assert.strictEqual(await cli2.authenticate(tok2), tsReg.ErrCode.OK);

    const tcpMediaReq = new Uint8Array(1 + 64);
    tcpMediaReq[0] = 2; // GET
    tcpMediaReq.set(Buffer.from(shaHex, 'utf8'), 1);
    const tcpMediaRep = codec.decodeSisoRpc(await cli1.sendRpc(codec.encodeSisoRpc({
      reqId: 501, reg: tsReg.REG.DISK_MEDIA, flags: tsReg.SisoRpcFlags.HAS_BODY, status: 0, body: tcpMediaReq,
    })));
    assert.strictEqual(tcpMediaRep.status, tsReg.ErrCode.OK);
    assert.deepStrictEqual(Buffer.from(tcpMediaRep.body), sampleImg);

    // 4. TIME_LEASE_LOCK (0x0520) Mutual Exclusion Fencing Token over TCP
    const lockBody = new Uint8Array(13);
    lockBody[0] = 1; // acquire
    const ldv = new DataView(lockBody.buffer);
    ldv.setUint32(1, 0x99887766, true);
    ldv.setBigUint64(5, 5000n, true);

    const acq1 = codec.decodeSisoRpc(await cli1.sendRpc(codec.encodeSisoRpc({
      reqId: 601, reg: tsReg.REG.TIME_LEASE_LOCK, flags: tsReg.SisoRpcFlags.HAS_BODY, status: 0, body: lockBody,
    })));
    const acq1Dr = codec.decodeDbResponseHeader(acq1.body);
    assert.strictEqual(acq1Dr.status, tsReg.ErrCode.OK);
    assert.ok(acq1Dr.seq >= 1, 'Expected non-zero fenceToken');

    // Second owner (cli2) MUST be blocked while cli1 holds live lease!
    const acq2 = codec.decodeSisoRpc(await cli2.sendRpc(codec.encodeSisoRpc({
      reqId: 602, reg: tsReg.REG.TIME_LEASE_LOCK, flags: tsReg.SisoRpcFlags.HAS_BODY, status: 0, body: lockBody,
    })));
    assert.strictEqual(acq2.status, tsReg.ErrCode.ERR_ACTION_IDEM_CONFLICT);

    // 5. Revoke All Sessions -> Old tok1Fresh rejected immediately with 401!
    const revRes = await httpReq('POST', '/auth/revoke', '', { Authorization: `Bearer ${tok1Fresh}` });
    assert.strictEqual(revRes.status, 200);
    const afterRev = await httpReq('GET', `/media/get/${shaHex}`, '', { Authorization: `Bearer ${tok1Fresh}` });
    assert.strictEqual(afterRev.status, 401, 'Revoked token MUST fail immediately with 401');

    console.log('[PASS] Step 4 Auth (scrypt Login/Refresh/Revoke), DISK_MEDIA SHA-256 Tenant Isolation, and TIME_LEASE_LOCK passed.');
  } finally {
    cli1.close();
    cli2.close();
    proc.kill();
    fs.rmSync(MEDIA_DIR, { recursive: true, force: true });
  }
}

run().catch((e) => {
  console.error('[STEP 4 E2E FAIL]', e);
  process.exit(1);
});
