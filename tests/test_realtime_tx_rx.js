'use strict';
/**
 * test_realtime_tx_rx.js — Live TypeScript SDK -> SisoTcpClient -> C++ Daemon Push & SSE Proof
 *
 * Verifies:
 *   1. sdk.defineServerBlueprint().buildSession(tenant, SisoTcpClient).db.<entity>.*.exec()
 *   2. Instant unsolicited TX_STREAM push fanout on mutation (with strict tenant isolation!)
 *   3. Reliable TX_CMD push -> client automatic ACTION_ACK delivery
 *   4. HTTP Edge /rx/stream SSE live SISO push delivery
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { spawn } = require('child_process');

const tsReg = require('../dist-ts/reg_symbols.js');
const codec = require('../dist-ts/wire_codec.js');
const sdk = require('../dist-ts/schema_sdk.js');
const { SisoTcpClient } = require('../dist-ts/siso_client.js');

const SECRET = 'rt-e2e-secret-2083';
const TCP_PORT = 19093;
const HTTP_PORT = 18096;
const WAL_PATH = path.join(__dirname, '..', 'build', 'rt_e2e.wal');
const DPK2_PATH = path.join(__dirname, '..', 'build', 'rt_app.dpk2');

function makeToken(tenantSlug, roleBit, uid) {
  const nowSec = Math.floor(Date.now() / 1000);
  const raw = codec.encodeAuthClaims({
    userId: BigInt(uid),
    tenantHash: tsReg.tenantHashFor(tenantSlug),
    roleMask: 1n << BigInt(roleBit),
    permLow: 0xffn,
    permHigh: 0n,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 3600,
    sessionEpoch: 1,
  });
  const body = Buffer.from(raw).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest().toString('base64url');
  return `${body}.${sig}`;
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

  const bp = sdk.defineServerBlueprint({
    appName: 'Danphe Realtime Hub Test',
    capabilities: ['titan_kv', 'edge_http'],
    entities: {
      students: {
        adapter: 'titan_kv',
        fields: { name: { type: 'string', required: true }, grade: { type: 'int64' } },
        roles: { read: ['viewer', 'admin'], write: ['admin'] },
      },
    },
  });
  fs.writeFileSync(DPK2_PATH, bp.compileDpk2());

  const proc = spawn(path.join(__dirname, '..', 'build', 'dolphin_server_v2.exe'), [
    '--tcp', String(TCP_PORT), '--http', String(HTTP_PORT),
    '--wal', WAL_PATH, '--dpk2', DPK2_PATH, '--secret', SECRET,
  ]);

  let sseReq = null;
  const adminCli = new SisoTcpClient('127.0.0.1', TCP_PORT);
  const viewerCli = new SisoTcpClient('127.0.0.1', TCP_PORT);
  const otherTenantCli = new SisoTcpClient('127.0.0.1', TCP_PORT);

  try {
    await waitReady(proc);
    await Promise.all([adminCli.connect(), viewerCli.connect(), otherTenantCli.connect()]);

    const tokAdmin = makeToken('sch001', 3, 1);
    const tokViewer = makeToken('sch001', 0, 2);
    const tokOther = makeToken('sch002', 3, 3);
    assert.strictEqual(await adminCli.authenticate(tokAdmin), tsReg.ErrCode.OK);
    assert.strictEqual(await viewerCli.authenticate(tokViewer), tsReg.ErrCode.OK);
    assert.strictEqual(await otherTenantCli.authenticate(tokOther), tsReg.ErrCode.OK);

    const schAdmin = bp.buildSession('sch001', adminCli);
    const schViewer = bp.buildSession('sch001', viewerCli);
    const schOther = bp.buildSession('sch002', otherTenantCli);

    // Subscribe SSE client via HTTP Edge /rx/stream
    const sseChunks = [];
    await new Promise((resolve) => {
      sseReq = http.get(`http://127.0.0.1:${HTTP_PORT}/rx/stream?entity=students&token=${tokViewer}`, (res) => {
        assert.strictEqual(res.statusCode, 200);
        res.on('data', (d) => {
          sseChunks.push(d.toString('utf8'));
          if (sseChunks.join('').includes(':ok')) resolve();
        });
      });
    });

    // Subscribe TCP viewer (sch001) & otherTenant (sch002)
    const sch001Pushes = [];
    const sch002Pushes = [];
    const unsub1 = schViewer.rx.subscribe('students', 0, (pkt) => sch001Pushes.push(codec.decodeDbResponseHeader(pkt)));
    const unsub2 = schOther.rx.subscribe('students', 0, (pkt) => sch002Pushes.push(codec.decodeDbResponseHeader(pkt)));

    const receivedCmds = [];
    viewerCli.onTxCommand((cmdId, payload) => {
      receivedCmds.push({ cmdId, text: Buffer.from(payload.subarray(2)).toString('utf8') });
    });

    // Small settle so subscriptions arrive on C++ loop before mutation
    await new Promise((r) => setTimeout(r, 40));

    // 1. Named-Symbol SDK async PUT -> live TX_STREAM push + SSE push (isolated from sch002!)
    const putRes = await schAdmin.db.students.put({ name: 'Laxmi Prasad', grade: 10 }).exec();
    assert.strictEqual(putRes.header.status, tsReg.ErrCode.OK);
    assert.strictEqual(putRes.header.affected, 1);

    // 2. Named-Symbol SDK async FIND -> reads actual binary row back!
    const findRes = await schViewer.db.students.find({ where: { grade: { eq: 10 } } }).exec();
    assert.strictEqual(findRes.header.rowCount, 1);
    const nameField = findRes.rows[0].find((f) => f.fieldId === tsReg.fieldIdFor('name'));
    assert.strictEqual(Buffer.from(nameField.valBytes).toString('utf8'), 'Laxmi Prasad');

    // 3. Reliable TX_CMD push from Admin -> Viewer receives & auto-ACKs
    const cmdRes = await adminCli.dispatchTxCmd(tsReg.entityRegFor('students'), Buffer.from('PRINT_RECEIPT:44', 'utf8'));
    assert.strictEqual(cmdRes.status, tsReg.ErrCode.OK);
    await new Promise((r) => setTimeout(r, 60));

    assert.ok(sch001Pushes.length >= 1, 'Viewer in sch001 MUST receive live TX_STREAM push');
    assert.strictEqual(sch002Pushes.length, 0, 'Other tenant sch002 MUST receive 0 cross-tenant pushes');
    assert.ok(sseChunks.join('').includes('event: siso'), 'HTTP Edge SSE MUST stream live SISO delta');
    assert.strictEqual(receivedCmds.length, 1, 'Viewer MUST receive reliable TX_CMD');
    assert.strictEqual(receivedCmds[0].text, 'PRINT_RECEIPT:44');

    unsub1();
    unsub2();
    console.log('[PASS] Realtime Step 3 Test succeeded (TS async .exec() + Binary Rows + Coalesced TX_STREAM + Tenant Fence + TX_CMD ACK + HTTP SSE).');
  } finally {
    if (sseReq) sseReq.destroy();
    adminCli.close();
    viewerCli.close();
    otherTenantCli.close();
    proc.kill();
  }
}

run().catch((e) => {
  console.error('[RT E2E FAIL]', e);
  process.exit(1);
});
