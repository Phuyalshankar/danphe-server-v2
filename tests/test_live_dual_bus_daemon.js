'use strict';
/**
 * test_live_dual_bus_daemon.js — End-to-End Live TCP + HTTP Edge + Multi-DB Bridge Test
 *
 * Spawns build/dolphin_server_v2.exe on ephemeral localhost ports (TCP 19092, HTTP 18095)
 * and verifies real live socket behavior:
 *   1. Binary 48B HMAC AuthClaims -> TCP 'S','X' Auth
 *   2. TCP 'D','B' PUT/FIND + 'A','C' ACT_SAVE + Idempotency duplicate hit
 *   3. TCP Fault-Injection: trip BUS_B -> mirror read & WAL spool write -> recover BUS_B drain
 *   4. TCP Fault-Injection: trip BUS_A -> ACT_SAVE routed via BUS_B shared lane
 *   5. TCP 6B 'S','I' micro MCU ping + 32B TitanOpcode64 OP_ACK + RX_SUB_CTRL replay
 *   6. HTTP Edge GET /health, POST /siso, and POST /edge/webhook/pay HMAC verification
 *   7. Pooled DB AST bridge parameterized plan compilation (MySQL / Postgres / Mongo subGroup)
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');

const tsReg = require('../dist-ts/reg_symbols.js');
const codec = require('../dist-ts/wire_codec.js');
const sdk = require('../dist-ts/schema_sdk.js');
const dbBridge = require('../dist-ts/db_pool_bridge.js');

const SECRET = 'live-e2e-v2-hmac-secret-key';
const WEBHOOK_SECRET = 'live-e2e-v2-webhook-secret';
const TCP_PORT = 19092;
const HTTP_PORT = 18095;
const WAL_PATH = path.join(__dirname, '..', 'build', 'live_e2e_v2.wal');
const DPK2_PATH = path.join(__dirname, '..', 'build', 'live_app.dpk2');

function signClaimsToken(claims) {
  const raw = codec.encodeAuthClaims(claims);
  const body = Buffer.from(raw).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest().toString('base64url');
  return `${body}.${sig}`;
}

function sendHttp(method, reqPath, body = '', headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: HTTP_PORT,
      method,
      path: reqPath,
      headers: {
        'Content-Length': Buffer.byteLength(body),
        ...headers,
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

class TcpSisoClient {
  constructor(port) {
    this.port = port;
    this.buf = Buffer.alloc(0);
    this.sock = null;
  }
  connect() {
    return new Promise((resolve, reject) => {
      this.sock = net.createConnection({ host: '127.0.0.1', port: this.port }, resolve);
      this.sock.on('error', reject);
      this.sock.on('data', (d) => {
        this.buf = Buffer.concat([this.buf, d]);
        if (this.waiter) this.waiter();
      });
    });
  }
  async readBytes(n) {
    while (this.buf.length < n) {
      await new Promise((res) => { this.waiter = res; });
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }
  async rpc(reqId, reg, bodyBytes, flags = 0) {
    const pkt = codec.encodeSisoRpc({ reqId, reg, flags, status: 0, body: bodyBytes });
    this.sock.write(pkt);
    const hdrBuf = await this.readBytes(tsReg.SISO_RPC_HDR_BYTES);
    const partial = codec.decodeSisoRpc(Buffer.concat([hdrBuf, Buffer.alloc(0)]).subarray(0, 16));
    // Read remaining body bytes dynamically if bodyLen > 0
    const bodyLen = new DataView(hdrBuf.buffer, hdrBuf.byteOffset, hdrBuf.byteLength).getUint32(12, true);
    const body = bodyLen > 0 ? await this.readBytes(bodyLen) : new Uint8Array(0);
    return { ...partial, body };
  }
  async rpcSmart(reqId, reg, bodyBytes, flags = 0) {
    const pkt = codec.encodeSisoRpc({ reqId, reg, flags, status: 0, body: bodyBytes });
    this.sock.write(pkt);
    const hdrBuf = await this.readBytes(tsReg.SISO_RPC_HDR_BYTES);
    const dv = new DataView(hdrBuf.buffer, hdrBuf.byteOffset, hdrBuf.byteLength);
    const bodyLen = dv.getUint32(12, true);
    const body = bodyLen > 0 ? await this.readBytes(bodyLen) : new Uint8Array(0);
    return codec.decodeSisoRpc(Buffer.concat([hdrBuf, body]));
  }
  close() {
    if (this.sock) this.sock.end();
  }
}

async function waitForDaemonReady(proc) {
  return new Promise((resolve, reject) => {
    let out = '';
    const timer = setTimeout(() => reject(new Error('Timeout waiting for daemon READY: ' + out)), 5000);
    proc.stdout.on('data', (d) => {
      out += d.toString('utf8');
      if (out.includes('[READY]')) {
        clearTimeout(timer);
        resolve();
      }
    });
    proc.stderr.on('data', (d) => { out += d.toString('utf8'); });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Daemon exited early (${code}): ${out}`));
    });
  });
}

async function run() {
  for (const f of [WAL_PATH, WAL_PATH + '.db']) if (fs.existsSync(f)) fs.unlinkSync(f);

  // Compile a genuine binary .dpk2 package from TypeScript Named-Symbol SDK
  const liveBp = sdk.defineServerBlueprint({
    appName: 'Danphe School v2',
    capabilities: ['titan_kv', 'edge_http', 'pay_webhook'],
    entities: {
      students: {
        adapter: 'titan_kv',
        fields: { name: { type: 'string', required: true } },
        roles: { read: ['viewer', 'admin'], write: ['admin'] },
      },
      payments: {
        adapter: 'titan_kv',
        fields: { amount: { type: 'string' } },
        roles: { read: ['admin'], write: ['admin'] },
      },
    },
  });
  fs.writeFileSync(DPK2_PATH, liveBp.compileDpk2());

  const exePath = path.join(__dirname, '..', 'build', 'dolphin_server_v2.exe');
  const proc = spawn(exePath, [
    '--tcp', String(TCP_PORT),
    '--http', String(HTTP_PORT),
    '--workers', '4',
    '--wal', WAL_PATH,
    '--dpk2', DPK2_PATH,
    '--secret', SECRET,
    '--webhook', WEBHOOK_SECRET,
  ]);

  try {
    await waitForDaemonReady(proc);
    const nowSec = Math.floor(Date.now() / 1000);
    const sch001 = tsReg.tenantHashFor('sch001');
    const studentsReg = tsReg.entityRegFor('students');
    const token = signClaimsToken({
      userId: 1001n,
      tenantHash: sch001,
      roleMask: 1n << 3n, // ROLE_ADMIN
      permLow: 0xffn,
      permHigh: 0n,
      issuedAt: nowSec - 10,
      expiresAt: nowSec + 3600,
      sessionEpoch: 1,
    });

    // 1. Live TCP 'S','X' Auth -> PUT -> FIND -> ACT_SAVE -> Idempotency -> RX replay
    const cli = new TcpSisoClient(TCP_PORT);
    await cli.connect();

    const authRep = await cli.rpcSmart(1, tsReg.REG.AUTH_CTRL, Buffer.from(token, 'utf8'));
    assert.strictEqual(authRep.status, tsReg.ErrCode.OK, 'TCP Auth failed');

    // 1b. Verify .dpk2 RBAC enforcement on a viewer client (can read students, CANNOT write students!)
    const viewerToken = signClaimsToken({
      userId: 2002n,
      tenantHash: sch001,
      roleMask: 1n << 0n, // ROLE_VIEWER
      permLow: 0n,
      permHigh: 0n,
      issuedAt: nowSec - 10,
      expiresAt: nowSec + 3600,
      sessionEpoch: 1,
    });
    const cliViewer = new TcpSisoClient(TCP_PORT);
    await cliViewer.connect();
    assert.strictEqual((await cliViewer.rpcSmart(91, tsReg.REG.AUTH_CTRL, Buffer.from(viewerToken, 'utf8'))).status, tsReg.ErrCode.OK);
    const viewerPutPkt = codec.encodeDbRequest({
      op: tsReg.DbOp.PUT,
      adapter: tsReg.DbAdapter.TITAN_KV,
      entityReg: studentsReg,
      planId: 0,
      tenantHash: sch001,
      limit: 1,
      offset: 0,
      txFlags: 0,
      preds: [],
      muts: [{ fieldId: tsReg.fieldIdFor('name'), subGroup: 0, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: Buffer.from('Blocked', 'utf8') }],
    });
    const viewerDenied = await cliViewer.rpcSmart(92, tsReg.REG.DB_CTRL, viewerPutPkt);
    assert.strictEqual(viewerDenied.status, tsReg.ErrCode.ERR_UNAUTHORIZED, 'Viewer write MUST be blocked by .dpk2 RBAC');
    cliViewer.close();

    const putPkt = codec.encodeDbRequest({
      op: tsReg.DbOp.PUT,
      adapter: tsReg.DbAdapter.TITAN_KV,
      entityReg: studentsReg,
      planId: 0,
      tenantHash: sch001,
      limit: 1,
      offset: 0,
      txFlags: tsReg.DbTxFlags.EMIT_RX_DELTA,
      preds: [],
      muts: [{ fieldId: tsReg.fieldIdFor('name'), subGroup: 0, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: Buffer.from('Aarav', 'utf8') }],
    });
    const putRep = await cli.rpcSmart(2, tsReg.REG.DB_CTRL, putPkt);
    assert.strictEqual(putRep.status, tsReg.ErrCode.OK);
    const putDr = codec.decodeDbResponseHeader(putRep.body);
    assert.strictEqual(putDr.affected, 1);

    // 2. Trip BUS_B_DATA_DB -> write spools to BUS_WAL_SPOOL, read serves via BUS_SHARED_MIRROR!
    await cli.rpcSmart(3, tsReg.REG.BUS_FAILOVER_CTRL, Uint8Array.from([1])); // tripDataBus
    const failPutPkt = codec.encodeDbRequest({
      op: tsReg.DbOp.PUT,
      adapter: tsReg.DbAdapter.TITAN_KV,
      entityReg: studentsReg,
      planId: 0,
      tenantHash: sch001,
      limit: 1,
      offset: 0,
      txFlags: tsReg.DbTxFlags.EMIT_RX_DELTA,
      preds: [],
      muts: [{ fieldId: tsReg.fieldIdFor('name'), subGroup: 0, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: Buffer.from('Bikram', 'utf8') }],
    });
    const failPutRep = await cli.rpcSmart(4, tsReg.REG.DB_CTRL, failPutPkt);
    assert.strictEqual(failPutRep.status, tsReg.ErrCode.OK);
    assert.ok((failPutRep.flags & tsReg.DbTxFlags.SPOOLED_TO_WAL) !== 0, 'Expected SPOOLED_TO_WAL flag');

    const findPkt = codec.encodeDbRequest({
      op: tsReg.DbOp.FIND,
      adapter: tsReg.DbAdapter.TITAN_KV,
      entityReg: studentsReg,
      planId: 0,
      tenantHash: sch001,
      limit: 100,
      offset: 0,
      txFlags: 0,
      preds: [],
      muts: [],
    });
    const failFindRep = await cli.rpcSmart(5, tsReg.REG.DB_CTRL, findPkt);
    const failFindDr = codec.decodeDbResponseHeader(failFindRep.body);
    assert.strictEqual(failFindDr.rowCount, 2, 'Mirror read should return both rows during BUS_B outage');
    assert.ok((failFindRep.flags & tsReg.DbTxFlags.SERVED_VIA_MIRROR) !== 0);

    // Recover BUS_B -> drains 1 spooled write
    const recRep = await cli.rpcSmart(6, tsReg.REG.BUS_FAILOVER_CTRL, Uint8Array.from([2]));
    const recDr = codec.decodeDbResponseHeader(recRep.body);
    assert.strictEqual(recDr.seq, 1, 'Expected 1 WAL-spooled item drained upon recovery');

    // 3. Trip BUS_A_SERVER_CTRL -> ACT_SAVE runs cleanly via BUS_B lane!
    await cli.rpcSmart(7, tsReg.REG.BUS_FAILOVER_CTRL, Uint8Array.from([3]));
    const acBytes = codec.encodeActionFrame({
      actionOp: tsReg.ActionOpcode.ACT_SAVE,
      entityReg: studentsReg,
      fieldId: 0,
      tenantHash: sch001,
      recordId: 44,
      idemKey: 55555,
    });
    const actRep = await cli.rpcSmart(8, tsReg.REG.ACTION_CTRL, acBytes);
    const actDr = codec.decodeDbResponseHeader(actRep.body);
    assert.strictEqual(actDr.status, tsReg.ErrCode.OK);
    assert.strictEqual(actDr.latencyUs, tsReg.BusChannel.DATA_DB, 'Expected FAILOVER route via DATA_DB');
    await cli.rpcSmart(9, tsReg.REG.BUS_FAILOVER_CTRL, Uint8Array.from([4]));

    // 4. RX delta replay since seq 0
    const rxReq = new Uint8Array(10);
    const rxDv = new DataView(rxReq.buffer);
    rxDv.setUint32(0, sch001, true);
    rxDv.setUint16(4, studentsReg, true);
    rxDv.setUint32(6, 0, true);
    const rxRep = await cli.rpcSmart(10, tsReg.REG.RX_SUB_CTRL, rxReq);
    const rxDr = codec.decodeDbResponseHeader(rxRep.body);
    assert.ok(rxDr.rowCount >= 3, 'Expected >=3 RX deltas replayed');

    // 5. Micro 'S','I' (6B) + TitanOpcode64 (32B)
    const siPkt = codec.encodeMicroSi(0x02, 0x33, 900);
    cli.sock.write(siPkt);
    const siAck = await cli.readBytes(6);
    assert.strictEqual(codec.decodeMicroSi(siAck).val16, 900);

    const t64Pkt = codec.encodeTitanOpcode64({
      domain: tsReg.DOMAIN.SHARED_MIN + 1,
      parent: tsReg.REG.DISK_KV,
      subGroup: 0,
      slot: 1,
      op: 1,
      valType: tsReg.ValType.INT64,
      flags: 0,
      reqSeq: 1,
      valScalar: 4242n,
      payloadLen: 0,
    });
    cli.sock.write(t64Pkt);
    const t64Ack = codec.decodeTitanOpcode64(await cli.readBytes(32));
    assert.strictEqual(t64Ack.op, 7, 'Expected TitanOpcode64 OP_ACK=7');
    cli.close();

    // 6. HTTP Edge Tests: /health, /siso, & HMAC Webhook Verification
    const hRes = await sendHttp('GET', '/health');
    assert.strictEqual(hRes.status, 200);
    assert.ok(hRes.text.includes('S|200|1|dolphin-v2-dualbus'), 'Expected SISO1 /health');

    const sisoQ = await sendHttp('POST', '/siso', 'K|entity|students\nK|op|FIND\n', {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'text/x-siso',
    });
    assert.strictEqual(sisoQ.status, 200);
    assert.ok(sisoQ.text.includes('N|rows|3'), 'Expected 3 rows over HTTP SISO after drain + action: ' + sisoQ.text);

    const hookBody = 'K|tenant|sch001\nK|idem|90001\nK|amount|4500\n';
    const badHook = await sendHttp('POST', '/edge/webhook/pay', hookBody, { 'X-Dolphin-Sig': 'deadbeef' });
    assert.strictEqual(badHook.status, 403, 'Forged webhook HMAC MUST be rejected with 403');

    const validSig = crypto.createHmac('sha256', WEBHOOK_SECRET).update(hookBody).digest('hex');
    const okHook1 = await sendHttp('POST', '/edge/webhook/pay', hookBody, { 'X-Dolphin-Sig': validSig });
    assert.strictEqual(okHook1.status, 200);
    assert.ok(okHook1.text.includes('L|idempotentHit|0'));

    const okHook2 = await sendHttp('POST', '/edge/webhook/pay', hookBody, { 'X-Dolphin-Sig': validSig });
    assert.ok(okHook2.text.includes('L|idempotentHit|1'), 'Retry webhook MUST hit ACTION_IDEM_CACHE');

    // 7. Pooled Multi-DB AST Bridge Check (Postgres & Mongo subGroup)
    const fMap = new Map([[tsReg.fieldIdFor('classId'), 'classId'], [tsReg.fieldIdFor('city'), 'city']]);
    const pgReq = codec.decodeDbRequest(codec.encodeDbRequest({
      op: tsReg.DbOp.FIND,
      adapter: tsReg.DbAdapter.POSTGRES,
      entityReg: studentsReg,
      planId: 0,
      tenantHash: sch001,
      limit: 20,
      offset: 0,
      txFlags: 0,
      preds: [{ fieldId: tsReg.fieldIdFor('classId'), subGroup: 0, predOp: tsReg.PredOp.EQ, valType: tsReg.ValType.INT64, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 10) }],
      muts: [],
    }));
    const pgPlan = dbBridge.compileDbFrameToParameterizedPlan(pgReq, 'students', fMap);
    assert.strictEqual(pgPlan.statement, 'SELECT * FROM students WHERE tenant_hash = $1 AND classId = $2 LIMIT 20 OFFSET 0');
    assert.deepStrictEqual(pgPlan.params, [sch001, 10]);

    const mongoReq = codec.decodeDbRequest(codec.encodeDbRequest({
      op: tsReg.DbOp.PUT,
      adapter: tsReg.DbAdapter.MONGO,
      entityReg: studentsReg,
      planId: 0,
      tenantHash: sch001,
      limit: 1,
      offset: 0,
      txFlags: 0,
      preds: [],
      muts: [{ fieldId: tsReg.fieldIdFor('city'), subGroup: 2, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.STRING, 'Lalitpur') }],
    }));
    const mPlan = dbBridge.compileDbFrameToParameterizedPlan(mongoReq, 'students', fMap);
    assert.deepStrictEqual(mPlan.params[1], { g2: { city: 'Lalitpur' } });

    console.log('[PASS] Live E2E Dual-Bus Daemon Test succeeded (TCP SX/SI/Titan64 + HTTP Edge + Webhook HMAC + Mutual Failover + Multi-DB Pool AST).');
  } finally {
    proc.kill();
  }
}

run().catch((err) => {
  console.error('[LIVE E2E FAIL]', err);
  process.exit(1);
});
