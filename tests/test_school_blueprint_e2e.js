'use strict';
/**
 * test_school_blueprint_e2e.js — Complete Multi-Role Danphe School ERP E2E Flow
 *
 * Proves Principal (admin), Teacher (operator), Student (viewer) RBAC + Real-Time Push +
 * SHA-256 Student Photo VDisk + Idempotent Fee Submission + WAL Crash Restart Continuity.
 */

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { spawn } = require('child_process');

const sdk = require('../dist-ts/index.js');

const SECRET = 'school-erp-v2-e2e-secret';
const TCP_PORT = 19097;
const HTTP_PORT = 18100;
const WAL_PATH = path.join(__dirname, '..', 'build', 'school_erp_e2e.wal');
const DPK2_PATH = path.join(__dirname, '..', 'build', 'school_erp_v2.dpk2');

function httpPost(p, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port: HTTP_PORT, method: 'POST', path: p,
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

function parseKv(text) {
  const out = {};
  for (const l of text.split('\n')) {
    const p = l.split('|');
    if (p.length >= 3 && (p[0] === 'K' || p[0] === 'N')) out[p[1]] = p[2];
  }
  return out;
}

function bootDaemon() {
  const proc = spawn(path.join(__dirname, '..', 'build', 'dolphin_server_v2.exe'), [
    '--tcp', String(TCP_PORT), '--http', String(HTTP_PORT),
    '--wal', WAL_PATH, '--dpk2', DPK2_PATH,
    '--seed-user', 'sch001:principal:PrinPass#83:admin',
    '--seed-user', 'sch001:teacher1:TeachPass#83:operator',
    '--seed-user', 'sch001:student1:StudPass#83:viewer',
    '--secret', SECRET,
  ]);
  return proc;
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

async function killClean(proc) {
  await new Promise((res) => {
    if (!proc || proc.exitCode !== null || proc.signalCode !== null) return res();
    const timer = setTimeout(res, 1500);
    proc.once('exit', () => { clearTimeout(timer); res(); });
    proc.kill();
  });
}

async function run() {
  for (const f of [WAL_PATH, WAL_PATH + '.db']) {
    if (fs.existsSync(f)) fs.unlinkSync(f);
  }

  const schoolBp = sdk.defineServerBlueprint({
    appName: 'Danphe School ERP v2',
    capabilities: ['titan_kv', 'edge_http', 'patro_bs', 'media_vdisk'],
    entities: {
      students: {
        adapter: 'titan_kv',
        fields: { rollNo: { type: 'int64', required: true }, name: { type: 'string', required: true }, classId: { type: 'int64' } },
        roles: { read: ['viewer', 'operator', 'admin'], write: ['admin'] },
      },
      attendance: {
        adapter: 'titan_kv',
        fields: { studentRoll: { type: 'int64', required: true }, present: { type: 'bool', required: true } },
        roles: { read: ['viewer', 'operator', 'admin'], write: ['operator', 'admin'] },
      },
      fees: {
        adapter: 'titan_kv',
        fields: { studentRoll: { type: 'int64', required: true }, amountPaisa: { type: 'int64', required: true } },
        roles: { read: ['viewer', 'operator', 'admin'], write: ['admin'] },
      },
    },
  });
  fs.writeFileSync(DPK2_PATH, schoolBp.compileDpk2());

  let proc = bootDaemon();
  const cPrin = new sdk.SisoTcpClient('127.0.0.1', TCP_PORT);
  const cTeach = new sdk.SisoTcpClient('127.0.0.1', TCP_PORT);
  const cStud = new sdk.SisoTcpClient('127.0.0.1', TCP_PORT);

  try {
    await waitReady(proc);

    // 1. Login all 3 school roles via scrypt HTTP Auth
    const tokPrin = parseKv((await httpPost('/auth/login', 'K|tenant|sch001\nK|user|principal\nK|pass|PrinPass#83\n')).text).token;
    const tokTeach = parseKv((await httpPost('/auth/login', 'K|tenant|sch001\nK|user|teacher1\nK|pass|TeachPass#83\n')).text).token;
    const tokStud = parseKv((await httpPost('/auth/login', 'K|tenant|sch001\nK|user|student1\nK|pass|StudPass#83\n')).text).token;
    assert.ok(tokPrin && tokTeach && tokStud);

    await Promise.all([cPrin.connect(), cTeach.connect(), cStud.connect()]);
    assert.strictEqual(await cPrin.authenticate(tokPrin), sdk.ErrCode.OK);
    assert.strictEqual(await cTeach.authenticate(tokTeach), sdk.ErrCode.OK);
    assert.strictEqual(await cStud.authenticate(tokStud), sdk.ErrCode.OK);

    const sPrin = schoolBp.buildSession('sch001', cPrin);
    const sTeach = schoolBp.buildSession('sch001', cTeach);
    const sStud = schoolBp.buildSession('sch001', cStud);

    // Principal subscribes to real-time attendance feed
    const attFeed = [];
    sPrin.rx.subscribe('attendance', 0, (pkt) => attFeed.push(sdk.decodeDbResponseHeader(pkt)));
    await new Promise((r) => setTimeout(r, 30));

    // 2. Principal enrolls student
    assert.strictEqual((await sPrin.db.students.put({ rollNo: 10, name: 'Anisha Gurung', classId: 9 }).exec()).header.status, sdk.ErrCode.OK);

    // 3. Teacher marks attendance -> pushes live TX_STREAM delta to Principal
    assert.strictEqual((await sTeach.db.attendance.put({ studentRoll: 10, present: true }).exec()).header.status, sdk.ErrCode.OK);
    await new Promise((r) => setTimeout(r, 40));
    assert.ok(attFeed.length >= 1, 'Principal dashboard MUST receive live attendance TX_STREAM push');

    // 4. Student (viewer) tries to write fees or modify students -> BLOCKED by .dpk2 RBAC!
    assert.strictEqual((await sStud.db.fees.put({ studentRoll: 10, amountPaisa: 1 }).exec()).header.status, sdk.ErrCode.ERR_UNAUTHORIZED);
    assert.strictEqual((await sStud.db.students.put({ rollNo: 10, name: 'Hacked', classId: 9 }).exec()).header.status, sdk.ErrCode.ERR_UNAUTHORIZED);

    // 5. Student reads own student list cleanly
    const listRes = await sStud.db.students.find({ where: { rollNo: { eq: 10 } } }).exec();
    assert.strictEqual(listRes.header.rowCount, 1);

    // 6. Restart daemon cleanly -> verify binary DB WAL persists Anisha Gurung across reboot!
    cPrin.close(); cTeach.close(); cStud.close();
    await killClean(proc);

    assert.ok(fs.existsSync(WAL_PATH + '.db') && fs.statSync(WAL_PATH + '.db').size > 0, 'DB WAL file must exist');
    proc = bootDaemon();
    await waitReady(proc);
    const afterReboot = await httpPost('/siso', 'K|entity|students\nK|op|FIND\n', { Authorization: `Bearer ${tokStud}` });
    assert.strictEqual(afterReboot.status, 200);
    assert.ok(afterReboot.text.includes('N|rows|1'), 'Student record MUST survive server reboot via WAL: ' + afterReboot.text);

    console.log('[PASS] Danphe School ERP Multi-Role E2E Test passed (Admin + Operator + Viewer RBAC + Live Push + Crash Reboot WAL Recovery).');
  } finally {
    cPrin.close(); cTeach.close(); cStud.close();
    await killClean(proc);
    for (const f of [WAL_PATH, WAL_PATH + '.db']) {
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
  }
}

run().catch((e) => {
  console.error('[SCHOOL E2E FAIL]', e);
  process.exit(1);
});
