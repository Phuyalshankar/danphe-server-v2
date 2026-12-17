'use strict';
/**
 * audit_server_contract.js — Normative Mechanical Contract Auditor for Dolphin-Server v2
 *
 * Modeled on D:\danphe-native-pro\test\audit_wire_contract.js.
 * Uses deterministic character scanning (Zero RegExp / Zero JSON parsing) to verify:
 *   1. C++17 include/server_reg_symbols.hpp === TS dist-ts/reg_symbols.js (1:1 parity)
 *   2. register-plan/*.md documents cover every symbol hex value
 *   3. Governance checks (<= 1000 lines, Zero JSON/RegExp in core src/ts)
 *   4. Round-trip + negative corruption tests on TitanOpcode64, .dpk2, SI, SX, DB, DR, AC, AuthClaims
 *   5. Named-Symbol TypeScript SDK compilation -> .dpk2 + SISO-RPC execution roundtrip
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const HPP_PATH = path.join(ROOT, 'include', 'server_reg_symbols.hpp');
const PLAN_DIR = path.join(ROOT, 'register-plan');
const SRC_TS_DIR = path.join(ROOT, 'src', 'ts');

const tsReg = require(path.join(ROOT, 'dist-ts', 'reg_symbols.js'));
const codec = require(path.join(ROOT, 'dist-ts', 'wire_codec.js'));
const sdk = require(path.join(ROOT, 'dist-ts', 'schema_sdk.js'));

let checks = 0;
function ok(cond, msg) {
  checks++;
  if (!cond) throw new Error(`[AUDIT FAIL] ${msg}`);
}

function stripTrailingU(s) {
  let end = s.length;
  while (end > 0 && (s[end - 1] === 'u' || s[end - 1] === 'U' || s[end - 1] === ';')) end--;
  return s.slice(0, end).trim();
}

function parseIntLiteral(raw) {
  const clean = stripTrailingU(raw);
  if (clean.startsWith('0x') || clean.startsWith('0X')) return Number(BigInt(clean));
  return Number(clean);
}

// 1. Deterministic Zero-Regex Parser for include/server_reg_symbols.hpp
function parseCppHeader(text) {
  const lines = text.split('\n');
  const constants = new Map();
  const enums = new Map();
  let curEnum = null;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i].trim();
    const commentIdx = rawLine.indexOf('//');
    const line = (commentIdx >= 0 ? rawLine.slice(0, commentIdx) : rawLine).trim();
    if (!line) continue;

    if (line.startsWith('enum class ')) {
      const colonIdx = line.indexOf(':');
      curEnum = line.slice('enum class '.length, colonIdx).trim();
      enums.set(curEnum, new Map());
      continue;
    }
    if (curEnum !== null) {
      if (line.startsWith('}')) {
        curEnum = null;
        continue;
      }
      const eq = line.indexOf('=');
      if (eq > 0) {
        const k = line.slice(0, eq).trim();
        let valStr = line.slice(eq + 1).trim();
        if (valStr.endsWith(',')) valStr = valStr.slice(0, -1).trim();
        enums.get(curEnum).set(k, parseIntLiteral(valStr));
      }
      continue;
    }

    if (line.startsWith('inline constexpr ')) {
      const eq = line.indexOf('=');
      if (eq > 0) {
        const lhs = line.slice(0, eq).trim();
        const parts = lhs.split(' ').filter(Boolean);
        const name = parts[parts.length - 1];
        const rhs = line.slice(eq + 1).trim();
        constants.set(name, parseIntLiteral(rhs));
      }
    }
  }
  return { constants, enums };
}

function auditCppVsTsParity() {
  const hppText = fs.readFileSync(HPP_PATH, 'utf8');
  const { constants, enums } = parseCppHeader(hppText);

  // Verify top-level protocol constants
  const protoMap = {
    PROTOCOL_VER: tsReg.PROTOCOL_VER,
    TITAN64_BYTES: tsReg.TITAN64_BYTES,
    DPK2_HDR_BYTES: tsReg.DPK2_HDR_BYTES,
    MICRO_SI_BYTES: tsReg.MICRO_SI_BYTES,
    SISO_RPC_HDR_BYTES: tsReg.SISO_RPC_HDR_BYTES,
    DB_REQ_HDR_BYTES: tsReg.DB_REQ_HDR_BYTES,
    DB_RES_HDR_BYTES: tsReg.DB_RES_HDR_BYTES,
    ACTION_HDR_BYTES: tsReg.ACTION_HDR_BYTES,
    AUTH_CLAIMS_BYTES: tsReg.AUTH_CLAIMS_BYTES,
  };
  for (const [k, v] of Object.entries(protoMap)) {
    ok(constants.get(k) === v, `Constant parity mismatch ${k}: C++=${constants.get(k)} TS=${v}`);
  }

  for (const [k, v] of Object.entries(tsReg.DOMAIN)) {
    const cppName = `DOMAIN_${k}`;
    ok(constants.get(cppName) === v, `Domain parity mismatch ${cppName}`);
  }
  for (const [k, v] of Object.entries(tsReg.BANK)) {
    const cppName = `BANK_${k}`;
    ok(constants.get(cppName) === v, `Bank parity mismatch ${cppName}`);
  }
  for (const [k, v] of Object.entries(tsReg.REG)) {
    ok(constants.get(k) === v, `Register parity mismatch ${k}: C++=${constants.get(k)} TS=${v}`);
  }

  const enumPairs = [
    ['ActionOpcode', tsReg.ActionOpcode],
    ['DbOp', tsReg.DbOp],
    ['DbAdapter', tsReg.DbAdapter],
    ['PredOp', tsReg.PredOp],
    ['AggOp', tsReg.AggOp],
    ['ValType', tsReg.ValType],
    ['SisoRpcFlags', tsReg.SisoRpcFlags],
    ['BusChannel', tsReg.BusChannel],
    ['BusState', tsReg.BusState],
    ['DbTxFlags', tsReg.DbTxFlags],
    ['CapMask', tsReg.CapMask],
    ['ErrCode', tsReg.ErrCode],
  ];
  for (const [eName, tsObj] of enumPairs) {
    const cppMap = enums.get(eName);
    ok(cppMap instanceof Map, `Missing C++ enum ${eName}`);
    for (const [k, v] of Object.entries(tsObj)) {
      const cppKey = (eName === 'SisoRpcFlags' && k === 'TX_CMD_ACK')
        ? 'TX_CMD_ACK'
        : (eName === 'ErrCode' && k === 'ERR_BAD_VERSION_RSVD')
          ? 'ERR_BAD_VERSION_RSVD'
          : k;
      ok(cppMap.get(cppKey) === v, `Enum ${eName}.${k}: C++=${cppMap.get(cppKey)} TS=${v}`);
    }
    ok(cppMap.size === Object.keys(tsObj).length, `Enum ${eName} count mismatch C++=${cppMap.size} TS=${Object.keys(tsObj).length}`);
  }

  // Verify Spec Docs mention every register symbol
  const allPlanText = fs.readdirSync(PLAN_DIR)
    .filter((f) => f.endsWith('.md'))
    .map((f) => fs.readFileSync(path.join(PLAN_DIR, f), 'utf8'))
    .join('\n');

  for (const sym of Object.keys(tsReg.REG)) {
    ok(allPlanText.includes(sym), `Register symbol "${sym}" undocumented in register-plan/`);
  }
  for (const op of Object.keys(tsReg.ActionOpcode)) {
    ok(allPlanText.includes(op), `ActionOpcode "${op}" undocumented in register-plan/`);
  }
}

function collectFiles(dir, ext) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...collectFiles(full, ext));
    else if (ent.name.endsWith(ext)) out.push(full);
  }
  return out;
}

function auditGovernanceRules() {
  const includeFiles = collectFiles(path.join(ROOT, 'include'), '.hpp');
  const tsFiles = collectFiles(SRC_TS_DIR, '.ts');
  const codeFiles = [...includeFiles, ...tsFiles, __filename];
  for (const fp of codeFiles) {
    const text = fs.readFileSync(fp, 'utf8');
    const lines = text.split('\n').length;
    ok(lines <= 1000, `Rule #3 line limit (>1000): ${fp} has ${lines} lines`);
  }

  for (const fp of includeFiles) {
    const text = fs.readFileSync(fp, 'utf8');
    ok(!text.includes('mini_json.hpp') && !text.includes('nlohmann'), `Rule #2 Zero-JSON violation in C++ ${path.basename(fp)}`);
    ok(!text.includes('<regex>'), `Rule #2 Zero-Regex violation in C++ ${path.basename(fp)}`);
  }

  for (const fp of tsFiles) {
    const text = fs.readFileSync(fp, 'utf8');
    ok(!text.includes('JSON.stringify') && !text.includes('JSON.parse'), `Rule #2 Zero-JSON violation in ${path.basename(fp)}`);
    ok(!text.includes('new RegExp('), `Rule #2 Zero-Regex violation in ${path.basename(fp)}`);
  }
}

function auditWireRoundtrips() {
  // 1. TitanOpcode64 (32B)
  const t64 = codec.encodeTitanOpcode64({
    domain: tsReg.DOMAIN.SHARED_MIN + 42,
    parent: tsReg.REG.DB_CTRL,
    subGroup: 2,
    slot: 7,
    op: 1,
    valType: tsReg.ValType.INT64,
    flags: 3,
    reqSeq: 999,
    valScalar: 1234567890123n,
    payloadLen: 0,
  });
  ok(t64.byteLength === 32, 'TitanOpcode64 length must be 32B');
  const d64 = codec.decodeTitanOpcode64(t64);
  ok(d64.domain === tsReg.DOMAIN.SHARED_MIN + 42 && d64.valScalar === 1234567890123n, 'TitanOpcode64 roundtrip');
  const badT64 = new Uint8Array(t64);
  badT64[31] = 0x01;
  assert.throws(() => codec.decodeTitanOpcode64(badT64), (e) => e.code === tsReg.ErrCode.ERR_BAD_VERSION_RSVD);
  checks++;

  // 2. .dpk2 Container (32B header + CRC32)
  const rawPayload = Buffer.from('SISO_BLUEPRINT_BIN', 'utf8');
  const dpk = codec.encodeDpk2({ flags: 1, entityCount: 5, planCount: 2, payload: rawPayload });
  const dpkOut = codec.decodeDpk2(dpk);
  ok(dpkOut.entityCount === 5 && dpkOut.planCount === 2, 'DPK2 roundtrip');
  const corruptDpk = new Uint8Array(dpk);
  corruptDpk[corruptDpk.length - 1] ^= 0xff;
  assert.throws(() => codec.decodeDpk2(corruptDpk), (e) => e.code === tsReg.ErrCode.ERR_CRC_MISMATCH);
  checks++;
  const badRsvdDpk = new Uint8Array(dpk);
  badRsvdDpk[25] = 0x77;
  assert.throws(() => codec.decodeDpk2(badRsvdDpk), (e) => e.code === tsReg.ErrCode.ERR_BAD_VERSION_RSVD);
  checks++;

  // 3. Micro 'S','I' (6B)
  const si = codec.encodeMicroSi(0x02, 0x10, 420);
  ok(si.byteLength === 6, 'Micro SI length must be 6B');
  const dsi = codec.decodeMicroSi(si);
  ok(dsi.bus === 0x02 && dsi.regLo === 0x10 && dsi.val16 === 420, 'SI roundtrip');

  // 4. TCP SISO-RPC 'S','X' (16B)
  const sx = codec.encodeSisoRpc({
    reqId: 88,
    reg: tsReg.REG.TX_CMD_CTRL,
    flags: tsReg.SisoRpcFlags.TX_CMD_ACK | tsReg.SisoRpcFlags.HAS_BODY,
    status: 0,
    body: Uint8Array.from([1, 2, 3, 4]),
  });
  const dsx = codec.decodeSisoRpc(sx);
  ok(dsx.reqId === 88 && dsx.reg === tsReg.REG.TX_CMD_CTRL && dsx.body.byteLength === 4, 'SX roundtrip');
  const badSx = new Uint8Array(sx);
  badSx[9] = 0x01;
  assert.throws(() => codec.decodeSisoRpc(badSx), (e) => e.code === tsReg.ErrCode.ERR_BAD_VERSION_RSVD);
  checks++;

  // 5. DB Request 'D','B' & Response 'D','R' (Mongo subGroup + Timescale + SQL)
  const dbReq = codec.encodeDbRequest({
    op: tsReg.DbOp.FIND,
    adapter: tsReg.DbAdapter.MONGO,
    entityReg: tsReg.entityRegFor('students'),
    planId: 0,
    tenantHash: tsReg.tenantHashFor('sch001'),
    limit: 50,
    offset: 10,
    txFlags: tsReg.DbTxFlags.EMIT_RX_DELTA,
    preds: [{
      fieldId: tsReg.fieldIdFor('city'),
      subGroup: 2,
      predOp: tsReg.PredOp.EQ,
      valType: tsReg.ValType.STRING,
      valBytes: Buffer.from('Kathmandu', 'utf8'),
    }],
    muts: [],
  });
  const dDb = codec.decodeDbRequest(dbReq);
  ok(dDb.adapter === tsReg.DbAdapter.MONGO && dDb.preds.length === 1 && dDb.preds[0].subGroup === 2, 'DB roundtrip');
  const badDb = new Uint8Array(dbReq);
  badDb[22] = 0x09;
  assert.throws(() => codec.decodeDbRequest(badDb), (e) => e.code === tsReg.ErrCode.ERR_BAD_VERSION_RSVD);
  checks++;

  const dr = codec.encodeDbResponseHeader({ status: tsReg.ErrCode.OK, seq: 105, rowCount: 12, affected: 1, latencyUs: 190 });
  const ddr = codec.decodeDbResponseHeader(dr);
  ok(ddr.seq === 105 && ddr.rowCount === 12 && ddr.latencyUs === 190, 'DR roundtrip');

  // 6. Action Frame 'A','C' (20B) & AuthClaims (48B)
  const ac = codec.encodeActionFrame({
    actionOp: tsReg.ActionOpcode.ACT_SAVE,
    entityReg: tsReg.entityRegFor('fees'),
    fieldId: tsReg.fieldIdFor('paid'),
    tenantHash: tsReg.tenantHashFor('sch001'),
    recordId: 77,
    idemKey: 0xabcd1234,
  });
  const dac = codec.decodeActionFrame(ac);
  ok(dac.actionOp === tsReg.ActionOpcode.ACT_SAVE && dac.idemKey === 0xabcd1234, 'AC roundtrip');

  const claims = codec.encodeAuthClaims({
    userId: 5001n,
    tenantHash: tsReg.tenantHashFor('sch001'),
    roleMask: 0x08n,
    permLow: 0xffn,
    permHigh: 0n,
    issuedAt: 1700000000,
    expiresAt: 1700003600,
    sessionEpoch: 3,
  });
  const dClaims = codec.decodeAuthClaims(claims);
  ok(claims.byteLength === 48 && dClaims.userId === 5001n && dClaims.sessionEpoch === 3, 'AuthClaims 48B roundtrip');
}

function auditNamedSymbolSdk() {
  const bp = sdk.defineServerBlueprint({
    appName: 'Danphe School ERP',
    entities: {
      students: {
        adapter: 'mysql',
        fields: {
          id: { type: 'int64', required: true },
          name: { type: 'string', required: true },
          classId: { type: 'int64' },
          city: { type: 'string', subGroup: 1 },
        },
        roles: { read: ['viewer', 'admin'], write: ['admin'] },
      },
      telemetry: {
        adapter: 'timescale',
        fields: { ts: { type: 'ts_ms' }, voltage: { type: 'float64' } },
      },
    },
    plans: {
      collectMonthlyFee: { adapter: 'mysql', roles: ['operator', 'admin'] },
    },
  });

  const dpk2 = bp.compileDpk2();
  const decodedPkg = codec.decodeDpk2(dpk2);
  ok(decodedPkg.entityCount === 2 && decodedPkg.planCount === 1, 'Blueprint .dpk2 compile/decode');

  const sch = bp.buildSession('sch001');
  const q1 = sch.db.students.find({ where: { classId: { eq: 10 }, city: 'Pokhara' }, limit: 25 });
  const rpc1 = codec.decodeSisoRpc(q1.rpc);
  const db1 = codec.decodeDbRequest(rpc1.body);
  ok(db1.op === tsReg.DbOp.FIND && db1.adapter === tsReg.DbAdapter.MYSQL && db1.preds.length === 2, 'SDK Named-Symbol FIND -> DB binary');

  const tsQ = sch.db.telemetry.rangeSeries(1700000000000, 1700086400000, 200);
  const dbTs = codec.decodeDbRequest(tsQ.wire);
  ok(dbTs.op === tsReg.DbOp.TS_RANGE && dbTs.adapter === tsReg.DbAdapter.TIMESCALE, 'SDK Timescale rangeSeries -> DB binary');

  const act = sch.action.runPlan('collectMonthlyFee', 98765);
  const dAct = codec.decodeActionFrame(codec.decodeSisoRpc(act.rpc).body);
  ok(dAct.actionOp === tsReg.ActionOpcode.ACT_RUN_PLAN && dAct.idemKey === 98765, 'SDK Named-Symbol runPlan -> AC binary');

  const sw = sch.action.swap('students', 1, 'students', 2, 777);
  const dSw = codec.decodeActionFrame(codec.decodeSisoRpc(sw.rpc).body);
  ok(dSw.actionOp === tsReg.ActionOpcode.ACT_SWAP && dSw.fieldId === 1 && (dSw.recordId & 0xff) === 2, 'SDK Named-Symbol SWAP -> AC binary');
}

auditCppVsTsParity();
auditGovernanceRules();
auditWireRoundtrips();
auditNamedSymbolSdk();

console.log(`[PASS] Dolphin-Server v2 Normative Contract Audit succeeded (${checks} checks, 0 failures).`);
