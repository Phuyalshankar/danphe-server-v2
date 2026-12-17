'use strict';
/**
 * test_db_pool_transactions.js — Real Parameterized SQLite WAL + ACID Transactions + C++ Binary Row Tests
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const tsReg = require('../dist-ts/reg_symbols.js');
const codec = require('../dist-ts/wire_codec.js');
const { SqliteWalDriver } = require('../dist-ts/drivers/sqlite_wal_driver.js');

const DB_FILE = path.join(__dirname, '..', 'build', 'test_school_wal.sqlite');

function cleanupDb() {
  for (const ext of ['', '-wal', '-shm']) {
    if (fs.existsSync(DB_FILE + ext)) fs.unlinkSync(DB_FILE + ext);
  }
}

function run() {
  cleanupDb();
  const sch001 = tsReg.tenantHashFor('sch001');
  const sch002 = tsReg.tenantHashFor('sch002');
  const studentsReg = tsReg.entityRegFor('students');
  const idFid = tsReg.fieldIdFor('studentId');
  const nameFid = tsReg.fieldIdFor('name');
  const feeFid = tsReg.fieldIdFor('feePaid');

  const drv = new SqliteWalDriver(DB_FILE);
  drv.registerEntity(studentsReg, 'students', {
    studentId: tsReg.ValType.INT64,
    name: tsReg.ValType.STRING,
    feePaid: tsReg.ValType.INT64,
  });

  // 1. Parameterized PUT + SQL Injection payload safely stored as literal text
  const injName = "Sita'; DROP TABLE students; --";
  const putInj = drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.PUT,
    adapter: tsReg.DbAdapter.SQLITE,
    entityReg: studentsReg,
    planId: 0,
    tenantHash: sch001,
    limit: 1,
    offset: 0,
    txFlags: 0,
    preds: [],
    muts: [
      { fieldId: idFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 1) },
      { fieldId: nameFid, subGroup: 0, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.STRING, injName) },
      { fieldId: feeFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 5000) },
    ],
  }));
  assert.strictEqual(codec.decodeDbResponseHeader(putInj).status, tsReg.ErrCode.OK);

  // Tenant 2 write (isolated by tenant_hash = ?)
  drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.PUT,
    adapter: tsReg.DbAdapter.SQLITE,
    entityReg: studentsReg,
    planId: 0,
    tenantHash: sch002,
    limit: 1,
    offset: 0,
    txFlags: 0,
    preds: [],
    muts: [
      { fieldId: idFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 99) },
      { fieldId: nameFid, subGroup: 0, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.STRING, 'OtherTenant') },
      { fieldId: feeFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 9999) },
    ],
  }));

  // 2. ACID TX_BEGIN -> PUT -> TX_ROLLBACK (MUST discard completely)
  drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.TX_BEGIN, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 0, offset: 0, txFlags: 0, preds: [], muts: [],
  }));
  drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.PUT, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 1, offset: 0, txFlags: tsReg.DbTxFlags.IN_TX, preds: [],
    muts: [
      { fieldId: idFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 2) },
      { fieldId: nameFid, subGroup: 0, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.STRING, 'RolledBack') },
      { fieldId: feeFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 1500) },
    ],
  }));
  drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.TX_ROLLBACK, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 0, offset: 0, txFlags: 0, preds: [], muts: [],
  }));

  // 3. ACID TX_BEGIN -> PUT -> TX_COMMIT
  drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.TX_BEGIN, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 0, offset: 0, txFlags: 0, preds: [], muts: [],
  }));
  drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.PUT, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 1, offset: 0, txFlags: tsReg.DbTxFlags.IN_TX, preds: [],
    muts: [
      { fieldId: idFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 3) },
      { fieldId: nameFid, subGroup: 0, valType: tsReg.ValType.STRING, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.STRING, 'CommittedRam') },
      { fieldId: feeFid, subGroup: 0, valType: tsReg.ValType.INT64, mutOp: 1, valBytes: codec.encodeValBytes(tsReg.ValType.INT64, 3500) },
    ],
  }));
  drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.TX_COMMIT, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 0, offset: 0, txFlags: 0, preds: [], muts: [],
  }));

  // 4. Unsafe DEL guard
  const badDel = drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.DEL, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 0, offset: 0, txFlags: 0, preds: [], muts: [],
  }));
  assert.strictEqual(codec.decodeDbResponseHeader(badDel).status, tsReg.ErrCode.ERR_DB_UNSAFE_DELETE);

  // 5. Real AGG SUM check (5000 + 3500 = 8500 for sch001 ONLY; RolledBack & sch002 excluded!)
  const sumBuf = drv.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.AGG, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 1, offset: 0, txFlags: 0, preds: [],
    muts: [{ fieldId: feeFid, subGroup: 0, valType: tsReg.ValType.FLOAT64, mutOp: tsReg.AggOp.SUM, valBytes: new Uint8Array(0) }],
  }));
  const sumRes = codec.decodeDbResponsePayload(sumBuf);
  assert.strictEqual(sumRes.header.rowCount, 1);
  const sumVal = new DataView(sumRes.rows[0][0].valBytes.buffer, sumRes.rows[0][0].valBytes.byteOffset, 8).getFloat64(0, true);
  assert.strictEqual(sumVal, 8500, 'Expected SUM(feePaid)=8500 for sch001 only');
  drv.close();

  // 6. Reopen SQLite WAL file from disk & verify Binary Row Decode of literal injection string
  const drv2 = new SqliteWalDriver(DB_FILE);
  drv2.registerEntity(studentsReg, 'students', {
    studentId: tsReg.ValType.INT64,
    name: tsReg.ValType.STRING,
    feePaid: tsReg.ValType.INT64,
  });
  const findBuf = drv2.executeBinary(codec.encodeDbRequest({
    op: tsReg.DbOp.FIND, adapter: tsReg.DbAdapter.SQLITE, entityReg: studentsReg,
    planId: 0, tenantHash: sch001, limit: 50, offset: 0, txFlags: 0, preds: [], muts: [],
  }));
  const findRes = codec.decodeDbResponsePayload(findBuf);
  assert.strictEqual(findRes.header.rowCount, 2, 'Expected 2 committed sch001 rows persisted in SQLite WAL');
  const nameField = findRes.rows[0].find((f) => f.fieldId === nameFid);
  assert.strictEqual(Buffer.from(nameField.valBytes).toString('utf8'), injName);
  drv2.close();
  cleanupDb();

  console.log('[PASS] Real Multi-DB SQLite WAL + ACID Transactions + AGG + SQL-Injection Safety passed.');
}

run();
