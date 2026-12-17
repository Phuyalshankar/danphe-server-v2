/**
 * sqlite_wal_driver.ts — Real Parameterized SQLite WAL Binary DB Driver (DbAdapter.SQLITE = 0x03)
 *
 * Uses Node built-in node:sqlite (DatabaseSync) in WAL mode:
 *   - Strict '?' prepared statements (SQL injection impossible)
 *   - Real ACID Transactions (BEGIN IMMEDIATE / COMMIT / ROLLBACK)
 *   - Supports FIND, AGG (COUNT/SUM/AVG/MIN/MAX), PUT, PATCH, DEL, TS_APPEND, TS_RANGE
 *   - Returns normative 20B 'D','R' + packed binary row records (Zero JSON)
 */

import { AggOp, DbOp, DbTxFlags, ErrCode, PredOp, ValType, fieldIdFor } from '../reg_symbols';
import {
  DbRequestFrame,
  decodeDbRequest,
  encodeDbResponseHeader,
  encodeValBytes,
} from '../wire_codec';
import { decodeTypedVal } from '../db_pool_bridge';

// Ambient minimal loader for built-in node:sqlite without external @types/node
declare const require: (id: string) => unknown;

interface SqliteStmt {
  all(...params: unknown[]): Array<Record<string, unknown>>;
  run(...params: unknown[]): { changes?: number | bigint; lastInsertRowid?: number | bigint };
}
interface SqliteDb {
  exec(sql: string): void;
  prepare(sql: string): SqliteStmt;
  close(): void;
}

const PRED_OP: Record<number, string> = {
  [PredOp.EQ]: '=',
  [PredOp.NE]: '!=',
  [PredOp.GT]: '>',
  [PredOp.GTE]: '>=',
  [PredOp.LT]: '<',
  [PredOp.LTE]: '<=',
  [PredOp.LIKE]: 'LIKE',
};

function sanitizeIdent(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i);
    const ok = (ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95;
    out += ok ? raw[i]! : '_';
  }
  return out || 'col_x';
}

function packRows(rows: Array<Record<string, unknown>>, colTypes: Map<string, ValType>): Uint8Array {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (const row of rows) {
    const keys = Object.keys(row);
    const fcBuf = new Uint8Array(2);
    new DataView(fcBuf.buffer).setUint16(0, keys.length, true);
    chunks.push(fcBuf);
    total += 2;
    for (const k of keys) {
      const val = row[k];
      const vt = colTypes.get(k) ?? (typeof val === 'number' ? ValType.INT64 : ValType.STRING);
      const vb = encodeValBytes(vt, val);
      const fh = new Uint8Array(6);
      const dv = new DataView(fh.buffer);
      dv.setUint16(0, fieldIdFor(k), true);
      fh[2] = 0;
      fh[3] = vt;
      dv.setUint16(4, vb.byteLength, true);
      chunks.push(fh, vb);
      total += 6 + vb.byteLength;
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export class SqliteWalDriver {
  private readonly db: SqliteDb;
  private readonly entityNames = new Map<number, string>();
  private readonly fieldNames = new Map<number, string>();
  private readonly fieldTypes = new Map<string, ValType>();
  private readonly ensuredTables = new Set<string>();
  private inTx = false;

  constructor(dbPath = ':memory:') {
    const mod = require('node:sqlite') as { DatabaseSync: new (p: string) => SqliteDb };
    this.db = new mod.DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;');
  }

  registerEntity(entityReg: number, name: string, fields: Record<string, ValType>): void {
    const tbl = sanitizeIdent(name);
    this.entityNames.set(entityReg, tbl);
    const colDefs = ['_id INTEGER PRIMARY KEY AUTOINCREMENT', 'tenant_hash INTEGER NOT NULL'];
    for (const fName of Object.keys(fields)) {
      const col = sanitizeIdent(fName);
      const vt = fields[fName]!;
      this.fieldNames.set(fieldIdFor(fName), col);
      this.fieldTypes.set(col, vt);
      const sqlType = (vt === ValType.INT64 || vt === ValType.TS_MS || vt === ValType.BOOL)
        ? 'INTEGER'
        : vt === ValType.FLOAT64 ? 'REAL' : vt === ValType.BYTES ? 'BLOB' : 'TEXT';
      colDefs.push(`${col} ${sqlType}`);
    }
    this.db.exec(`CREATE TABLE IF NOT EXISTS ${tbl} (${colDefs.join(', ')})`);
    this.ensuredTables.add(tbl);
  }

  executeBinary(rawDbPacket: Uint8Array): Uint8Array {
    const t0 = Date.now();
    const frame = decodeDbRequest(rawDbPacket);

    if (frame.op === DbOp.TX_BEGIN) {
      if (this.inTx) {
        return encodeDbResponseHeader({ status: ErrCode.ERR_DB_POOL_EXHAUSTED, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 });
      }
      this.db.exec('BEGIN IMMEDIATE');
      this.inTx = true;
      return encodeDbResponseHeader({ status: ErrCode.OK, seq: 1, rowCount: 0, affected: 1, latencyUs: 1 });
    }
    if (frame.op === DbOp.TX_COMMIT) {
      if (this.inTx) {
        this.db.exec('COMMIT');
        this.inTx = false;
      }
      return encodeDbResponseHeader({ status: ErrCode.OK, seq: 1, rowCount: 0, affected: 1, latencyUs: 1 });
    }
    if (frame.op === DbOp.TX_ROLLBACK) {
      if (this.inTx) {
        this.db.exec('ROLLBACK');
        this.inTx = false;
      }
      return encodeDbResponseHeader({ status: ErrCode.OK, seq: 1, rowCount: 0, affected: 1, latencyUs: 1 });
    }

    const tbl = this.entityNames.get(frame.entityReg);
    if (!tbl || !this.ensuredTables.has(tbl)) {
      return encodeDbResponseHeader({ status: ErrCode.ERR_DB_UNKNOWN_ENTITY, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 });
    }

    const whereClause = ['tenant_hash = ?'];
    const whereParams: unknown[] = [frame.tenantHash];
    for (const p of frame.preds) {
      const col = this.fieldNames.get(p.fieldId) ?? `f_${p.fieldId}`;
      const op = PRED_OP[p.predOp] ?? '=';
      whereClause.push(`${col} ${op} ?`);
      whereParams.push(decodeTypedVal(p.valType, p.valBytes));
    }

    let rowCount = 0;
    let affected = 0;
    let rowsBuf = new Uint8Array(0);

    if (frame.op === DbOp.PUT || frame.op === DbOp.TS_APPEND) {
      const cols = ['tenant_hash'];
      const ph = ['?'];
      const vals: unknown[] = [frame.tenantHash];
      for (const m of frame.muts) {
        cols.push(this.fieldNames.get(m.fieldId) ?? `f_${m.fieldId}`);
        ph.push('?');
        vals.push(decodeTypedVal(m.valType, m.valBytes));
      }
      const r = this.db.prepare(`INSERT INTO ${tbl} (${cols.join(', ')}) VALUES (${ph.join(', ')})`).run(...vals);
      affected = Number(r.changes ?? 1);
    } else if (frame.op === DbOp.PATCH) {
      const sets: string[] = [];
      const vals: unknown[] = [];
      for (const m of frame.muts) {
        sets.push(`${this.fieldNames.get(m.fieldId) ?? `f_${m.fieldId}`} = ?`);
        vals.push(decodeTypedVal(m.valType, m.valBytes));
      }
      const r = this.db.prepare(`UPDATE ${tbl} SET ${sets.join(', ')} WHERE ${whereClause.join(' AND ')}`).run(...vals, ...whereParams);
      affected = Number(r.changes ?? 0);
    } else if (frame.op === DbOp.DEL) {
      const allowTrunc = (frame.txFlags & DbTxFlags.ALLOW_TRUNCATE) !== 0;
      if (frame.preds.length === 0 && !allowTrunc) {
        return encodeDbResponseHeader({ status: ErrCode.ERR_DB_UNSAFE_DELETE, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 });
      }
      const r = this.db.prepare(`DELETE FROM ${tbl} WHERE ${whereClause.join(' AND ')}`).run(...whereParams);
      affected = Number(r.changes ?? 0);
    } else if (frame.op === DbOp.AGG) {
      const m = frame.muts[0];
      const fn = m?.mutOp === AggOp.SUM ? 'SUM' : m?.mutOp === AggOp.MIN ? 'MIN' : m?.mutOp === AggOp.MAX ? 'MAX' : m?.mutOp === AggOp.AVG ? 'AVG' : 'COUNT';
      const targetCol = m ? (this.fieldNames.get(m.fieldId) ?? '*') : '*';
      const rows = this.db.prepare(`SELECT COALESCE(${fn}(${targetCol}), 0) AS agg_val FROM ${tbl} WHERE ${whereClause.join(' AND ')}`).all(...whereParams);
      rowCount = rows.length;
      const vtMap = new Map<string, ValType>([['agg_val', fn === 'COUNT' ? ValType.INT64 : ValType.FLOAT64]]);
      rowsBuf = packRows(rows, vtMap);
    } else {
      const limit = frame.limit > 0 ? frame.limit : 100;
      const rows = this.db.prepare(`SELECT * FROM ${tbl} WHERE ${whereClause.join(' AND ')} LIMIT ? OFFSET ?`).all(...whereParams, limit, frame.offset);
      rowCount = rows.length;
      rowsBuf = packRows(rows, this.fieldTypes);
    }

    const hdr = encodeDbResponseHeader({
      status: ErrCode.OK,
      seq: 1,
      rowCount,
      affected,
      latencyUs: Math.max(1, (Date.now() - t0) * 1000),
    });
    const out = new Uint8Array(hdr.byteLength + rowsBuf.byteLength);
    out.set(hdr, 0);
    out.set(rowsBuf, hdr.byteLength);
    return out;
  }

  close(): void {
    this.db.close();
  }
}
