/**
 * sql_pool_driver.ts — Pooled MySQL / PostgreSQL / TimescaleDB Driver (DbAdapter.MYSQL / POSTGRES / TIMESCALE)
 *
 * Uses genuine non-blocking connection pools (`mysql2/promise` or `pg.Pool`) with:
 *   - Per-transaction connection pinning (TX_BEGIN allocates txSlot -> pinned pool conn)
 *   - Strict '?' or '$N' parameterized statements (zero value concatenation)
 */

import { DbAdapter, DbOp, DbTxFlags, ErrCode } from '../reg_symbols';
import { compileDbFrameToParameterizedPlan } from '../db_pool_bridge';
import { decodeDbRequest, encodeDbResponseHeader } from '../wire_codec';

declare const require: (id: string) => unknown;

interface PooledConn {
  execute?(sql: string, params?: unknown[]): Promise<[unknown[], unknown]>;
  query?(sql: string, params?: unknown[]): Promise<{ rows?: unknown[]; rowCount?: number }>;
  release(): void;
}

export class SqlPoolDriver {
  private readonly mode: 'mysql' | 'postgres' | 'timescale';
  private readonly pool: {
    getConnection?(): Promise<PooledConn>;
    connect?(): Promise<PooledConn>;
    execute?(sql: string, params?: unknown[]): Promise<[unknown[], unknown]>;
    query?(sql: string, params?: unknown[]): Promise<{ rows?: unknown[]; rowCount?: number }>;
    end(): Promise<void>;
  };
  private readonly entityNames = new Map<number, string>();
  private readonly fieldNames = new Map<number, string>();
  private readonly pinnedTx = new Map<number, { tenantHash: number; conn: PooledConn }>();
  private nextTxSlot = 1;

  constructor(mode: 'mysql' | 'postgres' | 'timescale', dsnOrConfig: unknown) {
    this.mode = mode;
    if (mode === 'mysql') {
      const mysql2 = require('mysql2/promise') as { createPool(cfg: unknown): SqlPoolDriver['pool'] };
      this.pool = mysql2.createPool(dsnOrConfig);
    } else {
      const pg = require('pg') as { Pool: new (cfg: unknown) => SqlPoolDriver['pool'] };
      this.pool = new pg.Pool(dsnOrConfig);
    }
  }

  registerEntity(entityReg: number, entityName: string, fieldList: string[]): void {
    this.entityNames.set(entityReg, entityName);
    for (const f of fieldList) {
      let h = 0x811c9dc5;
      for (let i = 0; i < f.length; i++) {
        h ^= f.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
      }
      this.fieldNames.set((h & 0xffff) || 1, f);
    }
  }

  private async runOn(target: { execute?: PooledConn['execute']; query?: PooledConn['query'] }, sql: string, params: unknown[]): Promise<{ rows: number; affected: number }> {
    if (this.mode === 'mysql' && target.execute) {
      const [rows] = await target.execute(sql, params);
      if (Array.isArray(rows)) return { rows: rows.length, affected: 0 };
      const hdr = rows as { affectedRows?: number };
      return { rows: 0, affected: hdr.affectedRows ?? 0 };
    }
    if (target.query) {
      const res = await target.query(sql, params);
      return { rows: res.rows ? res.rows.length : 0, affected: res.rowCount ?? 0 };
    }
    return { rows: 0, affected: 0 };
  }

  async executeBinary(rawDbPacket: Uint8Array): Promise<Uint8Array> {
    const t0 = Date.now();
    const frame = decodeDbRequest(rawDbPacket);

    if (frame.op === DbOp.TX_BEGIN) {
      const conn = this.pool.getConnection ? await this.pool.getConnection() : await this.pool.connect!();
      await this.runOn(conn, 'BEGIN', []);
      const slot = this.nextTxSlot++;
      this.pinnedTx.set(slot, { tenantHash: frame.tenantHash, conn });
      return encodeDbResponseHeader({ status: ErrCode.OK, seq: 1, rowCount: 0, affected: slot, latencyUs: 1 });
    }

    if (frame.op === DbOp.TX_COMMIT || frame.op === DbOp.TX_ROLLBACK) {
      const pin = this.pinnedTx.get(frame.planId);
      if (!pin || pin.tenantHash !== frame.tenantHash) {
        return encodeDbResponseHeader({ status: ErrCode.ERR_TENANT_FENCE, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 });
      }
      try {
        await this.runOn(pin.conn, frame.op === DbOp.TX_COMMIT ? 'COMMIT' : 'ROLLBACK', []);
      } finally {
        pin.conn.release();
        this.pinnedTx.delete(frame.planId);
      }
      return encodeDbResponseHeader({ status: ErrCode.OK, seq: 1, rowCount: 0, affected: 1, latencyUs: 1 });
    }

    const entity = this.entityNames.get(frame.entityReg);
    if (!entity) {
      return encodeDbResponseHeader({ status: ErrCode.ERR_DB_UNKNOWN_ENTITY, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 });
    }

    const adapted = {
      ...frame,
      adapter: this.mode === 'mysql' ? DbAdapter.MYSQL : this.mode === 'timescale' ? DbAdapter.TIMESCALE : DbAdapter.POSTGRES,
    };
    const plan = compileDbFrameToParameterizedPlan(adapted, entity, this.fieldNames);
    const useTx = (frame.txFlags & DbTxFlags.IN_TX) !== 0 && frame.planId !== 0;
    let target: { execute?: PooledConn['execute']; query?: PooledConn['query'] } = this.pool;
    if (useTx) {
      const pin = this.pinnedTx.get(frame.planId);
      if (!pin || pin.tenantHash !== frame.tenantHash) {
        return encodeDbResponseHeader({ status: ErrCode.ERR_TENANT_FENCE, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 });
      }
      target = pin.conn;
    }

    const out = await this.runOn(target, plan.statement, plan.params);
    return encodeDbResponseHeader({
      status: ErrCode.OK,
      seq: 1,
      rowCount: out.rows,
      affected: out.affected,
      latencyUs: Math.max(1, (Date.now() - t0) * 1000),
    });
  }

  async close(): Promise<void> {
    for (const [, p] of this.pinnedTx) p.conn.release();
    this.pinnedTx.clear();
    await this.pool.end();
  }
}
