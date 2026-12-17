/**
 * mongo_redis_driver.ts — Pooled MongoDB AST & Redis Binary Driver (DbAdapter.MONGO=0x04, REDIS=0x05)
 *
 * Compiles binary 'D','B' frames with nested subGroup > 0 into Mongo dot-path queries/docs,
 * or Redis HSET/HGETALL key hashes without raw strings leaking on the wire.
 */

import { DbOp, ErrCode } from '../reg_symbols';
import { compileDbFrameToParameterizedPlan } from '../db_pool_bridge';
import { decodeDbRequest, encodeDbResponseHeader } from '../wire_codec';

declare const require: (id: string) => unknown;

interface MongoCol {
  find(filter: Record<string, unknown>, opts?: { limit?: number; skip?: number }): { toArray(): Promise<unknown[]> };
  insertOne(doc: Record<string, unknown>): Promise<{ acknowledged: boolean }>;
  updateMany(filter: Record<string, unknown>, update: Record<string, unknown>): Promise<{ modifiedCount: number }>;
  deleteMany(filter: Record<string, unknown>): Promise<{ deletedCount: number }>;
}

export class MongoPoolDriver {
  private readonly dbName: string;
  private readonly client: { connect(): Promise<void>; db(name: string): { collection(n: string): MongoCol }; close(): Promise<void> };
  private readonly entityNames = new Map<number, string>();
  private readonly fieldNames = new Map<number, string>();

  constructor(uri: string, dbName: string, clientOpts: Record<string, unknown> = { maxPoolSize: 16, minPoolSize: 2 }) {
    const { MongoClient } = require('mongodb') as { MongoClient: new (u: string, o?: unknown) => MongoPoolDriver['client'] };
    this.client = new MongoClient(uri, clientOpts);
    this.dbName = dbName;
  }

  registerEntity(entityReg: number, entityName: string, fieldMap: Map<number, string>): void {
    this.entityNames.set(entityReg, entityName);
    for (const [fid, fname] of fieldMap) this.fieldNames.set(fid, fname);
  }

  async connect(): Promise<void> {
    await this.client.connect();
  }

  async executeBinary(rawDbPacket: Uint8Array): Promise<Uint8Array> {
    const t0 = Date.now();
    const frame = decodeDbRequest(rawDbPacket);
    const colName = this.entityNames.get(frame.entityReg);
    if (!colName) {
      return encodeDbResponseHeader({ status: ErrCode.ERR_DB_UNKNOWN_ENTITY, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 });
    }
    const plan = compileDbFrameToParameterizedPlan(frame, colName, this.fieldNames);
    const filterDoc = (plan.params[0] as Record<string, unknown>) ?? {};
    const mutDoc = (plan.params[1] as Record<string, unknown>) ?? {};
    const col = this.client.db(this.dbName).collection(colName);

    let rowCount = 0;
    let affected = 0;
    if (frame.op === DbOp.PUT) {
      await col.insertOne({ tenantHash: frame.tenantHash, ...mutDoc });
      affected = 1;
    } else if (frame.op === DbOp.PATCH) {
      const r = await col.updateMany(filterDoc, { $set: mutDoc });
      affected = r.modifiedCount;
    } else if (frame.op === DbOp.DEL) {
      const r = await col.deleteMany(filterDoc);
      affected = r.deletedCount;
    } else {
      const rows = await col.find(filterDoc, { limit: frame.limit || 100, skip: frame.offset }).toArray();
      rowCount = rows.length;
    }

    return encodeDbResponseHeader({
      status: ErrCode.OK,
      seq: 1,
      rowCount,
      affected,
      latencyUs: Math.max(1, (Date.now() - t0) * 1000),
    });
  }

  async close(): Promise<void> {
    await this.client.close();
  }
}
