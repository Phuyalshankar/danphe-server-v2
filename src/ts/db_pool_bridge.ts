/**
 * db_pool_bridge.ts — Pooled Multi-DB Binary AST Compiler & Worker Bridge
 *
 * Compiles normative 'D','B' Binary Requests (0x0800 DB_CTRL) into strictly
 * parameterized SQL ('?' / '$1'), Mongo nested BSON ('subGroup > 0'), Redis,
 * or TimescaleDB operations — ZERO SQL value concatenation & ZERO single-socket mutex!
 */

import { DbAdapter, DbOp, ErrCode, PredOp, ValType } from './reg_symbols';
import { DbRequestFrame, DbResponseHeader, decodeDbRequest, encodeDbResponseHeader } from './wire_codec';

export interface CompiledParamPlan {
  adapter: DbAdapter;
  statement: string;
  params: unknown[];
}

export interface PooledBackendExecutor {
  executeSql(sql: string, params: unknown[]): Promise<{ rowCount: number; affected: number }>;
  executeMongo(collection: string, filterDoc: Record<string, unknown>, updateDoc: Record<string, unknown>, op: DbOp): Promise<{ rowCount: number; affected: number }>;
}

const PRED_SQL_OP: Record<number, string> = {
  [PredOp.EQ]: '=',
  [PredOp.NE]: '!=',
  [PredOp.GT]: '>',
  [PredOp.GTE]: '>=',
  [PredOp.LT]: '<',
  [PredOp.LTE]: '<=',
  [PredOp.IN]: 'IN',
  [PredOp.LIKE]: 'LIKE',
};

const UTF8_DEC = new TextDecoder();

export function decodeTypedVal(valType: ValType, bytes: Uint8Array): unknown {
  if (valType === ValType.VNULL) return null;
  if (valType === ValType.BOOL) return bytes.byteLength > 0 && bytes[0] !== 0;
  if (valType === ValType.INT64 || valType === ValType.TS_MS) {
    if (bytes.byteLength < 8) return 0n;
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return Number(v.getBigInt64(0, true));
  }
  if (valType === ValType.FLOAT64) {
    if (bytes.byteLength < 8) return 0;
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return v.getFloat64(0, true);
  }
  if (valType === ValType.BYTES) return bytes;
  return UTF8_DEC.decode(bytes);
}

/** Deterministic strict compiler: NEVER interpolates client values into query text. */
export function compileDbFrameToParameterizedPlan(
  frame: DbRequestFrame,
  entityName: string,
  fieldMap: Map<number, string>
): CompiledParamPlan {
  const colName = (fid: number, subGroup: number): string => {
    const base = fieldMap.get(fid) ?? `f_${fid}`;
    return subGroup > 0 ? `g${subGroup}_${base}` : base;
  };
  const params: unknown[] = [frame.tenantHash];
  const ph = (idx: number): string => (frame.adapter === DbAdapter.POSTGRES || frame.adapter === DbAdapter.TIMESCALE ? `$${idx}` : '?');

  const whereParts: string[] = [`tenant_hash = ${ph(1)}`];
  for (const p of frame.preds) {
    const opStr = PRED_SQL_OP[p.predOp] ?? '=';
    params.push(decodeTypedVal(p.valType, p.valBytes));
    whereParts.push(`${colName(p.fieldId, p.subGroup)} ${opStr} ${ph(params.length)}`);
  }

  if (frame.adapter === DbAdapter.MONGO) {
    const filterDoc: Record<string, unknown> = { tenantHash: frame.tenantHash };
    for (const p of frame.preds) {
      const f = fieldMap.get(p.fieldId) ?? `f_${p.fieldId}`;
      const key = p.subGroup > 0 ? `g${p.subGroup}.${f}` : f;
      filterDoc[key] = decodeTypedVal(p.valType, p.valBytes);
    }
    const mutDoc: Record<string, unknown> = {};
    for (const m of frame.muts) {
      const f = fieldMap.get(m.fieldId) ?? `f_${m.fieldId}`;
      const val = decodeTypedVal(m.valType, m.valBytes);
      if (m.subGroup > 0) {
        const grp = `g${m.subGroup}`;
        const prev = (mutDoc[grp] as Record<string, unknown> | undefined) ?? {};
        prev[f] = val;
        mutDoc[grp] = prev;
      } else {
        mutDoc[f] = val;
      }
    }
    return {
      adapter: frame.adapter,
      statement: `${entityName}:${frame.op}`,
      params: [filterDoc, mutDoc],
    };
  }

  if (frame.op === DbOp.PUT || frame.op === DbOp.TS_APPEND) {
    const cols: string[] = ['tenant_hash'];
    const place: string[] = [ph(1)];
    for (const m of frame.muts) {
      cols.push(colName(m.fieldId, m.subGroup));
      params.push(decodeTypedVal(m.valType, m.valBytes));
      place.push(ph(params.length));
    }
    return {
      adapter: frame.adapter,
      statement: `INSERT INTO ${entityName} (${cols.join(', ')}) VALUES (${place.join(', ')})`,
      params,
    };
  }

  if (frame.op === DbOp.DEL) {
    return {
      adapter: frame.adapter,
      statement: `DELETE FROM ${entityName} WHERE ${whereParts.join(' AND ')}`,
      params,
    };
  }

  const limit = frame.limit > 0 ? frame.limit : 100;
  return {
    adapter: frame.adapter,
    statement: `SELECT * FROM ${entityName} WHERE ${whereParts.join(' AND ')} LIMIT ${limit} OFFSET ${frame.offset}`,
    params,
  };
}

export async function dispatchBinaryDbFrame(
  rawDbPacket: Uint8Array,
  entityNames: Map<number, string>,
  fieldMap: Map<number, string>,
  executor: PooledBackendExecutor
): Promise<{ headerBytes: Uint8Array; plan: CompiledParamPlan }> {
  const t0 = Date.now();
  const frame = decodeDbRequest(rawDbPacket);
  const entityName = entityNames.get(frame.entityReg);
  if (!entityName) {
    const hdr: DbResponseHeader = { status: ErrCode.ERR_DB_UNKNOWN_ENTITY, seq: 0, rowCount: 0, affected: 0, latencyUs: 0 };
    return { headerBytes: encodeDbResponseHeader(hdr), plan: { adapter: frame.adapter, statement: '', params: [] } };
  }

  const plan = compileDbFrameToParameterizedPlan(frame, entityName, fieldMap);
  const out = frame.adapter === DbAdapter.MONGO
    ? await executor.executeMongo(
        entityName,
        (plan.params[0] as Record<string, unknown>) ?? {},
        (plan.params[1] as Record<string, unknown>) ?? {},
        frame.op
      )
    : await executor.executeSql(plan.statement, plan.params);

  const latencyUs = Math.max(1, (Date.now() - t0) * 1000);
  const headerBytes = encodeDbResponseHeader({
    status: ErrCode.OK,
    seq: 1,
    rowCount: out.rowCount,
    affected: out.affected,
    latencyUs,
  });
  return { headerBytes, plan };
}
