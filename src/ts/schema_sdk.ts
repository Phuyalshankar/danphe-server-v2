/**
 * schema_sdk.ts — Full TypeScript Named-Symbol Developer SDK (Zero Magic Hex)
 *
 * Developers interact exclusively using Named Symbols:
 *   db.<entity>.find / agg / put / patch / del / appendSeries / rangeSeries
 *   action.toggle / save / patch / del / add / clear / mov / swap / runPlan
 *   tx.stream / tx.cmd
 *   rx.subscribe
 * Internally compiles directly into Fixed-Register Binary Frames ('D','B','A','C','S','X','.dpk2').
 */

import {
  ActionOpcode,
  CapMask,
  DbAdapter,
  DbOp,
  DbTxFlags,
  PredOp,
  REG,
  SisoRpcFlags,
  ValType,
  entityRegFor,
  fieldIdFor,
  planIdFor,
  tenantHashFor,
} from './reg_symbols';
import {
  ActionFrame,
  DbRequestFrame,
  DecodedDbResponsePayload,
  EncodedMutEntry,
  EncodedPredEntry,
  decodeDbResponsePayload,
  decodeSisoRpc,
  encodeActionFrame,
  encodeDbRequest,
  encodeDpk2,
  encodeSisoRpc,
  encodeValBytes,
} from './wire_codec';

export type ScalarTypeName = 'int64' | 'float64' | 'string' | 'bool' | 'bytes' | 'ts_ms';
export type AdapterName = 'auto' | 'mysql' | 'postgres' | 'timescale' | 'sqlite' | 'mongo' | 'redis' | 'titan_kv';
export type RoleName = 'viewer' | 'operator' | 'engineer' | 'admin' | 'master';

export const ROLE_BIT: Record<RoleName, bigint> = {
  viewer: 1n << 0n,
  operator: 1n << 1n,
  engineer: 1n << 2n,
  admin: 1n << 3n,
  master: 1n << 63n,
};

const ADAPTER_CODE: Record<AdapterName, DbAdapter> = {
  auto: DbAdapter.AUTO,
  mysql: DbAdapter.MYSQL,
  postgres: DbAdapter.POSTGRES,
  sqlite: DbAdapter.SQLITE,
  mongo: DbAdapter.MONGO,
  redis: DbAdapter.REDIS,
  titan_kv: DbAdapter.TITAN_KV,
  timescale: DbAdapter.TIMESCALE,
};

const VALTYPE_CODE: Record<ScalarTypeName, ValType> = {
  int64: ValType.INT64,
  float64: ValType.FLOAT64,
  string: ValType.STRING,
  bool: ValType.BOOL,
  bytes: ValType.BYTES,
  ts_ms: ValType.TS_MS,
};

export interface FieldSpec {
  type: ScalarTypeName;
  subGroup?: number;
  required?: boolean;
}

export interface EntitySchemaSpec<F extends Record<string, FieldSpec> = Record<string, FieldSpec>> {
  adapter: AdapterName;
  fields: F;
  roles?: { read?: RoleName[]; write?: RoleName[] };
}

export interface PlanSchemaSpec {
  adapter: AdapterName;
  roles?: RoleName[];
}

export type CapName =
  | 'titan_kv' | 'sqlite' | 'mysql' | 'postgres' | 'timescale' | 'mongo' | 'redis'
  | 'edge_http' | 'pay_webhook' | 'fcm_doorbell' | 'patro_bs' | 'cron' | 'media_vdisk';

const CAP_CODE: Record<CapName, number> = {
  titan_kv: CapMask.CAP_TITAN_KV,
  sqlite: CapMask.CAP_SQLITE,
  mysql: CapMask.CAP_MYSQL,
  postgres: CapMask.CAP_POSTGRES,
  timescale: CapMask.CAP_TIMESCALE,
  mongo: CapMask.CAP_MONGO,
  redis: CapMask.CAP_REDIS,
  edge_http: CapMask.CAP_EDGE_HTTP,
  pay_webhook: CapMask.CAP_PAY_WEBHOOK,
  fcm_doorbell: CapMask.CAP_FCM_DOORBELL,
  patro_bs: CapMask.CAP_PATRO_BS,
  cron: CapMask.CAP_CRON,
  media_vdisk: CapMask.CAP_MEDIA_VDISK,
};

const ADAPTER_CAP: Record<AdapterName, number> = {
  auto: CapMask.CAP_TITAN_KV,
  titan_kv: CapMask.CAP_TITAN_KV,
  sqlite: CapMask.CAP_SQLITE,
  mysql: CapMask.CAP_MYSQL,
  postgres: CapMask.CAP_POSTGRES,
  timescale: CapMask.CAP_TIMESCALE,
  mongo: CapMask.CAP_MONGO,
  redis: CapMask.CAP_REDIS,
};

function rolesToMask(roles?: RoleName[], fallback = ROLE_BIT.viewer | ROLE_BIT.operator | ROLE_BIT.admin | ROLE_BIT.master): bigint {
  if (!roles || roles.length === 0) return fallback;
  let m = ROLE_BIT.master;
  for (const r of roles) m |= ROLE_BIT[r];
  return m;
}

export interface BlueprintConfig<
  E extends Record<string, EntitySchemaSpec> = Record<string, EntitySchemaSpec>,
  P extends Record<string, PlanSchemaSpec> = Record<string, PlanSchemaSpec>
> {
  appName: string;
  capabilities?: CapName[];
  entities: E;
  plans?: P;
}

export type WhereClause<T> = {
  [K in keyof T]?: T[K] | Partial<Record<'eq' | 'ne' | 'gt' | 'gte' | 'lt' | 'lte' | 'like', T[K]>> | { in: T[K][] };
};

const PRED_KEY: Record<string, PredOp> = {
  eq: PredOp.EQ,
  ne: PredOp.NE,
  gt: PredOp.GT,
  gte: PredOp.GTE,
  lt: PredOp.LT,
  lte: PredOp.LTE,
  in: PredOp.IN,
  like: PredOp.LIKE,
};

export interface CompiledQueryPacket {
  frame: DbRequestFrame;
  wire: Uint8Array;
  rpc: Uint8Array;
  exec(): Promise<DecodedDbResponsePayload>;
}

export interface CompiledActionPacket {
  frame: ActionFrame;
  wire: Uint8Array;
  rpc: Uint8Array;
  exec(): Promise<DecodedDbResponsePayload>;
}

export interface ServerTransport {
  sendRpc(frameBytes: Uint8Array): Promise<Uint8Array>;
  subscribeRx(entityReg: number, tenantHash: number, lastSeq: number, onDelta: (pkt: Uint8Array) => void): () => void;
}

function encodeWherePreds<F extends Record<string, FieldSpec>>(
  fields: F,
  where?: WhereClause<Record<string, unknown>>
): EncodedPredEntry[] {
  if (!where) return [];
  const preds: EncodedPredEntry[] = [];
  for (const key of Object.keys(where)) {
    const spec = fields[key];
    if (!spec) throw new Error(`Unknown entity field "${key}"`);
    const vt = VALTYPE_CODE[spec.type];
    const cond = where[key];
    const fid = fieldIdFor(key);
    const subGroup = spec.subGroup ?? 0;
    if (cond !== null && typeof cond === 'object' && !(cond instanceof Uint8Array)) {
      for (const opKey of Object.keys(cond)) {
        const pop = PRED_KEY[opKey];
        if (!pop) throw new Error(`Unsupported predicate op "${opKey}"`);
        const raw = (cond as Record<string, unknown>)[opKey];
        preds.push({ fieldId: fid, subGroup, predOp: pop, valType: vt, valBytes: encodeValBytes(vt, raw) });
      }
    } else {
      preds.push({ fieldId: fid, subGroup, predOp: PredOp.EQ, valType: vt, valBytes: encodeValBytes(vt, cond) });
    }
  }
  return preds;
}

function encodeMuts<F extends Record<string, FieldSpec>>(
  fields: F,
  doc: Record<string, unknown>,
  mutOp: number
): EncodedMutEntry[] {
  const muts: EncodedMutEntry[] = [];
  for (const key of Object.keys(doc)) {
    const spec = fields[key];
    if (!spec) throw new Error(`Unknown entity field "${key}"`);
    const vt = VALTYPE_CODE[spec.type];
    muts.push({
      fieldId: fieldIdFor(key),
      subGroup: spec.subGroup ?? 0,
      valType: vt,
      mutOp,
      valBytes: encodeValBytes(vt, doc[key]),
    });
  }
  return muts;
}

export function defineServerBlueprint<
  E extends Record<string, EntitySchemaSpec>,
  P extends Record<string, PlanSchemaSpec> = Record<string, PlanSchemaSpec>
>(config: BlueprintConfig<E, P>) {
  const entityRegs = new Map<string, number>();
  const collisions: string[] = [];
  const usedRegs = new Map<number, string>();

  for (const name of Object.keys(config.entities)) {
    const reg = entityRegFor(name);
    const prev = usedRegs.get(reg);
    if (prev && prev !== name) collisions.push(`Entity collision "${name}" & "${prev}" -> 0x${reg.toString(16)}`);
    usedRegs.set(reg, name);
    entityRegs.set(name, reg);
  }

  const planIds = new Map<string, number>();
  if (config.plans) {
    for (const pName of Object.keys(config.plans)) {
      planIds.set(pName, planIdFor(pName));
    }
  }
  if (collisions.length > 0) throw new Error(collisions.join('; '));

  function buildSession(tenantSlug: string, transport?: ServerTransport) {
    const tHash = tenantHashFor(tenantSlug);
    let nextReqId = 1;

    function wrapDb(frame: DbRequestFrame): CompiledQueryPacket {
      const wire = encodeDbRequest(frame);
      const rpc = encodeSisoRpc({
        reqId: nextReqId++,
        reg: REG.DB_CTRL,
        flags: SisoRpcFlags.AUTH_REQUIRED | SisoRpcFlags.HAS_BODY,
        status: 0,
        body: wire,
      });
      return {
        frame,
        wire,
        rpc,
        async exec(): Promise<DecodedDbResponsePayload> {
          if (!transport) throw new Error('No ServerTransport attached to buildSession()');
          const rep = decodeSisoRpc(await transport.sendRpc(rpc));
          return decodeDbResponsePayload(rep.body);
        },
      };
    }

    const db = {} as {
      [K in keyof E]: {
        readonly entityReg: number;
        find(opts?: { where?: WhereClause<Record<keyof E[K]['fields'], unknown>>; limit?: number; offset?: number }): CompiledQueryPacket;
        put(doc: Partial<Record<keyof E[K]['fields'], unknown>>, opts?: { inTx?: boolean; emitRx?: boolean }): CompiledQueryPacket;
        patch(where: WhereClause<Record<keyof E[K]['fields'], unknown>>, patch: Partial<Record<keyof E[K]['fields'], unknown>>): CompiledQueryPacket;
        del(where: WhereClause<Record<keyof E[K]['fields'], unknown>>, opts?: { allowTruncate?: boolean }): CompiledQueryPacket;
        appendSeries(point: Partial<Record<keyof E[K]['fields'], unknown>>): CompiledQueryPacket;
        rangeSeries(fromMs: number, toMs: number, limit?: number): CompiledQueryPacket;
      };
    };

    for (const name of Object.keys(config.entities) as Array<keyof E & string>) {
      const spec = config.entities[name]!;
      const entityReg = entityRegs.get(name)!;
      const adapter = ADAPTER_CODE[spec.adapter];

      db[name] = {
        entityReg,
        find(opts) {
          return wrapDb({
            op: DbOp.FIND,
            adapter,
            entityReg,
            planId: 0,
            tenantHash: tHash,
            limit: opts?.limit ?? 100,
            offset: opts?.offset ?? 0,
            txFlags: 0,
            preds: encodeWherePreds(spec.fields, opts?.where as WhereClause<Record<string, unknown>>),
            muts: [],
          });
        },
        put(doc, opts) {
          const txFlags = (opts?.inTx ? DbTxFlags.IN_TX : 0) | (opts?.emitRx !== false ? DbTxFlags.EMIT_RX_DELTA : 0);
          return wrapDb({
            op: DbOp.PUT,
            adapter,
            entityReg,
            planId: 0,
            tenantHash: tHash,
            limit: 1,
            offset: 0,
            txFlags,
            preds: [],
            muts: encodeMuts(spec.fields, doc as Record<string, unknown>, 1),
          });
        },
        patch(where, patch) {
          return wrapDb({
            op: DbOp.PATCH,
            adapter,
            entityReg,
            planId: 0,
            tenantHash: tHash,
            limit: 0,
            offset: 0,
            txFlags: DbTxFlags.EMIT_RX_DELTA,
            preds: encodeWherePreds(spec.fields, where as WhereClause<Record<string, unknown>>),
            muts: encodeMuts(spec.fields, patch as Record<string, unknown>, 2),
          });
        },
        del(where, opts) {
          return wrapDb({
            op: DbOp.DEL,
            adapter,
            entityReg,
            planId: 0,
            tenantHash: tHash,
            limit: 0,
            offset: 0,
            txFlags: DbTxFlags.EMIT_RX_DELTA | (opts?.allowTruncate ? DbTxFlags.ALLOW_TRUNCATE : 0),
            preds: encodeWherePreds(spec.fields, where as WhereClause<Record<string, unknown>>),
            muts: [],
          });
        },
        appendSeries(point) {
          return wrapDb({
            op: DbOp.TS_APPEND,
            adapter,
            entityReg,
            planId: 0,
            tenantHash: tHash,
            limit: 1,
            offset: 0,
            txFlags: DbTxFlags.EMIT_RX_DELTA,
            preds: [],
            muts: encodeMuts(spec.fields, point as Record<string, unknown>, 1),
          });
        },
        rangeSeries(fromMs, toMs, limit = 500) {
          return wrapDb({
            op: DbOp.TS_RANGE,
            adapter,
            entityReg,
            planId: 0,
            tenantHash: tHash,
            limit,
            offset: 0,
            txFlags: 0,
            preds: [
              { fieldId: fieldIdFor('ts'), subGroup: 0, predOp: PredOp.GTE, valType: ValType.TS_MS, valBytes: encodeValBytes(ValType.TS_MS, fromMs) },
              { fieldId: fieldIdFor('ts'), subGroup: 0, predOp: PredOp.LTE, valType: ValType.TS_MS, valBytes: encodeValBytes(ValType.TS_MS, toMs) },
            ],
            muts: [],
          });
        },
      };
    }

    function wrapActionPacket(frame: ActionFrame, reliableCmd: boolean): CompiledActionPacket {
      const wire = encodeActionFrame(frame);
      const flags = SisoRpcFlags.AUTH_REQUIRED | SisoRpcFlags.HAS_BODY | (reliableCmd ? SisoRpcFlags.TX_CMD_ACK : SisoRpcFlags.TX_STREAM);
      const rpc = encodeSisoRpc({ reqId: nextReqId++, reg: REG.ACTION_CTRL, flags, status: 0, body: wire });
      return {
        frame,
        wire,
        rpc,
        async exec(): Promise<DecodedDbResponsePayload> {
          if (!transport) throw new Error('No ServerTransport attached to buildSession()');
          const rep = decodeSisoRpc(await transport.sendRpc(rpc));
          return decodeDbResponsePayload(rep.body);
        },
      };
    }

    function buildAction(actionOp: ActionOpcode, entityName: keyof E & string, fieldName = '', recordId = 0, idemKey = 0, reliableCmd = true): CompiledActionPacket {
      const entityReg = entityRegs.get(entityName)!;
      return wrapActionPacket({
        actionOp,
        entityReg,
        fieldId: fieldName ? fieldIdFor(fieldName) : 0,
        tenantHash: tHash,
        recordId,
        idemKey,
      }, reliableCmd);
    }

    const action = {
      toggle: (entity: keyof E & string, recordId: number, field: string, idemKey = 0) =>
        buildAction(ActionOpcode.ACT_TOGGLE, entity, field, recordId, idemKey, false),
      save: (entity: keyof E & string, recordId: number, idemKey: number) =>
        buildAction(ActionOpcode.ACT_SAVE, entity, '', recordId, idemKey, true),
      del: (entity: keyof E & string, recordId: number, idemKey: number) =>
        buildAction(ActionOpcode.ACT_DEL, entity, '', recordId, idemKey, true),
      mov: (srcEntity: keyof E & string, srcSlot: number, dstEntity: keyof E & string, dstSlot: number, idemKey: number): CompiledActionPacket => {
        const srcReg = entityRegs.get(srcEntity)!;
        const dstReg = entityRegs.get(dstEntity)!;
        const packedDst = ((dstReg & 0xffff) << 16) | (dstSlot & 0xff);
        return wrapActionPacket({ actionOp: ActionOpcode.ACT_MOV, entityReg: srcReg, fieldId: srcSlot & 0xff, tenantHash: tHash, recordId: packedDst >>> 0, idemKey }, true);
      },
      swap: (entityA: keyof E & string, slotA: number, entityB: keyof E & string, slotB: number, idemKey: number): CompiledActionPacket => {
        const regA = entityRegs.get(entityA)!;
        const regB = entityRegs.get(entityB)!;
        const packedDst = ((regB & 0xffff) << 16) | (slotB & 0xff);
        return wrapActionPacket({ actionOp: ActionOpcode.ACT_SWAP, entityReg: regA, fieldId: slotA & 0xff, tenantHash: tHash, recordId: packedDst >>> 0, idemKey }, true);
      },
      runPlan: (planName: keyof P & string, idemKey = 0): CompiledActionPacket => {
        const pid = planIds.get(planName);
        if (!pid) throw new Error(`Unknown compiled plan "${planName}"`);
        return wrapActionPacket({ actionOp: ActionOpcode.ACT_RUN_PLAN, entityReg: pid, fieldId: 0, tenantHash: tHash, recordId: 0, idemKey }, true);
      },
    };

    const tx = {
      stream: (reg: number, body: Uint8Array) =>
        encodeSisoRpc({ reqId: nextReqId++, reg, flags: SisoRpcFlags.TX_STREAM | SisoRpcFlags.HAS_BODY, status: 0, body }),
      cmd: (reg: number, body: Uint8Array) =>
        encodeSisoRpc({ reqId: nextReqId++, reg, flags: SisoRpcFlags.TX_CMD_ACK | SisoRpcFlags.AUTH_REQUIRED | SisoRpcFlags.HAS_BODY, status: 0, body }),
    };

    const rx = {
      subscribe(entity: keyof E & string, lastSeq: number, onDelta: (pkt: Uint8Array) => void) {
        const entityReg = entityRegs.get(entity)!;
        if (!transport) return () => {};
        return transport.subscribeRx(entityReg, tHash, lastSeq, onDelta);
      },
    };

    return { tenantHash: tHash, db, action, tx, rx };
  }

  function computeCapMask(): number {
    let mask = 0;
    if (config.capabilities) {
      for (const c of config.capabilities) mask = (mask | CAP_CODE[c]) >>> 0;
    }
    for (const name of Object.keys(config.entities)) {
      mask = (mask | ADAPTER_CAP[config.entities[name]!.adapter]) >>> 0;
    }
    if (config.plans) {
      for (const p of Object.keys(config.plans)) {
        mask = (mask | ADAPTER_CAP[config.plans[p]!.adapter]) >>> 0;
      }
    }
    return mask >>> 0;
  }

  function compileDpk2(): Uint8Array {
    // Emit normative zero-JSON .dpk2 schema + capability + RBAC manifest (05_DOLP_SERVER_WIRE_CONTRACT.md §3.1)
    const enc = new TextEncoder();
    const appBytes = enc.encode(config.appName);
    const capMask = computeCapMask();
    const chunks: Uint8Array[] = [];
    let totalLen = 4 + 2 + appBytes.byteLength;

    const pushU16 = (b: number[], v: number) => { b.push(v & 0xff, (v >> 8) & 0xff); };
    const pushU64 = (b: number[], v: bigint) => {
      for (let i = 0; i < 8; i++) b.push(Number((v >> BigInt(i * 8)) & 0xffn));
    };

    const hdrBytes: number[] = [
      capMask & 0xff, (capMask >> 8) & 0xff, (capMask >> 16) & 0xff, (capMask >> 24) & 0xff,
      appBytes.byteLength & 0xff, (appBytes.byteLength >> 8) & 0xff,
    ];
    chunks.push(Uint8Array.from(hdrBytes), appBytes);

    const entityEntries = Array.from(entityRegs.entries());
    for (const [eName, reg] of entityEntries) {
      const spec = config.entities[eName]!;
      const nameBytes = enc.encode(eName);
      const fieldNames = Object.keys(spec.fields);
      const rMask = rolesToMask(spec.roles?.read, ROLE_BIT.viewer | ROLE_BIT.operator | ROLE_BIT.engineer | ROLE_BIT.admin | ROLE_BIT.master);
      const wMask = rolesToMask(spec.roles?.write, ROLE_BIT.operator | ROLE_BIT.admin | ROLE_BIT.master);
      const meta: number[] = [];
      pushU16(meta, reg);
      meta.push(ADAPTER_CODE[spec.adapter] & 0xff, fieldNames.length & 0xff);
      pushU64(meta, rMask);
      pushU64(meta, wMask);
      pushU16(meta, nameBytes.byteLength);
      chunks.push(Uint8Array.from(meta), nameBytes);
      totalLen += meta.length + nameBytes.byteLength;

      for (const fName of fieldNames) {
        const fs = spec.fields[fName]!;
        const fRec: number[] = [];
        pushU16(fRec, fieldIdFor(fName));
        fRec.push((fs.subGroup ?? 0) & 0xff, VALTYPE_CODE[fs.type] & 0xff, fs.required ? 1 : 0, 0x00);
        const fArr = Uint8Array.from(fRec);
        chunks.push(fArr);
        totalLen += fArr.byteLength;
      }
    }

    const planEntries = Array.from(planIds.entries());
    for (const [pName, pid] of planEntries) {
      const pSpec = config.plans![pName]!;
      const pBytes = enc.encode(pName);
      const pMask = rolesToMask(pSpec.roles, ROLE_BIT.operator | ROLE_BIT.admin | ROLE_BIT.master);
      const pMeta: number[] = [];
      pushU16(pMeta, pid);
      pMeta.push(ADAPTER_CODE[pSpec.adapter] & 0xff, 0x00);
      pushU64(pMeta, pMask);
      pushU16(pMeta, pBytes.byteLength);
      chunks.push(Uint8Array.from(pMeta), pBytes);
      totalLen += pMeta.length + pBytes.byteLength;
    }

    const body = new Uint8Array(totalLen);
    let off = 0;
    for (const c of chunks) {
      body.set(c, off);
      off += c.byteLength;
    }
    return encodeDpk2({
      flags: 0x0001, // STRICT_TENANT
      entityCount: entityEntries.length,
      planCount: planEntries.length,
      payload: body,
    });
  }

  return { config, entityRegs, planIds, computeCapMask, buildSession, compileDpk2 };
}
