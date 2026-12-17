/**
 * wire_codec.ts — Zero-JSON, Zero-Regex Normative Binary Codec
 *
 * Implements register-plan/05_DOLP_SERVER_WIRE_CONTRACT.md:
 *   - IEEE CRC-32 verification
 *   - TitanOpcode64 (32B, v1 compatible)
 *   - .dpk2 Container Header (32B)
 *   - Micro 'S','I' Frame (6B)
 *   - TCP SISO-RPC 'S','X' Frame (16B + body)
 *   - Binary DB Request 'D','B' (24B + Pred/Mut entries) & Response 'D','R' (20B)
 *   - Binary Action 'A','C' Frame (20B)
 *   - AuthClaims (48B)
 */

import {
  ACTION_HDR_BYTES,
  AUTH_CLAIMS_BYTES,
  ActionOpcode,
  DB_REQ_HDR_BYTES,
  DB_RES_HDR_BYTES,
  DPK2_HDR_BYTES,
  DbAdapter,
  DbOp,
  ErrCode,
  MICRO_SI_BYTES,
  PROTOCOL_VER,
  PredOp,
  SISO_RPC_HDR_BYTES,
  TITAN64_BYTES,
  ValType,
} from './reg_symbols';

export class WireContractError extends Error {
  public readonly code: ErrCode;
  constructor(code: ErrCode, message: string) {
    super(`[0x${code.toString(16).toUpperCase()}] ${message}`);
    this.code = code;
    this.name = 'WireContractError';
  }
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(buf: Uint8Array, start = 0, end = buf.length): number {
  let crc = 0xffffffff;
  for (let i = start; i < end; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function asView(buf: Uint8Array): DataView {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
}

// --- Format A1: TitanOpcode64 (32 bytes, v1 parity) ---
export interface TitanOpcode64Frame {
  domain: number;
  parent: number;
  subGroup: number;
  slot: number;
  op: number;
  valType: ValType;
  flags: number;
  reqSeq: number;
  valScalar: bigint;
  payloadLen: number;
}

export function encodeTitanOpcode64(f: TitanOpcode64Frame): Uint8Array {
  const out = new Uint8Array(TITAN64_BYTES);
  const v = asView(out);
  v.setUint32(0, f.domain >>> 0, true);
  v.setUint16(4, f.parent & 0xffff, true);
  out[6] = f.subGroup & 0xff;
  out[7] = f.slot & 0xff;
  out[8] = f.op & 0xff;
  out[9] = f.valType & 0xff;
  v.setUint16(10, f.flags & 0xffff, true);
  v.setUint32(12, f.reqSeq >>> 0, true);
  v.setBigInt64(16, f.valScalar, true);
  v.setUint32(24, f.payloadLen >>> 0, true);
  // Bytes 28..31 reserved = 0x00000000
  return out;
}

export function decodeTitanOpcode64(buf: Uint8Array): TitanOpcode64Frame {
  if (buf.byteLength < TITAN64_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'TitanOpcode64 < 32B');
  }
  const v = asView(buf);
  if (v.getUint32(28, true) !== 0) {
    throw new WireContractError(ErrCode.ERR_BAD_VERSION_RSVD, 'TitanOpcode64 reserved non-zero');
  }
  return {
    domain: v.getUint32(0, true),
    parent: v.getUint16(4, true),
    subGroup: buf[6]!,
    slot: buf[7]!,
    op: buf[8]!,
    valType: buf[9]! as ValType,
    flags: v.getUint16(10, true),
    reqSeq: v.getUint32(12, true),
    valScalar: v.getBigInt64(16, true),
    payloadLen: v.getUint32(24, true),
  };
}

// --- Format A2: .dpk2 Server Package Container (32B header + payload) ---
export interface Dpk2Container {
  flags: number;
  entityCount: number;
  planCount: number;
  payload: Uint8Array;
}

export function encodeDpk2(c: Dpk2Container): Uint8Array {
  const out = new Uint8Array(DPK2_HDR_BYTES + c.payload.byteLength);
  const v = asView(out);
  out[0] = 0x44; out[1] = 0x50; out[2] = 0x4b; out[3] = 0x32; // 'D','P','K','2'
  v.setUint16(4, PROTOCOL_VER, true);
  v.setUint16(6, c.flags & 0xffff, true);
  v.setUint16(8, c.entityCount & 0xffff, true);
  v.setUint16(10, c.planCount & 0xffff, true);
  v.setUint32(12, c.payload.byteLength >>> 0, true);
  v.setUint32(16, crc32(c.payload), true);
  // Bytes 20..31 remain 0x00
  out.set(c.payload, DPK2_HDR_BYTES);
  return out;
}

export function decodeDpk2(buf: Uint8Array): Dpk2Container {
  if (buf.byteLength < DPK2_HDR_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DPK2 < 32B');
  }
  if (buf[0] !== 0x44 || buf[1] !== 0x50 || buf[2] !== 0x4b || buf[3] !== 0x32) {
    throw new WireContractError(ErrCode.ERR_BAD_MAGIC, 'Invalid DPK2 magic');
  }
  const v = asView(buf);
  if (v.getUint16(4, true) !== PROTOCOL_VER) {
    throw new WireContractError(ErrCode.ERR_BAD_VERSION_RSVD, 'Unsupported DPK2 version');
  }
  for (let i = 20; i < 32; i++) {
    if (buf[i] !== 0) {
      throw new WireContractError(ErrCode.ERR_BAD_VERSION_RSVD, 'DPK2 reserved byte non-zero');
    }
  }
  const payloadLen = v.getUint32(12, true);
  if (buf.byteLength < DPK2_HDR_BYTES + payloadLen) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DPK2 payload truncated');
  }
  const expectedCrc = v.getUint32(16, true);
  const payload = buf.subarray(DPK2_HDR_BYTES, DPK2_HDR_BYTES + payloadLen);
  if (crc32(payload) !== expectedCrc) {
    throw new WireContractError(ErrCode.ERR_CRC_MISMATCH, 'DPK2 CRC-32 mismatch');
  }
  return {
    flags: v.getUint16(6, true),
    entityCount: v.getUint16(8, true),
    planCount: v.getUint16(10, true),
    payload,
  };
}

// --- Format B: Micro 6B 'S','I' Frame ---
export function encodeMicroSi(bus: number, regLo: number, val16: number): Uint8Array {
  const out = new Uint8Array(MICRO_SI_BYTES);
  out[0] = 0x53; out[1] = 0x49;
  out[2] = bus & 0xff;
  out[3] = regLo & 0xff;
  asView(out).setUint16(4, val16 & 0xffff, true);
  return out;
}

export function decodeMicroSi(buf: Uint8Array): { bus: number; regLo: number; val16: number } {
  if (buf.byteLength < MICRO_SI_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'SI frame < 6B');
  }
  if (buf[0] !== 0x53 || buf[1] !== 0x49) {
    throw new WireContractError(ErrCode.ERR_BAD_MAGIC, 'Invalid SI magic');
  }
  return { bus: buf[2]!, regLo: buf[3]!, val16: asView(buf).getUint16(4, true) };
}

// --- Format C: TCP SISO-RPC 'S','X' Frame ---
export interface SisoRpcFrame {
  reqId: number;
  reg: number;
  flags: number;
  status: number;
  body: Uint8Array;
}

export function encodeSisoRpc(f: SisoRpcFrame): Uint8Array {
  const out = new Uint8Array(SISO_RPC_HDR_BYTES + f.body.byteLength);
  const v = asView(out);
  out[0] = 0x53; out[1] = 0x58; // 'S','X'
  v.setUint32(2, f.reqId >>> 0, true);
  v.setUint16(6, f.reg & 0xffff, true);
  out[8] = f.flags & 0xff;
  out[9] = 0x00; // reserved MUST be 0
  v.setUint16(10, f.status & 0xffff, true);
  v.setUint32(12, f.body.byteLength >>> 0, true);
  out.set(f.body, SISO_RPC_HDR_BYTES);
  return out;
}

export function decodeSisoRpc(buf: Uint8Array): SisoRpcFrame {
  if (buf.byteLength < SISO_RPC_HDR_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'SX header < 16B');
  }
  if (buf[0] !== 0x53 || buf[1] !== 0x58) {
    throw new WireContractError(ErrCode.ERR_BAD_MAGIC, 'Invalid SX magic');
  }
  if (buf[9] !== 0) {
    throw new WireContractError(ErrCode.ERR_BAD_VERSION_RSVD, 'SX reserved byte non-zero');
  }
  const v = asView(buf);
  const bodyLen = v.getUint32(12, true);
  if (buf.byteLength < SISO_RPC_HDR_BYTES + bodyLen) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'SX body truncated');
  }
  return {
    reqId: v.getUint32(2, true),
    reg: v.getUint16(6, true),
    flags: buf[8]!,
    status: v.getUint16(10, true),
    body: buf.subarray(SISO_RPC_HDR_BYTES, SISO_RPC_HDR_BYTES + bodyLen),
  };
}

// --- Format D/E: Binary Multi-DB Request ('D','B') & Response ('D','R') ---
export interface EncodedPredEntry {
  fieldId: number;
  subGroup: number;
  predOp: PredOp;
  valType: ValType;
  valBytes: Uint8Array;
}

export interface EncodedMutEntry {
  fieldId: number;
  subGroup: number;
  valType: ValType;
  mutOp: number;
  valBytes: Uint8Array;
}

export interface DbRequestFrame {
  op: DbOp;
  adapter: DbAdapter;
  entityReg: number;
  planId: number;
  tenantHash: number;
  limit: number;
  offset: number;
  txFlags: number;
  preds: EncodedPredEntry[];
  muts: EncodedMutEntry[];
}

const UTF8_ENC = new TextEncoder();

export function encodeValBytes(valType: ValType, value: unknown): Uint8Array {
  if (valType === ValType.VNULL || value === null || value === undefined) return new Uint8Array(0);
  if (valType === ValType.BOOL) return new Uint8Array([value ? 1 : 0]);
  if (valType === ValType.INT64 || valType === ValType.TS_MS) {
    const b = new Uint8Array(8);
    asView(b).setBigInt64(0, typeof value === 'bigint' ? value : BigInt(Math.trunc(Number(value))), true);
    return b;
  }
  if (valType === ValType.FLOAT64) {
    const b = new Uint8Array(8);
    asView(b).setFloat64(0, Number(value), true);
    return b;
  }
  if (valType === ValType.BYTES && value instanceof Uint8Array) return value;
  return UTF8_ENC.encode(String(value));
}

export function encodeDbRequest(r: DbRequestFrame): Uint8Array {
  let bodyLen = 0;
  for (const p of r.preds) bodyLen += 8 + p.valBytes.byteLength;
  for (const m of r.muts) bodyLen += 8 + m.valBytes.byteLength;
  const out = new Uint8Array(DB_REQ_HDR_BYTES + bodyLen);
  const v = asView(out);
  out[0] = 0x44; out[1] = 0x42; // 'D','B'
  out[2] = r.op & 0xff;
  out[3] = r.adapter & 0xff;
  v.setUint16(4, r.entityReg & 0xffff, true);
  v.setUint16(6, r.planId & 0xffff, true);
  v.setUint32(8, r.tenantHash >>> 0, true);
  v.setUint16(12, r.preds.length & 0xffff, true);
  v.setUint16(14, r.muts.length & 0xffff, true);
  v.setUint16(16, r.limit & 0xffff, true);
  v.setUint16(18, r.offset & 0xffff, true);
  out[20] = r.txFlags & 0xff;
  // bytes 21..23 reserved 0
  let off = DB_REQ_HDR_BYTES;
  for (const p of r.preds) {
    v.setUint16(off, p.fieldId & 0xffff, true);
    out[off + 2] = p.subGroup & 0xff;
    out[off + 3] = p.predOp & 0xff;
    out[off + 4] = p.valType & 0xff;
    out[off + 5] = 0x00;
    v.setUint16(off + 6, p.valBytes.byteLength & 0xffff, true);
    out.set(p.valBytes, off + 8);
    off += 8 + p.valBytes.byteLength;
  }
  for (const m of r.muts) {
    v.setUint16(off, m.fieldId & 0xffff, true);
    out[off + 2] = m.subGroup & 0xff;
    out[off + 3] = m.valType & 0xff;
    out[off + 4] = m.mutOp & 0xff;
    out[off + 5] = 0x00;
    v.setUint16(off + 6, m.valBytes.byteLength & 0xffff, true);
    out.set(m.valBytes, off + 8);
    off += 8 + m.valBytes.byteLength;
  }
  return out;
}

export function decodeDbRequest(buf: Uint8Array): DbRequestFrame {
  if (buf.byteLength < DB_REQ_HDR_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DB request < 24B');
  }
  if (buf[0] !== 0x44 || buf[1] !== 0x42) {
    throw new WireContractError(ErrCode.ERR_BAD_MAGIC, 'Invalid DB magic');
  }
  if (buf[21] !== 0 || buf[22] !== 0 || buf[23] !== 0) {
    throw new WireContractError(ErrCode.ERR_BAD_VERSION_RSVD, 'DB reserved bytes non-zero');
  }
  const v = asView(buf);
  const predCount = v.getUint16(12, true);
  const mutCount = v.getUint16(14, true);
  let off = DB_REQ_HDR_BYTES;
  const preds: EncodedPredEntry[] = [];
  for (let i = 0; i < predCount; i++) {
    if (off + 8 > buf.byteLength) throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DB pred header truncated');
    const valLen = v.getUint16(off + 6, true);
    if (off + 8 + valLen > buf.byteLength) throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DB pred val truncated');
    preds.push({
      fieldId: v.getUint16(off, true),
      subGroup: buf[off + 2]!,
      predOp: buf[off + 3]! as PredOp,
      valType: buf[off + 4]! as ValType,
      valBytes: buf.subarray(off + 8, off + 8 + valLen),
    });
    off += 8 + valLen;
  }
  const muts: EncodedMutEntry[] = [];
  for (let i = 0; i < mutCount; i++) {
    if (off + 8 > buf.byteLength) throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DB mut header truncated');
    const valLen = v.getUint16(off + 6, true);
    if (off + 8 + valLen > buf.byteLength) throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DB mut val truncated');
    muts.push({
      fieldId: v.getUint16(off, true),
      subGroup: buf[off + 2]!,
      valType: buf[off + 3]! as ValType,
      mutOp: buf[off + 4]!,
      valBytes: buf.subarray(off + 8, off + 8 + valLen),
    });
    off += 8 + valLen;
  }
  return {
    op: buf[2]! as DbOp,
    adapter: buf[3]! as DbAdapter,
    entityReg: v.getUint16(4, true),
    planId: v.getUint16(6, true),
    tenantHash: v.getUint32(8, true),
    limit: v.getUint16(16, true),
    offset: v.getUint16(18, true),
    txFlags: buf[20]!,
    preds,
    muts,
  };
}

export interface DbResponseHeader {
  status: ErrCode;
  seq: number;
  rowCount: number;
  affected: number;
  latencyUs: number;
}

export function encodeDbResponseHeader(h: DbResponseHeader): Uint8Array {
  const out = new Uint8Array(DB_RES_HDR_BYTES);
  const v = asView(out);
  out[0] = 0x44; out[1] = 0x52; // 'D','R'
  v.setUint16(2, h.status & 0xffff, true);
  v.setUint32(4, h.seq >>> 0, true);
  v.setUint32(8, h.rowCount >>> 0, true);
  v.setUint32(12, h.affected >>> 0, true);
  v.setUint32(16, h.latencyUs >>> 0, true);
  return out;
}

export function decodeDbResponseHeader(buf: Uint8Array): DbResponseHeader {
  if (buf.byteLength < DB_RES_HDR_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DR header < 20B');
  }
  if (buf[0] !== 0x44 || buf[1] !== 0x52) {
    throw new WireContractError(ErrCode.ERR_BAD_MAGIC, 'Invalid DR magic');
  }
  const v = asView(buf);
  return {
    status: v.getUint16(2, true) as ErrCode,
    seq: v.getUint32(4, true),
    rowCount: v.getUint32(8, true),
    affected: v.getUint32(12, true),
    latencyUs: v.getUint32(16, true),
  };
}

export interface DecodedDbField {
  fieldId: number;
  subGroup: number;
  valType: ValType;
  valBytes: Uint8Array;
}

export interface DecodedDbResponsePayload {
  header: DbResponseHeader;
  rows: DecodedDbField[][];
}

export function decodeDbResponsePayload(buf: Uint8Array): DecodedDbResponsePayload {
  const header = decodeDbResponseHeader(buf);
  const rows: DecodedDbField[][] = [];
  if (buf.byteLength === DB_RES_HDR_BYTES) return { header, rows };
  const v = asView(buf);
  let off = DB_RES_HDR_BYTES;
  for (let r = 0; r < header.rowCount && off + 2 <= buf.byteLength; r++) {
    const fc = v.getUint16(off, true);
    off += 2;
    const fields: DecodedDbField[] = [];
    for (let f = 0; f < fc; f++) {
      if (off + 6 > buf.byteLength) throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DR row field header truncated');
      const fieldId = v.getUint16(off, true);
      const subGroup = buf[off + 2]!;
      const valType = buf[off + 3]! as ValType;
      const valLen = v.getUint16(off + 4, true);
      off += 6;
      if (off + valLen > buf.byteLength) throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'DR row field value truncated');
      fields.push({ fieldId, subGroup, valType, valBytes: buf.subarray(off, off + valLen) });
      off += valLen;
    }
    rows.push(fields);
  }
  return { header, rows };
}

// --- Format F: Binary Action Frame ('A','C' — 20B) ---
export interface ActionFrame {
  actionOp: ActionOpcode;
  entityReg: number;
  fieldId: number;
  tenantHash: number;
  recordId: number;
  idemKey: number;
}

export function encodeActionFrame(a: ActionFrame): Uint8Array {
  const out = new Uint8Array(ACTION_HDR_BYTES);
  const v = asView(out);
  out[0] = 0x41; out[1] = 0x43; // 'A','C'
  v.setUint16(2, a.actionOp & 0xffff, true);
  v.setUint16(4, a.entityReg & 0xffff, true);
  v.setUint16(6, a.fieldId & 0xffff, true);
  v.setUint32(8, a.tenantHash >>> 0, true);
  v.setUint32(12, a.recordId >>> 0, true);
  v.setUint32(16, a.idemKey >>> 0, true);
  return out;
}

export function decodeActionFrame(buf: Uint8Array): ActionFrame {
  if (buf.byteLength < ACTION_HDR_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'AC frame < 20B');
  }
  if (buf[0] !== 0x41 || buf[1] !== 0x43) {
    throw new WireContractError(ErrCode.ERR_BAD_MAGIC, 'Invalid AC magic');
  }
  const v = asView(buf);
  return {
    actionOp: v.getUint16(2, true) as ActionOpcode,
    entityReg: v.getUint16(4, true),
    fieldId: v.getUint16(6, true),
    tenantHash: v.getUint32(8, true),
    recordId: v.getUint32(12, true),
    idemKey: v.getUint32(16, true),
  };
}

// --- Format G: AuthClaims Frame (48B) ---
export interface AuthClaimsFrame {
  userId: bigint;
  tenantHash: number;
  roleMask: bigint;
  permLow: bigint;
  permHigh: bigint;
  issuedAt: number;
  expiresAt: number;
  sessionEpoch: number;
}

export function encodeAuthClaims(c: AuthClaimsFrame): Uint8Array {
  const out = new Uint8Array(AUTH_CLAIMS_BYTES);
  const v = asView(out);
  v.setBigUint64(0, c.userId, true);
  v.setUint32(8, c.tenantHash >>> 0, true);
  v.setBigUint64(12, c.roleMask, true);
  v.setBigUint64(20, c.permLow, true);
  v.setBigUint64(28, c.permHigh, true);
  v.setUint32(36, c.issuedAt >>> 0, true);
  v.setUint32(40, c.expiresAt >>> 0, true);
  v.setUint32(44, c.sessionEpoch >>> 0, true);
  return out;
}

export function decodeAuthClaims(buf: Uint8Array): AuthClaimsFrame {
  if (buf.byteLength < AUTH_CLAIMS_BYTES) {
    throw new WireContractError(ErrCode.ERR_FRAME_TRUNCATED, 'AuthClaims < 48B');
  }
  const v = asView(buf);
  return {
    userId: v.getBigUint64(0, true),
    tenantHash: v.getUint32(8, true),
    roleMask: v.getBigUint64(12, true),
    permLow: v.getBigUint64(20, true),
    permHigh: v.getBigUint64(28, true),
    issuedAt: v.getUint32(36, true),
    expiresAt: v.getUint32(40, true),
    sessionEpoch: v.getUint32(44, true),
  };
}
