/**
 * reg_symbols.ts — Fixed Server Register Map (TypeScript Single Source of Truth)
 *
 * Parity 1:1 with register-plan/00..06_*.md & include/server_reg_symbols.hpp.
 * Hex register addresses MUST stay encapsulated here and in the codec.
 */

export const PROTOCOL_VER = 0x0301 as const;
export const TITAN64_BYTES = 32 as const;
export const DPK2_HDR_BYTES = 32 as const;
export const MICRO_SI_BYTES = 6 as const;
export const SISO_RPC_HDR_BYTES = 16 as const;
export const DB_REQ_HDR_BYTES = 24 as const;
export const DB_RES_HDR_BYTES = 20 as const;
export const ACTION_HDR_BYTES = 20 as const;
export const AUTH_CLAIMS_BYTES = 48 as const;

export const DOMAIN = {
  SYSTEM: 0x00000000,
  APP_DEFAULT: 0x00000010,
  SHARED_MIN: 0x00010000,
  SHARED_MAX: 0x7fffffff,
  SESSION_MIN: 0x80000000,
} as const;

export const BANK = {
  SYS_BASE: 0x0000,
  BUS_BASE: 0x0100,
  AUTH_BASE: 0x0200,
  DISK_BASE: 0x0300,
  EDGE_BASE: 0x0400,
  TIME_BASE: 0x0500,
  NOTIF_BASE: 0x0600,
  ACTION_BASE: 0x0700,
  DB_BASE: 0x0800,
  RSVD_SYS: 0x0900,
  ENTITY_MIN: 0x1000,
  ENTITY_MAX: 0x6fff,
  PLAN_MIN: 0x7000,
  PLAN_MAX: 0x7fff,
} as const;

export const REG = {
  // 0x0000 Kernel & Errors
  SYS_SERVER_CORE: 0x0000,
  SYS_VERT_SCALER: 0x0001,
  SYS_HORIZ_CLUSTER: 0x0002,
  SYS_CACHE_METRICS: 0x0003,
  SYS_ERR_CODE: 0x00f0,
  SYS_ERR_SOURCE: 0x00f1,
  SYS_ERR_MESSAGE: 0x00f2,
  SYS_ERR_CTRL: 0x00f3,

  // 0x0100 Bus, Transport & Dual-Bus Failover
  BUS_HTTP_SSE: 0x0100,
  BUS_TCP_SISO: 0x0101,
  BUS_UDP_TELEMETRY: 0x0102,
  BUS_WS_MEDIA: 0x0103,
  BUS_DLS1_DRIVER: 0x0110,
  BUS_A_SERVER_CTRL: 0x0120,
  BUS_B_DATA_DB: 0x0121,
  BUS_SHARED_MIRROR: 0x0122,
  BUS_FAILOVER_CTRL: 0x0123,
  BUS_WAL_SPOOL: 0x0124,
  BUS_HEALTH_HEARTBEAT: 0x0125,

  // 0x0200 Auth, RBAC, RateLimit & Tenant Fence
  AUTH_CTRL: 0x0200,
  AUTH_CLAIMS: 0x0201,
  AUTH_RBAC: 0x0202,
  AUTH_TENANT: 0x0203,
  AUTH_DEVICE: 0x0204,
  AUTH_RATELIMIT: 0x0205,
  AUTH_CORS_CSRF: 0x0206,
  AUTH_AUDIT: 0x0210,

  // 0x0300 Disk, WAL, Media & Shards
  DISK_KV: 0x0300,
  DISK_WAL: 0x0301,
  DISK_MEDIA: 0x0310,
  DISK_SHARDS: 0x0320,

  // 0x0400 Quarantined External Edge Gateways
  EDGE_HTTP: 0x0401,
  EDGE_JSON_TO_SISO: 0x0407,
  EDGE_PAY_WEBHOOK: 0x0420,
  EDGE_SMS_SMTP: 0x0430,
  EDGE_FCM_REST: 0x0440,

  // 0x0500 Time & Patro BS
  TIME_CRON: 0x0500,
  TIME_PATRO_BS: 0x0510,
  TIME_LEASE_LOCK: 0x0520,

  // 0x0600 Notifications & FCM Doorbell
  NOTIF_CHANNEL: 0x0600,
  NOTIF_POST: 0x0620,
  NOTIF_CONTENT: 0x0621,
  NOTIF_WAKE_CTRL: 0x0641,
  NOTIF_FCM_TOKEN: 0x0650,

  // 0x0700 SISO Action, TX_STREAM/TX_CMD & RX Replay
  ACTION_CTRL: 0x0700,
  ACTION_RBAC_GATE: 0x0701,
  ACTION_IDEM_CACHE: 0x0702,
  ACTION_ACK: 0x0703,
  TX_STREAM_CTRL: 0x0710,
  TX_CMD_CTRL: 0x0711,
  RX_SUB_CTRL: 0x0712,
  RX_REPLAY_RING: 0x0713,

  // 0x0800 Universal Multi-DB Binary Bus
  DB_CTRL: 0x0800,
  DB_STATUS: 0x0801,
  DB_QUERY: 0x0802,
  DB_FILTER: 0x0803,
  DB_MUTATION: 0x0804,
  DB_RESULT: 0x0805,
} as const;

export type RegisterAddress = (typeof REG)[keyof typeof REG];

export const ActionOpcode = {
  ACT_TOGGLE: 0x0701,
  ACT_SAVE: 0x0702,
  ACT_PATCH: 0x0703,
  ACT_DEL: 0x0704,
  ACT_ADD: 0x0705,
  ACT_CLEAR: 0x0706,
  ACT_MOV: 0x0707,
  ACT_SWAP: 0x0708,
  ACT_RUN_PLAN: 0x0709,
} as const;
export type ActionOpcode = (typeof ActionOpcode)[keyof typeof ActionOpcode];

export const DbOp = {
  FIND: 0x01,
  AGG: 0x02,
  PUT: 0x03,
  PATCH: 0x04,
  DEL: 0x05,
  TX_BEGIN: 0x06,
  TX_COMMIT: 0x07,
  TX_ROLLBACK: 0x08,
  EXEC_PLAN: 0x09,
  TS_APPEND: 0x0a,
  TS_RANGE: 0x0b,
} as const;
export type DbOp = (typeof DbOp)[keyof typeof DbOp];

export const DbAdapter = {
  AUTO: 0x00,
  MYSQL: 0x01,
  POSTGRES: 0x02,
  SQLITE: 0x03,
  MONGO: 0x04,
  REDIS: 0x05,
  TITAN_KV: 0x06,
  TIMESCALE: 0x07,
} as const;
export type DbAdapter = (typeof DbAdapter)[keyof typeof DbAdapter];

export const PredOp = {
  EQ: 0x01,
  NE: 0x02,
  GT: 0x03,
  GTE: 0x04,
  LT: 0x05,
  LTE: 0x06,
  IN: 0x07,
  LIKE: 0x08,
} as const;
export type PredOp = (typeof PredOp)[keyof typeof PredOp];

export const AggOp = {
  COUNT: 0x01,
  SUM: 0x02,
  AVG: 0x03,
  MIN: 0x04,
  MAX: 0x05,
} as const;
export type AggOp = (typeof AggOp)[keyof typeof AggOp];

export const ValType = {
  VNULL: 0x00,
  INT64: 0x01,
  FLOAT64: 0x02,
  STRING: 0x03,
  BOOL: 0x04,
  BYTES: 0x05,
  TS_MS: 0x06,
} as const;
export type ValType = (typeof ValType)[keyof typeof ValType];

export const SisoRpcFlags = {
  TX_STREAM: 0x01,
  TX_CMD_ACK: 0x02,
  AUTH_REQUIRED: 0x04,
  HAS_BODY: 0x08,
} as const;

export const BusChannel = {
  SERVER_CTRL: 0x01,
  DATA_DB: 0x02,
  SHARED_MIRROR: 0x03,
} as const;
export type BusChannel = (typeof BusChannel)[keyof typeof BusChannel];

export const BusState = {
  HEALTHY: 0x00,
  DEGRADED: 0x01,
  OPEN_FAILOVER: 0x02,
  RECOVERING: 0x03,
} as const;
export type BusState = (typeof BusState)[keyof typeof BusState];

export const DbTxFlags = {
  IN_TX: 0x01,
  EMIT_RX_DELTA: 0x02,
  ALLOW_TRUNCATE: 0x04,
  SERVED_VIA_MIRROR: 0x08,
  SPOOLED_TO_WAL: 0x10,
} as const;

export const CapMask = {
  CAP_TITAN_KV: 0x00000001,
  CAP_SQLITE: 0x00000002,
  CAP_MYSQL: 0x00000004,
  CAP_POSTGRES: 0x00000008,
  CAP_TIMESCALE: 0x00000010,
  CAP_MONGO: 0x00000020,
  CAP_REDIS: 0x00000040,
  CAP_EDGE_HTTP: 0x00000100,
  CAP_PAY_WEBHOOK: 0x00000200,
  CAP_FCM_DOORBELL: 0x00000400,
  CAP_PATRO_BS: 0x00000800,
  CAP_CRON: 0x00001000,
  CAP_MEDIA_VDISK: 0x00002000,
} as const;
export type CapMask = (typeof CapMask)[keyof typeof CapMask];

export const ErrCode = {
  OK: 0x0000,
  ERR_BAD_MAGIC: 0xe001,
  ERR_BAD_VERSION_RSVD: 0xe002,
  ERR_CRC_MISMATCH: 0xe003,
  ERR_FRAME_TRUNCATED: 0xe004,
  ERR_UNAUTHORIZED: 0xe010,
  ERR_TOKEN_EXPIRED: 0xe011,
  ERR_TOKEN_REVOKED: 0xe012,
  ERR_TENANT_FENCE: 0xe013,
  ERR_RATE_LIMITED: 0xe014,
  ERR_DB_UNKNOWN_ENTITY: 0xe020,
  ERR_DB_UNKNOWN_PLAN: 0xe021,
  ERR_DB_POOL_EXHAUSTED: 0xe022,
  ERR_DB_CONSTRAINT: 0xe023,
  ERR_DB_UNSAFE_DELETE: 0xe024,
  ERR_ACTION_IDEM_CONFLICT: 0xe030,
  ERR_RX_RESYNC_NEEDED: 0xe031,
  ERR_EDGE_SIG_INVALID: 0xe040,
} as const;
export type ErrCode = (typeof ErrCode)[keyof typeof ErrCode];

const UTF8_ENC = new TextEncoder();

/** Deterministic 32-bit FNV-1a over UTF-8 bytes (Zero Regex, Zero JSON). */
export function fnv1a32(name: string): number {
  let h = 0x811c9dc5;
  const bytes = UTF8_ENC.encode(name);
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i]!;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

export function entityRegFor(entityName: string): number {
  const span = BANK.ENTITY_MAX - BANK.ENTITY_MIN + 1;
  return BANK.ENTITY_MIN + (fnv1a32(entityName) % span);
}

export function planIdFor(planName: string): number {
  const span = BANK.PLAN_MAX - BANK.PLAN_MIN + 1;
  return BANK.PLAN_MIN + (fnv1a32(planName) % span);
}

export function fieldIdFor(fieldName: string): number {
  return (fnv1a32(fieldName) & 0xffff) || 1;
}

export function tenantHashFor(tenantSlug: string): number {
  return fnv1a32(tenantSlug);
}
