# 05: Normative Dolp-Server Wire Contract (`TitanBus64`, `DPK2`, `SI`, `SX`, `DB`/`DR`, `AC`)
> **Absolute Byte-Level Authority (`PROTOCOL_VER = 0x0301`)**
> Aligned with `D:\danphe-native-pro\register-plan\23_DOLP_WIRE_CONTRACT.md` and backwards-compatible with v1 `TitanOpcode64` & `DLS1`.
> Violation of magic bytes, header size, `PROTOCOL_VER`, reserved `0x00` bytes, or CRC32 **MUST reject the entire packet** with `0xE001..0xE004`.

---

## 1. Endianness & Normative Safety Rules

- Multi-byte integers (`uint16_le`, `uint32_le`, `uint64_le`, `float64_le`) are **Little-Endian**.
- All `reserved` fields MUST be `0x00` on send and validated `=== 0x00` on strict audit; non-zero fails with `0xE002 ERR_BAD_VERSION_RSVD`.
- Any packet truncated below its fixed header or declared body length fails with `0xE004 ERR_FRAME_TRUNCATED`.

---

## 2. Format A1: Legacy-Compatible `TitanOpcode64` Register Frame (Exact 32 Bytes)

Preserves 100% v1 `titan_bus_64.hpp` binary compatibility (`[domain(32)|parent(16)|sub(8)|slot(8)]`):

| Offset | Size | Field | Value / Rule |
| :--- | :--- | :--- | :--- |
| `0..3` | 4B | `domain` | `uint32_le` (`SYSTEM=0`, `SHARED=0x00010000..0x7FFFFFFF`, `SESSION>=0x80000000`) |
| `4..5` | 2B | `parent` | `uint16_le` register bank/entity (`0x0000..0xFFFF`) |
| `6` | 1B | `subGroup` | `uint8` sub-group index |
| `7` | 1B | `slot` | `uint8` slot index |
| `8` | 1B | `op` | `1=SET, 2=GET, 3=SUB, 4=UNSUB, 5=PUSH, 6=SNAPSHOT, 7=ACK, 8=PING, 9=BATCH` |
| `9` | 1B | `valType` | `ValType` (`0..6`) |
| `10..11` | 2B | `flags` | `uint16_le` |
| `12..15` | 4B | `reqSeq` | `uint32_le` correlation sequence |
| `16..23` | 8B | `valScalar` | `int64_le` / `float64_le` / inline numeric payload |
| `24..27` | 4B | `payloadLen` | `uint32_le` trailing bytes if string/bytes |
| `28..31` | 4B | `reserved` | **MUST be `0x00000000`** |

---

## 3. Format A2: `.dpk2` Server Blueprint Package Header (`'D','P','K','2'` — 32 Bytes)

Executable server blueprint container compiled by TypeScript SDK (distinct from 32B `TitanOpcode64` and `DLS1`):

| Offset | Size | Field | Value / Rule |
| :--- | :--- | :--- | :--- |
| `0..3` | 4B | `magic` | Exact ASCII `'D','P','K','2'` (`0x44, 0x50, 0x4B, 0x32`) |
| `4..5` | 2B | `protoVer` | `uint16_le` — MUST be `0x0301` |
| `6..7` | 2B | `flags` | `uint16_le` (`bit0=STRICT_TENANT`, `bit1=COMPRESSED`, `bit2=SIGNED`) |
| `8..9` | 2B | `entityCount` | `uint16_le` Entity schemas (`0x1000..0x6FFF`) |
| `10..11` | 2B | `planCount` | `uint16_le` Compiled Plans (`0x7000..0x7FFF`) |
| `12..15` | 4B | `payloadLen` | `uint32_le` body byte count following 32B header |
| `16..19` | 4B | `crc32` | `uint32_le` IEEE CRC-32 of body `[32 .. 32+payloadLen)` |
| `20..31` | 12B | `reserved` | **MUST be all `0x00`** (`0xE002` otherwise) |

### 3.1 `.dpk2` Body Layout (Selective Capabilities + RBAC Policies — Zero Bloat)

Immediately following byte 31 of the `.dpk2` header:
1. **`capMask` (`uint32_le`, 4B):** Bitmask of enabled capabilities (`CapMask`, unused drivers allocate 0 threads/pools):
   - `CAP_TITAN_KV = 0x0001`, `CAP_SQLITE = 0x0002`, `CAP_MYSQL = 0x0004`, `CAP_POSTGRES = 0x0008`, `CAP_TIMESCALE = 0x0010`, `CAP_MONGO = 0x0020`, `CAP_REDIS = 0x0040`, `CAP_EDGE_HTTP = 0x0100`, `CAP_PAY_WEBHOOK = 0x0200`, `CAP_FCM_DOORBELL = 0x0400`, `CAP_PATRO_BS = 0x0800`, `CAP_CRON = 0x1000`, `CAP_MEDIA_VDISK = 0x2000`.
2. **`appNameLen` (`uint16_le`, 2B) + `appNameBytes` (UTF-8)**
3. **`entityCount` Entity Records**, each packed sequentially as:
   - `entityReg (u16)`, `adapter (u8)`, `fieldCount (u8)`, `readRoleMask (u64_le)`, `writeRoleMask (u64_le)`, `nameLen (u16_le)`, `nameBytes (UTF-8)`
   - Followed by `fieldCount` Field Descriptors (`fieldId:u16_le`, `subGroup:u8`, `valType:u8`, `flags:u8`, `reserved:u8`)
4. **`planCount` Plan Records**, each packed sequentially as:
   - `planId (u16_le)`, `adapter (u8)`, `reserved (u8)`, `roleMask (u64_le)`, `nameLen (u16_le)`, `nameBytes (UTF-8)`

---

## 4. Format B: Micro SISO 6-Byte ESP8266/MCU Frame (`'S','I'`)

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0..1` | 2B | `magic` | `'S','I'` (`0x53, 0x49`) |
| `2` | 1B | `bus` | `0x01=UI`, `0x02=DATA`, `0x03=ACTION/AUTH` |
| `3` | 1B | `regLo` / `op` | Low register/opcode byte |
| `4..5` | 2B | `val16` | `uint16_le` immediate value |

---

## 5. Format C: TCP SISO-RPC Frame (`'S','X'` — 16-Byte Header, Port `:9092`)

| Offset | Size | Field | Value / Rule |
| :--- | :--- | :--- | :--- |
| `0..1` | 2B | `magic` | `'S','X'` (`0x53, 0x58`) |
| `2..5` | 4B | `reqId` | `uint32_le` correlation ID |
| `6..7` | 2B | `reg` | `uint16_le` register (`0x0000..0x7FFF`) |
| `8` | 1B | `flags` | `bit0=TX_STREAM`, `bit1=TX_CMD_ACK`, `bit2=AUTH_REQUIRED`, `bit3=HAS_BODY` |
| `9` | 1B | `reserved` | **MUST be `0x00`** |
| `10..11` | 2B | `status` | `uint16_le` (`0 = OK`, or `0xE000..0xE0FF`) |
| `12..15` | 4B | `bodyLen` | `uint32_le` (`<= 16 MiB` hard frame cap) |

---

## 6. Format D: Binary Multi-DB Request Frame (`'D','B'` — 24-Byte Header)

| Offset | Size | Field | Value / Rule |
| :--- | :--- | :--- | :--- |
| `0..1` | 2B | `magic` | `'D','B'` (`0x44, 0x42`) |
| `2` | 1B | `op` | `DbOp` (`0x01..0x0B`) |
| `3` | 1B | `adapter` | `DbAdapter` (`0x00..0x07`) |
| `4..5` | 2B | `entityReg` | `uint16_le` (`0x1000..0x6FFF`, or `0` for raw `EXEC_PLAN`) |
| `6..7` | 2B | `planId` | `uint16_le` (`0x7000..0x7FFF` when `op == EXEC_PLAN`; carries `txSlot` (`1..65535`) for `TX_COMMIT`/`TX_ROLLBACK` or `IN_TX` ops) |
| `8..11` | 4B | `tenantHash` | `uint32_le` verified against `AUTH_CLAIMS.tenantHash` |
| `12..13` | 2B | `predCount` | `uint16_le` encoded `PredEntry` records |
| `14..15` | 2B | `mutCount` | `uint16_le` encoded `MutEntry` records |
| `16..17` | 2B | `limit` | `uint16_le` (`0` = default 100, max 10000) |
| `18..19` | 2B | `offset` | `uint16_le` pagination offset |
| `20` | 1B | `txFlags` | `bit0=IN_TX`, `bit1=EMIT_RX_DELTA`, `bit2=ALLOW_TRUNCATE` |
| `21..23` | 3B | `reserved` | **MUST be `0x00, 0x00, 0x00`** |

## 7. Format E: Binary Multi-DB Response Header (`'D','R'` — 20-Byte Header)

| Offset | Size | Field | Value / Rule |
| :--- | :--- | :--- | :--- |
| `0..1` | 2B | `magic` | `'D','R'` (`0x44, 0x52`) |
| `2..3` | 2B | `status` | `uint16_le` (`0 = OK`, or `0xE000..0xE0FF`) |
| `4..7` | 4B | `seq` | `uint32_le` tenant mutation sequence (`RX_REPLAY_RING`) |
| `8..11` | 4B | `rowCount` | `uint32_le` matched/returned rows |
| `12..15` | 4B | `affected` | `uint32_le` mutated rows |
| `16..19` | 4B | `latencyUs` | `uint32_le` execution latency (us) |

Optionally followed by `rowCount` binary row records: each row starts with `fieldCount:u16_le`, then `fieldCount` packed fields `(fieldId:u16_le, subGroup:u8, valType:u8, valLen:u16_le, valBytes)`. On `TX_BEGIN`, `affected` carries the newly allocated `txSlot` (`uint16_le`).

---

## 8. Format F: Binary `action` Frame (`'A','C'` — 20-Byte Header)

| Offset | Size | Field | Value / Rule |
| :--- | :--- | :--- | :--- |
| `0..1` | 2B | `magic` | `'A','C'` (`0x41, 0x43`) |
| `2..3` | 2B | `actionOp` | `ActionOpcode` (`0x0701..0x0709`) |
| `4..5` | 2B | `entityReg` | `uint16_le` (`0x1000..0x6FFF` or `0x7000..0x7FFF`) |
| `6..7` | 2B | `fieldId` | `uint16_le` target field or `0` |
| `8..11` | 4B | `tenantHash` | `uint32_le` verified against `AUTH_CLAIMS.tenantHash` |
| `12..15` | 4B | `recordId` | `uint32_le` target record ID (`0` if create/bulk) |
| `16..19` | 4B | `idemKey` | `uint32_le` idempotency key (`0x0702 ACTION_IDEM_CACHE`) |

---

## 9. Standardized Server Error Codes (`ErrCode : uint16_t`, `0xE000 - 0xE0FF`)

| Code | Symbol | Meaning |
| :--- | :--- | :--- |
| `0x0000` | `OK` | Success |
| `0xE001` | `ERR_BAD_MAGIC` | Unknown header magic -> reject whole packet |
| `0xE002` | `ERR_BAD_VERSION_RSVD` | Unsupported `protoVer` or non-zero reserved byte -> reject whole packet |
| `0xE003` | `ERR_CRC_MISMATCH` | CRC-32 mismatch -> reject whole `.dpk2` |
| `0xE004` | `ERR_FRAME_TRUNCATED` | Packet shorter than header/declared payload length |
| `0xE010` | `ERR_UNAUTHORIZED` | Missing/denied RBAC role or permission bit |
| `0xE011` | `ERR_TOKEN_EXPIRED` | Token `expiresAt` passed |
| `0xE012` | `ERR_TOKEN_REVOKED` | Session revocation epoch mismatch |
| `0xE013` | `ERR_TENANT_FENCE` | Cross-tenant register/DB/action attempt blocked & audited |
| `0xE014` | `ERR_RATE_LIMITED` | Sliding-window IP/user flood guard tripped |
| `0xE020` | `ERR_DB_UNKNOWN_ENTITY` | Entity register not registered |
| `0xE021` | `ERR_DB_UNKNOWN_PLAN` | Plan ID (`0x7000+`) not registered |
| `0xE022` | `ERR_DB_POOL_EXHAUSTED` | DB worker pool saturated (`RETRY_ABLE`) |
| `0xE023` | `ERR_DB_CONSTRAINT` | Unique/FK constraint violation |
| `0xE024` | `ERR_DB_UNSAFE_DELETE` | Unfiltered `DEL` rejected |
| `0xE030` | `ERR_ACTION_IDEM_CONFLICT` | Idempotency key reused with different payload |
| `0xE031` | `ERR_RX_RESYNC_NEEDED` | Client `lastSeq` fell behind `RX_REPLAY_RING` |
| `0xE040` | `ERR_EDGE_SIG_INVALID` | External payment/webhook signature invalid |
