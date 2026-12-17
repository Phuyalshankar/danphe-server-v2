# 03: SISO `rx`, `tx` & Binary `action` Contract (`0x0700 - 0x07FF`)
> **Normative Real-Time & Mutation Specification — Zero REST Strings, Zero Legacy Event Handlers**
> **Bank:** `BANK_ACTION_BASE = 0x0700`

---

## 1. Core Design Principle

Client apps (`danphe-native-pro`, `danphe-web`) and server modules communicate strictly via three unified SISO primitives:
- **`action`** (`0x0700 - 0x07FF`): Typed intent carrying `ActionOpcode`, entity/target register, RBAC check, and idempotency key.
- **`tx`** (`TX_STREAM` vs `TX_CMD`): Outbound state/command transmission with deterministic delivery semantics.
- **`rx`**: Reactive property/entity delta subscription scoped strictly by `(tenantHash, entityReg, seq)` — preserves and upgrades v1 `dolphin_reactive_db.js` `.on(prop)` with sequence replay!

Legacy REST endpoint string matching (`POST /api/...`) and web event strings (`onClick`, `onChange`) are strictly forbidden internally.

---

## 2. Action & Stream Register Bank (`0x0700 - 0x071F`)

| Register | Symbol | Purpose |
| :--- | :--- | :--- |
| `0x0700` | `ACTION_CTRL` | Inbound Binary Action header (`actionOp`, `entityReg`, `fieldId`, `recordId`, `idemKey`) |
| `0x0701` | `ACTION_RBAC_GATE` | Pre-execution verified permission gate (`AUTH_RBAC` check + deny audit) |
| `0x0702` | `ACTION_IDEM_CACHE` | 64-bit `(tenantHash, idemKey)` deduplication ring (prevents double-fee/double-submit) |
| `0x0703` | `ACTION_ACK` | Deterministic ack (`0 = OK`, `ErrCode`, `newSeq`, `affectedId`) |
| `0x0710` | `TX_STREAM_CTRL` | Coalesced non-blocking live push (`SSE` / `TCP` push) — drops stale intermediate bursts under backpressure |
| `0x0711` | `TX_CMD_CTRL` | Reliable command push — requires client ACK + retry backoff + `idemKey` + WAL durability |
| `0x0712` | `RX_SUB_CTRL` | Subscribe / Unsubscribe / Resume cursor `(tenantHash, entityReg, fieldId, lastSeq)` |
| `0x0713` | `RX_REPLAY_RING` | Per-tenant ring buffer of last N committed mutations for instant delta catch-up |

---

## 3. Official Binary Action Opcodes (`ActionOpcode : uint16_t`)

| Opcode | Symbol | Semantics | Requires `idemKey`? |
| :--- | :--- | :--- | :--- |
| `0x0701` | `ACT_TOGGLE` | Atomic boolean flip on target `(entityReg, recordId, fieldId)` | Recommended |
| `0x0702` | `ACT_SAVE` | Validate schema + UPSERT (`DbOp::PUT`) + emit `rx` delta | **MANDATORY** |
| `0x0703` | `ACT_PATCH` | Partial atomic update / increment (`DbOp::PATCH`) + emit `rx` delta | Recommended |
| `0x0704` | `ACT_DEL` | Permission-checked delete (`DbOp::DEL`) + emit `rx` tombstone | **MANDATORY** |
| `0x0705` | `ACT_ADD` | Append child item / batch mark + emit `rx` delta | **MANDATORY** |
| `0x0706` | `ACT_CLEAR` | Scoped queue/session/draft clear | Optional |
| `0x0707` | `ACT_MOV` | Atomic state/stage transition inside `TX_BEGIN/COMMIT` | **MANDATORY** |
| `0x0708` | `ACT_SWAP` | Atomic two-record swap (e.g. timetable slot / seat swap) | **MANDATORY** |
| `0x0709` | `ACT_RUN_PLAN` | Invoke compiled Plan `planId` (`0x7000..0x7FFF`) directly from action | Per Plan |

---

## 4. Normative Rules for `tx`, `rx`, and `action`

1. **`TX_STREAM` vs `TX_CMD` Strict Separation**:
   - `TX_STREAM` (`flags bit0`): Telemetry, live attendance counters, typing indicators. Coalesced by `(tenantHash, entityReg, fieldId)` matching v1 `--coalesce 25`.
   - `TX_CMD` (`flags bit1`): Fee receipt trigger, role revocation, remote sign-out, print-bill trigger. Persisted in `DISK_WAL` until explicit client ACK.
2. **`rx` Sequence Replay & Tenant Fence**:
   - Client `rx.subscribe(entity, lastSeq)` verifies `session.tenantHash === tenantHash` (`0xE013` otherwise).
   - Replays missed deltas strictly in `seq` order, or emits `0xE031 ERR_RX_RESYNC_NEEDED` if cursor fell behind ring window.
3. **Zero-Double-Execution Idempotency (`ACTION_IDEM_CACHE`)**:
   - Retried actions with matching `(tenantHash, idemKey)` return cached `ACTION_ACK` immediately; conflicting payloads with the same `idemKey` fail fast with `0xE030 ERR_ACTION_IDEM_CONFLICT`.
4. **Atomic `ACT_MOV` & `ACT_SWAP` Packing (`ACTION_HDR_BYTES = 20B`, Zero Wire Bloat)**:
   - Without adding extra packet bytes: for `ACT_MOV` (`0x0707`) and `ACT_SWAP` (`0x0708`), `fieldId` carries source slot (`uint16`), while `recordId` packs `(dstEntityReg << 16) | dstSlot` (if upper 16 bits are `0`, destination stays in `entityReg`). Both `src` and `dst` execute under a single mutex lock on `SharedRegisterPlane` and emit `rx` deltas.
5. **Zero-Cost-Unless-Bound Opt-In Modulator**:
   - Normal register/DB writes pay zero overhead unless a `(entityReg, slot)` has an explicit server rule attached (`bindModulator`). Avoid heavy UI/CSS strings inside the core server path.

---

## 5. Server-Push Wire Framing (`'S','X'` Multiplexed Push & SSE `/rx/stream`)

1. **`TX_STREAM` Unsolicited Push (`reg = TX_STREAM_CTRL 0x0710`, `reqId = 0`)**:
   - `SisoRpcHeader.flags = SisoRpcFlags::TX_STREAM | SisoRpcFlags::HAS_BODY`, `reqId = 0`.
   - `body` = 20B `'D','R'` header: `seq` = delta sequence, `rowCount` = `entityReg`, `affected` = `recordId`, `latencyUs` = `opCode`.
   - Coalesced per `(connSocket, entityReg)` so slow subscribers never queue unbounded frames.
   - Strict tenant fence: only sockets where `session.tenantHash === mutation.tenantHash` receive the push.
2. **`TX_CMD` Reliable Push (`reg = TX_CMD_CTRL 0x0711`, `reqId = cmdId > 0`)**:
   - `SisoRpcHeader.flags = SisoRpcFlags::TX_CMD_ACK | SisoRpcFlags::HAS_BODY`, `reqId = cmdId`.
   - Server retains unacked command until client replies with `'S','X'` (`reg = ACTION_ACK 0x0703`, `reqId = cmdId`).
3. **HTTP Edge SSE (`GET /rx/stream?entity=<name>&lastSeq=<n>&token=<jwt>`)**:
   - Streams `event: siso\ndata: K|entity|...|seq|...\n\n` framed under `BUS_HTTP_SSE (0x0100)` using identical tenant fence.
