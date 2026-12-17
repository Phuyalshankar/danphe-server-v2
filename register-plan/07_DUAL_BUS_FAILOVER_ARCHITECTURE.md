# 07: Dual-Bus Resilient Architecture & Mutual Failover (`0x0120 - 0x012F`)
> **Normative Reliability Specification — Separated `SERVER_CTRL` & `DATA_DB` Buses Sharing Coherent State**
> **Parent Bank:** `BANK_BUS_BASE = 0x0100` (`0x0120 - 0x012F`)

---

## 1. Architectural Principle (Alag Dual-Bus + Shared Coherence + Automatic Failover)

Heavy database queries (`BUS_B_DATA_DB`) must never starve real-time UI `rx`, `tx`, auth, or `action` control (`BUS_A_SERVER_CTRL`), AND failure of one bus must never black out the system:

```
   +-----------------------+                     +-----------------------+
   |   BUS_A_SERVER_CTRL   |                     |    BUS_B_DATA_DB      |
   |  (0x0120, Reg 0x0000, |                     |  (0x0121, Reg 0x0300, |
   |   0x0200, 0x0700)     |                     |   0x0800, 0x1000+)    |
   +-----------+-----------+                     +-----------+-----------+
               |                                             |
               +--------+        Shared Coherence    +-------+
                        v         (0x0122)           v
               +---------------------------------------------+
               |            BUS_SHARED_MIRROR                |
               |  - Register State (0x0000..0x7FFF)          |
               |  - DISK_WAL Spool (0x0301 / 0x0124)         |
               |  - RX_REPLAY_RING (0x0713) & IDEM (0x0702)  |
               +---------------------------------------------+
```

1. **Normal Path (Zero Interference)**:
   - `BUS_A_SERVER_CTRL` processes SISO `'S','X'` RPC, `AUTH_RBAC`, `ACTION_CTRL`, `TX_STREAM`/`TX_CMD`, `RX_SUB_CTRL`.
   - `BUS_B_DATA_DB` runs pooled SQL / Mongo / Timescale / TitanKV operations (`'D','B'` -> `'D','R'`).
   - Committed mutations publish to `BUS_SHARED_MIRROR` so both buses observe identical `seq` and state.
2. **Failover 1 — When `BUS_B_DATA_DB` Breaks (`BusState::OPEN_FAILOVER`)**:
   - Reads serve seamlessly from `BUS_SHARED_MIRROR` cache (`TX_STREAM` / `DB_RESULT` tagged `DbTxFlags::SERVED_VIA_MIRROR`).
   - Mutations spool cleanly into `BUS_WAL_SPOOL` (`0x0124`) via `BUS_A_SERVER_CTRL`, updating `RX_REPLAY_RING` (`seq`) immediately.
   - When `BUS_B_DATA_DB` recovers (`recoverDataBus()`), `BUS_WAL_SPOOL` drains automatically in exact FIFO `seq` order!
3. **Failover 2 — When `BUS_A_SERVER_CTRL` Breaks (`BusState::OPEN_FAILOVER`)**:
   - Critical admin control, `TX_CMD` acks, and register updates reroute through `BUS_B_DATA_DB`'s sidecar mirror lane into `BUS_SHARED_MIRROR`, keeping persistence and state coherent until `BUS_A_SERVER_CTRL` recovers.

---

## 2. Dual-Bus Register Layout (`0x0120 - 0x012F`)

| Register | Symbol | Access | Description |
| :--- | :--- | :--- | :--- |
| `0x0120` | `BUS_A_SERVER_CTRL` | RW | Control/Action/Auth Bus slot (`BusState`, active worker queue depth, latency) |
| `0x0121` | `BUS_B_DATA_DB` | RW | Data/DB/Storage Bus slot (`BusState`, pool availability, circuit trip counter) |
| `0x0122` | `BUS_SHARED_MIRROR` | RW | Shared state table + RAM coherent mirror version & sync watermark |
| `0x0123` | `BUS_FAILOVER_CTRL` | RW | Auto-failover policy, trip count, recovery drain metrics |
| `0x0124` | `BUS_WAL_SPOOL` | RW | Pending mutation queue buffered while `BUS_B_DATA_DB` is offline |
| `0x0125` | `BUS_HEALTH_HEARTBEAT` | R | Cross-bus periodic liveness ticks (`serverPulse`, `dbPulse`, `lastFailoverUs`) |

---

## 3. Normative Dual-Bus Enums

### 3.1 `BusChannel` (`uint8_t`)
`SERVER_CTRL = 0x01`, `DATA_DB = 0x02`, `SHARED_MIRROR = 0x03`

### 3.2 `BusState` (`uint8_t`)
`HEALTHY = 0x00`, `DEGRADED = 0x01`, `OPEN_FAILOVER = 0x02`, `RECOVERING = 0x03`

### 3.3 Extended `DbTxFlags` bits
- `bit0 (0x01) = IN_TX`
- `bit1 (0x02) = EMIT_RX_DELTA`
- `bit2 (0x04) = ALLOW_TRUNCATE`
- `bit3 (0x08) = SERVED_VIA_MIRROR` (set on response when answered from shared mirror during failover)
- `bit4 (0x10) = SPOOLED_TO_WAL` (set when mutation safely spooled into `BUS_WAL_SPOOL`)
