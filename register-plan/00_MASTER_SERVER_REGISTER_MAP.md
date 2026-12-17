# 00: Master Server Register Map (`0x0000 - 0x7FFF`)
> **Single Source of Truth (SSOT) — Dolphin-Server v2 Fixed Register Allocation**
> **Status:** Normative (`PROTOCOL_VER = 0x0301`, aligned with `D:\danphe-native-pro` & v1 `TitanBus64`)
> **Parity Targets:** [server_reg_symbols.hpp](file:///D:/dolphin-server-v2/include/server_reg_symbols.hpp) | [reg_symbols.ts](file:///D:/dolphin-server-v2/src/ts/reg_symbols.ts)

---

## 1. 64-Bit Hierarchical Bus Addressing (Preserved from v1 `titan_bus_64.hpp`)

Every addressable register node on the Titan bus occupies a deterministic 64-bit word:
`[63..32] domain (uint32) | [31..16] parent/bankReg (uint16) | [15..8] subGroup (uint8) | [7..0] slot (uint8)`

| Domain Range | Constant | `DomainScope` | Meaning |
| :--- | :--- | :--- | :--- |
| `0x00000000` | `DOMAIN_SYSTEM` | `SYSTEM (0)` | Kernel telemetry, bus transport, auth/cron config |
| `0x00010000..0x7FFFFFFF` | `DOMAIN_SHARED_MIN..MAX` | `SHARED (1)` | Persistent multi-tenant/org data (WAL-backed) |
| `0x80000000..0xFFFFFFFF` | `DOMAIN_SESSION_MIN..` | `SESSION (2)` | Ephemeral connection/session state (zero WAL bloat) |

---

## 2. Master 16-Bit Register Bank Partition (`0x0000 - 0x7FFF`)

| Bank Range | Symbolic Base Constant | Purpose & Domain Spec | Core / Edge |
| :--- | :--- | :--- | :--- |
| `0x0000 - 0x00FF` | `BANK_SYS_BASE` | Kernel boot, CPU/RAM scaling, horizontal gossip, error bank (`0x00F0-0x00F3`) | Core Binary |
| `0x0100 - 0x01FF` | `BANK_BUS_BASE` | Transports & Dual-Bus Fabric (`0x0100..0x0110` transports, `0x0120..0x012F` Dual-Bus Failover -> [07_DUAL_BUS_FAILOVER_ARCHITECTURE.md](file:///D:/dolphin-server-v2/register-plan/07_DUAL_BUS_FAILOVER_ARCHITECTURE.md)) | Core Binary |
| `0x0200 - 0x02FF` | `BANK_AUTH_BASE` | Auth, Token Claims, RateLimit, CORS/CSRF, RBAC & Tenant Fence -> [01_AUTH_RBAC_TENANT_REGISTERS.md](file:///D:/dolphin-server-v2/register-plan/01_AUTH_RBAC_TENANT_REGISTERS.md) | Core Binary |
| `0x0300 - 0x03FF` | `BANK_DISK_BASE` | TitanKV (`0x0300`), WAL Durability (`0x0301`), Media VDisk (`0x0310`), Sharded Engine (`0x0320`) | Core Binary |
| `0x0400 - 0x04FF` | `BANK_EDGE_BASE` | External HTTP/JSON Boundary, Payment Webhooks, SMTP/SMS -> [04_NOTIF_WAKE_FCM_REGISTERS.md](file:///D:/dolphin-server-v2/register-plan/04_NOTIF_WAKE_FCM_REGISTERS.md) | **Edge Only** |
| `0x0500 - 0x05FF` | `BANK_TIME_BASE` | Cron (`0x0500`), Bikram Sambat `TitanPatro` (`0x0510`), Distributed Leases (`0x0520`) | Core Binary |
| `0x0600 - 0x06FF` | `BANK_NOTIF_BASE` | Notification Dispatch, Wake Push, FCM/APNs Doorbell -> [04_NOTIF_WAKE_FCM_REGISTERS.md](file:///D:/dolphin-server-v2/register-plan/04_NOTIF_WAKE_FCM_REGISTERS.md) | Core + Edge |
| `0x0700 - 0x07FF` | `BANK_ACTION_BASE` | SISO `rx`, `tx` (`TX_STREAM`/`TX_CMD`), & Binary `action` Opcodes -> [03_SISO_RX_TX_ACTION_CONTRACT.md](file:///D:/dolphin-server-v2/register-plan/03_SISO_RX_TX_ACTION_CONTRACT.md) | Core Binary |
| `0x0800 - 0x08FF` | `BANK_DB_BASE` | Universal Multi-DB Binary Bus (SQL + Timescale + Mongo + Redis + TitanKV) -> [02_DB_UNIVERSAL_OPCODES.md](file:///D:/dolphin-server-v2/register-plan/02_DB_UNIVERSAL_OPCODES.md) | Core Binary |
| `0x0900 - 0x0FFF` | `BANK_RSVD_SYS` | Reserved for future system subsystems (MUST be `0x0000` if unallocated) | Reserved |
| `0x1000 - 0x6FFF` | `BANK_ENTITY_MIN..MAX` | Named Entity Registers via deterministic FNV-1a (`0x1000 + (fnv1a(name) % 0x6000)`) | App Entities |
| `0x7000 - 0x7FFF` | `BANK_PLAN_MIN..MAX` | Compiled Complex Plans / ACID Sagas / Joins / Analytics (the 15% escape hatch) | App Plans |

---

## 3. Exact Fixed Register Table (`0x0000 - 0x08FF`)

### 3.1 `0x0000 - 0x00FF` Kernel & Error Telemetry (`BANK_SYS_BASE`)
| Address | C++ / TS Symbol | Purpose |
| :--- | :--- | :--- |
| `0x0000` | `SYS_SERVER_CORE` | Daemon uptime, worker pool status, protocol readiness |
| `0x0001` | `SYS_VERT_SCALER` | Dynamic worker pool target (`min..max`), RAM high-water mark |
| `0x0002` | `SYS_HORIZ_CLUSTER` | Node ID, leader/follower epoch, cluster gossip heartbeat |
| `0x0003` | `SYS_CACHE_METRICS` | Ring-buffer hit/miss counters, zero-copy pool utilization |
| `0x00F0` | `SYS_ERR_CODE` | Last normalized protocol error (`0xE000 - 0xE0FF`) |
| `0x00F1` | `SYS_ERR_SOURCE` | Subsystem bank address that emitted the error |
| `0x00F2` | `SYS_ERR_MESSAGE` | Compact diagnostic UTF-8 code/label (never stack trace leak) |
| `0x00F3` | `SYS_ERR_CTRL` | Error ACK / reset latch (`1 = clear`, `2 = dump ring stats`) |

### 3.2 `0x0100 - 0x01FF` Bus, Transport & Dual-Bus Failover (`BANK_BUS_BASE`)
| Address | C++ / TS Symbol | Purpose |
| :--- | :--- | :--- |
| `0x0100` | `BUS_HTTP_SSE` | HTTP/1.1 + HTTP/2 `text/x-siso` & SSE live delta push |
| `0x0101` | `BUS_TCP_SISO` | Persistent multiplexed binary TCP `:9092` (`'S','X'`, `'D','B'`, `'S','I'`) |
| `0x0102` | `BUS_UDP_TELEMETRY` | Fire-and-forget IoT / sensor / ping telemetry datagrams |
| `0x0103` | `BUS_WS_MEDIA` | Chunked WebSocket / binary voice & document stream |
| `0x0110` | `BUS_DLS1_DRIVER` | Legacy-compatible DLS1 compiled server binary driver (`DLS1` v1 bridge) |
| `0x0120` | `BUS_A_SERVER_CTRL` | Primary Server Control/Auth/Action Bus health & queue telemetry |
| `0x0121` | `BUS_B_DATA_DB` | Dedicated Data/DB/Storage Bus health & pool telemetry |
| `0x0122` | `BUS_SHARED_MIRROR` | Coherent shared register & cache bridge between Bus A and Bus B |
| `0x0123` | `BUS_FAILOVER_CTRL` | Automatic mutual failover switch & recovery policy register |
| `0x0124` | `BUS_WAL_SPOOL` | Durable mutation spool while `BUS_B_DATA_DB` is offline |
| `0x0125` | `BUS_HEALTH_HEARTBEAT` | Dual-bus pulse counters and last failover timestamp |

### 3.3 `0x0300 - 0x03FF` Storage, WAL & Media VDisk (`BANK_DISK_BASE`)
| Address | C++ / TS Symbol | Purpose |
| :--- | :--- | :--- |
| `0x0300` | `DISK_KV` | Sharded zero-copy Key-Value engine (`TitanDataIO` / `RegisterBank`) |
| `0x0301` | `DISK_WAL` | Crash-safe append-only Write-Ahead Log & batched replay cursor |
| `0x0310` | `DISK_MEDIA` | Content-addressed binary blob & thumbnail store |
| `0x0320` | `DISK_SHARDS` | Domain-partitioned multi-core worker scheduler (`ShardedEngine`) |

### 3.4 `0x0500 - 0x05FF` Time, Patro BS & Scheduler (`BANK_TIME_BASE`)
| Address | C++ / TS Symbol | Purpose |
| :--- | :--- | :--- |
| `0x0500` | `TIME_CRON` | Periodic tick & durable cron job launcher |
| `0x0510` | `TIME_PATRO_BS` | Native Bikram Sambat <-> Gregorian conversion (`titan_patro`) & fiscal calendar |
| `0x0520` | `TIME_LEASE_LOCK` | Fencing-token distributed TTL locks (prevents duplicate cron/webhook runs) |

---

## 4. Developer Rule: Named Symbols Only

Application engineers write ONLY TypeScript Named Symbols — never hex register numbers:
```ts
import { server } from '@dolphin/server';
const students = await server.db.students.find({ where: { classId: { eq: 10 } } });
```
Hex constants exist strictly inside `register-plan/`, `include/server_reg_symbols.hpp`, and `src/ts/reg_symbols.ts`.
