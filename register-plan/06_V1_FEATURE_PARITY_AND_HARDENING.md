# 06: V1 Feature Parity & Hardening Matrix (`dolphin-server` -> `dolphin-server-v2`)
> **Zero-Regression Guarantee — Every Legacy Capability Mapped & Hardened**

---

## 1. Feature Parity & Architectural Hardening Table

| Legacy File (`D:\dolphin-server`) | Legacy Feature | Hardened v2 Spec / Module (`D:\dolphin-server-v2`) | Key Strength Upgrade (Majbuti) |
| :--- | :--- | :--- | :--- |
| `include/titan_bus_64.hpp` | 64-bit `[domain\|parent\|sub\|slot]` bus, `SYSTEM/SHARED/SESSION` scopes, 32B `TitanOpcode64`, 6B `'S','I'` ESP8266 packet | [00_MASTER_SERVER_REGISTER_MAP.md](file:///D:/dolphin-server-v2/register-plan/00_MASTER_SERVER_REGISTER_MAP.md), [05_DOLP_SERVER_WIRE_CONTRACT.md](file:///D:/dolphin-server-v2/register-plan/05_DOLP_SERVER_WIRE_CONTRACT.md) | 100% wire parity preserved + strict reserved `0x00` checks & `.dpk2` CRC32 container |
| `include/sharded_engine.hpp`, `wal_store.hpp` | Multi-core share-nothing domain shards + batched crash-safe WAL replay | `0x0301 DISK_WAL`, `0x0320 DISK_SHARDS` | Non-blocking pool + durable `TX_CMD` unacked journal + bounded replay ring |
| `include/dls1_driver.hpp` | Compiled binary DLS1 server asset/driver loader | `0x0110 BUS_DLS1_DRIVER` + `.dpk2` | Backward-compatible DLS1 mount alongside new TypeScript-compiled `.dpk2` |
| `include/siso_wire.hpp` | `SISO1` TLV wire + TCP `:9092` `'S','X'` + HTTP `text/x-siso` | `0x0101 BUS_TCP_SISO`, `0x0100 BUS_HTTP_SSE` | Explicit `TX_STREAM` coalescing vs `TX_CMD` ACK + `rx` seq replay + binary `'A','C'` |
| `include/crypto_lite.hpp` | SHA-1, SHA-256, HMAC-SHA256, PBKDF2, `scrypt (N=16384)`, Base64URL | `0x0200 AUTH_CTRL`, `0x0201 AUTH_CLAIMS` | Reject empty fallback secrets in prod + binary `AuthClaims` 48B struct cache |
| `include/titan_patro.hpp` | Bikram Sambat <-> AD calendar conversion (BS 2080-2086+) | `0x0510 TIME_PATRO_BS` | Exact algorithmic parity preserved as fixed register subsystem |
| `bridge/security_gateway.js` | HS256 Bearer/Cookie JWT, CORS allowlist + CSRF origin, RateLimiter, RBAC hierarchy, domain lock, audit log | [01_AUTH_RBAC_TENANT_REGISTERS.md](file:///D:/dolphin-server-v2/register-plan/01_AUTH_RBAC_TENANT_REGISTERS.md) | Wire-level `AUTH_RBAC` + `AUTH_TENANT` gate runs BEFORE touching any DB worker |
| `bridge/db_adapters.js`, `include/mysql_wire.hpp`, `sql_plan_executor.hpp` | MySQL, Postgres, TimescaleDB (`appendSeries`/`rangeSeries`), SQLite, MongoDB, Redis, In-memory KV | [02_DB_UNIVERSAL_OPCODES.md](file:///D:/dolphin-server-v2/register-plan/02_DB_UNIVERSAL_OPCODES.md) | Eliminates single-socket mutex & 75 KB string concat; pooled + prepared binary AST (`TS_APPEND`/`TS_RANGE` included) |
| `bridge/dolphin_reactive_db.js`, `dolphin_dsl.js`, `dolphin_js.js` | Zero-register Pure JS DSL (`DolphinStore`), `.on(prop)` reactive hooks | `src/ts/schema_sdk.ts` + `0x0712 RX_SUB_CTRL` | Upgraded to strict TypeScript Named Symbols (`db.<entity>`, `action`, `tx`, `rx`) with full IntelliSense |
