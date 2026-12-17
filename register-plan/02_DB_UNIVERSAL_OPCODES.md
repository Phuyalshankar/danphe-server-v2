# 02: Universal Multi-DB Binary Bus (`0x0800 - 0x08FF`)
> **Normative Data Plane Specification — SQL (MySQL, Postgres, TimescaleDB, SQLite) + Document (MongoDB) + KV (Redis, TitanKV)**
> **Bank:** `BANK_DB_BASE = 0x0800` | **Entities:** `0x1000 - 0x6FFF` | **Plans:** `0x7000 - 0x7FFF`

---

## 1. Architectural Goal (85/15 Split Without Syntax Leakage)

Neither raw SQL strings (`SELECT ...`) nor raw Mongoose JSON queries belong on the SISO wire.
- **85% Everyday + Time-Series Operations**: Encoded cleanly using binary **`DbOp`** (`0x01..0x0B`) + **`PredOp`** (`0x01..0x08`) + **`AggOp`** (`0x01..0x05`) + Typed **`ValType`** slots over a Named Entity Register (`0x1000..0x6FFF`).
- **15% Engine-Specific Power Operations**: Complex multi-table joins, CTE window analytics, ACID cross-entity sagas, and Mongo aggregation pipelines are registered ahead-of-time in the blueprint and invoked purely by **`planId` (`0x7000 - 0x7FFF`)** + binary parameter bindings!

---

## 2. DB Control Register Bank (`0x0800 - 0x080F`)

| Register | Symbol | Direction | Description |
| :--- | :--- | :--- | :--- |
| `0x0800` | `DB_CTRL` | Client -> Server | Operation header: `DbOp`, `DbAdapter`, `entityReg`, `txFlags`, `planId` |
| `0x0801` | `DB_STATUS` | Server -> Client | Status code (`0 = OK`, or `0xE000..0xE0FF`), `affectedRows`, `seq`, `latencyUs` |
| `0x0802` | `DB_QUERY` | Client -> Server | Projection field IDs, sort specs, `limit`, `offset`, time-series `fromMs/toMs` |
| `0x0803` | `DB_FILTER` | Client -> Server | Logical predicate AST + Mongo `subGroup` nesting |
| `0x0804` | `DB_MUTATION` | Client -> Server | Field ID -> Typed Value pairs (strictly parameterized, zero string concat) |
| `0x0805` | `DB_RESULT` | Server -> Client | Columnar / row-packed binary result stream (Zero JSON) |

---

## 3. Normative Enums (Must Match C++ & TS 1:1)

### 3.1 `DbOp` (`uint8_t`) — Preserves All v1 CRUD + ACID + Plan + Timescale Ops
| Code | Symbol | Semantics |
| :--- | :--- | :--- |
| `0x01` | `FIND` | Filtered, sorted, paginated scan/lookup (`SELECT` / `find()` / `HGETALL`) |
| `0x02` | `AGG` | Group-by + `AggOp` (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`) |
| `0x03` | `PUT` | Insert or Idempotent Upsert (`INSERT ... ON DUPLICATE/CONFLICT` / `replaceOne`) |
| `0x04` | `PATCH` | Partial update of explicit field IDs + atomic `INC`/`DEC` deltas |
| `0x05` | `DEL` | Scoped delete with mandatory predicate (unfiltered `DEL` rejected with `0xE024` unless `ALLOW_TRUNCATE` bit) |
| `0x06` | `TX_BEGIN` | Opens pooled transaction handle (`txId: uint64`) pinned to one worker connection |
| `0x07` | `TX_COMMIT` | Commits `txId` and emits surgical `rx` invalidation deltas |
| `0x08` | `TX_ROLLBACK` | Rolls back `txId` cleanly and returns connection to pool |
| `0x09` | `EXEC_PLAN` | Executes registered complex plan `planId` (`0x7000..0x7FFF`) with binary args |
| `0x0A` | `TS_APPEND` | Append timestamped telemetry/sensor/metric sample (`appendSeries` parity) |
| `0x0B` | `TS_RANGE` | Query time-series `[fromMs..toMs]` with optional downsampling bucket (`rangeSeries` parity) |

### 3.2 `DbAdapter` (`uint8_t`)
| Code | Symbol | Pool & Driver Behavior |
| :--- | :--- | :--- |
| `0x00` | `AUTO` | Server resolves adapter from entity blueprint definition |
| `0x01` | `MYSQL` | Pooled native binary prepared statements (`?`), UTF8MB4, MySQL/MariaDB auto-reconnect |
| `0x02` | `POSTGRES` | Pooled `$1, $2` parameterized wire, `JSONB` dot-path via `subGroup` |
| `0x03` | `SQLITE` | WAL-mode read-pool + serialized single-writer queue (zero `SQLITE_BUSY` drops) |
| `0x04` | `MONGO` | BSON AST compiler: `subGroup != 0` compiles to nested dot-path (`address.city`) & `$elemMatch` |
| `0x05` | `REDIS` | Pooled RESP3 pipelined hashes, sorted sets, TTL ephemeral sessions |
| `0x06` | `TITAN_KV` | In-process zero-copy WAL + shard KV store (`0x0300`, microsecond latency) |
| `0x07` | `TIMESCALE` | PostgreSQL + TimescaleDB hypertable continuous-aggregate time-series engine |

### 3.3 `PredOp` (`uint8_t`)
`EQ=0x01`, `NE=0x02`, `GT=0x03`, `GTE=0x04`, `LT=0x05`, `LTE=0x06`, `IN=0x07`, `LIKE=0x08`

### 3.4 `AggOp` (`uint8_t`)
`COUNT=0x01`, `SUM=0x02`, `AVG=0x03`, `MIN=0x04`, `MAX=0x05`

### 3.5 `ValType` (`uint8_t`)
`VNULL=0x00`, `INT64=0x01`, `FLOAT64=0x02`, `STRING=0x03`, `BOOL=0x04`, `BYTES=0x05`, `TS_MS=0x06`

---

## 4. Handling SQL vs Mongo/Mongoose Differences Cleanly

1. **Nested Documents (`subGroup: uint8_t`)**:
   - Every field descriptor carries `(fieldId: uint16, subGroup: uint8)`.
   - `subGroup == 0`: top-level column (`MYSQL`/`POSTGRES`/`SQLITE`) or root field (`MONGO`).
   - `subGroup > 0`: compiles to `{ <groupName>: { <fieldName>: val } }` in `MONGO`, `JSONB` path in `POSTGRES`, or normalized join/JSON column in `MYSQL`/`SQLITE`.
2. **Modular Adapter Isolation (Rule #3)**:
   - Each adapter implements the single `IDbAdapter` contract in its own `< 400` line module (`mysql_pool`, `pg_pool`, `timescale_pool`, `sqlite_wal`, `mongo_ast`, `redis_pool`, `titan_kv`), eliminating v1's 75 KB monolithic `sql_plan_executor.hpp`.

---

## 5. Production Pool & Safety Invariants

1. **NO Single Global Mutex Socket**: Non-blocking pool (`poolMin >= 2`, `poolMax <= 32`) + isolated tenant fairness.
2. **Strict Parameter Binding**: Untrusted values bind strictly by typed `ValType` slots, never interpolated into query text.
3. **Entity Registry (`0x1000..0x6FFF`)**: Deterministic FNV-1a (`0x1000 + (fnv1a32(entityName) % 0x6000)`), collision-audited at build time.
