# 01: Auth, RBAC, Rate-Limit & Tenant Fence (`0x0200 - 0x02FF`)
> **Normative Security Specification — Preserves 100% of v1 `security_gateway.js` + `crypto_lite.hpp` with Binary Hardening**
> **Bank:** `BANK_AUTH_BASE = 0x0200`

---

## 1. Fixed Register Layout (`0x0200 - 0x021F`)

| Register | Symbol | Access | Description |
| :--- | :--- | :--- | :--- |
| `0x0200` | `AUTH_CTRL` | RW | Auth actions: `LOGIN=1`, `REFRESH=2`, `LOGOUT=3`, `REVOKE_ALL=4`, `IMPERSONATE=5` |
| `0x0201` | `AUTH_CLAIMS` | R | Active verified binary claims attached to current connection/frame |
| `0x0202` | `AUTH_RBAC` | R | Role mask (`uint64`) + hierarchy (`VIEWER=0..ADMIN=3..MASTER=63`) + Permission bitmask (`uint64[2]`) |
| `0x0203` | `AUTH_TENANT` | RW | Scoped `tenantHash` (`uint32`) & `domain` (`uint32`) — immutable once verified per session |
| `0x0204` | `AUTH_DEVICE` | RW | Device fingerprint, push channel key, and session revocation epoch (`uint32`) |
| `0x0205` | `AUTH_RATELIMIT` | RW | Per-IP / per-user sliding-window limiter (`auth` brute-force & API flood guard) |
| `0x0206` | `AUTH_CORS_CSRF` | RW | Strict origin allowlist & `SameSite` CSRF origin check (enforced at HTTP/Edge entry) |
| `0x0210` | `AUTH_AUDIT` | W | Append-only binary security audit log (`0x0301 DISK_WAL` backed) |

---

## 2. Binary Claim Frame Layout (Zero-JSON Token Claims)

Tokens signed via HS256 / HMAC-SHA256 (verified via Bearer header OR `HttpOnly; SameSite` cookie on HTTP Edge) hydrate a deterministic 48-byte `AuthClaims` struct:

| Byte Offset | Size | Field | Rule |
| :--- | :--- | :--- | :--- |
| `0..7` | 8B | `userId` (`uint64_le`) | Numeric subject ID |
| `8..11` | 4B | `tenantHash` (`uint32_le`) | FNV-1a 32-bit hash of tenant slug (`sch001`); `0` invalid unless `ROLE_MASTER` |
| `12..19` | 8B | `roleMask` (`uint64_le`) | Role bitset (`bit0=VIEWER`, `bit1=OPERATOR`, `bit2=ENGINEER`, `bit3=ADMIN`, `bit63=MASTER`) |
| `20..27` | 8B | `permLow` (`uint64_le`) | Permissions bitset `0..63` |
| `28..35` | 8B | `permHigh` (`uint64_le`) | Permissions bitset `64..127` |
| `36..39` | 4B | `issuedAt` (`uint32_le`) | Unix epoch seconds |
| `40..43` | 4B | `expiresAt` (`uint32_le`) | Unix epoch seconds (`now >= expiresAt` -> `0xE011 ERR_TOKEN_EXPIRED`) |
| `44..47` | 4B | `sessionEpoch` (`uint32_le`) | Checked against `AUTH_DEVICE` epoch (`0xE012 ERR_TOKEN_REVOKED`) |

---

## 3. Cryptographic & Password Parity (`crypto_lite` + `scrypt`)

- **Password hashing**: `scrypt` (`N=16384, r=8, p=1, dkLen=64`) with constant-time compare (`timingSafeEqual`). Legacy PBKDF2-HMAC-SHA256 verification supported for migration, re-hashing to `scrypt` on successful login.
- **No weak fallback secrets**: Production startup with empty/default HMAC secret rejects boot unless explicitly `--dev`.

---

## 4. Mandatory Multi-Tenant Fence, Rate-Limit & Wire RBAC Rules

1. **Non-Bypassable Tenant Injection (`Rule T1`)**:
   - Every `DbOp` (`0x0800`) and `ActionOpcode` (`0x0700`) frame verifies `packet.tenantHash === AUTH_CLAIMS.tenantHash` (unless `ROLE_MASTER`).
   - Mismatch returns `0xE013 ERR_TENANT_FENCE` immediately and writes `AUTH_AUDIT` (`0x0210`).
   - SQL/Mongo adapters inject bound `tenant_id = ?` unconditionally.
2. **Sliding-Window Rate Guard (`Rule T2`, `AUTH_RATELIMIT`)**:
   - Enforced before expensive crypto/DB dispatch; exceeding threshold returns `0xE014 ERR_RATE_LIMITED` with `retryAfterSec`.
3. **Wire-Level RBAC Gate (`Rule T3`, `AUTH_RBAC`)**:
   - Blueprints declare required role hierarchy + permission bits on every Entity/Action/Plan; checked BEFORE entering any DB worker pool.
