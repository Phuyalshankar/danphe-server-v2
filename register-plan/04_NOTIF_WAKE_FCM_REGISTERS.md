# 04: Notifications, FCM Doorbell & External Edge Boundary (`0x0400` & `0x0600`)
> **Normative Edge & Push Specification — Clean Quarantine Between Zero-JSON Core and External JSON World**
> **Banks:** `BANK_EDGE_BASE = 0x0400` | `BANK_NOTIF_BASE = 0x0600`

---

## 1. Notification & Wake Engine (`0x0600 - 0x06FF`)

| Register | Symbol | Description |
| :--- | :--- | :--- |
| `0x0600` | `NOTIF_CHANNEL` | Logical priority channel: `CRITICAL_FEE=1`, `ATTENDANCE=2`, `CHAT=3`, `SYSTEM=4` |
| `0x0620` | `NOTIF_POST` | Enqueue outbound binary notification `(tenantHash, userId/roleMask, entityReg, seq)` |
| `0x0621` | `NOTIF_CONTENT` | Compact templated UTF-8 title/body or binary opcode ID |
| `0x0641` | `NOTIF_WAKE_CTRL` | Dual-mode router: online via `TX_STREAM/CMD`, background/killed via `0x0650` |
| `0x0650` | `NOTIF_FCM_TOKEN` | Device push token registry (`FCM` / `APNs`) bound to `(tenantHash, userId, deviceId)` |

### Dual-Mode SISO Doorbell Pattern
- **Online Client**: Direct `TX_CMD` / `TX_STREAM` over persistent TCP `:9092` or SSE (`0` external JSON dependency).
- **Killed / Doze Android Client**: `NOTIF_WAKE_CTRL` (`0x0641`) delegates via `0x0440 EDGE_FCM_REST` to deliver a compact **SISO1 Base64 doorbell** (`data.wire`). `TitanWakeService` decodes `wire` natively without JSON parsing and triggers targeted `rx` delta replay.

---

## 2. External HTTP / JSON Boundary Edge (`0x0400 - 0x04FF`)

| Register | Symbol | Boundary Responsibility |
| :--- | :--- | :--- |
| `0x0401` | `EDGE_HTTP` | Reverse HTTP/1.1+HTTP/2 listener (`text/x-siso` + static `.dolp`/CSS asset cache) |
| `0x0407` | `EDGE_JSON_TO_SISO` | Quarantined Boundary Translator: external JSON <-> internal SISO1 binary |
| `0x0420` | `EDGE_PAY_WEBHOOK` | Payment Gateway edge (eSewa, Khalti, ConnectIPS, Stripe) signature verify + idempotent `ACT_RUN_PLAN` |
| `0x0430` | `EDGE_SMS_SMTP` | Outbound Nepali SMS / Email OTP & receipt gateway |
| `0x0440` | `EDGE_FCM_REST` | Outbound FCM HTTP v1 / APNs transport (strictly isolated OAuth2 + JSON envelope builder) |

### Edge Security Invariant
1. External payment webhooks (`0x0420`) verify cryptographic HMAC/signature BEFORE translating to `ActionOpcode`; invalid signatures reject with `0xE040 ERR_EDGE_SIG_INVALID`.
2. Every webhook claims `TIME_LEASE_LOCK` (`0x0520`) + `ACTION_IDEM_CACHE` (`0x0702`) to prevent duplicate execution.
3. External JSON objects MUST NEVER cross past `0x0407` into `DB_CTRL` or `ACTION_CTRL`.
