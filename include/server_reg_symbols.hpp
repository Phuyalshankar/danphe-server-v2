#pragma once
/**
 * server_reg_symbols.hpp — Fixed Server Register Map (C++17 Single Source of Truth)
 *
 * Parity 1:1 with register-plan/00..06_*.md & src/ts/reg_symbols.ts.
 * Verified mechanically by tests/audit_server_contract.js.
 * Zero magic numbers in core daemon, action/tx/rx bus, DB pool workers, auth & edge banks.
 */

#include <cstdint>

namespace dolphin::reg {

// --- Wire Protocol Normative Constants (register-plan/05_DOLP_SERVER_WIRE_CONTRACT.md) ---
inline constexpr uint16_t PROTOCOL_VER       = 0x0301u;
inline constexpr uint8_t  TITAN64_BYTES      = 32u;
inline constexpr uint8_t  DPK2_HDR_BYTES     = 32u;
inline constexpr uint8_t  MICRO_SI_BYTES     = 6u;
inline constexpr uint8_t  SISO_RPC_HDR_BYTES = 16u;
inline constexpr uint8_t  DB_REQ_HDR_BYTES   = 24u;
inline constexpr uint8_t  DB_RES_HDR_BYTES   = 20u;
inline constexpr uint8_t  ACTION_HDR_BYTES   = 20u;
inline constexpr uint8_t  AUTH_CLAIMS_BYTES  = 48u;

// --- 64-Bit Bus Domain Scopes (v1 titan_bus_64 parity) ---
inline constexpr uint32_t DOMAIN_SYSTEM      = 0x00000000u;
inline constexpr uint32_t DOMAIN_APP_DEFAULT = 0x00000010u;
inline constexpr uint32_t DOMAIN_SHARED_MIN  = 0x00010000u;
inline constexpr uint32_t DOMAIN_SHARED_MAX  = 0x7FFFFFFFu;
inline constexpr uint32_t DOMAIN_SESSION_MIN = 0x80000000u;

// --- Fixed Register Bank Ranges ---
inline constexpr uint16_t BANK_SYS_BASE    = 0x0000u;
inline constexpr uint16_t BANK_BUS_BASE    = 0x0100u;
inline constexpr uint16_t BANK_AUTH_BASE   = 0x0200u;
inline constexpr uint16_t BANK_DISK_BASE   = 0x0300u;
inline constexpr uint16_t BANK_EDGE_BASE   = 0x0400u;
inline constexpr uint16_t BANK_TIME_BASE   = 0x0500u;
inline constexpr uint16_t BANK_NOTIF_BASE  = 0x0600u;
inline constexpr uint16_t BANK_ACTION_BASE = 0x0700u;
inline constexpr uint16_t BANK_DB_BASE     = 0x0800u;
inline constexpr uint16_t BANK_RSVD_SYS    = 0x0900u;
inline constexpr uint16_t BANK_ENTITY_MIN  = 0x1000u;
inline constexpr uint16_t BANK_ENTITY_MAX  = 0x6FFFu;
inline constexpr uint16_t BANK_PLAN_MIN    = 0x7000u;
inline constexpr uint16_t BANK_PLAN_MAX    = 0x7FFFu;

// --- 0x0000 - 0x00FF: Kernel & Telemetry ---
inline constexpr uint16_t SYS_SERVER_CORE   = 0x0000u;
inline constexpr uint16_t SYS_VERT_SCALER   = 0x0001u;
inline constexpr uint16_t SYS_HORIZ_CLUSTER = 0x0002u;
inline constexpr uint16_t SYS_CACHE_METRICS = 0x0003u;
inline constexpr uint16_t SYS_ERR_CODE      = 0x00F0u;
inline constexpr uint16_t SYS_ERR_SOURCE    = 0x00F1u;
inline constexpr uint16_t SYS_ERR_MESSAGE   = 0x00F2u;
inline constexpr uint16_t SYS_ERR_CTRL      = 0x00F3u;

// --- 0x0100 - 0x01FF: Bus, Transport & Dual-Bus Failover ---
inline constexpr uint16_t BUS_HTTP_SSE         = 0x0100u;
inline constexpr uint16_t BUS_TCP_SISO         = 0x0101u;
inline constexpr uint16_t BUS_UDP_TELEMETRY    = 0x0102u;
inline constexpr uint16_t BUS_WS_MEDIA         = 0x0103u;
inline constexpr uint16_t BUS_DLS1_DRIVER      = 0x0110u;
inline constexpr uint16_t BUS_A_SERVER_CTRL    = 0x0120u;
inline constexpr uint16_t BUS_B_DATA_DB        = 0x0121u;
inline constexpr uint16_t BUS_SHARED_MIRROR    = 0x0122u;
inline constexpr uint16_t BUS_FAILOVER_CTRL    = 0x0123u;
inline constexpr uint16_t BUS_WAL_SPOOL        = 0x0124u;
inline constexpr uint16_t BUS_HEALTH_HEARTBEAT = 0x0125u;

// --- 0x0200 - 0x02FF: Auth, RBAC, Rate-Limit & Tenant Fence ---
inline constexpr uint16_t AUTH_CTRL         = 0x0200u;
inline constexpr uint16_t AUTH_CLAIMS       = 0x0201u;
inline constexpr uint16_t AUTH_RBAC         = 0x0202u;
inline constexpr uint16_t AUTH_TENANT       = 0x0203u;
inline constexpr uint16_t AUTH_DEVICE       = 0x0204u;
inline constexpr uint16_t AUTH_RATELIMIT    = 0x0205u;
inline constexpr uint16_t AUTH_CORS_CSRF    = 0x0206u;
inline constexpr uint16_t AUTH_AUDIT        = 0x0210u;

// --- 0x0300 - 0x03FF: Storage, WAL, Media VDisk & Shards ---
inline constexpr uint16_t DISK_KV           = 0x0300u;
inline constexpr uint16_t DISK_WAL          = 0x0301u;
inline constexpr uint16_t DISK_MEDIA        = 0x0310u;
inline constexpr uint16_t DISK_SHARDS       = 0x0320u;

// --- 0x0400 - 0x04FF: External Boundary Edge Gateways (Quarantined JSON/HTTP) ---
inline constexpr uint16_t EDGE_HTTP         = 0x0401u;
inline constexpr uint16_t EDGE_JSON_TO_SISO = 0x0407u;
inline constexpr uint16_t EDGE_PAY_WEBHOOK  = 0x0420u;
inline constexpr uint16_t EDGE_SMS_SMTP     = 0x0430u;
inline constexpr uint16_t EDGE_FCM_REST     = 0x0440u;

// --- 0x0500 - 0x05FF: Time, Patro BS & Scheduler ---
inline constexpr uint16_t TIME_CRON         = 0x0500u;
inline constexpr uint16_t TIME_PATRO_BS     = 0x0510u;
inline constexpr uint16_t TIME_LEASE_LOCK   = 0x0520u;

// --- 0x0600 - 0x06FF: Notifications & FCM Doorbell ---
inline constexpr uint16_t NOTIF_CHANNEL     = 0x0600u;
inline constexpr uint16_t NOTIF_POST        = 0x0620u;
inline constexpr uint16_t NOTIF_CONTENT     = 0x0621u;
inline constexpr uint16_t NOTIF_WAKE_CTRL   = 0x0641u;
inline constexpr uint16_t NOTIF_FCM_TOKEN   = 0x0650u;

// --- 0x0700 - 0x07FF: SISO Action, TX_STREAM/TX_CMD & RX Replay ---
inline constexpr uint16_t ACTION_CTRL       = 0x0700u;
inline constexpr uint16_t ACTION_RBAC_GATE  = 0x0701u;
inline constexpr uint16_t ACTION_IDEM_CACHE = 0x0702u;
inline constexpr uint16_t ACTION_ACK        = 0x0703u;
inline constexpr uint16_t TX_STREAM_CTRL    = 0x0710u;
inline constexpr uint16_t TX_CMD_CTRL       = 0x0711u;
inline constexpr uint16_t RX_SUB_CTRL       = 0x0712u;
inline constexpr uint16_t RX_REPLAY_RING    = 0x0713u;

// --- 0x0800 - 0x08FF: Universal Multi-DB Binary Bus ---
inline constexpr uint16_t DB_CTRL           = 0x0800u;
inline constexpr uint16_t DB_STATUS         = 0x0801u;
inline constexpr uint16_t DB_QUERY          = 0x0802u;
inline constexpr uint16_t DB_FILTER         = 0x0803u;
inline constexpr uint16_t DB_MUTATION       = 0x0804u;
inline constexpr uint16_t DB_RESULT         = 0x0805u;

// --- Normative SISO Action Opcodes ---
enum class ActionOpcode : uint16_t {
    ACT_TOGGLE   = 0x0701,
    ACT_SAVE     = 0x0702,
    ACT_PATCH    = 0x0703,
    ACT_DEL      = 0x0704,
    ACT_ADD      = 0x0705,
    ACT_CLEAR    = 0x0706,
    ACT_MOV      = 0x0707,
    ACT_SWAP     = 0x0708,
    ACT_RUN_PLAN = 0x0709
};

enum class DbOp : uint8_t {
    FIND        = 0x01,
    AGG         = 0x02,
    PUT         = 0x03,
    PATCH       = 0x04,
    DEL         = 0x05,
    TX_BEGIN    = 0x06,
    TX_COMMIT   = 0x07,
    TX_ROLLBACK = 0x08,
    EXEC_PLAN   = 0x09,
    TS_APPEND   = 0x0A,
    TS_RANGE    = 0x0B
};

enum class DbAdapter : uint8_t {
    AUTO      = 0x00,
    MYSQL     = 0x01,
    POSTGRES  = 0x02,
    SQLITE    = 0x03,
    MONGO     = 0x04,
    REDIS     = 0x05,
    TITAN_KV  = 0x06,
    TIMESCALE = 0x07
};

enum class PredOp : uint8_t {
    EQ   = 0x01,
    NE   = 0x02,
    GT   = 0x03,
    GTE  = 0x04,
    LT   = 0x05,
    LTE  = 0x06,
    IN   = 0x07,
    LIKE = 0x08
};

enum class AggOp : uint8_t {
    COUNT = 0x01,
    SUM   = 0x02,
    AVG   = 0x03,
    MIN   = 0x04,
    MAX   = 0x05
};

enum class ValType : uint8_t {
    VNULL   = 0x00,
    INT64   = 0x01,
    FLOAT64 = 0x02,
    STRING  = 0x03,
    BOOL    = 0x04,
    BYTES   = 0x05,
    TS_MS   = 0x06
};

enum class SisoRpcFlags : uint8_t {
    TX_STREAM     = 0x01,
    TX_CMD_ACK    = 0x02,
    AUTH_REQUIRED = 0x04,
    HAS_BODY      = 0x08
};

enum class BusChannel : uint8_t {
    SERVER_CTRL   = 0x01,
    DATA_DB       = 0x02,
    SHARED_MIRROR = 0x03
};

enum class BusState : uint8_t {
    HEALTHY       = 0x00,
    DEGRADED      = 0x01,
    OPEN_FAILOVER = 0x02,
    RECOVERING    = 0x03
};

enum class DbTxFlags : uint8_t {
    IN_TX             = 0x01,
    EMIT_RX_DELTA     = 0x02,
    ALLOW_TRUNCATE    = 0x04,
    SERVED_VIA_MIRROR = 0x08,
    SPOOLED_TO_WAL    = 0x10
};

enum class CapMask : uint32_t {
    CAP_TITAN_KV     = 0x00000001u,
    CAP_SQLITE       = 0x00000002u,
    CAP_MYSQL        = 0x00000004u,
    CAP_POSTGRES     = 0x00000008u,
    CAP_TIMESCALE    = 0x00000010u,
    CAP_MONGO        = 0x00000020u,
    CAP_REDIS        = 0x00000040u,
    CAP_EDGE_HTTP    = 0x00000100u,
    CAP_PAY_WEBHOOK  = 0x00000200u,
    CAP_FCM_DOORBELL = 0x00000400u,
    CAP_PATRO_BS     = 0x00000800u,
    CAP_CRON         = 0x00001000u,
    CAP_MEDIA_VDISK  = 0x00002000u
};

enum class ErrCode : uint16_t {
    OK                       = 0x0000,
    ERR_BAD_MAGIC            = 0xE001,
    ERR_BAD_VERSION_RSVD     = 0xE002,
    ERR_CRC_MISMATCH         = 0xE003,
    ERR_FRAME_TRUNCATED      = 0xE004,
    ERR_UNAUTHORIZED         = 0xE010,
    ERR_TOKEN_EXPIRED        = 0xE011,
    ERR_TOKEN_REVOKED        = 0xE012,
    ERR_TENANT_FENCE         = 0xE013,
    ERR_RATE_LIMITED         = 0xE014,
    ERR_DB_UNKNOWN_ENTITY    = 0xE020,
    ERR_DB_UNKNOWN_PLAN      = 0xE021,
    ERR_DB_POOL_EXHAUSTED    = 0xE022,
    ERR_DB_CONSTRAINT        = 0xE023,
    ERR_DB_UNSAFE_DELETE     = 0xE024,
    ERR_ACTION_IDEM_CONFLICT = 0xE030,
    ERR_RX_RESYNC_NEEDED     = 0xE031,
    ERR_EDGE_SIG_INVALID     = 0xE040
};

} // namespace dolphin::reg
