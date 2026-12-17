#pragma once
/**
 * wire_codec.hpp — C++17 Normative Zero-JSON Binary Wire Codec
 *
 * Parity 1:1 with register-plan/05_DOLP_SERVER_WIRE_CONTRACT.md & src/ts/wire_codec.ts.
 * Rejects invalid magic, wrong PROTOCOL_VER, non-zero reserved bytes, truncation & CRC mismatch.
 */

#include "server_reg_symbols.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace dolphin::wire {

inline uint16_t readU16LE(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t readU32LE(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t readU64LE(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(readU32LE(p)) |
           (static_cast<uint64_t>(readU32LE(p + 4)) << 32);
}

inline void writeU16LE(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void writeU32LE(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void writeU64LE(uint8_t* p, uint64_t v) noexcept {
    writeU32LE(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    writeU32LE(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
}

inline uint32_t crc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k) {
            crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
    }
    return ~crc;
}

inline uint32_t fnv1a32(const std::string& s) noexcept {
    uint32_t h = 0x811C9DC5u;
    for (unsigned char ch : s) {
        h ^= ch;
        h *= 0x01000193u;
    }
    return h;
}

// --- Format A1: TitanOpcode64 (32B, v1 compatible) ---
struct TitanOpcode64Frame {
    uint32_t     domain     = reg::DOMAIN_SYSTEM;
    uint16_t     parent     = 0;
    uint8_t      subGroup   = 0;
    uint8_t      slot       = 0;
    uint8_t      op         = 0;
    reg::ValType valType    = reg::ValType::VNULL;
    uint16_t     flags      = 0;
    uint32_t     reqSeq     = 0;
    int64_t      valScalar  = 0;
    uint32_t     payloadLen = 0;
};

inline std::array<uint8_t, reg::TITAN64_BYTES> encodeTitanOpcode64(const TitanOpcode64Frame& f) noexcept {
    std::array<uint8_t, reg::TITAN64_BYTES> out{};
    writeU32LE(out.data() + 0, f.domain);
    writeU16LE(out.data() + 4, f.parent);
    out[6] = f.subGroup;
    out[7] = f.slot;
    out[8] = f.op;
    out[9] = static_cast<uint8_t>(f.valType);
    writeU16LE(out.data() + 10, f.flags);
    writeU32LE(out.data() + 12, f.reqSeq);
    writeU64LE(out.data() + 16, static_cast<uint64_t>(f.valScalar));
    writeU32LE(out.data() + 24, f.payloadLen);
    return out;
}

inline reg::ErrCode decodeTitanOpcode64(const uint8_t* buf, size_t len, TitanOpcode64Frame& out) noexcept {
    if (len < reg::TITAN64_BYTES) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    if (readU32LE(buf + 28) != 0u) return reg::ErrCode::ERR_BAD_VERSION_RSVD;
    out.domain     = readU32LE(buf + 0);
    out.parent     = readU16LE(buf + 4);
    out.subGroup   = buf[6];
    out.slot       = buf[7];
    out.op         = buf[8];
    out.valType    = static_cast<reg::ValType>(buf[9]);
    out.flags      = readU16LE(buf + 10);
    out.reqSeq     = readU32LE(buf + 12);
    out.valScalar  = static_cast<int64_t>(readU64LE(buf + 16));
    out.payloadLen = readU32LE(buf + 24);
    return reg::ErrCode::OK;
}

// --- Format A2: .dpk2 Container (32B header + CRC-32 payload) ---
struct Dpk2Header {
    uint16_t flags       = 0;
    uint16_t entityCount = 0;
    uint16_t planCount   = 0;
    uint32_t payloadLen  = 0;
    uint32_t crc32Val    = 0;
};

inline std::vector<uint8_t> encodeDpk2(const Dpk2Header& h, const uint8_t* payload, uint32_t payloadLen) {
    std::vector<uint8_t> out(reg::DPK2_HDR_BYTES + payloadLen, 0u);
    out[0] = 'D'; out[1] = 'P'; out[2] = 'K'; out[3] = '2';
    writeU16LE(out.data() + 4, reg::PROTOCOL_VER);
    writeU16LE(out.data() + 6, h.flags);
    writeU16LE(out.data() + 8, h.entityCount);
    writeU16LE(out.data() + 10, h.planCount);
    writeU32LE(out.data() + 12, payloadLen);
    writeU32LE(out.data() + 16, crc32(payload, payloadLen));
    if (payloadLen > 0u && payload != nullptr) {
        std::memcpy(out.data() + reg::DPK2_HDR_BYTES, payload, payloadLen);
    }
    return out;
}

inline reg::ErrCode decodeDpk2Header(const uint8_t* buf, size_t len, Dpk2Header& out) noexcept {
    if (len < reg::DPK2_HDR_BYTES) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    if (buf[0] != 'D' || buf[1] != 'P' || buf[2] != 'K' || buf[3] != '2') return reg::ErrCode::ERR_BAD_MAGIC;
    if (readU16LE(buf + 4) != reg::PROTOCOL_VER) return reg::ErrCode::ERR_BAD_VERSION_RSVD;
    for (size_t i = 20; i < 32; ++i) {
        if (buf[i] != 0u) return reg::ErrCode::ERR_BAD_VERSION_RSVD;
    }
    out.flags       = readU16LE(buf + 6);
    out.entityCount = readU16LE(buf + 8);
    out.planCount   = readU16LE(buf + 10);
    out.payloadLen  = readU32LE(buf + 12);
    out.crc32Val    = readU32LE(buf + 16);
    if (len < static_cast<size_t>(reg::DPK2_HDR_BYTES) + out.payloadLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    if (crc32(buf + reg::DPK2_HDR_BYTES, out.payloadLen) != out.crc32Val) return reg::ErrCode::ERR_CRC_MISMATCH;
    return reg::ErrCode::OK;
}

// --- Format C: TCP SISO-RPC 'S','X' Header (16B) ---
struct SisoRpcHeader {
    uint32_t reqId   = 0;
    uint16_t reg     = 0;
    uint8_t  flags   = 0;
    uint16_t status  = 0;
    uint32_t bodyLen = 0;
};

inline std::vector<uint8_t> encodeSisoRpc(const SisoRpcHeader& h, const uint8_t* body, uint32_t bodyLen) {
    std::vector<uint8_t> out(reg::SISO_RPC_HDR_BYTES + bodyLen, 0u);
    out[0] = 'S'; out[1] = 'X';
    writeU32LE(out.data() + 2, h.reqId);
    writeU16LE(out.data() + 6, h.reg);
    out[8] = h.flags;
    out[9] = 0u;
    writeU16LE(out.data() + 10, h.status);
    writeU32LE(out.data() + 12, bodyLen);
    if (bodyLen > 0u && body != nullptr) std::memcpy(out.data() + reg::SISO_RPC_HDR_BYTES, body, bodyLen);
    return out;
}

inline reg::ErrCode decodeSisoRpcHeader(const uint8_t* buf, size_t len, SisoRpcHeader& out) noexcept {
    if (len < reg::SISO_RPC_HDR_BYTES) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    if (buf[0] != 'S' || buf[1] != 'X') return reg::ErrCode::ERR_BAD_MAGIC;
    if (buf[9] != 0u) return reg::ErrCode::ERR_BAD_VERSION_RSVD;
    out.reqId   = readU32LE(buf + 2);
    out.reg     = readU16LE(buf + 6);
    out.flags   = buf[8];
    out.status  = readU16LE(buf + 10);
    out.bodyLen = readU32LE(buf + 12);
    if (len < static_cast<size_t>(reg::SISO_RPC_HDR_BYTES) + out.bodyLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    return reg::ErrCode::OK;
}

// --- Format D/E: Binary Multi-DB Request ('D','B') & Response ('D','R') ---
struct PredEntry {
    uint16_t             fieldId  = 0;
    uint8_t              subGroup = 0;
    reg::PredOp          predOp   = reg::PredOp::EQ;
    reg::ValType         valType  = reg::ValType::VNULL;
    std::vector<uint8_t> valBytes;
};

struct MutEntry {
    uint16_t             fieldId  = 0;
    uint8_t              subGroup = 0;
    reg::ValType         valType  = reg::ValType::VNULL;
    uint8_t              mutOp    = 1;
    std::vector<uint8_t> valBytes;
};

struct DbRequestFrame {
    reg::DbOp              op         = reg::DbOp::FIND;
    reg::DbAdapter         adapter    = reg::DbAdapter::AUTO;
    uint16_t               entityReg  = 0;
    uint16_t               planId     = 0;
    uint32_t               tenantHash = 0;
    uint16_t               limit      = 100;
    uint16_t               offset     = 0;
    uint8_t                txFlags    = 0;
    std::vector<PredEntry> preds;
    std::vector<MutEntry>  muts;
};

inline std::vector<uint8_t> encodeDbRequest(const DbRequestFrame& r) {
    size_t bodyLen = 0;
    for (const auto& p : r.preds) bodyLen += 8u + p.valBytes.size();
    for (const auto& m : r.muts) bodyLen += 8u + m.valBytes.size();
    std::vector<uint8_t> out(reg::DB_REQ_HDR_BYTES + bodyLen, 0u);
    out[0] = 'D'; out[1] = 'B';
    out[2] = static_cast<uint8_t>(r.op);
    out[3] = static_cast<uint8_t>(r.adapter);
    writeU16LE(out.data() + 4, r.entityReg);
    writeU16LE(out.data() + 6, r.planId);
    writeU32LE(out.data() + 8, r.tenantHash);
    writeU16LE(out.data() + 12, static_cast<uint16_t>(r.preds.size()));
    writeU16LE(out.data() + 14, static_cast<uint16_t>(r.muts.size()));
    writeU16LE(out.data() + 16, r.limit);
    writeU16LE(out.data() + 18, r.offset);
    out[20] = r.txFlags;
    size_t off = reg::DB_REQ_HDR_BYTES;
    for (const auto& p : r.preds) {
        writeU16LE(out.data() + off, p.fieldId);
        out[off + 2] = p.subGroup;
        out[off + 3] = static_cast<uint8_t>(p.predOp);
        out[off + 4] = static_cast<uint8_t>(p.valType);
        writeU16LE(out.data() + off + 6, static_cast<uint16_t>(p.valBytes.size()));
        if (!p.valBytes.empty()) std::memcpy(out.data() + off + 8, p.valBytes.data(), p.valBytes.size());
        off += 8u + p.valBytes.size();
    }
    for (const auto& m : r.muts) {
        writeU16LE(out.data() + off, m.fieldId);
        out[off + 2] = m.subGroup;
        out[off + 3] = static_cast<uint8_t>(m.valType);
        out[off + 4] = m.mutOp;
        writeU16LE(out.data() + off + 6, static_cast<uint16_t>(m.valBytes.size()));
        if (!m.valBytes.empty()) std::memcpy(out.data() + off + 8, m.valBytes.data(), m.valBytes.size());
        off += 8u + m.valBytes.size();
    }
    return out;
}

inline reg::ErrCode decodeDbRequest(const uint8_t* buf, size_t len, DbRequestFrame& out) {
    if (len < reg::DB_REQ_HDR_BYTES) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    if (buf[0] != 'D' || buf[1] != 'B') return reg::ErrCode::ERR_BAD_MAGIC;
    if (buf[21] != 0u || buf[22] != 0u || buf[23] != 0u) return reg::ErrCode::ERR_BAD_VERSION_RSVD;

    out.op         = static_cast<reg::DbOp>(buf[2]);
    out.adapter    = static_cast<reg::DbAdapter>(buf[3]);
    out.entityReg  = readU16LE(buf + 4);
    out.planId     = readU16LE(buf + 6);
    out.tenantHash = readU32LE(buf + 8);
    const uint16_t predCount = readU16LE(buf + 12);
    const uint16_t mutCount  = readU16LE(buf + 14);
    out.limit      = readU16LE(buf + 16);
    out.offset     = readU16LE(buf + 18);
    out.txFlags    = buf[20];
    out.preds.clear();
    out.muts.clear();

    size_t off = reg::DB_REQ_HDR_BYTES;
    for (uint16_t i = 0; i < predCount; ++i) {
        if (off + 8u > len) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        const uint16_t vLen = readU16LE(buf + off + 6);
        if (off + 8u + vLen > len) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        PredEntry p;
        p.fieldId  = readU16LE(buf + off);
        p.subGroup = buf[off + 2];
        p.predOp   = static_cast<reg::PredOp>(buf[off + 3]);
        p.valType  = static_cast<reg::ValType>(buf[off + 4]);
        p.valBytes.assign(buf + off + 8, buf + off + 8 + vLen);
        out.preds.push_back(std::move(p));
        off += 8u + vLen;
    }
    for (uint16_t i = 0; i < mutCount; ++i) {
        if (off + 8u > len) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        const uint16_t vLen = readU16LE(buf + off + 6);
        if (off + 8u + vLen > len) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        MutEntry m;
        m.fieldId  = readU16LE(buf + off);
        m.subGroup = buf[off + 2];
        m.valType  = static_cast<reg::ValType>(buf[off + 3]);
        m.mutOp    = buf[off + 4];
        m.valBytes.assign(buf + off + 8, buf + off + 8 + vLen);
        out.muts.push_back(std::move(m));
        off += 8u + vLen;
    }
    return reg::ErrCode::OK;
}

struct DbResponseHeader {
    reg::ErrCode status    = reg::ErrCode::OK;
    uint32_t     seq       = 0;
    uint32_t     rowCount  = 0;
    uint32_t     affected  = 0;
    uint32_t     latencyUs = 0;
};

inline std::array<uint8_t, reg::DB_RES_HDR_BYTES> encodeDbResponseHeader(const DbResponseHeader& h) noexcept {
    std::array<uint8_t, reg::DB_RES_HDR_BYTES> out{};
    out[0] = 'D'; out[1] = 'R';
    writeU16LE(out.data() + 2, static_cast<uint16_t>(h.status));
    writeU32LE(out.data() + 4, h.seq);
    writeU32LE(out.data() + 8, h.rowCount);
    writeU32LE(out.data() + 12, h.affected);
    writeU32LE(out.data() + 16, h.latencyUs);
    return out;
}

// --- Format F: Binary Action Frame ('A','C' — 20B) ---
struct ActionFrame {
    reg::ActionOpcode actionOp   = reg::ActionOpcode::ACT_TOGGLE;
    uint16_t          entityReg  = 0;
    uint16_t          fieldId    = 0;
    uint32_t          tenantHash = 0;
    uint32_t          recordId   = 0;
    uint32_t          idemKey    = 0;
};

inline reg::ErrCode decodeActionFrame(const uint8_t* buf, size_t len, ActionFrame& out) noexcept {
    if (len < reg::ACTION_HDR_BYTES) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    if (buf[0] != 'A' || buf[1] != 'C') return reg::ErrCode::ERR_BAD_MAGIC;
    out.actionOp   = static_cast<reg::ActionOpcode>(readU16LE(buf + 2));
    out.entityReg  = readU16LE(buf + 4);
    out.fieldId    = readU16LE(buf + 6);
    out.tenantHash = readU32LE(buf + 8);
    out.recordId   = readU32LE(buf + 12);
    out.idemKey    = readU32LE(buf + 16);
    return reg::ErrCode::OK;
}

// --- Format G: AuthClaims Frame (48B) ---
struct AuthClaims {
    uint64_t userId       = 0;
    uint32_t tenantHash   = 0;
    uint64_t roleMask     = 0;
    uint64_t permLow      = 0;
    uint64_t permHigh     = 0;
    uint32_t issuedAt     = 0;
    uint32_t expiresAt    = 0;
    uint32_t sessionEpoch = 0;
};

inline std::array<uint8_t, reg::AUTH_CLAIMS_BYTES> encodeAuthClaims(const AuthClaims& c) noexcept {
    std::array<uint8_t, reg::AUTH_CLAIMS_BYTES> out{};
    writeU64LE(out.data() + 0, c.userId);
    writeU32LE(out.data() + 8, c.tenantHash);
    writeU64LE(out.data() + 12, c.roleMask);
    writeU64LE(out.data() + 20, c.permLow);
    writeU64LE(out.data() + 28, c.permHigh);
    writeU32LE(out.data() + 36, c.issuedAt);
    writeU32LE(out.data() + 40, c.expiresAt);
    writeU32LE(out.data() + 44, c.sessionEpoch);
    return out;
}

inline reg::ErrCode decodeAuthClaims(const uint8_t* buf, size_t len, AuthClaims& out) noexcept {
    if (len < reg::AUTH_CLAIMS_BYTES) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    out.userId       = readU64LE(buf + 0);
    out.tenantHash   = readU32LE(buf + 8);
    out.roleMask     = readU64LE(buf + 12);
    out.permLow      = readU64LE(buf + 20);
    out.permHigh     = readU64LE(buf + 28);
    out.issuedAt     = readU32LE(buf + 36);
    out.expiresAt    = readU32LE(buf + 40);
    out.sessionEpoch = readU32LE(buf + 44);
    return reg::ErrCode::OK;
}

} // namespace dolphin::wire
