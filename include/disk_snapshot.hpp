#pragma once
/**
 * disk_snapshot.hpp — CRC32-Verified Binary WAL & DB Snapshot Engine (BANK_DISK_BASE 0x0300)
 *
 * Exports and restores both SharedRegisterPlane registers and PooledDbEngine table records
 * into a single portable CRC32-verified `.dsnap` image. Zero JSON, zero external libraries.
 */

#include "db_pool_engine.hpp"
#include "register_bus_store.hpp"
#include "wire_codec.hpp"

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif

namespace dolphin::disk {

struct SnapshotMeta {
    uint32_t regCount = 0;
    uint32_t dbCount  = 0;
    uint32_t crc32    = 0;
    size_t   bytes    = 0;
};

inline bool ensureDirectory(const std::string& dir) {
    if (dir.empty()) return false;
#ifdef _WIN32
    _mkdir(dir.c_str());
#else
    mkdir(dir.c_str(), 0755);
#endif
    return true;
}

inline std::string sanitizeSnapshotName(const std::string& raw) {
    std::string clean;
    clean.reserve(raw.size());
    for (char c : raw) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (ok && clean.size() < 48u) clean.push_back(c);
    }
    return clean.empty() ? std::string("auto_snapshot") : clean;
}

inline void pushU16(std::vector<uint8_t>& buf, uint16_t v) {
    const size_t p = buf.size();
    buf.resize(p + 2u);
    wire::writeU16LE(buf.data() + p, v);
}

inline void pushU32(std::vector<uint8_t>& buf, uint32_t v) {
    const size_t p = buf.size();
    buf.resize(p + 4u);
    wire::writeU32LE(buf.data() + p, v);
}

inline void pushU64(std::vector<uint8_t>& buf, uint64_t v) {
    const size_t p = buf.size();
    buf.resize(p + 8u);
    wire::writeU64LE(buf.data() + p, v);
}

inline reg::ErrCode createSnapshotBundle(const std::string& filePath,
                                         core::SharedRegisterPlane& plane,
                                         db::PooledDbEngine* dbPool,
                                         SnapshotMeta& outMeta) {
    const auto regs = plane.exportRegisterSnapshot();
    const auto recs = dbPool ? dbPool->exportAllRecords() : std::vector<db::DbRecord>{};

    std::vector<uint8_t> buf;
    buf.reserve(64u + regs.size() * 28u + recs.size() * 64u);
    // Header (16 bytes): "DSNP" + version(1) + flags(0) + regCount + dbCount
    buf.push_back('D'); buf.push_back('S'); buf.push_back('N'); buf.push_back('P');
    pushU16(buf, 1u);
    pushU16(buf, 0u);
    pushU32(buf, static_cast<uint32_t>(regs.size()));
    pushU32(buf, static_cast<uint32_t>(recs.size()));

    for (const auto& r : regs) {
        pushU32(buf, r.domain);
        pushU16(buf, r.regAddr);
        buf.push_back(r.sub);
        buf.push_back(r.slot);
        buf.push_back(static_cast<uint8_t>(r.rv.type));
        buf.push_back(0u); buf.push_back(0u); buf.push_back(0u);
        pushU32(buf, r.rv.seq);
        pushU64(buf, static_cast<uint64_t>(r.rv.scalar));
        pushU32(buf, static_cast<uint32_t>(r.rv.bytes.size()));
        if (!r.rv.bytes.empty()) buf.insert(buf.end(), r.rv.bytes.begin(), r.rv.bytes.end());
    }

    for (const auto& rec : recs) {
        pushU32(buf, rec.tenantHash);
        pushU16(buf, rec.entityReg);
        pushU16(buf, static_cast<uint16_t>(rec.fields.size()));
        pushU32(buf, rec.rowSeq);
        for (const auto& f : rec.fields) {
            pushU16(buf, f.fieldId);
            buf.push_back(f.subGroup);
            buf.push_back(static_cast<uint8_t>(f.valType));
            pushU32(buf, static_cast<uint32_t>(f.valBytes.size()));
            if (!f.valBytes.empty()) buf.insert(buf.end(), f.valBytes.begin(), f.valBytes.end());
        }
    }

    const uint32_t sum = wire::crc32(buf.data(), buf.size());
    pushU32(buf, sum);

    std::ofstream os(filePath, std::ios::binary | std::ios::trunc);
    if (!os) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    os.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    os.flush();
    if (!os.good()) return reg::ErrCode::ERR_FRAME_TRUNCATED;

    outMeta.regCount = static_cast<uint32_t>(regs.size());
    outMeta.dbCount  = static_cast<uint32_t>(recs.size());
    outMeta.crc32    = sum;
    outMeta.bytes    = buf.size();
    return reg::ErrCode::OK;
}

inline reg::ErrCode restoreSnapshotBundle(const std::string& filePath,
                                          core::SharedRegisterPlane& plane,
                                          db::PooledDbEngine* dbPool,
                                          SnapshotMeta& outMeta) {
    std::ifstream is(filePath, std::ios::binary | std::ios::ate);
    if (!is) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    const auto sz = is.tellg();
    if (sz < 20) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    is.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!is.read(reinterpret_cast<char*>(buf.data()), sz)) return reg::ErrCode::ERR_FRAME_TRUNCATED;

    if (buf[0] != 'D' || buf[1] != 'S' || buf[2] != 'N' || buf[3] != 'P') {
        return reg::ErrCode::ERR_BAD_MAGIC;
    }
    if (wire::readU16LE(buf.data() + 4) != 1u) return reg::ErrCode::ERR_BAD_VERSION_RSVD;

    const size_t payloadLen = buf.size() - 4u;
    const uint32_t storedCrc = wire::readU32LE(buf.data() + payloadLen);
    if (wire::crc32(buf.data(), payloadLen) != storedCrc) {
        return reg::ErrCode::ERR_CRC_MISMATCH;
    }

    const uint32_t regCount = wire::readU32LE(buf.data() + 8);
    const uint32_t dbCount  = wire::readU32LE(buf.data() + 12);
    size_t pos = 16u;
    auto need = [&](size_t n) -> bool { return pos + n <= payloadLen; };

    std::vector<core::SharedRegisterPlane::SnapshotReg> regs;
    regs.reserve(regCount);
    for (uint32_t i = 0; i < regCount; ++i) {
        if (!need(28u)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        core::SharedRegisterPlane::SnapshotReg s;
        s.domain     = wire::readU32LE(buf.data() + pos); pos += 4u;
        s.regAddr    = wire::readU16LE(buf.data() + pos); pos += 2u;
        s.sub        = buf[pos++];
        s.slot       = buf[pos++];
        s.rv.type    = static_cast<reg::ValType>(buf[pos++]);
        pos += 3u;
        s.rv.seq     = wire::readU32LE(buf.data() + pos); pos += 4u;
        s.rv.scalar  = static_cast<int64_t>(wire::readU64LE(buf.data() + pos)); pos += 8u;
        const uint32_t blen = wire::readU32LE(buf.data() + pos); pos += 4u;
        if (!need(blen)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        if (blen > 0u) s.rv.bytes.assign(buf.data() + pos, buf.data() + pos + blen);
        pos += blen;
        regs.push_back(std::move(s));
    }

    std::vector<db::DbRecord> recs;
    recs.reserve(dbCount);
    for (uint32_t i = 0; i < dbCount; ++i) {
        if (!need(12u)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        db::DbRecord rec;
        rec.tenantHash = wire::readU32LE(buf.data() + pos); pos += 4u;
        rec.entityReg  = wire::readU16LE(buf.data() + pos); pos += 2u;
        const uint16_t fCnt = wire::readU16LE(buf.data() + pos); pos += 2u;
        rec.rowSeq     = wire::readU32LE(buf.data() + pos); pos += 4u;
        for (uint16_t f = 0; f < fCnt; ++f) {
            if (!need(8u)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
            db::DbFieldVal fv;
            fv.fieldId  = wire::readU16LE(buf.data() + pos); pos += 2u;
            fv.subGroup = buf[pos++];
            fv.valType  = static_cast<reg::ValType>(buf[pos++]);
            const uint32_t vlen = wire::readU32LE(buf.data() + pos); pos += 4u;
            if (!need(vlen)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
            if (vlen > 0u) fv.valBytes.assign(buf.data() + pos, buf.data() + pos + vlen);
            pos += vlen;
            rec.fields.push_back(std::move(fv));
        }
        recs.push_back(std::move(rec));
    }

    plane.restoreRegisterSnapshot(regs);
    if (dbPool) dbPool->restoreAllRecords(recs);
    outMeta.regCount = regCount;
    outMeta.dbCount  = dbCount;
    outMeta.crc32    = storedCrc;
    outMeta.bytes    = buf.size();
    return reg::ErrCode::OK;
}

} // namespace dolphin::disk
