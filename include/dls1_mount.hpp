#pragma once
/**
 * dls1_mount.hpp — Lightweight Legacy DLS1 App Binary Mount (BUS_DLS1_DRIVER = 0x0110)
 *
 * Parity with v1 D:\dolphin-server\include\dls1_driver.hpp:
 *   - Verifies 'D','L','S','1' magic + IEEE CRC-32 over [16..EOF)
 *   - Extracts META_INFO (0x07), REG_SCHEMA (0x01), EMBEDDED_UI (0x06: ui.dolp + boot.html.gz)
 *   - Zero JSON, zero bloat when unused
 */

#include "register_bus_store.hpp"
#include "server_reg_symbols.hpp"
#include "wire_codec.hpp"

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace dolphin::dls1 {

enum class Section : uint8_t {
    REG_SCHEMA  = 0x01,
    EMBEDDED_UI = 0x06,
    META_INFO   = 0x07
};

struct RegInit {
    uint16_t reg   = 0;
    uint8_t  slot  = 0;
    uint8_t  type  = 1;
    int32_t  defI  = 0;
};

struct Dls1Mount {
    bool                 loaded = false;
    uint16_t             version = 0;
    uint16_t             flags   = 0;
    std::string          name;
    std::string          appVersion;
    std::string          uiDolp;
    std::string          bootHtmlGz;
    std::vector<RegInit> registers;
};

class ByteCursor {
public:
    ByteCursor(const uint8_t* p, size_t len) noexcept : p_(p), end_(len) {}
    bool ok(size_t n) const noexcept { return pos_ + n <= end_; }
    uint8_t u8() noexcept { return ok(1) ? p_[pos_++] : 0u; }
    uint16_t u16() noexcept {
        if (!ok(2)) return 0u;
        const uint16_t v = wire::readU16LE(p_ + pos_);
        pos_ += 2u;
        return v;
    }
    uint32_t u32() noexcept {
        if (!ok(4)) return 0u;
        const uint32_t v = wire::readU32LE(p_ + pos_);
        pos_ += 4u;
        return v;
    }
    void skip(size_t n) noexcept { pos_ = ok(n) ? (pos_ + n) : end_; }
    std::string str16() {
        const uint16_t n = u16();
        if (!ok(n)) { pos_ = end_; return {}; }
        std::string s(reinterpret_cast<const char*>(p_ + pos_), n);
        pos_ += n;
        return s;
    }
    std::string slice(uint32_t n) {
        if (!ok(n)) { pos_ = end_; return {}; }
        std::string s(reinterpret_cast<const char*>(p_ + pos_), n);
        pos_ += n;
        return s;
    }
    const uint8_t* ptrAtPos() const noexcept { return p_ + pos_; }

private:
    const uint8_t* p_;
    size_t         pos_ = 0;
    size_t         end_;
};

inline reg::ErrCode parseDls1Package(const uint8_t* buf, size_t len, Dls1Mount& out) {
    out = Dls1Mount{};
    if (len < 16u) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    if (buf[0] != 'D' || buf[1] != 'L' || buf[2] != 'S' || buf[3] != '1') return reg::ErrCode::ERR_BAD_MAGIC;

    out.version = wire::readU16LE(buf + 4);
    out.flags   = wire::readU16LE(buf + 6);
    const uint16_t secCount = wire::readU16LE(buf + 8);
    const uint32_t expectedCrc = wire::readU32LE(buf + 12);
    if (wire::crc32(buf + 16, len - 16u) != expectedCrc) return reg::ErrCode::ERR_CRC_MISMATCH;

    ByteCursor r(buf + 16, len - 16u);
    for (uint16_t s = 0; s < secCount; ++s) {
        if (!r.ok(5)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        const uint8_t  stype = r.u8();
        const uint32_t slen  = r.u32();
        if (!r.ok(slen)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        ByteCursor sr(r.ptrAtPos(), slen);
        r.skip(slen);

        const auto sec = static_cast<Section>(stype);
        if (sec == Section::META_INFO) {
            out.name       = sr.str16();
            out.appVersion = sr.str16();
            (void)sr.u16();
            (void)sr.u16();
        } else if (sec == Section::REG_SCHEMA) {
            const uint16_t cnt = sr.u16();
            for (uint16_t i = 0; i < cnt; ++i) {
                RegInit ri;
                ri.reg  = sr.u16();
                ri.slot = sr.u8();
                ri.type = sr.u8();
                (void)sr.u8(); // flags
                (void)sr.str16(); // name
                if (ri.type == 1) ri.defI = static_cast<int32_t>(sr.u32());
                else if (ri.type == 2) (void)sr.u32();
                else (void)sr.str16();
                out.registers.push_back(ri);
            }
        } else if (sec == Section::EMBEDDED_UI) {
            const uint32_t dolpLen = sr.u32();
            out.uiDolp = sr.slice(dolpLen);
            const uint32_t bootLen = sr.u32();
            out.bootHtmlGz = sr.slice(bootLen);
        }
    }
    out.loaded = true;
    return reg::ErrCode::OK;
}

inline reg::ErrCode loadDls1File(const std::string& path, Dls1Mount& out, core::SharedRegisterPlane& plane) {
    std::ifstream is(path, std::ios::binary | std::ios::ate);
    if (!is) return reg::ErrCode::ERR_DB_UNKNOWN_ENTITY;
    const auto sz = is.tellg();
    if (sz < 16) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    is.seekg(0, std::ios::beg);
    is.read(reinterpret_cast<char*>(raw.data()), sz);
    const auto err = parseDls1Package(raw.data(), raw.size(), out);
    if (err == reg::ErrCode::OK) {
        for (const auto& r : out.registers) {
            if (r.type == 1) plane.writeScalar(reg::DOMAIN_APP_DEFAULT, r.reg, 0, r.slot, r.defI, false);
        }
        plane.writeScalar(reg::DOMAIN_SYSTEM, reg::BUS_DLS1_DRIVER, 0, 0, static_cast<int64_t>(out.registers.size()), false);
    }
    return err;
}

} // namespace dolphin::dls1
