#pragma once
/**
 * dpk2_loader.hpp — Runtime .dpk2 Schema, Selective Capability & RBAC Blueprint Loader
 *
 * Implements register-plan/05_DOLP_SERVER_WIRE_CONTRACT.md §3.1:
 *   - Validates 32B .dpk2 header + CRC-32 + 12B zero-reserved guard
 *   - Hydrates capMask (so unused DB drivers / workers allocate ZERO load)
 *   - Registers entity & plan RBAC policies directly into AuthRbacGate
 */

#include "auth_rbac_gate.hpp"
#include "register_bus_store.hpp"
#include "server_reg_symbols.hpp"
#include "slot_registry.hpp"
#include "wire_codec.hpp"

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace dolphin::pkg {

struct BlueprintFieldMeta {
    uint16_t     fieldId  = 0;
    uint8_t      subGroup = 0;
    reg::ValType valType  = reg::ValType::VNULL;
    uint8_t      flags    = 0;
};

struct BlueprintEntityMeta {
    uint16_t                        entityReg     = 0;
    reg::DbAdapter                  adapter       = reg::DbAdapter::TITAN_KV;
    uint64_t                        readRoleMask  = 0;
    uint64_t                        writeRoleMask = 0;
    std::string                     name;
    std::vector<BlueprintFieldMeta> fields;
};

struct BlueprintPlanMeta {
    uint16_t       planId   = 0;
    reg::DbAdapter adapter  = reg::DbAdapter::AUTO;
    uint64_t       roleMask = 0;
    std::string    name;
};

struct LoadedBlueprint {
    uint16_t                         flags   = 0;
    uint32_t                         capMask = 0;
    std::string                      appName;
    std::vector<BlueprintEntityMeta> entities;
    std::vector<BlueprintPlanMeta>   plans;

    bool hasCap(reg::CapMask cap) const noexcept {
        return (capMask & static_cast<uint32_t>(cap)) != 0u;
    }
};

inline reg::ErrCode parseDpk2Package(const uint8_t* data, size_t len, LoadedBlueprint& out) {
    wire::Dpk2Header hdr;
    const auto herr = wire::decodeDpk2Header(data, len, hdr);
    if (herr != reg::ErrCode::OK) return herr;

    const uint8_t* body = data + reg::DPK2_HDR_BYTES;
    const size_t bodyLen = hdr.payloadLen;
    size_t off = 0;

    if (off + 6u > bodyLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    out.flags   = hdr.flags;
    out.capMask = wire::readU32LE(body + off);
    off += 4u;
    const uint16_t appNameLen = wire::readU16LE(body + off);
    off += 2u;
    if (off + appNameLen > bodyLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    out.appName.assign(reinterpret_cast<const char*>(body + off), appNameLen);
    off += appNameLen;

    out.entities.clear();
    out.entities.reserve(hdr.entityCount);
    for (uint16_t i = 0; i < hdr.entityCount; ++i) {
        if (off + 22u > bodyLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        BlueprintEntityMeta em;
        em.entityReg      = wire::readU16LE(body + off + 0);
        em.adapter        = static_cast<reg::DbAdapter>(body[off + 2]);
        const uint8_t fc  = body[off + 3];
        em.readRoleMask   = wire::readU64LE(body + off + 4);
        em.writeRoleMask  = wire::readU64LE(body + off + 12);
        const uint16_t nl = wire::readU16LE(body + off + 20);
        off += 22u;
        if (off + nl + static_cast<size_t>(fc) * 6u > bodyLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        em.name.assign(reinterpret_cast<const char*>(body + off), nl);
        off += nl;
        em.fields.reserve(fc);
        for (uint8_t k = 0; k < fc; ++k) {
            if (body[off + 5] != 0u) return reg::ErrCode::ERR_BAD_VERSION_RSVD;
            BlueprintFieldMeta fm;
            fm.fieldId  = wire::readU16LE(body + off + 0);
            fm.subGroup = body[off + 2];
            fm.valType  = static_cast<reg::ValType>(body[off + 3]);
            fm.flags    = body[off + 4];
            em.fields.push_back(fm);
            off += 6u;
        }
        out.entities.push_back(std::move(em));
    }

    out.plans.clear();
    out.plans.reserve(hdr.planCount);
    for (uint16_t i = 0; i < hdr.planCount; ++i) {
        if (off + 14u > bodyLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        if (body[off + 3] != 0u) return reg::ErrCode::ERR_BAD_VERSION_RSVD;
        BlueprintPlanMeta pm;
        pm.planId         = wire::readU16LE(body + off + 0);
        pm.adapter        = static_cast<reg::DbAdapter>(body[off + 2]);
        pm.roleMask       = wire::readU64LE(body + off + 4);
        const uint16_t nl = wire::readU16LE(body + off + 12);
        off += 14u;
        if (off + nl > bodyLen) return reg::ErrCode::ERR_FRAME_TRUNCATED;
        pm.name.assign(reinterpret_cast<const char*>(body + off), nl);
        off += nl;
        out.plans.push_back(std::move(pm));
    }
    return reg::ErrCode::OK;
}

inline reg::ErrCode loadDpk2File(const std::string& path, LoadedBlueprint& out) {
    std::ifstream is(path, std::ios::binary | std::ios::ate);
    if (!is) return reg::ErrCode::ERR_DB_UNKNOWN_ENTITY;
    const auto sz = is.tellg();
    if (sz <= 0) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    is.seekg(0, std::ios::beg);
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    if (!is.read(reinterpret_cast<char*>(raw.data()), sz)) return reg::ErrCode::ERR_FRAME_TRUNCATED;
    return parseDpk2Package(raw.data(), raw.size(), out);
}

inline void applyBlueprintToServer(const LoadedBlueprint& bp, core::SharedRegisterPlane& plane,
                                   security::AuthRbacGate& auth, core::SlotRegistry* slots = nullptr) {
    plane.writeScalar(reg::DOMAIN_SYSTEM, reg::SYS_SERVER_CORE, 0, 1, static_cast<int64_t>(bp.capMask), false);
    plane.writeScalar(reg::DOMAIN_SYSTEM, reg::SYS_SERVER_CORE, 0, 2, static_cast<int64_t>(bp.entities.size()), false);
    plane.writeScalar(reg::DOMAIN_SYSTEM, reg::SYS_SERVER_CORE, 0, 3, static_cast<int64_t>(bp.plans.size()), false);

    uint8_t entitySlotIdx = 1u;
    for (const auto& e : bp.entities) {
        security::EntityRbacPolicy pol;
        pol.readRoleMask  = e.readRoleMask;
        pol.writeRoleMask = e.writeRoleMask;
        auth.registerPolicy(e.entityReg, pol);
        if (slots) {
            core::SlotDescriptor sd;
            sd.busId         = 0u;
            sd.domainReg     = static_cast<uint16_t>(reg::BANK_ENTITY_MIN);
            sd.subGroup      = static_cast<uint8_t>(e.adapter);
            sd.slotId        = entitySlotIdx++;
            sd.entityReg     = e.entityReg;
            sd.name          = e.name;
            sd.readRoleMask  = e.readRoleMask;
            sd.writeRoleMask = e.writeRoleMask;
            (void)slots->registerSlot(std::move(sd));
        }
    }
    uint8_t planSlotIdx = 1u;
    for (const auto& p : bp.plans) {
        security::EntityRbacPolicy pol;
        pol.readRoleMask  = p.roleMask;
        pol.writeRoleMask = p.roleMask;
        auth.registerPolicy(p.planId, pol);
        if (slots) {
            core::SlotDescriptor sd;
            sd.busId         = 0u;
            sd.domainReg     = static_cast<uint16_t>(reg::BANK_PLAN_MIN);
            sd.subGroup      = static_cast<uint8_t>(p.adapter);
            sd.slotId        = planSlotIdx++;
            sd.entityReg     = p.planId;
            sd.name          = p.name;
            sd.readRoleMask  = p.roleMask;
            sd.writeRoleMask = p.roleMask;
            (void)slots->registerSlot(std::move(sd));
        }
    }
}

} // namespace dolphin::pkg
