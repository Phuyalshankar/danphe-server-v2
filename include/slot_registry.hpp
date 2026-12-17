#pragma once
/**
 * slot_registry.hpp — 3-Tier Register Tree ("Hajurba -> Chhora -> Nati") Registry
 *
 * Hierarchy:
 *   1. Root Host (Hajurba): Shared SlotRegistry owned by server core (multi-bus 0..3 ready)
 *   2. Domain    (Chhora) : High-order bank/domain group (domainReg, subGroup)
 *   3. Leaf Slot (Nati)   : Individual entity/action slot (slotId, entityReg, unique name)
 *
 * Boot-time invariants:
 *   - App entity slots (!isSystemSlot) MUST sit in [BANK_ENTITY_MIN..BANK_PLAN_MAX].
 *   - Duplicate (busId, entityReg), duplicate (busId, domainReg, subGroup, slotId),
 *     or duplicate non-empty name within the same busId are rejected deterministically.
 */

#include "server_reg_symbols.hpp"
#include "siso_wire.hpp"
#include "wire_codec.hpp"

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::core {

struct SlotContext {
    uint32_t           tenantHash = 0;
    uint64_t           userId     = 0;
    uint64_t           roleMask   = 0;
    uint8_t            busId      = 0;
    uint16_t           entityReg  = 0;
    std::string        op;
    std::string        entityName;
    const std::unordered_map<std::string, std::string>* kv = nullptr;
};

struct SlotDescriptor {
    uint8_t     busId        = 0;
    uint16_t    domainReg    = 0;
    uint8_t     subGroup     = 0;
    uint8_t     slotId       = 0;
    uint16_t    entityReg    = 0;
    std::string name;
    bool        isSystemSlot = false;
    uint64_t    readRoleMask  = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t    writeRoleMask = 0xFFFFFFFFFFFFFFFFULL;
    std::function<siso::SisoReply(const SlotContext&)> handler;
};

class SlotRegistry {
public:
    static uint16_t deterministicEntityReg(const std::string& name) noexcept {
        return static_cast<uint16_t>(
            reg::BANK_ENTITY_MIN +
            (wire::fnv1a32(name) % (reg::BANK_ENTITY_MAX - reg::BANK_ENTITY_MIN + 1u)));
    }

    static uint32_t entityKey(uint8_t busId, uint16_t entityReg) noexcept {
        return (static_cast<uint32_t>(busId) << 16) | static_cast<uint32_t>(entityReg);
    }

    static uint64_t addrKey(uint8_t busId, uint16_t domainReg, uint8_t subGroup, uint8_t slotId) noexcept {
        return (static_cast<uint64_t>(busId) << 32) |
               (static_cast<uint64_t>(domainReg) << 16) |
               (static_cast<uint64_t>(subGroup) << 8) |
               static_cast<uint64_t>(slotId);
    }

    bool registerSlot(SlotDescriptor desc, std::string* errOut = nullptr) {
        if (desc.entityReg == 0u && !desc.name.empty()) {
            desc.entityReg = deterministicEntityReg(desc.name);
        }

        std::lock_guard<std::mutex> lk(mu_);
        if (desc.busId > 3u) {
            return failLocked("busId out of range (0..3)", errOut);
        }
        if (!desc.isSystemSlot && desc.entityReg < reg::BANK_ENTITY_MIN) {
            return failLocked("app slot cannot collide with fixed system register zone (0x0000-0x0FFF)", errOut);
        }
        if (desc.entityReg > reg::BANK_PLAN_MAX) {
            return failLocked("entityReg exceeds 0x7FFF server limit", errOut);
        }
        const uint32_t ek = entityKey(desc.busId, desc.entityReg);
        if (byEntity_.count(ek)) {
            return failLocked("duplicate entityReg on bus", errOut);
        }
        const bool hasHierarchyAddr = (desc.domainReg != 0u || desc.subGroup != 0u || desc.slotId != 0u);
        const uint64_t ak = addrKey(desc.busId, desc.domainReg, desc.subGroup, desc.slotId);
        if (hasHierarchyAddr && byAddr_.count(ak)) {
            return failLocked("duplicate (busId, domainReg, subGroup, slotId) address", errOut);
        }
        if (!desc.name.empty()) {
            const std::string nk = std::to_string(desc.busId) + ":" + desc.name;
            if (byName_.count(nk)) {
                return failLocked("duplicate slot name on bus: " + desc.name, errOut);
            }
            byName_[nk] = slots_.size();
        }
        const size_t idx = slots_.size();
        byEntity_[ek] = idx;
        if (hasHierarchyAddr) byAddr_[ak] = idx;
        slots_.push_back(std::move(desc));
        return true;
    }

    const SlotDescriptor* findByEntity(uint8_t busId, uint16_t entityReg) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = byEntity_.find(entityKey(busId, entityReg));
        return (it == byEntity_.end()) ? nullptr : &slots_[it->second];
    }

    const SlotDescriptor* findByAddress(uint8_t busId, uint16_t domainReg, uint8_t subGroup, uint8_t slotId) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = byAddr_.find(addrKey(busId, domainReg, subGroup, slotId));
        return (it == byAddr_.end()) ? nullptr : &slots_[it->second];
    }

    const SlotDescriptor* findByName(uint8_t busId, const std::string& name) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = byName_.find(std::to_string(busId) + ":" + name);
        return (it == byName_.end()) ? nullptr : &slots_[it->second];
    }

    std::vector<SlotDescriptor> snapshot() const {
        std::lock_guard<std::mutex> lk(mu_);
        return slots_;
    }

    size_t size() const {
        std::lock_guard<std::mutex> lk(mu_);
        return slots_.size();
    }

    uint32_t rejectedCount() const {
        std::lock_guard<std::mutex> lk(mu_);
        return rejected_;
    }

private:
    bool failLocked(const std::string& msg, std::string* errOut) {
        ++rejected_;
        if (errOut) *errOut = msg;
        return false;
    }

    mutable std::mutex                      mu_;
    std::vector<SlotDescriptor>             slots_;
    std::unordered_map<uint32_t, size_t>    byEntity_;
    std::unordered_map<uint64_t, size_t>    byAddr_;
    std::unordered_map<std::string, size_t> byName_;
    uint32_t                                rejected_ = 0;
};

} // namespace dolphin::core
