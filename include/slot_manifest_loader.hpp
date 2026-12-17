#pragma once
/**
 * slot_manifest_loader.hpp — Zero-JSON/Zero-Regex Pipe-Delimited Slot & RBAC Manifest Loader
 *
 * Line formats (# comments and blank lines ignored):
 *   rolecap|<roleName>|<capsCsv>
 *   priv|<entityName>
 *   slot|<busId>|<domainHex>|<subGroupHex>|<slotIdHex>|<entityName>|<readRoleMaskHex>|<writeRoleMaskHex>
 */

#include "auth_rbac_gate.hpp"
#include "slot_registry.hpp"

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

namespace dolphin::core {

inline std::vector<std::string> splitPipeFields(const std::string& line) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos <= line.size()) {
        size_t bar = line.find('|', pos);
        if (bar == std::string::npos) bar = line.size();
        out.push_back(line.substr(pos, bar - pos));
        if (bar == line.size()) break;
        pos = bar + 1;
    }
    return out;
}

inline uint64_t parseRoleMaskSpec(const std::string& tok) {
    if (tok == "staff") {
        return security::ROLE_OPERATOR | security::ROLE_ADMIN | security::ROLE_MASTER;
    }
    if (tok == "all") {
        return security::ROLE_VIEWER | security::ROLE_OPERATOR | security::ROLE_ENGINEER |
               security::ROLE_ADMIN | security::ROLE_MASTER;
    }
    if (tok == "admin") return security::ROLE_ADMIN | security::ROLE_MASTER;
    if (tok == "master") return security::ROLE_MASTER;
    return static_cast<uint64_t>(std::strtoull(tok.c_str(), nullptr, 0));
}

inline bool loadSlotManifestFile(const std::string& path, SlotRegistry& slots,
                                 security::AuthRbacGate& auth, std::string& errOut) {
    std::ifstream is(path);
    if (!is) {
        errOut = "cannot open slot manifest: " + path;
        return false;
    }
    std::string line;
    uint32_t lineNo = 0;
    while (std::getline(is, line)) {
        ++lineNo;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;

        const auto f = splitPipeFields(line);
        if (f.empty()) continue;

        if (f[0] == "rolecap" && f.size() >= 3u) {
            auth.registerRoleCapabilities(f[1], f[2]);
            continue;
        }
        if (f[0] == "priv" && f.size() >= 2u) {
            const uint16_t eReg = SlotRegistry::deterministicEntityReg(f[1]);
            const security::EntityRbacPolicy staffOnly{
                security::ROLE_OPERATOR | security::ROLE_ADMIN | security::ROLE_MASTER,
                security::ROLE_OPERATOR | security::ROLE_ADMIN | security::ROLE_MASTER,
                0ULL
            };
            auth.registerPolicy(eReg, staffOnly);
            continue;
        }
        if (f[0] == "slot" && f.size() >= 8u) {
            SlotDescriptor sd;
            sd.busId         = static_cast<uint8_t>(std::strtoul(f[1].c_str(), nullptr, 0));
            sd.domainReg     = static_cast<uint16_t>(std::strtoul(f[2].c_str(), nullptr, 0));
            sd.subGroup      = static_cast<uint8_t>(std::strtoul(f[3].c_str(), nullptr, 0));
            sd.slotId        = static_cast<uint8_t>(std::strtoul(f[4].c_str(), nullptr, 0));
            sd.name          = f[5];
            sd.entityReg     = SlotRegistry::deterministicEntityReg(sd.name);
            sd.readRoleMask  = parseRoleMaskSpec(f[6]);
            sd.writeRoleMask = parseRoleMaskSpec(f[7]);

            std::string regErr;
            if (!slots.registerSlot(sd, &regErr)) {
                errOut = "manifest line " + std::to_string(lineNo) + ": " + regErr;
                return false;
            }
            auth.registerPolicy(sd.entityReg, security::EntityRbacPolicy{sd.readRoleMask, sd.writeRoleMask, 0ULL});
            continue;
        }

        errOut = "invalid manifest directive at line " + std::to_string(lineNo);
        return false;
    }
    return true;
}

} // namespace dolphin::core
