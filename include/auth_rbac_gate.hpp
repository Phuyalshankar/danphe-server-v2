#pragma once
/**
 * auth_rbac_gate.hpp — Wire-Level Auth, RateLimit, RBAC & Tenant Fence (0x0200 - 0x021F)
 *
 * Enforces register-plan/01_AUTH_RBAC_TENANT_REGISTERS.md BEFORE touching any DB worker:
 *   1. Sliding-window IP/user rate limit (AUTH_RATELIMIT = 0x0205)
 *   2. HMAC-SHA256 48B Binary AuthClaims verification + revocation epoch (AUTH_DEVICE = 0x0204)
 *   3. Non-bypassable Tenant Fence (AUTH_TENANT = 0x0203 -> ERR_TENANT_FENCE 0xE013)
 *   4. Role & Permission bitmask gate (AUTH_RBAC = 0x0202 -> ERR_UNAUTHORIZED 0xE010)
 *   5. Security audit telemetry into AUTH_AUDIT (0x0210)
 */

#include "crypto_lite.hpp"
#include "register_bus_store.hpp"
#include "server_reg_symbols.hpp"

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>

namespace dolphin::security {

inline constexpr uint64_t ROLE_VIEWER   = 1ULL << 0;
inline constexpr uint64_t ROLE_OPERATOR = 1ULL << 1;
inline constexpr uint64_t ROLE_ENGINEER = 1ULL << 2;
inline constexpr uint64_t ROLE_ADMIN    = 1ULL << 3;
inline constexpr uint64_t ROLE_MASTER   = 1ULL << 63;

struct EntityRbacPolicy {
    uint64_t readRoleMask  = ROLE_VIEWER | ROLE_OPERATOR | ROLE_ENGINEER | ROLE_ADMIN | ROLE_MASTER;
    uint64_t writeRoleMask = ROLE_OPERATOR | ROLE_ADMIN | ROLE_MASTER;
    uint64_t reqPermLow    = 0ULL;
};

struct UserCredential {
    uint64_t    userId     = 0;
    uint32_t    tenantHash = 0;
    uint64_t    roleMask   = ROLE_VIEWER;
    uint64_t    permLow    = 0;
    std::string username;
    std::string roleName;
    std::string scryptHash;
};

class AuthRbacGate {
public:
    explicit AuthRbacGate(core::SharedRegisterPlane& plane, std::string hmacSecret,
                          uint32_t rateWindowSec = 60, uint32_t rateMaxHits = 120)
        : plane_(plane), secret_(std::move(hmacSecret)),
          rateWindowSec_(rateWindowSec), rateMaxHits_(rateMaxHits) {}

    bool checkRateLimit(const std::string& clientKey, uint32_t nowSec) {
        std::lock_guard<std::mutex> lk(mu_);
        auto& q = hits_[clientKey];
        const uint32_t cutoff = (nowSec > rateWindowSec_) ? (nowSec - rateWindowSec_) : 0u;
        while (!q.empty() && q.front() < cutoff) q.pop_front();
        if (q.size() >= rateMaxHits_) {
            recordAuditLocked(0u, reg::AUTH_RATELIMIT, reg::ErrCode::ERR_RATE_LIMITED);
            return false;
        }
        q.push_back(nowSec);
        return true;
    }

    void revokeSession(uint64_t userId, uint32_t minValidEpoch) {
        std::lock_guard<std::mutex> lk(mu_);
        minEpoch_[userId] = minValidEpoch;
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::AUTH_DEVICE, 0, 0, static_cast<int64_t>(minValidEpoch), false);
    }

    uint32_t revokeAllForUser(uint64_t userId) {
        std::lock_guard<std::mutex> lk(mu_);
        uint32_t& ep = minEpoch_[userId];
        if (ep == 0u) ep = 1u;
        ++ep;
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::AUTH_DEVICE, 0, 0, static_cast<int64_t>(ep), false);
        return ep;
    }

    void registerCredential(uint32_t tenantHash, const std::string& username, const std::string& password,
                            uint64_t userId, uint64_t roleMask, uint64_t permLow = 0xFFULL,
                            const std::string& roleName = "") {
        UserCredential cred;
        cred.userId     = userId;
        cred.tenantHash = tenantHash;
        cred.roleMask   = roleMask;
        cred.permLow    = permLow;
        cred.username   = username;
        cred.roleName   = roleName.empty() ? roleNameForMask(roleMask) : roleName;
        cred.scryptHash = crypto::hashScryptStored(password);
        std::lock_guard<std::mutex> lk(mu_);
        users_[std::to_string(tenantHash) + ":" + username] = std::move(cred);
    }

    static std::string roleNameForMask(uint64_t roleMask) {
        if (roleMask & ROLE_MASTER) return "master";
        if (roleMask & ROLE_ADMIN) return "admin";
        if (roleMask & ROLE_ENGINEER) return "engineer";
        if (roleMask & ROLE_OPERATOR) return "operator";
        return "viewer";
    }

    bool lookupUser(uint32_t tenantHash, uint64_t userId, std::string& outUsername, std::string& outRoleName) {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& kv : users_) {
            if (kv.second.tenantHash == tenantHash && kv.second.userId == userId) {
                outUsername = kv.second.username;
                outRoleName = kv.second.roleName;
                return true;
            }
        }
        return false;
    }

    reg::ErrCode changePassword(const std::string& clientKey, uint32_t tenantHash, uint64_t userId,
                                const std::string& oldPassword, const std::string& newPassword,
                                uint32_t nowSec) {
        if (!checkRateLimit("pwd:" + clientKey, nowSec)) return reg::ErrCode::ERR_RATE_LIMITED;
        if (oldPassword.empty() || newPassword.size() < 6u) return reg::ErrCode::ERR_DB_CONSTRAINT;
        std::string oldHash;
        std::string userKey;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (const auto& kv : users_) {
                if (kv.second.tenantHash == tenantHash && kv.second.userId == userId) {
                    oldHash = kv.second.scryptHash;
                    userKey = kv.first;
                    break;
                }
            }
        }
        if (userKey.empty()) return reg::ErrCode::ERR_UNAUTHORIZED;
        if (!crypto::verifyScryptStored(oldPassword, oldHash)) {
            std::lock_guard<std::mutex> lk(mu_);
            recordAuditLocked(tenantHash, reg::AUTH_CTRL, reg::ErrCode::ERR_UNAUTHORIZED);
            return reg::ErrCode::ERR_UNAUTHORIZED;
        }
        const std::string newHash = crypto::hashScryptStored(newPassword);
        std::lock_guard<std::mutex> lk(mu_);
        auto it = users_.find(userKey);
        if (it == users_.end()) return reg::ErrCode::ERR_UNAUTHORIZED;
        it->second.scryptHash = newHash;
        return reg::ErrCode::OK;
    }

    reg::ErrCode loginWithPassword(const std::string& clientIp, uint32_t tenantHash,
                                   const std::string& username, const std::string& password,
                                   uint32_t nowSec, uint32_t ttlSec, std::string& outToken,
                                   wire::AuthClaims& outClaims) {
        if (!checkRateLimit("login:" + clientIp, nowSec)) return reg::ErrCode::ERR_RATE_LIMITED;
        UserCredential cred;
        uint32_t epoch = 1u;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = users_.find(std::to_string(tenantHash) + ":" + username);
            if (it == users_.end()) {
                recordAuditLocked(tenantHash, reg::AUTH_CTRL, reg::ErrCode::ERR_UNAUTHORIZED);
                return reg::ErrCode::ERR_UNAUTHORIZED;
            }
            cred = it->second;
            auto epIt = minEpoch_.find(cred.userId);
            if (epIt != minEpoch_.end() && epIt->second > epoch) epoch = epIt->second;
        }
        if (!crypto::verifyScryptStored(password, cred.scryptHash)) {
            std::lock_guard<std::mutex> lk(mu_);
            recordAuditLocked(tenantHash, reg::AUTH_CTRL, reg::ErrCode::ERR_UNAUTHORIZED);
            return reg::ErrCode::ERR_UNAUTHORIZED;
        }
        outClaims = wire::AuthClaims{
            cred.userId, cred.tenantHash, cred.roleMask, cred.permLow, 0ULL,
            nowSec, nowSec + ttlSec, epoch
        };
        outToken = crypto::signBinaryClaimsToken(outClaims, secret_);
        return reg::ErrCode::OK;
    }

    reg::ErrCode refreshBinaryToken(const std::string& oldToken, uint32_t nowSec, uint32_t ttlSec,
                                    std::string& outNewToken, wire::AuthClaims& outClaims) {
        const auto err = authenticateToken(oldToken, nowSec, outClaims);
        if (err != reg::ErrCode::OK) return err;
        outClaims.issuedAt  = nowSec;
        outClaims.expiresAt = nowSec + ttlSec;
        outNewToken = crypto::signBinaryClaimsToken(outClaims, secret_);
        return reg::ErrCode::OK;
    }

    void registerPolicy(uint16_t entityOrPlanReg, const EntityRbacPolicy& policy) {
        std::lock_guard<std::mutex> lk(mu_);
        policies_[entityOrPlanReg] = policy;
    }

    reg::ErrCode authenticateToken(const std::string& token, uint32_t nowSec, wire::AuthClaims& outClaims) {
        const auto err = crypto::verifyBinaryClaimsToken(token, secret_, nowSec, outClaims);
        if (err != reg::ErrCode::OK) {
            std::lock_guard<std::mutex> lk(mu_);
            recordAuditLocked(0u, reg::AUTH_CTRL, err);
            return err;
        }
        std::lock_guard<std::mutex> lk(mu_);
        auto it = minEpoch_.find(outClaims.userId);
        if (it != minEpoch_.end() && outClaims.sessionEpoch < it->second) {
            recordAuditLocked(outClaims.tenantHash, reg::AUTH_DEVICE, reg::ErrCode::ERR_TOKEN_REVOKED);
            return reg::ErrCode::ERR_TOKEN_REVOKED;
        }
        return reg::ErrCode::OK;
    }

    reg::ErrCode authorizeFrame(const wire::AuthClaims& claims, uint32_t targetTenantHash,
                                uint16_t entityOrPlanReg, bool isWrite) {
        // 1. Multi-tenant fence check (Rule T1)
        const bool isMaster = (claims.roleMask & ROLE_MASTER) != 0ULL;
        if (!isMaster && (claims.tenantHash == 0u || claims.tenantHash != targetTenantHash)) {
            std::lock_guard<std::mutex> lk(mu_);
            recordAuditLocked(targetTenantHash, reg::AUTH_TENANT, reg::ErrCode::ERR_TENANT_FENCE);
            return reg::ErrCode::ERR_TENANT_FENCE;
        }
        // 2. Wire RBAC role + permission mask check (Rule T3)
        std::lock_guard<std::mutex> lk(mu_);
        auto it = policies_.find(entityOrPlanReg);
        const EntityRbacPolicy policy = (it != policies_.end()) ? it->second : EntityRbacPolicy{};
        const uint64_t allowedRoles = isWrite ? policy.writeRoleMask : policy.readRoleMask;
        if ((claims.roleMask & allowedRoles) == 0ULL) {
            recordAuditLocked(targetTenantHash, reg::AUTH_RBAC, reg::ErrCode::ERR_UNAUTHORIZED);
            return reg::ErrCode::ERR_UNAUTHORIZED;
        }
        if ((claims.permLow & policy.reqPermLow) != policy.reqPermLow) {
            recordAuditLocked(targetTenantHash, reg::AUTH_RBAC, reg::ErrCode::ERR_UNAUTHORIZED);
            return reg::ErrCode::ERR_UNAUTHORIZED;
        }
        return reg::ErrCode::OK;
    }

    void registerRoleCapabilities(const std::string& roleName, const std::string& capsCsv) {
        std::lock_guard<std::mutex> lk(mu_);
        roleCaps_[roleName] = capsCsv;
    }

    std::string getRoleCapabilities(const std::string& roleName) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = roleCaps_.find(roleName);
        if (it != roleCaps_.end()) return it->second;
        if (roleName == "master" || roleName == "admin") return "*";
        return "dashboard";
    }

    uint64_t denyCount() const {
        std::lock_guard<std::mutex> lk(mu_);
        return denyCount_;
    }

private:
    void recordAuditLocked(uint32_t tenantHash, uint16_t sourceReg, reg::ErrCode err) {
        ++denyCount_;
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::SYS_ERR_CODE, 0, 0, static_cast<int64_t>(err), false);
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::SYS_ERR_SOURCE, 0, 0, static_cast<int64_t>(sourceReg), false);
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::AUTH_AUDIT, 0, 0,
                           static_cast<int64_t>((static_cast<uint64_t>(tenantHash) << 16) | static_cast<uint16_t>(err)), false);
    }

    core::SharedRegisterPlane& plane_;
    std::string secret_;
    uint32_t rateWindowSec_;
    uint32_t rateMaxHits_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::deque<uint32_t>> hits_;
    std::unordered_map<uint64_t, uint32_t> minEpoch_;
    std::unordered_map<uint16_t, EntityRbacPolicy> policies_;
    std::unordered_map<std::string, UserCredential> users_;
    std::unordered_map<std::string, std::string> roleCaps_;
    uint64_t denyCount_ = 0;
};

} // namespace dolphin::security
