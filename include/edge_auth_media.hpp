#pragma once
/**
 * edge_auth_media.hpp — Product-Agnostic Auth & Media VDisk Edge Handlers
 *
 * Implements /auth/login, /auth/me, /auth/password, /auth/refresh, /auth/revoke,
 * /media/upload, /media/get/:sha using scrypt + binary HMAC claims and scoped rate-limiting.
 * Zero product-specific capability strings or tenant defaults live here.
 */

#include "auth_rbac_gate.hpp"
#include "edge_http_codec.hpp"
#include "media_vdisk_store.hpp"
#include "siso_wire.hpp"

#include <cstdint>
#include <string>

namespace dolphin::edge {

class EdgeAuthMedia {
public:
    EdgeAuthMedia(security::AuthRbacGate& auth, disk::MediaVdiskStore& media)
        : auth_(auth), media_(media) {}

    std::string handleAuthLogin(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        const auto kv = siso::parseSisoKv(req.body);
        const std::string rawTenant = kv.count("tenant") ? kv.at("tenant")
                              : (kv.count("schoolCode") ? kv.at("schoolCode") : "default");
        std::string tenantSlug = toLowerAscii(rawTenant);
        const std::string user = kv.count("user") ? kv.at("user")
                               : (kv.count("username") ? kv.at("username") : "");
        const std::string pass = kv.count("pass") ? kv.at("pass")
                               : (kv.count("password") ? kv.at("password") : "");
        const std::string rateKey = "login:" + tenantSlug + ":" + user;
        std::string token;
        wire::AuthClaims claims{};
        const auto err = auth_.loginWithPassword(rateKey, wire::fnv1a32(tenantSlug), user, pass, nowSec, 3600u, token, claims);
        if (err != reg::ErrCode::OK) {
            const int code = (err == reg::ErrCode::ERR_RATE_LIMITED) ? 429 : 401;
            return formatHttpResponse(code, "text/x-siso",
                                      siso::SisoReply(code, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        std::string uname, storedRole;
        (void)auth_.lookupUser(claims.tenantHash, claims.userId, uname, storedRole);
        const std::string effectiveRole = storedRole.empty() ? auth_.roleNameForMask(claims.roleMask) : storedRole;
        const std::string displayUser = uname.empty() ? user : uname;
        const std::string mods = auth_.getRoleCapabilities(effectiveRole);
        siso::SisoReply rep(200, true, "dolphin-v2-auth");
        rep.kv("token", token).num("userId", static_cast<int64_t>(claims.userId))
           .num("tenantHash", static_cast<int64_t>(claims.tenantHash))
           .num("roleMask", static_cast<int64_t>(claims.roleMask))
           .kv("role", effectiveRole)
           .kv("user.role", effectiveRole)
           .kv("username", displayUser)
           .kv("user.fullName", displayUser)
           .kv("modules", mods)
           .kv("user.modules", mods)
           .kv("tenant", tenantSlug);
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    std::string handleAuthMe(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        wire::AuthClaims claims{};
        const auto err = auth_.authenticateToken(extractBearerOrKv(req, {}), nowSec, claims);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso",
                                      siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        std::string uname, storedRole;
        const bool found = auth_.lookupUser(claims.tenantHash, claims.userId, uname, storedRole);
        const std::string effectiveRole = storedRole.empty() ? auth_.roleNameForMask(claims.roleMask) : storedRole;
        const std::string displayUser = (found && !uname.empty()) ? uname : effectiveRole;
        const std::string mods = auth_.getRoleCapabilities(effectiveRole);
        siso::SisoReply rep(200, true, "dolphin-v2-auth");
        rep.num("userId", static_cast<int64_t>(claims.userId))
           .num("id", static_cast<int64_t>(claims.userId))
           .num("tenantHash", static_cast<int64_t>(claims.tenantHash))
           .num("roleMask", static_cast<int64_t>(claims.roleMask))
           .kv("role", effectiveRole)
           .kv("user.role", effectiveRole)
           .kv("username", displayUser)
           .kv("user.fullName", displayUser)
           .kv("modules", mods)
           .kv("user.modules", mods);
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    std::string handleAuthPassword(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        wire::AuthClaims claims{};
        const auto err = auth_.authenticateToken(extractBearerOrKv(req, {}), nowSec, claims);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso",
                                      siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        const auto kv = siso::parseSisoKv(req.body);
        const std::string oldPass = kv.count("oldPassword") ? kv.at("oldPassword")
                                  : (kv.count("old") ? kv.at("old") : "");
        const std::string newPass = kv.count("newPassword") ? kv.at("newPassword")
                                  : (kv.count("new") ? kv.at("new") : "");
        if (oldPass.empty() || newPass.size() < 6u) {
            return formatHttpResponse(400, "text/x-siso",
                                      siso::SisoReply(400, false)
                                          .num("err", static_cast<int64_t>(reg::ErrCode::ERR_DB_CONSTRAINT))
                                          .kv("error", "oldPassword and newPassword (>= 6 chars) required").str(),
                                      allowOrigin);
        }
        const std::string rKey = std::to_string(claims.tenantHash) + ":" + std::to_string(claims.userId);
        const auto chErr = auth_.changePassword(rKey, claims.tenantHash, claims.userId, oldPass, newPass, nowSec);
        if (chErr != reg::ErrCode::OK) {
            const int code = (chErr == reg::ErrCode::ERR_RATE_LIMITED) ? 429 : 401;
            const std::string msg = (chErr == reg::ErrCode::ERR_RATE_LIMITED)
                                        ? "Too many attempts" : "Current password does not match";
            return formatHttpResponse(code, "text/x-siso",
                                      siso::SisoReply(code, false).num("err", static_cast<int64_t>(chErr)).kv("error", msg).str(),
                                      allowOrigin);
        }
        siso::SisoReply rep(200, true, "dolphin-v2-auth");
        rep.flag("ok", true).kv("message", "Password updated");
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    std::string handleAuthRefresh(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        const auto kv = siso::parseSisoKv(req.body);
        std::string newTok;
        wire::AuthClaims cl{};
        const auto err = auth_.refreshBinaryToken(extractBearerOrKv(req, kv), nowSec, 3600u, newTok, cl);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso", siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", siso::SisoReply(200, true, "dolphin-v2-auth").kv("token", newTok).str(), allowOrigin);
    }

    std::string handleAuthRevoke(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        const auto kv = siso::parseSisoKv(req.body);
        wire::AuthClaims cl{};
        const auto err = auth_.authenticateToken(extractBearerOrKv(req, kv), nowSec, cl);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso", siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        const uint32_t minEp = auth_.revokeAllForUser(cl.userId);
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", siso::SisoReply(200, true, "dolphin-v2-auth").num("minEpoch", minEp).str(), allowOrigin);
    }

    std::string handleMediaUpload(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        wire::AuthClaims cl{};
        const auto err = auth_.authenticateToken(extractBearerOrKv(req, {}), nowSec, cl);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso", siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        if ((cl.roleMask & (security::ROLE_OPERATOR | security::ROLE_ADMIN | security::ROLE_MASTER)) == 0ULL) {
            return formatHttpResponse(403, "text/x-siso",
                                      siso::SisoReply(403, false).num("err", static_cast<int64_t>(reg::ErrCode::ERR_UNAUTHORIZED)).str(),
                                      allowOrigin);
        }
        const auto put = media_.putBlob(cl.tenantHash, reinterpret_cast<const uint8_t*>(req.body.data()), req.body.size());
        if (put.status != reg::ErrCode::OK) {
            return formatHttpResponse(400, "text/x-siso", siso::SisoReply(400, false).num("err", static_cast<int64_t>(put.status)).str(), allowOrigin);
        }
        return formatHttpResponse(200, "text/x-siso; charset=utf-8",
                                  siso::SisoReply(200, true, "dolphin-v2-media").kv("sha256", put.sha256Hex).num("size", put.sizeBytes).str(),
                                  allowOrigin);
    }

    std::string handleMediaGet(const HttpRequest& req, const std::string& shaHex, uint32_t nowSec, const std::string& allowOrigin) {
        wire::AuthClaims cl{};
        const auto err = auth_.authenticateToken(extractBearerOrKv(req, {}), nowSec, cl);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso", siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        if ((cl.roleMask & (security::ROLE_OPERATOR | security::ROLE_ADMIN | security::ROLE_MASTER)) == 0ULL) {
            return formatHttpResponse(403, "text/x-siso",
                                      siso::SisoReply(403, false).num("err", static_cast<int64_t>(reg::ErrCode::ERR_UNAUTHORIZED)).str(),
                                      allowOrigin);
        }
        const auto got = media_.getBlob(cl.tenantHash, shaHex);
        if (got.status != reg::ErrCode::OK) {
            const int httpCode = (got.status == reg::ErrCode::ERR_TENANT_FENCE) ? 403 : 404;
            return formatHttpResponse(httpCode, "text/x-siso", siso::SisoReply(httpCode, false).num("err", static_cast<int64_t>(got.status)).str(), allowOrigin);
        }
        const std::string binBody(reinterpret_cast<const char*>(got.bytes.data()), got.bytes.size());
        return formatHttpResponse(200, "application/octet-stream", binBody, allowOrigin);
    }

private:
    security::AuthRbacGate& auth_;
    disk::MediaVdiskStore& media_;
};

} // namespace dolphin::edge
