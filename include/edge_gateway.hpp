#pragma once
/**
 * edge_gateway.hpp — Quarantined External HTTP / CORS / Webhook Edge (0x0400 - 0x04FF)
 *
 * Modular Coordinator (< 250 lines):
 *   - Delegates HTTP framing & size bounds to edge_http_codec.hpp (0x0401)
 *   - Delegates /auth and /media routes to edge_auth_media.hpp (0x0200..0x021F, 0x0310)
 *   - Integrates core::SlotRegistry ("Hajurba -> Chhora -> Nati") for /siso & /slots
 *   - Quarantines /edge/webhook/pay HMAC verification (0x0420)
 */

#include "dls1_mount.hpp"
#include "dual_bus_fabric.hpp"
#include "edge_auth_media.hpp"
#include "edge_disk_ops.hpp"
#include "edge_http_codec.hpp"
#include "media_vdisk_store.hpp"
#include "slot_registry.hpp"
#include "siso_wire.hpp"

#include <cstdint>
#include <cstdlib>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::edge {

class EdgeGateway {
public:
    EdgeGateway(core::SharedRegisterPlane& plane, security::AuthRbacGate& auth, fabric::DualBusFabric& fabric,
                disk::MediaVdiskStore& media, std::string webhookSecret, std::vector<std::string> allowedOrigins = {"*"},
                core::SlotRegistry* slots = nullptr, db::PooledDbEngine* dbPool = nullptr, std::string backupDir = "build/backups")
        : plane_(plane), auth_(auth), fabric_(fabric), authMedia_(auth, media),
          diskOps_(plane, auth, dbPool, std::move(backupDir)),
          webhookSecret_(std::move(webhookSecret)), allowedOrigins_(std::move(allowedOrigins)), slots_(slots) {}

    void setBackupDir(std::string dir) { diskOps_.setBackupDir(std::move(dir)); }

    void mountSlotRegistry(core::SlotRegistry* slots) noexcept { slots_ = slots; }
    void mountDls1Program(dls1::Dls1Mount prog) { dls1_ = std::move(prog); }
    void mountUiHtml(std::string html) { mountedUiHtml_ = std::move(html); }
    void appendCssText(const std::string& cssChunk) {
        if (!cssBundle_.empty()) cssBundle_ += "\n";
        cssBundle_ += cssChunk;
    }
    void mountStaticAsset(const std::string& urlPath, std::string ctype, std::string bytes) {
        staticAssets_[urlPath] = StaticAsset{std::move(ctype), std::move(bytes)};
    }
    void setDevMode(bool d) noexcept { devMode_ = d; }
    void setWebhookEntity(std::string name) { if (!name.empty()) webhookEntity_ = std::move(name); }

    std::string handleHttp(const HttpRequest& req, uint32_t nowSec) {
        const std::string origin = req.headers.count("origin") ? req.headers.at("origin") : "";
        const bool originOk = isOriginAllowed(allowedOrigins_, origin);
        const std::string allowOrigin = originOk ? (origin.empty() ? "*" : origin) : "";

        if (req.method == "OPTIONS") {
            return formatHttpResponse(originOk ? 204 : 403, "text/plain", "", allowOrigin);
        }
        if (!originOk && !origin.empty()) {
            plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::AUTH_CORS_CSRF, 0, 0,
                               static_cast<int64_t>(reg::ErrCode::ERR_UNAUTHORIZED), false);
            return formatHttpResponse(403, "text/x-siso",
                                      siso::SisoReply(403, false).num("err", static_cast<int64_t>(reg::ErrCode::ERR_UNAUTHORIZED)).str(),
                                      "");
        }

        // Multi-tenant URL prefix normalization: /t/<tenant>/<subpath>
        std::string effPath = req.path;
        if (effPath.rfind("/t/", 0) == 0) {
            const size_t sl = effPath.find('/', 3);
            if (sl == std::string::npos) {
                return "HTTP/1.1 302 Found\r\nLocation: " + effPath + "/\r\nContent-Length: 0\r\n\r\n";
            }
            effPath = effPath.substr(sl);
            if (effPath.empty()) effPath = "/";
        }

        if (req.method == "GET" && (effPath == "/dolphincss.css" || effPath == "/dolphin-css.css") && !cssBundle_.empty()) {
            return formatHttpResponse(200, "text/css; charset=utf-8", cssBundle_, allowOrigin);
        }
        if (req.method == "GET" && staticAssets_.count(effPath)) {
            const auto& sa = staticAssets_.at(effPath);
            return formatHttpResponse(200, sa.ctype, sa.bytes, allowOrigin);
        }
        const bool isSpaRoute = (effPath == "/" || effPath == "/login" || effPath == "/dashboard" ||
                                 effPath == "/vault" || effPath == "/ops" || effPath == "/messenger");
        if (req.method == "GET" && isSpaRoute && !mountedUiHtml_.empty()) {
            return formatHttpResponse(200, "text/html; charset=utf-8", mountedUiHtml_, allowOrigin);
        }
        if (req.method == "GET" && effPath == "/" && dls1_.loaded && !dls1_.bootHtmlGz.empty()) {
            const bool isGz = dls1_.bootHtmlGz.size() >= 2u &&
                              static_cast<uint8_t>(dls1_.bootHtmlGz[0]) == 0x1Fu &&
                              static_cast<uint8_t>(dls1_.bootHtmlGz[1]) == 0x8Bu;
            return formatHttpResponse(200, "text/html; charset=utf-8", dls1_.bootHtmlGz, allowOrigin, isGz);
        }
        if (req.method == "GET" && effPath == "/ui.dolp" && dls1_.loaded && !dls1_.uiDolp.empty()) {
            return formatHttpResponse(200, "application/octet-stream", dls1_.uiDolp, allowOrigin);
        }
        if (req.method == "GET" && effPath == "/health") {
            siso::SisoReply rep(200, true, "dolphin-v2-dualbus");
            rep.num("busA_ctrlState", static_cast<int64_t>(fabric_.controlBusState()))
               .num("busB_dataState", static_cast<int64_t>(fabric_.dataBusState()))
               .num("walSpoolDepth", static_cast<int64_t>(fabric_.spooledWalDepth()))
               .num("failoverCount", static_cast<int64_t>(fabric_.failoverCount()))
               .num("walWrites", static_cast<int64_t>(plane_.walWriteCount()))
               .num("slots", static_cast<int64_t>(slots_ ? slots_->size() : 0u))
               .num("slotCollisions", static_cast<int64_t>(slots_ ? slots_->rejectedCount() : 0u))
               .flag("dev", devMode_);
            return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
        }

        if (req.method == "GET" && effPath == "/slots") return handleSlotsList(req, nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/edge/webhook/pay") return handlePaymentWebhook(req, nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/edge/backup") return diskOps_.handleBackup(req, nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/edge/restore") return diskOps_.handleRestore(req, nowSec, allowOrigin);
        if (req.method == "POST" && (effPath == "/auth/login" || effPath == "/api/login")) return authMedia_.handleAuthLogin(req, nowSec, allowOrigin);
        if (req.method == "GET" && (effPath == "/auth/me" || effPath == "/api/me")) return authMedia_.handleAuthMe(req, nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/auth/refresh") return authMedia_.handleAuthRefresh(req, nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/auth/revoke") return authMedia_.handleAuthRevoke(req, nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/auth/password") return authMedia_.handleAuthPassword(req, nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/media/upload") return authMedia_.handleMediaUpload(req, nowSec, allowOrigin);
        if (req.method == "GET" && effPath.rfind("/media/get/", 0) == 0) return authMedia_.handleMediaGet(req, effPath.substr(11), nowSec, allowOrigin);
        if (req.method == "POST" && effPath == "/siso") return handleSisoHttpQuery(req, nowSec, allowOrigin);

        return formatHttpResponse(404, "text/x-siso",
                                  siso::SisoReply(404, false).kv("err", "NOT_FOUND").str(), allowOrigin);
    }

private:
    std::string handleSlotsList(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        wire::AuthClaims claims{};
        const auto err = auth_.authenticateToken(extractBearerOrKv(req, {}), nowSec, claims);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso",
                                      siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        siso::SisoReply rep(200, true, "dolphin-v2-slots");
        if (slots_) {
            const auto all = slots_->snapshot();
            rep.num("count", static_cast<int64_t>(all.size()));
            rep.beginTable("slots", {"busId", "domainReg", "subGroup", "slotId", "entityReg", "name"},
                           {"n", "n", "n", "n", "n", "s"});
            for (const auto& s : all) {
                rep.row({std::to_string(s.busId), std::to_string(s.domainReg), std::to_string(s.subGroup),
                         std::to_string(s.slotId), std::to_string(s.entityReg), s.name});
            }
        } else {
            rep.num("count", 0);
        }
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    std::string handlePaymentWebhook(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        const std::string sig = req.headers.count("x-dolphin-sig") ? req.headers.at("x-dolphin-sig") : "";
        const auto mac = crypto::hmacSha256(reinterpret_cast<const uint8_t*>(webhookSecret_.data()), webhookSecret_.size(),
                                            reinterpret_cast<const uint8_t*>(req.body.data()), req.body.size());
        const std::string expected = crypto::toHexLower(mac.data(), mac.size());
        if (sig.empty() || !crypto::constantTimeEqStr(toLowerAscii(sig), expected)) {
            plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::EDGE_PAY_WEBHOOK, 0, 0,
                               static_cast<int64_t>(reg::ErrCode::ERR_EDGE_SIG_INVALID), false);
            return formatHttpResponse(
                403, "text/x-siso",
                siso::SisoReply(403, false).num("err", static_cast<int64_t>(reg::ErrCode::ERR_EDGE_SIG_INVALID)).str(),
                allowOrigin);
        }

        const auto kv = siso::parseSisoKv(req.body);
        const std::string tenantSlug = kv.count("tenant") ? kv.at("tenant") : "default";
        const uint32_t idemKey = kv.count("idem")
            ? static_cast<uint32_t>(std::strtoul(kv.at("idem").c_str(), nullptr, 10))
            : wire::fnv1a32(req.body);
        const uint32_t tenantHash = wire::fnv1a32(tenantSlug);
        const uint16_t entityReg = core::SlotRegistry::deterministicEntityReg(webhookEntity_);

        wire::AuthClaims webhookActor{9001ULL, tenantHash, security::ROLE_ADMIN, 0xFFULL, 0ULL, nowSec, nowSec + 60u, 1u};
        wire::ActionFrame act{reg::ActionOpcode::ACT_SAVE, entityReg, 1u, tenantHash, idemKey, idemKey};
        wire::MutEntry mAmt{1u, 0u, reg::ValType::STRING, 1u, std::vector<uint8_t>(req.body.begin(), req.body.end())};
        const auto out = fabric_.executeAction(webhookActor, act, {mAmt});

        siso::SisoReply rep(200, out.status == reg::ErrCode::OK, "dolphin-v2-edge");
        rep.num("status", static_cast<int64_t>(out.status))
           .num("seq", static_cast<int64_t>(out.newSeq))
           .flag("idempotentHit", out.fromIdemCache);
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    static uint16_t sisoFieldId(const std::string& name) noexcept {
        const uint16_t h = static_cast<uint16_t>(wire::fnv1a32(name) & 0xFFFFu);
        return h ? h : 1u;
    }

    static std::vector<uint8_t> encodeSisoTypedBytes(char kind, const std::string& val, reg::ValType& outType) {
        if (kind == 'N') {
            outType = reg::ValType::INT64;
            std::vector<uint8_t> b(8u, 0u);
            wire::writeU64LE(b.data(), static_cast<uint64_t>(std::strtoll(val.c_str(), nullptr, 10)));
            return b;
        }
        if (kind == 'L') {
            outType = reg::ValType::BOOL;
            return std::vector<uint8_t>{static_cast<uint8_t>((val == "1" || val == "true") ? 1u : 0u)};
        }
        outType = reg::ValType::STRING;
        return std::vector<uint8_t>(val.begin(), val.end());
    }

    static std::string decodeFieldToText(const db::DbFieldVal& f) {
        if ((f.valType == reg::ValType::INT64 || f.valType == reg::ValType::TS_MS) && f.valBytes.size() >= 8u) {
            return std::to_string(static_cast<int64_t>(wire::readU64LE(f.valBytes.data())));
        }
        if (f.valType == reg::ValType::BOOL && !f.valBytes.empty()) return f.valBytes[0] ? "true" : "false";
        return std::string(f.valBytes.begin(), f.valBytes.end());
    }

    std::string handleSisoHttpQuery(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        const auto items = siso::parseSisoTypedList(req.body);
        std::unordered_map<std::string, std::string> kv;
        for (const auto& it : items) kv[it.key] = it.val;
        const std::string token = extractBearerOrKv(req, kv);

        wire::AuthClaims claims{};
        const auto aErr = auth_.authenticateToken(token, nowSec, claims);
        if (aErr != reg::ErrCode::OK) {
            return formatHttpResponse(401, "text/x-siso",
                                      siso::SisoReply(401, false).num("err", static_cast<int64_t>(aErr)).str(), allowOrigin);
        }
        if (!kv.count("entity") || kv.at("entity").empty()) {
            return formatHttpResponse(400, "text/x-siso",
                                      siso::SisoReply(400, false).kv("err", "MISSING_ENTITY").str(), allowOrigin);
        }
        const std::string entityName = kv.at("entity");
        const std::string opStr      = kv.count("op") ? kv.at("op") : "FIND";
        const uint8_t busId          = kv.count("busId") ? static_cast<uint8_t>(std::strtoul(kv.at("busId").c_str(), nullptr, 10)) : 0u;
        const core::SlotDescriptor* mountedSlot = slots_ ? slots_->findByName(busId, entityName) : nullptr;
        const uint16_t entityReg     = mountedSlot ? mountedSlot->entityReg : core::SlotRegistry::deterministicEntityReg(entityName);

        if (mountedSlot && mountedSlot->handler) {
            const bool isWrite = (opStr == "PUT" || opStr == "PATCH" || opStr == "DEL");
            const uint64_t reqMask = isWrite ? mountedSlot->writeRoleMask : mountedSlot->readRoleMask;
            if ((claims.roleMask & reqMask) == 0ULL) {
                return formatHttpResponse(403, "text/x-siso",
                                          siso::SisoReply(403, false).num("err", static_cast<int64_t>(reg::ErrCode::ERR_UNAUTHORIZED)).str(),
                                          allowOrigin);
            }
            core::SlotContext ctx{claims.tenantHash, claims.userId, claims.roleMask, busId, entityReg, opStr, entityName, &kv};
            siso::SisoReply rep = mountedSlot->handler(ctx);
            return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
        }

        wire::DbRequestFrame dbReq;
        dbReq.op         = (opStr == "PUT") ? reg::DbOp::PUT : (opStr == "PATCH") ? reg::DbOp::PATCH :
                           (opStr == "DEL") ? reg::DbOp::DEL : reg::DbOp::FIND;
        dbReq.entityReg  = entityReg;
        dbReq.tenantHash = claims.tenantHash;
        dbReq.txFlags    = static_cast<uint8_t>(reg::DbTxFlags::EMIT_RX_DELTA);
        if (kv.count("limit")) dbReq.limit = static_cast<uint16_t>(std::strtoul(kv.at("limit").c_str(), nullptr, 10));

        for (const auto& it : items) {
            if (it.key.rfind("f_", 0) == 0 && it.key.size() > 2u) {
                const std::string fname = it.key.substr(2);
                const uint16_t fid = sisoFieldId(fname);
                fieldNames_[fid] = fname;
                reg::ValType vt = reg::ValType::STRING;
                auto vb = encodeSisoTypedBytes(it.kind, it.val, vt);
                dbReq.muts.push_back(wire::MutEntry{fid, 0u, vt, 1u, std::move(vb)});
            } else if (it.key.rfind("w_", 0) == 0 && it.key.size() > 2u) {
                const std::string fname = it.key.substr(2);
                const uint16_t fid = sisoFieldId(fname);
                fieldNames_[fid] = fname;
                reg::ValType vt = reg::ValType::STRING;
                auto vb = encodeSisoTypedBytes(it.kind, it.val, vt);
                dbReq.preds.push_back(wire::PredEntry{fid, 0u, reg::PredOp::EQ, vt, std::move(vb)});
            } else if (it.key == "cols") {
                size_t p = 0;
                while (p < it.val.size()) {
                    size_t cm = it.val.find(',', p);
                    if (cm == std::string::npos) cm = it.val.size();
                    const std::string col = it.val.substr(p, cm - p);
                    if (!col.empty()) fieldNames_[sisoFieldId(col)] = col;
                    p = cm + 1;
                }
            }
        }
        if (kv.count("value")) {
            const std::string& v = kv.at("value");
            const uint16_t fid = sisoFieldId("name");
            fieldNames_[fid] = "name";
            dbReq.muts.push_back(wire::MutEntry{fid, 0u, reg::ValType::STRING, 1u, std::vector<uint8_t>(v.begin(), v.end())});
        }

        const auto res = fabric_.executeDb(claims, dbReq);
        siso::SisoReply rep(res.status == reg::ErrCode::OK ? 200 : 403, res.status == reg::ErrCode::OK, "dolphin-v2-siso");
        rep.num("status", static_cast<int64_t>(res.status)).num("rows", static_cast<int64_t>(res.rows.size()))
           .num("affected", static_cast<int64_t>(res.affected)).num("flagsUsed", static_cast<int64_t>(res.flagsUsed));

        if (!res.rows.empty()) {
            const uint16_t idFid = sisoFieldId("id");
            bool hasIdCol = false;
            for (const auto& f : res.rows[0].fields) { if (f.fieldId == idFid) { hasIdCol = true; break; } }
            std::vector<uint16_t> colIds;
            std::vector<std::string> colNames, colTypes;
            if (!hasIdCol) { colIds.push_back(idFid); colNames.push_back("id"); colTypes.push_back("n"); }
            for (const auto& f : res.rows[0].fields) {
                colIds.push_back(f.fieldId);
                colNames.push_back(fieldNames_.count(f.fieldId) ? fieldNames_[f.fieldId] : ("f_" + std::to_string(f.fieldId)));
                colTypes.push_back((f.valType == reg::ValType::INT64 || f.valType == reg::ValType::TS_MS) ? "n" :
                                   (f.valType == reg::ValType::BOOL) ? "b" : "s");
            }
            rep.beginTable(entityName, colNames, colTypes);
            for (const auto& r : res.rows) {
                std::vector<std::string> vals(colIds.size());
                for (size_t i = 0; i < colIds.size(); ++i) {
                    if (!hasIdCol && i == 0u) { vals[0] = std::to_string(r.rowSeq); continue; }
                    for (const auto& f : r.fields) { if (f.fieldId == colIds[i]) { vals[i] = decodeFieldToText(f); break; } }
                }
                rep.row(vals);
            }
        }
        return formatHttpResponse(res.status == reg::ErrCode::ERR_UNAUTHORIZED || res.status == reg::ErrCode::ERR_TENANT_FENCE ? 403 : 200,
                                  "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    struct StaticAsset { std::string ctype; std::string bytes; };

    core::SharedRegisterPlane& plane_;
    security::AuthRbacGate& auth_;
    fabric::DualBusFabric& fabric_;
    EdgeAuthMedia authMedia_;
    EdgeDiskOps diskOps_;
    std::string webhookSecret_;
    std::string webhookEntity_ = "payments";
    std::vector<std::string> allowedOrigins_;
    core::SlotRegistry* slots_ = nullptr;
    dls1::Dls1Mount dls1_;
    std::string mountedUiHtml_;
    std::string cssBundle_;
    std::unordered_map<std::string, StaticAsset> staticAssets_;
    std::unordered_map<uint16_t, std::string> fieldNames_;
    bool devMode_ = false;
};

} // namespace dolphin::edge
