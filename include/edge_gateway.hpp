#pragma once
/**
 * edge_gateway.hpp — Quarantined External HTTP / CORS / Webhook Edge (0x0400 - 0x04FF)
 *
 * Implements register-plan/04_NOTIF_WAKE_FCM_REGISTERS.md:
 *   - EDGE_HTTP (0x0401): Clean HTTP/1.1 parser for /health, /siso, /edge/webhook/pay
 *   - AUTH_CORS_CSRF (0x0206): Strict origin allowlist + CORS headers
 *   - EDGE_PAY_WEBHOOK (0x0420): Cryptographic HMAC-SHA256 verification BEFORE entering Core DualBus!
 */

#include "dls1_mount.hpp"
#include "dual_bus_fabric.hpp"
#include "media_vdisk_store.hpp"
#include "net_socket.hpp"
#include "siso_wire.hpp"

#include <cctype>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::edge {

struct HttpRequest {
    std::string method;
    std::string path;
    std::string query;
    std::unordered_map<std::string, std::string> headers;
    std::string body;
};

inline std::string getQueryParam(const std::string& query, const std::string& key) {
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        if (amp == std::string::npos) amp = query.size();
        const std::string kv = query.substr(pos, amp - pos);
        const size_t eq = kv.find('=');
        if (eq != std::string::npos && kv.substr(0, eq) == key) return kv.substr(eq + 1);
        pos = amp + 1;
    }
    return "";
}

inline std::string toLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

inline bool tryParseHttpRequest(const std::string& raw, HttpRequest& out, size_t& consumedBytes) {
    const size_t hdrEnd = raw.find("\r\n\r\n");
    if (hdrEnd == std::string::npos) return false;

    const size_t firstLineEnd = raw.find("\r\n");
    if (firstLineEnd == std::string::npos) return false;
    const std::string reqLine = raw.substr(0, firstLineEnd);
    const size_t sp1 = reqLine.find(' ');
    const size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : reqLine.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) return false;

    out.method = reqLine.substr(0, sp1);
    const std::string target = reqLine.substr(sp1 + 1, sp2 - sp1 - 1);
    const size_t qm = target.find('?');
    out.path  = (qm == std::string::npos) ? target : target.substr(0, qm);
    out.query = (qm == std::string::npos) ? "" : target.substr(qm + 1);
    out.headers.clear();

    size_t pos = firstLineEnd + 2;
    size_t contentLen = 0;
    while (pos < hdrEnd) {
        const size_t nl = raw.find("\r\n", pos);
        const std::string line = raw.substr(pos, nl - pos);
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = toLowerAscii(line.substr(0, colon));
            std::string v = line.substr(colon + 1);
            size_t b = 0;
            while (b < v.size() && (v[b] == ' ' || v[b] == '\t')) ++b;
            v = v.substr(b);
            if (k == "content-length") contentLen = static_cast<size_t>(std::strtoull(v.c_str(), nullptr, 10));
            out.headers[std::move(k)] = std::move(v);
        }
        pos = nl + 2;
    }

    const size_t totalNeeded = hdrEnd + 4 + contentLen;
    if (raw.size() < totalNeeded) return false;
    out.body = raw.substr(hdrEnd + 4, contentLen);
    consumedBytes = totalNeeded;
    return true;
}

class EdgeGateway {
public:
    EdgeGateway(core::SharedRegisterPlane& plane, security::AuthRbacGate& auth, fabric::DualBusFabric& fabric,
                disk::MediaVdiskStore& media, std::string webhookSecret, std::vector<std::string> allowedOrigins = {"*"})
        : plane_(plane), auth_(auth), fabric_(fabric), media_(media),
          webhookSecret_(std::move(webhookSecret)), allowedOrigins_(std::move(allowedOrigins)) {}

    void mountDls1Program(dls1::Dls1Mount prog) {
        dls1_ = std::move(prog);
    }

    void mountUiHtml(std::string html) {
        mountedUiHtml_ = std::move(html);
    }

    void appendCssText(const std::string& cssChunk) {
        if (!cssBundle_.empty()) cssBundle_ += "\n";
        cssBundle_ += cssChunk;
    }

    void mountStaticAsset(const std::string& urlPath, std::string ctype, std::string bytes) {
        staticAssets_[urlPath] = StaticAsset{std::move(ctype), std::move(bytes)};
    }

    void setDevMode(bool d) noexcept { devMode_ = d; }

    std::string handleHttp(const HttpRequest& req, uint32_t nowSec) {
        const std::string origin = req.headers.count("origin") ? req.headers.at("origin") : "";
        const bool originOk = isOriginAllowed(origin);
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
               .flag("dev", devMode_);
            return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
        }

        if (req.method == "POST" && effPath == "/edge/webhook/pay") {
            return handlePaymentWebhook(req, nowSec, allowOrigin);
        }
        if (req.method == "POST" && (effPath == "/auth/login" || effPath == "/api/login")) {
            return handleAuthLogin(req, nowSec, allowOrigin);
        }
        if (req.method == "GET" && (effPath == "/auth/me" || effPath == "/api/me")) {
            return handleAuthMe(req, nowSec, allowOrigin);
        }
        if (req.method == "POST" && effPath == "/auth/refresh") {
            return handleAuthRefresh(req, nowSec, allowOrigin);
        }
        if (req.method == "POST" && effPath == "/auth/revoke") {
            return handleAuthRevoke(req, nowSec, allowOrigin);
        }
        if (req.method == "POST" && effPath == "/media/upload") {
            return handleMediaUpload(req, nowSec, allowOrigin);
        }
        if (req.method == "GET" && effPath.rfind("/media/get/", 0) == 0) {
            return handleMediaGet(req, effPath.substr(11), nowSec, allowOrigin);
        }
        if (req.method == "POST" && effPath == "/siso") {
            return handleSisoHttpQuery(req, nowSec, allowOrigin);
        }

        return formatHttpResponse(404, "text/x-siso",
                                  siso::SisoReply(404, false).kv("err", "NOT_FOUND").str(), allowOrigin);
    }

private:
    bool isOriginAllowed(const std::string& origin) const {
        if (origin.empty()) return true;
        for (const auto& o : allowedOrigins_) {
            if (o == "*" || o == origin) return true;
        }
        return false;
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
        const std::string tenantSlug = kv.count("tenant") ? kv.at("tenant") : "sch001";
        const uint32_t idemKey = kv.count("idem")
            ? static_cast<uint32_t>(std::strtoul(kv.at("idem").c_str(), nullptr, 10))
            : wire::fnv1a32(req.body);
        const uint32_t tenantHash = wire::fnv1a32(tenantSlug);
        const uint16_t entityReg = static_cast<uint16_t>(
            reg::BANK_ENTITY_MIN + (wire::fnv1a32("payments") % (reg::BANK_ENTITY_MAX - reg::BANK_ENTITY_MIN + 1u)));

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
            const int64_t n = std::strtoll(val.c_str(), nullptr, 10);
            wire::writeU64LE(b.data(), static_cast<uint64_t>(n));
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
        if (f.valType == reg::ValType::BOOL && !f.valBytes.empty()) {
            return f.valBytes[0] ? "true" : "false";
        }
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
                                      siso::SisoReply(401, false).num("err", static_cast<int64_t>(aErr)).str(),
                                      allowOrigin);
        }
        const std::string entityName = kv.count("entity") ? kv.at("entity") : "students";
        const std::string opStr      = kv.count("op") ? kv.at("op") : "FIND";
        const uint16_t entityReg = static_cast<uint16_t>(
            reg::BANK_ENTITY_MIN + (wire::fnv1a32(entityName) % (reg::BANK_ENTITY_MAX - reg::BANK_ENTITY_MIN + 1u)));

        wire::DbRequestFrame dbReq;
        dbReq.op         = (opStr == "PUT") ? reg::DbOp::PUT :
                           (opStr == "PATCH") ? reg::DbOp::PATCH :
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
        rep.num("status", static_cast<int64_t>(res.status))
           .num("rows", static_cast<int64_t>(res.rows.size()))
           .num("affected", static_cast<int64_t>(res.affected))
           .num("flagsUsed", static_cast<int64_t>(res.flagsUsed));

        if (!res.rows.empty()) {
            const uint16_t idFid = sisoFieldId("id");
            bool hasIdCol = false;
            for (const auto& f : res.rows[0].fields) {
                if (f.fieldId == idFid) { hasIdCol = true; break; }
            }
            std::vector<uint16_t> colIds;
            std::vector<std::string> colNames, colTypes;
            if (!hasIdCol) {
                colIds.push_back(idFid);
                colNames.push_back("id");
                colTypes.push_back("n");
            }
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
                    if (!hasIdCol && i == 0u) {
                        vals[0] = std::to_string(r.rowSeq);
                        continue;
                    }
                    for (const auto& f : r.fields) {
                        if (f.fieldId == colIds[i]) { vals[i] = decodeFieldToText(f); break; }
                    }
                }
                rep.row(vals);
            }
        }
        return formatHttpResponse(res.status == reg::ErrCode::ERR_UNAUTHORIZED || res.status == reg::ErrCode::ERR_TENANT_FENCE ? 403 : 200,
                                  "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    std::string extractBearerOrKv(const HttpRequest& req, const std::unordered_map<std::string, std::string>& kv) const {
        if (req.headers.count("authorization")) {
            const auto& a = req.headers.at("authorization");
            if (a.rfind("Bearer ", 0) == 0) return a.substr(7);
        }
        return kv.count("token") ? kv.at("token") : "";
    }

    std::string handleAuthLogin(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        const auto kv = siso::parseSisoKv(req.body);
        const std::string rawTenant = kv.count("tenant") ? kv.at("tenant")
                              : (kv.count("schoolCode") ? kv.at("schoolCode") : "sch001");
        std::string tenantSlug = rawTenant;
        for (char& ch : tenantSlug) {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        }
        const std::string user = kv.count("user") ? kv.at("user")
                               : (kv.count("username") ? kv.at("username") : "");
        const std::string pass = kv.count("pass") ? kv.at("pass")
                               : (kv.count("password") ? kv.at("password") : "");
        std::string token;
        wire::AuthClaims claims{};
        const auto err = auth_.loginWithPassword("http-edge", wire::fnv1a32(tenantSlug), user, pass, nowSec, 3600u, token, claims);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(err == reg::ErrCode::ERR_RATE_LIMITED ? 429 : 401, "text/x-siso",
                                      siso::SisoReply(401, false).num("err", static_cast<int64_t>(err)).str(), allowOrigin);
        }
        const std::string roleName = (claims.roleMask & security::ROLE_MASTER) ? "master"
                                   : (claims.roleMask & security::ROLE_ADMIN) ? "admin"
                                   : (claims.roleMask & security::ROLE_ENGINEER) ? "engineer"
                                   : (claims.roleMask & security::ROLE_OPERATOR) ? "operator"
                                   : "viewer";
        siso::SisoReply rep(200, true, "dolphin-v2-auth");
        rep.kv("token", token).num("userId", static_cast<int64_t>(claims.userId))
           .num("tenantHash", static_cast<int64_t>(claims.tenantHash))
           .num("roleMask", static_cast<int64_t>(claims.roleMask))
           .kv("role", roleName)
           .kv("user.role", roleName)
           .kv("username", user)
           .kv("user.fullName", user)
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
        const std::string roleName = (claims.roleMask & security::ROLE_MASTER) ? "master"
                                   : (claims.roleMask & security::ROLE_ADMIN) ? "admin"
                                   : (claims.roleMask & security::ROLE_ENGINEER) ? "engineer"
                                   : (claims.roleMask & security::ROLE_OPERATOR) ? "operator"
                                   : "viewer";
        siso::SisoReply rep(200, true, "dolphin-v2-auth");
        rep.num("userId", static_cast<int64_t>(claims.userId))
           .num("tenantHash", static_cast<int64_t>(claims.tenantHash))
           .num("roleMask", static_cast<int64_t>(claims.roleMask))
           .kv("role", roleName);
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

    static std::string formatHttpResponse(int code, const std::string& ctype,
                                          const std::string& body, const std::string& allowOrigin, bool gzip = false) {
        const char* statusTxt = (code == 200) ? "OK" : (code == 204) ? "No Content" :
                                (code == 400) ? "Bad Request" : (code == 401) ? "Unauthorized" :
                                (code == 403) ? "Forbidden" : (code == 429) ? "Too Many Requests" : "Not Found";
        std::string hdr = "HTTP/1.1 " + std::to_string(code) + " " + statusTxt + "\r\n" +
                          "Content-Type: " + ctype + "\r\n" +
                          "Content-Length: " + std::to_string(body.size()) + "\r\n" +
                          "Connection: keep-alive\r\n";
        if (gzip) hdr += "Content-Encoding: gzip\r\n";
        if (!allowOrigin.empty()) {
            hdr += "Access-Control-Allow-Origin: " + allowOrigin + "\r\n";
            hdr += "Access-Control-Allow-Headers: Content-Type, Authorization, X-Dolphin-Sig\r\n";
        }
        return hdr + "\r\n" + body;
    }

    struct StaticAsset {
        std::string ctype;
        std::string bytes;
    };

    core::SharedRegisterPlane& plane_;
    security::AuthRbacGate& auth_;
    fabric::DualBusFabric& fabric_;
    disk::MediaVdiskStore& media_;
    std::string webhookSecret_;
    std::vector<std::string> allowedOrigins_;
    dls1::Dls1Mount dls1_;
    std::string mountedUiHtml_;
    std::string cssBundle_;
    std::unordered_map<std::string, StaticAsset> staticAssets_;
    std::unordered_map<uint16_t, std::string> fieldNames_;
    bool devMode_ = false;
};

} // namespace dolphin::edge
