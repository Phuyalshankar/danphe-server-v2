#pragma once
/**
 * edge_disk_ops.hpp — Admin/Master HTTP Edge Handlers for Backup & Restore (0x0300-0x030F)
 *
 * Isolates backup/restore routes (`POST /edge/backup`, `POST /edge/restore`) out of
 * edge_gateway.hpp so each file stays modular (<= 350 lines). Strictly enforces ROLE_ADMIN/MASTER.
 */

#include "auth_rbac_gate.hpp"
#include "disk_snapshot.hpp"
#include "edge_http_codec.hpp"
#include "siso_wire.hpp"

#include <string>

namespace dolphin::edge {

class EdgeDiskOps {
public:
    EdgeDiskOps(core::SharedRegisterPlane& plane, security::AuthRbacGate& auth,
                db::PooledDbEngine* dbPool, std::string backupDir = "build/backups")
        : plane_(plane), auth_(auth), dbPool_(dbPool), backupDir_(std::move(backupDir)) {}

    void setBackupDir(std::string dir) {
        if (!dir.empty()) backupDir_ = std::move(dir);
    }

    std::string handleBackup(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        wire::AuthClaims claims{};
        if (!authorizeAdmin(req, nowSec, claims)) {
            return formatHttpResponse(403, "text/x-siso",
                                      siso::SisoReply(403, false).num("err", static_cast<int64_t>(reg::ErrCode::ERR_UNAUTHORIZED)).str(),
                                      allowOrigin);
        }
        const auto kv = siso::parseSisoKv(req.body);
        const std::string name = disk::sanitizeSnapshotName(kv.count("name") ? kv.at("name") : "auto_snapshot");
        disk::ensureDirectory(backupDir_);
        const std::string path = backupDir_ + "/" + name + ".dsnap";
        disk::SnapshotMeta meta{};
        const auto err = disk::createSnapshotBundle(path, plane_, dbPool_, meta);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(500, "text/x-siso",
                                      siso::SisoReply(500, false).num("err", static_cast<int64_t>(err)).str(),
                                      allowOrigin);
        }
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::DISK_WAL, 0, 2, static_cast<int64_t>(meta.crc32), false);
        siso::SisoReply rep(200, true, "dolphin-v2-backup");
        rep.kv("name", name)
           .num("regs", static_cast<int64_t>(meta.regCount))
           .num("records", static_cast<int64_t>(meta.dbCount))
           .num("bytes", static_cast<int64_t>(meta.bytes))
           .num("crc32", static_cast<int64_t>(meta.crc32));
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

    std::string handleRestore(const HttpRequest& req, uint32_t nowSec, const std::string& allowOrigin) {
        wire::AuthClaims claims{};
        if (!authorizeAdmin(req, nowSec, claims)) {
            return formatHttpResponse(403, "text/x-siso",
                                      siso::SisoReply(403, false).num("err", static_cast<int64_t>(reg::ErrCode::ERR_UNAUTHORIZED)).str(),
                                      allowOrigin);
        }
        const auto kv = siso::parseSisoKv(req.body);
        const std::string name = disk::sanitizeSnapshotName(kv.count("name") ? kv.at("name") : "auto_snapshot");
        const std::string path = backupDir_ + "/" + name + ".dsnap";
        disk::SnapshotMeta meta{};
        const auto err = disk::restoreSnapshotBundle(path, plane_, dbPool_, meta);
        if (err != reg::ErrCode::OK) {
            return formatHttpResponse(400, "text/x-siso",
                                      siso::SisoReply(400, false).num("err", static_cast<int64_t>(err)).str(),
                                      allowOrigin);
        }
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::DISK_WAL, 0, 2, static_cast<int64_t>(meta.crc32), false);
        siso::SisoReply rep(200, true, "dolphin-v2-restore");
        rep.kv("name", name)
           .flag("restored", true)
           .num("regs", static_cast<int64_t>(meta.regCount))
           .num("records", static_cast<int64_t>(meta.dbCount))
           .num("crc32", static_cast<int64_t>(meta.crc32));
        return formatHttpResponse(200, "text/x-siso; charset=utf-8", rep.str(), allowOrigin);
    }

private:
    bool authorizeAdmin(const HttpRequest& req, uint32_t nowSec, wire::AuthClaims& claims) const {
        const auto kv = siso::parseSisoKv(req.body);
        const std::string tok = extractBearerOrKv(req, kv);
        if (auth_.authenticateToken(tok, nowSec, claims) != reg::ErrCode::OK) return false;
        const uint64_t allowed = security::ROLE_ADMIN | security::ROLE_MASTER;
        return (claims.roleMask & allowed) != 0ULL;
    }

    core::SharedRegisterPlane& plane_;
    security::AuthRbacGate& auth_;
    db::PooledDbEngine* dbPool_;
    std::string backupDir_;
};

} // namespace dolphin::edge
