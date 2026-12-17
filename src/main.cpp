/**
 * main.cpp — Dolphin-Server v2 Production Dual-Bus Binary Entrypoint
 *
 * Flags:
 *   --tcp <port>       TCP SISO Binary Bus port (default 9092)
 *   --http <port>      Edge HTTP/SISO Gateway port (default 8095)
 *   --workers <n>      Pooled DB workers (default 4, min 2)
 *   --wal <path>       Crash-safe WAL path (default build/dolphin_v2.wal)
 *   --secret <str>     HMAC-SHA256 signing secret (required unless --dev)
 *   --webhook <str>    Edge payment webhook HMAC secret (optional, defaults to secret)
 *   --dev              Allows development fallback secret on localhost
 */

#include "db_mysql_wire.hpp"
#include "dpk2_loader.hpp"
#include "dual_bus_daemon.hpp"
#include "slot_manifest_loader.hpp"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static std::atomic<bool> g_stopRequested{false};
static void onSignal(int) { g_stopRequested.store(true); }

int main(int argc, char* argv[]) {
    uint16_t tcpPort   = 9092u;
    uint16_t httpPort  = 8095u;
    uint32_t workers   = 0u;
    std::string host   = "127.0.0.1";
    std::string wal    = "build/dolphin_v2.wal";
    std::string dpk2Path;
    std::string dls1Path;
    std::string uiHtmlPath;
    std::vector<std::string> cssPaths;
    std::vector<std::string> assetSpecs;
    std::string mediaDir;
    std::string backupDir = "build/backups";
    std::string mysqlSpec;
    std::string slotManifestPath;
    std::string webhookEntity = "payments";
    std::vector<std::string> seedUsers;
    std::vector<std::string> seedRoleCaps;
    std::vector<std::string> privEntities;
    std::string secret;
    std::string webhookSecret;
    bool devMode       = false;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto nextVal = [&](const char* def) -> std::string {
            return (i + 1 < argc) ? std::string(argv[++i]) : std::string(def);
        };
        if (a == "--tcp")          tcpPort = static_cast<uint16_t>(std::strtoul(nextVal("9092").c_str(), nullptr, 10));
        else if (a == "--http")    httpPort = static_cast<uint16_t>(std::strtoul(nextVal("8095").c_str(), nullptr, 10));
        else if (a == "--workers") workers = static_cast<uint32_t>(std::strtoul(nextVal("4").c_str(), nullptr, 10));
        else if (a == "--host")    host = nextVal("127.0.0.1");
        else if (a == "--wal")     wal = nextVal("build/dolphin_v2.wal");
        else if (a == "--dpk2")    dpk2Path = nextVal("");
        else if (a == "--dls1")    dls1Path = nextVal("");
        else if (a == "--ui-html") uiHtmlPath = nextVal("");
        else if (a == "--css")     cssPaths.push_back(nextVal(""));
        else if (a == "--asset")   assetSpecs.push_back(nextVal(""));
        else if (a == "--media-dir") mediaDir = nextVal("");
        else if (a == "--backup-dir") backupDir = nextVal("build/backups");
        else if (a == "--mysql") mysqlSpec = nextVal("");
        else if (a == "--slot-manifest") slotManifestPath = nextVal("");
        else if (a == "--webhook-entity") webhookEntity = nextVal("payments");
        else if (a == "--seed-user") seedUsers.push_back(nextVal(""));
        else if (a == "--seed-role-caps") seedRoleCaps.push_back(nextVal(""));
        else if (a == "--priv-entity") privEntities.push_back(nextVal(""));
        else if (a == "--secret")  secret = nextVal("");
        else if (a == "--webhook") webhookSecret = nextVal("");
        else if (a == "--dev")     devMode = true;
    }

    if (secret.empty()) {
        if (!devMode) {
            std::fprintf(stderr, "[FATAL] --secret is required in production (or pass --dev for local testing).\n");
            return 2;
        }
        secret = "dev-local-dolphin-v2-secret-only";
    }
    if (webhookSecret.empty()) webhookSecret = secret;

    dolphin::pkg::LoadedBlueprint loadedBp;
    bool hasBlueprint = false;
    if (!dpk2Path.empty()) {
        const auto bpErr = dolphin::pkg::loadDpk2File(dpk2Path, loadedBp);
        if (bpErr != dolphin::reg::ErrCode::OK) {
            std::fprintf(stderr, "[FATAL] Invalid --dpk2 package '%s' (err=0x%04X)\n",
                         dpk2Path.c_str(), static_cast<unsigned>(bpErr));
            return 5;
        }
        hasBlueprint = true;
    }

    // Selective capability sizing: zero wasted worker threads when app only needs lightweight KV
    if (workers == 0u) {
        if (hasBlueprint && (loadedBp.capMask & ~static_cast<uint32_t>(dolphin::reg::CapMask::CAP_TITAN_KV)) == 0u) {
            workers = 1u;
        } else {
            workers = 4u;
        }
    }

    dolphin::net::NetRuntimeGuard netGuard;
    if (!netGuard.ok) {
        std::fprintf(stderr, "[FATAL] Network runtime init failed.\n");
        return 3;
    }

    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    dolphin::core::SharedRegisterPlane plane(wal);
    dolphin::core::SlotRegistry slotRegistry;
    dolphin::security::AuthRbacGate auth(plane, secret, 60u, 300u);
    if (hasBlueprint) dolphin::pkg::applyBlueprintToServer(loadedBp, plane, auth, &slotRegistry);
    uint64_t nextSeedUid = 100u;
    for (const auto& spec : seedUsers) {
        // Format: tenant:username:password:roleName[:maskName]
        const size_t p1 = spec.find(':');
        const size_t p2 = (p1 == std::string::npos) ? std::string::npos : spec.find(':', p1 + 1);
        const size_t p3 = (p2 == std::string::npos) ? std::string::npos : spec.find(':', p2 + 1);
        if (p1 != std::string::npos && p2 != std::string::npos && p3 != std::string::npos) {
            const size_t p4 = spec.find(':', p3 + 1);
            const std::string tSlug = spec.substr(0, p1);
            const std::string uname = spec.substr(p1 + 1, p2 - p1 - 1);
            const std::string pass  = spec.substr(p2 + 1, p3 - p2 - 1);
            const std::string rName = (p4 == std::string::npos) ? spec.substr(p3 + 1) : spec.substr(p3 + 1, p4 - p3 - 1);
            const std::string mName = (p4 == std::string::npos) ? rName : spec.substr(p4 + 1);
            const uint64_t rMask = (mName == "master") ? dolphin::security::ROLE_MASTER :
                                   (mName == "admin") ? dolphin::security::ROLE_ADMIN :
                                   (mName == "engineer") ? dolphin::security::ROLE_ENGINEER :
                                   (mName == "operator") ? dolphin::security::ROLE_OPERATOR :
                                   dolphin::security::ROLE_VIEWER;
            auth.registerCredential(dolphin::wire::fnv1a32(tSlug), uname, pass, ++nextSeedUid, rMask, 0xFFULL, rName);
        }
    }
    for (const auto& rc : seedRoleCaps) {
        const size_t eq = rc.find('=');
        if (eq != std::string::npos) auth.registerRoleCapabilities(rc.substr(0, eq), rc.substr(eq + 1));
    }

    dolphin::db::PooledDbEngine dbPool(workers, wal.empty() ? "" : (wal + ".db"));
    dolphin::db::MysqlWireClient mysqlWire;
    if (!mysqlSpec.empty()) {
        std::string mErr;
        const auto mCfg = dolphin::db::parseMysqlSpec(mysqlSpec);
        if (!mysqlWire.connect(mCfg, mErr)) {
            std::fprintf(stderr, "[WARN] --mysql %s: %s\n", mysqlSpec.c_str(), mErr.c_str());
        } else {
            plane.writeScalar(dolphin::reg::DOMAIN_SYSTEM, dolphin::reg::DB_STATUS, 0, 1, 1, false);
            std::printf("[MYSQL] Native Wire connected to %s:%u/%s\n", mCfg.host.c_str(), mCfg.port, mCfg.database.c_str());
        }
    }
    dolphin::fabric::DualBusFabric fabric(plane, auth, dbPool);
    dolphin::disk::MediaVdiskStore media(plane, mediaDir);
    dolphin::sched::CronLeaseEngine cron(plane);
    dolphin::edge::EdgeGateway edge(plane, auth, fabric, media, webhookSecret, {"*"}, &slotRegistry, &dbPool, backupDir);
    edge.setDevMode(devMode);
    edge.setWebhookEntity(webhookEntity);
    for (const auto& ename : privEntities) {
        const uint16_t eReg = dolphin::core::SlotRegistry::deterministicEntityReg(ename);
        const dolphin::security::EntityRbacPolicy staffOnly{
            dolphin::security::ROLE_OPERATOR | dolphin::security::ROLE_ADMIN | dolphin::security::ROLE_MASTER,
            dolphin::security::ROLE_OPERATOR | dolphin::security::ROLE_ADMIN | dolphin::security::ROLE_MASTER,
            0ULL
        };
        auth.registerPolicy(eReg, staffOnly);
    }
    if (!slotManifestPath.empty()) {
        std::string mErr;
        if (!dolphin::core::loadSlotManifestFile(slotManifestPath, slotRegistry, auth, mErr)) {
            std::fprintf(stderr, "[FATAL] Slot manifest error '%s': %s\n", slotManifestPath.c_str(), mErr.c_str());
            return 8;
        }
    }
    if (!dls1Path.empty()) {
        dolphin::dls1::Dls1Mount dlsProg;
        const auto dErr = dolphin::dls1::loadDls1File(dls1Path, dlsProg, plane);
        if (dErr != dolphin::reg::ErrCode::OK) {
            std::fprintf(stderr, "[FATAL] Invalid --dls1 bundle '%s' (err=0x%04X)\n",
                         dls1Path.c_str(), static_cast<unsigned>(dErr));
            return 6;
        }
        edge.mountDls1Program(std::move(dlsProg));
    }
    if (!uiHtmlPath.empty()) {
        std::ifstream hs(uiHtmlPath, std::ios::binary | std::ios::ate);
        if (!hs) {
            std::fprintf(stderr, "[FATAL] Cannot open --ui-html '%s'\n", uiHtmlPath.c_str());
            return 7;
        }
        const auto hsz = hs.tellg();
        hs.seekg(0, std::ios::beg);
        std::string htmlStr(static_cast<size_t>(hsz), '\0');
        hs.read(&htmlStr[0], hsz);
        edge.mountUiHtml(std::move(htmlStr));
    }
    for (const auto& cp : cssPaths) {
        std::ifstream cs(cp, std::ios::binary | std::ios::ate);
        if (cs) {
            const auto csz = cs.tellg();
            cs.seekg(0, std::ios::beg);
            std::string str(static_cast<size_t>(csz), '\0');
            cs.read(&str[0], csz);
            edge.appendCssText(str);
        }
    }
    for (const auto& as : assetSpecs) {
        const size_t eq = as.find('=');
        if (eq == std::string::npos) continue;
        const std::string urlPath = as.substr(0, eq);
        const std::string filePath = as.substr(eq + 1);
        std::ifstream fsAsset(filePath, std::ios::binary | std::ios::ate);
        if (fsAsset) {
            const auto asz = fsAsset.tellg();
            fsAsset.seekg(0, std::ios::beg);
            std::string abuf(static_cast<size_t>(asz), '\0');
            fsAsset.read(&abuf[0], asz);
            auto endsWith = [&](const char* suf) -> bool {
                const size_t sl = std::strlen(suf);
                return filePath.size() >= sl && filePath.compare(filePath.size() - sl, sl, suf) == 0;
            };
            const std::string ct = endsWith(".jpg") ? "image/jpeg" :
                                   endsWith(".png") ? "image/png" :
                                   endsWith(".svg") ? "image/svg+xml" :
                                   endsWith(".js")  ? "application/javascript; charset=utf-8" :
                                   endsWith(".css") ? "text/css; charset=utf-8" : "application/octet-stream";
            edge.mountStaticAsset(urlPath, ct, std::move(abuf));
        }
    }
    dolphin::daemon::DualBusDaemon server(plane, auth, fabric, edge, media, cron, secret);

    if (!server.start(host, tcpPort, httpPort)) {
        std::fprintf(stderr, "[FATAL] Failed to bind TCP:%u or HTTP:%u\n", tcpPort, httpPort);
        return 4;
    }

    std::printf("[READY] dolphin_server_v2 listening TCP:%s:%u HTTP:%s:%u (workers=%u, app=%s, capMask=0x%X)\n",
                host.c_str(), tcpPort, host.c_str(), httpPort, dbPool.poolWorkers(),
                hasBlueprint ? loadedBp.appName.c_str() : "standalone",
                hasBlueprint ? loadedBp.capMask : 0u);
    std::fflush(stdout);

    while (!g_stopRequested.load()) {
        server.pollOnce(15);
    }

    server.stop();
    dbPool.stop();
    return 0;
}
