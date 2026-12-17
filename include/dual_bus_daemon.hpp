#pragma once
/**
 * dual_bus_daemon.hpp — Non-Blocking TCP (:9092) + HTTP Edge (:8095) Dual-Bus Daemon
 *
 * Speaks normative binary frames on TCP (BUS_TCP_SISO = 0x0101):
 *   - 'S','X' SISO-RPC (AUTH_CTRL, DB_CTRL, ACTION_CTRL, RX_SUB_CTRL, BUS_FAILOVER_CTRL)
 *   - 'S','I' 6-byte ESP8266/MCU micro frame
 *   - 32-byte TitanOpcode64 (64-bit hierarchical register bus)
 * And delegates HTTP Edge requests on HTTP port (EDGE_HTTP = 0x0401) to EdgeGateway.
 */

#include "cron_lease_engine.hpp"
#include "dual_bus_fabric.hpp"
#include "edge_gateway.hpp"
#include "media_vdisk_store.hpp"
#include "net_socket.hpp"
#include "realtime_tx_hub.hpp"
#include "server_reg_symbols.hpp"

#include <atomic>
#include <cstdint>
#include <ctime>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::daemon {

struct ClientConn {
    net::SocketHandle sock   = net::INVALID_SOCK;
    bool              isHttp = false;
    bool              authed = false;
    wire::AuthClaims  claims{};
    std::string       inBuf;
    std::string       outBuf;
};

class DualBusDaemon {
public:
    DualBusDaemon(core::SharedRegisterPlane& plane, security::AuthRbacGate& auth,
                  fabric::DualBusFabric& fabric, edge::EdgeGateway& edge,
                  disk::MediaVdiskStore& media, sched::CronLeaseEngine& cron,
                  std::string hmacSecret)
        : plane_(plane), auth_(auth), fabric_(fabric), edge_(edge),
          media_(media), cron_(cron), secret_(std::move(hmacSecret)) {
        plane_.setRxObserver([this](uint32_t th, const core::RxDeltaEntry& d) {
            hub_.queueStreamDelta(th, d);
        });
    }

    ~DualBusDaemon() { stop(); }

    bool start(const std::string& host, uint16_t tcpPort, uint16_t httpPort) {
        tcpListener_  = net::createListener(host, tcpPort);
        httpListener_ = net::createListener(host, httpPort);
        if (tcpListener_ == net::INVALID_SOCK || httpListener_ == net::INVALID_SOCK) {
            stop();
            return false;
        }
        running_.store(true);
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::SYS_SERVER_CORE, 0, 0, 1, false);
        return true;
    }

    void stop() {
        running_.store(false);
        for (auto& kv : conns_) net::closeSocket(kv.first);
        conns_.clear();
        net::closeSocket(tcpListener_);
        net::closeSocket(httpListener_);
        tcpListener_  = net::INVALID_SOCK;
        httpListener_ = net::INVALID_SOCK;
    }

    void pollOnce(int timeoutMs = 10) {
        std::vector<net::PollFd> fds;
        fds.reserve(2 + conns_.size());
        if (tcpListener_ != net::INVALID_SOCK)  fds.push_back(net::PollFd{tcpListener_, POLLIN, 0});
        if (httpListener_ != net::INVALID_SOCK) fds.push_back(net::PollFd{httpListener_, POLLIN, 0});
        for (const auto& kv : conns_) {
            short ev = POLLIN;
            if (!kv.second.outBuf.empty()) ev |= POLLOUT;
            fds.push_back(net::PollFd{kv.first, ev, 0});
        }
        if (fds.empty()) return;
        const int rc = net::pollSockets(fds.data(), static_cast<unsigned long>(fds.size()), timeoutMs);
        if (rc > 0) {
            for (const auto& pfd : fds) {
                if (pfd.fd == tcpListener_ && (pfd.revents & POLLIN)) {
                    acceptAll(tcpListener_, false);
                } else if (pfd.fd == httpListener_ && (pfd.revents & POLLIN)) {
                    acceptAll(httpListener_, true);
                } else if (pfd.fd != tcpListener_ && pfd.fd != httpListener_) {
                    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                        closeConn(pfd.fd);
                        continue;
                    }
                    if (pfd.revents & POLLIN) readConn(pfd.fd);
                    if (conns_.count(pfd.fd) && (pfd.revents & POLLOUT)) flushConn(pfd.fd);
                }
            }
        }
        dispatchRealtimePushes();
        cron_.pollTick();
    }

    bool isRunning() const noexcept { return running_.load(); }

private:
    void acceptAll(net::SocketHandle listener, bool isHttp) {
        for (;;) {
            net::SocketHandle c = net::acceptNonBlocking(listener);
            if (c == net::INVALID_SOCK) break;
            ClientConn conn;
            conn.sock   = c;
            conn.isHttp = isHttp;
            conns_[c] = std::move(conn);
        }
    }

    void closeConn(net::SocketHandle s) {
        hub_.removeSocket(s);
        net::closeSocket(s);
        conns_.erase(s);
    }

    void dispatchRealtimePushes() {
        const auto frames = hub_.drainOutbound(150u);
        for (const auto& f : frames) {
            auto it = conns_.find(f.sock);
            if (it == conns_.end()) continue;
            it->second.outBuf.append(f.bytes);
            flushConn(f.sock);
        }
    }

    void readConn(net::SocketHandle s) {
        auto it = conns_.find(s);
        if (it == conns_.end()) return;
        char buf[8192];
        bool shouldClose = false;
        for (;;) {
            const int n = ::recv(s, buf, sizeof(buf), 0);
            if (n > 0) {
                it->second.inBuf.append(buf, static_cast<size_t>(n));
                if (it->second.inBuf.size() > 8u * 1024u * 1024u) {
                    shouldClose = true;
                    break;
                }
            } else if (n == 0) {
                shouldClose = true;
                break;
            } else {
                if (!net::wouldBlock(net::lastError())) shouldClose = true;
                break;
            }
        }
        if (shouldClose) {
            closeConn(s);
            return;
        }
        if (it->second.isHttp) processHttpConn(it->second);
        else processTcpConn(it->second);
        flushConn(s);
    }

    void flushConn(net::SocketHandle s) {
        auto it = conns_.find(s);
        if (it == conns_.end() || it->second.outBuf.empty()) return;
        while (!it->second.outBuf.empty()) {
            const int sent = ::send(s, it->second.outBuf.data(), static_cast<int>(it->second.outBuf.size()), 0);
            if (sent > 0) {
                it->second.outBuf.erase(0, static_cast<size_t>(sent));
            } else {
                if (!net::wouldBlock(net::lastError())) closeConn(s);
                break;
            }
        }
    }

    void processHttpConn(ClientConn& c) {
        const uint32_t nowSec = static_cast<uint32_t>(std::time(nullptr));
        for (;;) {
            edge::HttpRequest req;
            size_t consumed = 0;
            const auto st = edge::tryParseHttpRequestEx(c.inBuf, req, consumed);
            if (st == edge::HttpParseStatus::INCOMPLETE) break;
            if (st == edge::HttpParseStatus::TOO_LARGE) {
                c.inBuf.clear();
                c.outBuf += edge::formatHttpResponse(413, "text/x-siso", siso::SisoReply(413, false).kv("err", "PAYLOAD_TOO_LARGE").str(), "*");
                break;
            }
            if (st == edge::HttpParseStatus::BAD_REQUEST) {
                c.inBuf.clear();
                c.outBuf += edge::formatHttpResponse(400, "text/x-siso", siso::SisoReply(400, false).kv("err", "BAD_REQUEST").str(), "*");
                break;
            }
            c.inBuf.erase(0, consumed);
            const bool isRxStream = (req.path == "/rx/stream") ||
                (req.path.rfind("/t/", 0) == 0 && req.path.size() > 10 && req.path.compare(req.path.size() - 10, 10, "/rx/stream") == 0);
            if (req.method == "GET" && isRxStream) {
                std::string token = edge::getQueryParam(req.query, "token");
                if (token.empty() && req.headers.count("authorization")) {
                    const auto& a = req.headers.at("authorization");
                    if (a.rfind("Bearer ", 0) == 0) token = a.substr(7);
                }
                wire::AuthClaims cl{};
                if (auth_.authenticateToken(token, nowSec, cl) != reg::ErrCode::OK) {
                    c.outBuf += "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
                    continue;
                }
                const std::string ent = edge::getQueryParam(req.query, "entity");
                const uint16_t eReg = ent.empty() ? 0u : static_cast<uint16_t>(
                    reg::BANK_ENTITY_MIN + (wire::fnv1a32(ent) % (reg::BANK_ENTITY_MAX - reg::BANK_ENTITY_MIN + 1u)));
                c.authed = true;
                c.claims = cl;
                hub_.addSubscriber(c.sock, cl.tenantHash, eReg, true);
                c.outBuf += "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n:ok\n\n";
                continue;
            }
            c.outBuf += edge_.handleHttp(req, nowSec);
        }
    }

    void processTcpConn(ClientConn& c) {
        const uint32_t nowSec = static_cast<uint32_t>(std::time(nullptr));
        while (c.inBuf.size() >= 2u) {
            const uint8_t b0 = static_cast<uint8_t>(c.inBuf[0]);
            const uint8_t b1 = static_cast<uint8_t>(c.inBuf[1]);

            if (b0 == 'S' && b1 == 'I') {
                if (c.inBuf.size() < reg::MICRO_SI_BYTES) break;
                const uint8_t bus   = static_cast<uint8_t>(c.inBuf[2]);
                const uint8_t regLo = static_cast<uint8_t>(c.inBuf[3]);
                const uint16_t val  = wire::readU16LE(reinterpret_cast<const uint8_t*>(c.inBuf.data() + 4));
                plane_.writeScalar(reg::DOMAIN_SYSTEM, static_cast<uint16_t>((bus << 8) | regLo), 0, 0, val, false);
                c.outBuf.append(c.inBuf.data(), reg::MICRO_SI_BYTES);
                c.inBuf.erase(0, reg::MICRO_SI_BYTES);
                continue;
            }

            if (b0 == 'S' && b1 == 'X') {
                if (c.inBuf.size() < reg::SISO_RPC_HDR_BYTES) break;
                wire::SisoRpcHeader hdr;
                const auto herr = wire::decodeSisoRpcHeader(reinterpret_cast<const uint8_t*>(c.inBuf.data()), c.inBuf.size(), hdr);
                if (herr == reg::ErrCode::ERR_FRAME_TRUNCATED) break;
                if (herr != reg::ErrCode::OK) {
                    const auto errRep = wire::encodeSisoRpc(wire::SisoRpcHeader{0u, reg::SYS_ERR_CODE, 0u, static_cast<uint16_t>(herr), 0u}, nullptr, 0u);
                    c.outBuf.append(reinterpret_cast<const char*>(errRep.data()), errRep.size());
                    c.inBuf.clear();
                    break;
                }
                const uint8_t* bodyPtr = reinterpret_cast<const uint8_t*>(c.inBuf.data() + reg::SISO_RPC_HDR_BYTES);
                handleSisoRpcFrame(c, hdr, bodyPtr, nowSec);
                c.inBuf.erase(0, static_cast<size_t>(reg::SISO_RPC_HDR_BYTES) + hdr.bodyLen);
                continue;
            }

            // Fallback: 32-byte TitanOpcode64 frame
            if (c.inBuf.size() < reg::TITAN64_BYTES) break;
            wire::TitanOpcode64Frame f64;
            const auto err64 = wire::decodeTitanOpcode64(reinterpret_cast<const uint8_t*>(c.inBuf.data()), c.inBuf.size(), f64);
            if (err64 == reg::ErrCode::OK) {
                plane_.writeScalar(f64.domain, f64.parent, f64.subGroup, f64.slot, f64.valScalar, true);
                f64.op = 7u; // OP_ACK
            } else {
                f64.flags = static_cast<uint16_t>(err64);
            }
            const auto ack = wire::encodeTitanOpcode64(f64);
            c.outBuf.append(reinterpret_cast<const char*>(ack.data()), ack.size());
            c.inBuf.erase(0, reg::TITAN64_BYTES);
        }
    }

    void handleSisoRpcFrame(ClientConn& c, const wire::SisoRpcHeader& hdr, const uint8_t* body, uint32_t nowSec) {
        if (hdr.reg == reg::AUTH_CTRL) {
            const std::string token(reinterpret_cast<const char*>(body), hdr.bodyLen);
            wire::AuthClaims claims{};
            const auto err = auth_.authenticateToken(token, nowSec, claims);
            if (err == reg::ErrCode::OK) {
                c.authed = true;
                c.claims = claims;
            }
            const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, reg::AUTH_CLAIMS, 0u, static_cast<uint16_t>(err), 0u}, nullptr, 0u);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::BUS_FAILOVER_CTRL && c.authed && (c.claims.roleMask & security::ROLE_ADMIN) != 0ULL) {
            const uint8_t cmd = (hdr.bodyLen > 0u) ? body[0] : 0u;
            uint32_t metric = 0u;
            if (cmd == 1u) fabric_.tripDataBus();
            else if (cmd == 2u) metric = fabric_.recoverDataBus();
            else if (cmd == 3u) fabric_.tripControlBus();
            else if (cmd == 4u) fabric_.recoverControlBus();
            const auto dr = wire::encodeDbResponseHeader(wire::DbResponseHeader{
                reg::ErrCode::OK, metric, static_cast<uint32_t>(fabric_.dataBusState()),
                static_cast<uint32_t>(fabric_.controlBusState()), static_cast<uint32_t>(fabric_.spooledWalDepth())});
            const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, reg::BUS_FAILOVER_CTRL, 0u, 0u, reg::DB_RES_HDR_BYTES}, dr.data(), reg::DB_RES_HDR_BYTES);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (!c.authed) {
            const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, hdr.reg, 0u, static_cast<uint16_t>(reg::ErrCode::ERR_UNAUTHORIZED), 0u}, nullptr, 0u);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::DB_CTRL) {
            wire::DbRequestFrame dbReq;
            const auto dErr = wire::decodeDbRequest(body, hdr.bodyLen, dbReq);
            if (dErr != reg::ErrCode::OK) {
                const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, reg::DB_STATUS, 0u, static_cast<uint16_t>(dErr), 0u}, nullptr, 0u);
                c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
                return;
            }
            const auto res = fabric_.executeDb(c.claims, dbReq);
            const auto dr = wire::encodeDbResponseHeader(wire::DbResponseHeader{
                res.status, res.flagsUsed, static_cast<uint32_t>(res.rows.size()), res.affected, res.latencyUs});
            std::vector<uint8_t> payload(dr.begin(), dr.end());
            for (const auto& row : res.rows) {
                uint8_t fcBuf[2];
                wire::writeU16LE(fcBuf, static_cast<uint16_t>(row.fields.size()));
                payload.insert(payload.end(), fcBuf, fcBuf + 2);
                for (const auto& f : row.fields) {
                    uint8_t fh[6];
                    wire::writeU16LE(fh + 0, f.fieldId);
                    fh[2] = f.subGroup;
                    fh[3] = static_cast<uint8_t>(f.valType);
                    wire::writeU16LE(fh + 4, static_cast<uint16_t>(f.valBytes.size()));
                    payload.insert(payload.end(), fh, fh + 6);
                    payload.insert(payload.end(), f.valBytes.begin(), f.valBytes.end());
                }
            }
            const auto rep = wire::encodeSisoRpc(
                wire::SisoRpcHeader{hdr.reqId, reg::DB_RESULT, res.flagsUsed, static_cast<uint16_t>(res.status), static_cast<uint32_t>(payload.size())},
                payload.data(), static_cast<uint32_t>(payload.size()));
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::ACTION_CTRL) {
            wire::ActionFrame act;
            const auto aErr = wire::decodeActionFrame(body, hdr.bodyLen, act);
            if (aErr != reg::ErrCode::OK) {
                const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, reg::ACTION_ACK, 0u, static_cast<uint16_t>(aErr), 0u}, nullptr, 0u);
                c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
                return;
            }
            const auto out = fabric_.executeAction(c.claims, act);
            const auto dr = wire::encodeDbResponseHeader(wire::DbResponseHeader{
                out.status, out.newSeq, out.fromIdemCache ? 1u : 0u, out.affectedId, static_cast<uint32_t>(out.routedVia)});
            const auto rep = wire::encodeSisoRpc(
                wire::SisoRpcHeader{hdr.reqId, reg::ACTION_ACK, out.busFlags, static_cast<uint16_t>(out.status), reg::DB_RES_HDR_BYTES},
                dr.data(), reg::DB_RES_HDR_BYTES);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::ACTION_ACK) {
            hub_.ackTxCmd(c.claims.tenantHash, hdr.reqId);
            const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, reg::ACTION_ACK, 0u, 0u, 0u}, nullptr, 0u);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::TX_CMD_CTRL) {
            if ((c.claims.roleMask & security::ROLE_ADMIN) == 0ULL) {
                const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, reg::TX_CMD_CTRL, 0u, static_cast<uint16_t>(reg::ErrCode::ERR_UNAUTHORIZED), 0u}, nullptr, 0u);
                c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
                return;
            }
            const uint16_t targetEntity = (hdr.bodyLen >= 2u) ? wire::readU16LE(body) : 0u;
            std::vector<uint8_t> cmdPayload(body, body + hdr.bodyLen);
            const uint32_t cmdId = hub_.enqueueTxCmd(c.claims.tenantHash, targetEntity, cmdPayload);
            const auto dr = wire::encodeDbResponseHeader(wire::DbResponseHeader{
                reg::ErrCode::OK, static_cast<uint32_t>(hub_.pendingCmdCount()), 0u, cmdId, 0u});
            const auto rep = wire::encodeSisoRpc(
                wire::SisoRpcHeader{hdr.reqId, reg::TX_CMD_CTRL, static_cast<uint8_t>(reg::SisoRpcFlags::TX_CMD_ACK), 0u, reg::DB_RES_HDR_BYTES},
                dr.data(), reg::DB_RES_HDR_BYTES);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::RX_SUB_CTRL && hdr.bodyLen >= 10u) {
            const uint32_t tHash    = wire::readU32LE(body + 0);
            const uint16_t eReg     = wire::readU16LE(body + 4);
            const uint32_t lastSeq  = wire::readU32LE(body + 6);
            if (tHash != c.claims.tenantHash && (c.claims.roleMask & security::ROLE_MASTER) == 0ULL) {
                const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, reg::RX_SUB_CTRL, 0u, static_cast<uint16_t>(reg::ErrCode::ERR_TENANT_FENCE), 0u}, nullptr, 0u);
                c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
                return;
            }
            hub_.addSubscriber(c.sock, tHash, eReg, false);
            std::vector<core::RxDeltaEntry> deltas;
            const auto rxErr = plane_.collectRxSince(tHash, eReg, lastSeq, deltas);
            const uint32_t maxSeq = deltas.empty() ? lastSeq : deltas.back().seq;
            const auto dr = wire::encodeDbResponseHeader(wire::DbResponseHeader{
                rxErr, maxSeq, static_cast<uint32_t>(deltas.size()), 0u, 0u});
            const auto rep = wire::encodeSisoRpc(
                wire::SisoRpcHeader{hdr.reqId, reg::RX_REPLAY_RING, 0u, static_cast<uint16_t>(rxErr), reg::DB_RES_HDR_BYTES},
                dr.data(), reg::DB_RES_HDR_BYTES);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::DISK_MEDIA && hdr.bodyLen >= 2u) {
            const uint8_t op = body[0]; // 1 = PUT, 2 = GET(shaHex)
            if (op == 1u) {
                const auto put = media_.putBlob(c.claims.tenantHash, body + 1, hdr.bodyLen - 1u);
                const auto rep = wire::encodeSisoRpc(
                    wire::SisoRpcHeader{hdr.reqId, reg::DISK_MEDIA, 0u, static_cast<uint16_t>(put.status),
                                        static_cast<uint32_t>(put.sha256Hex.size())},
                    reinterpret_cast<const uint8_t*>(put.sha256Hex.data()),
                    static_cast<uint32_t>(put.sha256Hex.size()));
                c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
                return;
            }
            const std::string shaHex(reinterpret_cast<const char*>(body + 1), hdr.bodyLen - 1u);
            const auto got = media_.getBlob(c.claims.tenantHash, shaHex);
            const auto rep = wire::encodeSisoRpc(
                wire::SisoRpcHeader{hdr.reqId, reg::DISK_MEDIA, 0u, static_cast<uint16_t>(got.status),
                                    static_cast<uint32_t>(got.bytes.size())},
                got.bytes.data(), static_cast<uint32_t>(got.bytes.size()));
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        if (hdr.reg == reg::TIME_LEASE_LOCK && hdr.bodyLen >= 13u) {
            const uint8_t  op      = body[0]; // 1 = acquire, 2 = release
            const uint32_t lockKey = wire::readU32LE(body + 1);
            const uint64_t val64   = wire::readU64LE(body + 5); // ttlMs on acquire, fenceToken on release
            uint64_t fence = 0;
            bool ok = false;
            if (op == 1u) {
                fence = cron_.acquireLease(lockKey, c.claims.userId, val64);
                ok = (fence > 0ULL);
            } else if (op == 2u) {
                ok = cron_.releaseLease(lockKey, c.claims.userId, val64);
            }
            const auto dr = wire::encodeDbResponseHeader(wire::DbResponseHeader{
                ok ? reg::ErrCode::OK : reg::ErrCode::ERR_ACTION_IDEM_CONFLICT,
                static_cast<uint32_t>(fence & 0xFFFFFFFFu), ok ? 1u : 0u, 0u, 0u});
            const auto rep = wire::encodeSisoRpc(
                wire::SisoRpcHeader{hdr.reqId, reg::TIME_LEASE_LOCK, 0u, static_cast<uint16_t>(ok ? reg::ErrCode::OK : reg::ErrCode::ERR_ACTION_IDEM_CONFLICT), reg::DB_RES_HDR_BYTES},
                dr.data(), reg::DB_RES_HDR_BYTES);
            c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
            return;
        }

        const auto rep = wire::encodeSisoRpc(wire::SisoRpcHeader{hdr.reqId, hdr.reg, 0u, 0u, 0u}, nullptr, 0u);
        c.outBuf.append(reinterpret_cast<const char*>(rep.data()), rep.size());
    }

    core::SharedRegisterPlane& plane_;
    security::AuthRbacGate&    auth_;
    fabric::DualBusFabric&     fabric_;
    edge::EdgeGateway&         edge_;
    disk::MediaVdiskStore&     media_;
    sched::CronLeaseEngine&    cron_;
    std::string                secret_;
    rt::RealtimeTxHub          hub_;

    net::SocketHandle tcpListener_  = net::INVALID_SOCK;
    net::SocketHandle httpListener_ = net::INVALID_SOCK;
    std::atomic<bool> running_{false};
    std::unordered_map<net::SocketHandle, ClientConn> conns_;
};

} // namespace dolphin::daemon
