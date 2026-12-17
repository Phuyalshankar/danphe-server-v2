#pragma once
/**
 * realtime_tx_hub.hpp — Coalesced TX_STREAM & Reliable ACK-Tracked TX_CMD Push Hub
 *
 * Implements register-plan/03_SISO_RX_TX_ACTION_CONTRACT.md §5:
 *   - Enforces strict (tenantHash, entityReg) push fencing
 *   - Coalesces bursty TX_STREAM updates per (tenantHash, entityReg)
 *   - Manages TX_CMD reliable outbound commands with retry timer until client ACTION_ACK
 */

#include "net_socket.hpp"
#include "register_bus_store.hpp"
#include "server_reg_symbols.hpp"
#include "siso_wire.hpp"
#include "wire_codec.hpp"

#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::rt {

struct Subscriber {
    net::SocketHandle sock       = net::INVALID_SOCK;
    uint32_t          tenantHash = 0;
    uint16_t          entityReg  = 0;
    bool              isSse      = false;
};

struct CoalescedDelta {
    uint32_t tenantHash = 0;
    uint16_t entityReg  = 0;
    uint32_t seq        = 0;
    uint32_t recordId   = 0;
    uint8_t  op         = 0;
};

struct PendingTxCmd {
    uint32_t             cmdId        = 0;
    uint32_t             tenantHash   = 0;
    uint16_t             entityReg    = 0;
    uint64_t             nextRetryMs  = 0;
    uint32_t             retries      = 0;
    std::vector<uint8_t> payload;
};

struct OutboundFrame {
    net::SocketHandle sock = net::INVALID_SOCK;
    std::string       bytes;
};

class RealtimeTxHub {
public:
    static uint64_t nowMs() noexcept {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    void addSubscriber(net::SocketHandle sock, uint32_t tenantHash, uint16_t entityReg, bool isSse) {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& s : subs_) {
            if (s.sock == sock && s.entityReg == entityReg) {
                s.tenantHash = tenantHash;
                s.isSse = isSse;
                return;
            }
        }
        subs_.push_back(Subscriber{sock, tenantHash, entityReg, isSse});
    }

    void removeSocket(net::SocketHandle sock) {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<Subscriber> kept;
        kept.reserve(subs_.size());
        for (const auto& s : subs_) {
            if (s.sock != sock) kept.push_back(s);
        }
        subs_.swap(kept);
    }

    void queueStreamDelta(uint32_t tenantHash, const core::RxDeltaEntry& delta) {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t k = (static_cast<uint64_t>(tenantHash) << 16) | delta.entityReg;
        coalesced_[k] = CoalescedDelta{tenantHash, delta.entityReg, delta.seq, delta.recordId, delta.op};
    }

    uint32_t enqueueTxCmd(uint32_t tenantHash, uint16_t entityReg, const std::vector<uint8_t>& body) {
        std::lock_guard<std::mutex> lk(mu_);
        uint32_t cid = nextCmdId_++;
        if (cid == 0u) cid = nextCmdId_++;
        PendingTxCmd cmd;
        cmd.cmdId       = cid;
        cmd.tenantHash  = tenantHash;
        cmd.entityReg   = entityReg;
        cmd.nextRetryMs = 0u; // send immediately
        cmd.payload     = body;
        pendingCmds_[cid] = std::move(cmd);
        return cid;
    }

    bool ackTxCmd(uint32_t tenantHash, uint32_t cmdId) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = pendingCmds_.find(cmdId);
        if (it == pendingCmds_.end() || it->second.tenantHash != tenantHash) return false;
        pendingCmds_.erase(it);
        return true;
    }

    size_t pendingCmdCount() const {
        std::lock_guard<std::mutex> lk(mu_);
        return pendingCmds_.size();
    }

    std::vector<OutboundFrame> drainOutbound(uint64_t retryIntervalMs = 200u) {
        std::vector<OutboundFrame> out;
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t tNow = nowMs();

        // 1. Drain coalesced TX_STREAM frames
        for (const auto& kv : coalesced_) {
            const auto& d = kv.second;
            const auto dr = wire::encodeDbResponseHeader(wire::DbResponseHeader{
                reg::ErrCode::OK, d.seq, d.entityReg, d.recordId, d.op});
            const auto rpc = wire::encodeSisoRpc(wire::SisoRpcHeader{
                0u, reg::TX_STREAM_CTRL,
                static_cast<uint8_t>(reg::SisoRpcFlags::TX_STREAM) | static_cast<uint8_t>(reg::SisoRpcFlags::HAS_BODY),
                0u, reg::DB_RES_HDR_BYTES}, dr.data(), reg::DB_RES_HDR_BYTES);
            const std::string rpcBytes(reinterpret_cast<const char*>(rpc.data()), rpc.size());
            const std::string sseLine = "event: siso\ndata: N|entityReg|" + std::to_string(d.entityReg) +
                                        "\\nN|seq|" + std::to_string(d.seq) +
                                        "\\nN|recordId|" + std::to_string(d.recordId) + "\n\n";

            for (const auto& s : subs_) {
                if (s.tenantHash != d.tenantHash) continue;
                if (s.entityReg != 0u && s.entityReg != d.entityReg) continue;
                out.push_back(OutboundFrame{s.sock, s.isSse ? sseLine : rpcBytes});
            }
        }
        coalesced_.clear();

        // 2. Deliver / retry reliable TX_CMD frames to non-SSE TCP subscribers
        for (auto& kv : pendingCmds_) {
            auto& cmd = kv.second;
            if (cmd.nextRetryMs > tNow) continue;
            bool sentAny = false;
            const auto rpc = wire::encodeSisoRpc(wire::SisoRpcHeader{
                cmd.cmdId, reg::TX_CMD_CTRL,
                static_cast<uint8_t>(reg::SisoRpcFlags::TX_CMD_ACK) | static_cast<uint8_t>(reg::SisoRpcFlags::HAS_BODY),
                0u, static_cast<uint32_t>(cmd.payload.size())}, cmd.payload.data(), static_cast<uint32_t>(cmd.payload.size()));
            const std::string rpcBytes(reinterpret_cast<const char*>(rpc.data()), rpc.size());
            for (const auto& s : subs_) {
                if (!s.isSse && s.tenantHash == cmd.tenantHash && (s.entityReg == 0u || s.entityReg == cmd.entityReg)) {
                    out.push_back(OutboundFrame{s.sock, rpcBytes});
                    sentAny = true;
                }
            }
            if (sentAny) {
                cmd.nextRetryMs = tNow + retryIntervalMs;
                ++cmd.retries;
            }
        }
        return out;
    }

private:
    mutable std::mutex mu_;
    uint32_t nextCmdId_ = 1;
    std::vector<Subscriber> subs_;
    std::unordered_map<uint64_t, CoalescedDelta> coalesced_;
    std::unordered_map<uint32_t, PendingTxCmd> pendingCmds_;
};

} // namespace dolphin::rt
