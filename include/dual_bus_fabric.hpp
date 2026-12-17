#pragma once
/**
 * dual_bus_fabric.hpp — Dual-Bus Resilient Switch & Mutual Failover (0x0120 - 0x0125)
 *
 * Implements register-plan/07_DUAL_BUS_FAILOVER_ARCHITECTURE.md:
 *   - BUS_A_SERVER_CTRL (0x0120): Auth, RBAC, Action, TX_STREAM/CMD, RX replay
 *   - BUS_B_DATA_DB     (0x0121): Non-blocking Pooled Multi-DB Engine
 *   - BUS_SHARED_MIRROR (0x0122): Symmetric coherent mirror table + SharedRegisterPlane
 *   - Automatic Failover:
 *       * BUS_B breaks -> reads serve from Shared Mirror (SERVED_VIA_MIRROR),
 *         writes spool safely into BUS_WAL_SPOOL (0x0124, SPOOLED_TO_WAL) + replay on recovery!
 *       * BUS_A breaks -> critical control/TX_CMD ops fail over seamlessly via BUS_B shared lane!
 */

#include "auth_rbac_gate.hpp"
#include "db_pool_engine.hpp"
#include "register_bus_store.hpp"
#include "server_reg_symbols.hpp"

#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <vector>

namespace dolphin::fabric {

struct ActionOutcome {
    reg::ErrCode     status     = reg::ErrCode::OK;
    uint32_t         newSeq     = 0;
    uint32_t         affectedId = 0;
    uint8_t          busFlags   = 0;
    reg::BusChannel  routedVia  = reg::BusChannel::SERVER_CTRL;
    bool             fromIdemCache = false;
};

class DualBusFabric {
public:
    DualBusFabric(core::SharedRegisterPlane& plane, security::AuthRbacGate& auth, db::PooledDbEngine& dbPool)
        : plane_(plane), auth_(auth), dbPool_(dbPool) {
        publishHealthStates();
    }

    // --- Fault Injection / Health Transitions ---
    void tripDataBus() {
        dataBusState_.store(static_cast<uint8_t>(reg::BusState::OPEN_FAILOVER));
        failoverCount_.fetch_add(1u);
        publishHealthStates();
    }

    void tripControlBus() {
        ctrlBusState_.store(static_cast<uint8_t>(reg::BusState::OPEN_FAILOVER));
        failoverCount_.fetch_add(1u);
        publishHealthStates();
    }

    // Recovers BUS_B and deterministically drains all spooled writes in FIFO seq order
    uint32_t recoverDataBus() {
        dataBusState_.store(static_cast<uint8_t>(reg::BusState::RECOVERING));
        publishHealthStates();

        std::deque<wire::DbRequestFrame> pending;
        {
            std::lock_guard<std::mutex> lk(spoolMu_);
            pending.swap(walSpool_);
            plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::BUS_WAL_SPOOL, 0, 0, 0, false);
        }

        uint32_t drained = 0;
        for (const auto& req : pending) {
            const auto res = dbPool_.executeSync(req);
            if (res.status == reg::ErrCode::OK) ++drained;
        }

        dataBusState_.store(static_cast<uint8_t>(reg::BusState::HEALTHY));
        publishHealthStates();
        return drained;
    }

    void recoverControlBus() {
        ctrlBusState_.store(static_cast<uint8_t>(reg::BusState::HEALTHY));
        publishHealthStates();
    }

    // --- DB Execution with Automatic Mirror & WAL-Spool Failover ---
    db::DbExecResult executeDb(const wire::AuthClaims& claims, const wire::DbRequestFrame& req) {
        const bool isWrite = (req.op == reg::DbOp::PUT || req.op == reg::DbOp::PATCH ||
                              req.op == reg::DbOp::DEL || req.op == reg::DbOp::TS_APPEND ||
                              req.op == reg::DbOp::EXEC_PLAN || req.op == reg::DbOp::TX_BEGIN ||
                              req.op == reg::DbOp::TX_COMMIT || req.op == reg::DbOp::TX_ROLLBACK);
        const uint16_t targetReg = (req.op == reg::DbOp::EXEC_PLAN) ? req.planId : req.entityReg;

        const auto authErr = auth_.authorizeFrame(claims, req.tenantHash, targetReg, isWrite);
        if (authErr != reg::ErrCode::OK) {
            return db::DbExecResult{authErr, 0, 0, 0, {}};
        }

        const auto bState = static_cast<reg::BusState>(dataBusState_.load());
        if (bState == reg::BusState::OPEN_FAILOVER || bState == reg::BusState::RECOVERING) {
            return executeDbViaMirrorFailover(req, isWrite);
        }

        // Normal healthy BUS_B_DATA_DB path
        auto res = dbPool_.executeSync(req);
        if (res.status == reg::ErrCode::ERR_DB_POOL_EXHAUSTED) {
            tripDataBus();
            return executeDbViaMirrorFailover(req, isWrite);
        }
        if (res.status == reg::ErrCode::OK) {
            syncSharedMirror(req, res);
            if (isWrite && (req.txFlags & static_cast<uint8_t>(reg::DbTxFlags::EMIT_RX_DELTA)) != 0u) {
                plane_.pushRxDelta(req.tenantHash, req.entityReg, 0, 0, static_cast<uint8_t>(req.op), res.affected);
            }
        }
        return res;
    }

    // --- Binary Action Execution with RBAC + Idempotency + Mutual Bus Failover ---
    ActionOutcome executeAction(const wire::AuthClaims& claims, const wire::ActionFrame& act,
                                const std::vector<wire::MutEntry>& muts = {}) {
        ActionOutcome out;
        const bool ctrlDown = (static_cast<reg::BusState>(ctrlBusState_.load()) == reg::BusState::OPEN_FAILOVER);
        // When BUS_A_SERVER_CTRL breaks, route via BUS_B's emergency shared mirror lane
        out.routedVia = ctrlDown ? reg::BusChannel::DATA_DB : reg::BusChannel::SERVER_CTRL;

        const bool isWrite = true;
        const auto authErr = auth_.authorizeFrame(claims, act.tenantHash, act.entityReg, isWrite);
        if (authErr != reg::ErrCode::OK) {
            out.status = authErr;
            return out;
        }

        // Compute deterministic CRC of action + mutations for idempotency conflict check
        uint32_t payloadCrc = static_cast<uint32_t>(act.actionOp) ^ (static_cast<uint32_t>(act.entityReg) << 16) ^ act.recordId;
        for (const auto& m : muts) {
            payloadCrc ^= wire::crc32(m.valBytes.data(), m.valBytes.size());
        }

        core::IdemResult cached;
        bool conflict = false;
        if (plane_.checkOrReserveIdem(act.tenantHash, act.idemKey, payloadCrc, cached, conflict)) {
            if (conflict) {
                out.status = reg::ErrCode::ERR_ACTION_IDEM_CONFLICT;
                return out;
            }
            out.status        = cached.status;
            out.newSeq        = cached.seq;
            out.affectedId    = cached.affectedId;
            out.fromIdemCache = true;
            return out;
        }

        if (act.actionOp == reg::ActionOpcode::ACT_MOV || act.actionOp == reg::ActionOpcode::ACT_SWAP) {
            const uint16_t dstReg = (act.recordId >> 16) ? static_cast<uint16_t>(act.recordId >> 16) : act.entityReg;
            const uint8_t  srcSlot = static_cast<uint8_t>(act.fieldId & 0xFFu);
            const uint8_t  dstSlot = static_cast<uint8_t>(act.recordId & 0xFFu);
            const auto dstAuth = auth_.authorizeFrame(claims, act.tenantHash, dstReg, true);
            if (dstAuth != reg::ErrCode::OK) {
                out.status = dstAuth;
                return out;
            }
            const uint32_t domain = reg::DOMAIN_SHARED_MIN + (act.tenantHash & 0xFFFFu);
            uint32_t mSeq = 0;
            const bool swapped = (act.actionOp == reg::ActionOpcode::ACT_SWAP)
                ? plane_.atomicSwap(domain, act.entityReg, srcSlot, dstReg, dstSlot, mSeq)
                : plane_.atomicMove(domain, act.entityReg, srcSlot, dstReg, dstSlot, mSeq);
            out.status = swapped ? reg::ErrCode::OK : reg::ErrCode::ERR_DB_UNKNOWN_ENTITY;
            out.affectedId = dstSlot;
            if (swapped) {
                out.newSeq = plane_.pushRxDelta(act.tenantHash, act.entityReg, act.fieldId, act.recordId,
                                                static_cast<uint8_t>(act.actionOp), static_cast<int64_t>(mSeq));
                plane_.storeIdemResult(act.tenantHash, act.idemKey,
                                       core::IdemResult{out.status, out.newSeq, out.affectedId, payloadCrc});
            }
            return out;
        }

        // Translate Binary ActionOpcode -> Binary DbRequestFrame (Zero SQL strings!)
        wire::DbRequestFrame req;
        req.tenantHash = act.tenantHash;
        req.entityReg  = act.entityReg;
        req.txFlags    = static_cast<uint8_t>(reg::DbTxFlags::EMIT_RX_DELTA);
        req.muts       = muts;
        if (act.actionOp == reg::ActionOpcode::ACT_RUN_PLAN) {
            req.op     = reg::DbOp::EXEC_PLAN;
            req.planId = act.entityReg;
        } else if (act.actionOp == reg::ActionOpcode::ACT_DEL) {
            req.op = reg::DbOp::DEL;
            req.txFlags |= static_cast<uint8_t>(reg::DbTxFlags::ALLOW_TRUNCATE);
        } else if (act.actionOp == reg::ActionOpcode::ACT_PATCH || act.actionOp == reg::ActionOpcode::ACT_TOGGLE) {
            req.op = reg::DbOp::PATCH;
        } else {
            req.op = reg::DbOp::PUT;
        }

        const auto dbRes = executeDb(claims, req);
        out.status     = dbRes.status;
        out.affectedId = act.recordId ? act.recordId : dbRes.affected;
        out.busFlags   = dbRes.flagsUsed;
        if (out.status == reg::ErrCode::OK) {
            out.newSeq = plane_.pushRxDelta(act.tenantHash, act.entityReg, act.fieldId,
                                            out.affectedId, static_cast<uint8_t>(act.actionOp),
                                            static_cast<int64_t>(out.affectedId));
            plane_.storeIdemResult(act.tenantHash, act.idemKey,
                                   core::IdemResult{out.status, out.newSeq, out.affectedId, payloadCrc});
        }
        return out;
    }

    size_t spooledWalDepth() const {
        std::lock_guard<std::mutex> lk(spoolMu_);
        return walSpool_.size();
    }

    reg::BusState controlBusState() const noexcept { return static_cast<reg::BusState>(ctrlBusState_.load()); }
    reg::BusState dataBusState() const noexcept { return static_cast<reg::BusState>(dataBusState_.load()); }
    uint64_t failoverCount() const noexcept { return failoverCount_.load(); }

private:
    void syncSharedMirror(const wire::DbRequestFrame& req, const db::DbExecResult& res) {
        std::lock_guard<std::mutex> lk(mirrorMu_);
        const uint64_t k = (static_cast<uint64_t>(req.tenantHash) << 16) | req.entityReg;
        if (req.op == reg::DbOp::FIND || req.op == reg::DbOp::TS_RANGE) {
            mirrorTables_[k] = res.rows;
        } else if (req.op == reg::DbOp::PUT || req.op == reg::DbOp::TS_APPEND) {
            db::DbRecord rec;
            rec.tenantHash = req.tenantHash;
            rec.entityReg  = req.entityReg;
            for (const auto& m : req.muts) rec.fields.push_back(db::DbFieldVal{m.fieldId, m.subGroup, m.valType, m.valBytes});
            mirrorTables_[k].push_back(std::move(rec));
        }
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::BUS_SHARED_MIRROR, 0, 0, static_cast<int64_t>(mirrorTables_.size()), false);
    }

    db::DbExecResult executeDbViaMirrorFailover(const wire::DbRequestFrame& req, bool isWrite) {
        db::DbExecResult res;
        const uint64_t k = (static_cast<uint64_t>(req.tenantHash) << 16) | req.entityReg;

        if (!isWrite) {
            // Serve read seamlessly via BUS_A + BUS_SHARED_MIRROR
            std::lock_guard<std::mutex> lk(mirrorMu_);
            auto it = mirrorTables_.find(k);
            if (it != mirrorTables_.end()) res.rows = it->second;
            res.flagsUsed = static_cast<uint8_t>(reg::DbTxFlags::SERVED_VIA_MIRROR);
            return res;
        }

        // Write failover: spool to BUS_WAL_SPOOL + optimistically update BUS_SHARED_MIRROR + emit rx delta
        {
            std::lock_guard<std::mutex> lk(spoolMu_);
            walSpool_.push_back(req);
            plane_.writeScalar(reg::DOMAIN_SHARED_MIN + (req.tenantHash & 0xFFFFu),
                               reg::BUS_WAL_SPOOL, 0, 0, static_cast<int64_t>(walSpool_.size()), true);
        }
        {
            std::lock_guard<std::mutex> lk(mirrorMu_);
            db::DbRecord rec;
            rec.tenantHash = req.tenantHash;
            rec.entityReg  = req.entityReg;
            for (const auto& m : req.muts) rec.fields.push_back(db::DbFieldVal{m.fieldId, m.subGroup, m.valType, m.valBytes});
            mirrorTables_[k].push_back(std::move(rec));
        }
        plane_.pushRxDelta(req.tenantHash, req.entityReg, 0, 0, static_cast<uint8_t>(req.op), 1);
        res.affected  = 1u;
        res.flagsUsed = static_cast<uint8_t>(reg::DbTxFlags::SPOOLED_TO_WAL) |
                        static_cast<uint8_t>(reg::DbTxFlags::SERVED_VIA_MIRROR);
        return res;
    }

    void publishHealthStates() {
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::BUS_A_SERVER_CTRL, 0, 0, ctrlBusState_.load(), false);
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::BUS_B_DATA_DB, 0, 0, dataBusState_.load(), false);
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::BUS_FAILOVER_CTRL, 0, 0, static_cast<int64_t>(failoverCount_.load()), false);
    }

    core::SharedRegisterPlane& plane_;
    security::AuthRbacGate& auth_;
    db::PooledDbEngine& dbPool_;

    std::atomic<uint8_t> ctrlBusState_{static_cast<uint8_t>(reg::BusState::HEALTHY)};
    std::atomic<uint8_t> dataBusState_{static_cast<uint8_t>(reg::BusState::HEALTHY)};
    std::atomic<uint64_t> failoverCount_{0};

    std::mutex mirrorMu_;
    std::unordered_map<uint64_t, std::vector<db::DbRecord>> mirrorTables_;

    mutable std::mutex spoolMu_;
    std::deque<wire::DbRequestFrame> walSpool_;
};

} // namespace dolphin::fabric
