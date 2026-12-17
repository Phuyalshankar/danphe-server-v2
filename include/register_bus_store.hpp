#pragma once
/**
 * register_bus_store.hpp — Shared Coherence State Plane (0x0000..0x7FFF)
 *
 * Shared symmetrically by BUS_A_SERVER_CTRL and BUS_B_DATA_DB via BUS_SHARED_MIRROR (0x0122).
 * Maintains:
 *   - 64-bit Hierarchical Register Storage [domain | parent | subGroup | slot]
 *   - Monotonic Tenant Sequence & RX_REPLAY_RING (0x0713) for instant delta catch-up
 *   - ACTION_IDEM_CACHE (0x0702) preventing double fee/voucher submission
 *   - Append-only binary DISK_WAL (0x0301) persistence with crash replay
 */

#include "server_reg_symbols.hpp"
#include "wire_codec.hpp"

#include <atomic>
#include <cstdint>
#include <deque>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::core {

struct RegValue {
    reg::ValType         type   = reg::ValType::VNULL;
    int64_t              scalar = 0;
    std::vector<uint8_t> bytes;
    uint32_t             seq    = 0;
};

struct RxDeltaEntry {
    uint32_t seq       = 0;
    uint16_t entityReg = 0;
    uint16_t fieldId   = 0;
    uint32_t recordId  = 0;
    uint8_t  op        = 0;
    int64_t  scalar    = 0;
    std::vector<uint8_t> payload;
};

struct IdemResult {
    reg::ErrCode status     = reg::ErrCode::OK;
    uint32_t     seq        = 0;
    uint32_t     affectedId = 0;
    uint32_t     payloadCrc = 0;
};

class SharedRegisterPlane {
public:
    explicit SharedRegisterPlane(std::string walPath = "", size_t replayCapPerTenant = 256)
        : walPath_(std::move(walPath)), replayCap_(replayCapPerTenant) {
        if (!walPath_.empty()) {
            replayWalFromDisk();
            walOut_.open(walPath_, std::ios::binary | std::ios::app);
        }
    }

    ~SharedRegisterPlane() {
        std::lock_guard<std::mutex> lk(mu_);
        if (walOut_.is_open()) {
            walOut_.flush();
            walOut_.close();
        }
    }

    static constexpr uint64_t packAddr(uint32_t domain, uint16_t parent, uint8_t sub, uint8_t slot) noexcept {
        return (static_cast<uint64_t>(domain) << 32) |
               (static_cast<uint64_t>(parent) << 16) |
               (static_cast<uint64_t>(sub) << 8) |
               static_cast<uint64_t>(slot);
    }

    using SlotModulatorFn = std::function<void(uint32_t, uint16_t, uint8_t, uint8_t, int64_t)>;

    void bindModulator(uint16_t regAddr, uint8_t slot, SlotModulatorFn fn) {
        std::lock_guard<std::mutex> lk(mu_);
        const uint32_t mk = (static_cast<uint32_t>(regAddr) << 8) | slot;
        modulators_[mk].push_back(std::move(fn));
        hasModulators_.store(true, std::memory_order_release);
    }

    uint32_t writeScalar(uint32_t domain, uint16_t regAddr, uint8_t sub, uint8_t slot, int64_t val, bool persistWal = true) {
        uint32_t seq = 0;
        std::vector<SlotModulatorFn> fired;
        {
            std::lock_guard<std::mutex> lk(mu_);
            seq = nextTenantSeq(domain);
            RegValue rv;
            rv.type   = reg::ValType::INT64;
            rv.scalar = val;
            rv.seq    = seq;
            regs_[packAddr(domain, regAddr, sub, slot)] = rv;

            if (persistWal && domain >= reg::DOMAIN_SHARED_MIN && domain <= reg::DOMAIN_SHARED_MAX) {
                appendWalScalarLocked(domain, regAddr, sub, slot, val);
            }
            if (hasModulators_.load(std::memory_order_acquire)) {
                auto it = modulators_.find((static_cast<uint32_t>(regAddr) << 8) | slot);
                if (it != modulators_.end()) fired = it->second;
            }
        }
        for (const auto& fn : fired) fn(domain, regAddr, sub, slot, val);
        return seq;
    }

    bool atomicMove(uint32_t domain, uint16_t srcReg, uint8_t srcSlot,
                    uint16_t dstReg, uint8_t dstSlot, uint32_t& outSeq) {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t srcK = packAddr(domain, srcReg, 0, srcSlot);
        const uint64_t dstK = packAddr(domain, dstReg, 0, dstSlot);
        auto it = regs_.find(srcK);
        if (it == regs_.end()) return false;
        RegValue moved = std::move(it->second);
        outSeq = nextTenantSeq(domain);
        moved.seq = outSeq;
        regs_[dstK] = std::move(moved);
        if (srcK != dstK) regs_.erase(it);
        return true;
    }

    bool atomicSwap(uint32_t domain, uint16_t regA, uint8_t slotA,
                    uint16_t regB, uint8_t slotB, uint32_t& outSeq) {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t kA = packAddr(domain, regA, 0, slotA);
        const uint64_t kB = packAddr(domain, regB, 0, slotB);
        auto itA = regs_.find(kA);
        auto itB = regs_.find(kB);
        if (itA == regs_.end() || itB == regs_.end()) return false;
        outSeq = nextTenantSeq(domain);
        std::swap(itA->second, itB->second);
        itA->second.seq = outSeq;
        itB->second.seq = outSeq;
        return true;
    }

    uint32_t writeBytes(uint32_t domain, uint16_t regAddr, uint8_t sub, uint8_t slot,
                        reg::ValType vt, const uint8_t* data, size_t len) {
        std::lock_guard<std::mutex> lk(mu_);
        const uint32_t seq = nextTenantSeq(domain);
        RegValue rv;
        rv.type = vt;
        if (data != nullptr && len > 0u) rv.bytes.assign(data, data + len);
        rv.seq = seq;
        regs_[packAddr(domain, regAddr, sub, slot)] = std::move(rv);
        return seq;
    }

    bool readReg(uint32_t domain, uint16_t regAddr, uint8_t sub, uint8_t slot, RegValue& out) const {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = regs_.find(packAddr(domain, regAddr, sub, slot));
        if (it == regs_.end()) return false;
        out = it->second;
        return true;
    }

    using RxObserverFn = std::function<void(uint32_t tenantHash, const RxDeltaEntry& delta)>;

    void setRxObserver(RxObserverFn fn) {
        std::lock_guard<std::mutex> lk(mu_);
        rxObserver_ = std::move(fn);
    }

    // --- 0x0713 RX_REPLAY_RING ---
    uint32_t pushRxDelta(uint32_t tenantHash, uint16_t entityReg, uint16_t fieldId,
                         uint32_t recordId, uint8_t op, int64_t scalar, const std::vector<uint8_t>& payload = {}) {
        uint32_t seq = 0;
        RxDeltaEntry entry;
        RxObserverFn obs;
        {
            std::lock_guard<std::mutex> lk(mu_);
            seq = nextTenantSeq(tenantHash);
            entry = RxDeltaEntry{seq, entityReg, fieldId, recordId, op, scalar, payload};
            auto& q = rxRings_[tenantHash];
            if (q.size() >= replayCap_) q.pop_front();
            q.push_back(entry);
            regs_[packAddr(reg::DOMAIN_SYSTEM, reg::RX_REPLAY_RING, 0, 0)] =
                RegValue{reg::ValType::INT64, static_cast<int64_t>(seq), {}, seq};
            obs = rxObserver_;
        }
        if (obs) obs(tenantHash, entry);
        return seq;
    }

    reg::ErrCode collectRxSince(uint32_t tenantHash, uint16_t entityReg, uint32_t lastSeenSeq,
                                std::vector<RxDeltaEntry>& outDeltas) const {
        std::lock_guard<std::mutex> lk(mu_);
        outDeltas.clear();
        auto curIt = tenantSeqs_.find(tenantHash);
        const uint32_t curSeq = (curIt == tenantSeqs_.end()) ? 0u : curIt->second;
        if (lastSeenSeq >= curSeq) return reg::ErrCode::OK;

        auto ringIt = rxRings_.find(tenantHash);
        if (ringIt == rxRings_.end() || ringIt->second.empty()) {
            return (lastSeenSeq == 0u) ? reg::ErrCode::OK : reg::ErrCode::ERR_RX_RESYNC_NEEDED;
        }
        const auto& ring = ringIt->second;
        if (lastSeenSeq > 0u && lastSeenSeq + 1u < ring.front().seq) {
            return reg::ErrCode::ERR_RX_RESYNC_NEEDED;
        }
        for (const auto& e : ring) {
            if (e.seq > lastSeenSeq && (entityReg == 0u || e.entityReg == entityReg)) {
                outDeltas.push_back(e);
            }
        }
        return reg::ErrCode::OK;
    }

    // --- 0x0702 ACTION_IDEM_CACHE ---
    bool checkOrReserveIdem(uint32_t tenantHash, uint32_t idemKey, uint32_t payloadCrc,
                            IdemResult& outCached, bool& isConflict) {
        isConflict = false;
        if (idemKey == 0u) return false;
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t k = (static_cast<uint64_t>(tenantHash) << 32) | idemKey;
        auto it = idemCache_.find(k);
        if (it == idemCache_.end()) return false;
        if (it->second.payloadCrc != payloadCrc) {
            isConflict = true;
            return true;
        }
        outCached = it->second;
        return true;
    }

    void storeIdemResult(uint32_t tenantHash, uint32_t idemKey, const IdemResult& res) {
        if (idemKey == 0u) return;
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t k = (static_cast<uint64_t>(tenantHash) << 32) | idemKey;
        idemCache_[k] = res;
    }

    struct SnapshotReg {
        uint32_t domain  = 0;
        uint16_t regAddr = 0;
        uint8_t  sub     = 0;
        uint8_t  slot    = 0;
        RegValue rv;
    };

    std::vector<SnapshotReg> exportRegisterSnapshot() const {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<SnapshotReg> out;
        out.reserve(regs_.size());
        for (const auto& kv : regs_) {
            const uint64_t k = kv.first;
            SnapshotReg s;
            s.domain  = static_cast<uint32_t>(k >> 32);
            s.regAddr = static_cast<uint16_t>((k >> 16) & 0xFFFFu);
            s.sub     = static_cast<uint8_t>((k >> 8) & 0xFFu);
            s.slot    = static_cast<uint8_t>(k & 0xFFu);
            s.rv      = kv.second;
            out.push_back(std::move(s));
        }
        return out;
    }

    void restoreRegisterSnapshot(const std::vector<SnapshotReg>& entries) {
        std::lock_guard<std::mutex> lk(mu_);
        regs_.clear();
        for (const auto& e : entries) {
            regs_[packAddr(e.domain, e.regAddr, e.sub, e.slot)] = e.rv;
            if (e.rv.seq > tenantSeqs_[e.domain]) tenantSeqs_[e.domain] = e.rv.seq;
            if (e.domain >= reg::DOMAIN_SHARED_MIN && e.domain <= reg::DOMAIN_SHARED_MAX &&
                e.rv.type == reg::ValType::INT64) {
                appendWalScalarLocked(e.domain, e.regAddr, e.sub, e.slot, e.rv.scalar);
            }
        }
    }

    uint64_t walWriteCount() const noexcept { return walWrites_.load(); }

private:
    uint32_t nextTenantSeq(uint32_t scope) {
        uint32_t& s = tenantSeqs_[scope];
        ++s;
        return s;
    }

    void appendWalScalarLocked(uint32_t domain, uint16_t regAddr, uint8_t sub, uint8_t slot, int64_t val) {
        if (!walOut_.is_open()) return;
        wire::TitanOpcode64Frame f;
        f.domain    = domain;
        f.parent    = regAddr;
        f.subGroup  = sub;
        f.slot      = slot;
        f.op        = 1;
        f.valType   = reg::ValType::INT64;
        f.valScalar = val;
        const auto pkt = wire::encodeTitanOpcode64(f);
        walOut_.write(reinterpret_cast<const char*>(pkt.data()), static_cast<std::streamsize>(pkt.size()));
        walOut_.flush();
        walWrites_.fetch_add(1u);
    }

    void replayWalFromDisk() {
        std::ifstream is(walPath_, std::ios::binary);
        if (!is) return;
        uint8_t buf[reg::TITAN64_BYTES];
        while (is.read(reinterpret_cast<char*>(buf), sizeof(buf))) {
            wire::TitanOpcode64Frame f;
            if (wire::decodeTitanOpcode64(buf, sizeof(buf), f) == reg::ErrCode::OK) {
                const uint32_t seq = nextTenantSeq(f.domain);
                regs_[packAddr(f.domain, f.parent, f.subGroup, f.slot)] =
                    RegValue{f.valType, f.valScalar, {}, seq};
            }
        }
    }

    mutable std::mutex mu_;
    std::string walPath_;
    std::ofstream walOut_;
    size_t replayCap_ = 256;
    std::unordered_map<uint64_t, RegValue> regs_;
    std::unordered_map<uint32_t, uint32_t> tenantSeqs_;
    std::unordered_map<uint32_t, std::deque<RxDeltaEntry>> rxRings_;
    std::unordered_map<uint64_t, IdemResult> idemCache_;
    std::unordered_map<uint32_t, std::vector<SlotModulatorFn>> modulators_;
    RxObserverFn rxObserver_;
    std::atomic<bool> hasModulators_{false};
    std::atomic<uint64_t> walWrites_{0};
};

} // namespace dolphin::core
