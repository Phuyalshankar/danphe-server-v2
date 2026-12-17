#pragma once
/**
 * cron_lease_engine.hpp — Periodic Scheduler & Fencing-Token Lease Locks (0x0500 / 0x0520)
 *
 * Implements TIME_CRON (0x0500) & TIME_LEASE_LOCK (0x0520) with ZERO overhead when unused:
 *   - pollTick() returns immediately on an atomic flag if no cron jobs are registered
 *   - Lease locks issue monotonic uint64 fencing tokens to prevent duplicate cron/webhook runs
 */

#include "register_bus_store.hpp"
#include "server_reg_symbols.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace dolphin::sched {

struct LeaseEntry {
    uint64_t ownerId    = 0;
    uint64_t fenceToken = 0;
    uint64_t expiresMs  = 0;
};

struct CronJob {
    uint32_t              jobId      = 0;
    uint64_t              intervalMs = 1000;
    uint64_t              nextRunMs  = 0;
    std::function<void()> fn;
};

class CronLeaseEngine {
public:
    explicit CronLeaseEngine(core::SharedRegisterPlane& plane) : plane_(plane) {}

    static uint64_t steadyNowMs() noexcept {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    uint64_t acquireLease(uint32_t lockKey, uint64_t ownerId, uint64_t ttlMs, uint64_t nowMs = steadyNowMs()) {
        std::lock_guard<std::mutex> lk(mu_);
        auto& le = leases_[lockKey];
        if (le.fenceToken != 0ULL && le.expiresMs > nowMs && le.ownerId != ownerId) {
            return 0ULL; // Held cleanly by another live owner
        }
        le.ownerId    = ownerId;
        le.fenceToken = ++nextFenceToken_;
        le.expiresMs  = nowMs + ttlMs;
        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::TIME_LEASE_LOCK, 0, 0, static_cast<int64_t>(le.fenceToken), false);
        return le.fenceToken;
    }

    bool releaseLease(uint32_t lockKey, uint64_t ownerId, uint64_t fenceToken) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = leases_.find(lockKey);
        if (it == leases_.end()) return false;
        if (it->second.ownerId != ownerId || it->second.fenceToken != fenceToken) return false;
        leases_.erase(it);
        return true;
    }

    void scheduleInterval(uint32_t jobId, uint64_t intervalMs, std::function<void()> fn, uint64_t nowMs = steadyNowMs()) {
        std::lock_guard<std::mutex> lk(mu_);
        jobs_.push_back(CronJob{jobId, intervalMs == 0 ? 100u : intervalMs, nowMs + intervalMs, std::move(fn)});
        hasJobs_.store(true, std::memory_order_release);
    }

    uint32_t pollTick(uint64_t nowMs = steadyNowMs()) {
        if (!hasJobs_.load(std::memory_order_acquire)) return 0u;
        std::vector<std::function<void()>> due;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto& j : jobs_) {
                if (nowMs >= j.nextRunMs) {
                    j.nextRunMs = nowMs + j.intervalMs;
                    if (j.fn) due.push_back(j.fn);
                }
            }
        }
        for (const auto& fn : due) fn();
        if (!due.empty()) {
            plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::TIME_CRON, 0, 0, static_cast<int64_t>(due.size()), false);
        }
        return static_cast<uint32_t>(due.size());
    }

private:
    core::SharedRegisterPlane& plane_;
    mutable std::mutex mu_;
    uint64_t nextFenceToken_ = 0;
    std::unordered_map<uint32_t, LeaseEntry> leases_;
    std::vector<CronJob> jobs_;
    std::atomic<bool> hasJobs_{false};
};

} // namespace dolphin::sched
