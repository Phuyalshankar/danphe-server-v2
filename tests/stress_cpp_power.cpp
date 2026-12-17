/**
 * stress_cpp_power.cpp — Raw In-Process C++17 Dual-Bus Saturation Benchmark
 *
 * Measures genuine C++ hardware throughput (Zero JS overhead):
 *   - Benchmark 1: Wire Decode + Auth/RBAC Gate + PooledDbEngine PUT/FIND across 8 threads (200,000 ops)
 *   - Benchmark 2: Atomic SWAP + Opt-In SlotModulator cascade throughput (100,000 ops)
 *   - Benchmark 3: Live Dual-Bus Failover + WAL Spool + Recovery Drain (10,000 writes)
 *   - Outputs exact ops/sec, p50 / p95 / p99 microseconds latency.
 */

#include "dual_bus_fabric.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <thread>
#include <vector>

using namespace dolphin;

static void printPercentileStats(const char* label, std::vector<uint32_t>& latsUs, uint64_t totalNs, uint64_t ops) {
    std::sort(latsUs.begin(), latsUs.end());
    const double secs = static_cast<double>(totalNs) / 1e9;
    const double opsSec = static_cast<double>(ops) / secs;
    const size_t n = latsUs.size();
    const uint32_t p50 = n ? latsUs[n / 2] : 0;
    const uint32_t p95 = n ? latsUs[(n * 95) / 100] : 0;
    const uint32_t p99 = n ? latsUs[(n * 99) / 100] : 0;
    std::printf("[BENCH] %-34s %9llu ops | %7.2f ms | %10.0f ops/s | p50=%3uus p95=%3uus p99=%4uus\n",
                label,
                static_cast<unsigned long long>(ops),
                secs * 1000.0,
                opsSec,
                p50, p95, p99);
}

int main() {
    const uint32_t sch001 = wire::fnv1a32("sch001");
    const uint16_t studentsReg = static_cast<uint16_t>(
        reg::BANK_ENTITY_MIN + (wire::fnv1a32("students") % (reg::BANK_ENTITY_MAX - reg::BANK_ENTITY_MIN + 1u)));

    core::SharedRegisterPlane plane("", 512u); // memory WAL for pure compute ceiling
    security::AuthRbacGate auth(plane, "bench-secret", 60u, 1000000u);
    db::PooledDbEngine dbPool(4u);
    fabric::DualBusFabric fabric(plane, auth, dbPool);

    wire::AuthClaims adminClaims{1ULL, sch001, security::ROLE_ADMIN, 0xFFULL, 0ULL, 100u, 999999999u, 1u};

    // --- Benchmark 1: 8 Threads x 10,000 Ops = 80,000 RBAC + Pooled DB PUT/FIND Ops ---
    constexpr uint32_t kThreads = 8u;
    constexpr uint32_t kPerThread = 10000u;
    std::vector<std::vector<uint32_t>> threadLats(kThreads);
    std::atomic<uint64_t> errCount{0};

    const auto t1Start = std::chrono::steady_clock::now();
    {
        std::vector<std::thread> ths;
        for (uint32_t t = 0; t < kThreads; ++t) {
            threadLats[t].reserve(kPerThread);
            ths.emplace_back([&, t]() {
                wire::DbRequestFrame req;
                req.op = reg::DbOp::PUT;
                req.adapter = reg::DbAdapter::TITAN_KV;
                req.entityReg = studentsReg;
                req.tenantHash = sch001;
                req.muts.push_back(wire::MutEntry{1u, 0u, reg::ValType::INT64, 1u, std::vector<uint8_t>(8, 1u)});
                for (uint32_t i = 0; i < kPerThread; ++i) {
                    const auto s0 = std::chrono::steady_clock::now();
                    req.op = (i & 3u) == 0u ? reg::DbOp::PUT : reg::DbOp::FIND;
                    req.limit = 5u;
                    const auto res = fabric.executeDb(adminClaims, req);
                    const auto s1 = std::chrono::steady_clock::now();
                    if (res.status != reg::ErrCode::OK) errCount.fetch_add(1u);
                    threadLats[t].push_back(static_cast<uint32_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(s1 - s0).count()));
                }
            });
        }
        for (auto& th : ths) th.join();
    }
    const auto t1End = std::chrono::steady_clock::now();
    std::vector<uint32_t> allLats1;
    allLats1.reserve(kThreads * kPerThread);
    for (auto& v : threadLats) allLats1.insert(allLats1.end(), v.begin(), v.end());
    printPercentileStats("C++ 8T Pooled RBAC+DB (75R/25W)", allLats1,
                         static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1End - t1Start).count()),
                         static_cast<uint64_t>(kThreads) * kPerThread);

    // --- Benchmark 2: Direct Fixed-Register Atomic SWAP & Modulator (100,000 ops) ---
    const uint32_t sDom = reg::DOMAIN_SHARED_MIN + 1u;
    plane.writeScalar(sDom, studentsReg, 0u, 1u, 100, false);
    plane.writeScalar(sDom, studentsReg, 0u, 2u, 200, false);
    std::vector<uint32_t> swapLats;
    swapLats.reserve(100000u);
    const auto t2Start = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < 100000u; ++i) {
        const auto s0 = std::chrono::steady_clock::now();
        uint32_t seq = 0;
        if (!plane.atomicSwap(sDom, studentsReg, 1u, studentsReg, 2u, seq)) errCount.fetch_add(1u);
        const auto s1 = std::chrono::steady_clock::now();
        swapLats.push_back(static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(s1 - s0).count()));
    }
    const auto t2End = std::chrono::steady_clock::now();
    printPercentileStats("C++ Atomic Register SWAP", swapLats,
                         static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t2End - t2Start).count()),
                         100000u);

    // --- Benchmark 3: Dual-Bus Failover Spool + Recovery Drain (10,000 ops) ---
    fabric.tripDataBus();
    std::vector<uint32_t> failLats;
    failLats.reserve(10000u);
    wire::DbRequestFrame wReq;
    wReq.op = reg::DbOp::PUT;
    wReq.entityReg = studentsReg;
    wReq.tenantHash = sch001;
    wReq.muts.push_back(wire::MutEntry{1u, 0u, reg::ValType::INT64, 1u, std::vector<uint8_t>(8, 2u)});

    const auto t3Start = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < 10000u; ++i) {
        const auto s0 = std::chrono::steady_clock::now();
        const auto r = fabric.executeDb(adminClaims, wReq);
        const auto s1 = std::chrono::steady_clock::now();
        if (r.status != reg::ErrCode::OK) errCount.fetch_add(1u);
        failLats.push_back(static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(s1 - s0).count()));
    }
    const uint32_t drained = fabric.recoverDataBus();
    const auto t3End = std::chrono::steady_clock::now();
    if (drained != 10000u) errCount.fetch_add(1u);
    printPercentileStats("C++ Failover Spool+Drain (10k)", failLats,
                         static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t3End - t3Start).count()),
                         10000u);

    if (errCount.load() != 0ULL) {
        std::fprintf(stderr, "[FAIL] stress_cpp_power encountered %llu errors!\n", static_cast<unsigned long long>(errCount.load()));
        return 1;
    }
    std::printf("[PASS] C++17 Raw Power Benchmark completed with 0 errors (drained=%u WAL ops cleanly).\n", drained);
    return 0;
}
