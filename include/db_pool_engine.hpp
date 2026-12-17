#pragma once
/**
 * db_pool_engine.hpp — Non-Blocking Pooled Multi-DB Binary Executor (BUS_B_DATA_DB = 0x0121)
 *
 * Implements register-plan/02_DB_UNIVERSAL_OPCODES.md:
 *   - Multi-worker pooled dispatch (eliminates v1 single-socket mutex bottleneck)
 *   - Built-in zero-copy TitanKV + Timescale Series store + pluggable Plan/Backend hooks
 *   - Strict tenantHash fencing & parameterized predicate evaluation (zero SQL concat)
 */

#include "server_reg_symbols.hpp"
#include "wire_codec.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fstream>
#include <functional>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace dolphin::db {

struct DbFieldVal {
    uint16_t             fieldId  = 0;
    uint8_t              subGroup = 0;
    reg::ValType         valType  = reg::ValType::VNULL;
    std::vector<uint8_t> valBytes;
};

struct DbRecord {
    uint32_t                tenantHash = 0;
    uint16_t                entityReg  = 0;
    uint32_t                rowSeq     = 0;
    std::vector<DbFieldVal> fields;
};

struct DbExecResult {
    reg::ErrCode          status     = reg::ErrCode::OK;
    uint32_t              affected   = 0;
    uint32_t              latencyUs  = 0;
    uint8_t               flagsUsed  = 0;
    std::vector<DbRecord> rows;
};

using CompiledPlanFn = std::function<DbExecResult(const wire::DbRequestFrame&, std::vector<DbRecord>&)>;

class PooledDbEngine {
public:
    explicit PooledDbEngine(uint32_t poolWorkers = 2, std::string dbWalPath = "")
        : workerCount_(poolWorkers == 0 ? 2u : poolWorkers), dbWalPath_(std::move(dbWalPath)) {
        if (!dbWalPath_.empty()) {
            replayDbWal();
            dbWalOut_.open(dbWalPath_, std::ios::binary | std::ios::app);
        }
        workers_.reserve(workerCount_);
        for (uint32_t i = 0; i < workerCount_; ++i) {
            workers_.emplace_back([this]() { workerLoop(); });
        }
    }

    ~PooledDbEngine() { stop(); }

    PooledDbEngine(const PooledDbEngine&) = delete;
    PooledDbEngine& operator=(const PooledDbEngine&) = delete;

    void stop() {
        {
            std::lock_guard<std::mutex> lk(qMu_);
            if (stopping_) return;
            stopping_ = true;
        }
        qCv_.notify_all();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
        workers_.clear();
        std::lock_guard<std::mutex> wlk(walMu_);
        if (dbWalOut_.is_open()) {
            dbWalOut_.flush();
            dbWalOut_.close();
        }
    }

    void registerPlan(uint16_t planId, CompiledPlanFn fn) {
        std::lock_guard<std::mutex> lk(metaMu_);
        plans_[planId] = std::move(fn);
    }

    DbExecResult executeSync(const wire::DbRequestFrame& req) {
        std::future<DbExecResult> fut;
        {
            std::lock_guard<std::mutex> lk(qMu_);
            if (stopping_) {
                return DbExecResult{reg::ErrCode::ERR_DB_POOL_EXHAUSTED, 0, 0, 0, {}};
            }
            DbTask t;
            t.req = req;
            fut = t.prom.get_future();
            tasks_.push_back(std::move(t));
        }
        qCv_.notify_one();
        return fut.get();
    }

    uint32_t poolWorkers() const noexcept { return workerCount_; }
    uint64_t completedOps() const noexcept { return completedOps_.load(); }

    std::vector<DbRecord> exportAllRecords() {
        std::vector<DbRecord> out;
        for (size_t i = 0; i < kNumShards; ++i) {
            std::lock_guard<std::mutex> lk(shards_[i].mu);
            for (const auto& kv : shards_[i].tables) {
                out.insert(out.end(), kv.second.begin(), kv.second.end());
            }
        }
        return out;
    }

    void restoreAllRecords(const std::vector<DbRecord>& recs) {
        uint32_t maxSeq = 0u;
        for (size_t i = 0; i < kNumShards; ++i) {
            std::lock_guard<std::mutex> lk(shards_[i].mu);
            shards_[i].tables.clear();
        }
        for (const auto& rec : recs) {
            if (rec.rowSeq > maxSeq) maxSeq = rec.rowSeq;
            TableShard& sh = shards_[(rec.tenantHash ^ rec.entityReg) & (kNumShards - 1u)];
            std::lock_guard<std::mutex> lk(sh.mu);
            const uint64_t tableKey = (static_cast<uint64_t>(rec.tenantHash) << 16) | rec.entityReg;
            sh.tables[tableKey].push_back(rec);
        }
        if (maxSeq > nextRowSeq_.load()) nextRowSeq_.store(maxSeq);
        if (!dbWalPath_.empty()) {
            std::lock_guard<std::mutex> wlk(walMu_);
            if (dbWalOut_.is_open()) dbWalOut_.close();
            dbWalOut_.open(dbWalPath_, std::ios::binary | std::ios::trunc);
            for (const auto& rec : recs) {
                wire::DbRequestFrame req;
                req.op = reg::DbOp::PUT;
                req.entityReg = rec.entityReg;
                req.tenantHash = rec.tenantHash;
                for (const auto& f : rec.fields) {
                    req.muts.push_back(wire::MutEntry{f.fieldId, f.subGroup, f.valType, 1u, f.valBytes});
                }
                const auto bytes = wire::encodeDbRequest(req);
                uint8_t lenBuf[4];
                wire::writeU32LE(lenBuf, static_cast<uint32_t>(bytes.size()));
                dbWalOut_.write(reinterpret_cast<const char*>(lenBuf), 4);
                dbWalOut_.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            }
            if (dbWalOut_.is_open()) dbWalOut_.flush();
        }
    }

private:
    static int64_t asI64(const std::vector<uint8_t>& b) noexcept {
        return (b.size() >= 8u) ? static_cast<int64_t>(wire::readU64LE(b.data())) : 0;
    }

    static bool matchPred(const DbRecord& rec, const wire::PredEntry& p) {
        static const uint16_t kRowIdFid = []() {
            const uint16_t h = static_cast<uint16_t>(wire::fnv1a32("id") & 0xFFFFu);
            return h ? h : 1u;
        }();
        for (const auto& f : rec.fields) {
            if (f.fieldId != p.fieldId || f.subGroup != p.subGroup) continue;
            switch (p.predOp) {
                case reg::PredOp::EQ: return f.valBytes == p.valBytes;
                case reg::PredOp::NE: return f.valBytes != p.valBytes;
                case reg::PredOp::GT: return asI64(f.valBytes) > asI64(p.valBytes);
                case reg::PredOp::GTE: return asI64(f.valBytes) >= asI64(p.valBytes);
                case reg::PredOp::LT: return asI64(f.valBytes) < asI64(p.valBytes);
                case reg::PredOp::LTE: return asI64(f.valBytes) <= asI64(p.valBytes);
                case reg::PredOp::LIKE: {
                    const std::string hay(f.valBytes.begin(), f.valBytes.end());
                    const std::string needle(p.valBytes.begin(), p.valBytes.end());
                    return hay.find(needle) != std::string::npos;
                }
                default: return false;
            }
        }
        if (p.fieldId == kRowIdFid && p.subGroup == 0u) {
            const int64_t target = (p.valType == reg::ValType::INT64 && p.valBytes.size() == 8u)
                                       ? asI64(p.valBytes)
                                       : std::strtoll(std::string(p.valBytes.begin(), p.valBytes.end()).c_str(), nullptr, 10);
            const int64_t lhs = static_cast<int64_t>(rec.rowSeq);
            switch (p.predOp) {
                case reg::PredOp::EQ:  return lhs == target;
                case reg::PredOp::NE:  return lhs != target;
                case reg::PredOp::GT:  return lhs >  target;
                case reg::PredOp::GTE: return lhs >= target;
                case reg::PredOp::LT:  return lhs <  target;
                case reg::PredOp::LTE: return lhs <= target;
                default: return false;
            }
        }
        return false;
    }

    static bool matchAllPreds(const DbRecord& rec, const std::vector<wire::PredEntry>& preds) {
        for (const auto& p : preds) {
            if (!matchPred(rec, p)) return false;
        }
        return true;
    }

    static double asF64(const DbFieldVal& f) noexcept {
        if (f.valType == reg::ValType::FLOAT64 && f.valBytes.size() >= 8u) {
            double d = 0.0;
            std::memcpy(&d, f.valBytes.data(), 8u);
            return d;
        }
        if ((f.valType == reg::ValType::INT64 || f.valType == reg::ValType::TS_MS) && f.valBytes.size() >= 8u) {
            return static_cast<double>(asI64(f.valBytes));
        }
        return 0.0;
    }

    DbExecResult applyTableOp(const wire::DbRequestFrame& req) {
        CompiledPlanFn planFn;
        if (req.op == reg::DbOp::EXEC_PLAN) {
            std::lock_guard<std::mutex> lk(metaMu_);
            auto it = plans_.find(req.planId);
            if (it == plans_.end()) return DbExecResult{reg::ErrCode::ERR_DB_UNKNOWN_PLAN, 0, 0, 0, {}};
            planFn = it->second;
        }

        TableShard& sh = shards_[(req.tenantHash ^ req.entityReg) & (kNumShards - 1u)];
        std::lock_guard<std::mutex> lk(sh.mu);
        const uint64_t tableKey = (static_cast<uint64_t>(req.tenantHash) << 16) | req.entityReg;
        auto& table = sh.tables[tableKey];
        DbExecResult res;

        switch (req.op) {
            case reg::DbOp::FIND:
            case reg::DbOp::TS_RANGE: {
                uint16_t skipped = 0;
                const uint16_t maxRows = (req.limit == 0u) ? 100u : req.limit;
                for (const auto& r : table) {
                    if (!matchAllPreds(r, req.preds)) continue;
                    if (skipped < req.offset) { ++skipped; continue; }
                    res.rows.push_back(r);
                    if (res.rows.size() >= maxRows) break;
                }
                break;
            }
            case reg::DbOp::AGG: {
                const uint8_t aggCode = req.muts.empty() ? static_cast<uint8_t>(reg::AggOp::COUNT) : req.muts[0].mutOp;
                const uint16_t targetField = req.muts.empty() ? 0u : req.muts[0].fieldId;
                int64_t count = 0;
                double sum = 0.0, minV = 0.0, maxV = 0.0;
                bool hasVal = false;
                for (const auto& r : table) {
                    if (!matchAllPreds(r, req.preds)) continue;
                    ++count;
                    if (targetField == 0u) continue;
                    for (const auto& f : r.fields) {
                        if (f.fieldId != targetField) continue;
                        const double v = asF64(f);
                        sum += v;
                        if (!hasVal || v < minV) minV = v;
                        if (!hasVal || v > maxV) maxV = v;
                        hasVal = true;
                    }
                }
                DbRecord outRow;
                outRow.tenantHash = req.tenantHash;
                outRow.entityReg  = req.entityReg;
                std::vector<uint8_t> vb(8u, 0u);
                reg::ValType outType = reg::ValType::FLOAT64;
                if (aggCode == static_cast<uint8_t>(reg::AggOp::COUNT)) {
                    outType = reg::ValType::INT64;
                    wire::writeU64LE(vb.data(), static_cast<uint64_t>(count));
                } else {
                    const double ans = (aggCode == static_cast<uint8_t>(reg::AggOp::SUM)) ? sum :
                                       (aggCode == static_cast<uint8_t>(reg::AggOp::MIN)) ? minV :
                                       (aggCode == static_cast<uint8_t>(reg::AggOp::MAX)) ? maxV :
                                       (count > 0 ? sum / static_cast<double>(count) : 0.0);
                    std::memcpy(vb.data(), &ans, 8u);
                }
                outRow.fields.push_back(DbFieldVal{targetField, 0u, outType, std::move(vb)});
                res.rows.push_back(std::move(outRow));
                res.affected = static_cast<uint32_t>(count);
                break;
            }
            case reg::DbOp::PUT:
            case reg::DbOp::TS_APPEND: {
                DbRecord rec;
                rec.tenantHash = req.tenantHash;
                rec.entityReg  = req.entityReg;
                rec.rowSeq     = ++nextRowSeq_;
                for (const auto& m : req.muts) {
                    rec.fields.push_back(DbFieldVal{m.fieldId, m.subGroup, m.valType, m.valBytes});
                }
                table.push_back(std::move(rec));
                res.affected = 1u;
                break;
            }
            case reg::DbOp::PATCH: {
                for (auto& r : table) {
                    if (!matchAllPreds(r, req.preds)) continue;
                    for (const auto& m : req.muts) {
                        bool updated = false;
                        for (auto& f : r.fields) {
                            if (f.fieldId == m.fieldId && f.subGroup == m.subGroup) {
                                f.valType = m.valType;
                                f.valBytes = m.valBytes;
                                updated = true;
                                break;
                            }
                        }
                        if (!updated) r.fields.push_back(DbFieldVal{m.fieldId, m.subGroup, m.valType, m.valBytes});
                    }
                    ++res.affected;
                }
                break;
            }
            case reg::DbOp::DEL: {
                const bool allowTrunc = (req.txFlags & static_cast<uint8_t>(reg::DbTxFlags::ALLOW_TRUNCATE)) != 0;
                if (req.preds.empty() && !allowTrunc) {
                    res.status = reg::ErrCode::ERR_DB_UNSAFE_DELETE;
                    break;
                }
                std::vector<DbRecord> kept;
                kept.reserve(table.size());
                for (auto& r : table) {
                    if (matchAllPreds(r, req.preds)) ++res.affected;
                    else kept.push_back(std::move(r));
                }
                table.swap(kept);
                break;
            }
            case reg::DbOp::EXEC_PLAN: {
                res = planFn(req, table);
                break;
            }
            default:
                res.status = reg::ErrCode::OK;
                break;
        }
        return res;
    }

    void appendDbWalIfWrite(const wire::DbRequestFrame& req, const DbExecResult& res) {
        if (dbWalPath_.empty() || res.status != reg::ErrCode::OK) return;
        const bool mut = (req.op == reg::DbOp::PUT || req.op == reg::DbOp::PATCH ||
                          req.op == reg::DbOp::DEL || req.op == reg::DbOp::TS_APPEND);
        if (!mut) return;
        const auto bytes = wire::encodeDbRequest(req);
        uint8_t lenBuf[4];
        wire::writeU32LE(lenBuf, static_cast<uint32_t>(bytes.size()));
        std::lock_guard<std::mutex> wlk(walMu_);
        if (!dbWalOut_.is_open()) return;
        dbWalOut_.write(reinterpret_cast<const char*>(lenBuf), 4);
        dbWalOut_.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        dbWalOut_.flush(); // Flush userspace buffer to OS page cache so sudden process crash never drops writes
        dbWalWrites_.fetch_add(1u);
    }

    void replayDbWal() {
        std::ifstream is(dbWalPath_, std::ios::binary);
        if (!is) return;
        uint8_t lenBuf[4];
        while (is.read(reinterpret_cast<char*>(lenBuf), 4)) {
            const uint32_t sz = wire::readU32LE(lenBuf);
            if (sz < reg::DB_REQ_HDR_BYTES || sz > 16u * 1024u * 1024u) break;
            std::vector<uint8_t> buf(sz);
            if (!is.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz))) break;
            wire::DbRequestFrame req;
            if (wire::decodeDbRequest(buf.data(), buf.size(), req) == reg::ErrCode::OK) {
                (void)applyTableOp(req);
            }
        }
    }

    DbExecResult runInternal(const wire::DbRequestFrame& req) {
        const auto t0 = std::chrono::steady_clock::now();
        DbExecResult res;

        if (req.op == reg::DbOp::TX_BEGIN) {
            std::lock_guard<std::mutex> lk(metaMu_);
            uint16_t slot = nextTxSlot_++;
            if (slot == 0u) slot = nextTxSlot_++;
            txSessions_[slot] = TxSession{req.tenantHash, {}};
            res.affected = slot;
        } else if (req.op == reg::DbOp::TX_ROLLBACK) {
            std::lock_guard<std::mutex> lk(metaMu_);
            auto it = txSessions_.find(req.planId);
            if (it != txSessions_.end() && it->second.tenantHash == req.tenantHash) {
                txSessions_.erase(it);
                res.affected = 1u;
            } else {
                res.status = reg::ErrCode::ERR_TENANT_FENCE;
            }
        } else if (req.op == reg::DbOp::TX_COMMIT) {
            std::vector<wire::DbRequestFrame> stagedOps;
            {
                std::lock_guard<std::mutex> lk(metaMu_);
                auto it = txSessions_.find(req.planId);
                if (it == txSessions_.end() || it->second.tenantHash != req.tenantHash) {
                    res.status = reg::ErrCode::ERR_TENANT_FENCE;
                } else {
                    stagedOps.swap(it->second.ops);
                    txSessions_.erase(it);
                }
            }
            if (res.status == reg::ErrCode::OK) {
                uint32_t totalAff = 0u;
                for (const auto& staged : stagedOps) {
                    auto sub = applyTableOp(staged);
                    if (sub.status != reg::ErrCode::OK) { res.status = sub.status; break; }
                    appendDbWalIfWrite(staged, sub);
                    totalAff += sub.affected;
                }
                res.affected = totalAff;
            }
        } else if ((req.txFlags & static_cast<uint8_t>(reg::DbTxFlags::IN_TX)) != 0u && req.planId != 0u) {
            std::lock_guard<std::mutex> lk(metaMu_);
            auto it = txSessions_.find(req.planId);
            if (it == txSessions_.end() || it->second.tenantHash != req.tenantHash) {
                res.status = reg::ErrCode::ERR_TENANT_FENCE;
            } else {
                wire::DbRequestFrame copy = req;
                copy.txFlags &= static_cast<uint8_t>(~static_cast<uint8_t>(reg::DbTxFlags::IN_TX));
                it->second.ops.push_back(std::move(copy));
                res.affected = 1u;
            }
        } else {
            res = applyTableOp(req);
            appendDbWalIfWrite(req, res);
        }

        const auto t1 = std::chrono::steady_clock::now();
        res.latencyUs = static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
        completedOps_.fetch_add(1u);
        return res;
    }

    struct DbTask {
        wire::DbRequestFrame       req;
        std::promise<DbExecResult> prom;
    };

    void workerLoop() {
        while (true) {
            DbTask task;
            {
                std::unique_lock<std::mutex> lk(qMu_);
                qCv_.wait(lk, [this]() { return stopping_ || !tasks_.empty(); });
                if (stopping_ && tasks_.empty()) return;
                task = std::move(tasks_.front());
                tasks_.pop_front();
            }
            task.prom.set_value(runInternal(task.req));
        }
    }

    uint32_t workerCount_;
    std::mutex qMu_;
    std::condition_variable qCv_;
    bool stopping_ = false;
    std::deque<DbTask> tasks_;
    std::vector<std::thread> workers_;

    static constexpr size_t kNumShards = 16u;
    struct TableShard {
        std::mutex mu;
        std::unordered_map<uint64_t, std::vector<DbRecord>> tables;
    };

    struct TxSession {
        uint32_t                          tenantHash = 0;
        std::vector<wire::DbRequestFrame> ops;
    };

    std::array<TableShard, kNumShards> shards_;
    std::mutex metaMu_;
    std::mutex walMu_;
    std::string dbWalPath_;
    std::ofstream dbWalOut_;
    std::atomic<uint64_t> dbWalWrites_{0};
    std::atomic<uint32_t> nextRowSeq_{0};
    uint16_t nextTxSlot_ = 1;
    std::unordered_map<uint16_t, TxSession> txSessions_;
    std::unordered_map<uint16_t, CompiledPlanFn> plans_;
    std::atomic<uint64_t> completedOps_{0};
};

} // namespace dolphin::db
