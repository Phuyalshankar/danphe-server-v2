/**
 * test_dual_bus_core.cpp — Comprehensive C++17 Verification for Dolphin-Server v2
 *
 * Verifies:
 *   1. Fixed Register Shared Plane + 64-bit addressing + Crash-safe WAL replay
 *   2. Zero-JSON Binary AuthClaims Token + Rate Limit + RBAC + Non-Bypassable Tenant Fence
 *   3. Wire Contract Corruption Rejections (.dpk2 CRC, non-zero reserved bytes, unsafe DEL)
 *   4. Dual-Bus Mutual Failover:
 *        - Trip BUS_B_DATA_DB -> reads flow via BUS_SHARED_MIRROR & writes spool to BUS_WAL_SPOOL
 *        - Recover BUS_B_DATA_DB -> queued WAL spool drains cleanly into DB pool!
 *        - Trip BUS_A_SERVER_CTRL -> critical ACT_SAVE fails over via BUS_B shared lane!
 *   5. Action Idempotency (double submit skipped) + Conflict detection + RX seq replay
 *   6. Legacy v1 Parity (scrypt N=16384 + TitanPatro Bikram Sambat)
 */

#include "dual_bus_fabric.hpp"
#include "edge_http_codec.hpp"
#include "slot_registry.hpp"
#include "titan_patro.hpp"

#include <cassert>
#include <cstdio>
#include <vector>

using namespace dolphin;

static wire::DbRequestFrame makePutStudent(uint32_t tenantHash, uint16_t entityReg, const std::string& name) {
    wire::DbRequestFrame r;
    r.op         = reg::DbOp::PUT;
    r.adapter    = reg::DbAdapter::TITAN_KV;
    r.entityReg  = entityReg;
    r.tenantHash = tenantHash;
    r.txFlags    = static_cast<uint8_t>(reg::DbTxFlags::EMIT_RX_DELTA);

    wire::MutEntry m;
    m.fieldId = static_cast<uint16_t>(wire::fnv1a32("name") & 0xFFFFu);
    m.valType = reg::ValType::STRING;
    m.valBytes.assign(name.begin(), name.end());
    r.muts.push_back(std::move(m));
    return r;
}

int main() {
    const std::string walPath = "build/test_v2_dual_bus.wal";
    std::remove(walPath.c_str());

    const uint32_t sch001 = wire::fnv1a32("sch001");
    const uint32_t sch002 = wire::fnv1a32("sch002");
    const uint16_t studentsReg = static_cast<uint16_t>(
        reg::BANK_ENTITY_MIN + (wire::fnv1a32("students") % (reg::BANK_ENTITY_MAX - reg::BANK_ENTITY_MIN + 1u)));

    // 1. Wire Contract & Corruption Rejections
    {
        const uint8_t sample[5] = {1, 2, 3, 4, 5};
        auto dpk = wire::encodeDpk2(wire::Dpk2Header{1, 2, 1, 5, 0}, sample, 5);
        wire::Dpk2Header dh;
        assert(wire::decodeDpk2Header(dpk.data(), dpk.size(), dh) == reg::ErrCode::OK);

        dpk.back() ^= 0xFFu; // Flip CRC byte
        assert(wire::decodeDpk2Header(dpk.data(), dpk.size(), dh) == reg::ErrCode::ERR_CRC_MISMATCH);

        auto t64 = wire::encodeTitanOpcode64(wire::TitanOpcode64Frame{reg::DOMAIN_SHARED_MIN + 1u, reg::DB_CTRL});
        t64[29] = 0x55u; // Non-zero reserved byte MUST fail
        wire::TitanOpcode64Frame t64Out;
        assert(wire::decodeTitanOpcode64(t64.data(), t64.size(), t64Out) == reg::ErrCode::ERR_BAD_VERSION_RSVD);
    }

    // 2. Crypto Zero-JSON Binary Token + scrypt + Patro Parity
    const std::string secret = "super-strong-v2-hmac-secret";
    wire::AuthClaims adminClaims{101ULL, sch001, security::ROLE_ADMIN, 0xFFULL, 0ULL, 1000u, 2000u, 1u};
    const std::string tok = crypto::signBinaryClaimsToken(adminClaims, secret);
    wire::AuthClaims parsedClaims;
    assert(crypto::verifyBinaryClaimsToken(tok, secret, 1500u, parsedClaims) == reg::ErrCode::OK);
    assert(parsedClaims.userId == 101ULL && parsedClaims.tenantHash == sch001);
    assert(crypto::verifyBinaryClaimsToken(tok, secret, 2500u, parsedClaims) == reg::ErrCode::ERR_TOKEN_EXPIRED);

    const std::string stored = crypto::hashScryptStored("danphe#2083");
    assert(crypto::verifyScryptStored("danphe#2083", stored));
    assert(!crypto::verifyScryptStored("wrong", stored));

    assert(patro::formatBs(patro::fromAD(2023, 4, 15)) == "2080-01-01");

    // 3. Boot Dual-Bus Fabric + Pooled DB + RBAC
    {
        core::SharedRegisterPlane plane(walPath);
        security::AuthRbacGate auth(plane, secret, 60u, 5u);
        db::PooledDbEngine dbPool(4);
        fabric::DualBusFabric bus(plane, auth, dbPool);

        // Enforce rate-limit on BUS_A
        for (int i = 0; i < 5; ++i) assert(auth.checkRateLimit("10.0.0.1", 1500u));
        assert(!auth.checkRateLimit("10.0.0.1", 1501u));

        // RBAC + Non-bypassable Tenant Fence BEFORE hitting DB
        wire::AuthClaims viewer{202ULL, sch001, security::ROLE_VIEWER, 0ULL, 0ULL, 1000u, 2000u, 1u};
        assert(bus.executeDb(viewer, makePutStudent(sch001, studentsReg, "Sita")).status == reg::ErrCode::ERR_UNAUTHORIZED);
        assert(bus.executeDb(adminClaims, makePutStudent(sch002, studentsReg, "CrossTenant")).status == reg::ErrCode::ERR_TENANT_FENCE);

        // Unsafe unfiltered DEL blocked
        wire::DbRequestFrame badDel;
        badDel.op = reg::DbOp::DEL;
        badDel.entityReg = studentsReg;
        badDel.tenantHash = sch001;
        assert(bus.executeDb(adminClaims, badDel).status == reg::ErrCode::ERR_DB_UNSAFE_DELETE);

        // Normal Healthy Write -> BUS_B + Shared Mirror + WAL
        assert(bus.executeDb(adminClaims, makePutStudent(sch001, studentsReg, "Aarav")).status == reg::ErrCode::OK);

        // Verify Healthy Read
        wire::DbRequestFrame findAll;
        findAll.op = reg::DbOp::FIND;
        findAll.entityReg = studentsReg;
        findAll.tenantHash = sch001;
        auto r0 = bus.executeDb(viewer, findAll);
        assert(r0.status == reg::ErrCode::OK && r0.rows.size() == 1u);

        // 4. FAULT INJECTION #1: Break BUS_B_DATA_DB!
        bus.tripDataBus();
        assert(bus.dataBusState() == reg::BusState::OPEN_FAILOVER);

        // Write during DB Bus outage -> spools cleanly into BUS_WAL_SPOOL via BUS_A + updates Mirror!
        auto wFail = bus.executeDb(adminClaims, makePutStudent(sch001, studentsReg, "Bikram"));
        assert(wFail.status == reg::ErrCode::OK);
        assert((wFail.flagsUsed & static_cast<uint8_t>(reg::DbTxFlags::SPOOLED_TO_WAL)) != 0u);
        assert(bus.spooledWalDepth() == 1u);

        // Read during DB Bus outage -> flows seamlessly from BUS_SHARED_MIRROR (sees both Aarav + Bikram!)
        auto rFail = bus.executeDb(viewer, findAll);
        assert(rFail.status == reg::ErrCode::OK && rFail.rows.size() == 2u);
        assert((rFail.flagsUsed & static_cast<uint8_t>(reg::DbTxFlags::SERVED_VIA_MIRROR)) != 0u);

        // Recover BUS_B_DATA_DB -> auto-drains spooled WAL into DB Pool!
        const uint32_t drained = bus.recoverDataBus();
        assert(drained == 1u && bus.spooledWalDepth() == 0u);
        assert(bus.dataBusState() == reg::BusState::HEALTHY);

        auto rRec = bus.executeDb(viewer, findAll);
        assert(rRec.status == reg::ErrCode::OK && rRec.rows.size() == 2u);

        // 5. FAULT INJECTION #2: Break BUS_A_SERVER_CTRL!
        bus.tripControlBus();
        assert(bus.controlBusState() == reg::BusState::OPEN_FAILOVER);

        // Critical ACT_SAVE fails over automatically onto BUS_B shared lane!
        wire::ActionFrame actSave{reg::ActionOpcode::ACT_SAVE, studentsReg, 0u, sch001, 55u, 7777u};
        wire::MutEntry mName;
        mName.fieldId = 12u;
        mName.valType = reg::ValType::STRING;
        const std::string nm = "Nisha";
        mName.valBytes.assign(nm.begin(), nm.end());
        auto actOut = bus.executeAction(adminClaims, actSave, {mName});
        assert(actOut.status == reg::ErrCode::OK && actOut.routedVia == reg::BusChannel::DATA_DB);

        bus.recoverControlBus();

        // Idempotency Replay vs Conflict Test
        auto actDup = bus.executeAction(adminClaims, actSave, {mName});
        assert(actDup.status == reg::ErrCode::OK && actDup.fromIdemCache);

        wire::MutEntry mDiff = mName;
        mDiff.valBytes.push_back('!');
        auto actConflict = bus.executeAction(adminClaims, actSave, {mDiff});
        assert(actConflict.status == reg::ErrCode::ERR_ACTION_IDEM_CONFLICT);

        // 6. Verify Atomic ACT_MOV, Atomic ACT_SWAP & Opt-In SlotModulator
        const uint32_t sDom = reg::DOMAIN_SHARED_MIN + (sch001 & 0xFFFFu);
        bool modFired = false;
        plane.bindModulator(studentsReg, 5u, [&](uint32_t dom, uint16_t /*r*/, uint8_t /*s*/, uint8_t /*sl*/, int64_t val) {
            if (val > 80) {
                modFired = true;
                plane.writeScalar(dom, reg::NOTIF_POST, 0u, 1u, 1, false);
            }
        });
        plane.writeScalar(sDom, studentsReg, 0u, 5u, 95, false);
        assert(modFired);
        core::RegValue notifVal;
        assert(plane.readReg(sDom, reg::NOTIF_POST, 0u, 1u, notifVal) && notifVal.scalar == 1);

        plane.writeScalar(sDom, studentsReg, 0u, 2u, 200, false);
        const uint32_t movTarget = (static_cast<uint32_t>(studentsReg) << 16) | 3u;
        wire::ActionFrame actMov{reg::ActionOpcode::ACT_MOV, studentsReg, 2u, sch001, movTarget, 8801u};
        assert(bus.executeAction(adminClaims, actMov).status == reg::ErrCode::OK);
        core::RegValue vOld, vNew;
        assert(!plane.readReg(sDom, studentsReg, 0u, 2u, vOld));
        assert(plane.readReg(sDom, studentsReg, 0u, 3u, vNew) && vNew.scalar == 200);

        plane.writeScalar(sDom, studentsReg, 0u, 4u, 400, false);
        const uint32_t swapTarget = (static_cast<uint32_t>(studentsReg) << 16) | 4u;
        wire::ActionFrame actSwap{reg::ActionOpcode::ACT_SWAP, studentsReg, 3u, sch001, swapTarget, 8802u};
        assert(bus.executeAction(adminClaims, actSwap).status == reg::ErrCode::OK);
        core::RegValue s3, s4;
        assert(plane.readReg(sDom, studentsReg, 0u, 3u, s3) && s3.scalar == 400);
        assert(plane.readReg(sDom, studentsReg, 0u, 4u, s4) && s4.scalar == 200);

        // 7. Verify C++ PooledDbEngine ACID TX_BEGIN/ROLLBACK/COMMIT & AGG SUM
        {
            wire::DbRequestFrame txBegin;
            txBegin.op = reg::DbOp::TX_BEGIN;
            txBegin.entityReg = studentsReg;
            txBegin.tenantHash = sch001;
            auto bRes = bus.executeDb(adminClaims, txBegin);
            assert(bRes.status == reg::ErrCode::OK && bRes.affected > 0u);
            const uint16_t txSlot1 = static_cast<uint16_t>(bRes.affected);

            auto stagedPut = makePutStudent(sch001, studentsReg, "ShouldRollback");
            stagedPut.txFlags = static_cast<uint8_t>(reg::DbTxFlags::IN_TX);
            stagedPut.planId = txSlot1;
            assert(bus.executeDb(adminClaims, stagedPut).status == reg::ErrCode::OK);
            assert(bus.executeDb(viewer, findAll).rows.size() == 3u); // Dirty write NOT visible

            wire::DbRequestFrame txRb;
            txRb.op = reg::DbOp::TX_ROLLBACK;
            txRb.entityReg = studentsReg;
            txRb.planId = txSlot1;
            txRb.tenantHash = sch001;
            assert(bus.executeDb(adminClaims, txRb).status == reg::ErrCode::OK);
            assert(bus.executeDb(viewer, findAll).rows.size() == 3u); // Rolled back cleanly

            auto bRes2 = bus.executeDb(adminClaims, txBegin);
            const uint16_t txSlot2 = static_cast<uint16_t>(bRes2.affected);
            auto commitPut = makePutStudent(sch001, studentsReg, "CommittedTx");
            commitPut.txFlags = static_cast<uint8_t>(reg::DbTxFlags::IN_TX);
            commitPut.planId = txSlot2;
            assert(bus.executeDb(adminClaims, commitPut).status == reg::ErrCode::OK);

            wire::DbRequestFrame txCm;
            txCm.op = reg::DbOp::TX_COMMIT;
            txCm.entityReg = studentsReg;
            txCm.planId = txSlot2;
            txCm.tenantHash = sch001;
            assert(bus.executeDb(adminClaims, txCm).status == reg::ErrCode::OK);
            assert(bus.executeDb(viewer, findAll).rows.size() == 4u);

            wire::DbRequestFrame aggReq;
            aggReq.op = reg::DbOp::AGG;
            aggReq.entityReg = studentsReg;
            aggReq.tenantHash = sch001;
            auto aggRes = bus.executeDb(viewer, aggReq);
            assert(aggRes.status == reg::ErrCode::OK && aggRes.rows.size() == 1u);
            assert(wire::readU64LE(aggRes.rows[0].fields[0].valBytes.data()) == 4u);
        }

        // 8. Verify RX Sequence Replay Ring catches missed deltas cleanly
        std::vector<core::RxDeltaEntry> deltas;
        assert(plane.collectRxSince(sch001, studentsReg, 0u, deltas) == reg::ErrCode::OK);
        assert(!deltas.empty());
    }

    // 9. Restart WAL Crash-Replay Verification
    core::SharedRegisterPlane planeRestart(walPath);
    core::RegValue rv;
    assert(planeRestart.readReg(reg::DOMAIN_SHARED_MIN + (sch001 & 0xFFFFu), reg::BUS_WAL_SPOOL, 0, 0, rv));
    assert(rv.scalar >= 1);

    // 10. 3-Tier SlotRegistry ("Hajurba -> Chhora -> Nati"), Collision Guards & Edge HTTP Size Guard
    {
        auto makeSlot = [](uint8_t busId, uint16_t dom, uint8_t sub, uint8_t sl, uint16_t regId, const char* nm) {
            core::SlotDescriptor d;
            d.busId = busId; d.domainReg = dom; d.subGroup = sub; d.slotId = sl;
            d.entityReg = regId; d.name = nm;
            return d;
        };
        core::SlotRegistry regTree;
        std::string errMsg;
        assert(regTree.registerSlot(makeSlot(0u, 0x1001u, 1u, 1u, 0x1234u, "alpha_items"), &errMsg));
        assert(regTree.findByEntity(0u, 0x1234u) != nullptr);
        assert(regTree.findByAddress(0u, 0x1001u, 1u, 1u) != nullptr);
        assert(regTree.findByName(0u, "alpha_items") != nullptr);

        // Collision: app slot inside fixed system bank (< 0x1000) MUST fail
        assert(!regTree.registerSlot(makeSlot(0u, 0x1001u, 1u, 2u, reg::AUTH_RBAC, "bad_sys_overwrite"), &errMsg));

        // Collision: duplicate (busId, domain, subGroup, slotId) MUST fail
        assert(!regTree.registerSlot(makeSlot(0u, 0x1001u, 1u, 1u, 0x1235u, "beta_items"), &errMsg));

        // Collision: duplicate entityReg MUST fail
        assert(!regTree.registerSlot(makeSlot(0u, 0x1001u, 1u, 3u, 0x1234u, "gamma_items"), &errMsg));

        // Multi-Parent busId=1 isolation allows independent address namespace cleanly
        assert(regTree.registerSlot(makeSlot(1u, 0x1001u, 1u, 1u, 0x1234u, "alpha_items"), &errMsg));
        assert(regTree.size() == 2u);
        assert(regTree.rejectedCount() == 3u);

        // Edge HTTP codec DoS Content-Length bounds guard
        edge::HttpRequest parsed;
        size_t consumed = 0;
        const std::string hugeHdr = "POST /siso HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n";
        assert(edge::tryParseHttpRequestEx(hugeHdr, parsed, consumed) == edge::HttpParseStatus::TOO_LARGE);
        const std::string badCl = "POST /siso HTTP/1.1\r\nContent-Length: 12xyz\r\n\r\n";
        assert(edge::tryParseHttpRequestEx(badCl, parsed, consumed) == edge::HttpParseStatus::BAD_REQUEST);
    }

    std::printf("[PASS] Dolphin-Server v2 C++17 Dual-Bus Core Test succeeded (Failover + Mirror + RBAC + WAL + Patro + SlotRegistry).\n");
    return 0;
}
