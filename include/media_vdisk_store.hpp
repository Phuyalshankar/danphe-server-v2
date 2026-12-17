#pragma once
/**
 * media_vdisk_store.hpp — Content-Addressed Tenant-Fenced Blob Store (DISK_MEDIA = 0x0310)
 *
 * Stores binary blobs keyed strictly by (tenantHash, sha256Hex):
 *   - Enforces max size guard (default 8 MiB)
 *   - Verifies SHA-256 checksum on read
 *   - Cross-tenant blob access blocked cleanly with ERR_TENANT_FENCE / ERR_UNAUTHORIZED
 *   - Optional disk persistence directory when configured (zero memory leak)
 */

#include "crypto_lite.hpp"
#include "register_bus_store.hpp"
#include "server_reg_symbols.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::disk {

struct MediaPutResult {
    reg::ErrCode status = reg::ErrCode::OK;
    std::string  sha256Hex;
    uint32_t     sizeBytes = 0;
};

struct MediaGetResult {
    reg::ErrCode         status = reg::ErrCode::OK;
    std::vector<uint8_t> bytes;
};

class MediaVdiskStore {
public:
    explicit MediaVdiskStore(core::SharedRegisterPlane& plane, std::string diskDir = "",
                             size_t maxBlobBytes = 8u * 1024u * 1024u)
        : plane_(plane), diskDir_(std::move(diskDir)), maxBlobBytes_(maxBlobBytes) {
        if (!diskDir_.empty()) {
            std::filesystem::create_directories(diskDir_);
        }
    }

    MediaPutResult putBlob(uint32_t tenantHash, const uint8_t* data, size_t len) {
        if (len == 0u || len > maxBlobBytes_ || data == nullptr) {
            return MediaPutResult{reg::ErrCode::ERR_FRAME_TRUNCATED, "", 0u};
        }
        const auto digest = crypto::sha256(data, len);
        const std::string hex = crypto::toHexLower(digest.data(), digest.size());
        const std::string key = makeKey(tenantHash, hex);

        {
            std::lock_guard<std::mutex> lk(mu_);
            if (diskDir_.empty()) {
                memBlobs_[key].assign(data, data + len);
            } else {
                const std::string fp = diskDir_ + "/" + key + ".bin";
                std::ofstream os(fp, std::ios::binary | std::ios::trunc);
                if (!os) return MediaPutResult{reg::ErrCode::ERR_DB_POOL_EXHAUSTED, "", 0u};
                os.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
            }
            owners_[hex] = tenantHash;
            ++blobCount_;
        }

        plane_.writeScalar(reg::DOMAIN_SYSTEM, reg::DISK_MEDIA, 0, 0, static_cast<int64_t>(blobCount_), false);
        return MediaPutResult{reg::ErrCode::OK, hex, static_cast<uint32_t>(len)};
    }

    MediaGetResult getBlob(uint32_t callerTenantHash, const std::string& sha256Hex) const {
        if (sha256Hex.size() != 64u) return MediaGetResult{reg::ErrCode::ERR_BAD_MAGIC, {}};
        std::lock_guard<std::mutex> lk(mu_);

        const std::string key = makeKey(callerTenantHash, sha256Hex);
        std::vector<uint8_t> outBytes;
        if (diskDir_.empty()) {
            auto it = memBlobs_.find(key);
            if (it == memBlobs_.end()) {
                const bool existsOtherTenant = (owners_.find(sha256Hex) != owners_.end());
                return MediaGetResult{existsOtherTenant ? reg::ErrCode::ERR_TENANT_FENCE : reg::ErrCode::ERR_DB_UNKNOWN_ENTITY, {}};
            }
            outBytes = it->second;
        } else {
            const std::string fp = diskDir_ + "/" + key + ".bin";
            std::ifstream is(fp, std::ios::binary | std::ios::ate);
            if (!is) {
                const bool existsOtherTenant = (owners_.find(sha256Hex) != owners_.end());
                return MediaGetResult{existsOtherTenant ? reg::ErrCode::ERR_TENANT_FENCE : reg::ErrCode::ERR_DB_UNKNOWN_ENTITY, {}};
            }
            const auto sz = is.tellg();
            is.seekg(0, std::ios::beg);
            outBytes.resize(static_cast<size_t>(sz));
            is.read(reinterpret_cast<char*>(outBytes.data()), sz);
        }

        // Verify SHA-256 content integrity on read
        const auto check = crypto::sha256(outBytes.data(), outBytes.size());
        if (!crypto::constantTimeEqStr(crypto::toHexLower(check.data(), check.size()), sha256Hex)) {
            return MediaGetResult{reg::ErrCode::ERR_CRC_MISMATCH, {}};
        }
        return MediaGetResult{reg::ErrCode::OK, std::move(outBytes)};
    }

private:
    static std::string makeKey(uint32_t tenantHash, const std::string& shaHex) {
        return std::to_string(tenantHash) + "_" + shaHex;
    }

    core::SharedRegisterPlane& plane_;
    std::string diskDir_;
    size_t maxBlobBytes_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::vector<uint8_t>> memBlobs_;
    std::unordered_map<std::string, uint32_t> owners_;
    uint64_t blobCount_ = 0;
};

} // namespace dolphin::disk
