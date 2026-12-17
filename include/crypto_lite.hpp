#pragma once
/**
 * crypto_lite.hpp — Zero-JSON C++17 Crypto & Binary Claims Tokens
 *
 * Parity with v1 SHA-1, SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, scrypt (N=16384,r=8,p=1), Base64URL.
 * Hardened in v2: ZERO JSON in tokens! Signs & verifies 48B binary AuthClaims + HMAC-SHA256.
 */

#include "wire_codec.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <random>
#include <string>
#include <vector>

namespace dolphin::crypto {

inline uint32_t rotl32(uint32_t v, unsigned n) noexcept { return (v << n) | (v >> (32u - n)); }
inline uint32_t rotr32(uint32_t v, unsigned n) noexcept { return (v >> n) | (v << (32u - n)); }

inline std::array<uint8_t, 20> sha1(const uint8_t* data, size_t len) {
    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0u);
    const uint64_t bitLen = static_cast<uint64_t>(len) * 8u;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFFu));

    for (size_t off = 0; off < msg.size(); off += 64u) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) {
            const size_t p = off + static_cast<size_t>(i) * 4u;
            w[i] = (static_cast<uint32_t>(msg[p]) << 24) | (static_cast<uint32_t>(msg[p + 1]) << 16) |
                   (static_cast<uint32_t>(msg[p + 2]) << 8) | static_cast<uint32_t>(msg[p + 3]);
        }
        for (int i = 16; i < 80; ++i) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d;            k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else             { f = b ^ c ^ d;            k = 0xCA62C1D6u; }
            const uint32_t temp = rotl32(a, 5u) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30u); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    std::array<uint8_t, 20> out{};
    const uint32_t hs[5] = { h0, h1, h2, h3, h4 };
    for (int i = 0; i < 5; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((hs[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((hs[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((hs[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>(hs[i] & 0xFFu);
    }
    return out;
}

inline std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    static constexpr uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0u);
    const uint64_t bitLen = static_cast<uint64_t>(len) * 8u;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFFu));

    for (size_t off = 0; off < msg.size(); off += 64u) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            const size_t p = off + static_cast<size_t>(i) * 4u;
            w[i] = (static_cast<uint32_t>(msg[p]) << 24) | (static_cast<uint32_t>(msg[p + 1]) << 16) |
                   (static_cast<uint32_t>(msg[p + 2]) << 8) | static_cast<uint32_t>(msg[p + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7u) ^ rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17u) ^ rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            const uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
    return out;
}

inline std::array<uint8_t, 32> hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen) {
    uint8_t kPad[64]{};
    if (keyLen > 64u) {
        const auto hk = sha256(key, keyLen);
        std::memcpy(kPad, hk.data(), 32u);
    } else if (keyLen > 0u) {
        std::memcpy(kPad, key, keyLen);
    }
    std::vector<uint8_t> inner(64u + dataLen);
    std::vector<uint8_t> outer(64u + 32u);
    for (size_t i = 0; i < 64u; ++i) {
        inner[i] = static_cast<uint8_t>(kPad[i] ^ 0x36u);
        outer[i] = static_cast<uint8_t>(kPad[i] ^ 0x5Cu);
    }
    if (dataLen > 0u) std::memcpy(inner.data() + 64u, data, dataLen);
    const auto ih = sha256(inner.data(), inner.size());
    std::memcpy(outer.data() + 64u, ih.data(), 32u);
    return sha256(outer.data(), outer.size());
}

inline void pbkdf2HmacSha256(const uint8_t* pass, size_t passLen,
                              const uint8_t* salt, size_t saltLen,
                              uint32_t iterations, uint8_t* out, size_t dkLen) {
    size_t pos = 0;
    uint32_t blk = 1;
    std::vector<uint8_t> sBuf(saltLen + 4u);
    if (saltLen > 0u) std::memcpy(sBuf.data(), salt, saltLen);
    while (pos < dkLen) {
        sBuf[saltLen + 0] = static_cast<uint8_t>((blk >> 24) & 0xFFu);
        sBuf[saltLen + 1] = static_cast<uint8_t>((blk >> 16) & 0xFFu);
        sBuf[saltLen + 2] = static_cast<uint8_t>((blk >> 8) & 0xFFu);
        sBuf[saltLen + 3] = static_cast<uint8_t>(blk & 0xFFu);
        auto u = hmacSha256(pass, passLen, sBuf.data(), sBuf.size());
        auto t = u;
        for (uint32_t it = 1; it < iterations; ++it) {
            u = hmacSha256(pass, passLen, u.data(), 32u);
            for (size_t k = 0; k < 32u; ++k) t[k] ^= u[k];
        }
        const size_t take = std::min<size_t>(32u, dkLen - pos);
        std::memcpy(out + pos, t.data(), take);
        pos += take;
        ++blk;
    }
}

namespace scrypt_detail {
inline void salsa20_8(uint32_t B[16]) noexcept {
    uint32_t x[16];
    for (int i = 0; i < 16; ++i) x[i] = B[i];
    for (int i = 0; i < 8; i += 2) {
        auto R = [](uint32_t a, unsigned b) noexcept -> uint32_t { return (a << b) | (a >> (32u - b)); };
        x[ 4] ^= R(x[ 0]+x[12], 7); x[ 8] ^= R(x[ 4]+x[ 0], 9); x[12] ^= R(x[ 8]+x[ 4],13); x[ 0] ^= R(x[12]+x[ 8],18);
        x[ 9] ^= R(x[ 5]+x[ 1], 7); x[13] ^= R(x[ 9]+x[ 5], 9); x[ 1] ^= R(x[13]+x[ 9],13); x[ 5] ^= R(x[ 1]+x[13],18);
        x[14] ^= R(x[10]+x[ 6], 7); x[ 2] ^= R(x[14]+x[10], 9); x[ 6] ^= R(x[ 2]+x[14],13); x[10] ^= R(x[ 6]+x[ 2],18);
        x[ 3] ^= R(x[15]+x[11], 7); x[ 7] ^= R(x[ 3]+x[15], 9); x[11] ^= R(x[ 7]+x[ 3],13); x[15] ^= R(x[11]+x[ 7],18);
        x[ 1] ^= R(x[ 0]+x[ 3], 7); x[ 2] ^= R(x[ 1]+x[ 0], 9); x[ 3] ^= R(x[ 2]+x[ 1],13); x[ 0] ^= R(x[ 3]+x[ 2],18);
        x[ 6] ^= R(x[ 5]+x[ 4], 7); x[ 7] ^= R(x[ 6]+x[ 5], 9); x[ 4] ^= R(x[ 7]+x[ 6],13); x[ 5] ^= R(x[ 4]+x[ 7],18);
        x[11] ^= R(x[10]+x[ 9], 7); x[ 8] ^= R(x[11]+x[10], 9); x[ 9] ^= R(x[ 8]+x[11],13); x[10] ^= R(x[ 9]+x[ 8],18);
        x[12] ^= R(x[15]+x[14], 7); x[13] ^= R(x[12]+x[15], 9); x[14] ^= R(x[13]+x[12],13); x[15] ^= R(x[14]+x[13],18);
    }
    for (int i = 0; i < 16; ++i) B[i] += x[i];
}
} // namespace scrypt_detail

inline std::vector<uint8_t> scryptDefault64(const std::string& pass, const std::string& saltUtf8) {
    constexpr uint32_t N = 16384u, r = 8u;
    constexpr size_t blockWords = 32u * r;
    std::vector<uint8_t> bBytes(blockWords * 4u);
    pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(pass.data()), pass.size(),
                     reinterpret_cast<const uint8_t*>(saltUtf8.data()), saltUtf8.size(),
                     1u, bBytes.data(), bBytes.size());

    std::vector<uint32_t> X(blockWords), Y(blockWords);
    for (size_t i = 0; i < blockWords; ++i) {
        X[i] = wire::readU32LE(&bBytes[i * 4]);
    }
    auto blockMix = [&](const std::vector<uint32_t>& in, std::vector<uint32_t>& out) {
        uint32_t T[16];
        for (int k = 0; k < 16; ++k) T[k] = in[(2u * r - 1u) * 16u + k];
        for (uint32_t i = 0; i < 2u * r; ++i) {
            for (int k = 0; k < 16; ++k) T[k] ^= in[i * 16u + k];
            scrypt_detail::salsa20_8(T);
            const size_t dstIdx = (i & 1u) ? (r + (i >> 1)) : (i >> 1);
            for (int k = 0; k < 16; ++k) out[dstIdx * 16u + k] = T[k];
        }
    };
    std::vector<uint32_t> V(static_cast<size_t>(N) * blockWords);
    for (uint32_t i = 0; i < N; ++i) {
        std::memcpy(&V[static_cast<size_t>(i) * blockWords], X.data(), blockWords * 4u);
        blockMix(X, Y);
        X.swap(Y);
    }
    for (uint32_t i = 0; i < N; ++i) {
        const uint32_t j = X[(2u * r - 1u) * 16u] & (N - 1u);
        const uint32_t* vj = &V[static_cast<size_t>(j) * blockWords];
        for (size_t k = 0; k < blockWords; ++k) X[k] ^= vj[k];
        blockMix(X, Y);
        X.swap(Y);
    }
    for (size_t i = 0; i < blockWords; ++i) wire::writeU32LE(&bBytes[i * 4], X[i]);
    std::vector<uint8_t> dk(64u);
    pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(pass.data()), pass.size(),
                     bBytes.data(), bBytes.size(), 1u, dk.data(), 64u);
    return dk;
}

inline std::string toHexLower(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2u);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(HEX[(data[i] >> 4) & 0x0Fu]);
        out.push_back(HEX[data[i] & 0x0Fu]);
    }
    return out;
}

inline bool constantTimeEqStr(const std::string& a, const std::string& b) noexcept {
    uint8_t diff = (a.size() == b.size()) ? 0u : 1u;
    const size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0u;
}

inline std::string hashScryptStored(const std::string& password) {
    std::random_device rd;
    uint8_t raw[16];
    for (int i = 0; i < 16; ++i) raw[i] = static_cast<uint8_t>(rd() & 0xFFu);
    const std::string salt = toHexLower(raw, sizeof(raw));
    const auto dk = scryptDefault64(password, salt);
    return "scrypt:" + salt + ":" + toHexLower(dk.data(), dk.size());
}

inline bool verifyScryptStored(const std::string& password, const std::string& stored) {
    if (stored.rfind("scrypt:", 0) != 0) return false;
    const size_t p1 = stored.find(':', 7);
    if (p1 == std::string::npos) return false;
    const std::string salt = stored.substr(7, p1 - 7);
    const std::string expectedHex = stored.substr(p1 + 1);
    const auto dk = scryptDefault64(password, salt);
    return constantTimeEqStr(toHexLower(dk.data(), dk.size()), expectedHex);
}

inline std::string base64UrlEncode(const uint8_t* data, size_t len) {
    static constexpr char TBL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2u) / 3u) * 4u);
    for (size_t i = 0; i < len; i += 3u) {
        const uint32_t a = data[i];
        const uint32_t b = (i + 1u < len) ? data[i + 1u] : 0u;
        const uint32_t c = (i + 2u < len) ? data[i + 2u] : 0u;
        const uint32_t t = (a << 16) | (b << 8) | c;
        out.push_back(TBL[(t >> 18) & 0x3Fu]);
        out.push_back(TBL[(t >> 12) & 0x3Fu]);
        if (i + 1u < len) out.push_back(TBL[(t >> 6) & 0x3Fu]);
        if (i + 2u < len) out.push_back(TBL[t & 0x3Fu]);
    }
    return out;
}

inline std::vector<uint8_t> base64UrlDecodeBytes(const std::string& in) {
    auto valOf = [](unsigned char ch) noexcept -> int {
        if (ch >= 'A' && ch <= 'Z') return ch - 'A';
        if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
        if (ch >= '0' && ch <= '9') return ch - '0' + 52;
        if (ch == '-' || ch == '+') return 62;
        if (ch == '_' || ch == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    int val = 0, valb = -8;
    for (unsigned char ch : in) {
        if (ch == '=') break;
        const int d = valOf(ch);
        if (d == -1) continue;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

// --- Zero-JSON Binary Token: Base64URL(48B AuthClaims) + "." + Base64URL(HMAC-SHA256) ---
inline std::string signBinaryClaimsToken(const wire::AuthClaims& claims, const std::string& secret) {
    const auto bin = wire::encodeAuthClaims(claims);
    const std::string body = base64UrlEncode(bin.data(), bin.size());
    const auto mac = hmacSha256(reinterpret_cast<const uint8_t*>(secret.data()), secret.size(),
                                reinterpret_cast<const uint8_t*>(body.data()), body.size());
    return body + "." + base64UrlEncode(mac.data(), mac.size());
}

inline reg::ErrCode verifyBinaryClaimsToken(const std::string& token, const std::string& secret,
                                            uint32_t nowSec, wire::AuthClaims& out) {
    if (secret.empty()) return reg::ErrCode::ERR_UNAUTHORIZED;
    const size_t dot = token.find('.');
    if (dot == std::string::npos || dot == 0) return reg::ErrCode::ERR_UNAUTHORIZED;
    const std::string body = token.substr(0, dot);
    const std::string sig = token.substr(dot + 1);
    const auto mac = hmacSha256(reinterpret_cast<const uint8_t*>(secret.data()), secret.size(),
                                reinterpret_cast<const uint8_t*>(body.data()), body.size());
    if (!constantTimeEqStr(sig, base64UrlEncode(mac.data(), mac.size()))) return reg::ErrCode::ERR_UNAUTHORIZED;

    const auto raw = base64UrlDecodeBytes(body);
    const auto decErr = wire::decodeAuthClaims(raw.data(), raw.size(), out);
    if (decErr != reg::ErrCode::OK) return decErr;
    if (out.expiresAt > 0u && nowSec >= out.expiresAt) return reg::ErrCode::ERR_TOKEN_EXPIRED;
    return reg::ErrCode::OK;
}

} // namespace dolphin::crypto
