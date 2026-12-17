#pragma once
/**
 * db_mysql_wire.hpp — Zero-Dependency C++17 Native MySQL / MariaDB Wire Client
 *
 * Speaks MariaDB/MySQL binary packet protocol over TCP (`HandshakeV10`,
 * `HandshakeResponse41` + `mysql_native_password` SHA-1 scramble using `crypto::sha1`,
 * `COM_PING`, and `COM_QUERY` result sets) using only Winsock2/POSIX sockets.
 */

#include "crypto_lite.hpp"
#include "net_socket.hpp"
#include "wire_codec.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace dolphin::db {

struct MysqlConnConfig {
    std::string host = "127.0.0.1";
    uint16_t    port = 3306;
    std::string database;
    std::string user = "root";
    std::string password;
};

inline MysqlConnConfig parseMysqlSpec(const std::string& spec) {
    // Format: host:port/db:user[:password]
    MysqlConnConfig c;
    const size_t slash = spec.find('/');
    const std::string hp = (slash == std::string::npos) ? spec : spec.substr(0, slash);
    const size_t colonHp = hp.find(':');
    if (colonHp != std::string::npos) {
        c.host = hp.substr(0, colonHp);
        c.port = static_cast<uint16_t>(std::strtoul(hp.substr(colonHp + 1).c_str(), nullptr, 10));
    } else if (!hp.empty()) {
        c.host = hp;
    }
    if (c.port == 0u) c.port = 3306u;
    if (slash != std::string::npos) {
        const std::string rest = spec.substr(slash + 1);
        const size_t c1 = rest.find(':');
        if (c1 == std::string::npos) {
            c.database = rest;
        } else {
            c.database = rest.substr(0, c1);
            const size_t c2 = rest.find(':', c1 + 1);
            if (c2 == std::string::npos) {
                c.user = rest.substr(c1 + 1);
            } else {
                c.user = rest.substr(c1 + 1, c2 - c1 - 1);
                c.password = rest.substr(c2 + 1);
            }
        }
    }
    return c;
}

inline std::string escapeSqlLiteral(const std::string& raw) {
    std::string out;
    out.reserve(raw.size() + 8u);
    out.push_back('\'');
    for (unsigned char ch : raw) {
        switch (ch) {
            case '\0': out += "\\0"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\\': out += "\\\\"; break;
            case '\'': out += "\\'"; break;
            case '"':  out += "\\\""; break;
            case 0x1A: out += "\\Z"; break;
            default:   out.push_back(static_cast<char>(ch)); break;
        }
    }
    out.push_back('\'');
    return out;
}

inline std::array<uint8_t, 20> mysqlNativeScramble(const std::string& password,
                                                   const std::vector<uint8_t>& scramble20) {
    const auto stage1 = crypto::sha1(reinterpret_cast<const uint8_t*>(password.data()), password.size());
    const auto stage2 = crypto::sha1(stage1.data(), stage1.size());
    std::vector<uint8_t> seeded;
    seeded.reserve(scramble20.size() + stage2.size());
    seeded.insert(seeded.end(), scramble20.begin(), scramble20.end());
    seeded.insert(seeded.end(), stage2.begin(), stage2.end());
    const auto digest = crypto::sha1(seeded.data(), seeded.size());
    std::array<uint8_t, 20> token{};
    for (size_t i = 0; i < 20u; ++i) token[i] = static_cast<uint8_t>(stage1[i] ^ digest[i]);
    return token;
}

class MysqlWireClient {
public:
    MysqlWireClient() = default;
    ~MysqlWireClient() { disconnect(); }

    MysqlWireClient(const MysqlWireClient&) = delete;
    MysqlWireClient& operator=(const MysqlWireClient&) = delete;

    bool connect(const MysqlConnConfig& cfg, std::string& outErr) {
        std::lock_guard<std::mutex> lk(mu_);
        disconnectLocked();
        sock_ = connectBlocking(cfg.host, cfg.port);
        if (sock_ == net::INVALID_SOCK) { outErr = "TCP connect failed"; return false; }

        uint8_t seq = 0;
        std::vector<uint8_t> pkt;
        if (!readPacket(pkt, seq) || pkt.size() < 32u || pkt[0] != 10u) {
            outErr = "Invalid MySQL HandshakeV10";
            disconnectLocked();
            return false;
        }

        size_t pos = 1u;
        while (pos < pkt.size() && pkt[pos] != 0u) ++pos;
        pos += 5u; // NUL + connection_id(4)
        if (pos + 8u > pkt.size()) { outErr = "Truncated handshake"; disconnectLocked(); return false; }
        std::vector<uint8_t> scramble(pkt.begin() + pos, pkt.begin() + pos + 8u);
        pos += 9u; // part1(8) + filler(1)
        const uint32_t serverCapsLow = (pos + 2u <= pkt.size()) ? wire::readU16LE(&pkt[pos]) : 0u;
        pos += 4u; // capLow(2) + charset(1) + status(2) wait: capLow(2)+charset(1)+status(2)=5
        pos += 1u;
        const uint32_t serverCapsHigh = (pos + 2u <= pkt.size()) ? wire::readU16LE(&pkt[pos]) : 0u;
        const uint32_t serverCaps = serverCapsLow | (serverCapsHigh << 16);
        pos += 2u;
        const uint8_t authLen = (pos < pkt.size()) ? pkt[pos] : 0u;
        pos += 11u; // authLen(1) + reserved(10)
        const size_t part2Len = (authLen > 8u) ? static_cast<size_t>(authLen - 8u) : 13u;
        if (pos + 12u <= pkt.size()) {
            const size_t take = std::min<size_t>(12u, part2Len);
            scramble.insert(scramble.end(), pkt.begin() + pos, pkt.begin() + pos + take);
        }

        uint32_t caps = 0x00000200u | 0x00008000u | 0x00000001u | 0x00080000u; // PROTOCOL_41 | SECURE_CONN | LONG_PASS | PLUGIN_AUTH
        if (!cfg.database.empty() && (serverCaps & 0x00000008u)) caps |= 0x00000008u;

        std::vector<uint8_t> resp;
        resp.resize(32u, 0u);
        wire::writeU32LE(resp.data() + 0, caps);
        wire::writeU32LE(resp.data() + 4, 16u * 1024u * 1024u);
        resp[8] = 45u; // utf8mb4
        resp.insert(resp.end(), cfg.user.begin(), cfg.user.end());
        resp.push_back(0u);
        if (cfg.password.empty()) {
            resp.push_back(0u);
        } else {
            const auto scram = mysqlNativeScramble(cfg.password, scramble);
            resp.push_back(20u);
            resp.insert(resp.end(), scram.begin(), scram.end());
        }
        if (caps & 0x00000008u) {
            resp.insert(resp.end(), cfg.database.begin(), cfg.database.end());
            resp.push_back(0u);
        }
        const std::string plug = "mysql_native_password";
        resp.insert(resp.end(), plug.begin(), plug.end());
        resp.push_back(0u);

        if (!writePacket(resp, static_cast<uint8_t>(seq + 1u))) {
            outErr = "Failed to send HandshakeResponse41";
            disconnectLocked();
            return false;
        }
        std::vector<uint8_t> authRes;
        uint8_t rseq = 0;
        if (!readPacket(authRes, rseq) || authRes.empty() || authRes[0] == 0xFFu) {
            outErr = authRes.size() > 9u ? std::string(authRes.begin() + 9, authRes.end()) : "Auth rejected";
            disconnectLocked();
            return false;
        }
        connected_ = true;
        return true;
    }

    bool ping() {
        std::lock_guard<std::mutex> lk(mu_);
        if (!connected_) return false;
        std::vector<uint8_t> cmd = { 0x0Eu };
        if (!writePacket(cmd, 0u)) return false;
        std::vector<uint8_t> rep;
        uint8_t rseq = 0;
        return readPacket(rep, rseq) && !rep.empty() && rep[0] == 0x00u;
    }

    bool queryRows(const std::string& sql,
                   std::vector<std::string>& outCols,
                   std::vector<std::vector<std::string>>& outRows,
                   std::string& outErr) {
        std::lock_guard<std::mutex> lk(mu_);
        outCols.clear();
        outRows.clear();
        if (!connected_) { outErr = "Not connected"; return false; }

        std::vector<uint8_t> cmd;
        cmd.reserve(1u + sql.size());
        cmd.push_back(0x03u);
        cmd.insert(cmd.end(), sql.begin(), sql.end());
        if (!writePacket(cmd, 0u)) { outErr = "Write failed"; return false; }

        std::vector<uint8_t> pkt;
        uint8_t seq = 0;
        if (!readPacket(pkt, seq) || pkt.empty()) { outErr = "Empty response"; return false; }
        if (pkt[0] == 0xFFu) {
            outErr = pkt.size() > 9u ? std::string(pkt.begin() + 9, pkt.end()) : "SQL ERR";
            return false;
        }
        if (pkt[0] == 0x00u) return true; // OK packet (INSERT/UPDATE/DELETE)

        size_t p = 0u;
        const uint64_t colCount = readLenEnc(pkt, p);
        for (uint64_t i = 0; i < colCount; ++i) {
            std::vector<uint8_t> colPkt;
            if (!readPacket(colPkt, seq)) return false;
            size_t cp = 0u;
            skipLenEncStr(colPkt, cp); // catalog
            skipLenEncStr(colPkt, cp); // schema
            skipLenEncStr(colPkt, cp); // table
            skipLenEncStr(colPkt, cp); // org_table
            outCols.push_back(readLenEncStr(colPkt, cp)); // name
        }
        std::vector<uint8_t> eof;
        if (!readPacket(eof, seq)) return false; // EOF after cols
        for (;;) {
            std::vector<uint8_t> rowPkt;
            if (!readPacket(rowPkt, seq) || rowPkt.empty()) break;
            if (rowPkt[0] == 0xFEu && rowPkt.size() < 9u) break;
            std::vector<std::string> row;
            size_t rp = 0u;
            for (uint64_t i = 0; i < colCount; ++i) {
                if (rp < rowPkt.size() && rowPkt[rp] == 0xFBu) { ++rp; row.push_back(""); }
                else row.push_back(readLenEncStr(rowPkt, rp));
            }
            outRows.push_back(std::move(row));
        }
        return true;
    }

    bool isConnected() const noexcept { return connected_; }
    void disconnect() { std::lock_guard<std::mutex> lk(mu_); disconnectLocked(); }

private:
    void disconnectLocked() {
        net::closeSocket(sock_);
        sock_ = net::INVALID_SOCK;
        connected_ = false;
    }

    static net::SocketHandle connectBlocking(const std::string& host, uint16_t port) {
        net::SocketHandle s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == net::INVALID_SOCK) return net::INVALID_SOCK;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
            net::closeSocket(s);
            return net::INVALID_SOCK;
        }
        if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            net::closeSocket(s);
            return net::INVALID_SOCK;
        }
        return s;
    }

    bool recvExact(uint8_t* dst, size_t n) {
        size_t got = 0u;
        while (got < n) {
            const int r = ::recv(sock_, reinterpret_cast<char*>(dst + got), static_cast<int>(n - got), 0);
            if (r <= 0) return false;
            got += static_cast<size_t>(r);
        }
        return true;
    }

    bool readPacket(std::vector<uint8_t>& out, uint8_t& outSeq) {
        uint8_t hdr[4];
        if (!recvExact(hdr, 4u)) return false;
        const uint32_t len = static_cast<uint32_t>(hdr[0]) | (static_cast<uint32_t>(hdr[1]) << 8) |
                             (static_cast<uint32_t>(hdr[2]) << 16);
        outSeq = hdr[3];
        if (len > 16u * 1024u * 1024u) return false;
        out.resize(len);
        return len == 0u ? true : recvExact(out.data(), len);
    }

    bool writePacket(const std::vector<uint8_t>& payload, uint8_t seq) {
        uint8_t hdr[4];
        const uint32_t len = static_cast<uint32_t>(payload.size());
        hdr[0] = static_cast<uint8_t>(len & 0xFFu);
        hdr[1] = static_cast<uint8_t>((len >> 8) & 0xFFu);
        hdr[2] = static_cast<uint8_t>((len >> 16) & 0xFFu);
        hdr[3] = seq;
        if (::send(sock_, reinterpret_cast<const char*>(hdr), 4, 0) != 4) return false;
        size_t sent = 0u;
        while (sent < payload.size()) {
            const int r = ::send(sock_, reinterpret_cast<const char*>(payload.data() + sent),
                                 static_cast<int>(payload.size() - sent), 0);
            if (r <= 0) return false;
            sent += static_cast<size_t>(r);
        }
        return true;
    }

    static uint64_t readLenEnc(const std::vector<uint8_t>& b, size_t& p) {
        if (p >= b.size()) return 0u;
        const uint8_t v = b[p++];
        if (v < 0xFBu) return v;
        if (v == 0xFCu && p + 2u <= b.size()) { const uint64_t r = wire::readU16LE(&b[p]); p += 2u; return r; }
        if (v == 0xFDu && p + 3u <= b.size()) {
            const uint64_t r = static_cast<uint64_t>(b[p]) | (static_cast<uint64_t>(b[p+1]) << 8) | (static_cast<uint64_t>(b[p+2]) << 16);
            p += 3u; return r;
        }
        return 0u;
    }

    static std::string readLenEncStr(const std::vector<uint8_t>& b, size_t& p) {
        const uint64_t n = readLenEnc(b, p);
        if (p + n > b.size()) { p = b.size(); return ""; }
        std::string s(b.begin() + p, b.begin() + p + n);
        p += static_cast<size_t>(n);
        return s;
    }

    static void skipLenEncStr(const std::vector<uint8_t>& b, size_t& p) {
        const uint64_t n = readLenEnc(b, p);
        p = (p + n <= b.size()) ? (p + static_cast<size_t>(n)) : b.size();
    }

    std::mutex mu_;
    net::SocketHandle sock_ = net::INVALID_SOCK;
    bool connected_ = false;
};

} // namespace dolphin::db
