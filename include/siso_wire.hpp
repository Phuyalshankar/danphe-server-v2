#pragma once
/**
 * siso_wire.hpp — Zero-JSON Line-Delimited SISO1 Protocol for Dolphin-Server v2
 *
 * Backward-compatible with danphe-native-pro TitanSisoWire & danphe-web SISO1:
 *   S|<status>|<ok:1|0>|<engine>
 *   K|<key>|<val>
 *   N|<key>|<num>
 *   L|<key>|<1|0>
 *   B|<section> / C|<cols> / T|<types> / R|<vals>
 */

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::siso {

inline std::string escapeSiso(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '|':  out += "\\p";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(static_cast<char>(c)); break;
        }
    }
    return out;
}

inline std::vector<std::string> splitSisoLine(const std::string& line) {
    std::vector<std::string> fields;
    std::string cur;
    for (size_t i = 0; i < line.size(); ++i) {
        const char ch = line[i];
        if (ch == '\\' && i + 1 < line.size()) {
            const char nx = line[++i];
            switch (nx) {
                case '\\': cur.push_back('\\'); break;
                case 'p':  cur.push_back('|');  break;
                case 'n':  cur.push_back('\n'); break;
                case 'r':  cur.push_back('\r'); break;
                case 't':  cur.push_back('\t'); break;
                default:   cur.push_back(nx);   break;
            }
        } else if (ch == '|') {
            fields.push_back(std::move(cur));
            cur.clear();
        } else if (ch != '\r') {
            cur.push_back(ch);
        }
    }
    fields.push_back(std::move(cur));
    return fields;
}

class SisoReply {
public:
    explicit SisoReply(int statusCode = 200, bool ok = true, const std::string& engine = "dolphin-v2-dualbus") {
        buf_ = "S|" + std::to_string(statusCode) + "|" + (ok ? "1" : "0") + "|" + escapeSiso(engine) + "\n";
    }

    SisoReply& kv(const std::string& k, const std::string& v) {
        buf_ += "K|" + escapeSiso(k) + "|" + escapeSiso(v) + "\n";
        return *this;
    }

    SisoReply& num(const std::string& k, int64_t v) {
        buf_ += "N|" + escapeSiso(k) + "|" + std::to_string(v) + "\n";
        return *this;
    }

    SisoReply& flag(const std::string& k, bool v) {
        buf_ += "L|" + escapeSiso(k) + "|" + (v ? "1" : "0") + "\n";
        return *this;
    }

    SisoReply& beginTable(const std::string& section, const std::vector<std::string>& cols,
                          const std::vector<std::string>& types) {
        buf_ += "B|" + escapeSiso(section) + "\n";
        buf_ += "C";
        for (const auto& c : cols) buf_ += "|" + escapeSiso(c);
        buf_ += "\nT";
        for (const auto& t : types) buf_ += "|" + escapeSiso(t);
        buf_ += "\n";
        return *this;
    }

    SisoReply& row(const std::vector<std::string>& vals) {
        buf_ += "R";
        for (const auto& v : vals) buf_ += "|" + escapeSiso(v);
        buf_ += "\n";
        return *this;
    }

    const std::string& str() const noexcept { return buf_; }

private:
    std::string buf_;
};

struct SisoTypedItem {
    char        kind = 'K'; // 'K' = string, 'N' = int64/number, 'L' = bool
    std::string key;
    std::string val;
};

inline std::vector<SisoTypedItem> parseSisoTypedList(const std::string& payload) {
    std::vector<SisoTypedItem> items;
    size_t start = 0;
    while (start < payload.size()) {
        size_t nl = payload.find('\n', start);
        if (nl == std::string::npos) nl = payload.size();
        const std::string line = payload.substr(start, nl - start);
        start = nl + 1;
        if (line.empty()) continue;
        const auto parts = splitSisoLine(line);
        if (parts.size() >= 3u && (parts[0] == "K" || parts[0] == "N" || parts[0] == "L")) {
            items.push_back(SisoTypedItem{parts[0][0], parts[1], parts[2]});
        }
    }
    return items;
}

inline std::unordered_map<std::string, std::string> parseSisoKv(const std::string& payload) {
    std::unordered_map<std::string, std::string> kv;
    for (const auto& it : parseSisoTypedList(payload)) kv[it.key] = it.val;
    return kv;
}

} // namespace dolphin::siso
