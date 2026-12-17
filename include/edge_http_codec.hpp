#pragma once
/**
 * edge_http_codec.hpp — Quarantined HTTP/1.1 Edge Parser, Response Formatter & Bounds Guard
 *
 * Isolates HTTP/1.1 framing, query parsing, CORS checks, and DoS body limits
 * from the Dual-Bus Core (register-plan/04_NOTIF_WAKE_FCM_REGISTERS.md).
 */

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <unordered_map>
#include <vector>

namespace dolphin::edge {

inline constexpr size_t MAX_HTTP_HEADER_BYTES = 32u * 1024u;
inline constexpr size_t MAX_HTTP_BODY_BYTES   = 4u * 1024u * 1024u;

enum class HttpParseStatus : uint8_t {
    INCOMPLETE  = 0,
    OK          = 1,
    TOO_LARGE   = 2,
    BAD_REQUEST = 3
};

struct HttpRequest {
    std::string method;
    std::string path;
    std::string query;
    std::unordered_map<std::string, std::string> headers;
    std::string body;
};

inline std::string getQueryParam(const std::string& query, const std::string& key) {
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        if (amp == std::string::npos) amp = query.size();
        const std::string kv = query.substr(pos, amp - pos);
        const size_t eq = kv.find('=');
        if (eq != std::string::npos && kv.substr(0, eq) == key) return kv.substr(eq + 1);
        pos = amp + 1;
    }
    return "";
}

inline std::string toLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

inline HttpParseStatus tryParseHttpRequestEx(const std::string& raw, HttpRequest& out, size_t& consumedBytes,
                                             size_t maxBodyBytes = MAX_HTTP_BODY_BYTES) {
    const size_t hdrEnd = raw.find("\r\n\r\n");
    if (hdrEnd == std::string::npos) {
        return (raw.size() > MAX_HTTP_HEADER_BYTES) ? HttpParseStatus::TOO_LARGE : HttpParseStatus::INCOMPLETE;
    }
    if (hdrEnd > MAX_HTTP_HEADER_BYTES) return HttpParseStatus::TOO_LARGE;

    const size_t firstLineEnd = raw.find("\r\n");
    if (firstLineEnd == std::string::npos) return HttpParseStatus::BAD_REQUEST;
    const std::string reqLine = raw.substr(0, firstLineEnd);
    const size_t sp1 = reqLine.find(' ');
    const size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : reqLine.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) return HttpParseStatus::BAD_REQUEST;

    out.method = reqLine.substr(0, sp1);
    const std::string target = reqLine.substr(sp1 + 1, sp2 - sp1 - 1);
    const size_t qm = target.find('?');
    out.path  = (qm == std::string::npos) ? target : target.substr(0, qm);
    out.query = (qm == std::string::npos) ? "" : target.substr(qm + 1);
    out.headers.clear();

    size_t pos = firstLineEnd + 2;
    size_t contentLen = 0;
    while (pos < hdrEnd) {
        const size_t nl = raw.find("\r\n", pos);
        const std::string line = raw.substr(pos, nl - pos);
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = toLowerAscii(line.substr(0, colon));
            std::string v = line.substr(colon + 1);
            size_t b = 0;
            while (b < v.size() && (v[b] == ' ' || v[b] == '\t')) ++b;
            v = v.substr(b);
            if (k == "content-length") {
                for (char ch : v) {
                    if (ch < '0' || ch > '9') return HttpParseStatus::BAD_REQUEST;
                }
                const unsigned long long cl = std::strtoull(v.c_str(), nullptr, 10);
                if (cl > maxBodyBytes) return HttpParseStatus::TOO_LARGE;
                contentLen = static_cast<size_t>(cl);
            }
            out.headers[std::move(k)] = std::move(v);
        }
        pos = nl + 2;
    }

    const size_t totalNeeded = hdrEnd + 4 + contentLen;
    if (raw.size() < totalNeeded) return HttpParseStatus::INCOMPLETE;
    out.body = raw.substr(hdrEnd + 4, contentLen);
    consumedBytes = totalNeeded;
    return HttpParseStatus::OK;
}

inline bool tryParseHttpRequest(const std::string& raw, HttpRequest& out, size_t& consumedBytes) {
    return tryParseHttpRequestEx(raw, out, consumedBytes) == HttpParseStatus::OK;
}

inline std::string extractBearerOrKv(const HttpRequest& req,
                                     const std::unordered_map<std::string, std::string>& kv) {
    const auto it = req.headers.find("authorization");
    if (it != req.headers.end()) {
        const auto& a = it->second;
        if (a.rfind("Bearer ", 0) == 0) return a.substr(7);
    }
    const auto kit = kv.find("token");
    return (kit != kv.end()) ? kit->second : "";
}

inline bool isOriginAllowed(const std::vector<std::string>& allowedOrigins, const std::string& origin) {
    if (origin.empty()) return true;
    for (const auto& o : allowedOrigins) {
        if (o == "*" || o == origin) return true;
    }
    return false;
}

inline std::string formatHttpResponse(int code, const std::string& ctype,
                                      const std::string& body, const std::string& allowOrigin,
                                      bool gzip = false) {
    const char* statusTxt = (code == 200) ? "OK" :
                            (code == 204) ? "No Content" :
                            (code == 400) ? "Bad Request" :
                            (code == 401) ? "Unauthorized" :
                            (code == 403) ? "Forbidden" :
                            (code == 413) ? "Payload Too Large" :
                            (code == 429) ? "Too Many Requests" : "Not Found";
    std::string hdr = "HTTP/1.1 " + std::to_string(code) + " " + statusTxt + "\r\n" +
                      "Content-Type: " + ctype + "\r\n" +
                      "Content-Length: " + std::to_string(body.size()) + "\r\n" +
                      "Connection: keep-alive\r\n";
    if (gzip) hdr += "Content-Encoding: gzip\r\n";
    if (!allowOrigin.empty()) {
        hdr += "Access-Control-Allow-Origin: " + allowOrigin + "\r\n";
        hdr += "Access-Control-Allow-Headers: Content-Type, Authorization, X-Dolphin-Sig\r\n";
    }
    return hdr + "\r\n" + body;
}

} // namespace dolphin::edge
