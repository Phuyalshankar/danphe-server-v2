#pragma once
/**
 * net_socket.hpp — Cross-Platform Non-Blocking Socket & Poll Layer
 *
 * Winsock2 (WSAPoll) on Windows, POSIX (poll) on Linux/macOS.
 */

#include <cstdint>
#include <cstring>
#include <string>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
#else
  #include <arpa/inet.h>
  #include <cerrno>
  #include <fcntl.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <poll.h>
  #include <sys/socket.h>
  #include <unistd.h>
#endif

namespace dolphin::net {

#ifdef _WIN32
using SocketHandle = SOCKET;
inline constexpr SocketHandle INVALID_SOCK = INVALID_SOCKET;
inline int lastError() noexcept { return WSAGetLastError(); }
inline bool wouldBlock(int err) noexcept { return err == WSAEWOULDBLOCK || err == WSAEINTR; }
inline void closeSocket(SocketHandle s) noexcept {
    if (s != INVALID_SOCK) closesocket(s);
}
inline bool setNonBlocking(SocketHandle s) noexcept {
    u_long mode = 1;
    return ioctlsocket(s, FIONBIO, &mode) == 0;
}
using PollFd = WSAPOLLFD;
inline int pollSockets(PollFd* fds, unsigned long count, int timeoutMs) noexcept {
    return WSAPoll(fds, count, timeoutMs);
}
struct NetRuntimeGuard {
    bool ok = false;
    NetRuntimeGuard() noexcept {
        WSADATA wsa{};
        ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    }
    ~NetRuntimeGuard() noexcept {
        if (ok) WSACleanup();
    }
    NetRuntimeGuard(const NetRuntimeGuard&) = delete;
    NetRuntimeGuard& operator=(const NetRuntimeGuard&) = delete;
};
#else
using SocketHandle = int;
inline constexpr SocketHandle INVALID_SOCK = -1;
inline int lastError() noexcept { return errno; }
inline bool wouldBlock(int err) noexcept { return err == EAGAIN || err == EWOULDBLOCK || err == EINTR; }
inline void closeSocket(SocketHandle s) noexcept {
    if (s != INVALID_SOCK) ::close(s);
}
inline bool setNonBlocking(SocketHandle s) noexcept {
    int flags = fcntl(s, F_GETFL, 0);
    return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
using PollFd = struct pollfd;
inline int pollSockets(PollFd* fds, unsigned long count, int timeoutMs) noexcept {
    return ::poll(fds, static_cast<nfds_t>(count), timeoutMs);
}
struct NetRuntimeGuard { bool ok = true; };
#endif

inline void setTcpNoDelay(SocketHandle s) noexcept {
    int opt = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&opt), sizeof(opt));
}

inline SocketHandle createListener(const std::string& host, uint16_t port, int backlog = 128) noexcept {
    SocketHandle s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCK) return INVALID_SOCK;

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (host.empty() || host == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        closeSocket(s);
        return INVALID_SOCK;
    }
    if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(s, backlog) != 0) {
        closeSocket(s);
        return INVALID_SOCK;
    }
    if (!setNonBlocking(s)) {
        closeSocket(s);
        return INVALID_SOCK;
    }
    return s;
}

inline SocketHandle acceptNonBlocking(SocketHandle listener) noexcept {
    sockaddr_in clientAddr{};
#ifdef _WIN32
    int len = sizeof(clientAddr);
#else
    socklen_t len = sizeof(clientAddr);
#endif
    SocketHandle c = ::accept(listener, reinterpret_cast<sockaddr*>(&clientAddr), &len);
    if (c == INVALID_SOCK) return INVALID_SOCK;
    setNonBlocking(c);
    setTcpNoDelay(c);
    return c;
}

} // namespace dolphin::net
