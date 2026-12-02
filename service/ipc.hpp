#pragma once
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include "json.hpp"

namespace pvpnipc {
using json = nlohmann::json;
inline constexpr const char* socket_path = "/var/run/independentvpn/control.sock";
inline bool send_all(int fd, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        const auto n = send(fd, data.data() + sent, data.size() - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
inline json request(const json& payload) {
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) throw std::runtime_error("Cannot create control socket");
    timeval timeout{10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#ifdef SO_NOSIGPIPE
    int enabled = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
    sockaddr_un address{}; address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, socket_path, sizeof(address.sun_path)-1);
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        close(fd); throw std::runtime_error("后台组件未运行，请安装或修复后台组件");
    }
    if (!send_all(fd, payload.dump() + '\n')) { close(fd); throw std::runtime_error("Cannot send control request"); }
    std::string response; char buffer[4096];
    while (response.size() < 128 * 1024) {
        const auto n = recv(fd, buffer, sizeof(buffer), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        response.append(buffer, static_cast<size_t>(n));
        if (response.find('\n') != std::string::npos) break;
    }
    close(fd);
    if (response.empty()) throw std::runtime_error("后台组件未响应");
    return json::parse(response.substr(0, response.find('\n')));
}
}
