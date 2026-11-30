#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "json.hpp"

namespace vpn {
using json = nlohmann::json;
namespace fs = std::filesystem;
using Strings = std::vector<std::string>;
struct Result { int code; std::string output; };

// Invoke argv directly. No shell, command interpolation or password handling.
Result execute(const Strings& args, bool capture = true, int seconds = 40) {
    if (args.empty()) throw std::runtime_error("Empty command");
    std::vector<char*> argv;
    for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    int pipefd[2] = {-1, -1};
    if (capture && pipe(pipefd) != 0) throw std::runtime_error("pipe failed");
    const pid_t child = fork();
    if (child < 0) {
        if (capture) { close(pipefd[0]); close(pipefd[1]); }
        throw std::runtime_error("fork failed");
    }
    if (child == 0) {
        setpgid(0, 0);
        if (capture) {
            close(pipefd[0]);
            if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(126);
            close(pipefd[1]);
        }
        execv(argv[0], argv.data());
        _exit(127);
    }
    setpgid(child, child);
    if (capture) {
        close(pipefd[1]);
        fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    std::string output;
    int status = 0;
    bool finished = false;
    while (!finished) {
        if (capture) {
            char buffer[8192];
            ssize_t count;
            while ((count = read(pipefd[0], buffer, sizeof(buffer))) > 0) {
                if (output.size() + static_cast<size_t>(count) > 16 * 1024 * 1024) {
                    kill(-child, SIGKILL); waitpid(child, &status, 0); close(pipefd[0]);
                    throw std::runtime_error("Command output exceeds limit");
                }
                output.append(buffer, static_cast<size_t>(count));
            }
        }
        const auto waited = waitpid(child, &status, WNOHANG);
        if (waited == child) { finished = true; break; }
        if (waited < 0 && errno != EINTR) {
            if (capture) close(pipefd[0]);
            throw std::runtime_error("waitpid failed");
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            kill(-child, SIGKILL); kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            if (capture) close(pipefd[0]);
            throw std::runtime_error("Command timed out: " + args.front());
        }
        poll(nullptr, 0, 25);
    }
    if (capture) {
        char buffer[8192]; ssize_t count;
        while ((count = read(pipefd[0], buffer, sizeof(buffer))) > 0)
            output.append(buffer, static_cast<size_t>(count));
        close(pipefd[0]);
    }
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    return {code, output};
}

std::string checked(const Strings& args, bool capture = true, int seconds = 40) {
    auto r = execute(args, capture, seconds);
    if (r.code) throw std::runtime_error("Command failed (" + std::to_string(r.code) + "): " + args.front());
    return r.output;
}

std::string binary(const Strings& candidates) {
    for (const auto& path : candidates) if (access(path.c_str(), X_OK) == 0) return path;
    throw std::runtime_error("Required program is missing: " + candidates.front());
}
std::string tailscale() {
    return binary({"/usr/bin/tailscale", "/usr/local/bin/tailscale",
                   "/Applications/Tailscale.app/Contents/MacOS/Tailscale"});
}
std::string trim(std::string s) {
    const auto first = s.find_first_not_of(" \t\n\r");
    return first == std::string::npos ? "" : s.substr(first, s.find_last_not_of(" \t\n\r") - first + 1);
}
std::string join(const Strings& entries) {
    std::string out;
    for (const auto& e : entries) { if (!out.empty()) out += ','; out += e; }
    return out;
}
bool private4(uint32_t n) {
    return (n & 0xff000000U) == 0x0a000000U ||
           (n & 0xfff00000U) == 0xac100000U ||
           (n & 0xffff0000U) == 0xc0a80000U;
}
uint32_t ipv4(const std::string& text) {
    in_addr address{};
    if (inet_pton(AF_INET, text.c_str(), &address) != 1)
        throw std::runtime_error("Invalid IPv4: " + text);
    return ntohl(address.s_addr);
}
Strings parse_routes(const std::string& text) {
    if (text.empty() || text.back() == ',') throw std::runtime_error("Empty route");
    Strings out;
    std::istringstream stream(text); std::string item;
    while (std::getline(stream, item, ',')) {
        item = trim(item);
        const auto slash = item.find('/');
        if (slash == std::string::npos) throw std::runtime_error("Expected IPv4 CIDR: " + item);
        const auto prefix = item.substr(slash + 1);
        if (prefix.empty() || prefix.find_first_not_of("0123456789") != std::string::npos || prefix.size() > 2)
            throw std::runtime_error("Invalid prefix: " + item);
        const int bits = std::stoi(prefix);
        if (bits < 1 || bits > 32) throw std::runtime_error("Prefix must be 1-32");
        const uint32_t n = ipv4(item.substr(0, slash));
        const uint32_t mask = 0xffffffffU << (32 - bits);
        if ((n & mask) != n || !private4(n) || !private4(n | ~mask))
            throw std::runtime_error("Use an aligned RFC1918 private subnet: " + item);
        const auto canonical = item.substr(0, slash) + '/' + std::to_string(bits);
        if (std::find(out.begin(), out.end(), canonical) == out.end()) out.push_back(canonical);
    }
    return out;
}
Strings merged(Strings old, const Strings& extra) {
    for (const auto& e : extra)
        if (std::find(old.begin(), old.end(), e) == old.end()) old.push_back(e);
    return old;
}
Strings old_routes(const json& prefs) {
    if (!prefs.contains("AdvertiseRoutes") || !prefs.contains("NoSNAT") || !prefs.contains("NetfilterMode"))
        throw std::runtime_error("Unsupported Tailscale preference format; no changes made");
    if (prefs.at("NoSNAT").get<bool>() || prefs.at("NetfilterMode").get<int>() != 2)
        throw std::runtime_error("Custom SNAT/firewall settings found; review configuration first");
    return prefs.at("AdvertiseRoutes").is_null() ? Strings{} : prefs.at("AdvertiseRoutes").get<Strings>();
}
json status(const std::string& ts) {
    const auto r = execute({ts, "status", "--json"});
    auto data = json::parse(r.output);
    if (!data.contains("BackendState")) throw std::runtime_error("Cannot read Tailscale state");
    return data;
}
void connected(const std::string& ts) {
    if (status(ts).at("BackendState") != "Running")
        throw std::runtime_error("Tailscale is not connected; log in using sudo tailscale up");
}
std::string read_file(const fs::path& path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("Cannot read " + path.string());
    return std::string(std::istreambuf_iterator<char>(file), {});
}
void new_file(const fs::path& path, const std::string& content, mode_t mode) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0) throw std::runtime_error("Cannot create " + path.string());
    size_t done = 0;
    while (done < content.size()) {
        const auto n = write(fd, content.data() + done, content.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); throw std::runtime_error("Cannot write " + path.string()); }
        done += static_cast<size_t>(n);
    }
    const int synced = fsync(fd); close(fd);
    if (synced != 0) throw std::runtime_error("Cannot sync " + path.string());
}
void setup(const Strings& routes, bool apply) {
    if (!apply) {
        std::cout << "Preview: enable persistent IPv4 forwarding and append subnet routes: " << join(routes)
                  << "\nExisting routes are preserved. Add --apply to configure this Linux gateway.\n";
        return;
    }
#ifndef __linux__
    throw std::runtime_error("Gateway setup requires Linux");
#else
    if (geteuid() != 0) throw std::runtime_error("Run setup with sudo");
    const auto ts = tailscale();
    if (status(ts).at("BackendState") != "Running") {
        std::cout << "Log in using the official Tailscale URL below:\n" << std::flush;
        checked({ts, "up"}, false, 300);
    }
    connected(ts);
    const auto previous = old_routes(json::parse(checked({ts, "debug", "prefs"})));
    const auto desired = merged(previous, routes);
    const fs::path forward("/etc/sysctl.d/99-tailscale-remote-vpn.conf");
    const std::string contents = "# Managed by vpnctl\nnet.ipv4.ip_forward = 1\n";
    const bool existed = fs::exists(forward);
    if (existed && read_file(forward) != contents)
        throw std::runtime_error("Forwarding file contains custom settings; no changes made");
    const auto sysctl = binary({"/usr/sbin/sysctl", "/sbin/sysctl"});
    const auto old_forward = trim(checked({sysctl, "-n", "net.ipv4.ip_forward"}));
    const fs::path dir("/var/lib/tailscale-remote-vpn");
    fs::create_directories(dir);
    struct stat info{};
    if (lstat(dir.c_str(), &info) || !S_ISDIR(info.st_mode) || info.st_uid != 0)
        throw std::runtime_error("Backup directory must be owned by root and not be a symlink");
    if (chmod(dir.c_str(), 0700) != 0) throw std::runtime_error("Cannot protect backup directory");
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto stamp = std::chrono::duration_cast<std::chrono::microseconds>(now).count();
    const fs::path backup = dir / ("before-" + std::to_string(stamp) + ".json");
    new_file(backup, json{{"advertise_routes", previous}, {"ip_forward", old_forward},
                        {"forward_file_existed", existed}, {"new_advertise_routes", desired}}.dump(2), 0600);
    std::cout << "Original configuration saved: " << backup << '\n' << std::flush;
    if (!existed) new_file(forward, contents, 0644);
    checked({sysctl, "-p", forward.string()}, false);
    checked({ts, "set", "--advertise-routes=" + join(desired)}, false);
    std::cout << "Gateway configured. Approve its subnet routes and grant user access at:\n"
              << "https://login.tailscale.com/admin/machines\n"
              << "The remote connection still needs to be verified with vpnctl check.\n";
#endif
}
bool direct(const std::string& text) {
    static const std::regex pattern(R"(\bvia (\S+) in )");
    for (auto it = std::sregex_iterator(text.begin(), text.end(), pattern); it != std::sregex_iterator(); ++it) {
        auto endpoint = (*it)[1].str();
        const auto colon = endpoint.rfind(':');
        if (colon == std::string::npos) continue;
        auto address = endpoint.substr(0, colon);
        const auto port = endpoint.substr(colon + 1);
        if (port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos) continue;
        if (std::stoi(port) < 1 || std::stoi(port) > 65535) continue;
        if (!address.empty() && address.front() == '[' && address.back() == ']') address = address.substr(1, address.size() - 2);
        unsigned char buffer[16];
        if (inet_pton(AF_INET, address.c_str(), buffer) == 1 || inet_pton(AF_INET6, address.c_str(), buffer) == 1) return true;
    }
    return false;
}
void tcp_check(const std::string& target, int port) {
    const auto n = ipv4(target);
    if (!private4(n)) throw std::runtime_error("Target must be an RFC1918 private IPv4 address");
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw std::runtime_error("socket failed");
    fcntl(fd, F_SETFL, O_NONBLOCK);
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(static_cast<uint16_t>(port));
    addr.sin_addr.s_addr = htonl(n);
    int error = 0;
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        if (errno != EINPROGRESS) error = errno;
        else {
            pollfd request{fd, POLLOUT, 0};
            const int ready = poll(&request, 1, 5000);
            socklen_t size = sizeof(error);
            if (ready <= 0) error = ready == 0 ? ETIMEDOUT : errno;
            else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size)) error = errno;
        }
    }
    close(fd);
    if (error) throw std::runtime_error("LAN TCP connection failed: " + std::string(strerror(error)));
    std::cout << "LAN TCP " << target << ':' << port << " connected. Verify the OS route uses Tailscale.\n";
}
struct Options {
    std::string command, routes, peer, target;
    int port = 443;
    bool apply = false, require_direct = false;
};
Options options(int argc, char** argv) {
    Options o;
    o.command = argc > 1 ? argv[1] : "help";
    for (int i = 2; i < argc; ++i) {
        const std::string key = argv[i];
        if (key == "--apply") o.apply = true;
        else if (key == "--require-direct") o.require_direct = true;
        else {
            if (i + 1 >= argc) throw std::runtime_error("Missing value: " + key);
            const std::string value = argv[++i];
            if (key == "--routes") o.routes = value;
            else if (key == "--peer") o.peer = value;
            else if (key == "--target") o.target = value;
            else if (key == "--port") {
                if (value.empty() || value.size() > 5 || value.find_first_not_of("0123456789") != std::string::npos)
                    throw std::runtime_error("Invalid TCP port");
                o.port = std::stoi(value);
                if (o.port < 1 || o.port > 65535) throw std::runtime_error("TCP port must be 1-65535");
            } else throw std::runtime_error("Unknown option: " + key);
        }
    }
    return o;
}
int app(int argc, char** argv) {
    auto o = options(argc, argv);
    if (o.command == "setup") {
        if (o.routes.empty() && o.apply) {
            std::cout << "LAN subnet(s), comma separated (example 192.168.10.0/24): " << std::flush;
            if (!std::getline(std::cin, o.routes)) throw std::runtime_error("No subnet supplied");
        }
        setup(parse_routes(o.routes), o.apply);
    }
    else if (o.command == "client") {
        if (!o.apply) { std::cout << "Preview: accept subnet routes; add --apply to configure.\n"; return 0; }
        const auto ts = tailscale(); connected(ts);
        checked({ts, "set", "--accept-routes=true"}, false);
    } else if (o.command == "check") {
        if (o.peer.empty() || o.peer.front() == '-') throw std::runtime_error("Provide --peer with the gateway Tailscale IP/name");
        if (!o.target.empty() && !private4(ipv4(o.target))) throw std::runtime_error("Invalid private LAN target");
        const auto ts = tailscale(); connected(ts);
        checked({ts, "netcheck"}, false);
        const auto reply = execute({ts, "ping", "--c=6", "--timeout=3s", "--until-direct=true", o.peer}, true, 35);
        std::cout << reply.output;
        const bool is_direct = direct(reply.output);
        if (reply.code || reply.output.find("pong from ") == std::string::npos)
            throw std::runtime_error("Gateway probe failed");
        std::cout << (is_direct ? "UDP direct connection.\n" : "Relayed connection; UDP direct was not detected.\n");
        if (!o.target.empty()) tcp_check(o.target, o.port);
        else std::cout << "LAN service not tested; add --target LAN_IP --port PORT.\n";
        if (o.require_direct && !is_direct) return 2;
    } else if (o.command == "help" || o.command == "--help") {
        std::cout << "vpnctl (C++17)\n"
                  << "  sudo vpnctl setup --routes 192.168.10.0/24 --apply\n"
                  << "  sudo vpnctl client --apply\n"
                  << "  vpnctl check --peer GATEWAY --target 192.168.10.20 --port 443 --require-direct\n"
                  << "setup/client default to preview. Use official Tailscale clients on remote devices.\n";
    } else throw std::runtime_error("Unknown command: " + o.command);
    return 0;
}
} // namespace vpn

#ifndef VPNCTL_TESTING
int main(int argc, char** argv) {
    try { return vpn::app(argc, argv); }
    catch (const std::exception& e) { std::cerr << "Error: " << e.what() << '\n'; return 1; }
}
#endif
