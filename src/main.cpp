#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include "json.hpp"

namespace pvpn {
namespace fs = std::filesystem;
using json = nlohmann::json;
using Strings = std::vector<std::string>;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}
std::string read(const fs::path& path) {
    std::ifstream stream(path);
    require(bool(stream), "Cannot read: " + path.string());
    return std::string(std::istreambuf_iterator<char>(stream), {});
}
std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \n\r\t");
    return first == std::string::npos ? "" : value.substr(first, value.find_last_not_of(" \n\r\t") - first + 1);
}
void fields(const json& object, const std::set<std::string>& allowed, const std::string& where) {
    require(object.is_object(), where + " must be an object");
    for (const auto& entry : object.items())
        require(allowed.count(entry.key()) != 0, "Unknown field " + where + "." + entry.key());
}
void key(const std::string& value, const std::string& name) {
    require(value.size() == 44 && value.back() == '=' &&
            value.substr(0, 43).find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") == std::string::npos,
            name + " must be a base64-encoded 32-byte WireGuard key");
    require(value != std::string(43, 'A') + '=', name + " cannot be an all-zero key");
}
void cidr(const std::string& value) {
    const auto slash = value.find('/');
    require(slash != std::string::npos, "CIDR requires a prefix: " + value);
    auto prefix = value.substr(slash + 1);
    require(!prefix.empty() && prefix.size() <= 3 && prefix.find_first_not_of("0123456789") == std::string::npos,
            "Invalid CIDR prefix: " + value);
    unsigned char address[16];
    auto host = value.substr(0, slash);
    const bool v4 = inet_pton(AF_INET, host.c_str(), address) == 1;
    const bool v6 = inet_pton(AF_INET6, host.c_str(), address) == 1;
    require((v4 && std::stoi(prefix) <= 32) || (v6 && std::stoi(prefix) <= 128), "Invalid CIDR: " + value);
}
std::string action(const std::string& value) {
    require(value == "vpn" || value == "direct" || value == "block", "Action must be vpn, direct or block");
    return value;
}
Strings strings(const json& value, const std::string& name) {
    require(value.is_array() && !value.empty(), name + " must be a nonempty array");
    Strings result;
    for (const auto& entry : value) {
        require(entry.is_string() && !entry.get<std::string>().empty(), name + " must contain nonempty strings");
        result.push_back(entry.get<std::string>());
    }
    return result;
}
int port(const json& value) {
    require(value.is_number_integer(), "Port must be an integer");
    const auto n = value.get<int>();
    require(n > 0 && n <= 65535, "Port must be 1-65535");
    return n;
}

// Deliberately exposes a small routing language. Unknown match keys fail closed.
json route_match(const json& match) {
    fields(match, {"domain", "domain_suffix", "ip_cidr", "port", "process_name", "ip_is_private"}, "match");
    require(!match.empty(), "An empty match would catch every connection");
    json result = json::object();
    for (const auto& entry : match.items()) {
        if (entry.key() == "port") {
            require(entry.value().is_array() && !entry.value().empty(), "port must be a nonempty array");
            for (const auto& p : entry.value()) port(p);
        } else if (entry.key() == "ip_is_private") {
            require(entry.value().is_boolean() && entry.value().get<bool>(), "ip_is_private must be true");
        } else {
            for (const auto& value : strings(entry.value(), entry.key()))
                if (entry.key() == "ip_cidr") cidr(value);
        }
        result[entry.key()] = entry.value();
    }
    return result;
}
json compile(const json& config, const std::string& private_key, const std::string& override_mode = "") {
    fields(config, {"mode", "core", "listen", "wireguard", "routing", "dns", "direct_interface", "tls_proxy", "transport", "quic"}, "config");
    key(private_key, "private key");
    const auto mode = override_mode.empty() ? config.value("mode", "vpn") : override_mode;
    require(mode == "vpn" || mode == "proxy", "Mode must be vpn or proxy");
    const auto& wg = config.at("wireguard");
    fields(wg, {"server", "port", "address", "private_key_file", "public_key", "mtu", "keepalive"}, "wireguard");
    const auto server = wg.at("server").get<std::string>();
    in_addr endpoint{};
    require(inet_pton(AF_INET, server.c_str(), &endpoint) == 1, "WireGuard server must be an IPv4 literal");
    const auto server_port = port(wg.at("port"));
    const auto address = wg.at("address").get<std::string>();
    cidr(address);
    require(address.size() > 3 && address.substr(address.size()-3) == "/32" && address.find(':') == std::string::npos,
            "This release requires one IPv4 client address with /32");
    const auto public_key = wg.at("public_key").get<std::string>();
    key(public_key, "server public key");
    const auto mtu = wg.value("mtu", 1380);
    require(mtu >= 1280 && mtu <= 1500, "WireGuard MTU must be 1280-1500");
    const auto keepalive = wg.value("keepalive", 25);
    require(keepalive >= 0 && keepalive <= 120, "Keepalive must be 0-120 seconds");
    const auto routing = config.value("routing", json::object());
    fields(routing, {"default", "rules", "bypass_private"}, "routing");
    const auto final = action(routing.value("default", "vpn"));
    require(final != "block", "Default route must be vpn or direct");
    const auto dns = config.value("dns", json::object());
    fields(dns, {"vpn_server", "direct_server", "vpn_transport"}, "dns");
    const auto dns_transport = dns.value("vpn_transport", "tcp");
    require(dns_transport == "tcp" || dns_transport == "udp", "dns.vpn_transport must be tcp or udp");
    for (const auto& k : {"vpn_server", "direct_server"}) {
        const auto s = dns.value(k, "1.1.1.1");
        in_addr ip{};
        require(inet_pton(AF_INET, s.c_str(), &ip) == 1, "DNS servers must be IPv4 literals");
    }
    json output;
    output["log"] = {{"level", "info"}, {"timestamp", true}};
    json endpoint_config = {{"type", "wireguard"}, {"tag", "vpn"}, {"system", false},
        {"address", json::array({address})}, {"private_key", private_key}, {"mtu", mtu},
        {"peers", json::array({{{"address", server}, {"port", server_port}, {"public_key", public_key},
            {"allowed_ips", json::array({"0.0.0.0/0"})}, {"persistent_keepalive_interval", keepalive}}})}};
    json direct = {{"type", "direct"}, {"tag", "direct"},
        {"domain_resolver", {{"server", "dns-direct"}, {"strategy", "ipv4_only"}}}};
    const auto interface = config.value("direct_interface", "");
    if (!interface.empty()) {
        require(interface.size() < 32 && interface.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") == std::string::npos,
                "Invalid direct_interface");
        endpoint_config["bind_interface"] = interface;
        direct["bind_interface"] = interface;
    }
    output["outbounds"] = json::array({direct});
    const auto transport = config.value("transport", config.contains("tls_proxy") ? "tls" : "wireguard");
    require(transport == "tls" || transport == "wireguard" || transport == "quic", "transport must be tls, wireguard or quic");
    const auto quic = config.value("quic", json::object());
    fields(quic, {"up_mbps", "down_mbps"}, "quic");
    const auto bandwidth = [&](const char* field) {
        const auto value = quic.value(field, json(5));
        require(value.is_number_integer() && value >= 1 && value <= 50,
                std::string("quic.") + field + " must be an integer from 1 to 50 Mbps");
        return value.get<int>();
    };
    const auto up_mbps = bandwidth("up_mbps"), down_mbps = bandwidth("down_mbps");
    if (transport == "tls" || transport == "quic") {
        require(config.contains("tls_proxy"), "TLS/QUIC transport requires tls_proxy connection parameters");
        const auto& tls = config.at("tls_proxy");
        fields(tls, {"port", "server_name", "password", "certificate"}, "tls_proxy");
        const auto password = tls.at("password").get<std::string>();
        require(password.size() >= 32 && password.size() <= 256 &&
                std::all_of(password.begin(), password.end(), [](unsigned char c){ return c >= 33 && c <= 126; }),
                "TLS transport password must contain 32-256 printable ASCII characters");
        const auto certificate = tls.at("certificate").get<std::string>();
        require(certificate.size() <= 16384 && certificate.find("-----BEGIN CERTIFICATE-----") != std::string::npos &&
                certificate.find("-----END CERTIFICATE-----") != std::string::npos && certificate.find("PRIVATE KEY") == std::string::npos,
                "TLS transport requires a public PEM certificate");
        const auto name = tls.value("server_name", server);
        require(!name.empty() && name.size() <= 253 &&
                name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") == std::string::npos,
                "Invalid TLS server_name");
        json secure = {{"type", transport == "quic" ? "hysteria2" : "trojan"}, {"tag", "vpn"}, {"server", server}, {"server_port", port(tls.value("port", json(24443)))},
            {"password", password}, {"tls", {{"enabled", true}, {"server_name", name}, {"min_version", transport == "quic" ? "1.3" : "1.2"}, {"certificate", certificate}}}};
        if (transport == "quic") {
            secure["up_mbps"] = up_mbps;
            secure["down_mbps"] = down_mbps;
        }
        if (!interface.empty()) secure["bind_interface"] = interface;
        output["outbounds"].push_back(secure);
    } else output["endpoints"] = json::array({endpoint_config});
    if (mode == "proxy") {
        const auto listen = config.value("listen", json::object());
        fields(listen, {"address", "port"}, "listen");
        const auto host = listen.value("address", "127.0.0.1");
        require(host == "127.0.0.1" || host == "::1", "Local proxy must listen on loopback");
        output["inbounds"] = json::array({{{"type", "mixed"}, {"tag", "proxy-in"}, {"listen", host},
                                           {"listen_port", port(listen.value("port", json(7890)))}}});
    } else {
        output["inbounds"] = json::array({{{"type", "tun"}, {"tag", "vpn-in"},
            {"address", json::array({"172.29.240.1/30", "fd7a:5056:504e::1/126"})},
            {"mtu", mtu}, {"auto_route", true}, {"strict_route", true}, {"stack", "system"}, {"dns_mode", "hijack"}}});
    }
    json rules = json::array({{{"action", "sniff"}}, {{"protocol", "dns"}, {"action", "hijack-dns"}},
                              {{"ip_version", 6}, {"action", "reject"}}});
    json dns_rules = json::array();
    auto custom = routing.value("rules", json::array());
    require(custom.is_array(), "routing.rules must be an array");
    for (const auto& entry : custom) {
        fields(entry, {"match", "action"}, "rule");
        auto match = route_match(entry.at("match"));
        const auto selected = action(entry.at("action").get<std::string>());
        auto rule = match;
        if (selected == "block") rule["action"] = "reject";
        else { rule["action"] = "route"; rule["outbound"] = selected; }
        rules.push_back(rule);
        // DNS rules inherit only pure domain matches. Copying partial AND conditions
        // would send DNS through a different path than the corresponding connection.
        if (selected != "block") {
            bool domain_only = true;
            for (const auto& item : match.items())
                if (item.key() != "domain" && item.key() != "domain_suffix") domain_only = false;
            if (domain_only) {
                auto dns_rule = match;
                dns_rule["action"] = "route";
                dns_rule["server"] = selected == "direct" ? "dns-direct" : "dns-vpn";
                dns_rules.push_back(dns_rule);
            }
        }
    }
    if (routing.value("bypass_private", true)) rules.push_back({{"ip_is_private", true}, {"action", "route"}, {"outbound", "direct"}});
    output["route"] = {{"rules", rules}, {"final", final}, {"auto_detect_interface", true},
        {"default_domain_resolver", {{"server", final == "vpn" ? "dns-vpn" : "dns-direct"}, {"strategy", "ipv4_only"}}}};
    output["dns"] = {{"servers", json::array({
        {{"type", dns_transport}, {"tag", "dns-vpn"}, {"server", dns.value("vpn_server", "1.1.1.1")}, {"detour", "vpn"}},
        {{"type", "udp"}, {"tag", "dns-direct"}, {"server", dns.value("direct_server", "1.1.1.1")}, {"detour", "direct"}}})},
        {"rules", dns_rules}, {"final", final == "vpn" ? "dns-vpn" : "dns-direct"}, {"strategy", "ipv4_only"}};
    return output;
}

fs::path resolve(const fs::path& parent, const std::string& value) {
    fs::path path(value);
    return fs::absolute(path.is_absolute() ? path : parent / path).lexically_normal();
}
std::string secret(const fs::path& path) {
    struct stat state{};
    require(lstat(path.c_str(), &state) == 0 && S_ISREG(state.st_mode), "Private key must be a regular file");
    require((state.st_mode & 0077) == 0, "Private key permissions must be 0600 (run chmod 600 on the key file)");
    return trim(read(path));
}
struct Runtime {
    fs::path path;
    Runtime(const fs::path& directory, const json& config) {
        auto pattern = (directory / ".pvpn-runtime-XXXXXX").string();
        std::vector<char> name(pattern.begin(), pattern.end()); name.push_back(0);
        const int fd = mkstemp(name.data());
        require(fd >= 0, "Cannot create private runtime configuration");
        path = name.data();
        auto content = config.dump(2);
        size_t done = 0;
        while (done < content.size()) {
            const auto n = write(fd, content.data() + done, content.size() - done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { close(fd); unlink(path.c_str()); throw std::runtime_error("Cannot write runtime configuration"); }
            done += static_cast<size_t>(n);
        }
        close(fd);
    }
    ~Runtime() { if (!path.empty()) unlink(path.c_str()); }
    Runtime(const Runtime&) = delete;
};
struct ProfileLock {
    int fd = -1;
    explicit ProfileLock(const fs::path& profile) {
        fd = open((profile.parent_path() / ".pvpn.lock").c_str(), O_CREAT | O_RDWR | O_NOFOLLOW, 0600);
        if (fd < 0) throw std::runtime_error("Cannot open profile lock");
        if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
            close(fd); fd = -1;
            throw std::runtime_error("This profile is already running; stop it before switching modes");
        }
        struct stat owner{};
        if (geteuid() == 0 && stat(profile.c_str(), &owner) == 0)
            fchown(fd, owner.st_uid, owner.st_gid);
    }
    ~ProfileLock() { if (fd >= 0) close(fd); }
    ProfileLock(const ProfileLock&) = delete;
};
volatile sig_atomic_t signal_received = 0;
void signal_handler(int signal) { signal_received = signal; }
int execute(const Strings& args) {
    std::vector<char*> argv;
    for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    const auto child = fork();
    require(child >= 0, "Cannot start core");
    if (child == 0) { execv(argv.front(), argv.data()); _exit(127); }
    struct sigaction handler{}, old_int{}, old_term{}, old_hup{};
    handler.sa_handler = signal_handler; sigemptyset(&handler.sa_mask);
    signal_received = 0;
    sigaction(SIGINT, &handler, &old_int); sigaction(SIGTERM, &handler, &old_term);
    sigaction(SIGHUP, &handler, &old_hup);
    int state = 0;
    while (true) {
        if (signal_received) { kill(child, signal_received == SIGHUP ? SIGTERM : signal_received); signal_received = 0; }
        const auto result = waitpid(child, &state, 0);
        if (result == child) break;
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) { sigaction(SIGINT, &old_int, nullptr); sigaction(SIGTERM, &old_term, nullptr); sigaction(SIGHUP, &old_hup, nullptr); throw std::runtime_error("Cannot wait for core"); }
    }
    sigaction(SIGINT, &old_int, nullptr); sigaction(SIGTERM, &old_term, nullptr);
    sigaction(SIGHUP, &old_hup, nullptr);
    return WIFEXITED(state) ? WEXITSTATUS(state) : 128 + WTERMSIG(state);
}
int app(int argc, char** argv) {
    std::string command = argc > 1 ? argv[1] : "help";
    if (command == "help" || command == "--help") {
        std::cout << "Pure VPN 3.2.0 (C++17)\n"
                  << "  pvpn menu --config config.json\n"
                  << "  pvpn check --config config.json [--mode vpn|proxy]\n"
                  << "  pvpn run --config config.json --mode proxy\n"
                  << "  sudo pvpn run --config config.json --mode vpn\n"
                  << "  pvpn render --config config.json --output private-runtime.json\n"
                  << "VPN uses TUN; proxy uses local HTTP/SOCKS5. Ctrl+C stops and cleans up.\n";
        return 0;
    }
    require(command == "check" || command == "run" || command == "render" || command == "menu", "Unknown command: " + command);
    fs::path config_path = "config.json", output_path;
    std::string mode, core_override;
    for (int i = 2; i < argc; ++i) {
        const std::string option = argv[i];
        require(i + 1 < argc, "Missing value: " + option);
        const std::string value = argv[++i];
        if (option == "--config") config_path = value;
        else if (option == "--mode") mode = value;
        else if (option == "--core") core_override = value;
        else if (option == "--output") output_path = value;
        else throw std::runtime_error("Unknown option: " + option);
    }
    config_path = fs::absolute(config_path);
    if (command == "menu") {
        std::cout << "Pure VPN\n1. VPN（接管系统流量）\n2. 代理（本机 HTTP / SOCKS5）\n选择模式 [1/2]: " << std::flush;
        std::string choice;
        require(bool(std::getline(std::cin, choice)) && (choice == "1" || choice == "2"), "请选择 1 或 2");
        mode = choice == "1" ? "vpn" : "proxy";
        command = "run";
        if (mode == "vpn" && geteuid() != 0) {
            Strings args = {"/usr/bin/sudo", fs::absolute(argv[0]).string(), "run", "--config", config_path.string(), "--mode", "vpn"};
            if (!core_override.empty()) { args.push_back("--core"); args.push_back(core_override); }
            return execute(args);
        }
    }
    const auto parent = config_path.parent_path();
    const auto config = json::parse(read(config_path));
    const auto private_key = secret(resolve(parent, config.at("wireguard").at("private_key_file").get<std::string>()));
    const auto generated = compile(config, private_key, mode);
    if (command == "render") {
        require(!output_path.empty(), "render requires --output; private keys are never printed to stdout");
        const int fd = open(output_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        require(fd >= 0, "Output already exists or cannot be created");
        const auto data = generated.dump(2) + '\n';
        size_t done = 0;
        while (done < data.size()) {
            const auto n = write(fd, data.data() + done, data.size() - done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { close(fd); unlink(output_path.c_str()); throw std::runtime_error("Cannot write output"); }
            done += static_cast<size_t>(n);
        }
        close(fd);
        std::cout << "Wrote private runtime configuration: " << output_path << '\n';
        return 0;
    }
    const auto core = resolve(parent, core_override.empty() ? config.value("core", "bin/sing-box") : core_override);
    require(access(core.c_str(), X_OK) == 0, "Core executable is missing: " + core.string());
    std::unique_ptr<ProfileLock> lock;
    if (command == "run") lock = std::make_unique<ProfileLock>(config_path);
    Runtime runtime(parent, generated);
    int code = execute({core.string(), "check", "-c", runtime.path.string()});
    if (code || command == "check") {
        if (!code) std::cout << "Configuration valid. Mode: " << (mode.empty() ? config.value("mode", "vpn") : mode) << '\n';
        return code;
    }
    const auto selected = mode.empty() ? config.value("mode", "vpn") : mode;
    require(selected != "vpn" || geteuid() == 0, "VPN mode requires root: use sudo pvpn run --config ... --mode vpn");
    std::cout << "Starting " << selected << " mode. Ctrl+C stops the connection.\n" << std::flush;
    return execute({core.string(), "run", "-c", runtime.path.string()});
}
} // namespace pvpn
#ifndef PVPN_TESTING
int main(int argc, char** argv) {
    try { return pvpn::app(argc, argv); }
    catch (const std::exception& error) { std::cerr << "Error: " << error.what() << '\n'; return 1; }
}
#endif
