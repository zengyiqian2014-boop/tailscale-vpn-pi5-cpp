#define PVPN_TESTING
#include "../src/main.cpp"
#include <functional>

void expect(bool condition, const char* text) { if (!condition) throw std::runtime_error(text); }
void rejects(const std::function<void()>& fn) {
    try { fn(); } catch (const std::exception&) { return; }
    throw std::runtime_error("Expected invalid configuration to be rejected");
}
int main() {
    try {
        const std::string key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        pvpn::json config = {
            {"mode", "proxy"}, {"direct_interface", "en1"},
            {"wireguard", {{"server", "203.0.113.10"}, {"port", 51820}, {"address", "10.77.0.10/32"},
                           {"private_key_file", "client.key"}, {"public_key", key}}},
            {"routing", {{"default", "vpn"}, {"rules", pvpn::json::array({
                {{"match", {{"domain_suffix", pvpn::json::array({"example.org"})}}}, {"action", "direct"}},
                {{"match", {{"domain", pvpn::json::array({"example.net"})}, {"port", pvpn::json::array({443})}}}, {"action", "direct"}},
                {{"match", {{"ip_cidr", pvpn::json::array({"198.51.100.0/24"})}}}, {"action", "block"}}
            })}}}
        };
        const auto proxy = pvpn::compile(config, key);
        expect(proxy["inbounds"][0]["type"] == "mixed", "proxy creates TUN");
        expect(proxy["inbounds"][0]["listen"] == "127.0.0.1", "proxy exposed externally");
        expect(proxy["endpoints"][0]["system"] == false, "proxy creates system WireGuard interface");
        expect(proxy["dns"]["rules"].size() == 1, "partial AND matcher leaked into DNS routing");
        expect(proxy["dns"]["rules"][0]["server"] == "dns-direct", "direct DNS rule lost");
        expect(proxy["dns"]["servers"][0]["type"] == "tcp" && proxy["dns"]["servers"][0]["detour"] == "vpn", "Reliable DNS must stay inside the tunnel");
        auto udp_dns = config; udp_dns["dns"] = {{"vpn_transport", "udp"}};
        expect(pvpn::compile(udp_dns, key)["dns"]["servers"][0]["type"] == "udp", "Explicit UDP DNS selection ignored");
        auto invalid_dns = config; invalid_dns["dns"] = {{"vpn_transport", "https"}};
        rejects([&]{pvpn::compile(invalid_dns, key);});
        auto secure_config = config;
        secure_config["tls_proxy"] = {{"port",443},{"password","TEST_ONLY_PASSWORD_0123456789_ABCDE"},{"certificate","-----BEGIN CERTIFICATE-----\nTEST_ONLY\n-----END CERTIFICATE-----"}};
        const auto secure = pvpn::compile(secure_config,key);
        expect(!secure.contains("endpoints"), "TLS transport still started an unused WireGuard peer");
        expect(secure["outbounds"][1]["tag"] == "vpn" && secure["outbounds"][1]["type"] == "trojan", "TLS transport lost VPN routing tag");
        expect(!secure["outbounds"][1]["tls"].contains("insecure"), "TLS certificate verification disabled");
        expect(secure.dump().find(key) == std::string::npos, "TLS runtime leaked unused WireGuard key");
        auto invalid_tls=secure_config;invalid_tls["tls_proxy"]["insecure"]=true;rejects([&]{pvpn::compile(invalid_tls,key);});
        invalid_tls=secure_config;invalid_tls["tls_proxy"]["password"]="weak";rejects([&]{pvpn::compile(invalid_tls,key);});
        auto udp_selected=secure_config;udp_selected["transport"]="wireguard";
        expect(pvpn::compile(udp_selected,key).contains("endpoints"), "Explicit UDP selection ignored retained TLS credentials");
        auto missing_tls=config;missing_tls["transport"]="tls";rejects([&]{pvpn::compile(missing_tls,key);});
        expect(proxy["route"]["rules"][3]["outbound"] == "direct", "rule order changed");
        expect(proxy["route"]["rules"][5]["action"] == "reject", "block rule weakened");
        const auto vpn = pvpn::compile(config, key, "vpn");
        expect(vpn["inbounds"][0]["type"] == "tun", "VPN is only an application proxy");
        expect(vpn["inbounds"][0]["auto_route"] == true && vpn["inbounds"][0]["dns_mode"] == "hijack", "VPN routing/DNS incomplete");
        expect(vpn["route"]["rules"][2]["ip_version"] == 6 && vpn["route"]["rules"][2]["action"] == "reject", "IPv6 bypasses IPv4 VPN");
        auto bad = config; bad["listen"] = {{"address", "0.0.0.0"}};
        rejects([&]{pvpn::compile(bad, key);});
        bad = config; bad["routing"]["rules"][0]["match"] = {{"domain_sufix", pvpn::json::array({"example.org"})}};
        rejects([&]{pvpn::compile(bad, key);});
        bad = config; bad["routing"]["rules"][0]["match"] = pvpn::json::object();
        rejects([&]{pvpn::compile(bad, key);});
        rejects([&]{pvpn::compile(config, key, "invalid");});
        rejects([&]{pvpn::compile(config, std::string(43,'A')+'=');});
        rejects([]{pvpn::cidr("192.168.0.0/99");});
        const auto temp = std::filesystem::temp_directory_path() / ("pvpn-test-" + std::to_string(getpid()));
        { std::ofstream file(temp); file << key; }
        chmod(temp.c_str(),0644);
        rejects([&]{pvpn::secret(temp);});
        chmod(temp.c_str(),0600);
        expect(pvpn::secret(temp) == key, "protected private key rejected");
        std::filesystem::remove(temp);
        std::cout << "PASS: VPN/proxy separation, DNS policy, rule ordering, IPv6 containment, strict validation, key permissions\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << "FAIL: " << e.what() << '\n'; return 1; }
}
