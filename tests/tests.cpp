#define VPNCTL_TESTING
#include "../src/main.cpp"
#include <functional>

void expect(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
void rejects(const std::function<void()>& f) {
    try { f(); } catch (const std::exception&) { return; }
    throw std::runtime_error("Expected rejection");
}
int main() {
    try {
        const auto routes = vpn::parse_routes("192.168.10.0/24,10.1.0.0/16,192.168.10.0/24");
        expect(routes.size() == 2, "duplicate routes");
        for (const auto& bad : {"0.0.0.0/0", "100.64.0.0/10", "192.168.1.3/24", "10.0.0.0/7", "::/0", "192.168.0.0/24,", "10.0.0.0/8,$(id)"})
            rejects([&] { vpn::parse_routes(bad); });
        const auto combined = vpn::merged({"10.0.0.0/8", "::/0"}, {"192.168.10.0/24", "10.0.0.0/8"});
        expect(combined == vpn::Strings({"10.0.0.0/8", "::/0", "192.168.10.0/24"}), "existing routes lost");
        expect(vpn::direct("pong from gw (100.1.1.1) via 203.0.113.1:41641 in 5ms"), "IPv4 direct missed");
        expect(vpn::direct("pong from gw (100.1.1.1) via [2001:db8::1]:41641 in 5ms"), "IPv6 direct missed");
        expect(!vpn::direct("pong from gw (100.1.1.1) via DERP(hkg) in 100ms"), "DERP counted direct");
        expect(!vpn::direct("pong from gw (100.1.1.1) via peer-relay(100.1.1.2) in 10ms"), "peer relay counted direct");
        rejects([] { vpn::old_routes(vpn::json{{"AdvertiseRoutes", nullptr}}); });
        rejects([] { vpn::old_routes(vpn::json{{"AdvertiseRoutes", nullptr}, {"NoSNAT", true}, {"NetfilterMode", 2}}); });
        expect(vpn::old_routes(vpn::json{{"AdvertiseRoutes", nullptr}, {"NoSNAT", false}, {"NetfilterMode", 2}}).empty(), "fresh prefs rejected");
        const auto literal = vpn::execute({"/usr/bin/printf", "%s", "$(touch /tmp/vpnctl-should-not-exist); `id`"});
        expect(literal.code == 0 && literal.output == "$(touch /tmp/vpnctl-should-not-exist); `id`", "shell interpolation");
        const auto start = std::chrono::steady_clock::now();
        rejects([] { vpn::execute({"/bin/sleep", "10"}, true, 1); });
        expect(std::chrono::steady_clock::now() - start < std::chrono::seconds(4), "timeout not enforced");
        std::cout << "PASS: subnet boundaries, route preservation, relay classification, preference guards, argv isolation, process timeout\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << "FAIL: " << e.what() << '\n'; return 1; }
}
