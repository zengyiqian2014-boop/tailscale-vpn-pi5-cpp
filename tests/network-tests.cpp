#include "../macos/NetworkState.hpp"
#include <iostream>
#include <stdexcept>
static void expect(bool value,const char* message){if(!value)throw std::runtime_error(message);}
int main(int argc,char** argv){
    try{
        if(argc==2&&std::string(argv[1])=="--inspect"){
            auto state=pvpnnetwork::inspect(true);
            std::cout<<"services_known="<<state.services_known<<" connected="<<state.connected.size()
                <<" own_interface="<<state.own_interface<<" routes="<<state.first_route<<","<<state.second_route
                <<" owns_routes="<<state.owns_routes()<<'\n';return state.services_known&&state.routes_known?0:1;
        }
        const auto names=pvpnnetwork::connected_names(
            "* (Disconnected) A VPN (id.one) \"Old VPN\" [VPN:id.one]\n"
            "* (Connected) B VPN (id.two) \"Game VPN\" [VPN:id.two]\n"
            "* (Connected) C PPP --> Modem \"Modem\" [PPP:Modem]\n");
        expect(names.size()==1&&names[0]=="Game VPN","Disconnected VPN or modem mistaken for a VPN conflict");
        expect(pvpnnetwork::route_interface("   route to: 1.1.1.1\n  interface: utun9\n")=="utun9","Route interface not parsed");
        expect(pvpnnetwork::route_interface("route: writing to routing socket: not in table\n").empty(),"Failed route inspection treated as valid");
        pvpnnetwork::State state;state.routes_known=true;state.own_interface="utun9";state.first_route="utun6";state.second_route="utun9";
        expect(!state.owns_routes(),"Partial takeover incorrectly reported as VPN success");
        state.first_route="utun9";expect(state.owns_routes(),"Matching TUN routes not recognized");
        auto output=pvpnnetwork::capture("/usr/bin/printf",{"route output"});expect(output.ok&&output.text=="route output","Command output not captured");
        expect(!pvpnnetwork::capture("/usr/bin/false",{}).ok,"Failed command accepted");
        expect(!pvpnnetwork::capture("/does/not/exist",{}).ok,"Missing command accepted");
        const auto started=std::chrono::steady_clock::now();
        expect(!pvpnnetwork::capture("/bin/sleep",{"10"}).ok,"Stuck diagnostic command not terminated");
        expect(std::chrono::steady_clock::now()-started<std::chrono::seconds(5),"Diagnostic timeout unbounded");
        std::cout<<"PASS: VPN conflict detection, split route checks, bounded read-only diagnostics\n";return 0;
    }catch(const std::exception& error){std::cerr<<"FAIL: "<<error.what()<<'\n';return 1;}
}
