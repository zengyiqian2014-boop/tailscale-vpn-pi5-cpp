#pragma once
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <sstream>
#include <string>
#include <vector>

namespace pvpnnetwork {
struct Result { bool ok=false; std::string text; };
// Read fixed system commands with a bounded lifetime; never modify network state.
inline Result capture(const char* executable, std::vector<std::string> arguments) {
    int descriptors[2]; if(pipe(descriptors)!=0)return {};
    posix_spawn_file_actions_t actions;posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions,descriptors[1],STDOUT_FILENO);
    posix_spawn_file_actions_addopen(&actions,STDERR_FILENO,"/dev/null",O_WRONLY,0);
    posix_spawn_file_actions_addclose(&actions,descriptors[0]);
    posix_spawn_file_actions_addclose(&actions,descriptors[1]);
    std::vector<char*> argv;argv.push_back(const_cast<char*>(executable));
    for(auto& arg:arguments)argv.push_back(arg.data());argv.push_back(nullptr);
    // No inherited proxy or locale settings can change a route inspection.
    char locale[]="LC_ALL=C";char path[]="PATH=/usr/bin:/bin:/usr/sbin:/sbin";char* env[]={locale,path,nullptr};
    pid_t pid=-1;const int error=posix_spawn(&pid,executable,&actions,nullptr,argv.data(),env);
    posix_spawn_file_actions_destroy(&actions);close(descriptors[1]);
    if(error){close(descriptors[0]);return {};}
    Result result;bool ended=false;int status=0;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    while(std::chrono::steady_clock::now()<deadline){
        pollfd watched{descriptors[0],POLLIN,0};const auto ready=poll(&watched,1,100);
        if(ready<0&&errno==EINTR)continue;
        if(ready>0){
            char buffer[4096];const auto n=read(descriptors[0],buffer,sizeof(buffer));
            if(n<0&&errno==EINTR)continue;
            if(n==0){ended=true;break;}
            if(n<0)break;
            result.text.append(buffer,static_cast<size_t>(n));
            if(result.text.size()>65536)break;
        }else if(ready<0)break;
    }
    close(descriptors[0]);
    bool reaped=false;
    while(ended&&std::chrono::steady_clock::now()<deadline){
        const auto waited=waitpid(pid,&status,WNOHANG);
        if(waited==pid){reaped=true;break;}
        if(waited<0&&errno!=EINTR)break;
        poll(nullptr,0,10);
    }
    if(!reaped){kill(pid,SIGKILL);while(waitpid(pid,&status,0)<0&&errno==EINTR){}}
    result.ok=ended&&reaped&&WIFEXITED(status)&&WEXITSTATUS(status)==0;
    return result;
}
inline std::vector<std::string> connected_names(const std::string& text) {
    std::vector<std::string> names;std::istringstream lines(text);std::string line;
    while(std::getline(lines,line)){
        if(line.find("(Connected)")==std::string::npos||line.find(" VPN ")==std::string::npos)continue;
        const auto first=line.find('"'),last=line.rfind('"');
        names.push_back(first!=std::string::npos&&last>first?line.substr(first+1,last-first-1):"其他系统 VPN");
    }
    return names;
}
inline std::string route_interface(const std::string& text) {
    std::istringstream lines(text);std::string line;
    while(std::getline(lines,line)){
        const auto start=line.find_first_not_of(" \t");
        if(start==std::string::npos||line.compare(start,10,"interface:")!=0)continue;
        std::istringstream value(line.substr(start+10));std::string name;value>>name;return name;
    }
    return {};
}
struct State {
    bool services_known=false,routes_known=false;
    std::vector<std::string> connected;
    std::string own_interface,first_route,second_route;
    bool owns_routes() const {return routes_known&&!own_interface.empty()&&first_route==own_interface&&second_route==own_interface;}
};
inline State inspect(bool routes) {
    State state;
    auto services=capture("/usr/sbin/scutil",{"--nc","list"});state.services_known=services.ok;
    if(services.ok)state.connected=connected_names(services.text);
    if(!routes)return state;
    ifaddrs* interfaces=nullptr;
    if(getifaddrs(&interfaces)==0){
        for(auto* item=interfaces;item;item=item->ifa_next){
            if(!item->ifa_addr||item->ifa_addr->sa_family!=AF_INET)continue;
            const auto* address=reinterpret_cast<const sockaddr_in*>(item->ifa_addr);
            if(ntohl(address->sin_addr.s_addr)==0xac1df001U&&std::string(item->ifa_name).rfind("utun",0)==0)state.own_interface=item->ifa_name;
        }
        freeifaddrs(interfaces);
    }
    auto first=capture("/sbin/route",{"-n","get","1.1.1.1"});
    auto second=capture("/sbin/route",{"-n","get","9.9.9.9"});
    state.first_route=route_interface(first.text);state.second_route=route_interface(second.text);
    state.routes_known=first.ok&&second.ok&&!state.first_route.empty()&&!state.second_route.empty();
    return state;
}
}
