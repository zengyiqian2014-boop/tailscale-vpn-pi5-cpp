#define PVPN_TESTING
#include "../src/main.cpp"
#include "ipc.hpp"
#include <pwd.h>
#include <grp.h>
#include <poll.h>
#include <sys/un.h>
#include <chrono>
#include <thread>

namespace backend {
using pvpn::json;
namespace fs = std::filesystem;
constexpr const char* label = "local.independentvpn.backend";
constexpr const char* profile = "/Applications/PureVPN-Profile/config.json";
constexpr const char* keyfile = "/Applications/PureVPN-Profile/client.key";
constexpr const char* core = "/Library/PrivilegedHelperTools/local.independentvpn.core";
constexpr const char* helper = "/Library/PrivilegedHelperTools/local.independentvpn.helper";
constexpr const char* logpath = "/var/log/independentvpn.log";
constexpr const char* runpath = "/var/run/independentvpn";
constexpr const char* unit = "/Library/LaunchDaemons/local.independentvpn.backend.plist";
volatile sig_atomic_t terminating = 0;
void shutdown_handler(int) { terminating = 1; }

void directory(const fs::path& path, mode_t mode, uid_t uid=0, gid_t gid=0) {
    struct stat st{};
    if (lstat(path.c_str(), &st) < 0) pvpn::require(mkdir(path.c_str(), mode) == 0, "Cannot create " + path.string());
    else pvpn::require(S_ISDIR(st.st_mode), "Directory cannot be a symlink: " + path.string());
    pvpn::require(chown(path.c_str(), uid, gid) == 0 && chmod(path.c_str(), mode) == 0, "Cannot protect directory");
}
void trusted_core() {
    struct stat st{};
    pvpn::require(lstat(core, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 0022), "Core must be root-owned and not writable by other users");
}
int sync(const pvpn::Strings& args,bool quiet=false) {
    std::vector<char*> values;
    for (const auto& a:args) values.push_back(const_cast<char*>(a.c_str()));
    values.push_back(nullptr);
    pid_t pid=fork(); if(pid==0) {
        if(quiet){int null=open("/dev/null",O_WRONLY);if(null>=0){dup2(null,1);dup2(null,2);if(null>2)close(null);}}
        execv(values[0],values.data());_exit(127);
    }
    if(pid<0) return 1;
    int status=0; while(waitpid(pid,&status,0)<0 && errno==EINTR) {}
    return WIFEXITED(status)?WEXITSTATUS(status):1;
}
std::string plist(uid_t uid) {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict>"
      "<key>Label</key><string>local.independentvpn.backend</string><key>ProgramArguments</key><array><string>" + std::string(helper) + "</string><string>serve</string><string>" + std::to_string(uid) + "</string></array>"
      "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>5</integer><key>ProcessType</key><string>Background</string>"
      "<key>StandardOutPath</key><string>/var/log/independentvpn-helper.log</string><key>StandardErrorPath</key><string>/var/log/independentvpn-helper.log</string></dict></plist>";
}
void install(const fs::path& app, uid_t uid) {
    pvpn::require(geteuid()==0,"Installer requires administrator authorization");
    const auto user=getpwuid(uid);
    pvpn::require(uid>=501 && user,"Invalid application user");
    const auto bin=app/"Contents/Resources/bin";
    pvpn::require(fs::is_regular_file(bin/"pvpn-service") && fs::is_regular_file(bin/"sing-box"),"Application files are incomplete");
    directory("/Library/PrivilegedHelperTools",0755);
    const auto job=std::string("system/")+label;
    sync({"/bin/launchctl","bootout",job},true);
    // launchd can acknowledge bootout before it finishes removing the job.
    for(int i=0;i<40&&sync({"/bin/launchctl","print",job},true)==0;i++)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    for(const auto& entry:std::vector<std::pair<fs::path,fs::path>>{{bin/"pvpn-service",helper},{bin/"sing-box",core}}){
        auto stage=entry.second.string()+".new."+std::to_string(getpid());
        fs::copy_file(entry.first,stage,fs::copy_options::none);
        pvpn::require(chown(stage.c_str(),0,0)==0&&chmod(stage.c_str(),0755)==0,"Cannot protect installed executable");
        fs::rename(stage,entry.second);
    }
    const fs::path config_dir=fs::path(profile).parent_path();
    directory(config_dir,0700,uid,user->pw_gid);
    {std::ofstream file(unit);file<<plist(uid);pvpn::require(bool(file),"Cannot write launchd job");}
    chown(unit,0,0);chmod(unit,0644);
    int loaded=1;
    for(int i=0;i<6;i++){
        loaded=sync({"/bin/launchctl","bootstrap","system",unit},true);
        if(loaded==0)break;
        std::this_thread::sleep_for(std::chrono::milliseconds(250*(i+1)));
    }
    pvpn::require(loaded==0,"Cannot load backend service; retry Repair Background Component");
    sync({"/bin/launchctl","enable",std::string("system/")+label});
    sync({"/bin/launchctl","kickstart",std::string("system/")+label});
    std::cout<<"Backend installed for UID "<<uid<<". No VPN connection was started.\n";
}

struct ServiceLock {
    int fd=-1;
    ServiceLock(uid_t uid,gid_t gid){
        int folder=open(fs::path(profile).parent_path().c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        pvpn::require(folder>=0,"配置目录不可访问");
        fd=openat(folder,".pvpn.lock",O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);close(folder);
        struct stat st{};
        if(fd<0||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||(st.st_uid!=uid&&st.st_uid!=0)){
            if(fd>=0)close(fd);fd=-1;throw std::runtime_error("不安全的配置锁文件");
        }
        if(flock(fd,LOCK_EX|LOCK_NB)){close(fd);fd=-1;throw std::runtime_error("此配置已在运行，请先停止旧实例");}
        if(fchown(fd,uid,gid)||fchmod(fd,0600)){close(fd);fd=-1;throw std::runtime_error("无法保护配置锁");}
    }
    ~ServiceLock(){if(fd>=0)close(fd);}
};
struct Daemon {
    uid_t uid; gid_t gid; std::string username;
    pid_t child=-1; bool desired=false;
    std::string mode="proxy", state="idle", error;
    std::string proxy_address="127.0.0.1:7890",server_address,transport="wireguard";
    unsigned failures=0; std::chrono::steady_clock::time_point started{},retry{};
    std::unique_ptr<pvpn::Runtime> runtime;
    std::unique_ptr<ServiceLock> lock;
    explicit Daemon(uid_t allowed):uid(allowed) {
        const auto pw=getpwuid(uid);pvpn::require(pw,"Unknown user");gid=pw->pw_gid;username=pw->pw_name;
    }
    void note(const std::string& text) {
        int fd=open(logpath,O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW,0600);
        if(fd>=0){std::string line="[controller] "+text+"\n";write(fd,line.data(),line.size());close(fd);}
    }
    std::string safe_read(const char* name,size_t limit,mode_t forbidden){
        int folder=open(fs::path(profile).parent_path().c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        pvpn::require(folder>=0,"配置目录不可访问或是符号链接");
        int fd=openat(folder,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);close(folder);
        pvpn::require(fd>=0,"配置或密钥文件不可访问");
        struct stat st{};
        if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=uid||(st.st_mode&forbidden)||st.st_size<1||static_cast<size_t>(st.st_size)>limit){close(fd);throw std::runtime_error("配置或密钥权限不正确，请使用当前用户持有的 0600 文件");}
        std::string text;char buffer[4096];ssize_t n;
        while((n=read(fd,buffer,sizeof(buffer)))>0){text.append(buffer,n);if(text.size()>limit)break;}
        close(fd);pvpn::require(n>=0&&text.size()<=limit,"配置或密钥读取失败");return text;
    }
    json load() {
        auto config=json::parse(safe_read("config.json",65536,0022));
        // The privileged service never executes user-specified programs or reads arbitrary keys.
        config["core"]=core;config["wireguard"]["private_key_file"]="client.key";
        return pvpn::compile(config,pvpn::trim(safe_read("client.key",128,0077)),mode);
    }
    pid_t spawn(const std::string& verb) {
        const auto pid=fork();pvpn::require(pid>=0,"Cannot create backend process");
        if(pid==0){
            int log=open(logpath,O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW,0600);
            if(log>=0){dup2(log,1);dup2(log,2);if(log>2)close(log);}
            int input=open("/dev/null",O_RDONLY);if(input>=0){dup2(input,0);if(input>2)close(input);}
            if(mode=="proxy"){
                if(initgroups(username.c_str(),gid)||setgid(gid)||setuid(uid)) _exit(126);
            }
            execl(core,core,verb.c_str(),"-c",runtime->path.c_str(),static_cast<char*>(nullptr));
            _exit(127);
        }
        return pid;
    }
    void begin() {
        trusted_core();
        lock=std::make_unique<ServiceLock>(uid,gid);
        const auto config=load();
        if(mode=="proxy"){
            auto host=config.at("inbounds").at(0).at("listen").get<std::string>();
            if(host=="::1")host="[::1]";
            proxy_address=host+":"+std::to_string(config.at("inbounds").at(0).at("listen_port").get<int>());
        }
        if(config.contains("endpoints")){
            transport="wireguard";
            const auto& peer=config.at("endpoints").at(0).at("peers").at(0);
            server_address=peer.at("address").get<std::string>()+":"+std::to_string(peer.at("port").get<int>());
        }else{
            const auto& secure=config.at("outbounds").at(1);
            transport=secure.at("type")=="hysteria2"?"quic":"tls";
            server_address=secure.at("server").get<std::string>()+":"+std::to_string(secure.at("server_port").get<int>())+(transport=="quic"?" (QUIC)":" (TLS)");
        }
        const fs::path folder=fs::path(runpath)/(mode=="vpn"?"system-runtime":"user-runtime");
        runtime=std::make_unique<pvpn::Runtime>(folder,config);
        if(mode=="proxy") chown(runtime->path.c_str(),uid,gid);
        auto test=spawn("check");int result=0;bool done=false;
        for(int i=0;i<100;i++){
            if(waitpid(test,&result,WNOHANG)==test){done=true;break;}
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if(!done){kill(test,SIGKILL);waitpid(test,&result,0);throw std::runtime_error("核心配置校验超时");}
        pvpn::require(WIFEXITED(result)&&WEXITSTATUS(result)==0,"核心拒绝配置，请查看连接日志");
        child=spawn("run");started=std::chrono::steady_clock::now();state="starting";error.clear();
        note("Starting "+mode+" mode, PID "+std::to_string(child));
    }
    void stop() {
        desired=false;
        if(child>0){
            kill(child,SIGTERM);int result=0;bool done=false;
            for(int i=0;i<50;i++){
                const auto r=waitpid(child,&result,WNOHANG);
                if(r==child||r<0){done=true;break;}
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            if(!done){kill(child,SIGKILL);waitpid(child,&result,0);}
        }
        child=-1;runtime.reset();lock.reset();state="idle";failures=0;error.clear();note("Disconnected by user");
    }
    void tick() {
        const auto now=std::chrono::steady_clock::now();
        if(child>0){
            int result=0;const auto ended=waitpid(child,&result,WNOHANG);
            if(ended==child){
                child=-1;runtime.reset();lock.reset();failures++;
                error="核心意外退出（"+std::to_string(WIFEXITED(result)?WEXITSTATUS(result):128+WTERMSIG(result))+"），可查看日志";
                note(error);
                if(desired&&failures<=6){state="reconnecting";retry=now+std::chrono::seconds(std::min(30U,1U<<std::min(failures,5U)));}
                else {desired=false;state="error";}
            } else if(state=="starting" && now-started>std::chrono::milliseconds(600)) state="running";
        }else if(desired && state=="reconnecting" && now>=retry){
            try{begin();}catch(const std::exception& e){error=e.what();state="error";desired=false;runtime.reset();lock.reset();}
        }
        struct stat st{};
        if(stat(logpath,&st)==0 && st.st_size>2*1024*1024){int fd=open(logpath,O_WRONLY|O_NOFOLLOW);if(fd>=0){ftruncate(fd,0);close(fd);}}
    }
    json status() {
        long elapsed=child>0?std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now()-started).count():0;
        return {{"ok",true},{"state",state},{"running",child>0},{"mode",mode},{"pid",child},{"uptime",elapsed},{"restarts",failures},{"error",error},{"profile",profile},{"proxy_address",proxy_address},{"server",server_address},{"transport",transport}};
    }
    json handle(const json& request) {
        const auto command=request.at("command").get<std::string>();
        if(command=="status")return status();
        if(command=="logs"){
            std::ifstream f(logpath,std::ios::binary);std::string text;
            if(f){f.seekg(0,std::ios::end);const std::streamoff size=f.tellg();f.seekg(size>24576?size-24576:std::streamoff(0));text.assign(std::istreambuf_iterator<char>(f),{});}
            return {{"ok",true},{"text",text}};
        }
        if(command=="stop"){stop();return status();}
        if(command=="start"){
            const auto selected=request.at("mode").get<std::string>();
            pvpn::require(selected=="vpn"||selected=="proxy","Unknown connection mode");
            if(child>0&&mode==selected)return status();
            stop();mode=selected;desired=true;
            try{begin();}catch(const std::exception& e){desired=false;state="error";error=e.what();runtime.reset();lock.reset();throw;}
            return status();
        }
        throw std::runtime_error("Unsupported command");
    }
};
int serve(uid_t uid) {
    pvpn::require(geteuid()==0,"Backend must be started by launchd as root");
    const auto pw=getpwuid(uid);pvpn::require(pw&&uid>=501,"Invalid UID");
    umask(0077);directory(runpath,0755);directory(fs::path(runpath)/"system-runtime",0700);directory(fs::path(runpath)/"user-runtime",0700,uid,pw->pw_gid);
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,shutdown_handler);signal(SIGINT,shutdown_handler);
    const int listener=socket(AF_UNIX,SOCK_STREAM,0);pvpn::require(listener>=0,"Cannot open socket");fcntl(listener,F_SETFD,FD_CLOEXEC);
    unlink(pvpnipc::socket_path);sockaddr_un address{};address.sun_family=AF_UNIX;std::strncpy(address.sun_path,pvpnipc::socket_path,sizeof(address.sun_path)-1);
    pvpn::require(bind(listener,reinterpret_cast<sockaddr*>(&address),sizeof(address))==0,"Cannot bind socket");
    chown(pvpnipc::socket_path,uid,pw->pw_gid);chmod(pvpnipc::socket_path,0600);listen(listener,8);
    Daemon daemon(uid);
    while(!terminating){
        daemon.tick();pollfd watched{listener,POLLIN,0};
        if(poll(&watched,1,250)<=0)continue;
        const int client=accept(listener,nullptr,nullptr);if(client<0)continue;fcntl(client,F_SETFD,FD_CLOEXEC);
        timeval timeout{1,0};setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
        json reply;
        try{
            uid_t peer;gid_t group;pvpn::require(getpeereid(client,&peer,&group)==0&&(peer==uid||peer==0),"Access denied");
            std::string data;char buffer[1024];
            while(data.size()<8192){const auto n=recv(client,buffer,sizeof(buffer),0);if(n<=0)break;data.append(buffer,n);if(data.find('\n')!=std::string::npos)break;}
            pvpn::require(!data.empty()&&data.size()<8192,"Invalid control request");
            reply=daemon.handle(json::parse(data.substr(0,data.find('\n'))));
        }catch(const std::exception& e){reply={{"ok",false},{"error",e.what()}};}
        pvpnipc::send_all(client,reply.dump(-1,' ',false,json::error_handler_t::replace)+'\n');close(client);
    }
    daemon.stop();close(listener);unlink(pvpnipc::socket_path);return 0;
}
}
int main(int argc,char** argv){
    try{
        if(argc==5 && std::string(argv[1])=="install" && std::string(argv[3])=="--app"){backend::install(argv[4],static_cast<uid_t>(std::stoul(argv[2])));return 0;}
        if(argc==3 && std::string(argv[1])=="serve")return backend::serve(static_cast<uid_t>(std::stoul(argv[2])));
        if(argc>=2 && (std::string(argv[1])=="status"||std::string(argv[1])=="stop"||std::string(argv[1])=="logs"||std::string(argv[1])=="start")){
            pvpn::json request={{"command",argv[1]}};if(std::string(argv[1])=="start"){pvpn::require(argc==3,"Specify vpn or proxy");request["mode"]=argv[2];}
            auto result=pvpnipc::request(request);std::cout<<result.dump(2)<<'\n';return result.value("ok",false)?0:1;
        }
        std::cerr<<"Usage: pvpn-service serve UID | install UID --app APP_PATH | status | logs | stop | start vpn|proxy\n";return 1;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
