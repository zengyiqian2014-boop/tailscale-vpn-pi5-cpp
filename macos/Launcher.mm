#import <AppKit/AppKit.h>
#define PVPN_TESTING
#include "../src/main.cpp"
#include "../service/ipc.hpp"
#include "NetworkState.hpp"

static NSString *const Profile=@"/Applications/PureVPN-Profile/config.json";
static NSString *const Keyfile=@"/Applications/PureVPN-Profile/client.key";
static NSString *S(const std::string& text){return [NSString stringWithUTF8String:text.c_str()] ?: @"";}
static std::string C(NSString *text){return text.UTF8String ?: "";}
static NSTextField *Label(NSString *text,CGFloat size,BOOL bold,NSRect frame){
    NSTextField *v=[NSTextField labelWithString:text];v.frame=frame;
    v.font=bold?[NSFont systemFontOfSize:size weight:NSFontWeightSemibold]:[NSFont systemFontOfSize:size];return v;
}
static void Save(NSString *path,const std::string& content){
    auto folder=std::filesystem::path(C(path)).parent_path();
    if(!std::filesystem::exists(folder)){std::filesystem::create_directory(folder);chmod(folder.c_str(),0700);}
    auto pattern=(folder/".gui-save-XXXXXX").string();std::vector<char> temp(pattern.begin(),pattern.end());temp.push_back(0);
    int fd=mkstemp(temp.data());pvpn::require(fd>=0,"无法创建配置文件");size_t offset=0;
    while(offset<content.size()){
        auto n=write(fd,content.data()+offset,content.size()-offset);if(n<0&&errno==EINTR)continue;
        if(n<=0){close(fd);unlink(temp.data());throw std::runtime_error("保存配置失败");}offset+=n;
    }
    fchmod(fd,0600);fsync(fd);close(fd);
    if(rename(temp.data(),C(path).c_str())!=0){unlink(temp.data());throw std::runtime_error("无法替换配置文件");}
}
@interface App : NSObject <NSApplicationDelegate,NSWindowDelegate>
@property(strong) NSWindow *window;
@property(strong) NSTextField *stateLabel,*serverLabel,*timeLabel,*notice;
@property(strong) NSButton *connectButton;
@property(strong) NSButton *testButton;
@property(strong) NSSegmentedControl *mode;
@property(strong) NSPopUpButton *transport;
@property(strong) NSTextView *logs,*editor;
@property(strong) NSPanel *editorPanel;
@property(strong) NSStatusItem *statusItem;
@property(strong) NSTimer *timer;
@property(copy) NSString *proxyAddress;
@property(copy) NSString *testResult;
@property(copy) NSString *networkWarning;
@property(strong) dispatch_queue_t queue;
@property(assign) BOOL busy,polling,running,helperReady;
@property(assign) pid_t activePID;
@end
@implementation App
- (NSButton*)button:(NSString*)text action:(SEL)action frame:(NSRect)frame view:(NSView*)view {
    NSButton *button=[NSButton buttonWithTitle:text target:self action:action];button.frame=frame;button.bezelStyle=NSBezelStyleRounded;[view addSubview:button];return button;
}
- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    self.queue=dispatch_queue_create("local.independentvpn.control",DISPATCH_QUEUE_SERIAL);
    self.window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,860,680) styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable backing:NSBackingStoreBuffered defer:NO];
    self.window.title=@"独立 VPN";self.window.minSize=NSMakeSize(860,708);self.window.delegate=self;self.window.releasedWhenClosed=NO;[self.window center];NSView *view=self.window.contentView;
    [view addSubview:Label(@"独立 VPN",28,YES,NSMakeRect(28,612,500,38))];
    NSTextField *subtitle=Label(@"加密隧道 · 配置分流 · 后台保持连接",13,NO,NSMakeRect(30,582,750,22));subtitle.textColor=NSColor.secondaryLabelColor;[view addSubview:subtitle];
    self.mode=[NSSegmentedControl segmentedControlWithLabels:@[@"纯代理",@"VPN / TUN"] trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(modeChanged:)];self.mode.frame=NSMakeRect(28,524,360,32);self.mode.selectedSegment=0;[view addSubview:self.mode];
    self.transport=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(408,525,216,30) pullsDown:NO];[self.transport addItemsWithTitles:@[@"稳定 TLS",@"低延迟 UDP",@"QUIC 吞吐优先"]];self.transport.toolTip=@"TLS 偏重可靠传输；UDP 开销低；QUIC 在丢包线路下载较快，但不保证游戏稳定。切换前先断开。";[self.transport selectItemAtIndex:1];[view addSubview:self.transport];
    self.connectButton=[self button:@"连接" action:@selector(toggle:) frame:NSMakeRect(652,518,180,42) view:view];self.connectButton.bezelColor=NSColor.controlAccentColor;self.connectButton.keyEquivalent=@"\r";
    NSBox *card=[[NSBox alloc] initWithFrame:NSMakeRect(28,408,804,92)];card.boxType=NSBoxCustom;card.borderWidth=1;card.cornerRadius=12;card.borderColor=NSColor.separatorColor;card.fillColor=NSColor.controlBackgroundColor;[view addSubview:card];
    [view addSubview:Label(@"连接状态",11,NO,NSMakeRect(48,469,200,16))];self.stateLabel=Label(@"正在检查后台…",18,YES,NSMakeRect(48,433,250,28));[view addSubview:self.stateLabel];
    [view addSubview:Label(@"服务器",11,NO,NSMakeRect(330,469,270,16))];self.serverLabel=Label(@"尚未配置",15,YES,NSMakeRect(330,435,280,24));[view addSubview:self.serverLabel];
    [view addSubview:Label(@"本次运行",11,NO,NSMakeRect(654,469,150,16))];self.timeLabel=Label(@"00:00:00",18,YES,NSMakeRect(654,433,150,28));self.timeLabel.font=[NSFont monospacedDigitSystemFontOfSize:18 weight:NSFontWeightMedium];[view addSubview:self.timeLabel];
    self.notice=Label(@"纯代理只开放本机端口，不会切换系统路由。",12,NO,NSMakeRect(30,351,798,42));self.notice.maximumNumberOfLines=2;self.notice.textColor=NSColor.secondaryLabelColor;[view addSubview:self.notice];
    [view addSubview:Label(@"连接日志",13,YES,NSMakeRect(30,317,650,22))];
    NSScrollView *scroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(28,78,804,231)];scroll.hasVerticalScroller=YES;scroll.borderType=NSBezelBorder;self.logs=[[NSTextView alloc] initWithFrame:scroll.bounds];self.logs.editable=NO;self.logs.richText=NO;self.logs.font=[NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];self.logs.textContainerInset=NSMakeSize(9,9);scroll.documentView=self.logs;[view addSubview:scroll];
    NSButton *settings=[self button:@"配置与分流规则…" action:@selector(edit:) frame:NSMakeRect(26,26,180,32) view:view];
    NSButton *repair=[self button:@"安装 / 修复后台…" action:@selector(install:) frame:NSMakeRect(214,26,180,32) view:view];
    self.testButton=[self button:@"检测连接" action:@selector(testConnection:) frame:NSMakeRect(398,26,108,32) view:view];
    NSTextField *hint=Label(@"关窗口保持运行；断开请点「断开」。",11,NO,NSMakeRect(514,31,316,23));hint.alignment=NSTextAlignmentRight;hint.textColor=NSColor.secondaryLabelColor;[view addSubview:hint];
    for(NSView *item in view.subviews)item.autoresizingMask=NSViewMinYMargin;
    scroll.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;card.autoresizingMask=NSViewWidthSizable|NSViewMinYMargin;self.connectButton.autoresizingMask=NSViewMinXMargin|NSViewMinYMargin;self.notice.autoresizingMask=NSViewWidthSizable|NSViewMinYMargin;
    settings.autoresizingMask=NSViewMaxYMargin;repair.autoresizingMask=NSViewMaxYMargin;self.testButton.autoresizingMask=NSViewMaxYMargin;hint.autoresizingMask=NSViewMinXMargin|NSViewMaxYMargin;
    NSMenu *bar=[NSMenu new];NSMenuItem *item=[NSMenuItem new];[bar addItem:item];NSMenu *menu=[[NSMenu alloc] initWithTitle:@"独立 VPN"];
    [menu addItemWithTitle:@"显示窗口" action:@selector(show:) keyEquivalent:@"0"].target=self;[menu addItem:[NSMenuItem separatorItem]];[menu addItemWithTitle:@"退出界面（连接继续运行）" action:@selector(quit:) keyEquivalent:@"q"].target=self;item.submenu=menu;
    NSMenuItem *editItem=[NSMenuItem new];[bar addItem:editItem];NSMenu *editMenu=[[NSMenu alloc] initWithTitle:@"编辑"];editItem.submenu=editMenu;
    [editMenu addItemWithTitle:@"撤销" action:@selector(undo:) keyEquivalent:@"z"];[editMenu addItemWithTitle:@"剪切" action:@selector(cut:) keyEquivalent:@"x"];[editMenu addItemWithTitle:@"复制" action:@selector(copy:) keyEquivalent:@"c"];[editMenu addItemWithTitle:@"粘贴" action:@selector(paste:) keyEquivalent:@"v"];[editMenu addItemWithTitle:@"全选" action:@selector(selectAll:) keyEquivalent:@"a"];NSApp.mainMenu=bar;
    self.statusItem=[NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];self.statusItem.button.title=@"VPN ○";NSMenu *tray=[NSMenu new];[tray addItemWithTitle:@"打开独立 VPN" action:@selector(show:) keyEquivalent:@""].target=self;[tray addItemWithTitle:@"断开连接" action:@selector(disconnect:) keyEquivalent:@""].target=self;[tray addItem:[NSMenuItem separatorItem]];[tray addItemWithTitle:@"退出界面（保持连接）" action:@selector(quit:) keyEquivalent:@""].target=self;self.statusItem.menu=tray;
    [self loadServer];[self show:nil];[self.window makeFirstResponder:self.connectButton];[self refresh:nil];self.timer=[NSTimer scheduledTimerWithTimeInterval:2 target:self selector:@selector(refresh:) userInfo:nil repeats:YES];
}
- (void)show:(id)sender {[self.window makeKeyAndOrderFront:nil];[NSApp activateIgnoringOtherApps:YES];}
- (void)quit:(id)sender {[NSApp terminate:nil];}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)sender {return NO;}
- (BOOL)applicationShouldHandleReopen:(NSApplication*)sender hasVisibleWindows:(BOOL)visible {[self show:nil];return YES;}
- (void)alert:(NSString*)text {NSAlert *a=[NSAlert new];a.messageText=@"独立 VPN";a.informativeText=text;[a beginSheetModalForWindow:self.editorPanel ?: self.window completionHandler:nil];}
- (void)loadServer {
    self.proxyAddress=@"127.0.0.1:7890";
    try{auto cfg=pvpn::json::parse(pvpn::read(C(Profile)));const bool secure=cfg.value("transport",cfg.contains("tls_proxy")?"tls":"wireguard")!="wireguard"; const int endpoint_port=secure&&cfg.contains("tls_proxy")?cfg.at("tls_proxy").value("port",24443):cfg.at("wireguard").at("port").get<int>(); self.serverLabel.stringValue=S(cfg.at("wireguard").at("server").get<std::string>()+":"+std::to_string(endpoint_port)+(secure?(cfg.value("transport","")=="quic"?" (QUIC)":" (TLS)"):""));auto listen=cfg.value("listen",pvpn::json::object());self.proxyAddress=S(listen.value("address","127.0.0.1")+":"+std::to_string(listen.value("port",7890)));[self.transport selectItemAtIndex:cfg.value("transport",cfg.contains("tls_proxy")?"tls":"wireguard")=="quic"?2:(cfg.value("transport",cfg.contains("tls_proxy")?"tls":"wireguard")=="tls"?0:1)];}catch(...){self.serverLabel.stringValue=@"请先导入配置";}
}
- (void)modeChanged:(id)sender {self.notice.stringValue=self.mode.selectedSegment==0?@"纯代理仅开放本机 HTTP / SOCKS5 端口；应用需配置使用该端口。":@"VPN / TUN 会接管系统流量；点击连接后确认，按配置决定隧道、直连与拦截。";}
- (void)update:(const pvpn::json&)status {
    self.helperReady=YES;self.running=status.value("running",false);std::string state=status.value("state","idle");NSDictionary *names=@{@"idle":@"未连接",@"starting":@"正在启动",@"running":@"运行中",@"reconnecting":@"正在重连",@"error":@"连接异常"};
    const pid_t pid=status.value("pid",-1);if(self.activePID!=pid){self.activePID=pid;self.testResult=nil;}
    if(self.running){self.proxyAddress=S(status.value("proxy_address",C(self.proxyAddress)));auto server=status.value("server","");if(!server.empty())self.serverLabel.stringValue=S(server);}
    self.transport.enabled=!(self.running||state=="reconnecting");if(self.running||state=="reconnecting")[self.transport selectItemAtIndex:status.value("transport","wireguard")=="quic"?2:(status.value("transport","wireguard")=="tls"?0:1)];
    self.stateLabel.stringValue=names[S(state)] ?: S(state);self.stateLabel.textColor=self.running?NSColor.systemGreenColor:NSColor.labelColor;self.connectButton.title=self.running||state=="reconnecting"?@"断开":@"连接";self.mode.enabled=!(self.running||state=="reconnecting");if(self.running||state=="reconnecting")self.mode.selectedSegment=status.value("mode","proxy")=="vpn"?1:0;
    if(self.running&&self.networkWarning.length){self.stateLabel.stringValue=@"路由待处理";self.stateLabel.textColor=NSColor.systemOrangeColor;}
    long seconds=status.value("uptime",0L);self.timeLabel.stringValue=[NSString stringWithFormat:@"%02ld:%02ld:%02ld",seconds/3600,(seconds/60)%60,seconds%60];self.statusItem.button.title=self.running?@"VPN ●":@"VPN ○";
    auto error=status.value("error","");if(!error.empty())self.notice.stringValue=S(error);else if(self.running){
        self.notice.stringValue=self.mode.selectedSegment==0?[@"后台运行中 · HTTP / SOCKS5：" stringByAppendingFormat:@"%@ · 关窗口保持连接。",self.proxyAddress]:@"VPN 后台运行中 · 配置决定流量去向 · 关窗口保持连接。";
        if(self.networkWarning.length)self.notice.stringValue=self.networkWarning;
        if(self.testResult.length)self.notice.stringValue=[self.notice.stringValue stringByAppendingFormat:@"\n%@",self.testResult];
    }else {self.testResult=nil;[self modeChanged:nil];}
}
- (void)testConnection:(id)sender {
    if(!self.running){[self alert:@"请先连接，再检测当前代理或 VPN 的网络连通性。"];return;}
    self.testButton.enabled=NO;self.testButton.title=@"检测中…";NSString *address=self.proxyAddress;BOOL vpn=self.mode.selectedSegment==1;const pid_t testedPID=self.activePID;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @try{
            NSTask *task=[NSTask new];task.executableURL=[NSURL fileURLWithPath:@"/usr/bin/curl"];
            if(vpn){
                const auto network=pvpnnetwork::inspect(true);
                if(!network.owns_routes()){
                    NSString *result=network.routes_known?@"检测未通过：系统路由未完整进入本 VPN，请处理其他 VPN 的接管冲突。":@"检测未完成：无法确认系统路由，请查看网络设置。";
                    dispatch_async(dispatch_get_main_queue(),^{[self finishProbe:result pid:testedPID];});return;
                }
                task.arguments=@[@"--ipv4",@"--noproxy",@"*",@"--connect-timeout",@"5",@"--max-time",@"8",@"-sS",@"-o",@"/dev/null",@"-w",@"%{http_code} %{time_starttransfer}",@"https://1.1.1.1/cdn-cgi/trace"];
            }else task.arguments=@[@"--socks5-hostname",address,@"--noproxy",@"",@"--connect-timeout",@"5",@"--max-time",@"8",@"-sS",@"-o",@"/dev/null",@"-w",@"%{http_code} %{time_starttransfer}",@"https://www.cloudflare.com/cdn-cgi/trace"];
            NSPipe *output=[NSPipe pipe];task.standardOutput=output;task.standardError=[NSFileHandle fileHandleWithNullDevice];
            NSError *error=nil;NSString *result;
            if(![task launchAndReturnError:&error])result=@"检测无法启动，请稍后重试。";
            else{
                [task waitUntilExit];NSString *text=[[NSString alloc] initWithData:output.fileHandleForReading.readDataToEndOfFile encoding:NSUTF8StringEncoding];NSArray *parts=[text componentsSeparatedByString:@" "];
                if(task.terminationStatus==0&&parts.count==2&&[parts[0] isEqualToString:@"200"])result=[NSString stringWithFormat:@"检测通过（Cloudflare）· 首字节 %.0f ms",[parts[1] doubleValue]*1000];
                else if(task.terminationStatus==0&&parts.count==2)result=[NSString stringWithFormat:@"目标返回 HTTP %@ · 代理连接已建立。",parts[0]];
                else result=[NSString stringWithFormat:@"检测失败（Cloudflare，错误 %d）· 请查看日志。",task.terminationStatus];
                if(vpn&&!pvpnnetwork::inspect(true).owns_routes())result=@"检测未完成：检测期间系统路由发生变化，请重试。";
            }
            dispatch_async(dispatch_get_main_queue(),^{[self finishProbe:result pid:testedPID];});
        }@catch(NSException *exception){dispatch_async(dispatch_get_main_queue(),^{[self finishProbe:@"检测未完成，请稍后重试。" pid:testedPID];});}
    });
}
- (void)finishProbe:(NSString*)result pid:(pid_t)pid {
    self.testButton.enabled=YES;self.testButton.title=@"检测连接";
    if(self.running&&self.activePID==pid){self.testResult=result;[self refresh:nil];}
}
- (void)refresh:(id)sender {
    if(self.polling||self.busy)return;self.polling=YES;dispatch_async(self.queue,^{
        try{auto status=pvpnipc::request({{"command","status"}});auto logs=pvpnipc::request({{"command","logs"}});
            NSString *warning=nil;
            if(status.value("running",false)&&status.value("mode","")=="vpn"&&status.value("uptime",0L)>=2){
                const auto network=pvpnnetwork::inspect(true);
                if(!network.owns_routes())warning=network.routes_known?@"系统路由未完整进入本 VPN。请仅保留一套系统 VPN，或切换纯代理；本软件不会停止其他代理。":@"核心正在运行，但系统路由尚未验证；请点击「检测连接」。";
            }
            dispatch_async(dispatch_get_main_queue(),^{self.networkWarning=warning;[self update:status];NSString *text=S(logs.value("text",""));
            NSRegularExpression *ansi=[NSRegularExpression regularExpressionWithPattern:@"\033\\[[0-9;]*[A-Za-z]" options:0 error:nil];text=[ansi stringByReplacingMatchesInString:text options:0 range:NSMakeRange(0,text.length) withTemplate:@""];if(![self.logs.string isEqualToString:text]){self.logs.string=text;[self.logs scrollRangeToVisible:NSMakeRange(text.length,0)];}self.polling=NO;});}
        catch(const std::exception& e){NSString *error=S(e.what());dispatch_async(dispatch_get_main_queue(),^{self.helperReady=NO;self.stateLabel.stringValue=@"后台未就绪";self.notice.stringValue=error;self.polling=NO;});}
    });
}
- (void)performRequest:(pvpn::json)request {
    if(self.busy)return;self.busy=YES;self.connectButton.enabled=NO;self.stateLabel.stringValue=@"正在处理…";dispatch_async(self.queue,^{
        try{auto status=pvpnipc::request(request);dispatch_async(dispatch_get_main_queue(),^{self.busy=NO;self.connectButton.enabled=YES;if(status.value("ok",false))[self update:status];else [self alert:S(status.value("error","请求失败"))];[self refresh:nil];});}
        catch(const std::exception& e){NSString *error=S(e.what());dispatch_async(dispatch_get_main_queue(),^{self.busy=NO;self.connectButton.enabled=YES;[self alert:error];[self refresh:nil];});}
    });
}
- (void)disconnect:(id)sender {[self performRequest:{{"command","stop"}}];}
- (void)startSelectedMode:(const std::string&)mode {
    try{auto cfg=pvpn::json::parse(pvpn::read(C(Profile)));cfg["transport"]=self.transport.indexOfSelectedItem==2?"quic":(self.transport.indexOfSelectedItem==0?"tls":"wireguard");
        pvpn::require(cfg["transport"]=="wireguard"||cfg.contains("tls_proxy"),"请先导入 TLS / QUIC 服务器配置。");
        pvpn::compile(cfg,pvpn::secret(C(Keyfile)),mode);Save(Profile,cfg.dump(2)+"\n");
        [self performRequest:{{"command","start"},{"mode",mode}}];
    }catch(const std::exception& e){[self alert:S(e.what())];}
}
- (void)toggle:(id)sender {
    if(!self.helperReady){[self install:nil];return;}if([self.connectButton.title isEqualToString:@"断开"]){[self disconnect:nil];return;}
    if(self.mode.selectedSegment==1){
        self.busy=YES;self.connectButton.enabled=NO;
        dispatch_async(self.queue,^{const auto network=pvpnnetwork::inspect(false);dispatch_async(dispatch_get_main_queue(),^{
            self.busy=NO;self.connectButton.enabled=YES;
            NSAlert *alert=[NSAlert new];
            if(!network.services_known){[self alert:@"无法检查其他 VPN 的连接状态。请稍后重试；纯代理模式仍可使用。"];return;}
            if(!network.connected.empty()){
                std::string names;for(const auto& name:network.connected){if(!names.empty())names+=", ";names+=name;}
                alert.messageText=@"已有系统 VPN 正在运行";alert.informativeText=[NSString stringWithFormat:@"检测到 %@。为避免路由重叠，请使用纯代理，或先手动断开其他系统 VPN 后再连接。本软件不会替你关闭它们。",S(names)];
                [alert addButtonWithTitle:@"使用纯代理"];[alert addButtonWithTitle:@"取消"];
                [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result){if(result==NSAlertFirstButtonReturn){self.mode.selectedSegment=0;[self startSelectedMode:"proxy"];}}];return;
            }
            alert.messageText=@"启动系统 VPN？";alert.informativeText=@"TUN 模式会调整系统路由与 DNS，流量按配置分流。程序不会停止其他代理软件。";[alert addButtonWithTitle:@"启动 VPN"];[alert addButtonWithTitle:@"取消"];[alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result){if(result==NSAlertFirstButtonReturn)[self startSelectedMode:"vpn"];}];
        });});
    }
    else [self startSelectedMode:"proxy"];
}
- (void)install:(id)sender {
    NSAlert *alert=[NSAlert new];alert.messageText=@"安装或修复后台组件";alert.informativeText=@"系统将请求管理员授权，以安装 VPN 后台服务。安装不会自动连接；修复会断开本软件已有的连接。";[alert addButtonWithTitle:@"继续"];[alert addButtonWithTitle:@"取消"];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse choice){if(choice!=NSAlertFirstButtonReturn)return;NSString *app=NSBundle.mainBundle.bundlePath;
        NSString *(^quote)(NSString*)=^NSString*(NSString *v){return [@"'" stringByAppendingFormat:@"%@'",[v stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"]];};NSString *command=[NSString stringWithFormat:@"%@ install %u --app %@",quote([app stringByAppendingPathComponent:@"Contents/Resources/bin/pvpn-service"]),getuid(),quote(app)];NSString *literal=[[command stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"] stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
        NSAppleScript *script=[[NSAppleScript alloc] initWithSource:[NSString stringWithFormat:@"do shell script \"%@\" with administrator privileges",literal]];NSDictionary *error=nil;[script executeAndReturnError:&error];if(error)[self alert:error[NSAppleScriptErrorMessage] ?: @"后台安装失败"];[self refresh:nil];
    }];
}
- (void)edit:(id)sender {
    if(self.editorPanel)return;self.editorPanel=[[NSPanel alloc] initWithContentRect:NSMakeRect(0,0,780,560) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];self.editorPanel.title=@"配置与分流规则";NSView *view=self.editorPanel.contentView;[view addSubview:Label(@"JSON 决定哪些走 VPN、哪些直连。保存后下次连接生效。",12,NO,NSMakeRect(20,518,740,24))];
    NSScrollView *scroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(20,70,740,434)];scroll.hasVerticalScroller=YES;scroll.hasHorizontalScroller=YES;scroll.borderType=NSBezelBorder;self.editor=[[NSTextView alloc] initWithFrame:scroll.bounds];self.editor.richText=NO;self.editor.automaticQuoteSubstitutionEnabled=NO;self.editor.automaticDashSubstitutionEnabled=NO;self.editor.font=[NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular];self.editor.textContainerInset=NSMakeSize(8,8);scroll.documentView=self.editor;[view addSubview:scroll];
    try{self.editor.string=S(pvpn::read(C(Profile)));}catch(...){NSString *example=[NSBundle.mainBundle pathForResource:@"config.example" ofType:@"json"];self.editor.string=[NSString stringWithContentsOfFile:example encoding:NSUTF8StringEncoding error:nil] ?: @"{}";}
    [self button:@"导入 JSON…" action:@selector(importConfig:) frame:NSMakeRect(18,20,126,32) view:view];[self button:@"导入私钥…" action:@selector(importKey:) frame:NSMakeRect(148,20,126,32) view:view];[self button:@"取消" action:@selector(cancelEdit:) frame:NSMakeRect(548,20,100,32) view:view];[self button:@"校验并保存" action:@selector(saveEdit:) frame:NSMakeRect(650,20,112,32) view:view];[self.window beginSheet:self.editorPanel completionHandler:nil];
}
- (void)cancelEdit:(id)sender {[self.window endSheet:self.editorPanel];self.editorPanel=nil;self.editor=nil;}
- (void)importConfig:(id)sender {
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=NO;panel.allowsMultipleSelection=NO;[panel beginSheetModalForWindow:self.editorPanel completionHandler:^(NSModalResponse r){if(r==NSModalResponseOK){NSError *error=nil;NSString *text=[NSString stringWithContentsOfURL:panel.URL encoding:NSUTF8StringEncoding error:&error];if(text)self.editor.string=text;else [self alert:error.localizedDescription];}}];
}
- (void)importKey:(id)sender {
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=NO;panel.allowsMultipleSelection=NO;[panel beginSheetModalForWindow:self.editorPanel completionHandler:^(NSModalResponse r){if(r==NSModalResponseOK){try{auto text=pvpn::trim(pvpn::read(C(panel.URL.path)));pvpn::key(text,"私钥");Save(Keyfile,text+"\n");[self alert:@"私钥已保存为独立的 0600 文件。下次连接生效。"];}catch(const std::exception& e){[self alert:S(e.what())];}}}];
}
- (void)saveEdit:(id)sender {
    try{auto cfg=pvpn::json::parse(C(self.editor.string));pvpn::require(cfg.at("wireguard").value("private_key_file","")=="client.key","GUI 私钥文件名必须为 client.key");pvpn::compile(cfg,pvpn::secret(C(Keyfile)),"proxy");Save(Profile,cfg.dump(2)+"\n");[self cancelEdit:nil];[self loadServer];[self alert:@"配置校验通过并已保存。下次连接时生效。"];}catch(const std::exception& e){[self alert:S(e.what())];}
}
@end
int main(){@autoreleasepool {NSApplication *application=NSApplication.sharedApplication;[application setActivationPolicy:NSApplicationActivationPolicyRegular];static App *delegate;delegate=[App new];application.delegate=delegate;[application run];return 0;}}
