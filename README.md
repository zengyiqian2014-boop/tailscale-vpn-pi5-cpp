# 独立 VPN 3.2.0 · C++17 / macOS GUI

独立 VPN，服务端不需要 Tailscale、组网账号或第三方控制平面。C++17 负责配置、模式选择、校验和进程生命周期；数据通道可选 WireGuard UDP、Trojan over TLS 或 Hysteria2 over QUIC，客户端分流核心固定为 sing-box 1.14.7。原生 Mac 界面使用 Objective-C++ / AppKit。

## 两种模式

| 模式 | 接管范围 | 权限 |
| --- | --- | --- |
| `vpn` | TUN 系统隧道，由配置规则分流系统流量 | 需要管理员权限 |
| `proxy` | 本机 `127.0.0.1:7890` HTTP/SOCKS5 端口，仅处理接入该端口的应用流量 | 普通用户即可 |

## Mac 图形界面

将 `IndependentVPN.app` 放到 `/Applications` 后双击打开。界面提供「纯代理 / VPN / TUN」选择，以及「稳定 TLS / 低延迟 UDP / QUIC 吞吐优先」通道选择、连接与断开、服务器与运行时长、连接日志，以及 JSON 配置和私钥导入。「检测连接」在纯代理模式通过当前代理访问 Cloudflare；TUN 模式先确认两个公网 IPv4 测试地址的路由进入本软件接口，再探测系统连接，结束后再次检查路由。结果显示首字节时间；探测遵循配置分流，不代表所有应用或目的地址均可连通。检测过程中可以继续断开连接，检测不会自动改路由或重启核心。首次运行通过「安装 / 修复后台」调用 macOS 管理员授权；密码由系统处理，不写入配置。修复只停止本软件已有的连接。

连接由 launchd 后台服务持有，关闭窗口、退出界面或 GUI 意外结束都不会停止连接。请使用「断开」按钮或菜单栏「断开连接」停止。核心进程意外退出后以 2–30 秒间隔重试，最多 6 次；网络不可用时不能保证自动恢复。界面的「运行中」表示核心进程在运行，不代表远端握手或互联网探测已经成功；TUN 路由未验证通过时会另外提示。

纯代理只监听配置指定的本机 HTTP/SOCKS5 端口（默认 `127.0.0.1:7890`），应用需自行使用此端口。软件不会自动停用 Shadowrocket 或其他已有网络软件。GUI 启动 VPN 前检查系统 VPN 状态：检测到其他已连接 VPN 时，仅提供「使用纯代理」或「取消」，不会再叠加一套 TUN。没有其他系统 VPN 时再次确认，随后调整系统路由和 DNS。连接后持续检查两个公网 IPv4 地址的系统路由；未进入本软件接口时显示橙色「路由待处理」。检查不能覆盖所有第三方代理、分流规则或特定目的地址，命令行启动也没有 GUI 的冲突拦截。后台组件开机加载，但不会自动启动连接。

配置固定保存在 `/Applications/PureVPN-Profile/config.json`，私钥为同目录 `client.key`。JSON 编辑器校验通过后以 `0600` 原子保存；修改在下次连接生效。私钥导入单独保存，不写入 JSON。后台执行固定的 root 持有的核心，不执行配置内任意程序，也不读取任意私钥路径。TLS 和 QUIC 通道保持证书和服务器名称校验，并使用随机认证密码；密码与证书参数只保存在本机私有配置内。控制接口为仅安装用户和 root 可访问的 Unix socket，日志通过授权接口读取，临时含密钥配置权限为 `0600`。代理核心以普通用户运行，TUN 核心使用管理员权限。

C++ 命令行版仍支持前台运行；按 Ctrl+C 停止。命令行实例与 GUI 不可同时使用同一配置。

## 三种加密通道

`transport` 可选 `wireguard`、`tls` 或 `quic`，与 VPN / 本机代理模式分别选择。未指定 `transport` 时，有 `tls_proxy` 参数则默认 TLS，否则使用 WireGuard。GUI 切换通道时保留其他通道的参数，下次连接生效。

- WireGuard 使用原有 UDP 服务，开销低、延迟较低；当前跨网线路存在明显丢包。
- TLS 使用固定版本核心的 Trojan over TLS 承载 TCP/UDP，提供证书校验和随机密码认证。弱网时可降低应用层丢包，但重传会增加延迟和抖动，不承载 ICMP。
- QUIC 使用 Hysteria2 承载 TCP/UDP，最低 TLS 1.3，并保留证书和服务器名称校验。当前对照测试中下载较快，但 UDP 小包仍大量缺失，不承载 ICMP，也不保证游戏稳定。

TLS 客户端模板为 `config.tls.example.json`。TLS 与 QUIC 共用 `tls_proxy` 中的公网端口、`server_name`、32 位以上随机 `password` 和公开证书 PEM `certificate`；服务端两种协议需配置对应的认证信息。当前部署使用公网端口 `24443`，TLS 走 TCP，QUIC 走 UDP。证书私钥仅留在服务器，不导入客户端。该版本保留 WireGuard 连接参数和 `client.key`，以便在界面切回 UDP。源代码严格拒绝 `insecure` 等关闭校验的字段；TLS 的真实证书不匹配和错误密码均已实测拒绝，QUIC 的错误服务器名称也已实测拒绝。

使用 QUIC 时设定 `"transport": "quic"`。可选的 `quic.up_mbps`、`quic.down_mbps` 分别为上传和下载带宽参数，默认均为 `5` Mbps，只接受 `1`–`50` 的整数，未知字段会被拒绝。例如：

```json
{
  "transport": "quic",
  "quic": {"up_mbps": 5, "down_mbps": 5}
}
```

以上是需合并到完整配置的片段。带宽参数用于传输控制，不是测得速度或带宽保证；应结合实际线路调整。

同一轮 50 个 128 字节 UDP 回显测试：WireGuard 收到 35 个（30% 未收到，中位延迟约 96 ms），TLS 收到 50 个（该轮未丢包，中位延迟约 181 ms，p95 约 604 ms，最大约 2346 ms）。小样本不是持续质量保证，当前线路仍存在明显游戏延迟抖动。

后续两轮 TLS / QUIC 对照，每轮发送 50 个 UDP 回显包：TLS 分别收到 36、50 个，QUIC 分别收到 27、30 个。未收到是指约 6 秒观察窗口内缺失，不能区分永久丢包和更晚到达；已返回包的延迟只反映幸存样本。QUIC 的较低幸存包延迟不能抵消 40%–46% 的窗口内缺失，不能据此承诺游戏体验改善。

## 配置文件

从 `config.example.json` 创建自己的 `config.json`。客户端私钥单独保存在 `client.key`，权限必须为 `0600`：

```bash
chmod 600 client.key
./bin/pvpn check --config config.json --mode proxy
./bin/pvpn run --config config.json --mode proxy
sudo ./bin/pvpn run --config config.json --mode vpn
```

`core` 和 `wireguard.private_key_file` 相对配置文件所在目录解析。`wireguard.server`、`port`、`public_key` 为服务器连接参数，`address` 为服务端分配的客户端 IPv4 `/32` 地址。`direct_interface` 可指定真实物理出口（例如 macOS 的 `en1`），以防多套 VPN 环境造成出口循环；更换网络接口时需同步更新该字段。

Mac 应用安装包已经包含核心。单独使用 C++ 程序或 Linux 版时，请从 [sing-box 1.14.7 官方发布](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7) 下载对应系统/架构的核心，解压后把 `sing-box` 放到 `core` 指定的位置（默认 `bin/sing-box`），并赋予执行权限。修改配置后需停止并重新启动；GUI、菜单和 `--mode` 可以覆盖配置中的默认模式。Mac GUI 后台使用固定安装核心并限定私钥文件名为 `client.key`。

### 决定哪些走 VPN、哪些直连

`routing.rules` 按顺序匹配，第一条命中的规则决定去向。`action` 可为：

- `vpn`：走当前选择的加密通道。
- `direct`：通过真实网络出口直连。
- `block`：拒绝该连接。

规则条件支持 `domain`、`domain_suffix`、`ip_cidr`、`port`、`process_name`、`ip_is_private`。条件值用数组；同一规则内不同条件按 AND 组合，同一数组内按 OR 匹配。`routing.default` 决定未命中规则的流量，支持 `vpn` 或 `direct`。

```json
{
  "default": "vpn",
  "bypass_private": true,
  "rules": [
    {"match": {"ip_cidr": ["192.168.88.0/24"]}, "action": "vpn"},
    {"match": {"domain_suffix": ["example.cn"]}, "action": "direct"},
    {"match": {"domain": ["blocked.example"]}, "action": "block"}
  ]
}
```

示例中远端内网先走隧道，其他私有网段因 `bypass_private=true` 直连。纯域名规则会同步选择对应的 DNS 出口；包含端口等额外条件的规则不做部分 DNS 条件转换。系统 VPN 通过 TUN 的 DNS 接管处理查询；本版本的隧道只承载 IPv4，IPv6 在接管范围内明确拒绝，避免从 IPv4 VPN 旁路。

隧道 DNS 默认使用 TCP，以改善 UDP 查询偶发丢失后长时间等待的问题；查询仍经当前选择的加密通道，不会改为本机直连。`dns.vpn_transport` 可显式设为 `tcp` 或 `udp`，本地直连 DNS 继续使用 UDP。一次冷缓存对照中，UDP 的 3 个查询有 2 个在 4 秒内未返回，TCP 的 3 个均成功，约 0.2–1.4 秒；这是单次对照，不保证所有网络都有同样效果。

未知规则字段、非法动作、非本机代理监听地址、格式错误的密钥或 CIDR 都会报错停止，不会悄悄改成直连。客户端私钥不打印到控制台，生成的临时核心配置为 `0600`。`render` 只允许写入新建的私有文件，不向 stdout 输出含密钥的配置。

## 服务端

WireGuard 通道可以使用已有 WireGuard 服务。为每个客户端分配独立密钥和 `/32` 地址，将客户端公钥加入服务端 peer，再为相应源地址启用到真实互联网出口的转发与 NAT。配置的网卡必须与当前实际出口一致。

此次部署追加了一个独立 peer，并用专用 systemd 单元维护该客户端的转发规则；原 WireGuard 配置已在服务端备份。真实服务器参数、客户端私钥、TLS 认证密码和私有配置不会放进公开源码或 Release。TLS 服务端配置与端口映射说明见 [server/README.md](server/README.md)。

TLS 与 QUIC 已部署为独立服务，并迁移到以下端口映射；客户端的 `tls_proxy.port` 均填写 `24443`：

| 通道 | 公网端口 | 服务器内网监听 |
| --- | --- | --- |
| TLS | TCP `24443` | TCP `443` |
| QUIC | UDP `24443` | UDP `8443` |

公网 `443` 不用于本软件的新转发配置，不修改路由器上已有的 `443` 服务。内部 TLS 监听 `443` 与路由器公网 `443` 是不同的端点。映射服务分别维护 TCP 和 UDP，并保留不属于自身的映射。

## 构建与验证

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j1
ctest --test-dir build --output-on-failure
```

Mac 上额外构建 `pvpn-gui` 与 `pvpn-service`。打包应用（第一个参数是已校验的官方 Mac ARM64 核心）可执行：

```bash
bash macos/build-app.sh /path/to/sing-box /path/to/IndependentVPN.app
```

`src/main.cpp` 和 `service/daemon.cpp` 为 C++17；原生界面 `macos/Launcher.mm` 使用 Objective-C++ 调用 AppKit。`tests/tests.cpp` 覆盖 VPN/代理入口隔离、DNS 与路由规则、IPv6 限制、未知字段和私钥权限，以及 QUIC 参数传递、带宽类型/范围、TLS 校验配置和原通道行为。Mac 的 `tests/network-tests.cpp` 另外覆盖已连接/已断开 VPN 区分、部分路由接管不能算成功、系统命令失败及超时回收。`third_party/json.hpp` 为 nlohmann/json 3.12.0（MIT）。

本机验证包括：真实 GUI 连接代理、HTTP/SOCKS5 通过远端 WireGuard 出口联网、按配置切换直连和隧道、GUI 结束后同一核心继续运行、核心退出后后台自动重启、非法 JSON 不覆盖现有配置、其他用户无法访问控制接口。VPN 模式已通过核心配置校验；用户手动开启 TUN 与另一系统 VPN 后，已在本机复现 IPv4 路由由另一 VPN 接管、本软件接管部分 IPv6 的冲突。3.1.1 已实测启动拦截、取消不连接、切换纯代理、活动 TUN 冲突提示和检测拒绝。随后仅停止本软件 TUN，保留原有系统 VPN，并验证本软件 TUN 路由清理完成；没有停用其他 VPN 来测试独占全局路由。Linux ARM64 命令行版本为静态交叉编译，已校验 ELF 架构，未在 Pi 上运行验证。

原链路 1 MiB 持续下载约 9.45 秒（约 108 KiB/s），小请求首字节约 0.45 秒。进一步对照中，树莓派公网下载和上传 1 MiB 均约 0.27 秒，Mac 到树莓派的隧道内 256 KiB 传输约 8–12 秒，并在服务端观察到明显 TCP 重传。完整通道对照中，1 MiB 下载 TLS 约 6.9 秒（约 148 KiB/s），WireGuard 约 8.2 秒（约 125 KiB/s），提升有限。后续一次 1 MiB TLS 请求在 20 秒内未完成，说明旧样本不能代表当前持续速度；服务端仍可观察到 TCP 重传。切换 MTU、用户态/系统网络栈和备用端口均未消除问题。当前证据将主要瓶颈缩小到 Mac 与树莓派之间的传输路径，具体丢包位置尚未确定。

三轮相同的 256 KiB 隧道内下载对照结果如下。第二、三轮先测 QUIC 再测 TLS；所有列出的下载均完整完成，QUIC 上下行参数均为 5 Mbps。这是短时初筛，未测持续峰值带宽。

| 轮次 | TLS | QUIC |
| --- | --- | --- |
| 1 | 5.985 秒 | 2.075 秒 |
| 2 | 3.478 秒 | 1.601 秒 |
| 3 | 2.733 秒 | 1.323 秒 |

迁移到公网 `24443` 后，QUIC 已验证通过远端出口联网，GUI 检测首字节约 413 ms。TLS 的一次 GUI 检测达到 8 秒超时，随后命令行请求返回 HTTP 200、耗时约 0.398 秒，说明线路仍有波动。

DNS 修复、通道选择和界面检测有助于定位与减少部分卡顿；QUIC 在这三轮下载中更快，但游戏丢包和抖动尚未修复。测试期间保留用户现有代理，没有为吞吐测试自动切换全局 TUN 路由。

## 第三方来源

sing-box 为独立进程，固定版本 1.14.7，下载内容按官方 GitHub Release SHA256 校验。附带其许可证和对应源代码链接。Mac 应用为本地构建和临时签名，未经过 Apple 公证。

- [sing-box 1.14.7 官方发布](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7)
- [对应版本完整源代码](https://github.com/SagerNet/sing-box/tree/v1.14.7)
- [WireGuard 官方快速入门](https://www.wireguard.com/quickstart/)
