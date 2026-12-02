# 独立 VPN 3.0 · C++17 / macOS GUI

独立 WireGuard VPN，服务端不需要 Tailscale、组网账号或第三方控制平面。C++17 程序负责配置、模式选择、校验和进程生命周期；数据通道使用 WireGuard，客户端分流核心为固定版本 sing-box 1.14.7，服务端使用 Linux WireGuard。

## 两种模式

| 模式 | 接管范围 | 权限 |
| --- | --- | --- |
| `vpn` | TUN 系统隧道，由配置规则分流系统流量 | 需要管理员权限 |
| `proxy` | 本机 `127.0.0.1:7890` HTTP/SOCKS5 端口，仅处理接入该端口的应用流量 | 普通用户即可 |

## Mac 图形界面

将 `IndependentVPN.app` 放到 `/Applications` 后双击打开。界面提供「纯代理 / VPN / TUN」选择、连接与断开、服务器与运行时长、连接日志，以及 JSON 配置和私钥导入。首次运行通过「安装 / 修复后台」调用 macOS 管理员授权；密码由系统处理，不写入配置。修复只停止本软件已有的连接。

连接由 launchd 后台服务持有，关闭窗口、退出界面或 GUI 意外结束都不会停止连接。请使用「断开」按钮或菜单栏「断开连接」停止。核心进程意外退出后以 2–30 秒间隔重试，最多 6 次；网络不可用时不能保证自动恢复。界面的「运行中」表示核心进程在运行，不代表远端握手或互联网探测已经成功。

纯代理只监听配置指定的本机 HTTP/SOCKS5 端口（默认 `127.0.0.1:7890`），应用需自行使用此端口。软件不会自动停用 Shadowrocket 或其他已有网络软件。VPN 模式在点击连接后再次确认，随后调整系统路由和 DNS；可能与已有全局 VPN 的路由重叠，需由用户决定启动时机。后台组件开机加载，但不会自动启动连接。

配置固定保存在 `/Applications/PureVPN-Profile/config.json`，私钥为同目录 `client.key`。JSON 编辑器校验通过后以 `0600` 原子保存；修改在下次连接生效。私钥导入单独保存，不写入 JSON。后台执行固定的 root 持有的核心，不执行配置内任意程序，也不读取任意私钥路径。控制接口为仅安装用户和 root 可访问的 Unix socket，日志通过授权接口读取，临时含密钥配置权限为 `0600`。代理核心以普通用户运行，TUN 核心使用管理员权限。

C++ 命令行版仍支持前台运行；按 Ctrl+C 停止。命令行实例与 GUI 不可同时使用同一配置。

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

- `vpn`：走 WireGuard 隧道。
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

未知规则字段、非法动作、非本机代理监听地址、格式错误的密钥或 CIDR 都会报错停止，不会悄悄改成直连。客户端私钥不打印到控制台，生成的临时核心配置为 `0600`。`render` 只允许写入新建的私有文件，不向 stdout 输出含密钥的配置。

## 服务端

可以使用已有 WireGuard 服务。为每个客户端分配独立密钥和 `/32` 地址，将客户端公钥加入服务端 peer，再为相应源地址启用到真实互联网出口的转发与 NAT。配置的网卡必须与当前实际出口一致。

此次部署追加了一个独立 peer，并用专用 systemd 单元维护该客户端的转发规则；原 WireGuard 配置已在服务端备份。真实服务器参数、客户端私钥和配置不会放进公开源码或 Release。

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

`src/main.cpp` 和 `service/daemon.cpp` 为 C++17；原生界面 `macos/Launcher.mm` 使用 Objective-C++ 调用 AppKit。`tests/tests.cpp` 覆盖 VPN/代理入口隔离、DNS 与路由规则、IPv6 限制、未知字段和私钥权限。`third_party/json.hpp` 为 nlohmann/json 3.12.0（MIT）。

本机验证包括：真实 GUI 连接代理、HTTP/SOCKS5 通过远端 WireGuard 出口联网、按配置切换直连和隧道、GUI 结束后同一核心继续运行、核心退出后后台自动重启、非法 JSON 不覆盖现有配置、其他用户无法访问控制接口。VPN 模式已通过核心配置校验；为了保持用户现有代理连接，未在用户 Mac 上自动切换全局路由。Linux ARM64 命令行版本为静态交叉编译，已校验 ELF 架构，未在 Pi 上运行验证。

此次 1 MiB 持续下载约 9.45 秒（约 108 KiB/s），小请求首字节约 0.45 秒；这是单次测量，不是带宽保证。GUI 和后台生命周期改进不等于网络提速。当前证据尚不能区分跨网链路、UDP 限速或远端出口等因素，不能将卡顿直接归因于界面或 CPU。

## 第三方来源

sing-box 为独立进程，固定版本 1.14.7，下载内容按官方 GitHub Release SHA256 校验。附带其许可证和对应源代码链接。Mac 应用为本地构建和临时签名，未经过 Apple 公证。

- [sing-box 1.14.7 官方发布](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7)
- [对应版本完整源代码](https://github.com/SagerNet/sing-box/tree/v1.14.7)
- [WireGuard 官方快速入门](https://www.wireguard.com/quickstart/)
