# PureVPN · C++17

独立 WireGuard VPN，服务端不需要 Tailscale、组网账号或第三方控制平面。C++17 程序负责配置、模式选择、校验和进程生命周期；数据通道使用 WireGuard，客户端分流核心为固定版本 sing-box 1.14.7，服务端使用 Linux WireGuard。

## 两种模式

| 模式 | 接管范围 | 权限 |
| --- | --- | --- |
| `vpn` | TUN 系统隧道，由配置规则分流系统流量 | 需要管理员权限 |
| `proxy` | 本机 `127.0.0.1:7890` HTTP/SOCKS5 端口，仅处理接入该端口的应用流量 | 普通用户即可 |

同一配置只能运行一个实例，切换模式前按 Ctrl+C 停止原实例。程序不会自动停用 Shadowrocket 或其他已有网络软件。系统 VPN 由用户主动选择启动；它可能与已有全局 VPN 路由重叠，需由用户决定切换时机。

macOS 安装版双击 `IndependentVPN.app`（独立 VPN）会打开终端菜单：输入 `1` 选择 VPN，输入 `2` 选择代理。VPN 的管理员密码交给系统 `sudo` 提示，不写入配置文件。按 Ctrl+C 停止，临时运行配置随进程清理。当前安装的配置位于 `/Applications/PureVPN-Profile/config.json`。

## 配置文件

从 `config.example.json` 创建自己的 `config.json`。客户端私钥单独保存在 `client.key`，权限必须为 `0600`：

```bash
chmod 600 client.key
./bin/pvpn check --config config.json --mode proxy
./bin/pvpn run --config config.json --mode proxy
sudo ./bin/pvpn run --config config.json --mode vpn
```

`core` 和 `wireguard.private_key_file` 相对配置文件所在目录解析。`wireguard.server`、`port`、`public_key` 为服务器连接参数，`address` 为服务端分配的客户端 IPv4 `/32` 地址。`direct_interface` 可指定真实物理出口（例如 macOS 的 `en1`），以防多套 VPN 环境造成出口循环；更换网络接口时需同步更新该字段。

Mac 应用安装包已经包含核心。单独使用 C++ 程序或 Linux 版时，请从 [sing-box 1.14.7 官方发布](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7) 下载对应系统/架构的核心，解压后把 `sing-box` 放到 `core` 指定的位置（默认 `bin/sing-box`），并赋予执行权限。修改配置后需停止并重新启动；菜单和 `--mode` 可以覆盖配置中的默认模式。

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

`src/main.cpp` 是 C++17 实现。`tests/tests.cpp` 覆盖 VPN/代理入口隔离、DNS 与路由规则、IPv6 限制、未知字段和私钥权限。`third_party/json.hpp` 为 nlohmann/json 3.12.0（MIT）。

Mac 上已经实测 HTTP/SOCKS5 代理通过远端 WireGuard 出口联网，并通过更换配置规则确认同一站点分别走隧道与直连。VPN 模式已通过核心配置校验；为了保持用户现有代理连接，未在用户 Mac 上自动切换全局路由。

## 第三方来源

sing-box 为独立进程，固定版本 1.14.7，下载内容按官方 GitHub Release SHA256 校验。附带其许可证和对应源代码链接。Mac 应用启动器为本地构建，未经过 Apple 公证。

- [sing-box 1.14.7 官方发布](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7)
- [对应版本完整源代码](https://github.com/SagerNet/sing-box/tree/v1.14.7)
- [WireGuard 官方快速入门](https://www.wireguard.com/quickstart/)
