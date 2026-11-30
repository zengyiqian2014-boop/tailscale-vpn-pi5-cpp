# Tailscale VPN for Raspberry Pi 5 · C++17

适用 Raspberry Pi 5、ARM64 Kali/Linux。提供现成的 ARM64 静态可执行文件、C++ 源码、测试和配置示例。`vpnctl` 配置和诊断官方 Tailscale 客户端；加密隧道由 Tailscale/WireGuard 提供。

## 直接使用可执行文件

可执行文件：[`bin/vpnctl-linux-arm64`](bin/vpnctl-linux-arm64)。这是 Linux ARM64 程序，不能在 macOS 或 Windows 上直接运行。

在 Pi 5 上先安装并启动官方 Tailscale 客户端。如果尚未安装，使用 [Tailscale 官方 Linux 安装说明](https://tailscale.com/download/linux)。随后下载本仓库，进入目录执行：

```bash
sha256sum -c SHA256SUMS
sudo sh install.sh
sudo vpnctl setup --apply
```

按提示填写实际内网网段，并通过官方 Tailscale 登录链接加入你的 tailnet；也可直接指定网段：

```bash
sudo vpnctl setup --routes 192.168.10.0/24 --apply
```

在 [管理控制台](https://login.tailscale.com/admin/machines) 批准网关发布的子网路由，在 Access controls 授予指定用户所需的目标 IP/端口权限。`policy.example.json` 是示例，需替换邮箱、网段并核对已有策略。

远程电脑/手机安装官方 Tailscale 客户端并登录同一 tailnet。Linux 客户端还需 `sudo tailscale set --accept-routes=true`，然后即可访问获授权的内网 IP。

`setup` 默认只预览，添加 `--apply` 才写入网络配置；会保留原发布路由，并将原配置备份到 `/var/lib/tailscale-remote-vpn/`。安装脚本只安装 C++ 工具，不下载 Tailscale、不修改路由、不自动执行 VPN 配置。

## 诊断与速度

从外部网络测试，避免本地网段与远端内网重叠：

```bash
vpnctl check --peer 网关Tailscale名称或IP --target 192.168.10.20 --port 443 --require-direct
```

检查 UDP/NAT、直连与中继、内网 TCP 端口。没有检测到 UDP 直连时，`--require-direct` 返回状态码 2。优先建立直连，再用 iperf3 验证实际带宽。吞吐受出口上行、CPU、NAT 和链路质量影响，尚未完成实体 Pi 5 启动或带宽验收。

可选的 UDP GRO 开机优化文件放在 `image-overlay/`，保留供已有系统按需安装；`install.sh` 不会自动启用它们。完整配置恢复与背景说明见 [参考文档](docs/IMAGE-REFERENCE.md)。

## 从 C++ 源码构建

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

- `src/main.cpp`：C++17 配置/诊断实现，通过独立 argv 调用 Tailscale CLI，没有 shell 命令插值。
- `bin/vpnctl-linux-arm64`：ARM64 musl 静态二进制，已核对 ELF 架构及 Pi 5 的 16K 页对齐。
- `tests/tests.cpp`：网段边界、已有路由保留、中继识别、配置格式、参数隔离和超时检查。
- `third_party/`：nlohmann/json 3.12.0，以及第三方许可。
- `BUILD-INFO.json`：原构建记录；其中的镜像哈希仅用于说明既有构建来源。

本工具没有内置密码、Tailscale auth key、API Token 或任何 tailnet 身份。
