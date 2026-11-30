# Pi 5 Kali + Tailscale：C++ 配置工具

目标：Raspberry Pi 5、ARM64 Kali；远程设备使用官方 Tailscale 客户端访问内网。`vpnctl` 用 C++17 实现配置和诊断，通过独立参数调用官方 CLI。加密隧道由 Tailscale/WireGuard 提供。

## 镜像首次启动

将交付的 `.img.xz` 用 Raspberry Pi Imager 的“Use custom”写入至少 32 GB 的 microSD 卡，插入 Pi 5，接内网网线后启动。该镜像基于 Kali 官方 ARM64 镜像，保留其启动固件、桌面与初始用户。初始登录 `kali/kali`，先运行 `passwd` 设置自己的密码。

Tailscale 与 ARM64 静态编译的 C++ `vpnctl` 已预装。网关必须能访问目标内网。在 Pi 上运行：

```bash
sudo vpnctl setup --apply
```

按提示输入实际内网网段，再通过官方登录链接加入你的 tailnet；也可直接指定网段：

```bash
sudo vpnctl setup --routes 192.168.10.0/24 --apply
```

脚本没有内置账号、auth key 或 tailnet 身份。未提供真实内网配置前不会自动发布任何网段。配置会备份原发布路由和转发状态，追加新路由、开启 IPv4 转发。只接收 RFC1918 IPv4 内网，不发布默认路由。

## 批准路由与客户端接入

在 [Tailscale 管理控制台](https://login.tailscale.com/admin/machines) 批准该网关的子网路由，并在 Access controls 授予所需用户访问目标 IP/端口的权限。参考 `policy.example.json`，替换邮箱和网段后合并到已有策略。已有宽泛允许规则的权限会叠加，添加较窄的规则不会撤销已有授权。

远程电脑/手机安装 [官方客户端](https://tailscale.com/download)，登录同一 tailnet。Linux 客户端额外运行 `sudo tailscale set --accept-routes=true`；常见图形客户端默认接收子网路由。然后直接连接内网 IP。企业内部域名需要另配 Split DNS。

## 速度验证

从外部网络测试，避免客户端本地网络与远端内网使用相同网段：

```bash
vpnctl check --peer 网关Tailscale名称或IP --target 192.168.10.20 --port 443 --require-direct
```

该命令检查 UDP/NAT、直连/中继、内网 TCP 端口；`--require-direct` 在没有检测到直连时返回状态码 2。`tailscale ping` 应答只证明到达网关；内网 TCP 连接成功也要确认系统路由确实经由 Tailscale。

UDP 直连通常速度更好；复杂 NAT 或 UDP 封锁可能迫使连接经过 DERP 或 Peer Relay。检查 UDP 出站及返回流量，必要时为网关实际 Tailscale UDP 监听端口配置映射（默认 41641），并核对网关转发防火墙。业务端口无需暴露到公网。

镜像附带 `vpn-performance.service`，开机后会尝试为互联网出口网卡开启官方建议的 UDP GRO 转发优化；网卡不支持或没有 ethtool 时会跳过，不影响启动。查看结果：`journalctl -u vpn-performance.service`。

带宽用 iperf3 实测：目标内网机器运行 `iperf3 -s -B 内网IP`，临时授权测试用户访问 TCP 5201；远端执行 `iperf3 -c 内网IP -P 4 -t 15` 和加 `-R` 的反向测试。测试后停止服务并撤销测试端口授权。实际吞吐受出口上行、CPU 和链路质量限制。

## C++ 源码与编译

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

`src/main.cpp` 是配置/诊断实现；`third_party/json.hpp` 为 nlohmann/json 3.12.0（MIT），没有 Python 运行依赖。网关写入仅支持 Linux；预览和测试可在 macOS 构建运行。通过 `--apply` 才进行网络配置。

镜像内工具路径为 `/usr/local/bin/vpnctl`，源码和本文位于 `/usr/local/share/tailscale-vpn/`。官方 Tailscale 静态二进制与服务单元来自稳定版 1.104.7。

## 配置恢复

原配置保存在 `/var/lib/tailscale-remote-vpn/before-*.json`。如操作中断，转发可能已开启，请检查该备份。用原 `advertise_routes` 列表恢复 `tailscale set --advertise-routes='原路由1,原路由2'`，原为空则使用 `--advertise-routes=''`。之后若有其他管理员更改路由，先保留他们的改动。

若备份中 `forward_file_existed=false`，可删除 `/etc/sysctl.d/99-tailscale-remote-vpn.conf`。只有确认没有其他路由/容器依赖转发时，再用备份中的 `ip_forward` 值恢复 `sysctl -w net.ipv4.ip_forward=原值`。

## 验证范围与来源

构建时验证底图和 Tailscale 的官方 SHA256、C++ 测试、ARM64 ELF 架构、修改后的 ext4 文件系统与压缩镜像完整性。未连接实体 Pi 5，无法声称完成硬件启动或实际吞吐验收；具体结果记录在镜像随附的构建清单。

- [Kali Pi 5 官方文档](https://www.kali.org/docs/arm/raspberry-pi-5/)
- [Tailscale 稳定版组件](https://pkgs.tailscale.com/stable/)
- [子网路由](https://tailscale.com/docs/features/subnet-routers)
- [性能建议](https://tailscale.com/docs/reference/best-practices/performance)
- [连接类型](https://tailscale.com/docs/reference/connection-types)
- [nlohmann/json](https://github.com/nlohmann/json/releases/tag/v3.12.0)
