# 可选 TLS 服务端

客户端的 `tls_proxy` 使用 sing-box Trojan over TLS 承载 TCP/UDP，TUN 与本机代理两种模式共用分流规则。已有 WireGuard 服务可以同时保留。TLS 通道不承载 ICMP。

此次已在用户的 Pi 5 / Kali 上部署并验证。公开模板不含真实账号、密码、服务器私钥或客户端配置。

部署参考：

1. 从 [sing-box 1.14.7 官方发布](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7) 获取 Linux ARM64 核心。官方压缩包 SHA256 为 `281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a`，校验后安装到 `/usr/local/libexec/independentvpn/sing-box`，root 持有、0755。
2. 创建无登录权限的系统用户 `pvpn-tls`。将 `config.example.json` 配置到 `/etc/independentvpn-tls/config.json`；生成独立随机密码，客户端与服务端一致。可用 `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'` 生成。
3. 使用 OpenSSL 生成 ECDSA P-256 证书与私钥，证书 SAN 包含实际服务器 IP 或名称。将服务端证书、私钥置于同目录 `server.crt`、`server.key`；目录 root:pvpn-tls 0750，文件 root:pvpn-tls 0640。私钥仅留在服务器；客户端 `tls_proxy.certificate` 填写公开证书 PEM，并设置正确 `server_name`。保持证书校验开启。
4. 执行 `sing-box check -c /etc/independentvpn-tls/config.json`，再安装并启用附带的 `independentvpn-tls.service`。该服务以普通系统用户运行，仅授予绑定低端口的能力。
5. 若服务器位于支持 UPnP 的自有路由器后，可将 `portmap.py` 安装到 `/usr/local/libexec/independentvpn/portmap.py`（root:root 0755），安装并启用附带的端口映射服务。它每 60 秒续租一次，租期 600 秒，只维护自身标签对应的 TCP 端口，不替换其他目标的映射，停止时撤销自身映射。可在服务参数添加 `--public-address 服务器公网IPv4`，将映射限制在指定 WAN 地址。

直接公网服务器不需要 UPnP；使用已有手工端口映射时也不必启用映射服务。配置的公网端口应指向 TLS 监听端口。

当前 Pi 部署为新 TCP 连接启用了 Linux BBR，配置文件为 `/etc/sysctl.d/90-independentvpn-tls.conf`；此项影响服务器新建 TCP 连接。原 WireGuard peer 与转发规则保留。客户端网络测试未切换 Mac 的全局路由。

需要停用新增服务时，先停止并禁用 `independentvpn-portmap.service` 和 `independentvpn-tls.service`；端口映射服务会删除其自身的映射。服务器私有配置请自行留存备份。
