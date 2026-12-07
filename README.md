# vps-verge

在一台自己的 VPS 上一键搭建个人代理服务端，并生成可直接导入 Clash Verge（mihomo 内核）的配置文件。脚本 `vps-proxy.sh` 在 Linux 控制机上运行，所有操作经 ssh 远程执行。

服务端内容：
- Xray：VLESS + Reality + xtls-rprx-vision
- Hysteria2：自签证书，客户端用证书指纹固定
- 可选：Cloudflare CDN 后备（VLESS + WebSocket + TLS）
- 安全加固：ufw、sshd 只允许密钥登录、fail2ban、BBR、unattended-upgrades

## 前置条件

- 一台 Debian/Ubuntu VPS，有 root 权限。首次运行时如果还没配密钥，需要 root 密码。
- 控制机为 Linux，需要 `bash`、`ssh`、`curl`、`gzip`、`awk`、`ss`。
- 一个域名（建议，示例用 `example.com`）：
  - `vps.example.com`：A 记录指向 VPS，**灰云（DNS only）**；
  - `cdn.example.com`（可选，CDN 后备用）：A 记录指向 VPS，**橙云（Proxied）**，并且 Cloudflare 的 **SSL/TLS 模式设为 Full**（不能是 strict），WebSockets 保持开启。

## 用法

```bash
cp vps.env.example vps.env   # 填入自己的 HOST / DOMAIN / CDN_DOMAIN 等
./vps-proxy.sh install       # 完整安装，幂等，可重复执行
./vps-proxy.sh status        # 只读查看服务、端口、防火墙、sshd、fail2ban、BBR 状态
./vps-proxy.sh test          # 三层测试：服务端自测 / 可达性 / 端到端，任一失败则退出码非 0
./vps-proxy.sh client-config # 从服务端读回参数，重新生成 out/my-vps.yaml
```

- `install` 重复运行不会重新生成已有的 UUID、密钥、short-id、hy2 密码、证书和 WS path。修改服务端文件前会先备份到 VPS 的 `/root/vps-proxy-backups/`。
- 生成的客户端配置在 `out/my-vps.yaml`（权限 600），导入 Clash Verge 即可使用。`out/`、`.cache/` 和 `vps.env` 都已在 `.gitignore` 中排除。

## 三个节点

| 节点 | 协议 | 端口 | 说明 |
|---|---|---|---|
| `my-hy2` | Hysteria2 (UDP) | `PROXY_PORT`/udp | 默认首选；自签证书，客户端用 `fingerprint` 固定，不使用 skip-cert-verify |
| `my-vps` | VLESS + Reality + vision (TCP) | `PROXY_PORT`/tcp | 所在网络屏蔽 UDP 时使用 |
| `my-cdn` | VLESS + WS + TLS，经 Cloudflare | `CDN_PORT` | VPS IP 被封时的后备；源站端口只对 Cloudflare IP 段开放 |

`AUTO` 组是 fallback 类型，顺序由 `CLIENT_AUTO_ORDER` 决定；`PROXY` 组用于手动选择。

## 注意事项

- **端口**：有的 VPS 上游会挡入站 80/443，所以默认用 8443（Reality 走 TCP，Hysteria2 走 UDP）。`test` 的第 2 层通过 VPS 上 ufw 的计数器判断包是否真的到达，不只看本地 connect 是否成功（透明代理会让关着的端口也显示“连通”）。
- **Xray 版本固定为 v26.3.27**：实测 mihomo 1.19.34 的 Reality 客户端和 Xray v26.10.21 / v26.11.9 握手失败（REALITY authentication failed），v26.3.27 正常。在 `vps.env` 里把 `XRAY_VERSION` 留空则安装最新版。v26.3.27 会对 WebSocket 传输给出弃用提示，但仍可正常使用。
- **控制机解析不了 github.com 时**：`test` 下载不到 mihomo 和 geodata，需要手动放进 `.cache/`：
  - `.cache/mihomo`：MetaCubeX/mihomo release 中的 `mihomo-linux-amd64-<版本>.gz`，解压后加可执行权限；
  - `.cache/mihomo-home/GeoSite.dat`、`.cache/mihomo-home/Country.mmdb`：取自 MetaCubeX/meta-rules-dat 的 latest release。
- **密码不落盘**：首次装公钥时，密码只能在运行时交互输入（`read -s`）或通过环境变量 `VPS_PASSWORD` 传入，不写入任何文件。之后 sshd 会关闭密码登录。
- 脚本不修改控制机的网络、DNS、路由和系统代理。
