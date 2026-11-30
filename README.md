# VLESS-Web Telemetry Console

零外部依赖的 **Sing-box 主力多协议代理节点可视化管理面板**（纯 Python 3 标准库后端 + 自包含前端 SPA，内存占用 ~20MB），适配 Debian / Ubuntu / CentOS / Alpine 及 amd64 / arm64 架构，支持 IPv4 / IPv6 双栈与 NAT VPS。

## 核心能力

- **实时主机网络遥测**：每 2 秒无闪烁采样物理网卡上下行速率（RX/TX）、历史峰值、累计吞吐与实时示波曲线，同时监控 CPU / 内存 / 磁盘负载。
- **Sing-box 主力 + Xray 辅助双核**：
  - VLESS 主力系列：`VLESS + Reality`、`VLESS + TLS + Vision`、`VLESS + WS + TLS`、`VLESS + WS (无TLS)`、`VLESS + Reality + XHTTP`（Xray 补充）
  - 落地机专用系列：`Shadowsocks 2022`、`Shadowsocks (传统)`、`SOCKS5`、`HTTP`
  - 默认自动分配 `20000–60000` 随机高位端口，离线生成 X25519 密钥与矢量 SVG 二维码。
- **多用户月度配额与聚合订阅**：Sing-box 本地回环连接级流量统计、支持按用户独立设置每月自动重置日（到达重置日自动清零并恢复超额停用）、到期自动禁用、Telegram 推送，内置免 Nginx 实时托管订阅（V2Ray Base64 / Clash Mihomo YAML / Surge Conf）。
- **智能分流与链式落地**：一键主流服务分流规则 + 自定义域名/IP 规则、粘贴单条/多条/Base64 分享链接一键解析预览并导入落地节点、负载均衡池、Cloudflare WARP（WGCF / SOCKS5）、多 IP 进出同源路由。
- **引擎、BBR 与双栈证书**：Sing-box / Xray 在线更新、BBR + FQ 一键开关、ACME 免费 Let's Encrypt 证书自动申请（支持 IPv4 / IPv6 验证）与自签证书、原始 JSON 配置检视与实时日志流。
- **安全加固**：PBKDF2-SHA256 密码哈希、HttpOnly SameSite=Strict 会话 Cookie、CSRF 同源校验、IP 级防爆破限流、随机安全入口路径与严格 `CSP: default-src 'self'`。

---

## 新 VPS 一键安装 / 升级

### 方式一：GitHub 一条命令部署（推荐）
在任意新 VPS 上以 `root` 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/chenghaha2018/vless-web/main/install.sh)
```

> 重复运行同一命令即可热更新面板代码，已有的 `/etc/vless-reality/panel.json` 与 `db.json` 会自动保留；内置 GitHub 镜像兜底，适配受限或 IPv6-only VPS。

可选自定义参数：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/chenghaha2018/vless-web/main/install.sh) \
  --port 2053 \
  --user admin \
  --pass 'YourStrongPass' \
  --path '/my-panel'
```

### 方式二：Git Clone 部署

```bash
git clone https://github.com/chenghaha2018/vless-web.git /tmp/vless-web && bash /tmp/vless-web/install.sh && rm -rf /tmp/vless-web
```

---

## 常用运维命令

```bash
vless-web info                     # 查看监听端口、安全路径与账号
vless-web status                   # 查看服务运行状态
vless-web restart                  # 重启面板（修改端口或开启 HTTPS 后）
vless-web logs                     # 实时查看面板日志
vless-web reset-password 新密码     # 重置管理员密码
vless-web uninstall                # 卸载面板程序（保留 /etc/vless-reality 数据）
```

## 本地预览与测试

```bash
# 运行完整端到端与安全审计测试套件
python3 tests/test_panel.py

# 启动本地演示模式（不会修改本机系统配置）
python3 app.py --demo --host 127.0.0.1 --port 2053 --username admin --password admin123
```
