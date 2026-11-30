#!/bin/bash
# VLESS-Web 一键安装脚本 (适配 Debian / Ubuntu / CentOS / Alpine)
set -e

INSTALL_DIR="/opt/vless-web"
DATA_DIR="/etc/vless-reality"
GITHUB_REPO="${GITHUB_REPO:-chenghaha2018/vless-web}"
GITHUB_BRANCH="${GITHUB_BRANCH:-main}"
PANEL_PORT="${PANEL_PORT:-2053}"
PANEL_USER="${PANEL_USER:-admin}"
PANEL_PASS="${PANEL_PASS:-}"
PANEL_PATH="${PANEL_PATH:-}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info() { echo -e "  ${CYAN}▸${NC} $1"; }
ok()   { echo -e "  ${GREEN}✓${NC} $1"; }
warn() { echo -e "  ${YELLOW}!${NC} $1"; }
err()  { echo -e "  ${RED}✗${NC} $1"; exit 1; }

[[ $(id -u) -ne 0 ]] && err "请使用 root 权限运行此安装脚本"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port) PANEL_PORT="$2"; shift 2 ;;
        --user) PANEL_USER="$2"; shift 2 ;;
        --pass) PANEL_PASS="$2"; shift 2 ;;
        --path) PANEL_PATH="$2"; shift 2 ;;
        --repo) GITHUB_REPO="$2"; shift 2 ;;
        --branch) GITHUB_BRANCH="$2"; shift 2 ;;
        *) shift ;;
    esac
done

detect_distro() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        case "${ID:-}" in
            alpine) echo "alpine" ;;
            ubuntu|debian) echo "debian" ;;
            centos|rocky|almalinux|fedora) echo "centos" ;;
            *) echo "linux" ;;
        esac
    else
        echo "linux"
    fi
}

DISTRO=$(detect_distro)
info "检测到系统: $DISTRO"

# 1. 确保 Python 3 / curl / openssl 已安装
install_prereqs() {
    if command -v python3 >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
        ok "运行环境已就绪 ($(python3 --version))"
        return 0
    fi
    info "正在安装基础依赖 (python3, curl, openssl)..."
    case "$DISTRO" in
        debian)
            apt-get update -qq
            apt-get install -y -qq python3 curl openssl ca-certificates >/dev/null
            ;;
        centos)
            (dnf install -y -q python3 curl openssl ca-certificates 2>/dev/null || yum install -y -q python3 curl openssl ca-certificates) >/dev/null
            ;;
        alpine)
            apk add --no-cache python3 curl openssl ca-certificates bash >/dev/null
            ;;
        *)
            err "请先手动安装 python3、curl 和 openssl"
            ;;
    esac
    ok "依赖安装完成 ($(python3 --version))"
}

install_prereqs

# 2. 部署面板代码到 /opt/vless-web
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
mkdir -p "$INSTALL_DIR" "$DATA_DIR"
chmod 700 "$DATA_DIR"
touch /var/log/vless-web.log
chmod 600 /var/log/vless-web.log

if [[ -f "$SCRIPT_DIR/app.py" && -d "$SCRIPT_DIR/core" && -d "$SCRIPT_DIR/web" ]]; then
    if [[ "$SCRIPT_DIR" != "$INSTALL_DIR" ]]; then
        info "复制本地面板程序到 $INSTALL_DIR ..."
        rm -rf "$INSTALL_DIR/core" "$INSTALL_DIR/web"
        cp -rf "$SCRIPT_DIR/app.py" "$SCRIPT_DIR/core" "$SCRIPT_DIR/web" "$INSTALL_DIR/"
    fi
    chmod +x "$INSTALL_DIR/app.py"
    ok "面板代码部署完成"
elif [[ -n "${PANEL_TAR_URL:-}" ]]; then
    info "从 $PANEL_TAR_URL 下载面板压缩包..."
    tmp=$(mktemp -d)
    curl -fsSL "$PANEL_TAR_URL" -o "$tmp/vless-web.tar.gz"
    rm -rf "$INSTALL_DIR/core" "$INSTALL_DIR/web"
    tar -xzf "$tmp/vless-web.tar.gz" -C "$INSTALL_DIR" --strip-components=1
    rm -rf "$tmp"
    chmod +x "$INSTALL_DIR/app.py"
    ok "面板代码下载完成"
elif [[ -n "${GITHUB_REPO:-}" ]]; then
    info "从 GitHub 仓库 ${GITHUB_REPO} (${GITHUB_BRANCH}) 下载面板..."
    tmp=$(mktemp -d)
    raw_url="https://github.com/${GITHUB_REPO}/archive/refs/heads/${GITHUB_BRANCH}.tar.gz"
    downloaded=false
    for mirror in "" "https://gh-proxy.com/" "https://ghproxy.net/"; do
        if curl -fsSL --connect-timeout 15 --max-time 90 "${mirror}${raw_url}" -o "$tmp/vless-web.tar.gz" && [[ -s "$tmp/vless-web.tar.gz" ]]; then
            downloaded=true
            break
        fi
    done
    [[ "$downloaded" != "true" ]] && { rm -rf "$tmp"; err "下载失败，请检查仓库地址或网络连通性: $raw_url"; }
    tar -xzf "$tmp/vless-web.tar.gz" -C "$tmp" --strip-components=1
    [[ ! -f "$tmp/app.py" || ! -d "$tmp/core" || ! -d "$tmp/web" ]] && { rm -rf "$tmp"; err "压缩包目录结构不正确，缺少 app.py/core/web"; }
    rm -rf "$INSTALL_DIR/core" "$INSTALL_DIR/web"
    cp -rf "$tmp/app.py" "$tmp/core" "$tmp/web" "$INSTALL_DIR/"
    rm -rf "$tmp"
    chmod +x "$INSTALL_DIR/app.py"
    ok "面板代码拉取部署完成"
else
    err "未在当前目录找到 app.py/core/web，请上传完整目录后运行 bash install.sh，或通过 --repo <user/repo> 指定 GitHub 仓库"
fi

# 3. 初始化面板配置与账号密码
if [[ ! -f "$DATA_DIR/panel.json" ]]; then
    [[ -z "$PANEL_PASS" ]] && PANEL_PASS=$(python3 -c "import secrets; print(secrets.token_urlsafe(12))")
    [[ -z "$PANEL_PATH" ]] && PANEL_PATH="/vless-$(python3 -c "import secrets; print(secrets.token_hex(4))")"
    INSTALL_DIR="$INSTALL_DIR" DATA_DIR="$DATA_DIR" PANEL_PORT="$PANEL_PORT" PANEL_USER="$PANEL_USER" PANEL_PASS="$PANEL_PASS" PANEL_PATH="$PANEL_PATH" python3 - <<'PYEOF'
import os, sys
sys.path.insert(0, os.environ["INSTALL_DIR"])
from core.storage import DataStore
from core.auth import AuthManager
store = DataStore(os.environ["DATA_DIR"], demo_mode=False)
AuthManager(store, init_overrides={
    "port": int(os.environ["PANEL_PORT"]),
    "username": os.environ["PANEL_USER"],
    "password": os.environ["PANEL_PASS"],
    "base_path": os.environ["PANEL_PATH"],
})
PYEOF
    NEW_INIT=true
else
    NEW_INIT=false
    PANEL_PORT=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print(json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('port', 2053))")
    PANEL_PATH=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print(json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('base_path', ''))")
    PANEL_USER=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print(json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('username', 'admin'))")
    ok "检测到已有 panel.json，保留原有登录凭据与端口"
fi

# 4. 创建系统服务 (systemd / OpenRC)
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    cat > /etc/systemd/system/vless-web.service <<EOF
[Unit]
Description=VLESS-Web Standalone Proxy Panel
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/env python3 $INSTALL_DIR/app.py --data-dir $DATA_DIR
Restart=always
RestartSec=3
StandardOutput=append:/var/log/vless-web.log
StandardError=append:/var/log/vless-web.log

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable vless-web >/dev/null 2>&1
    systemctl restart vless-web
    ok "systemd 服务 vless-web 已启动并设为开机自启"
elif command -v rc-service >/dev/null 2>&1; then
    cat > /etc/init.d/vless-web <<EOF
#!/sbin/openrc-run
name="VLESS-Web Panel"
command="/usr/bin/python3"
command_args="$INSTALL_DIR/app.py --data-dir $DATA_DIR"
command_background="yes"
pidfile="/run/vless-web.pid"
output_log="/var/log/vless-web.log"
error_log="/var/log/vless-web.log"
depend() { need net; }
EOF
    chmod +x /etc/init.d/vless-web
    rc-update add vless-web default >/dev/null 2>&1
    rc-service vless-web restart
    ok "OpenRC 服务 vless-web 已启动并设为开机自启"
else
    warn "未检测到 systemd/OpenRC，以后台进程启动面板..."
    nohup python3 "$INSTALL_DIR/app.py" --data-dir "$DATA_DIR" >> /var/log/vless-web.log 2>&1 &
fi

# 5. 安装定时任务 (流量统计 + 到期检查)
if command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v "vless-web/app.py" || true
     echo "*/5 * * * * /usr/bin/env python3 $INSTALL_DIR/app.py --data-dir $DATA_DIR --sync-traffic >/dev/null 2>&1"
     echo "0 3 * * * /usr/bin/env python3 $INSTALL_DIR/app.py --data-dir $DATA_DIR --check-expire >/dev/null 2>&1") | crontab -
    ok "已配置流量统计与到期检查定时任务"
fi

# 6. 创建快捷管理命令 vless-web
cat > /usr/local/bin/vless-web <<'EOF'
#!/bin/bash
INSTALL_DIR="/opt/vless-web"
DATA_DIR="/etc/vless-reality"
case "${1:-info}" in
    start|stop|restart|status)
        if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
            systemctl "$1" vless-web
        else
            rc-service vless-web "$1"
        fi
        ;;
    info)
        python3 "$INSTALL_DIR/app.py" --data-dir "$DATA_DIR" --show-info
        ;;
    reset-password)
        [[ -z "$2" ]] && { echo "用法: vless-web reset-password <新密码>"; exit 1; }
        python3 "$INSTALL_DIR/app.py" --data-dir "$DATA_DIR" --reset-password "$2"
        ;;
    logs)
        tail -n 100 -f /var/log/vless-web.log
        ;;
    uninstall)
        systemctl disable --now vless-web 2>/dev/null || rc-service vless-web stop 2>/dev/null || true
        rm -f /etc/systemd/system/vless-web.service /etc/init.d/vless-web /usr/local/bin/vless-web
        systemctl daemon-reload 2>/dev/null || true
        rm -rf "$INSTALL_DIR"
        echo "VLESS-Web 面板已卸载（代理数据目录 $DATA_DIR 已保留）"
        ;;
    *)
        echo "用法: vless-web {info|status|start|stop|restart|logs|reset-password <密码>|uninstall}"
        ;;
esac
EOF
chmod +x /usr/local/bin/vless-web
ln -sf /usr/local/bin/vless-web /usr/bin/vless-web 2>/dev/null || true

IPV4=$(curl -s4 --max-time 4 https://api4.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}')
echo ""
echo "═══════════════════════════════════════════════════════════"
echo -e "  ${GREEN}VLESS-Web 面板安装完成！${NC}"
echo -e "  访问地址: ${CYAN}http://${IPV4:-<VPS_IP>}:${PANEL_PORT}${PANEL_PATH}/${NC}"
echo -e "  管理员账号: ${GREEN}${PANEL_USER}${NC}"
if [[ "$NEW_INIT" == "true" ]]; then
    echo -e "  初始密码: ${YELLOW}${PANEL_PASS}${NC}  (请登录后在「安全与卸载」中修改)"
fi
echo -e "  管理命令: ${CYAN}vless-web info | restart | logs | reset-password <新密码>${NC}"
echo "═══════════════════════════════════════════════════════════"
