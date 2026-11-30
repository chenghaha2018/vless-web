#!/bin/bash
# VLESS-Web 一键安装脚本 (适配 Debian / Ubuntu / CentOS / Alpine)
set -euo pipefail
umask 077

INSTALL_DIR="/opt/vless-web"
DATA_DIR="/etc/vless-reality"
GITHUB_REPO="${GITHUB_REPO:-chenghaha2018/vless-web}"
GITHUB_BRANCH="${GITHUB_BRANCH:-main}"
GITHUB_REF="${GITHUB_REF:-}"
GITHUB_MIRROR="${GITHUB_MIRROR:-}"
EXPECTED_SHA256="${EXPECTED_SHA256:-}"
PANEL_HOST="${PANEL_HOST:-0.0.0.0}"
PANEL_PORT="${PANEL_PORT:-2053}"
PANEL_USER="${PANEL_USER:-admin}"
PANEL_PASS="${PANEL_PASS:-}"
PANEL_PATH="${PANEL_PATH:-}"
TRUST_PROXY="${TRUST_PROXY:-false}"
AUTO_TLS="${AUTO_TLS:-true}"

TMP_DIR=""
cleanup() {
    if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info() { printf '  %b▸%b %s\n' "$CYAN" "$NC" "$1"; }
ok()   { printf '  %b✓%b %s\n' "$GREEN" "$NC" "$1"; }
warn() { printf '  %b!%b %s\n' "$YELLOW" "$NC" "$1"; }
err()  { printf '  %b✗%b %s\n' "$RED" "$NC" "$1" >&2; exit 1; }

[[ $(id -u) -ne 0 ]] && err "请使用 root 权限运行此安装脚本"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host) PANEL_HOST="$2"; shift 2 ;;
        --port) PANEL_PORT="$2"; shift 2 ;;
        --user) PANEL_USER="$2"; shift 2 ;;
        --pass) err "出于安全考虑，禁止通过 --pass 命令行参数传递明文密码（会暴露于 ps 与命令历史），请改用 PANEL_PASS 环境变量或留空自动生成随机密码" ;;
        --path) PANEL_PATH="$2"; shift 2 ;;
        --repo) GITHUB_REPO="$2"; shift 2 ;;
        --branch) GITHUB_BRANCH="$2"; shift 2 ;;
        --ref) GITHUB_REF="$2"; shift 2 ;;
        --sha256) EXPECTED_SHA256="$2"; shift 2 ;;
        --mirror) GITHUB_MIRROR="$2"; shift 2 ;;
        --trust-proxy) TRUST_PROXY="true"; shift ;;
        --no-tls) AUTO_TLS="false"; shift ;;
        *) shift ;;
    esac
done

verify_sha256_file() {
    local file="$1"
    local expected="${2,,}"
    [[ -z "$expected" ]] && return 0
    if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        err "--sha256 格式无效（需 64 位十六进制 SHA-256 摘要）"
    fi
    local actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$file" | awk '{print tolower($1)}')
    else
        actual=$(FILE_TO_HASH="$file" python3 -c "import hashlib, os; print(hashlib.sha256(open(os.environ['FILE_TO_HASH'],'rb').read()).hexdigest())")
    fi
    if [[ "$actual" != "$expected" ]]; then
        err "安装包 SHA-256 完整性校验失败（期望 ${expected:0:16}...，实际 ${actual:0:16}...），已中止安装"
    fi
    ok "安装包 SHA-256 校验通过 (${actual:0:16}...)"
}

detect_distro() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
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
# 仅在以常规脚本文件运行且属主为 root 时启用本地复制，防止 curl | bash 在 /tmp 等目录误装预置文件
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" && "${BASH_SOURCE[0]}" != /dev/fd/* && "${BASH_SOURCE[0]}" != /proc/self/fd/* ]]; then
    cand_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
    if [[ -n "$cand_dir" && -f "$cand_dir/app.py" && -d "$cand_dir/core" && -d "$cand_dir/web" && -O "$cand_dir/app.py" ]]; then
        SCRIPT_DIR="$cand_dir"
    fi
fi

mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$DATA_DIR/certs"
chmod 755 "$INSTALL_DIR"
chmod 700 "$DATA_DIR" "$DATA_DIR/certs"
: >> /var/log/vless-web.log
chmod 600 /var/log/vless-web.log

if [[ -n "$SCRIPT_DIR" ]]; then
    if [[ "$SCRIPT_DIR" != "$INSTALL_DIR" ]]; then
        info "复制本地面板程序到 $INSTALL_DIR ..."
        rm -rf "$INSTALL_DIR/core" "$INSTALL_DIR/web"
        cp -rf "$SCRIPT_DIR/app.py" "$SCRIPT_DIR/core" "$SCRIPT_DIR/web" "$INSTALL_DIR/"
    fi
    chmod 700 "$INSTALL_DIR/app.py"
    ok "面板代码部署完成"
elif [[ -n "${PANEL_TAR_URL:-}" ]]; then
    [[ "$PANEL_TAR_URL" != https://* ]] && err "PANEL_TAR_URL 必须使用 https:// 协议"
    info "从 $PANEL_TAR_URL 下载面板压缩包..."
    TMP_DIR=$(mktemp -d)
    curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 90 "$PANEL_TAR_URL" -o "$TMP_DIR/vless-web.tar.gz"
    verify_sha256_file "$TMP_DIR/vless-web.tar.gz" "$EXPECTED_SHA256"
    tar -xzf "$TMP_DIR/vless-web.tar.gz" -C "$TMP_DIR" --strip-components=1
    [[ ! -f "$TMP_DIR/app.py" || ! -d "$TMP_DIR/core" || ! -d "$TMP_DIR/web" ]] && err "压缩包目录结构不正确，缺少 app.py/core/web"
    rm -rf "$INSTALL_DIR/core" "$INSTALL_DIR/web"
    cp -rf "$TMP_DIR/app.py" "$TMP_DIR/core" "$TMP_DIR/web" "$INSTALL_DIR/"
    chmod 700 "$INSTALL_DIR/app.py"
    ok "面板代码下载完成"
elif [[ -n "${GITHUB_REPO:-}" ]]; then
    if [[ -n "$GITHUB_REF" ]]; then
        raw_url="https://github.com/${GITHUB_REPO}/archive/${GITHUB_REF}.tar.gz"
        ref_label="$GITHUB_REF"
    else
        raw_url="https://github.com/${GITHUB_REPO}/archive/refs/heads/${GITHUB_BRANCH}.tar.gz"
        ref_label="$GITHUB_BRANCH"
    fi
    info "从 GitHub 仓库 ${GITHUB_REPO} (${ref_label}) 下载面板..."
    TMP_DIR=$(mktemp -d)
    dl_url="$raw_url"
    if [[ -n "$GITHUB_MIRROR" ]]; then
        [[ "$GITHUB_MIRROR" != https://* ]] && err "--mirror 必须以 https:// 开头"
        [[ -z "$EXPECTED_SHA256" ]] && err "使用第三方 --mirror 时必须同时传入 --sha256 进行完整性校验"
        [[ "$GITHUB_MIRROR" != */ ]] && GITHUB_MIRROR="${GITHUB_MIRROR}/"
        dl_url="${GITHUB_MIRROR}${raw_url}"
        warn "已按显式参数启用自定义镜像源并强制校验 SHA-256: $GITHUB_MIRROR"
    fi
    if ! curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 90 "$dl_url" -o "$TMP_DIR/vless-web.tar.gz" || [[ ! -s "$TMP_DIR/vless-web.tar.gz" ]]; then
        err "下载失败，请检查网络连通性: $dl_url"
    fi
    verify_sha256_file "$TMP_DIR/vless-web.tar.gz" "$EXPECTED_SHA256"
    tar -xzf "$TMP_DIR/vless-web.tar.gz" -C "$TMP_DIR" --strip-components=1
    [[ ! -f "$TMP_DIR/app.py" || ! -d "$TMP_DIR/core" || ! -d "$TMP_DIR/web" ]] && err "压缩包目录结构不正确，缺少 app.py/core/web"
    rm -rf "$INSTALL_DIR/core" "$INSTALL_DIR/web"
    cp -rf "$TMP_DIR/app.py" "$TMP_DIR/core" "$TMP_DIR/web" "$INSTALL_DIR/"
    chmod 700 "$INSTALL_DIR/app.py"
    ok "面板代码拉取部署完成"
else
    err "未在本地目录找到有效面板程序，请通过 --repo <user/repo> 指定 GitHub 仓库"
fi

# 3. 初始化面板配置与账号密码（首次公网安装默认自动生成本地自签证书启用 HTTPS，杜绝明文登录）
if [[ ! -f "$DATA_DIR/panel.json" ]]; then
    [[ -z "$PANEL_PASS" ]] && PANEL_PASS=$(python3 -c "import secrets; print(secrets.token_urlsafe(14))")
    [[ -z "$PANEL_PATH" ]] && PANEL_PATH="/vless-$(python3 -c "import secrets; print(secrets.token_hex(8))")"
    INIT_TLS="false"
    if [[ "$AUTO_TLS" == "true" && "$PANEL_HOST" != "127.0.0.1" && "$PANEL_HOST" != "::1" ]]; then
        INIT_TLS="true"
    fi
    INSTALL_DIR="$INSTALL_DIR" DATA_DIR="$DATA_DIR" PANEL_HOST="$PANEL_HOST" PANEL_PORT="$PANEL_PORT" \
    PANEL_USER="$PANEL_USER" PANEL_PASS="$PANEL_PASS" PANEL_PATH="$PANEL_PATH" \
    TRUST_PROXY="$TRUST_PROXY" INIT_TLS="$INIT_TLS" python3 - <<'PYEOF'
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["INSTALL_DIR"])
from core.storage import DataStore
from core.auth import AuthManager
from core.sysutils import SystemHelper

store = DataStore(os.environ["DATA_DIR"], demo_mode=False)
overrides = {
    "host": os.environ["PANEL_HOST"],
    "port": int(os.environ["PANEL_PORT"]),
    "username": os.environ["PANEL_USER"],
    "password": os.environ["PANEL_PASS"],
    "base_path": os.environ["PANEL_PATH"],
    "trust_proxy_headers": os.environ["TRUST_PROXY"] == "true",
}
if os.environ["INIT_TLS"] == "true":
    crt = Path(os.environ["DATA_DIR"]) / "certs" / "server.crt"
    key = Path(os.environ["DATA_DIR"]) / "certs" / "server.key"
    ok_cert, _ = SystemHelper(demo_mode=False).ensure_self_signed_cert(crt, key, "vless-panel.local")
    if ok_cert and crt.is_file() and key.is_file():
        overrides["tls_enabled"] = True
        overrides["tls_cert"] = str(crt)
        overrides["tls_key"] = str(key)
AuthManager(store, init_overrides=overrides)
PYEOF
    NEW_INIT=true
else
    NEW_INIT=false
    ok "检测到已有 panel.json，保留原有登录凭据、监听地址与 TLS 配置"
fi

PANEL_HOST=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print(json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('host', '0.0.0.0'))")
PANEL_PORT=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print(json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('port', 2053))")
PANEL_PATH=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print(json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('base_path', ''))")
PANEL_USER=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print(json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('username', 'admin'))")
PANEL_TLS=$(DATA_DIR="$DATA_DIR" python3 -c "import json, os; print('true' if json.load(open(os.environ['DATA_DIR'] + '/panel.json')).get('tls_enabled') else 'false')")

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
PrivateTmp=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
LockPersonality=yes
StandardOutput=append:/var/log/vless-web.log
StandardError=append:/var/log/vless-web.log

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/vless-web.service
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
    chmod 755 /etc/init.d/vless-web
    rc-update add vless-web default >/dev/null 2>&1
    rc-service vless-web restart
    ok "OpenRC 服务 vless-web 已启动并设为开机自启"
else
    warn "未检测到 systemd/OpenRC，以后台进程启动面板（重启后不会自动拉起）..."
    nohup python3 "$INSTALL_DIR/app.py" --data-dir "$DATA_DIR" >> /var/log/vless-web.log 2>&1 &
fi

# 5. 配置日志轮转，防止日志文件长期增长占满磁盘
if [[ -d /etc/logrotate.d ]]; then
    cat > /etc/logrotate.d/vless-web <<'EOF'
/var/log/vless-web.log /var/log/xray/*.log {
    weekly
    rotate 4
    maxsize 20M
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF
    chmod 644 /etc/logrotate.d/vless-web
    ok "已配置 logrotate 日志轮转策略"
fi

# 6. 精确清理旧版重复定时任务（流量同步与到期重置统一由 vless-web 守护进程内置调度）
if command -v crontab >/dev/null 2>&1; then
    existing_cron=$(crontab -l 2>/dev/null || true)
    if printf '%s\n' "$existing_cron" | grep -Eq 'vless-web/app\.py --data-dir /etc/vless-reality --(sync-traffic|check-expire)'; then
        printf '%s\n' "$existing_cron" | grep -Ev 'vless-web/app\.py --data-dir /etc/vless-reality --(sync-traffic|check-expire)' | crontab - || true
        ok "已移除旧版重复 crontab 任务（统一由面板守护进程安全调度）"
    fi
fi

# 7. 创建快捷管理命令 vless-web
cat > /usr/local/bin/vless-web <<'EOF'
#!/bin/bash
set -euo pipefail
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
        if [[ -n "${2:-}" ]]; then
            echo "出于安全考虑，禁止在命令行直接传密码。请直接运行: vless-web reset-password" >&2
            exit 1
        fi
        if [[ ! -t 0 ]]; then
            python3 "$INSTALL_DIR/app.py" --data-dir "$DATA_DIR" --reset-password-stdin
        else
            read -rsp "请输入新管理员密码 (至少 8 位): " new_pw
            echo ""
            read -rsp "请再次确认新密码: " new_pw2
            echo ""
            [[ "$new_pw" != "$new_pw2" ]] && { echo "两次输入的密码不一致" >&2; exit 1; }
            printf '%s\n' "$new_pw" | python3 "$INSTALL_DIR/app.py" --data-dir "$DATA_DIR" --reset-password-stdin
        fi
        ;;
    logs)
        tail -n 100 -f /var/log/vless-web.log
        ;;
    uninstall)
        read -rp "确认卸载 VLESS-Web 面板程序（代理数据目录 $DATA_DIR 将保留）？[y/N]: " ans
        if [[ "${ans,,}" != "y" ]]; then
            echo "已取消卸载"
            exit 0
        fi
        systemctl disable --now vless-web 2>/dev/null || rc-service vless-web stop 2>/dev/null || true
        rm -f /etc/systemd/system/vless-web.service /etc/init.d/vless-web /usr/local/bin/vless-web /etc/logrotate.d/vless-web
        systemctl daemon-reload 2>/dev/null || true
        rm -rf "$INSTALL_DIR"
        echo "VLESS-Web 面板已卸载（代理数据目录 $DATA_DIR 已保留）"
        ;;
    *)
        echo "用法: vless-web {info|status|start|stop|restart|logs|reset-password|uninstall}"
        ;;
esac
EOF
chmod 700 /usr/local/bin/vless-web
ln -sf /usr/local/bin/vless-web /usr/bin/vless-web 2>/dev/null || true

SCHEME="http"
[[ "$PANEL_TLS" == "true" ]] && SCHEME="https"
if [[ "$PANEL_HOST" == "127.0.0.1" || "$PANEL_HOST" == "::1" ]]; then
    DISPLAY_HOST="$PANEL_HOST"
else
    IPV4=$(curl --proto '=https' --tlsv1.2 -s4 --max-time 4 https://api4.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || true)
    DISPLAY_HOST="${IPV4:-<VPS_IP>}"
fi

echo ""
echo "═══════════════════════════════════════════════════════════"
printf '  %bVLESS-Web 面板安装完成！%b\n' "$GREEN" "$NC"
printf '  访问地址: %b%s://%s:%s%s/%b\n' "$CYAN" "$SCHEME" "$DISPLAY_HOST" "$PANEL_PORT" "$PANEL_PATH" "$NC"
printf '  监听地址: %s:%s\n' "$PANEL_HOST" "$PANEL_PORT"
printf '  管理员账号: %b%s%b\n' "$GREEN" "$PANEL_USER" "$NC"
if [[ "$NEW_INIT" == "true" ]]; then
    printf '  初始密码: %b%s%b  (请登录后在「日志与安全」中修改)\n' "$YELLOW" "$PANEL_PASS" "$NC"
    if [[ "$PANEL_TLS" == "true" ]]; then
        printf '  TLS 说明: 已自动启用本地自签 HTTPS，首次访问点击继续后，可在「引擎与证书」一键换发 Let'\''s Encrypt 证书\n'
    fi
fi
printf '  管理命令: %bvless-web info | restart | logs | reset-password%b\n' "$CYAN" "$NC"
echo "═══════════════════════════════════════════════════════════"
