"""System utilities: crypto/X25519, OS/network info, ports, services, and certs."""

from __future__ import annotations

import base64
import collections
import datetime
import ipaddress
import math
import os
import platform
import random
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .config import COMMON_SNI_LIST, SERVICE_PROCESS_MAP


# ── Pure-Python RFC 7748 X25519 (compatible with `xray x25519`) ──────────────

_P25519 = (1 << 255) - 19
_A24 = 121665


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    dummy = -swap & (x_2 ^ x_3)
    return x_2 ^ dummy, x_3 ^ dummy


def _x25519_scalar_mult(k_bytes: bytes, u_bytes: bytes) -> bytes:
    k_list = bytearray(k_bytes)
    k_list[0] &= 248
    k_list[31] &= 127
    k_list[31] |= 64
    k = int.from_bytes(k_list, "little")

    u_list = bytearray(u_bytes)
    u_list[31] &= 127
    u = int.from_bytes(u_list, "little") % _P25519

    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        A = (x_2 + z_2) % _P25519
        AA = (A * A) % _P25519
        B = (x_2 - z_2) % _P25519
        BB = (B * B) % _P25519
        E = (AA - BB) % _P25519
        C = (x_3 + z_3) % _P25519
        D = (x_3 - z_3) % _P25519
        DA = (D * A) % _P25519
        CB = (C * B) % _P25519
        x_3 = pow(DA + CB, 2, _P25519)
        z_3 = (x_1 * pow(DA - CB, 2, _P25519)) % _P25519
        x_2 = (AA * BB) % _P25519
        z_2 = (E * (AA + _A24 * E)) % _P25519

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    res = (x_2 * pow(z_2, _P25519 - 2, _P25519)) % _P25519
    return res.to_bytes(32, "little")


def generate_reality_keypair() -> tuple[str, str]:
    """Generate X25519 (private_key, public_key) in Sing-box / Xray raw-URL-base64 format."""
    for cmd in (["sing-box", "generate", "reality-keypair"], ["xray", "x25519"]):
        if shutil.which(cmd[0]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if proc.returncode == 0:
                    priv = pub = ""
                    for line in proc.stdout.splitlines():
                        if ":" in line:
                            k, v = line.split(":", 1)
                            kl = k.strip().lower()
                            if "private" in kl:
                                priv = v.strip()
                            elif "public" in kl or "password" in kl:
                                pub = v.strip()
                    if priv and pub:
                        return priv, pub
            except Exception:
                pass

    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    priv_bytes = bytes(raw)
    basepoint = bytes([9] + [0] * 31)
    pub_bytes = _x25519_scalar_mult(priv_bytes, basepoint)
    priv_b64 = base64.urlsafe_b64encode(priv_bytes).decode("ascii").rstrip("=")
    pub_b64 = base64.urlsafe_b64encode(pub_bytes).decode("ascii").rstrip("=")
    return priv_b64, pub_b64


def generate_uuid() -> str:
    return str(uuid.uuid4())


def generate_password(length: int = 20) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_ss2022_password(method: str) -> str:
    size = 16 if "128" in method else 32
    return base64.b64encode(secrets.token_bytes(size)).decode("ascii")


def generate_short_id(length: int = 8) -> str:
    return secrets.token_hex(max(1, length // 2))


def generate_path() -> str:
    return "/" + secrets.token_hex(6)


def generate_sni() -> str:
    return random.choice(COMMON_SNI_LIST)


def format_bytes(num: int | float) -> str:
    val = float(max(0, num or 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.2f} TB"


def format_rate(bps: int | float) -> str:
    val = float(max(0, bps or 0))
    if val < 1024.0:
        return f"{int(val)} B/s"
    for unit in ("KB/s", "MB/s", "GB/s"):
        val /= 1024.0
        if val < 1024.0 or unit == "GB/s":
            return f"{val:.2f} {unit}" if val < 100 else f"{val:.1f} {unit}"
    return f"{val:.2f} GB/s"


def ip_suffix(ip: str) -> str:
    clean = (ip or "").strip().strip("[]")
    if not clean:
        return ""
    if "." in clean:
        return clean.split(".")[-1]
    if ":" in clean:
        parts = [p for p in clean.split(":") if p]
        return parts[-1][-4:] if parts else ""
    return clean[-4:]


def fmt_hostport(host: str, port: int | str) -> str:
    h = (host or "0.0.0.0").strip().strip("[]")
    if ":" in h:
        return f"[{h}]:{port}"
    return f"{h}:{port}"


# ── Input Validation Helpers (Security Hardening) ────────────────────────────

_RE_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}$")
_RE_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9._:@+/=^~!#%*?-]{1,256}$")
_RE_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,255}$")
_RE_VERSION = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_RE_TG_TOKEN = re.compile(r"^\d{3,16}:[A-Za-z0-9_-]{3,128}$")
_RE_TG_CHAT = re.compile(r"^(?:-?\d{1,24}|@[A-Za-z0-9_]{3,64})$")


def validate_hostname(value: str, label: str = "域名", allow_empty: bool = False) -> str:
    v = (value or "").strip()
    if not v:
        if allow_empty:
            return ""
        raise ValueError(f"{label}不能为空")
    try:
        ipaddress.ip_address(v.strip("[]"))
        return v.strip("[]")
    except ValueError:
        pass
    if not _RE_HOSTNAME.fullmatch(v):
        raise ValueError(f"{label}格式无效（仅允许合法域名或 IP）")
    return v


def validate_email(value: str, allow_empty: bool = False) -> str:
    v = (value or "").strip()
    if not v:
        if allow_empty:
            return ""
        raise ValueError("邮箱地址不能为空")
    if not _RE_EMAIL.fullmatch(v):
        raise ValueError("邮箱地址格式无效")
    return v


def validate_uuid(value: str, label: str = "UUID") -> str:
    v = (value or "").strip()
    if not v:
        raise ValueError(f"{label}不能为空")
    try:
        return str(uuid.UUID(v))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"{label}格式无效（必须是标准 UUID）") from exc


def validate_date_iso(value: str, allow_empty: bool = True) -> str:
    v = (value or "").strip()
    if not v:
        if allow_empty:
            return ""
        raise ValueError("日期不能为空")
    try:
        return datetime.date.fromisoformat(v).isoformat()
    except ValueError as exc:
        raise ValueError("日期格式无效（应为 YYYY-MM-DD）") from exc


def validate_ip_address(value: str, label: str = "IP 地址") -> str:
    v = (value or "").strip().strip("[]")
    if not v:
        raise ValueError(f"{label}不能为空")
    try:
        return str(ipaddress.ip_address(v))
    except ValueError as exc:
        raise ValueError(f"{label}格式无效（必须是合法的 IPv4 或 IPv6）") from exc


def is_private_or_loopback_ip(value: str) -> bool:
    v = (value or "").strip().strip("[]")
    if not v:
        return False
    try:
        ip = ipaddress.ip_address(v)
        return bool(ip.is_loopback or ip.is_private or ip.is_link_local)
    except ValueError:
        return False


def validate_telegram_token(value: str, allow_empty: bool = True) -> str:
    v = (value or "").strip()
    if not v:
        if allow_empty:
            return ""
        raise ValueError("Telegram Bot Token 不能为空")
    if not _RE_TG_TOKEN.fullmatch(v):
        raise ValueError("Telegram Bot Token 格式无效")
    return v


def validate_telegram_chat_id(value: str, allow_empty: bool = True) -> str:
    v = (value or "").strip()
    if not v:
        if allow_empty:
            return ""
        raise ValueError("Telegram Chat ID 不能为空")
    if not _RE_TG_CHAT.fullmatch(v):
        raise ValueError("Telegram Chat ID 格式无效")
    return v


def normalize_rate_limit_key(client_ip: str) -> str:
    raw = (client_ip or "unknown").strip().strip("[]")
    try:
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                return str(ip.ipv4_mapped)
            return str(ipaddress.IPv6Network(f"{ip}/64", strict=False))
        return str(ip)
    except ValueError:
        return raw[:64] or "unknown"


def validate_safe_token(value: str, label: str = "参数", allow_empty: bool = False) -> str:
    v = (value or "").strip()
    if not v:
        if allow_empty:
            return ""
        raise ValueError(f"{label}不能为空")
    if not _RE_SAFE_TOKEN.fullmatch(v):
        raise ValueError(f"{label}包含非法字符或空格/换行符")
    return v


def validate_url_path(value: str, label: str = "路径") -> str:
    v = (value or "/").strip() or "/"
    if not v.startswith("/"):
        v = "/" + v
    if not _RE_SAFE_PATH.fullmatch(v) or any(ch in v for ch in "\r\n\t\"'\\"):
        raise ValueError(f"{label}包含非法字符")
    return v


def validate_listen_ip(value: str) -> str:
    v = (value or "").strip().strip("[]")
    if not v:
        return ""
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError as exc:
        raise ValueError("监听地址必须是合法的 IPv4 或 IPv6 地址（或留空）") from exc


def validate_version_tag(value: str) -> str:
    v = (value or "").strip().lstrip("v")
    if not v:
        return ""
    if not _RE_VERSION.fullmatch(v) or ".." in v:
        raise ValueError("版本号格式无效")
    return v


# ── System Environment & Metrics ─────────────────────────────────────────────

class SystemHelper:
    """OS/network/service abstraction that works cleanly on Linux VPS and in Demo mode."""

    def __init__(self, demo_mode: bool = False):
        self.demo_mode = demo_mode or (os.name == "nt") or (hasattr(os, "geteuid") and os.geteuid() != 0)
        self._ip_cache: dict[str, tuple[float, Any]] = {}
        self._demo_services: dict[str, bool] = {
            "vless-singbox": True,
            "vless-reality": False,
        }
        self._demo_bbr = False
        self._demo_versions: dict[str, str] = {
            "sing-box": "1.11.4",
            "xray": "25.3.6",
        }
        self._net_lock = threading.Lock()
        self._net_rx_bps: float = 0.0
        self._net_tx_bps: float = 0.0
        self._net_peak_rx: float = 0.0
        self._net_peak_tx: float = 0.0
        self._net_total_rx: int = 0
        self._net_total_tx: int = 0
        self._net_history: collections.deque[dict[str, float]] = collections.deque(maxlen=32)
        self._start_net_sampler()

    @staticmethod
    def _read_proc_net_dev() -> tuple[int, int]:
        net_dev = Path("/proc/net/dev")
        if not net_dev.exists():
            return 0, 0
        rx_sum = tx_sum = 0
        skip_prefixes = ("lo", "tun", "tap", "wg", "docker", "br-", "veth", "virbr", "sit", "ip6tnl")
        try:
            for line in net_dev.read_text(encoding="utf-8", errors="ignore").splitlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                iface = iface.strip()
                if not iface or iface.startswith(skip_prefixes):
                    continue
                cols = rest.split()
                if len(cols) >= 9:
                    rx_sum += int(cols[0])
                    tx_sum += int(cols[8])
        except Exception:
            pass
        return rx_sum, tx_sum

    def _start_net_sampler(self) -> None:
        if self.demo_mode:
            now = time.time()
            for i in range(20):
                rx = 420_000 + 280_000 * abs(math.sin(i * 0.45))
                tx = 140_000 + 95_000 * abs(math.cos(i * 0.38))
                self._net_history.append({"ts": now - (20 - i) * 1.5, "rx": round(rx, 1), "tx": round(tx, 1)})
            self._net_rx_bps = self._net_history[-1]["rx"]
            self._net_tx_bps = self._net_history[-1]["tx"]
            self._net_peak_rx = 920_000.0
            self._net_peak_tx = 310_000.0
            self._net_total_rx = 18 * 1024**3 + 420 * 1024**2
            self._net_total_tx = 6 * 1024**3 + 810 * 1024**2
            return

        last_rx, last_tx = self._read_proc_net_dev()
        last_ts = time.monotonic()
        self._net_total_rx, self._net_total_tx = last_rx, last_tx

        def _loop() -> None:
            nonlocal last_rx, last_tx, last_ts
            while True:
                time.sleep(1.5)
                cur_ts = time.monotonic()
                cur_rx, cur_tx = self._read_proc_net_dev()
                dt = max(0.2, cur_ts - last_ts)
                rx_bps = max(0.0, (cur_rx - last_rx) / dt) if cur_rx >= last_rx else 0.0
                tx_bps = max(0.0, (cur_tx - last_tx) / dt) if cur_tx >= last_tx else 0.0
                last_rx, last_tx, last_ts = cur_rx, cur_tx, cur_ts
                with self._net_lock:
                    self._net_rx_bps = rx_bps
                    self._net_tx_bps = tx_bps
                    self._net_total_rx = cur_rx
                    self._net_total_tx = cur_tx
                    if rx_bps > self._net_peak_rx:
                        self._net_peak_rx = rx_bps
                    if tx_bps > self._net_peak_tx:
                        self._net_peak_tx = tx_bps
                    self._net_history.append({"ts": round(time.time(), 1), "rx": round(rx_bps, 1), "tx": round(tx_bps, 1)})

        t = threading.Thread(target=_loop, name="vless-net-sampler", daemon=True)
        t.start()

    def get_network_speed(self) -> dict[str, Any]:
        if self.demo_mode:
            with self._net_lock:
                step = time.time()
                rx = 360_000 + 480_000 * abs(math.sin(step * 0.7)) + random.uniform(0, 45_000)
                tx = 110_000 + 180_000 * abs(math.cos(step * 0.55)) + random.uniform(0, 25_000)
                self._net_rx_bps = rx
                self._net_tx_bps = tx
                self._net_total_rx += int(rx * 1.5)
                self._net_total_tx += int(tx * 1.5)
                self._net_peak_rx = max(self._net_peak_rx, rx)
                self._net_peak_tx = max(self._net_peak_tx, tx)
                self._net_history.append({"ts": round(step, 1), "rx": round(rx, 1), "tx": round(tx, 1)})
                hist = list(self._net_history)
                return {
                    "rx_bps": round(rx, 1),
                    "tx_bps": round(tx, 1),
                    "rx_fmt": format_rate(rx),
                    "tx_fmt": format_rate(tx),
                    "peak_rx_fmt": format_rate(self._net_peak_rx),
                    "peak_tx_fmt": format_rate(self._net_peak_tx),
                    "total_rx": self._net_total_rx,
                    "total_tx": self._net_total_tx,
                    "total_rx_fmt": format_bytes(self._net_total_rx),
                    "total_tx_fmt": format_bytes(self._net_total_tx),
                    "history": hist,
                }
        with self._net_lock:
            rx = self._net_rx_bps
            tx = self._net_tx_bps
            hist = list(self._net_history)
            if len(hist) < 2:
                now = round(time.time(), 1)
                hist = [{"ts": now - 1.5, "rx": round(rx, 1), "tx": round(tx, 1)}, {"ts": now, "rx": round(rx, 1), "tx": round(tx, 1)}]
            return {
                "rx_bps": round(rx, 1),
                "tx_bps": round(tx, 1),
                "rx_fmt": format_rate(rx),
                "tx_fmt": format_rate(tx),
                "peak_rx_fmt": format_rate(self._net_peak_rx),
                "peak_tx_fmt": format_rate(self._net_peak_tx),
                "total_rx": self._net_total_rx,
                "total_tx": self._net_total_tx,
                "total_rx_fmt": format_bytes(self._net_total_rx),
                "total_tx_fmt": format_bytes(self._net_total_tx),
                "history": hist,
            }

    def is_linux_root(self) -> bool:
        return not self.demo_mode and os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0

    def detect_distro(self) -> str:
        if os.name == "nt":
            return "windows-demo"
        os_rel = Path("/etc/os-release")
        if os_rel.exists():
            txt = os_rel.read_text(encoding="utf-8", errors="ignore").lower()
            for d in ("alpine", "ubuntu", "debian", "centos", "rocky", "almalinux", "fedora"):
                if f"id={d}" in txt or f'id="{d}"' in txt:
                    return "centos" if d in ("rocky", "almalinux", "fedora") else d
        return "linux"

    def detect_init_system(self) -> str:
        if self.demo_mode:
            return "demo"
        if shutil.which("systemctl") and Path("/run/systemd/system").exists():
            return "systemd"
        if shutil.which("rc-service"):
            return "openrc"
        return "unknown"

    def detect_arch(self) -> str:
        m = platform.machine().lower()
        if m in ("x86_64", "amd64"):
            return "amd64"
        if m in ("aarch64", "arm64"):
            return "arm64"
        if m in ("armv7l", "armhf", "armv7"):
            return "armv7"
        return m

    def run_cmd(
        self,
        cmd: list[str],
        timeout: int = 60,
        cwd: str | Path | None = None,
        input_text: str | None = None,
    ) -> tuple[int, str, str]:
        if self.demo_mode:
            return 0, "[demo-mode] command simulated", ""
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                cwd=str(cwd) if cwd is not None else None,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
        except subprocess.TimeoutExpired:
            return 124, "", "命令执行超时"
        except Exception as exc:
            return 1, "", str(exc)

    def http_get_text(self, url: str, timeout: int = 6, max_bytes: int = 65536) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "VLESS-Web/3.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(max_bytes).decode("utf-8", errors="ignore").strip()

    def get_public_ips(self, force: bool = False) -> dict[str, Any]:
        now = time.time()
        cached = self._ip_cache.get("ips")
        if cached and not force and (now - cached[0] < 600):
            return dict(cached[1])

        if self.demo_mode:
            info: dict[str, Any] = {"ipv4": "203.0.113.42", "ipv6": "", "ipv4_is_nat": False, "country": "US"}
            self._ip_cache["ips"] = (now, info)
            return dict(info)

        ipv4 = ""
        ipv6 = ""
        for url in ("https://api4.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"):
            try:
                val = self.http_get_text(url, timeout=4)
                ipaddress.IPv4Address(val)
                ipv4 = val
                break
            except Exception:
                continue

        for url in ("https://api6.ipify.org", "https://ipv6.icanhazip.com"):
            try:
                val = self.http_get_text(url, timeout=4)
                ipaddress.IPv6Address(val)
                ipv6 = val
                break
            except Exception:
                continue

        # Detect NAT IPv4: outbound public IPv4 is not directly bound on any local interface
        ipv4_is_nat = False
        if ipv4:
            rc, out, _ = self.run_cmd(["ip", "-o", "-4", "addr", "show", "scope", "global"], timeout=4)
            if rc == 0:
                local_v4 = re.findall(r"\binet\s+([0-9.]+)/", out)
                if local_v4 and ipv4 not in local_v4:
                    ipv4_is_nat = True

        country = ""
        target_ip = ipv6 if (ipv4_is_nat and ipv6) else (ipv4 or ipv6)
        if target_ip:
            for url in (f"https://ipinfo.io/{target_ip}/country", "https://ifconfig.co/country-iso"):
                try:
                    c = self.http_get_text(url, timeout=4).upper()
                    if re.fullmatch(r"[A-Z]{2}", c):
                        country = c
                        break
                except Exception:
                    continue

        info = {"ipv4": ipv4, "ipv6": ipv6, "ipv4_is_nat": ipv4_is_nat, "country": country}
        self._ip_cache["ips"] = (now, info)
        return dict(info)

    def get_local_ips(self) -> list[str]:
        if self.demo_mode:
            return ["203.0.113.42", "203.0.113.43"]
        rc, out, _ = self.run_cmd(["ip", "-o", "addr", "show", "scope", "global"], timeout=5)
        ips: list[str] = []
        if rc == 0:
            for line in out.splitlines():
                m = re.search(r"\b(?:inet|inet6)\s+([^/\s]+)", line)
                if m:
                    ip = m.group(1)
                    if ip not in ips and not ip.startswith(("fe80:", "127.", "10.", "172.16.", "192.168.")):
                        ips.append(ip)
        return ips

    def has_ipv6(self) -> bool:
        if self.demo_mode:
            return False
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                s.bind(("::", 0))
            return True
        except OSError:
            return False

    def listen_addr(self) -> str:
        return "::" if self.has_ipv6() else "0.0.0.0"

    def is_port_in_use(self, port: int, udp: bool = False) -> bool:
        if self.demo_mode:
            return False
        sock_type = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            try:
                with socket.socket(fam, sock_type) as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind((addr, int(port)))
            except OSError as exc:
                if getattr(exc, "errno", 0) in (98, 48, 10048):
                    return True
        return False

    def pick_free_port(self, exclude: set[int] | None = None, low: int = 20000, high: int = 60000) -> int:
        used = set(exclude or ())
        low = max(20000, int(low))
        high = max(low + 1, min(65535, int(high)))
        for _ in range(200):
            p = random.randint(low, high)
            if p not in used and not self.is_port_in_use(p, udp=False) and not self.is_port_in_use(p, udp=True):
                return p
        for p in range(low, high + 1):
            if p not in used:
                return p
        return random.randint(low, high)

    def get_system_stats(self) -> dict[str, Any]:
        os_name = platform.platform()
        kernel = platform.release()
        cpu_cores = os.cpu_count() or 1
        mem_total = mem_used = 0
        disk_total = disk_used = 0
        uptime_sec = 0
        load_avg = [0.0, 0.0, 0.0]

        if os.name == "posix":
            os_rel = Path("/etc/os-release")
            if os_rel.exists():
                for line in os_rel.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("PRETTY_NAME="):
                        os_name = line.split("=", 1)[1].strip().strip('"')
                        break
            try:
                meminfo = {}
                for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        meminfo[parts[0].rstrip(":")] = int(parts[1]) * 1024
                mem_total = meminfo.get("MemTotal", 0)
                mem_avail = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
                mem_used = max(0, mem_total - mem_avail)
            except Exception:
                pass
            try:
                uptime_sec = int(float(Path("/proc/uptime").read_text().split()[0]))
            except Exception:
                pass
            try:
                load_avg = [round(x, 2) for x in os.getloadavg()]
            except Exception:
                pass
        else:
            os_name = f"Windows (演示模式 - {platform.release()})"
            mem_total = 2 * 1024**3
            mem_used = 512 * 1024**2
            uptime_sec = 86400 * 3 + 4520
            load_avg = [0.18, 0.24, 0.21]

        try:
            usage = shutil.disk_usage("/" if os.name == "posix" else Path.cwd().anchor)
            disk_total = usage.total
            disk_used = usage.used
        except Exception:
            pass

        bbr = self.get_bbr_status()
        ips = self.get_public_ips()
        return {
            "os": os_name,
            "distro": self.detect_distro(),
            "init_system": self.detect_init_system(),
            "kernel": kernel,
            "arch": self.detect_arch(),
            "cpu_cores": cpu_cores,
            "load_avg": load_avg,
            "mem_total": mem_total,
            "mem_used": mem_used,
            "mem_percent": round(mem_used / mem_total * 100, 1) if mem_total else 0,
            "disk_total": disk_total,
            "disk_used": disk_used,
            "disk_percent": round(disk_used / disk_total * 100, 1) if disk_total else 0,
            "uptime_sec": uptime_sec,
            "ipv4": ips.get("ipv4", ""),
            "ipv6": ips.get("ipv6", ""),
            "ipv4_is_nat": bool(ips.get("ipv4_is_nat", False)),
            "country": ips.get("country", ""),
            "bbr_enabled": bbr["enabled"],
            "demo_mode": self.demo_mode,
        }

    # ── Service Control ──────────────────────────────────────────────────────

    def service_status(self, service_name: str) -> dict[str, Any]:
        if self.demo_mode:
            running = bool(self._demo_services.get(service_name, False))
            return {"name": service_name, "active": running, "state": "active" if running else "inactive"}

        init = self.detect_init_system()
        if init == "systemd":
            rc, out, _ = self.run_cmd(["systemctl", "is-active", service_name], timeout=5)
            active = out.strip() in ("active", "activating")
            return {"name": service_name, "active": active, "state": out.strip() or ("active" if rc == 0 else "inactive")}
        if init == "openrc":
            rc, _, _ = self.run_cmd(["rc-service", service_name, "status"], timeout=5)
            if rc == 0:
                return {"name": service_name, "active": True, "state": "active"}
            proc = SERVICE_PROCESS_MAP.get(service_name)
            if proc:
                prc, _, _ = self.run_cmd(["pgrep", "-f", proc], timeout=3)
                if prc == 0:
                    return {"name": service_name, "active": True, "state": "active"}
            return {"name": service_name, "active": False, "state": "inactive"}
        return {"name": service_name, "active": False, "state": "unknown"}

    def service_action(self, service_name: str, action: str) -> tuple[bool, str]:
        if service_name not in SERVICE_PROCESS_MAP:
            return False, f"不允许操作未受管的服务: {service_name}"
        if action not in ("start", "stop", "restart", "reload", "enable", "disable"):
            return False, f"不支持的操作: {action}"
        if self.demo_mode:
            if action in ("start", "restart", "reload"):
                self._demo_services[service_name] = True
            elif action == "stop":
                self._demo_services[service_name] = False
            return True, f"[演示模式] {service_name} {action} 成功"

        init = self.detect_init_system()
        if init == "systemd":
            rc, out, err = self.run_cmd(["systemctl", action, service_name], timeout=20)
            if rc != 0 and action == "reload":
                rc, out, err = self.run_cmd(["systemctl", "restart", service_name], timeout=20)
            return rc == 0, err or out or f"{service_name} {action} 完成"
        if init == "openrc":
            if action == "enable":
                rc, out, err = self.run_cmd(["rc-update", "add", service_name, "default"], timeout=10)
            elif action == "disable":
                rc, out, err = self.run_cmd(["rc-update", "del", service_name, "default"], timeout=10)
            else:
                rc, out, err = self.run_cmd(["rc-service", service_name, action], timeout=20)
            return rc == 0, err or out or f"{service_name} {action} 完成"
        return False, "未检测到 systemd 或 OpenRC 服务管理器"

    # ── BBR Management ───────────────────────────────────────────────────────

    def get_bbr_status(self) -> dict[str, Any]:
        if self.demo_mode:
            return {
                "enabled": self._demo_bbr,
                "congestion_control": "bbr" if self._demo_bbr else "cubic",
                "qdisc": "fq" if self._demo_bbr else "fq_codel",
                "kernel": platform.release(),
                "supported": True,
                "conf_exists": self._demo_bbr,
                "rmem_max": 16777216 if self._demo_bbr else 212992,
                "wmem_max": 16777216 if self._demo_bbr else 212992,
                "somaxconn": 32768 if self._demo_bbr else 4096,
            }

        _, cc, _ = self.run_cmd(["sysctl", "-n", "net.ipv4.tcp_congestion_control"], timeout=3)
        _, qdisc, _ = self.run_cmd(["sysctl", "-n", "net.core.default_qdisc"], timeout=3)
        _, avail, _ = self.run_cmd(["sysctl", "-n", "net.ipv4.tcp_available_congestion_control"], timeout=3)
        _, rmem, _ = self.run_cmd(["sysctl", "-n", "net.core.rmem_max"], timeout=3)
        _, wmem, _ = self.run_cmd(["sysctl", "-n", "net.core.wmem_max"], timeout=3)
        _, somax, _ = self.run_cmd(["sysctl", "-n", "net.core.somaxconn"], timeout=3)

        return {
            "enabled": (cc == "bbr" and qdisc == "fq"),
            "congestion_control": cc or "unknown",
            "qdisc": qdisc or "unknown",
            "kernel": platform.release(),
            "supported": "bbr" in avail or Path("/lib/modules").exists(),
            "conf_exists": Path("/etc/sysctl.d/99-bbr-proxy.conf").exists(),
            "rmem_max": int(rmem) if rmem.isdigit() else 0,
            "wmem_max": int(wmem) if wmem.isdigit() else 0,
            "somaxconn": int(somax) if somax.isdigit() else 0,
        }

    def enable_bbr(self) -> tuple[bool, str]:
        if self.demo_mode:
            self._demo_bbr = True
            return True, "[演示模式] BBR + FQ 网络优化已启用"

        self.run_cmd(["modprobe", "tcp_bbr"], timeout=5)
        _, avail, _ = self.run_cmd(["sysctl", "-n", "net.ipv4.tcp_available_congestion_control"], timeout=5)
        if "bbr" not in avail:
            return False, "当前内核不支持 BBR 模块（需要 Linux 内核 4.9+）"

        mem_mb = 1024
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    mem_mb = int(line.split()[1]) // 1024
                    break
        except Exception:
            pass

        buf = 16777216 if mem_mb >= 1024 else 8388608
        conf = (
            "# VLESS-Web BBR & TCP/UDP Optimization\n"
            "net.core.default_qdisc = fq\n"
            "net.ipv4.tcp_congestion_control = bbr\n"
            f"net.core.rmem_max = {buf}\n"
            f"net.core.wmem_max = {buf}\n"
            "net.core.rmem_default = 262144\n"
            "net.core.wmem_default = 262144\n"
            f"net.ipv4.tcp_rmem = 4096 87380 {buf}\n"
            f"net.ipv4.tcp_wmem = 4096 65536 {buf}\n"
            "net.core.somaxconn = 32768\n"
            "net.core.netdev_max_backlog = 16384\n"
            "net.ipv4.tcp_max_syn_backlog = 8192\n"
            "net.ipv4.tcp_fastopen = 3\n"
            "net.ipv4.tcp_mtu_probing = 1\n"
            "fs.file-max = 1000000\n"
        )
        conf_path = Path("/etc/sysctl.d/99-bbr-proxy.conf")
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        conf_path.write_text(conf, encoding="utf-8")
        rc, out, err = self.run_cmd(["sysctl", "--system"], timeout=10)
        if rc != 0:
            self.run_cmd(["sysctl", "-p", str(conf_path)], timeout=10)
        status = self.get_bbr_status()
        if status["enabled"]:
            return True, "BBR + FQ 网络优化已生效"
        return False, err or "BBR 参数写入完成但未生效，请检查虚拟化环境（OpenVZ/LXC 可能受限）"

    def disable_bbr(self) -> tuple[bool, str]:
        if self.demo_mode:
            self._demo_bbr = False
            return True, "[演示模式] 已移除 BBR 优化配置"
        conf_path = Path("/etc/sysctl.d/99-bbr-proxy.conf")
        if conf_path.exists():
            conf_path.unlink()
        self.run_cmd(["sysctl", "--system"], timeout=10)
        return True, "已移除 BBR 优化配置文件"

    # ── Self-Signed Certificates ─────────────────────────────────────────────

    def ensure_self_signed_cert(self, cert_path: Path, key_path: Path, sni: str) -> tuple[bool, str]:
        sni = validate_hostname(sni or "www.bing.com", label="SNI 域名")
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        if self.demo_mode:
            if not cert_path.exists():
                cert_path.write_text(f"-----BEGIN CERTIFICATE-----\nDEMO-CERT-{sni}\n-----END CERTIFICATE-----\n", encoding="utf-8")
            if not key_path.exists():
                key_path.write_text("-----BEGIN PRIVATE KEY-----\nDEMO-KEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
            return True, f"[演示模式] 自签证书已就绪 ({sni})"

        if cert_path.exists() and key_path.exists():
            return True, f"证书已存在: {cert_path}"

        if not shutil.which("openssl"):
            return False, "未安装 openssl，无法生成自签证书"

        rc, _, err = self.run_cmd(
            [
                "openssl", "req", "-x509", "-nodes",
                "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-subj", f"/CN={sni}", "-days", "3650",
                "-addext", f"subjectAltName=DNS:{sni}",
            ],
            timeout=15,
        )
        if rc != 0:
            # Fallback for older OpenSSL without -addext
            rc, _, err = self.run_cmd(
                [
                    "openssl", "req", "-x509", "-nodes",
                    "-newkey", "rsa:2048",
                    "-keyout", str(key_path), "-out", str(cert_path),
                    "-subj", f"/CN={sni}", "-days", "3650",
                ],
                timeout=15,
            )
        if rc == 0:
            try:
                os.chmod(str(key_path), 0o600)
            except OSError:
                pass
            return True, f"已生成自签证书 (SNI: {sni})"
        return False, err or "生成自签证书失败"
