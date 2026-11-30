"""Authentication, PBKDF2 password hashing, signed session cookies, and rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import ssl
import threading
import time
from pathlib import Path
from typing import Any

from .config import DEFAULT_PANEL_PORT
from .storage import DataStore
from .sysutils import normalize_rate_limit_key, validate_hostname

_RE_BASE_PATH = re.compile(r"^(/[A-Za-z0-9._-]{1,64})*$")


def hash_password(password: str, salt: str | None = None) -> str:
    salt_str = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_str.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256$120000${salt_str}${base64.b64encode(dk).decode('ascii')}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iters_str, salt_str, b64_hash = encoded.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_str.encode("utf-8"), iters)
        expected = base64.b64encode(dk).decode("ascii")
        return hmac.compare_digest(expected, b64_hash)
    except Exception:
        return False


class AuthManager:
    """Manages panel credentials, session signing, secret path, and login rate limiting."""

    COOKIE_NAME = "vless_web_session"
    SESSION_TTL = 7 * 86400
    MAX_FAILURES = 5
    GLOBAL_MAX_FAILURES = 20
    LOCKOUT_SECONDS = 300
    MIN_PASSWORD_LEN = 8

    def __init__(self, store: DataStore, init_overrides: dict[str, Any] | None = None):
        self.store = store
        self._lock = threading.RLock()
        self._failures: dict[str, list[float]] = {}
        self.initial_credentials: dict[str, str] | None = None
        self._ensure_panel_config(init_overrides or {})

    def _ensure_panel_config(self, overrides: dict[str, Any]) -> None:
        with self._lock:
            cfg = self.store.get_panel_config()
            changed = False

            if not cfg.get("secret_key"):
                cfg["secret_key"] = secrets.token_hex(32)
                changed = True

            if not cfg.get("username") or not cfg.get("password_hash"):
                username = overrides.get("username") or "admin"
                plain_password = overrides.get("password") or secrets.token_urlsafe(12)
                cfg["username"] = username
                cfg["password_hash"] = hash_password(plain_password)
                self.initial_credentials = {"username": username, "password": plain_password}
                changed = True

            if "port" not in cfg:
                cfg["port"] = int(overrides.get("port") or DEFAULT_PANEL_PORT)
                changed = True

            if "host" not in cfg:
                cfg["host"] = overrides.get("host") or "0.0.0.0"
                changed = True

            if "base_path" not in cfg:
                bp = overrides.get("base_path")
                if bp is None:
                    bp = ""
                cfg["base_path"] = self.normalize_base_path(bp)
                changed = True

            if "tls_enabled" not in cfg:
                cfg["tls_enabled"] = False
                cfg["tls_cert"] = ""
                cfg["tls_key"] = ""
                changed = True

            if "title" not in cfg:
                cfg["title"] = "VLESS-Web 节点管理面板"
                changed = True

            if "trust_proxy_headers" not in cfg:
                cfg["trust_proxy_headers"] = False
                changed = True

            if overrides.get("force_reset_password"):
                plain = overrides["force_reset_password"]
                cfg["password_hash"] = hash_password(plain)
                # Always rotate session signing key so all prior sessions are immediately revoked
                cfg["secret_key"] = secrets.token_hex(32)
                self.initial_credentials = {"username": cfg["username"], "password": plain}
                changed = True

            if changed:
                self.store.save_panel_config(cfg)

    @staticmethod
    def normalize_base_path(path: str) -> str:
        p = (path or "").strip()
        if not p or p == "/":
            return ""
        if not p.startswith("/"):
            p = "/" + p
        p = p.rstrip("/")
        if ".." in p or not _RE_BASE_PATH.fullmatch(p):
            raise ValueError("安全入口路径仅允许字母、数字、点、下划线、短横线和 /")
        return p

    def get_public_settings(self) -> dict[str, Any]:
        cfg = self.store.get_panel_config()
        return {
            "username": cfg.get("username", "admin"),
            "port": int(cfg.get("port", DEFAULT_PANEL_PORT)),
            "host": cfg.get("host", "0.0.0.0"),
            "base_path": cfg.get("base_path", ""),
            "tls_enabled": bool(cfg.get("tls_enabled", False)),
            "tls_cert": cfg.get("tls_cert", ""),
            "tls_key": cfg.get("tls_key", ""),
            "title": cfg.get("title", "VLESS-Web 节点管理面板"),
            "node_address": cfg.get("node_address", ""),
            "trust_proxy_headers": bool(cfg.get("trust_proxy_headers", False)),
        }

    def revoke_all_sessions(self) -> None:
        with self._lock:
            cfg = self.store.get_panel_config()
            cfg["secret_key"] = secrets.token_hex(32)
            self.store.save_panel_config(cfg)

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            cfg = self.store.get_panel_config()
            cur_username = str(cfg.get("username", "admin"))
            new_username = str(updates.get("username") or "").strip() if "username" in updates else ""
            new_pw = str(updates.get("new_password") or "").strip() if "new_password" in updates else ""
            changing_username = bool(new_username and new_username != cur_username)
            changing_password = bool(new_pw)

            if changing_username or changing_password:
                cur_pw = str(updates.get("current_password") or "")
                if not cur_pw or not verify_password(cur_pw, cfg.get("password_hash", "")):
                    raise ValueError("修改管理员账号或密码必须验证当前密码")

            if changing_username:
                if not re.fullmatch(r"[A-Za-z0-9._-]{2,48}", new_username):
                    raise ValueError("管理员账号仅支持 2-48 位字母、数字、点、下划线或短横线")
                cfg["username"] = new_username
                cfg["secret_key"] = secrets.token_hex(32)

            if changing_password:
                if len(new_pw) < self.MIN_PASSWORD_LEN:
                    raise ValueError(f"密码长度不能少于 {self.MIN_PASSWORD_LEN} 位")
                cfg["password_hash"] = hash_password(new_pw)
                cfg["secret_key"] = secrets.token_hex(32)

            if "port" in updates and updates["port"]:
                port = int(updates["port"])
                if not (1 <= port <= 65535):
                    raise ValueError("端口必须在 1-65535 之间")
                cfg["port"] = port
            if "base_path" in updates and updates["base_path"] is not None:
                cfg["base_path"] = self.normalize_base_path(str(updates["base_path"]))
            if "title" in updates and str(updates["title"]).strip():
                cfg["title"] = str(updates["title"]).strip()[:80]
            if "trust_proxy_headers" in updates:
                cfg["trust_proxy_headers"] = bool(updates["trust_proxy_headers"])

            next_tls_enabled = bool(updates["tls_enabled"]) if "tls_enabled" in updates else bool(cfg.get("tls_enabled", False))
            next_tls_cert = cfg.get("tls_cert", "")
            next_tls_key = cfg.get("tls_key", "")
            if "tls_cert" in updates:
                tc = str(updates["tls_cert"]).strip()
                if any(ch in tc for ch in ("\r", "\n", "\x00")):
                    raise ValueError("证书路径包含非法字符")
                next_tls_cert = tc
            if "tls_key" in updates:
                tk = str(updates["tls_key"]).strip()
                if any(ch in tk for ch in ("\r", "\n", "\x00")):
                    raise ValueError("私钥路径包含非法字符")
                next_tls_key = tk

            if next_tls_enabled and not self.store.demo_mode:
                if not next_tls_cert or not next_tls_key:
                    raise ValueError("启用 HTTPS 必须指定证书路径与私钥路径")
                cp, kp = Path(next_tls_cert), Path(next_tls_key)
                if not cp.is_file() or not kp.is_file():
                    raise ValueError("指定的 TLS 证书或私钥文件不存在，拒绝启用 HTTPS")
                try:
                    test_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    test_ctx.load_cert_chain(certfile=str(cp), keyfile=str(kp))
                except (ssl.SSLError, OSError) as exc:
                    raise ValueError(f"TLS 证书与私钥校验失败: {exc}") from exc

            cfg["tls_enabled"] = next_tls_enabled
            cfg["tls_cert"] = next_tls_cert
            cfg["tls_key"] = next_tls_key

            if "node_address" in updates:
                cfg["node_address"] = validate_hostname(str(updates["node_address"]).strip(), label="节点连接地址", allow_empty=True)
            self.store.save_panel_config(cfg)
            return self.get_public_settings()

    def is_rate_limited(self, client_ip: str) -> tuple[bool, int]:
        key = normalize_rate_limit_key(client_ip)
        with self._lock:
            now = time.time()
            if len(self._failures) > 512:
                self._failures = {
                    k: [t for t in v if now - t < self.LOCKOUT_SECONDS]
                    for k, v in self._failures.items()
                }
                self._failures = {k: v for k, v in self._failures.items() if v}

            for bucket_key, limit in ((key, self.MAX_FAILURES), ("__global__", self.GLOBAL_MAX_FAILURES)):
                attempts = [t for t in self._failures.get(bucket_key, []) if now - t < self.LOCKOUT_SECONDS]
                if attempts:
                    self._failures[bucket_key] = attempts
                else:
                    self._failures.pop(bucket_key, None)
                if len(attempts) >= limit:
                    wait = int(self.LOCKOUT_SECONDS - (now - attempts[0])) + 1
                    return True, max(1, wait)
            return False, 0

    def record_failure(self, client_ip: str) -> None:
        key = normalize_rate_limit_key(client_ip)
        with self._lock:
            now = time.time()
            for bucket_key in (key, "__global__"):
                attempts = [t for t in self._failures.get(bucket_key, []) if now - t < self.LOCKOUT_SECONDS]
                attempts.append(now)
                self._failures[bucket_key] = attempts

    def clear_failures(self, client_ip: str) -> None:
        key = normalize_rate_limit_key(client_ip)
        with self._lock:
            self._failures.pop(key, None)

    def authenticate(self, username: str, password: str, client_ip: str) -> tuple[bool, str, str]:
        limited, wait = self.is_rate_limited(client_ip)
        if limited:
            return False, f"登录失败次数过多，请 {wait} 秒后再试", ""
        cfg = self.store.get_panel_config()
        # Evaluate both checks unconditionally to eliminate PBKDF2 username timing oracle
        user_ok = hmac.compare_digest(username.strip(), cfg.get("username", "admin"))
        pass_ok = verify_password(password, cfg.get("password_hash", ""))
        if user_ok and pass_ok:
            self.clear_failures(client_ip)
            token = self.create_token(cfg["username"])
            return True, "登录成功", token
        self.record_failure(client_ip)
        return False, "用户名或密码错误", ""

    def create_token(self, username: str) -> str:
        cfg = self.store.get_panel_config()
        payload = {
            "u": username,
            "exp": int(time.time()) + self.SESSION_TTL,
            "nonce": secrets.token_hex(8),
        }
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        sig = hmac.new(cfg["secret_key"].encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{raw}.{sig}"

    def verify_token(self, token: str) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        try:
            raw, sig = token.rsplit(".", 1)
            cfg = self.store.get_panel_config()
            expected = hmac.new(cfg["secret_key"].encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
            if int(payload.get("exp", 0)) < int(time.time()):
                return None
            if payload.get("u") != cfg.get("username"):
                return None
            return payload
        except Exception:
            return None
