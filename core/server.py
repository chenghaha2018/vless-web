"""Zero-dependency multi-threaded HTTP/HTTPS server with REST API, SSE streaming, and Subscription routes."""

from __future__ import annotations

import hmac
import http.cookies
import json
import mimetypes
import queue
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .auth import AuthManager
from .config import SERVICE_PROCESS_MAP
from .links import generate_qr_svg, parse_proxy_links
from .modules import PanelController, _mask_telegram_config
from .storage import DataStore
from .sysutils import SystemHelper, validate_email, validate_hostname
from .tasks import TaskManager


class VlessWebServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64
    max_concurrent_connections = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        store: DataStore,
        auth: AuthManager,
        controller: PanelController,
        web_dir: Path,
    ):
        self.store = store
        self.auth = auth
        self.ctrl = controller
        self.web_dir = web_dir
        self._conn_sem = threading.BoundedSemaphore(self.max_concurrent_connections)
        super().__init__(server_address, PanelRequestHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()


class VlessWebServerV6(VlessWebServer):
    address_family = socket.AF_INET6


def _create_httpd(
    listen_host: str,
    listen_port: int,
    store: DataStore,
    auth: AuthManager,
    ctrl: PanelController,
    web_dir: Path,
) -> tuple[VlessWebServer, str]:
    if listen_host in ("0.0.0.0", "::", "") and socket.has_ipv6:
        try:
            return VlessWebServerV6(("::", listen_port), store, auth, ctrl, web_dir), "[::]"
        except OSError:
            pass
    if ":" in listen_host:
        return VlessWebServerV6((listen_host, listen_port), store, auth, ctrl, web_dir), f"[{listen_host}]"
    return VlessWebServer((listen_host, listen_port), store, auth, ctrl, web_dir), listen_host


class PanelRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15
    server: VlessWebServer  # type: ignore[assignment]

    def setup(self) -> None:
        if hasattr(self.request, "settimeout") and self.timeout is not None:
            try:
                self.request.settimeout(self.timeout)
            except OSError:
                pass
        old_timeout = self.timeout
        self.timeout = None
        try:
            super().setup()
        finally:
            self.timeout = old_timeout

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy per-request stderr logs unless debugging
        return

    def version_string(self) -> str:
        # Avoid leaking Python / BaseHTTP versions in Server header
        return "VLESS-Web"

    # ── Request / Response Helpers ───────────────────────────────────────────

    def _is_loopback_peer(self) -> bool:
        peer = self.client_address[0] if self.client_address else ""
        return peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _trust_proxy(self) -> bool:
        return self._is_loopback_peer() and bool(self.server.auth.get_public_settings().get("trust_proxy_headers", False))

    def _is_https(self) -> bool:
        if isinstance(self.connection, ssl.SSLSocket):
            return True
        return self._trust_proxy() and (self.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"

    def _client_ip(self) -> str:
        peer = self.client_address[0] if self.client_address else "unknown"
        # Only trust proxy headers when explicitly configured behind a local reverse proxy.
        # Prefer X-Real-IP, or the rightmost X-Forwarded-For hop appended by the local proxy (not client-spoofable leftmost).
        if self._trust_proxy():
            xri = (self.headers.get("X-Real-IP") or "").strip()
            if xri:
                return xri
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                hops = [h.strip() for h in xff.split(",") if h.strip()]
                if hops:
                    return hops[-1]
        return peer

    def _base_path(self) -> str:
        return self.server.auth.get_public_settings().get("base_path", "")

    def _origin(self) -> str:
        proto = "https" if self._is_https() else "http"
        raw_host = (self.headers.get("Host") or "").strip()
        if not raw_host or any(ch in raw_host for ch in ("\r", "\n", " ", "/", "\\", "@")):
            raw_host = f"127.0.0.1:{self.server.server_port}"
        return f"{proto}://{raw_host}"

    def _check_csrf(self, method: str = "POST") -> bool:
        sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch == "cross-site":
            self._send_error_json(403, "拒绝跨站请求 (CSRF)")
            return False
        req_host = (self.headers.get("Host") or "").strip().lower()
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            if origin.lower() == "null":
                self._send_error_json(403, "拒绝非法 Origin 请求 (CSRF)")
                return False
            origin_host = urllib.parse.urlsplit(origin).netloc.lower()
            if not req_host or origin_host != req_host:
                self._send_error_json(403, "跨站请求来源不匹配 (CSRF)")
                return False
        else:
            referer = (self.headers.get("Referer") or "").strip()
            if referer:
                ref_host = urllib.parse.urlsplit(referer).netloc.lower()
                if not req_host or ref_host != req_host:
                    self._send_error_json(403, "跨站 Referer 来源不匹配 (CSRF)")
                    return False
        if method in ("POST", "PUT"):
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            if raw_len.isdigit() and int(raw_len) > 0:
                ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    self._send_error_json(415, "写接口仅接受 application/json 请求体")
                    return False
        return True

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("无效的 Content-Length 请求头") from exc
        if length <= 0:
            return {}
        if length > 2 * 1024 * 1024:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("无效的 JSON 请求体") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON 请求体必须是对象")
        return data

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        self.send_header("Cache-Control", "no-store")
        if self._is_https():
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if status in (401, 403, 404):
            self.close_connection = True
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, data: Any, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json({"ok": False, "error": message}, status=status)

    def _get_session_token(self) -> str:
        raw_cookie = self.headers.get("Cookie", "")
        if raw_cookie:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw_cookie)
                morsel = jar.get(AuthManager.COOKIE_NAME)
                if morsel and morsel.value:
                    return morsel.value
            except Exception:
                pass
        auth_hdr = self.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            return auth_hdr[7:].strip()
        return ""

    def _get_session_user(self) -> str | None:
        tok = self._get_session_token()
        if not tok:
            return None
        payload = self.server.auth.verify_token(tok)
        if payload:
            return str(payload.get("u"))
        return None

    def _require_auth(self) -> str | None:
        user = self._get_session_user()
        if not user:
            self._send_error_json(401, "未登录或登录已过期")
            return None
        return user

    # ── Routing ──────────────────────────────────────────────────────────────

    def _strip_base_path(self, raw_path: str) -> str | None:
        parsed = urllib.parse.urlsplit(raw_path)
        path = parsed.path
        # Subscription endpoints always work regardless of panel secret base_path
        if path.startswith("/sub/"):
            return path
        bp = self._base_path()
        if not bp:
            return path
        if path == bp:
            return "/"
        if path.startswith(bp + "/"):
            return path[len(bp):]
        return None

    def do_GET(self) -> None:
        try:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            rel_path = self._strip_base_path(self.path)
            if rel_path is None:
                self._send_bytes(404, b"404 Not Found", "text/plain; charset=utf-8")
                return

            # 1. Public Subscription Endpoints (/sub/<uuid>/...)
            if rel_path.startswith("/sub/"):
                self._handle_subscription_get(rel_path)
                return

            # 2. Public Auth Info
            if rel_path == "/api/auth/me":
                user = self._get_session_user()
                settings = self.server.auth.get_public_settings()
                self._send_json({
                    "ok": True,
                    "authenticated": bool(user),
                    "username": user or "",
                    "title": settings["title"],
                    "demo_mode": self.server.ctrl.sys.demo_mode,
                })
                return

            # 3. Protected API GET routes
            if rel_path.startswith("/api/"):
                if not self._require_auth():
                    return
                self._handle_api_get(rel_path, qs)
                return

            # 4. Static Web UI assets
            self._serve_static(rel_path)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, ssl.SSLError):
            return
        except ValueError as exc:
            self._send_error_json(400, str(exc))
        except Exception:
            self._send_error_json(500, "服务器内部错误")

    def do_POST(self) -> None:
        self._handle_write("POST")

    def do_PUT(self) -> None:
        self._handle_write("PUT")

    def do_DELETE(self) -> None:
        self._handle_write("DELETE")

    def _handle_write(self, method: str) -> None:
        try:
            parsed = urllib.parse.urlsplit(self.path)
            rel_path = self._strip_base_path(self.path)
            if rel_path is None:
                self._send_error_json(404, "Not Found")
                return

            if not self._check_csrf(method):
                return

            is_tls = self._is_https()
            cookie_path = self._base_path() or "/"

            # Login / Logout endpoints
            if rel_path == "/api/auth/login" and method == "POST":
                body = self._read_json_body()
                ok, msg, token = self.server.auth.authenticate(
                    str(body.get("username") or ""),
                    str(body.get("password") or ""),
                    self._client_ip(),
                )
                if not ok:
                    self._send_error_json(401, msg)
                    return
                cookie = f"{AuthManager.COOKIE_NAME}={token}; Path={cookie_path}; HttpOnly; SameSite=Strict; Max-Age={AuthManager.SESSION_TTL}"
                if is_tls:
                    cookie += "; Secure"
                self._send_json({"ok": True, "message": msg}, extra_headers={"Set-Cookie": cookie})
                return

            if rel_path == "/api/auth/logout" and method == "POST":
                raw_tok = self._get_session_token()
                if raw_tok:
                    self.server.auth.revoke_token(raw_tok)
                cookie = f"{AuthManager.COOKIE_NAME}=; Path={cookie_path}; HttpOnly; SameSite=Strict; Max-Age=0"
                if is_tls:
                    cookie += "; Secure"
                self._send_json({"ok": True}, extra_headers={"Set-Cookie": cookie})
                return

            if not rel_path.startswith("/api/"):
                self._send_error_json(404, "Not Found")
                return

            if not self._require_auth():
                return

            body = self._read_json_body() if method in ("POST", "PUT") else {}
            qs = urllib.parse.parse_qs(parsed.query)
            self._handle_api_write(method, rel_path, body, qs)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, ssl.SSLError):
            return
        except ValueError as exc:
            self._send_error_json(400, str(exc))
        except Exception:
            self._send_error_json(500, "服务器内部错误")

    # ── Subscription HTTP Handler ────────────────────────────────────────────

    def _handle_subscription_get(self, rel_path: str) -> None:
        client_ip = self._client_ip()
        if self.server.auth.check_and_record_sub_failure(client_ip, record=False):
            self._send_bytes(429, b"Too Many Requests", "text/plain; charset=utf-8")
            return

        parts = [p for p in rel_path.strip("/").split("/") if p]
        # Isolated per-user route: /sub/u/<user_sub_token>/<fmt>
        # Admin master route:      /sub/<SUB_UUID>/<fmt>
        if len(parts) < 3:
            self._send_bytes(404, b"Invalid subscription URL", "text/plain; charset=utf-8")
            return

        username: str | None = None
        protocol_filter: str | None = None

        if parts[1] == "u":
            if len(parts) < 4:
                self._send_bytes(404, b"Invalid user subscription URL", "text/plain; charset=utf-8")
                return
            user_token = parts[2]
            fmt = parts[3]
            user_obj = self.server.store.find_user_by_sub_token(user_token)
            if not user_obj or not user_obj.get("enabled", True):
                self.server.auth.check_and_record_sub_failure(client_ip, record=True)
                self._send_bytes(403, b"Invalid or disabled user subscription token", "text/plain; charset=utf-8")
                return
            username = user_obj["name"]
            protocol_filter = user_obj["protocol"]
        else:
            sub_uuid = parts[1]
            expected_uuid = self.server.store.get_sub_info().get("SUB_UUID", "")
            if not expected_uuid or not hmac.compare_digest(sub_uuid.encode("utf-8"), expected_uuid.encode("utf-8")):
                self.server.auth.check_and_record_sub_failure(client_ip, record=True)
                self._send_bytes(403, b"Invalid subscription token", "text/plain; charset=utf-8")
                return
            if len(parts) >= 5 and parts[2] == "user":
                self.server.auth.check_and_record_sub_failure(client_ip, record=True)
                self._send_bytes(403, b"Use isolated per-user subscription token (/sub/u/<token>/<fmt>)", "text/plain; charset=utf-8")
                return
            fmt = parts[2]

        links = self.server.ctrl.links
        if fmt in ("base64", "v2ray"):
            content = links.generate_v2ray_sub(username=username, protocol_filter=protocol_filter).encode("utf-8")
            self._send_bytes(200, content, "text/plain; charset=utf-8")
        elif fmt in ("clash", "clash.yaml"):
            content = links.generate_clash_sub(username=username, protocol_filter=protocol_filter).encode("utf-8")
            self._send_bytes(200, content, "text/yaml; charset=utf-8", {"Content-Disposition": 'inline; filename="clash.yaml"'})
        elif fmt in ("surge", "surge.conf"):
            content = links.generate_surge_sub(username=username, protocol_filter=protocol_filter).encode("utf-8")
            self._send_bytes(200, content, "text/plain; charset=utf-8", {"Content-Disposition": 'inline; filename="surge.conf"'})
        else:
            self._send_bytes(404, b"Unknown format", "text/plain; charset=utf-8")

    # ── Static Frontend Files ────────────────────────────────────────────────

    def _serve_static(self, rel_path: str) -> None:
        web_root = self.server.web_dir.resolve()
        target = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        fp = (web_root / target).resolve()
        if not fp.is_relative_to(web_root) or not fp.is_file():
            fp = web_root / "index.html"
        ctype, _ = mimetypes.guess_type(str(fp))
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith(("text/", "application/javascript")):
            ctype += "; charset=utf-8"
        data = fp.read_bytes()
        if fp.name == "index.html":
            bp = self._base_path()
            text = data.decode("utf-8").replace("{{BASE_PATH}}", bp)
            data = text.encode("utf-8")
        self._send_bytes(200, data, ctype)

    # ── API GET Dispatcher ───────────────────────────────────────────────────

    def _handle_api_get(self, path: str, qs: dict[str, list[str]]) -> None:
        ctrl = self.server.ctrl

        if path == "/api/dashboard":
            self._send_json({"ok": True, "data": ctrl.get_dashboard()})
            return
        if path == "/api/net-speed":
            self._send_json({"ok": True, "data": ctrl.sys.get_network_speed()})
            return
        if path == "/api/protocols/catalog":
            self._send_json({"ok": True, "data": ctrl.get_protocol_catalog()})
            return
        if path == "/api/protocols":
            self._send_json({"ok": True, "data": ctrl.list_protocols_enriched()})
            return
        if path.startswith("/api/protocols/defaults/"):
            proto = urllib.parse.unquote(path.split("/api/protocols/defaults/", 1)[1])
            self._send_json({"ok": True, "data": ctrl.generate_protocol_defaults(proto)})
            return
        if path == "/api/qr":
            text = (qs.get("text") or [""])[0]
            if not text:
                self._send_error_json(400, "缺少 text 参数")
                return
            if len(text) > 2048:
                self._send_error_json(400, "二维码文本过长（最多 2048 字符）")
                return
            svg = generate_qr_svg(text)
            self._send_bytes(200, svg.encode("utf-8"), "image/svg+xml; charset=utf-8")
            return
        if path == "/api/cores":
            check = (qs.get("check") or ["0"])[0] in ("1", "true")
            self._send_json({"ok": True, "data": ctrl.installer.get_cores_status(check_remote=check)})
            return
        if path == "/api/users":
            self._send_json({"ok": True, "data": ctrl.list_users_enriched(origin=self._origin())})
            return
        if path == "/api/subscriptions":
            self._send_json({"ok": True, "data": ctrl.get_subscription_overview(origin=self._origin())})
            return
        if path == "/api/services":
            self._send_json({"ok": True, "data": ctrl.list_services()})
            return
        if path == "/api/routing":
            self._send_json({"ok": True, "data": ctrl.get_routing_overview()})
            return
        if path == "/api/bbr":
            self._send_json({"ok": True, "data": ctrl.sys.get_bbr_status()})
            return
        if path == "/api/certs":
            self._send_json({"ok": True, "data": ctrl.get_cert_status()})
            return
        if path == "/api/logs":
            source = (qs.get("source") or ["singbox"])[0]
            try:
                lines = int((qs.get("lines") or ["120"])[0])
            except ValueError:
                lines = 120
            keyword = (qs.get("q") or [""])[0]
            self._send_json({"ok": True, "data": ctrl.read_logs(source=source, lines=lines, keyword=keyword)})
            return
        if path == "/api/settings":
            self._send_json({"ok": True, "data": self.server.auth.get_public_settings()})
            return
        if path == "/api/tasks":
            self._send_json({"ok": True, "data": ctrl.tasks.list_tasks(limit=25)})
            return
        if path.startswith("/api/tasks/") and path.endswith("/stream"):
            task_id = path[len("/api/tasks/"):-len("/stream")]
            self._handle_task_sse(task_id)
            return
        if path.startswith("/api/tasks/"):
            task_id = path[len("/api/tasks/"):]
            task = ctrl.tasks.get_task(task_id)
            if not task:
                self._send_error_json(404, "任务不存在")
                return
            self._send_json({"ok": True, "data": task})
            return
        if path == "/api/config/raw":
            target = (qs.get("file") or ["singbox"])[0]
            reveal = (qs.get("reveal") or ["0"])[0] in ("1", "true")
            fpath = self.server.store.cfg_dir / ("config.json" if target == "xray" else ("db.json" if target == "db" else "singbox.json"))
            text = fpath.read_text(encoding="utf-8", errors="ignore") if fpath.exists() else "{}"
            if not reveal:
                try:
                    parsed_cfg = json.loads(text)
                    secret_keys = {"private_key", "privateKey", "secret", "secretKey", "password", "clash_api_secret", "bot_token"}

                    def _redact(obj: Any) -> Any:
                        if isinstance(obj, dict):
                            return {k: ("***REDACTED***" if (k in secret_keys and v) else _redact(v)) for k, v in obj.items()}
                        if isinstance(obj, list):
                            return [_redact(i) for i in obj]
                        return obj

                    text = json.dumps(_redact(parsed_cfg), ensure_ascii=False, indent=2)
                except Exception:
                    pass
            self._send_json({"ok": True, "data": {"file": fpath.name, "content": text, "redacted": not reveal}})
            return

        self._send_error_json(404, f"未知接口: {path}")

    def _handle_task_sse(self, task_id: str) -> None:
        backlog, q, done_payload = self.server.ctrl.tasks.subscribe(task_id)
        if q is None and done_payload is None:
            self._send_error_json(404, "任务不存在")
            return

        self.close_connection = True
        if hasattr(self.connection, "settimeout"):
            try:
                self.connection.settimeout(30)
            except OSError:
                pass
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        def _emit(event: str, payload: Any) -> None:
            chunk = f"event: {event}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
            self.wfile.write(chunk)
            self.wfile.flush()

        try:
            for item in backlog:
                _emit("log", item)
            if done_payload is not None:
                _emit("done", done_payload)
                return
            assert q is not None
            while True:
                try:
                    ev, pl = q.get(timeout=15)
                    _emit(ev, pl)
                    if ev == "done":
                        break
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            if q is not None:
                self.server.ctrl.tasks.unsubscribe(task_id, q)

    # ── API Write Dispatcher (POST / PUT / DELETE) ───────────────────────────

    def _handle_api_write(self, method: str, path: str, body: dict[str, Any], qs: dict[str, list[str]]) -> None:
        ctrl = self.server.ctrl

        # QR code via POST body (avoids exposing proxy credentials in URL query strings)
        if path == "/api/qr" and method == "POST":
            text = str(body.get("text") or "")
            if not text:
                self._send_error_json(400, "缺少 text 参数")
                return
            if len(text) > 2048:
                self._send_error_json(400, "二维码文本过长（最多 2048 字符）")
                return
            svg = generate_qr_svg(text)
            self._send_bytes(200, svg.encode("utf-8"), "image/svg+xml; charset=utf-8")
            return

        # Protocols
        if path == "/api/protocols/install" and method == "POST":
            tid = ctrl.submit_install_protocol(body)
            self._send_json({"ok": True, "task_id": tid})
            return
        if path.startswith("/api/protocols/") and method == "DELETE":
            proto = urllib.parse.unquote(path[len("/api/protocols/"):])
            port_s = (qs.get("port") or [""])[0]
            port = int(port_s) if port_s.isdigit() else None
            res = ctrl.uninstall_protocol(proto, port=port)
            self._send_json({"ok": True, "data": res})
            return

        # Cores
        if path == "/api/cores/update" and method == "POST":
            tid = ctrl.submit_core_update(
                str(body.get("core") or "sing-box"),
                version=str(body.get("version") or ""),
                channel=str(body.get("channel") or "stable"),
            )
            self._send_json({"ok": True, "task_id": tid})
            return

        # Users & Traffic & Telegram
        if path == "/api/users" and method == "POST":
            u = ctrl.create_user(body)
            self._send_json({"ok": True, "data": u})
            return
        if path.startswith("/api/users/") and method in ("PUT", "DELETE"):
            rest = path[len("/api/users/"):].split("/", 1)
            if len(rest) != 2:
                self._send_error_json(400, "路径格式应为 /api/users/<protocol>/<name>")
                return
            proto, uname = urllib.parse.unquote(rest[0]), urllib.parse.unquote(rest[1])
            if method == "PUT":
                u = ctrl.modify_user(proto, uname, body)
                self._send_json({"ok": True, "data": u})
            else:
                ok = ctrl.remove_user(proto, uname)
                self._send_json({"ok": ok})
            return
        if path == "/api/traffic/sync" and method == "POST":
            res = ctrl.sync_traffic(reset_counters=True)
            self._send_json({"ok": True, "data": res})
            return
        if path == "/api/traffic/settings" and method == "POST":
            if "monthly_reset_day" in body:
                self.server.store.set_monthly_reset_day(int(body["monthly_reset_day"]))
            if "traffic_interval" in body:
                self.server.store.set_traffic_interval(int(body["traffic_interval"]))
            self._send_json({"ok": True})
            return
        if path == "/api/traffic/check-expire" and method == "POST":
            res = ctrl.check_expiry_and_monthly_reset()
            self._send_json({"ok": True, "data": res})
            return
        if path == "/api/telegram" and method == "POST":
            cfg = self.server.store.save_telegram_config(body)
            self._send_json({"ok": True, "data": _mask_telegram_config(cfg)})
            return
        if path == "/api/telegram/test" and method == "POST":
            ok, msg = ctrl.send_telegram("✅ VLESS-Web 面板 Telegram 通知测试成功！")
            self._send_json({"ok": ok, "message": msg})
            return

        # Subscriptions & External Nodes
        if path == "/api/subscriptions/regenerate" and method == "POST":
            res = ctrl.regenerate_subscriptions()
            self._send_json({"ok": True, "data": res})
            return
        if path == "/api/subscriptions/reset-uuid" and method == "POST":
            new_id = ctrl.reset_sub_uuid()
            self._send_json({"ok": True, "data": {"sub_uuid": new_id}})
            return
        if path == "/api/subscriptions/external" and method == "POST":
            if "links" in body and isinstance(body["links"], list):
                self.server.store.save_external_links(body["links"])
            if "subs" in body and isinstance(body["subs"], list):
                self.server.store.save_external_subs(body["subs"])
            ctrl.regenerate_subscriptions()
            self._send_json({"ok": True, "data": ctrl.get_subscription_overview(origin=self._origin())})
            return

        # Services
        if path == "/api/services/action" and method == "POST":
            svc = str(body.get("service") or "").strip()
            act = str(body.get("action") or "").strip()
            if svc == "all" and act == "rebuild":
                res = ctrl.rebuild_and_restart_all()
                self._send_json({"ok": True, "data": res})
                return
            if svc not in SERVICE_PROCESS_MAP:
                raise ValueError(f"不允许操作未受管的服务: {svc}")
            ok, msg = ctrl.sys.service_action(svc, act)
            self._send_json({"ok": ok, "message": msg})
            return

        # Routing, WARP, Chain, Balancer, Multi-IP
        if path == "/api/routing/rules" and method == "POST":
            r = self.server.store.add_routing_rule(
                str(body.get("type") or "custom"),
                str(body.get("outbound") or "direct"),
                str(body.get("domains") or ""),
                str(body.get("ip_version") or "prefer_ipv4"),
            )
            ctrl.reload_routing_configs()
            self._send_json({"ok": True, "data": r})
            return
        if path == "/api/routing/rules/clear" and method == "POST":
            self.server.store.clear_routing_rules()
            ctrl.reload_routing_configs()
            self._send_json({"ok": True})
            return
        if path.startswith("/api/routing/rules/") and method == "DELETE":
            rid = urllib.parse.unquote(path[len("/api/routing/rules/"):])
            ok = self.server.store.delete_routing_rule(rid)
            ctrl.reload_routing_configs()
            self._send_json({"ok": ok})
            return
        if path == "/api/routing/direct-ip" and method == "POST":
            self.server.store.set_direct_ip_version(str(body.get("mode") or "as_is"))
            ctrl.reload_routing_configs()
            self._send_json({"ok": True})
            return
        if path == "/api/routing/warp/wgcf" and method == "POST":
            tid = ctrl.submit_setup_warp_wgcf(manual_cfg=body if body.get("private_key") else None)
            self._send_json({"ok": True, "task_id": tid})
            return
        if path == "/api/routing/warp/mode" and method == "POST":
            st = ctrl.set_warp_mode_simple(str(body.get("mode") or "disabled"))
            self._send_json({"ok": True, "data": st})
            return
        if path == "/api/routing/chain/parse" and method == "POST":
            nodes, errors = parse_proxy_links(
                str(body.get("links") or body.get("link") or ""),
                custom_name=str(body.get("name") or ""),
                via_warp=bool(body.get("via_warp")),
            )
            self._send_json({"ok": True, "data": {"nodes": nodes, "errors": errors}})
            return
        if path == "/api/routing/chain/import" and method == "POST":
            nodes, errors = parse_proxy_links(
                str(body.get("links") or body.get("link") or ""),
                custom_name=str(body.get("name") or ""),
                via_warp=bool(body.get("via_warp")),
            )
            if not nodes:
                raise ValueError(errors[0] if errors else "未解析到有效的节点链接")
            saved = [self.server.store.upsert_chain_node(n) for n in nodes]
            ctrl.reload_routing_configs()
            self._send_json({"ok": True, "data": {"imported": saved, "errors": errors}})
            return
        if path == "/api/routing/chain" and method == "POST":
            node = self.server.store.upsert_chain_node(body)
            ctrl.reload_routing_configs()
            self._send_json({"ok": True, "data": node})
            return
        if path.startswith("/api/routing/chain/") and method == "DELETE":
            name = urllib.parse.unquote(path[len("/api/routing/chain/"):])
            ok = self.server.store.delete_chain_node(name)
            ctrl.reload_routing_configs()
            self._send_json({"ok": ok})
            return
        if path == "/api/routing/balancer" and method == "POST":
            grp = self.server.store.upsert_balancer_group(
                str(body.get("name") or "").strip(),
                str(body.get("strategy") or "leastPing"),
                list(body.get("nodes") or []),
            )
            ctrl.reload_routing_configs()
            self._send_json({"ok": True, "data": grp})
            return
        if path.startswith("/api/routing/balancer/") and method == "DELETE":
            name = urllib.parse.unquote(path[len("/api/routing/balancer/"):])
            ok = self.server.store.delete_balancer_group(name)
            ctrl.reload_routing_configs()
            self._send_json({"ok": ok})
            return
        if path == "/api/routing/ip-routing" and method == "POST":
            cfg = self.server.store.set_ip_routing(bool(body.get("enabled")), list(body.get("rules") or []))
            ctrl.reload_routing_configs()
            self._send_json({"ok": True, "data": cfg})
            return

        # BBR
        if path == "/api/bbr/enable" and method == "POST":
            ok, msg = ctrl.sys.enable_bbr()
            self._send_json({"ok": ok, "message": msg, "data": ctrl.sys.get_bbr_status()})
            return
        if path == "/api/bbr/disable" and method == "POST":
            ok, msg = ctrl.sys.disable_bbr()
            self._send_json({"ok": ok, "message": msg, "data": ctrl.sys.get_bbr_status()})
            return

        # Certificates
        if path == "/api/certs/acme" and method == "POST":
            domain = validate_hostname(str(body.get("domain") or ""), label="域名")
            email = validate_email(str(body.get("email") or ""), allow_empty=True)
            tid = ctrl.tasks.submit(f"申请 ACME 证书 ({domain})", lambda log: ctrl.installer.issue_acme_cert(domain, log, email=email))
            self._send_json({"ok": True, "task_id": tid})
            return
        if path == "/api/certs/self-signed" and method == "POST":
            sni = validate_hostname(str(body.get("sni") or "www.bing.com"), label="SNI 域名")
            ok, msg = ctrl.sys.ensure_self_signed_cert(
                self.server.store.cfg_dir / "certs" / "server.crt",
                self.server.store.cfg_dir / "certs" / "server.key",
                sni,
            )
            self._send_json({"ok": ok, "message": msg, "data": ctrl.get_cert_status()})
            return

        # Panel Settings
        if path == "/api/settings" and method == "POST":
            updated = self.server.auth.update_settings(body)
            ctrl.regenerate_subscriptions()
            self._send_json({"ok": True, "data": updated, "message": "设置已保存（修改端口或 HTTPS 后请重启面板服务生效）"})
            return

        # Full Uninstall
        if path == "/api/uninstall" and method == "POST":
            if body.get("confirm") != "UNINSTALL":
                raise ValueError("请输入 UNINSTALL 确认卸载")
            tid = ctrl.submit_full_uninstall(keep_panel=bool(body.get("keep_panel", True)))
            self._send_json({"ok": True, "task_id": tid})
            return

        self._send_error_json(404, f"未知操作: {method} {path}")


def run_server(
    cfg_dir: str,
    host: str | None = None,
    port: int | None = None,
    base_path: str | None = None,
    demo_mode: bool = False,
    init_username: str | None = None,
    init_password: str | None = None,
    force_reset_password: str | None = None,
) -> None:
    store = DataStore(cfg_dir=cfg_dir, demo_mode=demo_mode)
    sys_helper = SystemHelper(demo_mode=demo_mode)
    tasks = TaskManager()
    overrides: dict[str, Any] = {}
    if host is not None:
        overrides["host"] = host
    if port is not None:
        overrides["port"] = port
    if base_path is not None:
        overrides["base_path"] = base_path
    if init_username:
        overrides["username"] = init_username
    if init_password:
        overrides["password"] = init_password
    if force_reset_password:
        overrides["force_reset_password"] = force_reset_password

    auth = AuthManager(store, init_overrides=overrides)
    ctrl = PanelController(store, sys_helper, tasks)
    settings = auth.get_public_settings()

    if not sys_helper.demo_mode:
        def _housekeeping_loop() -> None:
            ticks = 0
            while True:
                time.sleep(4)
                ticks += 1
                try:
                    ctrl.sync_traffic(reset_counters=True)
                except Exception:
                    pass
                if ticks % 15 == 0:
                    try:
                        ctrl.check_expiry_and_monthly_reset()
                    except Exception:
                        pass

        threading.Thread(target=_housekeeping_loop, name="vless-housekeeping", daemon=True).start()

    listen_host = host or settings["host"]
    listen_port = int(port or settings["port"])
    web_dir = Path(__file__).resolve().parent.parent / "web"

    httpd, display_host = _create_httpd(listen_host, listen_port, store, auth, ctrl, web_dir)

    scheme = "http"
    if settings.get("tls_enabled"):
        cert_p, key_p = Path(settings.get("tls_cert") or ""), Path(settings.get("tls_key") or "")
        if not settings.get("tls_cert") or not settings.get("tls_key") or not cert_p.is_file() or not key_p.is_file():
            raise RuntimeError("panel.json 已开启 tls_enabled，但证书或私钥文件缺失，拒绝降级为明文 HTTP 启动")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"

    bp = settings.get("base_path", "")
    print("=" * 60)
    print(f"  VLESS-Web 独立面板已启动 {'[演示模式]' if sys_helper.demo_mode else '[生产模式]'}")
    print(f"  监听地址: {scheme}://{display_host}:{listen_port}{bp}/")
    print(f"  数据目录: {store.cfg_dir}")
    if auth.initial_credentials and (sys_helper.demo_mode or sys.stdout.isatty()):
        print(f"  初始账号: {auth.initial_credentials['username']}")
        print(f"  初始密码: {auth.initial_credentials['password']}")
    print("=" * 60, flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n正在关闭 VLESS-Web 面板...")
    finally:
        httpd.server_close()
