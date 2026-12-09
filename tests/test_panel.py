"""Comprehensive automated end-to-end test suite for VLESS-Web (works offline & sandboxed)."""

from __future__ import annotations

import base64
import io
import json
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.auth import AuthManager, hash_password, verify_password
from core.config import GITHUB_MIRRORS, PROTOCOL_CATALOG
from core.installer import BinaryInstaller
from core.links import generate_qr_svg
from core.modules import PanelController, _read_tail_lines
from core.server import PanelRequestHandler
from core.storage import DataStore
from core.sysutils import SystemHelper, generate_reality_keypair
from core.tasks import TaskLogger, TaskManager


class _FakeSocket:
    """In-memory socket that drives the real PanelRequestHandler HTTP/1.1 parser and writer."""

    def __init__(self, raw_request: bytes):
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, *_args, **_kwargs):
        return self._rfile if "r" in mode else self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def close(self) -> None:
        pass


class _TestServer:
    def __init__(self, store: DataStore, auth: AuthManager, ctrl: PanelController, web_dir: Path):
        self.store = store
        self.auth = auth
        self.ctrl = ctrl
        self.web_dir = web_dir
        self.server_port = 2053


def _http_call(
    srv: _TestServer,
    method: str,
    path: str,
    body: dict | None = None,
    cookies: dict[str, str] | None = None,
    extra_headers: dict[str, str] | None = None,
    peer_ip: str = "127.0.0.1",
    raw_body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    if raw_body is not None:
        payload = raw_body
    else:
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
    hdr_lines = [
        f"{method} {path} HTTP/1.1",
        "Host: 127.0.0.1:2053",
        f"Content-Length: {len(payload)}",
    ]
    if body is not None or raw_body is not None:
        if not extra_headers or not any(k.lower() == "content-type" for k in extra_headers):
            hdr_lines.append("Content-Type: application/json")
    if cookies:
        hdr_lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()))
    if extra_headers:
        for k, v in extra_headers.items():
            hdr_lines.append(f"{k}: {v}")
    raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("utf-8") + payload

    sock = _FakeSocket(raw_req)
    PanelRequestHandler(sock, (peer_ip, 50000), srv)  # type: ignore[arg-type]
    raw_resp = sock._wfile.getvalue()
    head_bytes, _, body_bytes = raw_resp.partition(b"\r\n\r\n")
    head_lines = head_bytes.decode("utf-8", errors="ignore").split("\r\n")
    status = int(head_lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
            if k.strip().lower() == "set-cookie" and cookies is not None:
                kv = v.strip().split(";", 1)[0]
                if "=" in kv:
                    ck, cv = kv.split("=", 1)
                    if cv:
                        cookies[ck] = cv
                    else:
                        cookies.pop(ck, None)
    return status, headers, body_bytes


def test_crypto_and_qr() -> None:
    priv, pub = generate_reality_keypair()
    assert len(priv) == 43 and len(pub) == 43 and priv != pub, f"Invalid X25519 keys: {priv}, {pub}"
    h = hash_password("SecretPass!2026")
    assert verify_password("SecretPass!2026", h)
    assert not verify_password("WrongPass", h)

    for sample in [
        "https://example.com",
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.42:443?encryption=none&security=reality&type=tcp&sni=www.microsoft.com&fp=chrome&pbk="
        + pub + "&sid=a1b2c3d4&flow=xtls-rprx-vision#US-VLESS+Reality-42",
    ]:
        svg = generate_qr_svg(sample)
        assert svg.startswith("<svg ") and svg.endswith("</svg>") and 'd="M' in svg
    print("[PASS] Crypto, PBKDF2, X25519, and Pure-Python QR SVG")


def test_end_to_end_http() -> None:
    with tempfile.TemporaryDirectory() as td:
        store = DataStore(td, demo_mode=True)
        sys_h = SystemHelper(demo_mode=True)
        tasks = TaskManager()
        auth = AuthManager(store, init_overrides={
            "username": "admin",
            "password": "testpassword123",
            "base_path": "/sec-panel",
            "port": 2053,
        })
        ctrl = PanelController(store, sys_h, tasks)
        srv = _TestServer(store, auth, ctrl, ROOT / "web")
        cookies: dict[str, str] = {}

        def req(path: str, method: str = "GET", body: dict | None = None, prefix: bool = True):
            full = ("/sec-panel" + path) if prefix else path
            return _http_call(srv, method, full, body=body, cookies=cookies)

        def wait_task(tid: str) -> dict:
            for _ in range(80):
                st, _, raw = req(f"/api/tasks/{tid}")
                assert st == 200
                t = json.loads(raw)["data"]
                if t["status"] != "running":
                    assert t["status"] == "success", f"Task failed: {t}"
                    return t
                time.sleep(0.03)
            raise AssertionError("Task timeout")

        # 1. Secret path protection: root path returns 404
        st, _, _ = req("/", prefix=False)
        assert st == 404

        # 2. Static UI served under secret base path (meta tag, zero inline scripts)
        st, hdrs, html = req("/")
        assert st == 200 and "text/html" in hdrs["content-type"]
        assert '<meta name="vless-base-path" content="/sec-panel">' in html.decode("utf-8")
        assert "<script>window.__VLESS_BASE_PATH__" not in html.decode("utf-8")
        st, _, css = req("/styles.css")
        assert st == 200 and len(css) > 1000
        st, _, js = req("/app.js")
        assert st == 200 and len(js) > 5000

        # 3. Unauthenticated API returns 401
        st, _, _ = req("/api/dashboard")
        assert st == 401

        # 4. Login + rate limit failure + success
        st, _, _ = req("/api/auth/login", "POST", {"username": "admin", "password": "wrong"})
        assert st == 401
        st, _, raw = req("/api/auth/login", "POST", {"username": "admin", "password": "testpassword123"})
        assert st == 200 and json.loads(raw)["ok"] is True
        st, _, raw = req("/api/auth/me")
        assert json.loads(raw)["authenticated"] is True

        # 5. Verify streamlined Sing-box-first catalog (9 protocols) & random high ports >= 20000
        assert set(PROTOCOL_CATALOG.keys()) == {
            "vless", "vless-vision", "vless-ws", "vless-ws-notls", "vless-xhttp",
            "ss2022", "ss-legacy", "socks", "http",
        }
        landing_ids = {p["id"] for p in PROTOCOL_CATALOG.values() if p.get("landing")}
        assert landing_ids == {"ss2022", "ss-legacy", "socks", "http"}
        for sb_id in ("vless", "vless-vision", "vless-ws", "vless-ws-notls", "ss2022", "ss-legacy", "socks", "http"):
            assert PROTOCOL_CATALOG[sb_id]["core"] == "singbox"

        for proto_id in PROTOCOL_CATALOG:
            st, _, dr = req(f"/api/protocols/defaults/{proto_id}")
            assert st == 200, f"Defaults failed for {proto_id}"
            d = json.loads(dr)["data"]
            assert 20000 <= int(d["port"]) <= 60000, f"Port for {proto_id} not >= 20000: {d['port']}"

        # Install Sing-box protocols (VLESS + Landing SS2022/SS/SOCKS5/HTTP) + Xray supplement (vless-xhttp)
        last_tid = ""
        for proto in ("vless", "vless-ws", "vless-ws-notls", "ss2022", "ss-legacy", "socks", "http", "vless-xhttp"):
            st, _, dr = req(f"/api/protocols/defaults/{proto}")
            assert st == 200
            defs = json.loads(dr)["data"]
            assert 20000 <= int(defs["port"]) <= 60000
            st, _, ir = req("/api/protocols/install", "POST", defs)
            assert st == 200
            last_tid = json.loads(ir)["task_id"]
            wait_task(last_tid)

        sb_cfg = json.loads((Path(td) / "singbox.json").read_text(encoding="utf-8"))
        assert len(sb_cfg["inbounds"]) == 7  # vless, vless-ws, vless-ws-notls, ss2022, ss-legacy, socks, http
        sb_types = {ib["type"] for ib in sb_cfg["inbounds"]}
        assert sb_types == {"vless", "shadowsocks", "socks", "http"}
        assert sb_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:19090"
        assert len(sb_cfg["experimental"]["clash_api"].get("secret") or "") >= 32
        assert any("127.0.0.0/8" in (r.get("ip_cidr") or []) and r.get("outbound") == "block" for r in sb_cfg["route"]["rules"])
        xray_cfg = json.loads((Path(td) / "config.json").read_text(encoding="utf-8"))
        assert len(xray_cfg["inbounds"]) == 2  # api + vless-xhttp
        assert any("127.0.0.0/8" in (r.get("ip") or []) and r.get("outboundTag") == "block" for r in xray_cfg["routing"]["rules"])

        # 5b. Live network speed endpoint
        st, _, ns_raw = req("/api/net-speed")
        assert st == 200
        ns_data = json.loads(ns_raw)["data"]
        assert "rx_bps" in ns_data and "tx_bps" in ns_data and "rx_fmt" in ns_data and len(ns_data["history"]) >= 2

        # 6. SSE task stream
        st, hdrs, sse_raw = req(f"/api/tasks/{last_tid}/stream")
        assert st == 200 and "text/event-stream" in hdrs["content-type"] and b"event: done" in sse_raw

        # 7. Users + Per-User Monthly Reset + Traffic + Expiry + Telegram
        st, _, ur = req("/api/users", "POST", {
            "protocol": "vless", "name": "alice", "quota_gb": 50, "reset_day": 1,
            "expire_date": "2028-01-01", "routing": "warp",
        })
        assert st == 200 and json.loads(ur)["ok"] is True
        st, _, ul = req("/api/users")
        users_payload = json.loads(ul)["data"]
        users = users_payload["users"]
        alice = next(u for u in users if u["name"] == "alice")
        assert "vless://" in alice["share_link"] and alice["reset_day"] == 1 and alice.get("sub_token")
        assert f"/sub/u/{alice['sub_token']}/base64" in alice["sub_urls"]["v2ray"]

        # Simulate prior-month quota exhaustion and verify automatic monthly reset & re-enable
        db_obj = srv.store.get_db()
        db_obj["singbox"]["vless"]["users"][0]["used"] = 60 * 1073741824
        db_obj["singbox"]["vless"]["users"][0]["enabled"] = False
        db_obj["singbox"]["vless"]["users"][0]["quota_exceeded"] = True
        db_obj["singbox"]["vless"]["users"][0]["last_reset_ym"] = "2020-01"
        srv.store.save_db(db_obj)

        st, _, exp_raw = req("/api/traffic/check-expire", "POST", {})
        assert st == 200 and json.loads(exp_raw)["data"]["monthly_reset"] == 1
        st, _, ul2 = req("/api/users")
        alice2 = next(u for u in json.loads(ul2)["data"]["users"] if u["name"] == "alice")
        assert alice2["used"] == 0 and alice2["enabled"] is True and alice2["quota_exceeded"] is False

        st, _, _ = req("/api/users/vless/alice", "PUT", {"reset_day": 15, "quota_gb": 80})
        assert st == 200
        st, _, ul3 = req("/api/users")
        alice3 = next(u for u in json.loads(ul3)["data"]["users"] if u["name"] == "alice")
        assert alice3["reset_day"] == 15 and alice3["quota_gb"] == 80.0
        st, _, _ = req("/api/traffic/sync", "POST", {})
        assert st == 200
        st, _, _ = req("/api/telegram", "POST", {"enabled": True, "bot_token": "123:abc", "chat_id": "999"})
        assert st == 200
        st, _, tgr = req("/api/telegram/test", "POST", {})
        assert st == 200 and json.loads(tgr)["ok"] is True

        # 7b. Node Studio v3.3.0 enriched details (Clash / Sing-box & Xray JSON / Surge / users_preview) + Reality edit preservation
        st, _, pr_list_raw = req("/api/protocols")
        assert st == 200
        pr_map = {item["protocol"]: item for item in json.loads(pr_list_raw)["data"]}
        vless_item = pr_map["vless"]
        vless_inst = vless_item["instances"][0]
        assert "private_key" not in vless_inst and "users" not in vless_inst
        assert vless_inst["connect_host"] and vless_inst["tls_mode"] == "reality"
        assert "proxies:\n" in vless_inst["clash_snippet"] and "reality-opts:" in vless_inst["clash_snippet"]
        assert "Sing-box" in vless_inst["client_json_label"]
        sb_outbound_preview = json.loads(vless_inst["client_json_snippet"])
        assert sb_outbound_preview["type"] == "vless" and sb_outbound_preview["tls"]["reality"]["enabled"] is True
        assert len(vless_inst["users_preview"]) == 1 and vless_inst["users_preview"][0]["name"] == "alice"

        xhttp_inst = pr_map["vless-xhttp"]["instances"][0]
        assert "Xray" in xhttp_inst["client_json_label"]
        xray_outbound_preview = json.loads(xhttp_inst["client_json_snippet"])
        assert xray_outbound_preview["protocol"] == "vless" and xray_outbound_preview["streamSettings"]["network"] == "xhttp"
        assert pr_map["ss2022"]["instances"][0]["surge_snippet"]

        # Editing Reality node SNI via mode="replace" without sending private_key preserves keypair & attached users
        stored_before = srv.store.get_protocol_instances("vless")[0]
        orig_priv = stored_before["private_key"]
        orig_pub = stored_before["public_key"]
        orig_port = int(stored_before["port"])
        st, _, edit_ir = req("/api/protocols/install", "POST", {
            "protocol": "vless",
            "mode": "replace",
            "replace_port": orig_port,
            "port": orig_port,
            "sni": "www.apple.com",
            "uuid": stored_before["uuid"],
            "public_key": orig_pub,
            "short_id": stored_before.get("short_id", ""),
        })
        assert st == 200
        wait_task(json.loads(edit_ir)["task_id"])
        stored_after = srv.store.get_protocol_instances("vless")[0]
        assert stored_after["sni"] == "www.apple.com"
        assert stored_after["private_key"] == orig_priv and stored_after["public_key"] == orig_pub
        assert len(stored_after.get("users") or []) == 1 and stored_after["users"][0]["name"] == "alice"
        sb_after_edit = json.loads((Path(td) / "singbox.json").read_text(encoding="utf-8"))
        vless_sb_ib = next(ib for ib in sb_after_edit["inbounds"] if ib["type"] == "vless" and ib["listen_port"] == orig_port)
        assert vless_sb_ib["tls"]["server_name"] == "www.apple.com"
        assert vless_sb_ib["tls"]["reality"]["private_key"] == orig_priv

        # 8. Built-in live Subscriptions (work without login cookies!)
        st, _, subr = req("/api/subscriptions")
        sub_uuid = json.loads(subr)["data"]["sub_uuid"]
        st, _, v2_raw = _http_call(srv, "GET", f"/sub/{sub_uuid}/base64")
        assert st == 200
        decoded_links = base64.b64decode(v2_raw).decode("utf-8")
        assert "vless://" in decoded_links and "ss://" in decoded_links and "socks5://" in decoded_links and "http://" in decoded_links
        st, _, clash_raw = _http_call(srv, "GET", f"/sub/{sub_uuid}/clash")
        assert st == 200 and b"proxies:" in clash_raw and b"type: vless" in clash_raw and b"type: socks5" in clash_raw and b"type: http" in clash_raw
        st, _, surge_raw = _http_call(srv, "GET", f"/sub/{sub_uuid}/surge")
        assert st == 200 and b"[Proxy]" in surge_raw and b"socks5" in surge_raw and b"http" in surge_raw
        st, _, bad_sub = _http_call(srv, "GET", "/sub/wrong-uuid/base64")
        assert st == 403

        # 8b. Isolated per-user subscription token returns ONLY Alice's credential (no master / landing nodes)
        st, _, alice_sub_raw = _http_call(srv, "GET", f"/sub/u/{alice['sub_token']}/base64")
        assert st == 200
        alice_links = base64.b64decode(alice_sub_raw).decode("utf-8")
        alice_lines = [l for l in alice_links.splitlines() if l.strip()]
        assert len(alice_lines) == 1 and alice_lines[0].startswith(f"vless://{alice['uuid']}@")
        st, _, legacy_user_sub = _http_call(srv, "GET", f"/sub/{sub_uuid}/user/alice/base64")
        assert st == 403

        # 9. QR API (POST body avoids secrets in URL + GET compat)
        st, hdrs, qr_raw = req("/api/qr", "POST", {"text": decoded_links.splitlines()[0]})
        assert st == 200 and "image/svg+xml" in hdrs["content-type"] and b"<svg" in qr_raw
        st, hdrs, qr_raw2 = req("/api/qr?text=" + urllib.parse.quote(decoded_links.splitlines()[0]))
        assert st == 200 and "image/svg+xml" in hdrs["content-type"] and b"<svg" in qr_raw2

        # 10. Routing + WARP + Chain (link import + parse) + Balancer + Multi-IP
        st, _, wr = req("/api/routing/warp/wgcf", "POST", {})
        wait_task(json.loads(wr)["task_id"])
        req("/api/routing/chain", "POST", {"name": "hk1", "type": "socks", "server": "1.1.1.1", "port": 1080, "via_warp": True})

        # Test one-click proxy share link parsing & batch import
        vmess_b64 = base64.b64encode(json.dumps({
            "v": "2", "ps": "JP-VMess", "add": "jp.example.com", "port": "443",
            "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "scy": "auto",
            "net": "ws", "host": "jp.example.com", "path": "/ws", "tls": "tls", "sni": "jp.example.com",
        }).encode("utf-8")).decode("ascii")
        ss_ui = base64.b64encode(b"2022-blake3-aes-128-gcm:c2VjcmV0a2V5MTIzNDU2Nw==").decode("ascii")
        sample_links = "\n".join([
            "vless://11111111-2222-3333-4444-555555555555@sg.example.com:443?security=reality&type=xhttp&sni=www.apple.com&fp=chrome&pbk=PUBKEY123&sid=aabbcc&path=%2Fxh#SG-Reality",
            f"vmess://{vmess_b64}",
            "trojan://mypassword@tw.example.com:443?security=tls&sni=tw.example.com&type=ws&path=%2Ftr#TW-Trojan",
            f"ss://{ss_ui}@us.example.com:8388#US-SS2022",
            "socks5://alice:pass123@198.51.100.5:1080#UK-ResIP",
            "hysteria2://hy2pass@de.example.com:8443?sni=bing.com&insecure=1#DE-Hy2",
            "https://t.me/socks?server=198.51.100.9&port=1081&user=tg&pass=pw",
        ])
        st, _, pr = req("/api/routing/chain/parse", "POST", {"links": sample_links, "via_warp": False})
        parsed_res = json.loads(pr)["data"]
        assert st == 200 and len(parsed_res["nodes"]) == 7 and not parsed_res["errors"], f"Parse failed: {parsed_res}"
        st, _, imr = req("/api/routing/chain/import", "POST", {"links": sample_links, "via_warp": True})
        imp_res = json.loads(imr)["data"]
        assert st == 200 and len(imp_res["imported"]) == 7

        req("/api/routing/direct-ip", "POST", {"mode": "prefer_ipv6"})
        req("/api/routing/balancer", "POST", {"name": "pool1", "strategy": "leastPing", "nodes": ["hk1", "SG-Reality", "US-SS2022"]})
        req("/api/routing/rules", "POST", {"type": "openai", "outbound": "warp", "ip_version": "prefer_ipv4"})
        req("/api/routing/rules", "POST", {"type": "custom", "outbound": "balancer:pool1", "domains": "example.org, 8.8.8.8/32", "ip_version": "prefer_ipv4"})
        req("/api/routing/rules", "POST", {"type": "custom", "outbound": "chain:DE-Hy2", "domains": "de.test.org", "ip_version": "prefer_ipv6"})
        req("/api/routing/ip-routing", "POST", {"enabled": True, "rules": [{"inbound_ip": "203.0.113.42", "outbound_ip": "203.0.113.43"}]})

        xray_cfg2 = json.loads((Path(td) / "config.json").read_text(encoding="utf-8"))
        out_tags = {o["tag"] for o in xray_cfg2["outbounds"]}
        assert any(t.startswith("warp") for t in out_tags)
        assert any(t.startswith("chain-hk1") for t in out_tags)
        assert any(t.startswith("chain-SG-Reality") for t in out_tags)
        assert any(t.startswith("chain-US-SS2022") for t in out_tags)
        assert "direct-ip-203-0-113-43" in out_tags
        assert "burstObservatory" in xray_cfg2

        sb_raw_text2 = (Path(td) / "singbox.json").read_text(encoding="utf-8")
        assert '"domain_strategy"' not in sb_raw_text2
        sb_cfg2 = json.loads(sb_raw_text2)
        assert sb_cfg2["dns"]["servers"][0] == {"type": "local", "tag": "dns-local"}
        assert sb_cfg2["route"]["default_domain_resolver"] == {"server": "dns-local", "strategy": "prefer_ipv6"}
        direct_sb_ob = next(o for o in sb_cfg2["outbounds"] if o["tag"] == "direct")
        assert direct_sb_ob["domain_resolver"] == {"server": "dns-local", "strategy": "prefer_ipv6"}
        sb_out_tags = {o["tag"] for o in sb_cfg2["outbounds"]}
        assert "chain-DE-Hy2-prefer-ipv6" in sb_out_tags
        assert "direct-ip-203-0-113-43" in sb_out_tags
        assert any("openai.com" in (r.get("domain_suffix") or []) for r in sb_cfg2.get("route", {}).get("rules", []))

        # 11. BBR + Cores + Certs + Logs + Dashboard
        st, _, bbr_r = req("/api/bbr/enable", "POST", {})
        assert st == 200 and json.loads(bbr_r)["data"]["enabled"] is True

        st, _, core_r = req("/api/cores/update", "POST", {"core": "sing-box", "channel": "stable"})
        wait_task(json.loads(core_r)["task_id"])

        st, _, acme_r = req("/api/certs/acme", "POST", {"domain": "node.example.com"})
        wait_task(json.loads(acme_r)["task_id"])

        st, _, log_r = req("/api/logs?source=singbox")
        assert st == 200 and len(json.loads(log_r)["data"]["lines"]) >= 1

        st, _, dash_r = req("/api/dashboard")
        dash = json.loads(dash_r)["data"]
        assert dash["summary"]["protocol_types"] == 8
        assert dash["summary"]["users_total"] == 1

        # 12. Settings + Uninstall
        st, _, set_r = req("/api/settings", "POST", {"title": "My Custom Panel"})
        assert st == 200 and json.loads(set_r)["data"]["title"] == "My Custom Panel"

        st, _, un_r = req("/api/uninstall", "POST", {"confirm": "UNINSTALL", "keep_panel": True})
        wait_task(json.loads(un_r)["task_id"])
        st, _, p_after = req("/api/protocols")
        assert json.loads(p_after)["data"] == []

        print("[PASS] Full end-to-end HTTP + SSE + 12-module API + Config generation suite")


def test_security_hardening() -> None:
    with tempfile.TemporaryDirectory() as td:
        store = DataStore(td, demo_mode=True)
        sys_h = SystemHelper(demo_mode=True)
        tasks = TaskManager()
        auth = AuthManager(store, init_overrides={
            "username": "admin",
            "password": "StrongPassword!2026",
            "base_path": "/sec-audit",
            "port": 2053,
        })
        ctrl = PanelController(store, sys_h, tasks)
        srv = _TestServer(store, auth, ctrl, ROOT / "web")

        # 1. Spoofed X-Forwarded-For from BOTH external AND loopback peer CANNOT bypass lockout when trust_proxy_headers=False
        for peer in ("203.0.113.77", "127.0.0.1"):
            for i in range(5):
                st, _, _ = _http_call(
                    srv, "POST", "/sec-audit/api/auth/login",
                    body={"username": "admin", "password": f"wrong-{i}"},
                    extra_headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
                    peer_ip=peer,
                )
                assert st == 401
            st, _, locked_raw = _http_call(
                srv, "POST", "/sec-audit/api/auth/login",
                body={"username": "admin", "password": "StrongPassword!2026"},
                extra_headers={"X-Forwarded-For": "198.51.100.250"},
                peer_ip=peer,
            )
            assert st == 401 and "登录失败次数过多" in locked_raw.decode("utf-8")

        # 1b. IPv6 /64 subnet rotation shares one rate-limit bucket
        for i in range(5):
            st, _, _ = _http_call(
                srv, "POST", "/sec-audit/api/auth/login",
                body={"username": "admin", "password": f"bad-v6-{i}"},
                peer_ip=f"2001:db8:abcd:1234::{i + 1}",
            )
            assert st == 401
        st, _, v6_locked = _http_call(
            srv, "POST", "/sec-audit/api/auth/login",
            body={"username": "admin", "password": "StrongPassword!2026"},
            peer_ip="2001:db8:abcd:1234::ffff",
        )
        assert st == 401 and "登录失败次数过多" in v6_locked.decode("utf-8")

        # 2. Normal login from another IP works & sets hardened scoped cookie + strict script-src 'self' CSP
        cookies: dict[str, str] = {}
        st, hdrs, _ = _http_call(
            srv, "POST", "/sec-audit/api/auth/login",
            body={"username": "admin", "password": "StrongPassword!2026"},
            cookies=cookies,
            extra_headers={"Origin": "http://127.0.0.1:2053"},
            peer_ip="198.51.100.55",
        )
        assert st == 200
        set_cookie = hdrs.get("set-cookie", "")
        assert "SameSite=Strict" in set_cookie and "HttpOnly" in set_cookie and "Path=/sec-audit;" in set_cookie
        assert hdrs.get("x-frame-options") == "DENY"
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("referrer-policy") == "no-referrer"
        csp = hdrs.get("content-security-policy", "")
        assert "default-src 'self'" in csp and "script-src 'self';" in csp
        assert "permissions-policy" in hdrs
        assert hdrs.get("server") == "VLESS-Web"

        # 3. Cross-origin CSRF (Origin, Sec-Fetch-Site, Referer) & non-JSON form Content-Type rejected
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/bbr/enable",
            body={}, cookies=cookies,
            extra_headers={"Origin": "https://evil.example"},
        )
        assert st == 403
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/bbr/enable",
            body={}, cookies=cookies,
            extra_headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert st == 403
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/bbr/enable",
            body={}, cookies=cookies,
            extra_headers={"Referer": "https://evil.example/phish"},
        )
        assert st == 403
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/bbr/enable",
            raw_body=b"a=1", cookies=cookies,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st == 415

        # 4. Arbitrary systemd service control rejected with 400
        st, _, raw = _http_call(
            srv, "POST", "/sec-audit/api/services/action",
            body={"service": "sshd", "action": "stop"},
            cookies=cookies,
        )
        assert st == 400 and "不允许操作未受管的服务" in raw.decode("utf-8")

        # 5. Command / argument injection in ACME & self-signed certs rejected with 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/certs/acme",
            body={"domain": "valid.example.com", "email": "a@b.com; id"},
            cookies=cookies,
        )
        assert st == 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/certs/acme",
            body={"domain": "evil.com; rm -rf /", "email": "ok@example.com"},
            cookies=cookies,
        )
        assert st == 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/certs/self-signed",
            body={"sni": "www.bing.com/OU=injected"},
            cookies=cookies,
        )
        assert st == 400

        # 6. Newline / shell metacharacter injection in protocol config & removed legacy protocols rejected with 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/protocols/install",
            body={"protocol": "snell", "port": 25000, "psk": "goodpsk"},
            cookies=cookies,
        )
        assert st == 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/protocols/install",
            body={"protocol": "ss-legacy", "port": 25001, "method": "aes-256-gcm", "password": "bad\nExecStart=/bin/id"},
            cookies=cookies,
        )
        assert st == 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/protocols/install",
            body={"protocol": "socks", "port": 25002, "auth_mode": "password", "username": "u;whoami", "password": "ok"},
            cookies=cookies,
        )
        assert st == 400

        # 7. Base-path XSS breakout rejected with 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/settings",
            body={"base_path": '";alert(1);//'},
            cookies=cookies,
        )
        assert st == 400

        # 8. Oversized QR & invalid JSON rejected cleanly with 400
        st, _, _ = _http_call(srv, "GET", "/sec-audit/api/qr?text=" + ("A" * 2500), cookies=cookies)
        assert st == 400
        st, _, _ = _http_call(srv, "POST", "/sec-audit/api/settings", cookies=cookies, raw_body=b"{not-json")
        assert st == 400

        # 9. Static file path traversal cannot escape web/ directory
        st, _, trav_body = _http_call(srv, "GET", "/sec-audit/../core/auth.py", cookies=cookies)
        assert st == 200 and b"hash_password" not in trav_body and b"<!DOCTYPE html>" in trav_body

        # 10. Public unauthenticated SOCKS5/HTTP proxy rejected; loopback noauth allowed
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/protocols/install",
            body={"protocol": "socks", "port": 25003, "auth_mode": "noauth", "listen_addr": ""},
            cookies=cookies,
        )
        assert st == 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/protocols/install",
            body={"protocol": "http", "port": 25004, "auth_mode": "noauth", "listen_addr": "8.8.8.8"},
            cookies=cookies,
        )
        assert st == 400

        # 11. YAML/UUID injection in user APIs, malformed Telegram token, and invalid IP routing rejected
        vless_defs = ctrl.generate_protocol_defaults("vless")
        store.upsert_protocol_instance("vless", vless_defs)
        st, _, protos_raw = _http_call(srv, "GET", "/sec-audit/api/protocols", cookies=cookies)
        assert st == 200 and "private_key" not in json.loads(protos_raw)["data"][0]["instances"][0]

        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/users",
            body={"protocol": "vless", "name": "mallory", "uuid": "bad\n  - name: injected"},
            cookies=cookies,
        )
        assert st == 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/telegram",
            body={"enabled": True, "bot_token": "123:abc/../../getMe", "chat_id": "999"},
            cookies=cookies,
        )
        assert st == 400
        st, _, tg_ok = _http_call(
            srv, "POST", "/sec-audit/api/telegram",
            body={"enabled": True, "bot_token": "123456:AAHvalidToken_1234567890", "chat_id": "999"},
            cookies=cookies,
        )
        assert st == 200 and json.loads(tg_ok)["data"]["bot_token"] == "" and json.loads(tg_ok)["data"]["bot_token_configured"] is True
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/routing/ip-routing",
            body={"enabled": True, "rules": [{"inbound_ip": "not-an-ip", "outbound_ip": "1.1.1.1"}]},
            cookies=cookies,
        )
        assert st == 400

        # 12. Chain link parser defaults insecure=False unless explicitly set
        st, _, parse_r = _http_call(
            srv, "POST", "/sec-audit/api/routing/chain/parse",
            body={"links": "trojan://pass@tr.example.com:443?security=tls&sni=tr.example.com#SafeTrojan"},
            cookies=cookies,
        )
        assert st == 200 and json.loads(parse_r)["data"]["nodes"][0]["insecure"] is False

        # 13. Supply-chain integrity: no silent third-party mirrors & fail-closed SHA-256 verification
        assert GITHUB_MIRRORS == [""]
        inst_helper = BinaryInstaller(store, sys_h)
        dummy_pkg = Path(td) / "dummy.bin"
        dummy_pkg.write_bytes(b"binary-content-check")
        tlog = TaskLogger(tasks, "t0")
        for expected_sha, used_mir in (("0" * 64, False), ("", True), ("", False)):
            try:
                inst_helper._verify_integrity(dummy_pkg, expected_sha, used_mir, "test-bin", tlog)
                raise AssertionError(f"Expected fail-closed rejection for sha={expected_sha!r}, mirror={used_mir}")
            except RuntimeError:
                pass

        # 14. Tail log reader & /api/config/raw default secret redaction
        big_log = Path(td) / "sample.log"
        big_log.write_text("\n".join(f"line-{i}" for i in range(500)) + "\n", encoding="utf-8")
        assert _read_tail_lines(big_log, 5) == ["line-495", "line-496", "line-497", "line-498", "line-499"]
        ctrl.gen.generate_singbox_config()
        st, _, raw_cfg = _http_call(srv, "GET", "/sec-audit/api/config/raw?file=singbox", cookies=cookies)
        raw_json = json.loads(raw_cfg)["data"]
        assert st == 200 and raw_json["redacted"] is True and "***REDACTED***" in raw_json["content"]
        assert store.get_clash_api_secret() not in raw_json["content"]

        # 14b. Non-ASCII username & non-ASCII sub token return clean 401/403 (never 500)
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/auth/login",
            body={"username": "管理员中文", "password": "wrong"},
            peer_ip="198.51.100.61",
        )
        assert st == 401
        st, _, _ = _http_call(srv, "GET", "/sub/%E4%B8%AD%E6%96%87/base64", peer_ip="198.51.100.62")
        assert st == 403

        # 14c. /sub/ invalid token probing hits 429 rate limit
        for _ in range(20):
            st, _, _ = _http_call(srv, "GET", "/sub/bad-token-probe/base64", peer_ip="198.51.100.63")
            assert st == 403
        st, _, _ = _http_call(srv, "GET", "/sub/bad-token-probe/base64", peer_ip="198.51.100.63")
        assert st == 429

        # 14d. No global lockout DoS: 25 failures across 5 IPs do NOT lock out real admin from another IP
        for ip_idx in range(5):
            for att in range(5):
                st, _, _ = _http_call(
                    srv, "POST", "/sec-audit/api/auth/login",
                    body={"username": "admin", "password": f"brute-{att}"},
                    peer_ip=f"198.51.100.{100 + ip_idx}",
                )
                assert st == 401
        cookies_admin2: dict[str, str] = {}
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/auth/login",
            body={"username": "admin", "password": "StrongPassword!2026"},
            cookies=cookies_admin2,
            peer_ip="198.51.100.200",
        )
        assert st == 200

        # 14e. Settings supports changing listen host & rightmost XFF under trust_proxy_headers=True
        st, _, h_res = _http_call(
            srv, "POST", "/sec-audit/api/settings",
            body={"host": "127.0.0.1", "trust_proxy_headers": True},
            cookies=cookies_admin2,
        )
        assert st == 200 and json.loads(h_res)["data"]["host"] == "127.0.0.1"
        for i in range(5):
            st, _, _ = _http_call(
                srv, "POST", "/sec-audit/api/auth/login",
                body={"username": "admin", "password": f"spoof-{i}"},
                extra_headers={"X-Forwarded-For": f"10.0.0.{i + 1}, 203.0.113.99"},
                peer_ip="127.0.0.1",
            )
            assert st == 401
        st, _, xff_locked = _http_call(
            srv, "POST", "/sec-audit/api/auth/login",
            body={"username": "admin", "password": "StrongPassword!2026"},
            extra_headers={"X-Forwarded-For": "10.0.0.250, 203.0.113.99"},
            peer_ip="127.0.0.1",
        )
        assert st == 401 and "登录失败次数过多" in xff_locked.decode("utf-8")

        # 15. Password change requires current_password & min length 8; per-session logout revokes only self; CLI reset revokes all
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/settings",
            body={"new_password": "NewStrongPassword!99"},
            cookies=cookies,
        )
        assert st == 400
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/settings",
            body={"current_password": "StrongPassword!2026", "new_password": "short"},
            cookies=cookies,
        )
        assert st == 400

        copied_cookies = dict(cookies)
        st, _, _ = _http_call(srv, "POST", "/sec-audit/api/auth/logout", body={}, cookies=cookies)
        assert st == 200
        # Logged-out token is revoked, while separate admin2 session stays valid!
        st, _, _ = _http_call(srv, "GET", "/sec-audit/api/dashboard", cookies=copied_cookies)
        assert st == 401
        st, _, _ = _http_call(srv, "GET", "/sec-audit/api/dashboard", cookies=cookies_admin2)
        assert st == 200

        # Legacy PBKDF2 hash transparently upgrades to scrypt on successful login
        import hashlib as _hl
        legacy_salt = "0123456789abcdef0123456789abcdef"
        legacy_dk = _hl.pbkdf2_hmac("sha256", b"LegacyPass!2026", legacy_salt.encode(), 120_000)
        cfg_tmp = store.get_panel_config()
        cfg_tmp["password_hash"] = f"pbkdf2_sha256$120000${legacy_salt}${base64.b64encode(legacy_dk).decode('ascii')}"
        store.save_panel_config(cfg_tmp)
        cookies_upg: dict[str, str] = {}
        st, _, _ = _http_call(
            srv, "POST", "/sec-audit/api/auth/login",
            body={"username": "admin", "password": "LegacyPass!2026"},
            cookies=cookies_upg,
            peer_ip="198.51.100.210",
        )
        assert st == 200
        assert store.get_panel_config()["password_hash"].startswith("scrypt$")

        # CLI force_reset_password rotates secret_key and immediately invalidates ALL sessions
        AuthManager(store, init_overrides={"force_reset_password": "CliResetPassword!2026"})
        st, _, _ = _http_call(srv, "GET", "/sec-audit/api/dashboard", cookies=cookies_upg)
        assert st == 401
        st, _, _ = _http_call(srv, "GET", "/sec-audit/api/dashboard", cookies=cookies_admin2)
        assert st == 401

        print("[PASS] Security hardening audit suite v3.2 (scrypt, per-session revoke, rightmost XFF, non-ASCII, fail-closed SHA256, sub rate-limit, redaction)")


def test_singbox_auto_migration() -> None:
    with tempfile.TemporaryDirectory() as td:
        legacy_db = {
            "version": "4.0.0",
            "xray": {
                "vless": {"port": 25545, "uuid": "11111111-2222-3333-4444-555555555555", "sni": "www.microsoft.com"},
                "ss2022": {"port": 23669, "method": "2022-blake3-aes-128-gcm", "password": "secret"},
                "trojan": {"port": 24000, "password": "old"},
                "snell": {"port": 26000, "psk": "oldpsk"},
            },
            "singbox": {},
        }
        (Path(td) / "db.json").write_text(json.dumps(legacy_db), encoding="utf-8")
        store = DataStore(td, demo_mode=True)
        migrated = store.get_db()
        assert "vless" in migrated["singbox"] and migrated["singbox"]["vless"]["port"] == 25545
        assert "ss2022" in migrated["singbox"] and migrated["singbox"]["ss2022"]["port"] == 23669
        assert "vless" not in migrated["xray"] and "ss2022" not in migrated["xray"]
        assert "trojan" not in migrated["xray"] and "snell" not in migrated["xray"]
    print("[PASS] Legacy Xray -> Sing-box auto-migration & obsolete protocol cleanup")


if __name__ == "__main__":
    assert len(PROTOCOL_CATALOG) == 9
    test_crypto_and_qr()
    test_singbox_auto_migration()
    test_end_to_end_http()
    test_security_hardening()
    print("ALL TESTS PASSED!")
