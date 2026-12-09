"""Business logic for all 12 management modules of VLESS-Web."""

from __future__ import annotations

import datetime
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .config import (
    AUTO_PORT_MAX,
    AUTO_PORT_MIN,
    COMMON_SNI_LIST,
    PANEL_VERSION,
    PROTOCOL_CATALOG,
    ROUTING_PRESETS,
    SINGBOX_CLASH_API_PORT,
    SINGBOX_PROTOCOLS,
    SS2022_METHODS,
    SS_LEGACY_METHODS,
    STANDALONE_PROTOCOLS,
    WARP_OFFICIAL_PORT,
    XRAY_API_PORT,
    XRAY_PROTOCOLS,
)
from .generators import ConfigGenerator
from .installer import BinaryInstaller
from .links import LinkBuilder, generate_qr_svg
from .storage import DataStore
from .sysutils import (
    SystemHelper,
    format_bytes,
    generate_password,
    generate_path,
    generate_reality_keypair,
    generate_short_id,
    generate_sni,
    generate_ss2022_password,
    generate_uuid,
    is_private_or_loopback_ip,
    validate_date_iso,
    validate_hostname,
    validate_listen_ip,
    validate_safe_token,
    validate_url_path,
    validate_uuid,
    validate_version_tag,
)
from .tasks import TaskLogger, TaskManager


def _read_tail_lines(path: Path, lines: int, max_bytes: int = 262144) -> list[str]:
    """Read only the trailing chunk of a log file so multi-GB logs cannot cause OOM."""
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        offset = max(0, size - max_bytes)
        f.seek(offset)
        raw = f.read()
    text = raw.decode("utf-8", errors="ignore")
    arr = text.splitlines()
    if offset > 0 and arr:
        arr = arr[1:]
    return arr[-lines:]


def _mask_telegram_config(tg: dict[str, Any]) -> dict[str, Any]:
    out = dict(tg)
    tok = str(out.get("bot_token") or "").strip()
    out["bot_token_configured"] = bool(tok)
    out["bot_token_masked"] = (tok[:6] + "…" + tok[-4:]) if len(tok) > 12 else ("已配置" if tok else "")
    out["bot_token"] = ""
    return out


class PanelController:
    """Facade coordinating all 12 functional modules cleanly."""

    def __init__(self, store: DataStore, sys_helper: SystemHelper, tasks: TaskManager):
        self.store = store
        self.sys = sys_helper
        self.tasks = tasks
        self.gen = ConfigGenerator(store, sys_helper)
        self.links = LinkBuilder(store, sys_helper)
        self.installer = BinaryInstaller(store, sys_helper)
        self._sb_lock = threading.Lock()
        self._sb_conn_totals: dict[str, int] = {}

    # ── 1. Dashboard ─────────────────────────────────────────────────────────

    def get_dashboard(self) -> dict[str, Any]:
        sys_stats = self.sys.get_system_stats()
        net_speed = self.sys.get_network_speed()
        protos = self.store.list_protocols()
        users = self.store.list_users()
        services = self.list_services()
        cores = self.installer.get_cores_status(check_remote=False)
        warp = self.get_warp_status()
        total_used = sum(u.get("used", 0) for u in users)
        inst_count = sum(len(p["instances"]) for p in protos)

        return {
            "panel_version": PANEL_VERSION,
            "system": sys_stats,
            "net_speed": net_speed,
            "summary": {
                "protocol_types": len(protos),
                "protocol_instances": inst_count,
                "users_total": len(users),
                "users_active": sum(1 for u in users if u.get("enabled", True)),
                "traffic_used": total_used,
                "traffic_used_fmt": format_bytes(total_used),
                "services_running": sum(1 for s in services if s["active"]),
                "services_total": len(services),
                "routing_rules": len(self.store.get_routing_rules()),
                "warp_mode": warp["mode"],
                "warp_status": warp["status"],
            },
            "cores": cores,
            "services": services,
            "recent_tasks": self.tasks.list_tasks(limit=8),
        }

    # ── 2. Protocols ─────────────────────────────────────────────────────────

    def get_protocol_catalog(self) -> dict[str, Any]:
        return {
            "protocols": list(PROTOCOL_CATALOG.values()),
            "common_snis": COMMON_SNI_LIST,
            "ss2022_methods": SS2022_METHODS,
            "ss_legacy_methods": SS_LEGACY_METHODS,
        }

    def generate_protocol_defaults(self, protocol: str) -> dict[str, Any]:
        meta = PROTOCOL_CATALOG.get(protocol)
        if not meta:
            raise ValueError(f"未知协议: {protocol}")
        used = self.store.used_ports()
        port = self.sys.pick_free_port(used, AUTO_PORT_MIN, AUTO_PORT_MAX)
        defaults: dict[str, Any] = {"protocol": protocol, "port": port}
        fields = meta.get("fields", [])

        if "uuid" in fields:
            defaults["uuid"] = generate_uuid()
        if "sni" in fields:
            defaults["sni"] = generate_sni()
        if "path" in fields:
            defaults["path"] = generate_path()
        if "private_key" in fields or "public_key" in fields:
            priv, pub = generate_reality_keypair()
            defaults["private_key"] = priv
            defaults["public_key"] = pub
        if "short_id" in fields:
            defaults["short_id"] = generate_short_id(8)
        if "method" in fields:
            defaults["method"] = "2022-blake3-aes-128-gcm" if "ss2022" in protocol else "aes-256-gcm"
        if "password" in fields:
            if "ss2022" in protocol:
                defaults["password"] = generate_ss2022_password(defaults.get("method", "2022-blake3-aes-128-gcm"))
            else:
                defaults["password"] = generate_password(20)
        if "psk" in fields:
            defaults["psk"] = generate_password(24)
        if "stls_password" in fields:
            defaults["stls_password"] = generate_password(20)
        if "username" in fields:
            defaults["username"] = "user_" + generate_short_id(6)
        if "auth_mode" in fields:
            defaults["auth_mode"] = "password"
        if "tls" in fields:
            defaults["tls"] = False
        if "listen_addr" in fields:
            defaults["listen_addr"] = ""
        if "domain" in fields:
            defaults["domain"] = ""
        if "host" in fields:
            defaults["host"] = ""
        if "internal_port" in fields:
            defaults["internal_port"] = self.sys.pick_free_port(used | {port}, AUTO_PORT_MIN, AUTO_PORT_MAX)
        if "snell_backend_port" in fields:
            defaults["snell_backend_port"] = self.sys.pick_free_port(used | {port}, AUTO_PORT_MIN, AUTO_PORT_MAX)
        if "ss_backend_port" in fields:
            defaults["ss_backend_port"] = self.sys.pick_free_port(used | {port}, AUTO_PORT_MIN, AUTO_PORT_MAX)
        if "hop_enable" in fields:
            defaults["hop_enable"] = 0
            defaults["hop_start"] = 20000
            defaults["hop_end"] = 50000
        return defaults

    def list_protocols_enriched(self) -> list[dict[str, Any]]:
        items = self.store.list_protocols()
        _, addr_raw, _ = self.links._server_addr()
        out = []
        for item in items:
            proto = item["protocol"]
            meta = item["meta"]
            short = meta.get("short", proto)
            svc_state = self.sys.service_status(meta["service"])
            inst_list = []
            for inst in item["instances"]:
                link = self.links.build_instance_link(proto, inst)
                _, clash_entry = self.links.build_clash_proxy_entry(proto, inst, short=short)
                json_label, json_snippet = self.links.build_client_outbound_json(proto, inst, short=short)
                _, surge_line = self.links.build_surge_proxy_line(proto, inst, short=short)
                sni = str(inst.get("sni") or "")
                if proto in ("vless", "vless-xhttp"):
                    tls_mode = "reality"
                elif proto in ("vless-vision", "vless-ws"):
                    tls_mode = "acme_tls" if self.links._has_valid_acme_cert_for(sni) else "self_signed_tls"
                else:
                    tls_mode = "none"

                users_preview = []
                for u in inst.get("users") or []:
                    uname = str(u.get("name") or "")
                    if not uname:
                        continue
                    used_b = int(u.get("used") or 0)
                    quota_b = int(u.get("quota") or 0)
                    users_preview.append({
                        "name": uname,
                        "enabled": bool(u.get("enabled", True)),
                        "used_fmt": format_bytes(used_b),
                        "quota_fmt": format_bytes(quota_b) if quota_b > 0 else "无限制",
                        "share_link": self.links.build_instance_link(proto, inst, override_credential=u.get("uuid", ""), name_suffix=uname),
                    })

                inst_copy = dict(inst)
                inst_copy.pop("private_key", None)
                inst_copy.pop("users", None)
                inst_copy["connect_host"] = addr_raw
                inst_copy["tls_mode"] = tls_mode
                inst_copy["share_link"] = link
                inst_copy["clash_snippet"] = f"proxies:\n{clash_entry}" if clash_entry else ""
                inst_copy["client_json_label"] = json_label
                inst_copy["client_json_snippet"] = json_snippet
                inst_copy["surge_snippet"] = surge_line
                inst_copy["user_count"] = len(users_preview)
                inst_copy["users_preview"] = users_preview
                inst_list.append(inst_copy)
            out.append({
                "protocol": proto,
                "name": meta["name"],
                "short": meta["short"],
                "core": meta["core"],
                "transport": meta.get("transport", ""),
                "description": meta.get("description", ""),
                "landing": bool(meta.get("landing")),
                "fields": list(meta.get("fields", [])),
                "service": meta["service"],
                "service_active": svc_state["active"],
                "multiuser": bool(meta.get("multiuser")),
                "multiport": bool(meta.get("multiport")),
                "udp": bool(meta.get("udp")),
                "instances": inst_list,
            })
        return out

    def _validate_protocol_cfg(self, protocol: str, meta: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
        for pkey in ("port", "internal_port", "snell_backend_port", "ss_backend_port"):
            if pkey in cfg and cfg[pkey] is not None and str(cfg[pkey]).strip() != "":
                try:
                    pval = int(cfg[pkey])
                except (ValueError, TypeError) as exc:
                    raise ValueError(f"{pkey} 必须是有效端口号") from exc
                if not (1 <= pval <= 65535):
                    raise ValueError(f"{pkey} 必须在 1-65535 之间")
                cfg[pkey] = pval

        if "sni" in cfg:
            cfg["sni"] = validate_hostname(str(cfg["sni"] or ""), label="SNI 域名")
        if "domain" in cfg:
            req_domain = protocol in ("naive", "vless-xhttp-cdn")
            cfg["domain"] = validate_hostname(str(cfg["domain"] or ""), label="域名", allow_empty=not req_domain)
        if "host" in cfg:
            cfg["host"] = validate_hostname(str(cfg["host"] or ""), label="Host 头", allow_empty=True)
        if "path" in cfg:
            cfg["path"] = validate_url_path(str(cfg["path"] or "/"), label="传输路径")
        if "listen_addr" in cfg:
            cfg["listen_addr"] = validate_listen_ip(str(cfg["listen_addr"] or ""))
        if "auth_mode" in cfg:
            am = str(cfg["auth_mode"] or "password").strip()
            if am not in ("password", "noauth"):
                raise ValueError("认证方式仅支持 password 或 noauth")
            if am == "noauth" and protocol in ("socks", "http"):
                laddr = str(cfg.get("listen_addr") or "").strip()
                if not is_private_or_loopback_ip(laddr):
                    raise ValueError("无认证模式仅允许绑定本机回环 (127.0.0.1 / ::1) 或内网 IP，禁止直接暴露到公网")
            cfg["auth_mode"] = am
        if "method" in cfg:
            allowed_methods = SS2022_METHODS if "ss2022" in protocol else SS_LEGACY_METHODS
            m = str(cfg["method"] or "").strip()
            if m not in allowed_methods:
                raise ValueError(f"不支持的加密方式: {m}")
            cfg["method"] = m
        for tkey, label in (
            ("uuid", "UUID"),
            ("password", "连接密码"),
            ("psk", "Snell PSK"),
            ("stls_password", "ShadowTLS 密码"),
            ("username", "用户名"),
            ("short_id", "Short ID"),
            ("private_key", "Reality 私钥"),
            ("public_key", "Reality 公钥"),
        ):
            if tkey in cfg:
                if tkey == "uuid":
                    cfg[tkey] = validate_uuid(str(cfg[tkey] or ""), label=label)
                else:
                    allow_empty = (tkey in ("username", "password") and cfg.get("auth_mode") == "noauth") or tkey == "short_id"
                    cfg[tkey] = validate_safe_token(str(cfg[tkey] or ""), label=label, allow_empty=allow_empty)
        return cfg

    def submit_install_protocol(self, payload: dict[str, Any]) -> str:
        protocol = str(payload.get("protocol") or "").strip()
        if protocol not in PROTOCOL_CATALOG:
            raise ValueError(f"不支持的协议: {protocol}")
        meta = PROTOCOL_CATALOG[protocol]
        mode = str(payload.get("mode") or ("add" if meta.get("multiport") else "replace"))
        replace_port = int(payload["replace_port"]) if payload.get("replace_port") else None

        existing_match: dict[str, Any] | None = None
        if mode == "replace" and replace_port is not None:
            for cand in self.store.get_protocol_instances(protocol):
                if int(cand.get("port", -1)) == replace_port:
                    existing_match = cand
                    break

        defaults = self.generate_protocol_defaults(protocol)
        cfg: dict[str, Any] = {}
        for f in meta.get("fields", []):
            val = payload.get(f)
            if val is None or val == "":
                # When editing an existing Reality node without rotating keys, preserve stored private_key/public_key pair
                if existing_match and f == "private_key":
                    req_pub = str(payload.get("public_key") or "").strip()
                    if not req_pub or req_pub == str(existing_match.get("public_key") or ""):
                        cfg["private_key"] = existing_match.get("private_key") or defaults.get("private_key")
                        continue
                if existing_match and f == "public_key" and not str(payload.get("private_key") or "").strip():
                    cfg["public_key"] = existing_match.get("public_key") or defaults.get("public_key")
                    continue
                val = defaults.get(f)
            cfg[f] = val
        if "version" not in cfg and "snell" in protocol:
            cfg["version"] = 5 if "v5" in protocol else 4
        cfg = self._validate_protocol_cfg(protocol, meta, cfg)
        port = int(cfg["port"])

        def _job(log: TaskLogger) -> dict[str, Any]:
            log.info(f"准备安装协议: {meta['name']} (内核: {meta['core'].upper()}, 端口 {port})")

            # 1. Ensure required binary is installed (Sing-box primary, Xray secondary)
            core = meta["core"]
            if core == "singbox":
                if not self.installer.get_installed_version("sing-box"):
                    log.info("未检测到 Sing-box，开始自动下载安装...")
                    self.installer.install_singbox(log)
            elif core == "xray":
                if not self.installer.get_installed_version("xray"):
                    log.info("未检测到 Xray-core，开始自动下载安装...")
                    self.installer.install_xray(log)

            # 2. Ensure TLS certificates when required
            sni = str(cfg.get("sni") or cfg.get("domain") or "www.bing.com")
            if protocol in ("vless-ws", "vless-vision"):
                ok, msg = self.sys.ensure_self_signed_cert(
                    self.store.cfg_dir / "certs" / "server.crt",
                    self.store.cfg_dir / "certs" / "server.key",
                    sni,
                )
                log.ok(msg) if ok else log.warn(msg)

            # 3. Save to DB
            mode = str(payload.get("mode") or ("add" if meta.get("multiport") else "replace"))
            replace_port = int(payload["replace_port"]) if payload.get("replace_port") else None
            saved = self.store.upsert_protocol_instance(protocol, cfg, mode=mode, replace_port=replace_port)
            log.ok(f"配置已写入数据库 ({protocol} : {saved['port']})")

            # 4. Generate config files + service unit + restart
            if core == "singbox":
                self.gen.generate_singbox_config()
            else:
                self.gen.generate_xray_config()

            self.gen.ensure_service_unit(protocol)
            self.sys.service_action(meta["service"], "enable")
            ok, msg = self.sys.service_action(meta["service"], "restart")
            if ok:
                log.ok(f"服务 {meta['service']} 已启动/重载")
            else:
                log.warn(f"服务启动警告: {msg}")

            # 5. Refresh static subscription files
            self.links.write_static_sub_files()
            share_link = self.links.build_instance_link(protocol, saved)
            log.ok("订阅文件已自动刷新")
            return {"protocol": protocol, "port": saved["port"], "core": core, "share_link": share_link}

        action_verb = "更新协议" if (mode == "replace" and existing_match is not None) else "安装协议"
        return self.tasks.submit(f"{action_verb} {meta['name']} (:{port})", _job)

    def uninstall_protocol(self, protocol: str, port: int | None = None) -> dict[str, Any]:
        meta = PROTOCOL_CATALOG.get(protocol)
        if not meta:
            raise ValueError(f"未知协议: {protocol}")
        removed = self.store.delete_protocol(protocol, port=port)
        if not removed:
            raise ValueError("未找到要卸载的协议实例")

        core = meta["core"]
        if core == "xray":
            if self.gen.generate_xray_config():
                self.sys.service_action("vless-reality", "restart")
            else:
                self.sys.service_action("vless-reality", "stop")
        elif core == "singbox":
            if self.gen.generate_singbox_config():
                self.sys.service_action("vless-singbox", "restart")
            else:
                self.sys.service_action("vless-singbox", "stop")
        else:
            self.sys.service_action(meta["service"], "stop")
            self.sys.service_action(meta["service"], "disable")
            if meta.get("backend_service"):
                self.sys.service_action(meta["backend_service"], "stop")
                self.sys.service_action(meta["backend_service"], "disable")

        self.links.write_static_sub_files()
        return {"removed": True, "protocol": protocol, "port": port}

    # ── 3. Cores Management ──────────────────────────────────────────────────

    def submit_core_update(self, core_name: str, version: str = "", channel: str = "stable") -> str:
        if core_name not in ("xray", "sing-box"):
            raise ValueError(f"不支持的核心: {core_name}")
        version = validate_version_tag(version)
        if channel not in ("stable", "prerelease"):
            raise ValueError("版本通道仅支持 stable 或 prerelease")

        def _job(log: TaskLogger) -> dict[str, Any]:
            if core_name == "xray":
                ver = self.installer.install_xray(log, version=version, channel=channel)
                if self.gen.generate_xray_config():
                    ok, msg = self.sys.service_action("vless-reality", "restart")
                    log.ok(f"Xray 服务已重启: {msg}") if ok else log.warn(msg)
            else:
                ver = self.installer.install_singbox(log, version=version, channel=channel)
                if self.gen.generate_singbox_config():
                    ok, msg = self.sys.service_action("vless-singbox", "restart")
                    log.ok(f"Sing-box 服务已重启: {msg}") if ok else log.warn(msg)
            return {"core": core_name, "version": ver}

        label = f"更新 {core_name}" + (f" v{version}" if version else f" ({channel})")
        return self.tasks.submit(label, _job)

    # ── 4. Users, Traffic, Expiry & Telegram ─────────────────────────────────

    def list_users_enriched(self, origin: str = "") -> dict[str, Any]:
        users = self.store.list_users()
        base = origin.rstrip("/") if origin else ""
        for u in users:
            insts = self.store.get_protocol_instances(u["protocol"])
            u["used_fmt"] = format_bytes(u["used"])
            u["quota_fmt"] = format_bytes(u["quota"]) if u["quota"] > 0 else "无限制"
            u["quota_gb"] = round(u["quota"] / 1073741824, 2) if u["quota"] > 0 else 0
            u["percent"] = round(u["used"] / u["quota"] * 100, 1) if u["quota"] > 0 else 0
            u["share_link"] = self.links.build_instance_link(
                u["protocol"], insts[0], override_credential=u["uuid"], name_suffix=u["name"]
            ) if insts else ""
            utok = u.get("sub_token") or ""
            u["sub_urls"] = {
                "v2ray": f"{base}/sub/u/{utok}/base64",
                "clash": f"{base}/sub/u/{utok}/clash",
                "surge": f"{base}/sub/u/{utok}/surge",
            } if utok else {}
        return {
            "users": users,
            "multiuser_protocols": [
                {"id": p["protocol"], "name": p["meta"]["name"]}
                for p in self.store.list_protocols()
                if p["meta"].get("multiuser")
            ],
            "monthly_reset_day": self.store.get_monthly_reset_day(),
            "traffic_interval": self.store.get_traffic_interval(),
            "telegram": _mask_telegram_config(self.store.get_telegram_config()),
        }

    def _reload_core_for_protocol(self, protocol: str) -> None:
        section = self.store.proto_db_section(protocol)
        if section == "singbox":
            if self.gen.generate_singbox_config():
                self.sys.service_action("vless-singbox", "restart")
        else:
            if self.gen.generate_xray_config():
                self.sys.service_action("vless-reality", "restart")

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        protocol = str(payload.get("protocol") or "").strip()
        name = str(payload.get("name") or "").strip()
        if not name or not re.fullmatch(r"[A-Za-z0-9._-]{1,48}", name):
            raise ValueError("用户名仅支持字母、数字、下划线、点或短横线 (1-48位)")
        cred = str(payload.get("uuid") or "").strip()
        if not cred:
            cred = generate_uuid()
        else:
            cred = validate_uuid(cred, label="用户 UUID")
        quota_gb = float(payload.get("quota_gb") or 0)
        expire_date = validate_date_iso(str(payload.get("expire_date") or ""), allow_empty=True)
        routing = str(payload.get("routing") or "default").strip()
        raw_rday = payload.get("reset_day")
        reset_day = int(raw_rday) if (raw_rday is not None and str(raw_rday).strip() != "") else 1

        u = self.store.add_user(
            protocol, name, cred,
            quota_gb=quota_gb, expire_date=expire_date, routing=routing, reset_day=reset_day,
        )
        self._reload_core_for_protocol(protocol)
        self.links.write_static_sub_files()
        return u

    def modify_user(self, protocol: str, name: str, updates: dict[str, Any]) -> dict[str, Any]:
        u = self.store.update_user(protocol, name, updates)
        self._reload_core_for_protocol(protocol)
        self.links.write_static_sub_files()
        return u

    def remove_user(self, protocol: str, name: str) -> bool:
        ok = self.store.delete_user(protocol, name)
        if ok:
            self._reload_core_for_protocol(protocol)
            self.links.write_static_sub_files()
        return ok

    def _collect_singbox_deltas(self) -> dict[tuple[str, str], int]:
        deltas: dict[tuple[str, str], int] = {}
        try:
            url = f"http://127.0.0.1:{SINGBOX_CLASH_API_PORT}/connections"
            headers = {"Accept": "application/json"}
            secret = self.store.get_clash_api_secret()
            if secret:
                headers["Authorization"] = f"Bearer {secret}"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=2) as resp:
                payload = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8"))
        except Exception:
            return deltas

        conns = payload.get("connections") or []
        active_ids: set[str] = set()
        with self._sb_lock:
            for c in conns:
                cid = str(c.get("id") or "")
                if not cid:
                    continue
                active_ids.add(cid)
                total = int(c.get("upload") or 0) + int(c.get("download") or 0)
                prev = self._sb_conn_totals.get(cid, 0)
                diff = max(0, total - prev)
                self._sb_conn_totals[cid] = total
                if diff <= 0:
                    continue
                meta = c.get("metadata") or {}
                auth_user = str(meta.get("auth_user") or meta.get("inboundUser") or "").strip()
                if not auth_user or auth_user == "default":
                    continue
                ib_tag = str(meta.get("inbound") or meta.get("inboundName") or "")
                proto = ib_tag.split("-in-", 1)[0] if "-in-" in ib_tag else ""
                key = (proto, auth_user)
                deltas[key] = deltas.get(key, 0) + diff
            # Prune closed connection IDs
            if len(self._sb_conn_totals) > len(active_ids) + 128:
                self._sb_conn_totals = {k: v for k, v in self._sb_conn_totals.items() if k in active_ids}
        return deltas

    def sync_traffic(self, reset_counters: bool = True) -> dict[str, Any]:
        if self.sys.demo_mode:
            return {"synced": 0, "message": "[演示模式] 流量统计同步完成"}

        # 1. Collect Sing-box per-user connection deltas
        sb_deltas = self._collect_singbox_deltas()

        # 2. Collect Xray Stats API deltas (if Xray is running for vless-xhttp)
        xr_deltas: dict[tuple[str, str], int] = {}
        if shutil.which("xray") or Path("/usr/local/bin/xray").exists():
            cmd = ["/usr/local/bin/xray", "api", "statsquery", f"--server=127.0.0.1:{XRAY_API_PORT}"]
            if reset_counters:
                cmd.append("-reset")
            rc, out, _ = self.sys.run_cmd(cmd, timeout=5)
            if rc == 0 and out:
                try:
                    data = json.loads(out)
                    for stat in data.get("stat") or []:
                        sname = stat.get("name") or stat.get("Name") or ""
                        sval = int(stat.get("value") or stat.get("Value") or 0)
                        m = re.match(r"user>>>([^@]+)@([^>]+)>>>traffic>>>(uplink|downlink)", sname)
                        if m and sval > 0:
                            key = (m.group(2), m.group(1))
                            xr_deltas[key] = xr_deltas.get(key, 0) + sval
                except json.JSONDecodeError:
                    pass

        if not sb_deltas and not xr_deltas:
            return {"synced": 0, "message": "暂无新的多用户流量增量"}

        reload_secs: set[str] = set()
        tg = self.store.get_telegram_config()
        notify_pct = int(tg.get("notify_quota_percent") or 80)
        updated = 0

        with self.store.lock:
            db = self.store.get_db()
            for sec, dmap in (("singbox", sb_deltas), ("xray", xr_deltas)):
                for (proto_hint, uname), delta in dmap.items():
                    sec_dict = db.get(sec) or {}
                    proto_keys = [proto_hint] if (proto_hint and proto_hint in sec_dict) else list(sec_dict.keys())
                    for proto in proto_keys:
                        for inst in self.store.normalize_instances(sec_dict.get(proto)):
                            for u in inst.get("users") or []:
                                if u.get("name") == uname:
                                    u["used"] = int(u.get("used") or 0) + delta
                                    updated += 1
                                    quota = int(u.get("quota") or 0)
                                    if quota > 0:
                                        pct = int(u["used"] * 100 / quota)
                                        if u["used"] >= quota and u.get("enabled", True):
                                            u["enabled"] = False
                                            u["quota_exceeded"] = True
                                            reload_secs.add(sec)
                                            self.send_telegram(f"⚠️ 用户 <b>{html.escape(uname)}</b> ({html.escape(proto)}) 已超出月度配额 ({format_bytes(u['used'])}/{format_bytes(quota)})，已自动暂停")
                                        elif pct >= notify_pct and int(u.get("alert_level") or 0) < notify_pct:
                                            u["alert_level"] = notify_pct
                                            self.send_telegram(f"📊 用户 <b>{html.escape(uname)}</b> ({html.escape(proto)}) 流量已使用 {pct}% ({format_bytes(u['used'])}/{format_bytes(quota)})")
            if updated:
                self.store.save_db(db)

        if "singbox" in reload_secs and self.gen.generate_singbox_config():
            self.sys.service_action("vless-singbox", "restart")
        if "xray" in reload_secs and self.gen.generate_xray_config():
            self.sys.service_action("vless-reality", "restart")

        return {"synced": updated, "message": f"已同步 {updated} 条用户流量记录"}

    def check_expiry_and_monthly_reset(self) -> dict[str, Any]:
        today = datetime.date.today()
        today_str = today.isoformat()
        cur_ym = today.strftime("%Y-%m")
        global_reset_day = self.store.get_monthly_reset_day()
        monthly_reset_count = 0
        reload_sections: set[str] = set()

        def _is_not_expired(user_obj: dict[str, Any]) -> bool:
            exp_s = (user_obj.get("expire_date") or "").strip()
            if not exp_s:
                return True
            try:
                return datetime.date.fromisoformat(exp_s) >= today
            except ValueError:
                return True

        # 1. Global & Per-User Monthly Traffic Reset
        global_due = False
        if global_reset_day > 0 and today.day >= global_reset_day:
            if self.store._read_text(self.store.monthly_reset_last_file, "") != cur_ym:
                global_due = True

        with self.store.lock:
            db = self.store.get_db()
            db_dirty = False
            for sec in ("singbox", "xray"):
                for cfg in (db.get(sec) or {}).values():
                    for inst in self.store.normalize_instances(cfg):
                        for u in inst.get("users") or []:
                            user_rday = int(u.get("reset_day") or 0)
                            user_due = user_rday > 0 and today.day >= user_rday and u.get("last_reset_ym") != cur_ym
                            if global_due or user_due:
                                u["used"] = 0
                                u["alert_level"] = 0
                                u["last_reset_ym"] = cur_ym
                                if u.get("quota_exceeded") and _is_not_expired(u):
                                    u["enabled"] = True
                                    u["quota_exceeded"] = False
                                    reload_sections.add(sec)
                                monthly_reset_count += 1
                                db_dirty = True
            if db_dirty:
                self.store.save_db(db)

        if global_due:
            self.store._write_text(self.store.monthly_reset_last_file, cur_ym + "\n")
        if monthly_reset_count > 0:
            self.send_telegram(f"♻️ 月度流量自动重置完成，共重置 {monthly_reset_count} 个用户配额")

        # 2. Expiration check
        disabled = 0
        warned = 0
        tg = self.store.get_telegram_config()
        warn_days = int(tg.get("notify_expire_days") or 3)

        with self.store.lock:
            db = self.store.get_db()
            for sec in ("singbox", "xray"):
                for proto, cfg in (db.get(sec) or {}).items():
                    for inst in self.store.normalize_instances(cfg):
                        for u in inst.get("users") or []:
                            exp = (u.get("expire_date") or "").strip()
                            if not exp or not u.get("enabled", True):
                                continue
                            try:
                                exp_date = datetime.date.fromisoformat(exp)
                            except ValueError:
                                continue
                            diff = (exp_date - today).days
                            if diff < 0:
                                u["enabled"] = False
                                disabled += 1
                                reload_sections.add(sec)
                                self.send_telegram(f"⛔ 用户 <b>{html.escape(u['name'])}</b> ({html.escape(proto)}) 已于 {html.escape(exp)} 到期并自动禁用")
                            elif diff <= warn_days:
                                warned += 1
                                self.send_telegram(f"⏰ 用户 <b>{html.escape(u['name'])}</b> ({html.escape(proto)}) 将在 {diff} 天后 ({html.escape(exp)}) 到期")
            if disabled:
                self.store.save_db(db)

        if "singbox" in reload_sections and self.gen.generate_singbox_config():
            self.sys.service_action("vless-singbox", "restart")
        if "xray" in reload_sections and self.gen.generate_xray_config():
            self.sys.service_action("vless-reality", "restart")

        return {
            "date": today_str,
            "monthly_reset": monthly_reset_count,
            "expired_disabled": disabled,
            "expiring_warned": warned,
        }

    def send_telegram(self, text: str) -> tuple[bool, str]:
        cfg = self.store.get_telegram_config()
        if not cfg.get("enabled") or not cfg.get("bot_token") or not cfg.get("chat_id"):
            return False, "Telegram 通知未启用或配置不完整"
        if self.sys.demo_mode:
            return True, "[演示模式] Telegram 消息发送成功"
        url = f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage"
        body = urllib.parse.urlencode({
            "chat_id": cfg["chat_id"],
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": "true",
        }).encode("utf-8")
        try:
            req = urllib.request.Request(url, data=body, method="POST")
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    return True, "发送成功"
            return False, "Telegram API 返回异常"
        except Exception as exc:
            return False, str(exc)

    # ── 5. Subscriptions & External Nodes ────────────────────────────────────

    def get_subscription_overview(self, origin: str = "") -> dict[str, Any]:
        info = self.store.get_sub_info()
        sub_uuid = info["SUB_UUID"]
        base = origin.rstrip("/") if origin else ""
        return {
            "sub_uuid": sub_uuid,
            "info": info,
            "urls": {
                "v2ray": f"{base}/sub/{sub_uuid}/base64",
                "clash": f"{base}/sub/{sub_uuid}/clash",
                "surge": f"{base}/sub/{sub_uuid}/surge",
            },
            "external_links": self.store.get_external_links(),
            "external_subs": self.store.get_external_subs(),
            "node_count": sum(len(p["instances"]) for p in self.store.list_protocols()) + len(self.store.get_external_links()),
        }

    def regenerate_subscriptions(self) -> dict[str, str]:
        return self.links.write_static_sub_files()

    def reset_sub_uuid(self) -> str:
        new_id = generate_uuid()
        self.store.save_sub_info({"SUB_UUID": new_id})
        self.links.write_static_sub_files()
        return new_id

    # ── 6. Service Management ────────────────────────────────────────────────

    def list_services(self) -> list[dict[str, Any]]:
        needed: list[tuple[str, str]] = []
        seen: set[str] = set()
        for item in self.store.list_protocols():
            meta = item["meta"]
            svc = meta["service"]
            if svc not in seen:
                seen.add(svc)
                needed.append((svc, f"{meta['core'].upper()} 核心服务"))
            bsvc = meta.get("backend_service")
            if bsvc and bsvc not in seen:
                seen.add(bsvc)
                needed.append((bsvc, f"{meta['short']} 后端服务"))

        if "vless-singbox" not in seen and self.installer.get_installed_version("sing-box"):
            needed.append(("vless-singbox", "Sing-box 主力核心服务"))
        if "vless-reality" not in seen and self.installer.get_installed_version("xray"):
            needed.append(("vless-reality", "Xray 辅助核心服务"))

        out = []
        for svc, desc in needed:
            st = self.sys.service_status(svc)
            out.append({"name": svc, "description": desc, "active": st["active"], "state": st["state"]})
        return out

    def rebuild_and_restart_all(self) -> list[dict[str, Any]]:
        results = []
        sb_cfg = self.gen.generate_singbox_config()
        xr_cfg = self.gen.generate_xray_config()

        # Stop inactive cores first so ports are released cleanly before handover
        if not xr_cfg:
            self.sys.service_action("vless-reality", "stop")
            self.sys.service_action("vless-reality", "disable")
        if not sb_cfg:
            self.sys.service_action("vless-singbox", "stop")
            self.sys.service_action("vless-singbox", "disable")

        if sb_cfg:
            self.gen.ensure_service_unit("vless")
            self.sys.service_action("vless-singbox", "enable")
            ok, msg = self.sys.service_action("vless-singbox", "restart")
            results.append({"service": "vless-singbox", "ok": ok, "message": msg})

        if xr_cfg:
            self.gen.ensure_service_unit("vless-xhttp")
            self.sys.service_action("vless-reality", "enable")
            ok, msg = self.sys.service_action("vless-reality", "restart")
            results.append({"service": "vless-reality", "ok": ok, "message": msg})

        self.links.write_static_sub_files()
        return results

    # ── 7. Routing, WARP, Balancers, Chain Proxy, Multi-IP ───────────────────

    def get_warp_status(self) -> dict[str, Any]:
        mode = self.store.get_warp_mode()
        wcfg = self.store.get_warp_config()
        status = "disabled"
        if mode == "wgcf":
            status = "configured" if wcfg.get("private_key") else "not_configured"
        elif mode == "official":
            if self.sys.demo_mode:
                status = "connected"
            elif shutil.which("warp-cli"):
                rc, out, _ = self.sys.run_cmd(["warp-cli", "status"], timeout=5)
                status = "connected" if "connected" in out.lower() else "registered"
            else:
                status = "not_installed"
        return {
            "mode": mode,
            "status": status,
            "endpoint": wcfg.get("endpoint", ""),
            "address_v4": wcfg.get("address_v4", ""),
            "address_v6": wcfg.get("address_v6", ""),
            "official_port": WARP_OFFICIAL_PORT,
        }

    def get_routing_overview(self) -> dict[str, Any]:
        return {
            "presets": list(ROUTING_PRESETS.values()),
            "rules": self.store.get_routing_rules(),
            "warp": self.get_warp_status(),
            "chain_nodes": self.store.get_chain_nodes(),
            "balancer_groups": self.store.get_balancer_groups(),
            "ip_routing": self.store.get_ip_routing(),
            "local_ips": self.sys.get_local_ips(),
            "direct_ip_version": self.store.get_direct_ip_version(),
        }

    def reload_routing_configs(self) -> None:
        if self.gen.generate_xray_config():
            self.sys.service_action("vless-reality", "restart")
        if self.gen.generate_singbox_config():
            self.sys.service_action("vless-singbox", "restart")

    def submit_setup_warp_wgcf(self, manual_cfg: dict[str, Any] | None = None) -> str:
        def _job(log: TaskLogger) -> dict[str, Any]:
            if manual_cfg and manual_cfg.get("private_key"):
                mtu_val = int(manual_cfg.get("mtu") or 1280)
                if not (1200 <= mtu_val <= 1500):
                    raise ValueError("WARP MTU 必须在 1200-1500 之间")
                ep_raw = str(manual_cfg.get("endpoint") or "162.159.192.1:2408").strip()
                if ":" in ep_raw:
                    ep_host, ep_port_s = (ep_raw[1:].rsplit("]:", 1) if ep_raw.startswith("[") and "]:" in ep_raw else ep_raw.rsplit(":", 1))
                    validate_hostname(ep_host, label="WARP Endpoint")
                    if not (1 <= int(ep_port_s) <= 65535):
                        raise ValueError("WARP Endpoint 端口必须在 1-65535 之间")
                else:
                    validate_hostname(ep_raw, label="WARP Endpoint")
                wcfg = {
                    "private_key": validate_safe_token(str(manual_cfg["private_key"]), label="WARP PrivateKey"),
                    "public_key": validate_safe_token(str(manual_cfg.get("public_key") or "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="), label="WARP PublicKey"),
                    "address_v4": validate_safe_token(str(manual_cfg.get("address_v4") or "172.16.0.2/32"), label="WARP IPv4"),
                    "address_v6": validate_safe_token(str(manual_cfg.get("address_v6") or "2606:4700:110:8a36:dfab:ef1a:2200:1/128"), label="WARP IPv6"),
                    "endpoint": ep_raw,
                    "mtu": mtu_val,
                }
                self.store.save_warp_config(wcfg)
                self.store.set_warp_mode("wgcf")
                self.reload_routing_configs()
                log.ok("已保存自定义 WARP WireGuard 凭证并重载配置")
                return wcfg

            if self.sys.demo_mode:
                log.info("[演示模式] 正在注册 Cloudflare WARP (WGCF) 账户...")
                time.sleep(0.3)
                wcfg = {
                    "private_key": generate_password(43) + "=",
                    "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                    "address_v4": "172.16.0.2/32",
                    "address_v6": "2606:4700:110:8000::2/128",
                    "endpoint": "162.159.192.1:2408",
                    "mtu": 1280,
                }
                self.store.save_warp_config(wcfg)
                self.store.set_warp_mode("wgcf")
                self.reload_routing_configs()
                log.ok("[演示模式] WARP (WGCF) 配置成功")
                return wcfg

            if not self.installer.get_installed_version("wgcf"):
                log.info("未检测到 wgcf，正在自动下载...")
                self.installer.install_aux_binary("wgcf", log)

            with tempfile.TemporaryDirectory() as td:
                log.info("正在注册 WARP 免费账户...")
                rc, out, err = self.sys.run_cmd(
                    ["/usr/local/bin/wgcf", "register", "--accept-tos"],
                    timeout=45,
                    cwd=td,
                    input_text="y\n",
                )
                if rc != 0:
                    rc, out, err = self.sys.run_cmd(
                        ["/usr/local/bin/wgcf", "register"],
                        timeout=45,
                        cwd=td,
                        input_text="y\n",
                    )
                if rc == 0:
                    rc, out, err = self.sys.run_cmd(
                        ["/usr/local/bin/wgcf", "generate"],
                        timeout=30,
                        cwd=td,
                    )
                profile = Path(td) / "wgcf-profile.conf"
                if rc != 0 or not profile.exists():
                    raise RuntimeError(f"wgcf 注册失败: {err or out}")
                txt = profile.read_text(encoding="utf-8", errors="ignore")
                priv = re.search(r"PrivateKey\s*=\s*(\S+)", txt)
                pub = re.search(r"PublicKey\s*=\s*(\S+)", txt)
                ep = re.search(r"Endpoint\s*=\s*(\S+)", txt)
                addrs = re.findall(r"Address\s*=\s*([^\n]+)", txt)
                v4 = "172.16.0.2/32"
                v6 = ""
                for line in addrs:
                    for tok in line.split(","):
                        tok = tok.strip()
                        if "." in tok:
                            v4 = tok if "/" in tok else f"{tok}/32"
                        elif ":" in tok:
                            v6 = tok if "/" in tok else f"{tok}/128"
                if not priv:
                    raise RuntimeError("未能从 wgcf-profile.conf 提取 PrivateKey")
                wcfg = {
                    "private_key": priv.group(1),
                    "public_key": pub.group(1) if pub else "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                    "address_v4": v4,
                    "address_v6": v6,
                    "endpoint": ep.group(1) if ep else "162.159.192.1:2408",
                    "mtu": 1280,
                }
                self.store.save_warp_config(wcfg)
                self.store.set_warp_mode("wgcf")
                self.reload_routing_configs()
                log.ok("WARP (WGCF WireGuard) 注册并启用成功")
                return wcfg

        return self.tasks.submit("配置 WARP (WGCF WireGuard)", _job)

    def set_warp_mode_simple(self, mode: str) -> dict[str, Any]:
        if mode not in ("disabled", "wgcf", "official"):
            raise ValueError("无效的 WARP 模式")
        self.store.set_warp_mode(mode)
        self.reload_routing_configs()
        return self.get_warp_status()

    # ── 8. Logs ──────────────────────────────────────────────────────────────

    def read_logs(self, source: str = "singbox", lines: int = 120, keyword: str = "") -> dict[str, Any]:
        lines = max(10, min(1000, int(lines)))
        content = ""
        if self.sys.demo_mode:
            now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            demo_logs = {
                "singbox": [
                    f"{now} INFO inbound/vless[vless-in-28443]: sing-box primary core started (VLESS+Reality / SS2022 / SOCKS5 / HTTP)",
                    f"{now} INFO router: route rules initialized (direct / warp / chain)",
                ],
                "xray-error": [
                    f"{now} [Info] VLESS-Web Xray auxiliary core ready (VLESS-XHTTP)",
                ],
                "xray-access": [
                    f"{now} 198.51.100.12:51234 accepted tcp:www.google.com:443 [vless-xhttp -> direct]",
                ],
                "panel": [
                    f"{now} [INFO] VLESS-Web panel v{PANEL_VERSION} running in demo mode",
                ],
                "expire": [
                    f"{now} [INFO] 过期检查完成：禁用 0 个过期用户",
                ],
            }
            arr = demo_logs.get(source, demo_logs["panel"])
            if keyword:
                arr = [l for l in arr if keyword.lower() in l.lower()]
            return {"source": source, "lines": arr[-lines:], "total": len(arr)}

        file_map = {
            "xray-error": Path("/var/log/xray/error.log"),
            "xray-access": Path("/var/log/xray/access.log"),
            "expire": self.store.cfg_dir / "expire.log",
            "watchdog": Path("/var/log/vless-watchdog.log"),
            "panel": Path("/var/log/vless-web.log"),
        }
        svc_map = {
            "singbox": "vless-singbox",
            "xray-systemd": "vless-reality",
            "panel-systemd": "vless-web",
        }

        if source in file_map and file_map[source].exists():
            try:
                content_lines = _read_tail_lines(file_map[source], lines)
            except OSError as exc:
                content_lines = [f"读取日志失败: {exc}"]
        elif source in svc_map and shutil.which("journalctl"):
            rc, out, err = self.sys.run_cmd(
                ["journalctl", "-u", svc_map[source], "-n", str(lines), "--no-pager"],
                timeout=8,
            )
            content_lines = (out or err or "(暂无日志)").splitlines()
        else:
            content_lines = ["(日志文件尚未生成或暂无内容)"]

        if keyword:
            content_lines = [l for l in content_lines if keyword.lower() in l.lower()]
        return {"source": source, "lines": content_lines[-lines:], "total": len(content_lines)}

    # ── 10. Certificates ─────────────────────────────────────────────────────

    def get_cert_status(self) -> dict[str, Any]:
        crt = self.store.cfg_dir / "certs" / "server.crt"
        key = self.store.cfg_dir / "certs" / "server.key"
        dom = self.store._read_text(self.store.cfg_dir / "cert_domain", "")
        issuer = ""
        not_after = ""
        if crt.exists() and not self.sys.demo_mode and shutil.which("openssl"):
            _, out, _ = self.sys.run_cmd(["openssl", "x509", "-in", str(crt), "-noout", "-issuer", "-enddate"], timeout=5)
            for l in out.splitlines():
                if l.startswith("issuer="):
                    issuer = l.split("=", 1)[1].strip()
                elif l.startswith("notAfter="):
                    not_after = l.split("=", 1)[1].strip()
        return {
            "exists": crt.exists() and key.exists(),
            "domain": dom,
            "cert_path": str(crt),
            "key_path": str(key),
            "issuer": issuer or ("演示证书" if self.sys.demo_mode and crt.exists() else ""),
            "not_after": not_after,
        }

    # ── 11. Full Uninstall ───────────────────────────────────────────────────

    def submit_full_uninstall(self, keep_panel: bool = True) -> str:
        def _job(log: TaskLogger) -> dict[str, Any]:
            log.warn("开始执行完全卸载代理节点与配置...")
            for svc in ("vless-singbox", "vless-reality", "vless-watchdog"):
                self.sys.service_action(svc, "stop")
                self.sys.service_action(svc, "disable")
                if self.sys.is_linux_root():
                    for p in (Path(f"/etc/systemd/system/{svc}.service"), Path(f"/etc/init.d/{svc}")):
                        if p.exists():
                            p.unlink()
            if self.sys.is_linux_root() and shutil.which("systemctl"):
                self.sys.run_cmd(["systemctl", "daemon-reload"], timeout=10)

            # Clear proxy DB while preserving panel.json when keep_panel=True
            db = self.store.get_db()
            db["singbox"] = {}
            db["xray"] = {}
            db["routing_rules"] = []
            db["balancer_groups"] = []
            db["chain_nodes"] = []
            db["routing"] = {"warp_mode": "disabled"}
            db["ip_routing"] = {"enabled": False, "rules": []}
            self.store.save_db(db)

            for fname in ("singbox.json", "config.json", "warp.json"):
                fp = self.store.cfg_dir / fname
                if fp.exists():
                    fp.unlink()

            log.ok("所有代理服务与节点配置已卸载清理完成" + ("（Web 面板已保留）" if keep_panel else ""))
            return {"uninstalled": True, "keep_panel": keep_panel}

        return self.tasks.submit("完全卸载所有代理服务", _job)
