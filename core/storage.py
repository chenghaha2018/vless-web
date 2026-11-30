"""Thread-safe atomic JSON storage compatible with /etc/vless-reality/db.json."""

from __future__ import annotations

import copy
import datetime
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None  # type: ignore[assignment]

from .config import PROTOCOL_CATALOG, ROUTING_PRESETS, SINGBOX_PROTOCOLS
from .sysutils import (
    validate_date_iso,
    validate_hostname,
    validate_ip_address,
    validate_safe_token,
    validate_telegram_chat_id,
    validate_telegram_token,
    validate_uuid,
)

_ALLOWED_IP_MODES = ("as_is", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only")
_ALLOWED_CHAIN_TYPES = ("socks", "http", "shadowsocks", "trojan", "vless", "vmess", "hysteria2", "tuic", "anytls")
_ALLOWED_BALANCER_STRATEGIES = ("leastPing", "leastLoad", "roundRobin", "random")


def _validate_routing_target(val: str) -> str:
    v = (val or "default").strip() or "default"
    if any(ch in v for ch in ("\r", "\n", "\t", "\x00")):
        raise ValueError("分流出口包含非法控制字符")
    if v in ("default", "direct", "warp", "block"):
        return v
    if v.startswith(("chain:", "balancer:")):
        target = v.split(":", 1)[1].strip()
        if not target or len(target) > 64:
            raise ValueError("分流目标名称无效")
        return v
    raise ValueError(f"无效的分流出口: {v}")


class _ProcessRLock:
    """Reentrant thread + POSIX cross-process flock lock protecting db.json & panel.json."""

    def __init__(self, lock_file: Path):
        self._rlock = threading.RLock()
        self._lock_file = lock_file
        self._depth = 0
        self._fd: int | None = None

    def __enter__(self) -> "_ProcessRLock":
        self._rlock.acquire()
        try:
            if self._depth == 0 and _fcntl is not None:
                self._lock_file.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(self._lock_file), os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    _fcntl.flock(fd, _fcntl.LOCK_EX)
                except Exception:
                    os.close(fd)
                    raise
                self._fd = fd
            self._depth += 1
        except Exception:
            self._rlock.release()
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            self._depth -= 1
            if self._depth == 0 and self._fd is not None:
                try:
                    if _fcntl is not None:
                        _fcntl.flock(self._fd, _fcntl.LOCK_UN)
                finally:
                    os.close(self._fd)
                    self._fd = None
        finally:
            self._rlock.release()


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(timespec="seconds")


class DataStore:
    """Manages db.json, panel.json, warp.json, telegram.json, sub.info, and auxiliary files."""

    def __init__(self, cfg_dir: str, demo_mode: bool = False):
        self.cfg_dir = Path(cfg_dir)
        self.demo_mode = demo_mode
        self.cfg_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg_dir / "certs").mkdir(parents=True, exist_ok=True)
        (self.cfg_dir / "subscription").mkdir(parents=True, exist_ok=True)
        self.lock = _ProcessRLock(self.cfg_dir / ".store.lock")
        if os.name != "nt":
            for secure_dir in (self.cfg_dir, self.cfg_dir / "certs"):
                try:
                    os.chmod(str(secure_dir), 0o700)
                except OSError:
                    pass

        self.db_file = self.cfg_dir / "db.json"
        self.panel_file = self.cfg_dir / "panel.json"
        self.warp_file = self.cfg_dir / "warp.json"
        self.tg_file = self.cfg_dir / "telegram.json"
        self.sub_info_file = self.cfg_dir / "sub.info"
        self.ext_links_file = self.cfg_dir / "external_links.txt"
        self.ext_subs_file = self.cfg_dir / "external_subs.txt"
        self.direct_ip_file = self.cfg_dir / "direct_ip_version"
        self.monthly_reset_file = self.cfg_dir / "monthly_reset_day"
        self.monthly_reset_last_file = self.cfg_dir / "monthly_reset_last"
        self.traffic_interval_file = self.cfg_dir / "traffic_interval"

        self._ensure_db()

    # ── Atomic I/O ───────────────────────────────────────────────────────────

    def _read_json(self, path: Path, default: Any) -> Any:
        with self.lock:
            if not path.exists():
                return copy.deepcopy(default)
            try:
                with path.open("r", encoding="utf-8") as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError):
                return copy.deepcopy(default)

    def _write_json(self, path: Path, data: Any, mode: int = 0o600) -> None:
        with self.lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
                    f.write("\n")
                    f.flush()
                    os.fsync(f.fileno())
                if os.name != "nt":
                    os.chmod(tmp_name, mode)
                os.replace(tmp_name, str(path))
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

    def _read_text(self, path: Path, default: str = "") -> str:
        with self.lock:
            if not path.exists():
                return default
            try:
                return path.read_text(encoding="utf-8").strip()
            except OSError:
                return default

    def _write_text(self, path: Path, content: str, mode: int = 0o644) -> None:
        with self.lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)
                    f.flush()
                    os.fsync(f.fileno())
                if os.name != "nt":
                    os.chmod(tmp_name, mode)
                os.replace(tmp_name, str(path))
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

    def _ensure_db(self) -> None:
        with self.lock:
            if not self.db_file.exists():
                now = _now_iso()
                self._write_json(
                    self.db_file,
                    {
                        "version": "4.0.0",
                        "xray": {},
                        "singbox": {},
                        "routing_rules": [],
                        "balancer_groups": [],
                        "chain_nodes": [],
                        "chain_active": "",
                        "routing": {"warp_mode": "disabled"},
                        "ip_routing": {"enabled": False, "rules": []},
                        "meta": {"created": now, "updated": now},
                    },
                )

    def _migrate_to_singbox_if_needed(self, db: dict[str, Any]) -> bool:
        """Auto-migrate VLESS & Landing protocols from legacy xray section to primary singbox section."""
        changed = False
        xray_sec = db.get("xray")
        if not isinstance(xray_sec, dict):
            return False
        sb_sec = db.setdefault("singbox", {})
        for proto in list(xray_sec.keys()):
            if proto in SINGBOX_PROTOCOLS:
                legacy_insts = self.normalize_instances(xray_sec.pop(proto, None))
                if legacy_insts:
                    cur_insts = self.normalize_instances(sb_sec.get(proto))
                    seen_ports = {int(x.get("port", -1)) for x in cur_insts}
                    for item in legacy_insts:
                        if int(item.get("port", -1)) not in seen_ports:
                            cur_insts.append(item)
                    sb_sec[proto] = cur_insts[0] if len(cur_insts) == 1 else cur_insts
                changed = True
            elif proto not in PROTOCOL_CATALOG and "_port_" not in proto:
                xray_sec.pop(proto, None)
                changed = True
        for proto in list(sb_sec.keys()):
            if proto not in PROTOCOL_CATALOG and "_port_" not in proto:
                sb_sec.pop(proto, None)
                changed = True
        # Backfill isolated per-user subscription tokens for existing users
        for sec in (sb_sec, xray_sec):
            for cfg in sec.values():
                for inst in self.normalize_instances(cfg):
                    for u in inst.get("users") or []:
                        if isinstance(u, dict) and u.get("name") and not u.get("sub_token"):
                            u["sub_token"] = secrets.token_urlsafe(18)
                            changed = True
        return changed

    def get_db(self) -> dict[str, Any]:
        with self.lock:
            db = self._read_json(self.db_file, {})
            db.setdefault("version", "4.0.0")
            db.setdefault("singbox", {})
            db.setdefault("xray", {})
            db.setdefault("routing_rules", [])
            db.setdefault("balancer_groups", [])
            db.setdefault("chain_nodes", [])
            db.setdefault("chain_active", "")
            db.setdefault("routing", {"warp_mode": "disabled"})
            db.setdefault("ip_routing", {"enabled": False, "rules": []})
            db.setdefault("meta", {"created": _now_iso(), "updated": _now_iso()})
            if self._migrate_to_singbox_if_needed(db):
                self.save_db(db)
            return db

    def save_db(self, db: dict[str, Any]) -> None:
        with self.lock:
            db.setdefault("meta", {})
            db["meta"]["updated"] = _now_iso()
            self._write_json(self.db_file, db)

    # ── Protocol CRUD (compatible with single-object & multi-port array) ─────

    @staticmethod
    def proto_db_section(protocol: str) -> str:
        meta = PROTOCOL_CATALOG.get(protocol)
        if meta:
            return meta["db_section"]
        return "singbox" if protocol in SINGBOX_PROTOCOLS else "xray"

    @staticmethod
    def normalize_instances(cfg: Any) -> list[dict[str, Any]]:
        if cfg is None:
            return []
        if isinstance(cfg, list):
            return [c for c in cfg if isinstance(c, dict)]
        if isinstance(cfg, dict):
            return [cfg]
        return []

    def list_protocols(self) -> list[dict[str, Any]]:
        db = self.get_db()
        result: list[dict[str, Any]] = []
        for section in ("singbox", "xray"):
            for proto, cfg in (db.get(section) or {}).items():
                if "_port_" in proto or proto not in PROTOCOL_CATALOG:
                    continue
                instances = self.normalize_instances(cfg)
                if not instances:
                    continue
                meta = PROTOCOL_CATALOG[proto]
                result.append({
                    "protocol": proto,
                    "section": section,
                    "meta": meta,
                    "instances": instances,
                })
        return result

    def get_protocol_instances(self, protocol: str) -> list[dict[str, Any]]:
        db = self.get_db()
        section = self.proto_db_section(protocol)
        return self.normalize_instances((db.get(section) or {}).get(protocol))

    def upsert_protocol_instance(
        self,
        protocol: str,
        config: dict[str, Any],
        mode: str = "add",
        replace_port: int | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            db = self.get_db()
            section = self.proto_db_section(protocol)
            sec_map = db.setdefault(section, {})
            existing = self.normalize_instances(sec_map.get(protocol))
            port = int(config["port"])
            config = dict(config)
            config["port"] = port

            if not existing:
                sec_map[protocol] = config
            elif mode == "replace":
                target = int(replace_port) if replace_port is not None else port
                replaced = False
                new_list = []
                for inst in existing:
                    if int(inst.get("port", -1)) == target and not replaced:
                        # Preserve users if replacing same protocol instance
                        if "users" in inst and "users" not in config:
                            config["users"] = inst["users"]
                        new_list.append(config)
                        replaced = True
                    else:
                        new_list.append(inst)
                if not replaced:
                    new_list.append(config)
                sec_map[protocol] = new_list[0] if len(new_list) == 1 else new_list
            else:
                # Add or overwrite matching port
                updated = False
                new_list = []
                for inst in existing:
                    if int(inst.get("port", -1)) == port:
                        if "users" in inst and "users" not in config:
                            config["users"] = inst["users"]
                        new_list.append(config)
                        updated = True
                    else:
                        new_list.append(inst)
                if not updated:
                    new_list.append(config)
                sec_map[protocol] = new_list[0] if len(new_list) == 1 else new_list

            self.save_db(db)
            return config

    def delete_protocol(self, protocol: str, port: int | None = None) -> bool:
        with self.lock:
            db = self.get_db()
            section = self.proto_db_section(protocol)
            sec_map = db.get(section) or {}
            if protocol not in sec_map:
                return False
            if port is None:
                del sec_map[protocol]
            else:
                instances = [
                    inst for inst in self.normalize_instances(sec_map[protocol])
                    if int(inst.get("port", -1)) != int(port)
                ]
                if not instances:
                    del sec_map[protocol]
                elif len(instances) == 1:
                    sec_map[protocol] = instances[0]
                else:
                    sec_map[protocol] = instances
            self.save_db(db)
            return True

    def used_ports(self) -> set[int]:
        ports: set[int] = set()
        for item in self.list_protocols():
            for inst in item["instances"]:
                for key in ("port", "internal_port", "snell_backend_port", "ss_backend_port"):
                    val = inst.get(key)
                    if val is not None:
                        try:
                            ports.add(int(val))
                        except (ValueError, TypeError):
                            pass
        return ports

    # ── Multi-User CRUD ──────────────────────────────────────────────────────

    def list_users(self, protocol: str | None = None) -> list[dict[str, Any]]:
        users: list[dict[str, Any]] = []
        for item in self.list_protocols():
            proto = item["protocol"]
            if protocol and proto != protocol:
                continue
            section = item["section"]
            meta = item["meta"]
            if not meta.get("multiuser"):
                continue
            seen_names: set[str] = set()
            for inst in item["instances"]:
                for u in inst.get("users") or []:
                    uname = u.get("name", "")
                    if not uname or uname in seen_names:
                        continue
                    seen_names.add(uname)
                    users.append({
                        "core": section,
                        "protocol": proto,
                        "protocol_name": meta.get("short", proto),
                        "port": inst.get("port"),
                        "name": uname,
                        "uuid": u.get("uuid", ""),
                        "quota": int(u.get("quota") or 0),
                        "used": int(u.get("used") or 0),
                        "enabled": bool(u.get("enabled", True)),
                        "created": u.get("created", ""),
                        "expire_date": u.get("expire_date", ""),
                        "routing": u.get("routing", "default") or "default",
                        "reset_day": int(u.get("reset_day") or 0),
                        "last_reset_ym": str(u.get("last_reset_ym") or ""),
                        "quota_exceeded": bool(u.get("quota_exceeded", False)),
                        "alert_level": int(u.get("alert_level") or 0),
                        "sub_token": str(u.get("sub_token") or ""),
                    })
        return users

    def find_user_by_sub_token(self, token: str) -> dict[str, Any] | None:
        if not token or len(token) < 12:
            return None
        tok_bytes = token.encode("utf-8")
        matched: dict[str, Any] | None = None
        for u in self.list_users():
            utok = u.get("sub_token") or ""
            if utok and hmac.compare_digest(tok_bytes, utok.encode("utf-8")):
                matched = u
        return matched

    def add_user(
        self,
        protocol: str,
        name: str,
        credential: str,
        quota_gb: float = 0,
        expire_date: str = "",
        routing: str = "default",
        reset_day: int = 1,
    ) -> dict[str, Any]:
        with self.lock:
            db = self.get_db()
            section = self.proto_db_section(protocol)
            cfg = (db.get(section) or {}).get(protocol)
            if cfg is None:
                raise ValueError(f"协议 {protocol} 未安装")
            if not PROTOCOL_CATALOG.get(protocol, {}).get("multiuser"):
                raise ValueError(f"协议 {protocol} 不支持多用户")

            instances = self.normalize_instances(cfg)
            for inst in instances:
                for u in inst.get("users") or []:
                    if u.get("name") == name:
                        raise ValueError(f"用户 {name} 已存在于 {protocol}")

            today = datetime.date.today()
            rday = max(0, min(28, int(reset_day or 0)))
            quota_bytes = int(max(0, float(quota_gb)) * 1073741824)
            valid_uuid = validate_uuid(credential, label="用户 UUID")
            valid_expire = validate_date_iso(expire_date, allow_empty=True)
            valid_routing = _validate_routing_target(routing or "default")
            user_obj = {
                "name": name,
                "uuid": valid_uuid,
                "sub_token": secrets.token_urlsafe(18),
                "quota": quota_bytes,
                "used": 0,
                "enabled": True,
                "created": today.isoformat(),
                "expire_date": valid_expire,
                "routing": valid_routing,
                "reset_day": rday,
                "last_reset_ym": today.strftime("%Y-%m") if (rday > 0 and today.day >= rday) else "",
            }
            if isinstance(cfg, list):
                cfg[0].setdefault("users", []).append(user_obj)
            else:
                cfg.setdefault("users", []).append(user_obj)
            self.save_db(db)
            return user_obj

    def update_user(self, protocol: str, name: str, updates: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            db = self.get_db()
            section = self.proto_db_section(protocol)
            cfg = (db.get(section) or {}).get(protocol)
            if cfg is None:
                raise ValueError(f"协议 {protocol} 未安装")
            instances = self.normalize_instances(cfg)
            target_user = None
            for inst in instances:
                for u in inst.get("users") or []:
                    if u.get("name") == name:
                        if "quota_gb" in updates and updates["quota_gb"] is not None:
                            u["quota"] = int(max(0, float(updates["quota_gb"])) * 1073741824)
                        if "quota" in updates and updates["quota"] is not None:
                            u["quota"] = int(max(0, int(updates["quota"])))
                        if "used" in updates and updates["used"] is not None:
                            u["used"] = int(max(0, int(updates["used"])))
                        if "enabled" in updates and updates["enabled"] is not None:
                            u["enabled"] = bool(updates["enabled"])
                        if "expire_date" in updates and updates["expire_date"] is not None:
                            u["expire_date"] = validate_date_iso(str(updates["expire_date"]), allow_empty=True)
                        if "routing" in updates and updates["routing"] is not None:
                            u["routing"] = _validate_routing_target(str(updates["routing"]))
                        if "reset_day" in updates and updates["reset_day"] is not None:
                            rday = max(0, min(28, int(updates["reset_day"])))
                            u["reset_day"] = rday
                            today = datetime.date.today()
                            if rday > 0 and today.day >= rday:
                                u["last_reset_ym"] = today.strftime("%Y-%m")
                        if "uuid" in updates and updates["uuid"]:
                            u["uuid"] = validate_uuid(str(updates["uuid"]), label="用户 UUID")
                        if updates.get("reset_sub_token"):
                            u["sub_token"] = secrets.token_urlsafe(18)
                        if updates.get("reset_used"):
                            u["used"] = 0
                            u["alert_level"] = 0
                            u["quota_exceeded"] = False
                        target_user = dict(u)
            if target_user is None:
                raise ValueError(f"用户 {name} 不存在")
            self.save_db(db)
            return target_user

    def delete_user(self, protocol: str, name: str) -> bool:
        with self.lock:
            db = self.get_db()
            section = self.proto_db_section(protocol)
            cfg = (db.get(section) or {}).get(protocol)
            if cfg is None:
                return False
            removed = False
            for inst in self.normalize_instances(cfg):
                before = len(inst.get("users") or [])
                if before:
                    inst["users"] = [u for u in inst["users"] if u.get("name") != name]
                    if len(inst["users"]) < before:
                        removed = True
            if removed:
                self.save_db(db)
            return removed

    # ── Routing Rules, Balancers, Chain Proxy, Multi-IP, WARP ────────────────

    def get_routing_rules(self) -> list[dict[str, Any]]:
        return list(self.get_db().get("routing_rules") or [])

    def add_routing_rule(
        self,
        rule_type: str,
        outbound: str,
        domains: str = "",
        ip_version: str = "prefer_ipv4",
    ) -> dict[str, Any]:
        rule_type = (rule_type or "custom").strip()
        if rule_type != "custom" and rule_type != "all" and rule_type not in ROUTING_PRESETS:
            raise ValueError(f"不支持的规则类型: {rule_type}")
        outbound = _validate_routing_target(outbound or "direct")
        ip_version = (ip_version or "prefer_ipv4").strip()
        if ip_version not in _ALLOWED_IP_MODES:
            raise ValueError(f"无效的 IP 版本策略: {ip_version}")
        if any(ch in domains for ch in ("\r", "\n", "\x00")):
            raise ValueError("规则域名包含非法控制字符")
        with self.lock:
            db = self.get_db()
            rules: list[dict[str, Any]] = list(db.get("routing_rules") or [])
            if rule_type == "custom":
                rule_id = f"custom_{int(time.time())}_{secrets.token_hex(2)}"
                rule_domains = domains.strip()
            elif rule_type == "all":
                rule_id = f"all_{ip_version}"
                rule_domains = ""
            else:
                rule_id = rule_type
                preset = ROUTING_PRESETS.get(rule_type)
                rule_domains = preset["domains"] if preset else domains.strip()

            new_rule = {
                "id": rule_id,
                "type": rule_type,
                "outbound": outbound,
                "domains": rule_domains,
                "ip_version": ip_version or "prefer_ipv4",
            }

            if rule_type == "custom":
                if outbound == "direct":
                    rules = [new_rule] + rules
                else:
                    direct_rules = [r for r in rules if r.get("outbound") == "direct"]
                    other_rules = [r for r in rules if r.get("outbound") != "direct"]
                    rules = direct_rules + [new_rule] + other_rules
            elif rule_type == "all":
                rules = [
                    r for r in rules
                    if not (r.get("type") == "all" and (r.get("ip_version") or "prefer_ipv4") == ip_version)
                ]
                rules.append(new_rule)
            else:
                filtered = [r for r in rules if r.get("type") != rule_type]
                if outbound == "direct":
                    rules = [new_rule] + filtered
                else:
                    direct_rules = [r for r in filtered if r.get("outbound") == "direct"]
                    custom_rules = [r for r in filtered if r.get("type") == "custom" and r.get("outbound") != "direct"]
                    rest = [r for r in filtered if r.get("type") != "custom" and r.get("outbound") != "direct"]
                    rules = direct_rules + custom_rules + [new_rule] + rest

            db["routing_rules"] = rules
            self.save_db(db)
            return new_rule

    def delete_routing_rule(self, rule_id: str) -> bool:
        with self.lock:
            db = self.get_db()
            rules = list(db.get("routing_rules") or [])
            new_rules = [r for r in rules if r.get("id") != rule_id]
            if len(new_rules) == len(rules):
                return False
            db["routing_rules"] = new_rules
            self.save_db(db)
            return True

    def clear_routing_rules(self) -> None:
        with self.lock:
            db = self.get_db()
            db["routing_rules"] = []
            self.save_db(db)

    def get_chain_nodes(self) -> list[dict[str, Any]]:
        return list(self.get_db().get("chain_nodes") or [])

    def upsert_chain_node(self, node: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            db = self.get_db()
            nodes = list(db.get("chain_nodes") or [])
            name = str(node.get("name") or "").strip()
            if not name or len(name) > 64 or any(ch in name for ch in ("\r", "\n", "\t", "\x00")):
                raise ValueError("节点名称不能为空且不能包含控制字符（最多 64 字符）")
            ntype = str(node.get("type") or "socks").strip().lower()
            if ntype not in _ALLOWED_CHAIN_TYPES:
                raise ValueError(f"不支持的落地节点协议: {ntype}")
            server = validate_hostname(str(node.get("server") or ""), label="落地服务器地址")
            try:
                port = int(node["port"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("落地端口必须是有效数字") from exc
            if not (1 <= port <= 65535):
                raise ValueError("落地端口必须在 1-65535 之间")
            node = dict(node)
            node["name"] = name
            node["type"] = ntype
            node["server"] = server
            node["port"] = port
            if "sni" in node and node["sni"]:
                node["sni"] = validate_hostname(str(node["sni"]), label="SNI 域名")
            nodes = [n for n in nodes if n.get("name") != name]
            nodes.append(node)
            db["chain_nodes"] = nodes
            self.save_db(db)
            return node

    def delete_chain_node(self, name: str) -> bool:
        with self.lock:
            db = self.get_db()
            nodes = list(db.get("chain_nodes") or [])
            new_nodes = [n for n in nodes if n.get("name") != name]
            if len(new_nodes) == len(nodes):
                return False
            db["chain_nodes"] = new_nodes
            if db.get("chain_active") == name:
                db["chain_active"] = ""
            self.save_db(db)
            return True

    def get_balancer_groups(self) -> list[dict[str, Any]]:
        return list(self.get_db().get("balancer_groups") or [])

    def upsert_balancer_group(self, name: str, strategy: str, nodes: list[str]) -> dict[str, Any]:
        name = (name or "").strip()
        if not name or len(name) > 64 or any(ch in name for ch in ("\r", "\n", "\t", "\x00")):
            raise ValueError("负载均衡分组名称不能为空且不能包含控制字符")
        strategy = (strategy or "leastPing").strip()
        if strategy not in _ALLOWED_BALANCER_STRATEGIES:
            raise ValueError(f"不支持的负载均衡策略: {strategy}")
        clean_nodes = [str(n).strip() for n in (nodes or []) if str(n).strip() and not any(c in str(n) for c in "\r\n\x00")]
        if not clean_nodes:
            raise ValueError("负载均衡分组至少需要选择 1 个节点")
        with self.lock:
            db = self.get_db()
            groups = [g for g in (db.get("balancer_groups") or []) if g.get("name") != name]
            item = {"name": name, "strategy": strategy, "nodes": clean_nodes}
            groups.append(item)
            db["balancer_groups"] = groups
            self.save_db(db)
            return item

    def delete_balancer_group(self, name: str) -> bool:
        with self.lock:
            db = self.get_db()
            groups = list(db.get("balancer_groups") or [])
            new_groups = [g for g in groups if g.get("name") != name]
            if len(new_groups) == len(groups):
                return False
            db["balancer_groups"] = new_groups
            self.save_db(db)
            return True

    def get_ip_routing(self) -> dict[str, Any]:
        db = self.get_db()
        return dict(db.get("ip_routing") or {"enabled": False, "rules": []})

    def set_ip_routing(self, enabled: bool, rules: list[dict[str, str]]) -> dict[str, Any]:
        cleaned = []
        for r in rules:
            if not isinstance(r, dict):
                continue
            in_raw = str(r.get("inbound_ip") or "").strip()
            out_raw = str(r.get("outbound_ip") or "").strip()
            if not in_raw and not out_raw:
                continue
            cleaned.append({
                "inbound_ip": validate_ip_address(in_raw, label="入站 IP"),
                "outbound_ip": validate_ip_address(out_raw or in_raw, label="出站 IP"),
            })
        with self.lock:
            db = self.get_db()
            db["ip_routing"] = {"enabled": bool(enabled), "rules": cleaned}
            self.save_db(db)
            return db["ip_routing"]

    def get_warp_mode(self) -> str:
        return str((self.get_db().get("routing") or {}).get("warp_mode") or "disabled")

    def set_warp_mode(self, mode: str) -> None:
        with self.lock:
            db = self.get_db()
            db.setdefault("routing", {})["warp_mode"] = mode
            self.save_db(db)

    def get_warp_config(self) -> dict[str, Any]:
        return self._read_json(self.warp_file, {})

    def save_warp_config(self, cfg: dict[str, Any]) -> None:
        self._write_json(self.warp_file, cfg)

    # ── Auxiliary Config Files ───────────────────────────────────────────────

    def get_direct_ip_version(self) -> str:
        return self._read_text(self.direct_ip_file, "as_is") or "as_is"

    def set_direct_ip_version(self, mode: str) -> None:
        m = (mode or "as_is").strip()
        if m not in _ALLOWED_IP_MODES:
            raise ValueError(f"无效的直连 IP 策略: {m}")
        self._write_text(self.direct_ip_file, m + "\n")

    def get_telegram_config(self) -> dict[str, Any]:
        default = {
            "enabled": False,
            "bot_token": "",
            "chat_id": "",
            "notify_quota_percent": 80,
            "notify_expire_days": 3,
            "daily_report": False,
            "daily_report_hour": 9,
        }
        data = self._read_json(self.tg_file, default)
        for k, v in default.items():
            data.setdefault(k, v)
        return data

    def save_telegram_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            current = self.get_telegram_config()
            if "enabled" in cfg:
                current["enabled"] = bool(cfg["enabled"])
            if "bot_token" in cfg:
                raw_tok = str(cfg["bot_token"] or "").strip()
                if raw_tok:
                    current["bot_token"] = validate_telegram_token(raw_tok, allow_empty=False)
                elif cfg.get("clear_bot_token"):
                    current["bot_token"] = ""
            if "chat_id" in cfg:
                current["chat_id"] = validate_telegram_chat_id(str(cfg["chat_id"] or ""), allow_empty=True)
            if "notify_quota_percent" in cfg and cfg["notify_quota_percent"] is not None:
                current["notify_quota_percent"] = max(1, min(100, int(cfg["notify_quota_percent"])))
            if "notify_expire_days" in cfg and cfg["notify_expire_days"] is not None:
                current["notify_expire_days"] = max(0, min(90, int(cfg["notify_expire_days"])))
            if "daily_report" in cfg:
                current["daily_report"] = bool(cfg["daily_report"])
            if "daily_report_hour" in cfg and cfg["daily_report_hour"] is not None:
                current["daily_report_hour"] = max(0, min(23, int(cfg["daily_report_hour"])))
            self._write_json(self.tg_file, current)
            return current

    def get_sub_info(self) -> dict[str, Any]:
        raw = self._read_text(self.sub_info_file, "")
        info: dict[str, Any] = {}
        for line in raw.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k.strip()] = v.strip().strip('"')
        if not info.get("SUB_UUID"):
            info["SUB_UUID"] = str(uuid.uuid4())
            self.save_sub_info(info)
        return info

    def save_sub_info(self, info: dict[str, Any]) -> dict[str, Any]:
        merged = {}
        raw = self._read_text(self.sub_info_file, "")
        for line in raw.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                merged[k.strip()] = v.strip().strip('"')
        merged.update({k: str(v) for k, v in info.items() if v is not None})
        if not merged.get("SUB_UUID"):
            merged["SUB_UUID"] = str(uuid.uuid4())
        lines = [f"{k}={v}" for k, v in merged.items()]
        self._write_text(self.sub_info_file, "\n".join(lines) + "\n", mode=0o600)
        return merged

    def get_external_links(self) -> list[str]:
        raw = self._read_text(self.ext_links_file, "")
        return [l.strip() for l in raw.splitlines() if l.strip() and not l.strip().startswith("#")]

    def save_external_links(self, links: list[str]) -> list[str]:
        cleaned = [l.strip() for l in links if l.strip() and "://" in l.strip()]
        self._write_text(self.ext_links_file, ("\n".join(cleaned) + "\n") if cleaned else "")
        return cleaned

    def get_external_subs(self) -> list[str]:
        raw = self._read_text(self.ext_subs_file, "")
        return [l.strip() for l in raw.splitlines() if l.strip() and not l.strip().startswith("#")]

    def save_external_subs(self, subs: list[str]) -> list[str]:
        cleaned = [l.strip() for l in subs if l.strip() and l.strip().startswith(("http://", "https://"))]
        self._write_text(self.ext_subs_file, ("\n".join(cleaned) + "\n") if cleaned else "")
        return cleaned

    def get_monthly_reset_day(self) -> int:
        val = self._read_text(self.monthly_reset_file, "0")
        try:
            return int(val)
        except ValueError:
            return 0

    def set_monthly_reset_day(self, day: int) -> None:
        day = max(0, min(28, int(day)))
        self._write_text(self.monthly_reset_file, f"{day}\n")

    def get_traffic_interval(self) -> int:
        val = self._read_text(self.traffic_interval_file, "5")
        try:
            return max(1, int(val))
        except ValueError:
            return 5

    def set_traffic_interval(self, interval: int) -> None:
        self._write_text(self.traffic_interval_file, f"{max(1, int(interval))}\n")

    # ── Panel Configuration ──────────────────────────────────────────────────

    def get_panel_config(self) -> dict[str, Any]:
        return self._read_json(self.panel_file, {})

    def save_panel_config(self, cfg: dict[str, Any]) -> None:
        self._write_json(self.panel_file, cfg, mode=0o600)

    def get_clash_api_secret(self) -> str:
        with self.lock:
            cfg = self.get_panel_config()
            sec = str(cfg.get("clash_api_secret") or "").strip()
            if not sec:
                sec = secrets.token_hex(24)
                cfg["clash_api_secret"] = sec
                self.save_panel_config(cfg)
            return sec
