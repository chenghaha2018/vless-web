"""Pure-Python config generators for Xray, Sing-box, standalone protocols, and systemd/OpenRC services."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any

from .config import (
    PROTOCOL_CATALOG,
    ROUTING_PRESETS,
    SINGBOX_CLASH_API_PORT,
    SINGBOX_PROTOCOLS,
    WARP_OFFICIAL_PORT,
    XRAY_API_PORT,
    XRAY_PROTOCOLS,
)
from .storage import DataStore
from .sysutils import SystemHelper, fmt_hostport, validate_hostname, validate_safe_token


def _is_ip_or_cidr(item: str) -> bool:
    try:
        ipaddress.ip_network(item, strict=False)
        return True
    except ValueError:
        return False


def _parse_endpoint(endpoint: str) -> tuple[str, int]:
    ep = (endpoint or "").strip()
    if ep.startswith("[") and "]:" in ep:
        host, port_s = ep[1:].rsplit("]:", 1)
        return host, int(port_s)
    if ":" in ep:
        host, port_s = ep.rsplit(":", 1)
        return host, int(port_s)
    return ep or "engage.cloudflareclient.com", 2408


class ConfigGenerator:
    """Generates runtime configuration files and init scripts from DataStore."""

    def __init__(self, store: DataStore, sys_helper: SystemHelper):
        self.store = store
        self.sys = sys_helper

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _cert_paths_for_sni(self, sni: str, fallback_subdir: str = "") -> tuple[str, str]:
        cfg_dir = self.store.cfg_dir
        main_crt = cfg_dir / "certs" / "server.crt"
        main_key = cfg_dir / "certs" / "server.key"
        cert_domain_file = cfg_dir / "cert_domain"
        if cert_domain_file.exists() and main_crt.exists() and main_key.exists():
            if cert_domain_file.read_text(encoding="utf-8", errors="ignore").strip() == sni:
                return str(main_crt), str(main_key)
        if fallback_subdir:
            sub_crt = cfg_dir / "certs" / fallback_subdir / "server.crt"
            sub_key = cfg_dir / "certs" / fallback_subdir / "server.key"
            if sub_crt.exists() and sub_key.exists():
                return str(sub_crt), str(sub_key)
        return str(main_crt), str(main_key)

    def _has_master_protocol(self, db: dict[str, Any]) -> bool:
        xray = db.get("xray") or {}
        for proto in ("vless-vision", "trojan"):
            for inst in self.store.normalize_instances(xray.get(proto)):
                if int(inst.get("port", 0)) == 8443:
                    return True
        return False

    def _build_fallbacks(self, db: dict[str, Any]) -> list[dict[str, Any]]:
        fallbacks: list[dict[str, Any]] = [{"dest": "127.0.0.1:80", "xver": 0}]
        xray = db.get("xray") or {}
        for proto in ("vless-ws", "vmess-ws", "trojan-ws"):
            for inst in self.store.normalize_instances(xray.get(proto)):
                port = inst.get("port")
                path = inst.get("path")
                if port and path:
                    fallbacks.append({"path": path, "dest": int(port), "xver": 0})
        return fallbacks

    def _build_xray_clients(self, proto: str, inst: dict[str, Any], flow: str = "") -> list[dict[str, Any]]:
        clients: list[dict[str, Any]] = []
        if proto in ("trojan", "trojan-ws"):
            pw = inst.get("password", "")
            if pw:
                clients.append({"password": pw, "email": f"default@{proto}"})
            for u in inst.get("users") or []:
                if not u.get("enabled", True):
                    continue
                clients.append({"password": u.get("uuid", ""), "email": f"{u['name']}@{proto}"})
        elif proto == "vmess-ws":
            uid = inst.get("uuid", "")
            if uid:
                clients.append({"id": uid, "email": f"default@{proto}", "alterId": 0})
            for u in inst.get("users") or []:
                if not u.get("enabled", True):
                    continue
                clients.append({"id": u.get("uuid", ""), "email": f"{u['name']}@{proto}", "alterId": 0})
        else:
            uid = inst.get("uuid", "")
            if uid:
                entry: dict[str, Any] = {"id": uid, "email": f"default@{proto}"}
                if flow:
                    entry["flow"] = flow
                clients.append(entry)
            for u in inst.get("users") or []:
                if not u.get("enabled", True):
                    continue
                entry = {"id": u.get("uuid", ""), "email": f"{u['name']}@{proto}"}
                if flow:
                    entry["flow"] = flow
                clients.append(entry)
        return clients

    # ── Outbound Builders (WARP / Chain) ─────────────────────────────────────

    def build_xray_warp_outbound(self, tag: str = "warp", domain_strategy: str = "") -> dict[str, Any] | None:
        warp_mode = self.store.get_warp_mode()
        if warp_mode == "official":
            return {
                "tag": tag,
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": WARP_OFFICIAL_PORT}]},
            }
        if warp_mode != "wgcf":
            return None
        wcfg = self.store.get_warp_config()
        if not wcfg.get("private_key"):
            return None
        ep_host, ep_port = _parse_endpoint(wcfg.get("endpoint", "162.159.192.1:2408"))
        ep_fmt = f"[{ep_host}]:{ep_port}" if ":" in ep_host else f"{ep_host}:{ep_port}"
        addrs = [a for a in (wcfg.get("address_v4"), wcfg.get("address_v6")) if a]
        out: dict[str, Any] = {
            "tag": tag,
            "protocol": "wireguard",
            "settings": {
                "secretKey": wcfg["private_key"],
                "address": addrs,
                "peers": [{
                    "publicKey": wcfg.get("public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
                    "allowedIPs": ["0.0.0.0/0", "::/0"],
                    "endpoint": ep_fmt,
                }],
                "mtu": int(wcfg.get("mtu", 1280)),
            },
        }
        if domain_strategy:
            out["domainStrategy"] = domain_strategy
        return out

    def build_xray_chain_outbound(
        self, node_name: str, tag: str, ip_version: str = "prefer_ipv4"
    ) -> dict[str, Any] | None:
        nodes = self.store.get_chain_nodes()
        node = next((n for n in nodes if n.get("name") == node_name), None)
        if not node:
            return None
        ntype = str(node.get("type", "socks")).lower()
        server = str(node.get("server", ""))
        port = int(node.get("port", 0))
        if not server or not port:
            return None

        ds = "UseIPv6" if ip_version in ("ipv6_only", "prefer_ipv6") else "UseIPv4"
        out: dict[str, Any]

        if ntype in ("socks", "http"):
            srv: dict[str, Any] = {"address": server, "port": port}
            if node.get("username") and node.get("password"):
                srv["users"] = [{"user": node["username"], "pass": node["password"]}]
            out = {"tag": tag, "protocol": ntype, "settings": {"servers": [srv], "domainStrategy": ds}}
        elif ntype == "shadowsocks":
            out = {
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": server,
                        "port": port,
                        "method": node.get("method", "aes-256-gcm"),
                        "password": node.get("password", ""),
                    }]
                },
            }
        elif ntype == "trojan":
            net = str(node.get("network", "tcp")).lower()
            sni = node.get("sni") or server
            stream: dict[str, Any] = {
                "network": net,
                "security": "tls",
                "tlsSettings": {
                    "serverName": sni,
                    "allowInsecure": bool(node.get("insecure", True)),
                },
            }
            if net == "ws":
                stream["wsSettings"] = {"path": node.get("path", "/"), "headers": {"Host": node.get("host") or sni}}
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": node.get("service_name") or node.get("path", "").lstrip("/")}
            out = {
                "tag": tag,
                "protocol": "trojan",
                "settings": {"servers": [{"address": server, "port": port, "password": node.get("password", "")}]},
                "streamSettings": stream,
            }
        elif ntype == "vless":
            user_obj: dict[str, Any] = {"id": node.get("uuid", ""), "encryption": "none"}
            if node.get("flow"):
                user_obj["flow"] = node["flow"]
            net = str(node.get("network", "tcp")).lower()
            sni = node.get("sni") or server
            stream = {"network": net}
            sec = str(node.get("security", "reality")).lower()
            if sec == "reality":
                stream["security"] = "reality"
                stream["realitySettings"] = {
                    "serverName": sni,
                    "fingerprint": node.get("fp") or "chrome",
                    "publicKey": node.get("public_key", ""),
                    "shortId": node.get("short_id", ""),
                }
            elif sec == "tls":
                stream["security"] = "tls"
                stream["tlsSettings"] = {
                    "serverName": sni,
                    "allowInsecure": bool(node.get("insecure", True)),
                }
            if net == "ws":
                ws_cfg: dict[str, Any] = {"path": node.get("path", "/")}
                if node.get("host") or sni:
                    ws_cfg["headers"] = {"Host": node.get("host") or sni}
                stream["wsSettings"] = ws_cfg
            elif net in ("xhttp", "splithttp"):
                stream["network"] = "xhttp"
                stream["xhttpSettings"] = {
                    "path": node.get("path", "/"),
                    "mode": node.get("mode", "auto"),
                    "host": node.get("host") or sni,
                }
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": node.get("service_name") or node.get("path", "").lstrip("/")}
            out = {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": server, "port": port, "users": [user_obj]}]},
                "streamSettings": stream,
            }
        elif ntype == "vmess":
            net = str(node.get("network", "ws")).lower()
            sni = node.get("sni") or server
            stream = {"network": net}
            if str(node.get("security", "tls")).lower() == "tls":
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": sni, "allowInsecure": bool(node.get("insecure", True))}
            if net == "ws":
                stream["wsSettings"] = {"path": node.get("path", "/"), "headers": {"Host": node.get("host") or sni}}
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": node.get("service_name") or node.get("path", "").lstrip("/")}
            out = {
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": server,
                        "port": port,
                        "users": [{
                            "id": node.get("uuid", ""),
                            "alterId": int(node.get("alter_id", 0)),
                            "security": node.get("cipher", "auto"),
                        }],
                    }]
                },
                "streamSettings": stream,
            }
        else:
            return None

        if node.get("via_warp") and self.store.get_warp_mode() != "disabled":
            out.setdefault("streamSettings", {}).setdefault("sockopt", {})["dialerProxy"] = "warp"

        return out

    # ── Xray Config Builder ──────────────────────────────────────────────────

    def generate_xray_config(self) -> dict[str, Any] | None:
        db = self.store.get_db()
        xray_db = db.get("xray") or {}
        active_protos = [p for p in XRAY_PROTOCOLS if self.store.normalize_instances(xray_db.get(p))]
        if not active_protos:
            return None

        listen_addr = self.sys.listen_addr()
        direct_ip_ver = self.store.get_direct_ip_version()

        def _make_direct(tag: str, ip_ver: str) -> dict[str, Any]:
            if ip_ver in ("ipv4", "ipv4_only", "prefer_ipv4"):
                return {"protocol": "freedom", "tag": tag, "settings": {"domainStrategy": "UseIPv4"}}
            if ip_ver in ("ipv6", "ipv6_only", "prefer_ipv6"):
                return {"protocol": "freedom", "tag": tag, "settings": {"domainStrategy": "UseIPv6"}}
            return {"protocol": "freedom", "tag": tag}

        outbounds: list[dict[str, Any]] = [
            _make_direct("direct", direct_ip_ver),
            {"protocol": "blackhole", "tag": "block"},
        ]
        added_tags = {"direct", "block"}

        def _add_out(obj: dict[str, Any] | None) -> None:
            if obj and obj.get("tag") not in added_tags:
                outbounds.append(obj)
                added_tags.add(obj["tag"])

        # Direct/WARP/Chain tag resolver
        def _resolve_target(outbound: str, ip_version: str) -> tuple[str, str]:
            if outbound == "direct":
                suffix_map = {
                    "ipv4_only": "direct-ipv4",
                    "ipv6_only": "direct-ipv6",
                    "prefer_ipv6": "direct-prefer-ipv6",
                    "as_is": "direct-asis",
                    "asis": "direct-asis",
                }
                tag = suffix_map.get(ip_version, "direct-prefer-ipv4")
                _add_out(_make_direct(tag, ip_version))
                return "outboundTag", tag
            if outbound == "warp":
                wmap = {
                    "ipv4_only": ("warp-ipv4", "ForceIPv4"),
                    "ipv6_only": ("warp-ipv6", "ForceIPv6"),
                    "prefer_ipv6": ("warp-prefer-ipv6", "ForceIPv6v4"),
                }
                tag, strat = wmap.get(ip_version, ("warp-prefer-ipv4", "ForceIPv4v6"))
                _add_out(self.build_xray_warp_outbound(tag, strat))
                return "outboundTag", tag
            if outbound == "block":
                return "outboundTag", "block"
            if outbound.startswith("chain:"):
                node_name = outbound.split(":", 1)[1]
                smap = {"ipv4_only": "-ipv4", "ipv6_only": "-ipv6", "prefer_ipv6": "-prefer-ipv6"}
                tag = f"chain-{node_name}{smap.get(ip_version, '-prefer-ipv4')}"
                _add_out(self.build_xray_chain_outbound(node_name, tag, ip_version))
                return "outboundTag", tag
            if outbound.startswith("balancer:"):
                gname = outbound.split(":", 1)[1]
                return "balancerTag", f"balancer-{gname}"
            return "outboundTag", "direct"

        # Ensure default warp outbound if enabled
        warp_mode = self.store.get_warp_mode()
        if warp_mode != "disabled":
            _add_out(self.build_xray_warp_outbound("warp", "ForceIPv4" if warp_mode == "wgcf" else ""))

        # Balancers
        balancers: list[dict[str, Any]] = []
        needs_observatory = False
        obs_selectors: list[str] = []
        for grp in self.store.get_balancer_groups():
            gname = grp.get("name", "")
            strategy = grp.get("strategy", "leastPing")
            selectors: list[str] = []
            for node_name in grp.get("nodes") or []:
                ntag = f"chain-{node_name}-prefer-ipv4"
                _add_out(self.build_xray_chain_outbound(node_name, ntag, "prefer_ipv4"))
                selectors.append(ntag)
                if strategy in ("leastPing", "leastLoad"):
                    needs_observatory = True
                    if ntag not in obs_selectors:
                        obs_selectors.append(ntag)
            if gname and selectors:
                balancers.append({
                    "tag": f"balancer-{gname}",
                    "selector": selectors,
                    "strategy": {"type": strategy},
                })

        # Global routing rules
        routing_rules: list[dict[str, Any]] = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]

        # WARP loop protection rules
        if any(t.startswith("warp") for t in added_tags) or warp_mode != "disabled":
            if warp_mode == "wgcf":
                routing_rules.extend([
                    {"type": "field", "domain": ["engage.cloudflareclient.com"], "outboundTag": "direct"},
                    {
                        "type": "field",
                        "ip": [
                            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                            "169.254.0.0/16", "224.0.0.0/4", "fc00::/7", "fe80::/10",
                        ],
                        "outboundTag": "direct",
                    },
                ])
            elif warp_mode == "official":
                routing_rules.extend([
                    {"type": "field", "network": "udp", "outboundTag": "direct"},
                    {"type": "field", "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"], "outboundTag": "direct"},
                ])

        # Multi-IP routing outbounds
        ip_routing = self.store.get_ip_routing()
        ip_rules_cfg = ip_routing.get("rules") or []
        if ip_routing.get("enabled") and ip_rules_cfg:
            for r in ip_rules_cfg:
                out_ip = r.get("outbound_ip", "")
                if out_ip:
                    tag = "direct-ip-" + re.sub(r"[.:]", "-", out_ip)
                    _add_out({"tag": tag, "protocol": "freedom", "sendThrough": out_ip, "settings": {}})

        # User-level routing rules (higher priority than global rules)
        for u in self.store.list_users():
            if u["core"] != "xray":
                continue
            urouting = u.get("routing") or "default"
            if urouting == "default":
                continue
            tkey, tval = _resolve_target(urouting, "prefer_ipv4")
            routing_rules.append({
                "type": "field",
                "user": [f"{u['name']}@{u['protocol']}"],
                tkey: tval,
            })

        # Global rules (specific rules first, catch-all last)
        all_v6, all_v4, all_other = [], [], []
        for rule in self.store.get_routing_rules():
            rtype = rule.get("type", "")
            outbound = rule.get("outbound", "direct")
            domains = (rule.get("domains") or "").strip()
            ip_ver = rule.get("ip_version") or "prefer_ipv4"
            tkey, tval = _resolve_target(outbound, ip_ver)
            ip_cidr = "0.0.0.0/0" if ip_ver == "ipv4_only" else ("::/0" if ip_ver == "ipv6_only" else "")

            if rtype == "all":
                entry: dict[str, Any] = {"type": "field", "network": "tcp,udp", tkey: tval}
                if ip_cidr:
                    entry["ip"] = [ip_cidr]
                if ip_ver == "ipv6_only":
                    all_v6.append(entry)
                elif ip_ver == "ipv4_only":
                    all_v4.append(entry)
                else:
                    all_other.append(entry)
            elif domains:
                if domains.startswith("geosite:"):
                    entry = {"type": "field", "domain": [domains], tkey: tval}
                    if ip_cidr:
                        entry["ip"] = [ip_cidr]
                    routing_rules.append(entry)
                    preset_geoip = (ROUTING_PRESETS.get(rtype) or {}).get("geoip", "")
                    if preset_geoip and not ip_cidr:
                        routing_rules.append({"type": "field", "ip": [preset_geoip], tkey: tval})
                elif all(tok.strip().startswith("geoip:") for tok in domains.split(",") if tok.strip()):
                    if not ip_cidr:
                        ips = [tok.strip() for tok in domains.split(",") if tok.strip()]
                        if ips:
                            routing_rules.append({"type": "field", "ip": ips, tkey: tval})
                else:
                    dom_items, ip_items = [], []
                    for tok in re.split(r"[\s,]+", domains):
                        tok = tok.strip()
                        if not tok:
                            continue
                        if _is_ip_or_cidr(tok):
                            if ip_ver == "ipv4_only" and ":" in tok:
                                continue
                            if ip_ver == "ipv6_only" and "." in tok:
                                continue
                            ip_items.append(tok)
                        else:
                            dom_items.append(tok if ":" in tok else f"domain:{tok}")
                    if dom_items:
                        entry = {"type": "field", "domain": dom_items, tkey: tval}
                        if ip_cidr:
                            entry["ip"] = [ip_cidr]
                        routing_rules.append(entry)
                    if ip_items:
                        routing_rules.append({"type": "field", "ip": ip_items, tkey: tval})

        routing_rules.extend(all_v6 + all_v4 + all_other)
        _add_out({"protocol": "blackhole", "tag": "api"})

        # Build Inbounds
        inbounds: list[dict[str, Any]] = [{
            "listen": "127.0.0.1",
            "port": XRAY_API_PORT,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
            "tag": "api",
        }]
        has_master = self._has_master_protocol(db)
        fallbacks = self._build_fallbacks(db)

        for proto in active_protos:
            for inst in self.store.normalize_instances(xray_db.get(proto)):
                ib = self._build_xray_inbound(proto, inst, listen_addr, has_master, fallbacks)
                if ib:
                    inbounds.append(ib)

        # Multi-IP inbound rules if enabled
        if ip_routing.get("enabled") and ip_rules_cfg:
            ip_match_rules = []
            for r in ip_rules_cfg:
                in_ip = r.get("inbound_ip", "")
                out_ip = r.get("outbound_ip", "")
                if not in_ip or not out_ip:
                    continue
                prefix = "ip-in-" + re.sub(r"[.:]", "-", in_ip) + "-"
                out_tag = "direct-ip-" + re.sub(r"[.:]", "-", out_ip)
                matched = [ib["tag"] for ib in inbounds if ib.get("tag", "").startswith(prefix)]
                if matched:
                    ip_match_rules.append({"type": "field", "inboundTag": matched, "outboundTag": out_tag})
            if ip_match_rules:
                routing_rules = [routing_rules[0]] + ip_match_rules + routing_rules[1:]

        config: dict[str, Any] = {
            "log": {"loglevel": "warning", "access": "/var/log/xray/access.log", "error": "/var/log/xray/error.log"},
            "api": {"tag": "api", "services": ["StatsService"]},
            "stats": {},
            "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}},
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": routing_rules},
        }
        if balancers:
            config["routing"]["balancers"] = balancers
        if needs_observatory and obs_selectors:
            config["burstObservatory"] = {
                "subjectSelector": obs_selectors,
                "pingConfig": {
                    "destination": "https://www.gstatic.com/generate_204",
                    "interval": "10s",
                    "sampling": 2,
                    "timeout": "5s",
                },
            }

        self.store._write_json(self.store.cfg_dir / "config.json", config, mode=0o600)
        return config

    def _build_xray_inbound(
        self,
        proto: str,
        inst: dict[str, Any],
        listen_addr: str,
        has_master: bool,
        fallbacks: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        port = int(inst.get("port", 0))
        if not port:
            return None
        tag = f"{proto}-{port}"
        sni = inst.get("sni", "www.microsoft.com")
        cert_file, key_file = self._cert_paths_for_sni(sni)

        if proto == "vless":
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "vless",
                "settings": {
                    "clients": self._build_xray_clients(proto, inst, flow="xtls-rprx-vision"),
                    "decryption": "none",
                    "fallbacks": fallbacks,
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": f"{sni}:443",
                        "xver": 0,
                        "serverNames": [sni],
                        "privateKey": inst.get("private_key", ""),
                        "shortIds": [inst.get("short_id", "")],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                "tag": tag,
            }

        if proto == "vless-xhttp":
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "vless",
                "settings": {"clients": self._build_xray_clients(proto, inst), "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "xhttpSettings": {"path": inst.get("path", "/"), "mode": "auto", "host": sni},
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": f"{sni}:443",
                        "xver": 0,
                        "serverNames": [sni],
                        "privateKey": inst.get("private_key", ""),
                        "shortIds": [inst.get("short_id", "")],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                "tag": tag,
            }

        if proto == "vless-xhttp-cdn":
            internal_port = int(inst.get("internal_port") or port)
            domain = inst.get("domain", "")
            return {
                "port": internal_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {"clients": self._build_xray_clients(proto, inst), "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "xhttpSettings": {"path": inst.get("path", "/"), "mode": "auto", "host": domain},
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                "tag": tag,
            }

        if proto == "vless-vision":
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "vless",
                "settings": {
                    "clients": self._build_xray_clients(proto, inst, flow="xtls-rprx-vision"),
                    "decryption": "none",
                    "fallbacks": fallbacks,
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "rejectUnknownSni": False,
                        "minVersion": "1.2",
                        "alpn": ["h2", "http/1.1"],
                        "certificates": [{"certificateFile": cert_file, "keyFile": key_file}],
                    },
                },
                "tag": tag,
            }

        if proto == "vless-ws":
            path = inst.get("path", "/vless")
            if has_master:
                return {
                    "port": port,
                    "listen": "127.0.0.1",
                    "protocol": "vless",
                    "settings": {"clients": self._build_xray_clients(proto, inst), "decryption": "none"},
                    "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": path, "headers": {"Host": sni}}},
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                    "tag": tag,
                }
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "vless",
                "settings": {
                    "clients": self._build_xray_clients(proto, inst),
                    "decryption": "none",
                    "fallbacks": [{"dest": "127.0.0.1:80", "xver": 0}],
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {"alpn": ["http/1.1"], "certificates": [{"certificateFile": cert_file, "keyFile": key_file}]},
                    "wsSettings": {"path": path},
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                "tag": tag,
            }

        if proto == "vless-ws-notls":
            path = inst.get("path", "/vless")
            host = inst.get("host", "")
            ws_settings: dict[str, Any] = {"path": path}
            if host:
                ws_settings["headers"] = {"Host": host}
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "vless",
                "settings": {"clients": self._build_xray_clients(proto, inst), "decryption": "none"},
                "streamSettings": {"network": "ws", "security": "none", "wsSettings": ws_settings},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                "tag": tag,
            }

        if proto == "vmess-ws":
            path = inst.get("path", "/vmess")
            if has_master:
                return {
                    "port": port,
                    "listen": "127.0.0.1",
                    "protocol": "vmess",
                    "settings": {"clients": self._build_xray_clients(proto, inst)},
                    "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": path, "headers": {"Host": sni}}},
                    "tag": tag,
                }
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "vmess",
                "settings": {"clients": self._build_xray_clients(proto, inst)},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {"alpn": ["http/1.1"], "certificates": [{"certificateFile": cert_file, "keyFile": key_file}]},
                    "wsSettings": {"path": path, "headers": {"Host": sni}},
                },
                "tag": tag,
            }

        if proto == "trojan":
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "trojan",
                "settings": {"clients": self._build_xray_clients(proto, inst), "fallbacks": fallbacks},
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {"certificates": [{"certificateFile": cert_file, "keyFile": key_file}]},
                },
                "tag": tag,
            }

        if proto == "trojan-ws":
            path = inst.get("path", "/trojan")
            if has_master:
                return {
                    "port": port,
                    "listen": "127.0.0.1",
                    "protocol": "trojan",
                    "settings": {"clients": self._build_xray_clients(proto, inst)},
                    "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": path, "headers": {"Host": sni}}},
                    "tag": tag,
                }
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "trojan",
                "settings": {"clients": self._build_xray_clients(proto, inst)},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {"alpn": ["http/1.1"], "certificates": [{"certificateFile": cert_file, "keyFile": key_file}]},
                    "wsSettings": {"path": path, "headers": {"Host": sni}},
                },
                "tag": tag,
            }

        if proto == "socks":
            auth_mode = inst.get("auth_mode", "password")
            socks_listen = inst.get("listen_addr") or listen_addr
            settings: dict[str, Any] = {"auth": auth_mode, "udp": True}
            if auth_mode != "noauth":
                settings["accounts"] = [{"user": inst.get("username", ""), "pass": inst.get("password", "")}]
            ib: dict[str, Any] = {
                "port": port,
                "listen": socks_listen,
                "protocol": "socks",
                "settings": settings,
                "tag": tag,
            }
            if str(inst.get("tls", "false")).lower() == "true":
                ib["streamSettings"] = {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {"certificates": [{"certificateFile": cert_file, "keyFile": key_file}]},
                }
            return ib

        if proto == "http":
            auth_mode = inst.get("auth_mode", "password")
            http_listen = inst.get("listen_addr") or listen_addr
            settings = {}
            if auth_mode != "noauth":
                settings["accounts"] = [{"user": inst.get("username", ""), "pass": inst.get("password", "")}]
            return {
                "port": port,
                "listen": http_listen,
                "protocol": "http",
                "settings": settings,
                "tag": tag,
            }

        if proto in ("ss2022", "ss-legacy"):
            return {
                "port": port,
                "listen": listen_addr,
                "protocol": "shadowsocks",
                "settings": {
                    "method": inst.get("method", "2022-blake3-aes-128-gcm" if proto == "ss2022" else "aes-256-gcm"),
                    "password": inst.get("password", ""),
                    "network": "tcp,udp",
                },
                "tag": tag,
            }

        return None

    # ── Sing-box Config Builder (Hy2 / TUIC) ─────────────────────────────────

    def build_singbox_chain_outbound(
        self, node_name: str, tag: str, ip_version: str = "prefer_ipv4"
    ) -> dict[str, Any] | None:
        node = next((n for n in self.store.get_chain_nodes() if n.get("name") == node_name), None)
        if not node:
            return None
        ntype = str(node.get("type", "socks")).lower()
        server = str(node.get("server", ""))
        port = int(node.get("port", 0))
        if not server or not port:
            return None
        out: dict[str, Any]
        if ntype == "socks":
            out = {"type": "socks", "tag": tag, "server": server, "server_port": port, "version": "5"}
            if node.get("username"):
                out["username"] = node["username"]
                out["password"] = node.get("password", "")
        elif ntype == "http":
            out = {"type": "http", "tag": tag, "server": server, "server_port": port}
            if node.get("username"):
                out["username"] = node["username"]
                out["password"] = node.get("password", "")
        elif ntype == "shadowsocks":
            out = {
                "type": "shadowsocks",
                "tag": tag,
                "server": server,
                "server_port": port,
                "method": node.get("method", "aes-256-gcm"),
                "password": node.get("password", ""),
            }
        elif ntype == "trojan":
            sni = node.get("sni") or server
            out = {
                "type": "trojan",
                "tag": tag,
                "server": server,
                "server_port": port,
                "password": node.get("password", ""),
                "tls": {"enabled": True, "server_name": sni, "insecure": bool(node.get("insecure", True))},
            }
            if str(node.get("network", "tcp")).lower() == "ws":
                out["transport"] = {"type": "ws", "path": node.get("path", "/"), "headers": {"Host": node.get("host") or sni}}
        elif ntype == "vless":
            sni = node.get("sni") or server
            out = {"type": "vless", "tag": tag, "server": server, "server_port": port, "uuid": node.get("uuid", "")}
            if node.get("flow"):
                out["flow"] = node["flow"]
            sec = str(node.get("security", "reality")).lower()
            if sec == "reality":
                out["tls"] = {
                    "enabled": True,
                    "server_name": sni,
                    "utls": {"enabled": True, "fingerprint": node.get("fp") or "chrome"},
                    "reality": {"enabled": True, "public_key": node.get("public_key", ""), "short_id": node.get("short_id", "")},
                }
            elif sec == "tls":
                out["tls"] = {"enabled": True, "server_name": sni, "insecure": bool(node.get("insecure", True))}
            if str(node.get("network", "tcp")).lower() == "ws":
                out["transport"] = {"type": "ws", "path": node.get("path", "/"), "headers": {"Host": node.get("host") or sni}}
        elif ntype == "vmess":
            sni = node.get("sni") or server
            out = {
                "type": "vmess",
                "tag": tag,
                "server": server,
                "server_port": port,
                "uuid": node.get("uuid", ""),
                "security": node.get("cipher", "auto"),
                "alter_id": int(node.get("alter_id", 0)),
            }
            if str(node.get("security", "tls")).lower() == "tls":
                out["tls"] = {"enabled": True, "server_name": sni, "insecure": bool(node.get("insecure", True))}
            if str(node.get("network", "ws")).lower() == "ws":
                out["transport"] = {"type": "ws", "path": node.get("path", "/"), "headers": {"Host": node.get("host") or sni}}
        elif ntype == "hysteria2":
            out = {
                "type": "hysteria2",
                "tag": tag,
                "server": server,
                "server_port": port,
                "password": node.get("password", ""),
                "tls": {"enabled": True, "server_name": node.get("sni") or server, "insecure": bool(node.get("insecure", True))},
            }
            if node.get("obfs"):
                out["obfs"] = {"type": node["obfs"], "password": node.get("obfs_password", "")}
        elif ntype == "tuic":
            alpn_raw = str(node.get("alpn") or "h3")
            out = {
                "type": "tuic",
                "tag": tag,
                "server": server,
                "server_port": port,
                "uuid": node.get("uuid", ""),
                "password": node.get("password", ""),
                "congestion_control": node.get("congestion_control", "bbr"),
                "udp_relay_mode": node.get("udp_relay_mode", "native"),
                "tls": {
                    "enabled": True,
                    "server_name": node.get("sni") or server,
                    "alpn": [a.strip() for a in alpn_raw.split(",") if a.strip()],
                    "insecure": bool(node.get("insecure", True)),
                },
            }
        else:
            return None
        if ip_version in ("ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6"):
            out["domain_strategy"] = ip_version
        if node.get("via_warp") and self.store.get_warp_mode() != "disabled":
            out["detour"] = "warp"
        return out

    def generate_singbox_config(self) -> dict[str, Any] | None:
        db = self.store.get_db()
        sb_db = db.get("singbox") or {}
        active_protos = [p for p in SINGBOX_PROTOCOLS if self.store.normalize_instances(sb_db.get(p))]
        if not active_protos:
            return None

        listen_addr = self.sys.listen_addr()
        direct_ip = self.store.get_direct_ip_version()

        def _sb_direct(tag: str, ip_ver: str) -> dict[str, Any]:
            d: dict[str, Any] = {"type": "direct", "tag": tag}
            if ip_ver in ("ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6"):
                d["domain_strategy"] = ip_ver
            return d

        outbounds: list[dict[str, Any]] = [_sb_direct("direct", direct_ip), {"type": "block", "tag": "block"}]
        added_tags = {"direct", "block"}
        endpoints: list[dict[str, Any]] = []

        def _add_out(obj: dict[str, Any] | None) -> None:
            if obj and obj.get("tag") not in added_tags:
                outbounds.append(obj)
                added_tags.add(obj["tag"])

        warp_mode = self.store.get_warp_mode()
        warp_ready = False
        if warp_mode == "official":
            _add_out({"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": WARP_OFFICIAL_PORT, "version": "5"})
            warp_ready = True
        elif warp_mode == "wgcf":
            wcfg = self.store.get_warp_config()
            if wcfg.get("private_key"):
                ep_host, ep_port = _parse_endpoint(wcfg.get("endpoint", "162.159.192.1:2408"))
                addrs = [a for a in (wcfg.get("address_v4"), wcfg.get("address_v6")) if a]
                endpoints.append({
                    "type": "wireguard",
                    "tag": "warp",
                    "system": False,
                    "name": "wg-warp",
                    "mtu": int(wcfg.get("mtu", 1280)),
                    "address": addrs,
                    "private_key": wcfg["private_key"],
                    "peers": [{
                        "address": ep_host,
                        "port": ep_port,
                        "public_key": wcfg.get("public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                    }],
                })
                warp_ready = True

        # Balancers
        for grp in self.store.get_balancer_groups():
            gname = grp.get("name", "")
            strategy = grp.get("strategy", "leastPing")
            members = []
            for nname in grp.get("nodes") or []:
                ntag = f"chain-{nname}-prefer-ipv4"
                _add_out(self.build_singbox_chain_outbound(nname, ntag, "prefer_ipv4"))
                members.append(ntag)
            if gname and members:
                if strategy == "leastPing":
                    _add_out({
                        "type": "urltest",
                        "tag": f"balancer-{gname}",
                        "outbounds": members,
                        "url": "https://www.gstatic.com/generate_204",
                        "interval": "10s",
                        "tolerance": 50,
                    })
                else:
                    _add_out({"type": "selector", "tag": f"balancer-{gname}", "outbounds": members, "default": members[0]})

        # Routing rules
        route_rules: list[dict[str, Any]] = []
        if warp_ready:
            if warp_mode == "wgcf":
                route_rules.extend([
                    {"domain": ["engage.cloudflareclient.com"], "outbound": "direct"},
                    {"ip_cidr": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10"], "outbound": "direct"},
                ])
            elif warp_mode == "official":
                route_rules.extend([
                    {"network": "udp", "outbound": "direct"},
                    {"ip_cidr": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"], "outbound": "direct"},
                ])

        # User-level routing (auth_user)
        for u in self.store.list_users():
            if u["core"] != "singbox":
                continue
            urouting = u.get("routing") or "default"
            if urouting == "default":
                continue
            if urouting == "warp" and warp_ready:
                route_rules.append({"auth_user": [u["name"]], "outbound": "warp"})
            elif urouting == "direct":
                route_rules.append({"auth_user": [u["name"]], "outbound": "direct"})
            elif urouting.startswith("chain:"):
                nname = urouting.split(":", 1)[1]
                ntag = f"chain-{nname}-prefer-ipv4"
                if self.build_singbox_chain_outbound(nname, ntag, "prefer_ipv4"):
                    _add_out(self.build_singbox_chain_outbound(nname, ntag, "prefer_ipv4"))
                    route_rules.append({"auth_user": [u["name"]], "outbound": ntag})

        # Multi-IP outbounds
        ip_routing = self.store.get_ip_routing()
        ip_rules_cfg = ip_routing.get("rules") or []
        if ip_routing.get("enabled") and ip_rules_cfg:
            for r in ip_rules_cfg:
                out_ip = r.get("outbound_ip", "")
                if out_ip:
                    tag = "direct-ip-" + re.sub(r"[.:]", "-", out_ip)
                    bind_key = "inet6_bind_address" if ":" in out_ip else "inet4_bind_address"
                    _add_out({"type": "direct", "tag": tag, bind_key: out_ip})

        # Global rules (presets + custom domains/IPs + all)
        for rule in self.store.get_routing_rules():
            rtype = rule.get("type", "")
            outbound = rule.get("outbound", "direct")
            domains = (rule.get("domains") or "").strip()
            ip_ver = rule.get("ip_version") or "prefer_ipv4"
            if outbound == "direct":
                tag = "direct" if ip_ver == "as_is" else f"direct-{ip_ver.replace('_only', '')}"
                _add_out(_sb_direct(tag, ip_ver))
            elif outbound == "warp":
                if not warp_ready:
                    continue
                tag = "warp"
            elif outbound == "block":
                tag = "block"
            elif outbound.startswith("chain:"):
                nname = outbound.split(":", 1)[1]
                tag = f"chain-{nname}-prefer-ipv4"
                _add_out(self.build_singbox_chain_outbound(nname, tag, ip_ver))
            elif outbound.startswith("balancer:"):
                tag = f"balancer-{outbound.split(':', 1)[1]}"
            else:
                tag = "direct"

            if rtype == "all":
                entry: dict[str, Any] = {"outbound": tag}
                if ip_ver == "ipv4_only":
                    entry["ip_cidr"] = ["0.0.0.0/0"]
                elif ip_ver == "ipv6_only":
                    entry["ip_cidr"] = ["::/0"]
                route_rules.append(entry)
            elif rtype in ROUTING_PRESETS:
                preset = ROUTING_PRESETS[rtype]
                sb_doms = list(preset.get("sb_domains") or [])
                sb_ips = list(preset.get("sb_ips") or [])
                if sb_doms:
                    route_rules.append({"domain_suffix": sb_doms, "outbound": tag})
                if sb_ips:
                    route_rules.append({"ip_cidr": sb_ips, "outbound": tag})
            elif domains:
                dom_suf, dom_exact, ips = [], [], []
                for tok in re.split(r"[\s,]+", domains):
                    tok = tok.strip()
                    if not tok:
                        continue
                    if tok.startswith("geosite:"):
                        pkey = tok.split(":", 1)[1]
                        if pkey in ROUTING_PRESETS:
                            dom_suf.extend(ROUTING_PRESETS[pkey].get("sb_domains") or [])
                        continue
                    if tok.startswith("geoip:"):
                        continue
                    if _is_ip_or_cidr(tok):
                        ips.append(tok)
                    elif tok.startswith("full:"):
                        dom_exact.append(tok[5:])
                    elif tok.startswith("domain:"):
                        dom_suf.append(tok[7:])
                    else:
                        dom_suf.append(tok)
                if dom_suf:
                    route_rules.append({"domain_suffix": dom_suf, "outbound": tag})
                if dom_exact:
                    route_rules.append({"domain": dom_exact, "outbound": tag})
                if ips:
                    route_rules.append({"ip_cidr": ips, "outbound": tag})

        def _sb_vless_users(inst_obj: dict[str, Any], flow: str = "") -> list[dict[str, Any]]:
            arr: list[dict[str, Any]] = []
            if inst_obj.get("uuid"):
                u0: dict[str, Any] = {"name": "default", "uuid": inst_obj["uuid"]}
                if flow:
                    u0["flow"] = flow
                arr.append(u0)
            for u in inst_obj.get("users") or []:
                if u.get("enabled", True) and u.get("uuid"):
                    ux: dict[str, Any] = {"name": u["name"], "uuid": u["uuid"]}
                    if flow:
                        ux["flow"] = flow
                    arr.append(ux)
            return arr

        # Inbounds (Sing-box primary core: VLESS Reality / Vision / WS / SS2022 / SS / SOCKS5 / HTTP)
        inbounds: list[dict[str, Any]] = []
        for proto in active_protos:
            for inst in self.store.normalize_instances(sb_db.get(proto)):
                port = int(inst.get("port", 0))
                if not port:
                    continue
                sni = inst.get("sni", "www.microsoft.com")

                if proto == "vless":
                    inbounds.append({
                        "type": "vless",
                        "tag": f"vless-in-{port}",
                        "listen": listen_addr,
                        "listen_port": port,
                        "users": _sb_vless_users(inst, flow="xtls-rprx-vision"),
                        "tls": {
                            "enabled": True,
                            "server_name": sni,
                            "reality": {
                                "enabled": True,
                                "handshake": {"server": sni, "server_port": 443},
                                "private_key": inst.get("private_key", ""),
                                "short_id": [inst.get("short_id", "")],
                            },
                        },
                    })
                elif proto == "vless-vision":
                    cert_path, key_path = self._cert_paths_for_sni(sni)
                    inbounds.append({
                        "type": "vless",
                        "tag": f"vless-vision-in-{port}",
                        "listen": listen_addr,
                        "listen_port": port,
                        "users": _sb_vless_users(inst, flow="xtls-rprx-vision"),
                        "tls": {
                            "enabled": True,
                            "server_name": sni,
                            "alpn": ["h2", "http/1.1"],
                            "certificate_path": cert_path,
                            "key_path": key_path,
                        },
                    })
                elif proto == "vless-ws":
                    path = inst.get("path", "/vless")
                    cert_path, key_path = self._cert_paths_for_sni(sni)
                    inbounds.append({
                        "type": "vless",
                        "tag": f"vless-ws-in-{port}",
                        "listen": listen_addr,
                        "listen_port": port,
                        "users": _sb_vless_users(inst),
                        "tls": {
                            "enabled": True,
                            "server_name": sni,
                            "alpn": ["http/1.1"],
                            "certificate_path": cert_path,
                            "key_path": key_path,
                        },
                        "transport": {
                            "type": "ws",
                            "path": path,
                            "headers": {"Host": sni},
                        },
                    })
                elif proto == "vless-ws-notls":
                    path = inst.get("path", "/vless")
                    host = inst.get("host", "")
                    tr: dict[str, Any] = {"type": "ws", "path": path}
                    if host:
                        tr["headers"] = {"Host": host}
                    inbounds.append({
                        "type": "vless",
                        "tag": f"vless-ws-notls-in-{port}",
                        "listen": listen_addr,
                        "listen_port": port,
                        "users": _sb_vless_users(inst),
                        "transport": tr,
                    })
                elif proto in ("ss2022", "ss-legacy"):
                    inbounds.append({
                        "type": "shadowsocks",
                        "tag": f"{proto}-in-{port}",
                        "listen": listen_addr,
                        "listen_port": port,
                        "method": inst.get("method", "2022-blake3-aes-128-gcm" if proto == "ss2022" else "aes-256-gcm"),
                        "password": inst.get("password", ""),
                    })
                elif proto == "socks":
                    sb_listen = inst.get("listen_addr") or listen_addr
                    ib_socks: dict[str, Any] = {
                        "type": "socks",
                        "tag": f"socks-in-{port}",
                        "listen": sb_listen,
                        "listen_port": port,
                    }
                    if inst.get("auth_mode", "password") != "noauth" and inst.get("username"):
                        ib_socks["users"] = [{"username": inst.get("username", ""), "password": inst.get("password", "")}]
                    inbounds.append(ib_socks)
                elif proto == "http":
                    sb_listen = inst.get("listen_addr") or listen_addr
                    ib_http: dict[str, Any] = {
                        "type": "http",
                        "tag": f"http-in-{port}",
                        "listen": sb_listen,
                        "listen_port": port,
                    }
                    if inst.get("auth_mode", "password") != "noauth" and inst.get("username"):
                        ib_http["users"] = [{"username": inst.get("username", ""), "password": inst.get("password", "")}]
                    inbounds.append(ib_http)

        if not inbounds:
            return None

        config: dict[str, Any] = {
            "log": {"level": "warn", "timestamp": True},
            "experimental": {
                "clash_api": {
                    "external_controller": f"127.0.0.1:{SINGBOX_CLASH_API_PORT}",
                }
            },
            "inbounds": inbounds,
            "outbounds": outbounds,
        }
        if endpoints:
            config["endpoints"] = endpoints
        if route_rules:
            config["route"] = {"rules": route_rules, "final": "direct"}

        self.store._write_json(self.store.cfg_dir / "singbox.json", config, mode=0o600)
        return config

    # ── Standalone Protocol Configs ──────────────────────────────────────────

    def generate_standalone_config(self, protocol: str, inst: dict[str, Any]) -> None:
        cfg_dir = self.store.cfg_dir
        port = int(inst["port"])
        listen_addr = self.sys.listen_addr()
        ipv6_flag = "true" if listen_addr == "::" else "false"

        if protocol == "snell":
            psk = validate_safe_token(str(inst["psk"]), label="Snell PSK")
            content = (
                "[snell-server]\n"
                f"listen = 0.0.0.0:{port}\n"
                f"psk = {psk}\n"
                f"ipv6 = {ipv6_flag}\n"
                "obfs = off\n"
            )
            self.store._write_text(cfg_dir / "snell.conf", content, mode=0o600)

        elif protocol == "snell-v5":
            psk = validate_safe_token(str(inst["psk"]), label="Snell PSK")
            ver = int(inst.get("version", 5))
            content = (
                "[snell-server]\n"
                f"listen = {fmt_hostport(listen_addr, port)}\n"
                f"psk = {psk}\n"
                f"version = {ver}\n"
                f"ipv6 = {ipv6_flag}\n"
                "obfs = off\n"
            )
            self.store._write_text(cfg_dir / "snell-v5.conf", content, mode=0o600)

        elif protocol in ("snell-shadowtls", "snell-v5-shadowtls"):
            bport = int(inst["snell_backend_port"])
            psk = validate_safe_token(str(inst["psk"]), label="Snell PSK")
            fname = "snell-v5-shadowtls.conf" if protocol == "snell-v5-shadowtls" else "snell-shadowtls.conf"
            extra = f"ipv6 = {ipv6_flag}\n" if protocol == "snell-v5-shadowtls" else ""
            content = (
                "[snell-server]\n"
                f"listen = 127.0.0.1:{bport}\n"
                f"psk = {psk}\n"
                f"{extra}"
                "obfs = off\n"
            )
            self.store._write_text(cfg_dir / fname, content, mode=0o600)

        elif protocol == "ss2022-shadowtls":
            bport = int(inst["ss_backend_port"])
            backend_cfg = {
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "port": bport,
                    "listen": "127.0.0.1",
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": inst.get("method", "2022-blake3-aes-256-gcm"),
                        "password": inst["password"],
                        "network": "tcp,udp",
                    },
                }],
                "outbounds": [{"protocol": "freedom"}],
            }
            self.store._write_json(cfg_dir / "ss2022-shadowtls-backend.json", backend_cfg, mode=0o600)

        elif protocol == "naive":
            domain = validate_hostname(str(inst["domain"]), label="域名")
            username = validate_safe_token(str(inst["username"]), label="用户名")
            password = validate_safe_token(str(inst["password"]), label="密码")
            caddyfile = (
                "{\n"
                "    order forward_proxy before file_server\n"
                "    admin off\n"
                "}\n\n"
                f":{port}, {domain}:{port} {{\n"
                "    tls {\n"
                "        protocols tls1.2 tls1.3\n"
                "    }\n"
                "    forward_proxy {\n"
                f"        basic_auth {username} {password}\n"
                "        hide_ip\n"
                "        hide_via\n"
                "        probe_resistance\n"
                "    }\n"
                "    file_server {\n"
                "        root /var/www/html\n"
                "    }\n"
                "}\n"
            )
            self.store._write_text(cfg_dir / "Caddyfile", caddyfile, mode=0o600)
            if self.sys.is_linux_root():
                Path("/var/www/html").mkdir(parents=True, exist_ok=True)
                idx = Path("/var/www/html/index.html")
                if not idx.exists():
                    idx.write_text("<html><body><h1>Welcome</h1></body></html>\n", encoding="utf-8")

    # ── Service Unit Writers (systemd & OpenRC) ──────────────────────────────

    def _write_unit(
        self,
        name: str,
        desc: str,
        exec_cmd: str,
        env: str = "",
        requires: str = "",
        after: str = "",
        before: str = "",
    ) -> None:
        if not self.sys.is_linux_root():
            return
        init = self.sys.detect_init_system()
        if init == "openrc":
            parts = exec_cmd.split(" ", 1)
            cmd = parts[0]
            args = parts[1] if len(parts) > 1 else ""
            env_line = f"export {env}\n" if env else ""
            script = (
                "#!/sbin/openrc-run\n"
                f'name="{desc}"\n'
                f'command="{cmd}"\n'
                f'command_args="{args}"\n'
                'command_background="yes"\n'
                f'pidfile="/run/{name}.pid"\n'
                f"{env_line}"
                "depend() { need net; }\n"
            )
            p = Path(f"/etc/init.d/{name}")
            p.write_text(script, encoding="utf-8")
            os.chmod(str(p), 0o755)
        elif init == "systemd":
            lines = [
                "[Unit]",
                f"Description={desc}",
                f"After=network.target{' ' + after if after else ''}",
            ]
            if before:
                lines.append(f"Before={before}")
            if requires:
                lines.append(f"Requires={requires}")
            lines.extend(["", "[Service]", "Type=simple"])
            if env:
                lines.append(f"Environment={env}")
            lines.extend([
                f"ExecStart={exec_cmd}",
                "Restart=always",
                "RestartSec=3",
                "LimitNOFILE=51200",
                "",
                "[Install]",
                "WantedBy=multi-user.target",
                "",
            ])
            Path(f"/etc/systemd/system/{name}.service").write_text("\n".join(lines), encoding="utf-8")
            self.sys.run_cmd(["systemctl", "daemon-reload"], timeout=10)

    def ensure_service_unit(self, protocol: str) -> None:
        meta = PROTOCOL_CATALOG.get(protocol)
        if not meta:
            return
        cfg_dir = str(self.store.cfg_dir)
        svc = meta["service"]
        core = meta["core"]
        listen_addr = self.sys.listen_addr()

        if core == "xray":
            self._write_unit("vless-reality", "VLESS-Web Xray Service", f"/usr/local/bin/xray run -c {cfg_dir}/config.json")
            return

        if core == "singbox":
            self._write_unit("vless-singbox", "VLESS-Web Sing-box Service", f"/usr/local/bin/sing-box run -c {cfg_dir}/singbox.json")
            return

        instances = self.store.get_protocol_instances(protocol)
        if not instances:
            return
        inst = instances[0]

        if protocol == "snell":
            self._write_unit(svc, "Snell v4 Proxy", f"/usr/local/bin/snell-server -c {cfg_dir}/snell.conf")
        elif protocol == "snell-v5":
            self._write_unit(svc, "Snell v5 Proxy", f"/usr/local/bin/snell-server-v5 -c {cfg_dir}/snell-v5.conf")
        elif protocol == "anytls":
            pw = validate_safe_token(str(inst["password"]), label="AnyTLS 密码")
            cmd = f"/usr/local/bin/anytls-server -l {fmt_hostport(listen_addr, int(inst['port']))} -p {pw}"
            self._write_unit(svc, "AnyTLS Proxy", cmd)
        elif protocol == "naive":
            self._write_unit(svc, "NaiveProxy (Caddy)", f"/usr/local/bin/caddy run --config {cfg_dir}/Caddyfile")
        elif protocol in ("snell-shadowtls", "snell-v5-shadowtls", "ss2022-shadowtls"):
            backend_svc = meta["backend_service"]
            if protocol == "ss2022-shadowtls":
                bport = int(inst["ss_backend_port"])
                bcmd = f"/usr/local/bin/xray run -c {cfg_dir}/ss2022-shadowtls-backend.json"
            elif protocol == "snell-v5-shadowtls":
                bport = int(inst["snell_backend_port"])
                bcmd = f"/usr/local/bin/snell-server-v5 -c {cfg_dir}/snell-v5-shadowtls.conf"
            else:
                bport = int(inst["snell_backend_port"])
                bcmd = f"/usr/local/bin/snell-server -c {cfg_dir}/snell-shadowtls.conf"
            self._write_unit(backend_svc, f"Backend for {protocol}", bcmd, before=f"{svc}.service")
            sni = validate_hostname(str(inst.get("sni") or "www.microsoft.com"), label="SNI 域名")
            stls_pw = validate_safe_token(str(inst["stls_password"]), label="ShadowTLS 密码")
            stls_cmd = (
                f"/usr/local/bin/shadow-tls --v3 server "
                f"--listen {fmt_hostport(listen_addr, int(inst['port']))} "
                f"--server 127.0.0.1:{bport} "
                f"--tls {sni}:443 "
                f"--password {stls_pw}"
            )
            self._write_unit(
                svc,
                f"ShadowTLS ({protocol})",
                stls_cmd,
                env="MONOIO_FORCE_LEGACY_DRIVER=1",
                requires=f"{backend_svc}.service",
                after=f"{backend_svc}.service",
            )
