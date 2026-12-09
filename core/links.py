"""Share link generation, multi-format subscriptions (V2Ray/Clash/Surge), and pure-Python QR SVG."""

from __future__ import annotations

import base64
import json
import urllib.parse
from typing import Any

from .config import PROTOCOL_CATALOG
from .storage import DataStore
from .sysutils import SystemHelper, ip_suffix


# ═════════════════════════════════════════════════════════════════════════════
# Pure-Python ISO/IEC 18004 QR Code Generator (Versions 1-14, Level L, Byte)
# ═════════════════════════════════════════════════════════════════════════════

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, factor)
        poly = nxt
    return poly


def _rs_encode(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_gen_poly(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data):]


# Version -> (total_data_cw, ec_cw_per_block, [(num_blocks, data_cw_per_block), ...], align_coords)
# Error Correction Level L (ISO/IEC 18004 Table 9 & Annex E)
_QR_VERSIONS: dict[int, tuple[int, int, list[tuple[int, int]], list[int]]] = {
    1:  (19,  7,  [(1, 19)], []),
    2:  (34,  10, [(1, 34)], [6, 18]),
    3:  (55,  15, [(1, 55)], [6, 22]),
    4:  (80,  20, [(1, 80)], [6, 26]),
    5:  (108, 26, [(1, 108)], [6, 30]),
    6:  (136, 18, [(2, 68)], [6, 34]),
    7:  (156, 20, [(2, 78)], [6, 22, 38]),
    8:  (194, 24, [(2, 97)], [6, 24, 42]),
    9:  (232, 30, [(2, 116)], [6, 26, 46]),
    10: (274, 18, [(2, 68), (2, 69)], [6, 28, 50]),
    11: (324, 20, [(4, 81)], [6, 30, 54]),
    12: (370, 24, [(2, 92), (2, 93)], [6, 32, 58]),
    13: (428, 26, [(4, 107)], [6, 34, 62]),
    14: (461, 30, [(3, 115), (1, 116)], [6, 26, 46, 66]),
}

# Format info bits for EC Level L (01) and masks 0..7 (precomputed BCH(15,5) ^ 0x5412)
_FORMAT_BITS_L = [
    0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
]

# Version info bits for versions 7..14 (precomputed BCH(18,6))
_VERSION_BITS = {
    7: 0x07C94, 8: 0x085BC, 9: 0x09A99, 10: 0x0A4D3,
    11: 0x0BBF6, 12: 0x0C762, 13: 0x0D847, 14: 0x0E60D,
}


def _qr_matrix(text: str) -> list[list[bool]]:
    raw = text.encode("utf-8")
    ver = None
    for v in range(1, 15):
        total_cw = _QR_VERSIONS[v][0]
        count_bits = 8 if v <= 9 else 16
        cap_bytes = (total_cw * 8 - 4 - count_bits) // 8
        if len(raw) <= cap_bytes:
            ver = v
            break
    if ver is None:
        raw = raw[:450]
        ver = 14

    total_cw, ec_per_blk, block_spec, aligns = _QR_VERSIONS[ver]
    size = ver * 4 + 17

    # 1. Encode Byte mode bit stream
    bits: list[int] = []

    def _push(val: int, width: int) -> None:
        for i in range(width - 1, -1, -1):
            bits.append((val >> i) & 1)

    _push(0b0100, 4)
    _push(len(raw), 8 if ver <= 9 else 16)
    for b in raw:
        _push(b, 8)
    max_bits = total_cw * 8
    term = min(4, max_bits - len(bits))
    _push(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)
    data_cw = []
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        data_cw.append(byte)
    pad_bytes = [0xEC, 0x11]
    pidx = 0
    while len(data_cw) < total_cw:
        data_cw.append(pad_bytes[pidx & 1])
        pidx += 1

    # 2. Split blocks + RS EC + Interleave
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for count, dlen in block_spec:
        for _ in range(count):
            blk = data_cw[offset:offset + dlen]
            offset += dlen
            data_blocks.append(blk)
            ec_blocks.append(_rs_encode(blk, ec_per_blk))

    final_cw: list[int] = []
    max_dlen = max(len(b) for b in data_blocks)
    for i in range(max_dlen):
        for blk in data_blocks:
            if i < len(blk):
                final_cw.append(blk[i])
    for i in range(ec_per_blk):
        for blk in ec_blocks:
            final_cw.append(blk[i])

    # 3. Build function patterns
    grid: list[list[bool]] = [[False] * size for _ in range(size)]
    is_func: list[list[bool]] = [[False] * size for _ in range(size)]

    def _set(r: int, c: int, val: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            is_func[r][c] = True

    def _finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set(r, c, in_outer and (on_border or in_center))

    _finder(0, 0)
    _finder(0, size - 7)
    _finder(size - 7, 0)

    for i in range(8, size - 8):
        _set(6, i, i % 2 == 0)
        _set(i, 6, i % 2 == 0)

    for r in aligns:
        for c in aligns:
            if (r == 6 and c == 6) or (r == 6 and c == size - 7) or (r == size - 7 and c == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = max(abs(dr), abs(dc)) != 1
                    _set(r + dr, c + dc, val)

    # Reserve format info areas + dark module
    for i in range(9):
        _set(8, i, False)
        _set(i, 8, False)
    for i in range(8):
        _set(8, size - 1 - i, False)
        _set(size - 1 - i, 8, False)
    _set(size - 8, 8, True)

    # Version info for v >= 7
    if ver >= 7:
        vbits = _VERSION_BITS[ver]
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            a, b = size - 11 + (i % 3), i // 3
            _set(a, b, bit)
            _set(b, a, bit)

    # 4. Place data bits (zigzag right-to-left)
    bit_idx = 0
    total_bits = len(final_cw) * 8
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c]:
                    bit = False
                    if bit_idx < total_bits:
                        bit = bool((final_cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1)
                    grid[row][c] = bit
                    bit_idx += 1
        col -= 2
        upward = not upward

    # 5. Evaluate masks 0..7 and pick lowest penalty
    def _mask_cond(m: int, r: int, c: int) -> bool:
        if m == 0: return (r + c) % 2 == 0
        if m == 1: return r % 2 == 0
        if m == 2: return c % 3 == 0
        if m == 3: return (r + c) % 3 == 0
        if m == 4: return ((r // 2) + (c // 3)) % 2 == 0
        if m == 5: return ((r * c) % 2) + ((r * c) % 3) == 0
        if m == 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0

    def _apply_format(mat: list[list[bool]], m: int) -> None:
        fb = _FORMAT_BITS_L[m]
        for i in range(6):
            bit = bool((fb >> i) & 1)
            mat[8][i] = bit
            mat[size - 1 - i][8] = bit
        mat[8][7] = bool((fb >> 6) & 1)
        mat[8][8] = bool((fb >> 7) & 1)
        mat[7][8] = bool((fb >> 8) & 1)
        mat[size - 7][8] = bool((fb >> 6) & 1)
        mat[8][size - 8] = bool((fb >> 7) & 1)
        mat[8][size - 7] = bool((fb >> 8) & 1)
        for i in range(9, 15):
            bit = bool((fb >> i) & 1)
            mat[14 - i][8] = bit
            mat[8][size - 15 + i] = bit

    best_mat = None
    best_pen = 10**9
    for m in range(8):
        cand = [row[:] for row in grid]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_cond(m, r, c):
                    cand[r][c] = not cand[r][c]
        _apply_format(cand, m)
        # Penalty: runs + 2x2 blocks + balance
        pen = 0
        for r in range(size):
            run = 1
            for c in range(1, size):
                if cand[r][c] == cand[r][c - 1]:
                    run += 1
                    if run == 5:
                        pen += 3
                    elif run > 5:
                        pen += 1
                else:
                    run = 1
        for c in range(size):
            run = 1
            for r in range(1, size):
                if cand[r][c] == cand[r - 1][c]:
                    run += 1
                    if run == 5:
                        pen += 3
                    elif run > 5:
                        pen += 1
                else:
                    run = 1
        for r in range(size - 1):
            for c in range(size - 1):
                v0 = cand[r][c]
                if v0 == cand[r][c + 1] == cand[r + 1][c] == cand[r + 1][c + 1]:
                    pen += 3
        dark = sum(1 for r in cand for v0 in r if v0)
        pen += abs(dark * 20 // (size * size) - 10) * 10
        if pen < best_pen:
            best_pen = pen
            best_mat = cand

    return best_mat or grid


def generate_qr_svg(text: str, quiet: int = 3) -> str:
    """Return a clean standalone SVG string encoding `text` as a scannable QR code."""
    mat = _qr_matrix(text)
    n = len(mat)
    total = n + quiet * 2
    paths = []
    for r, row in enumerate(mat):
        for c, dark in enumerate(row):
            if dark:
                paths.append(f"M{c + quiet},{r + quiet}h1v1h-1z")
    d = "".join(paths)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'shape-rendering="crispEdges" width="240" height="240">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<path d="{d}" fill="#111827"/></svg>'
    )


# ═════════════════════════════════════════════════════════════════════════════
# Share Link & Multi-Format Subscription Builder
# ═════════════════════════════════════════════════════════════════════════════

def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _urlenc(text: str) -> str:
    return urllib.parse.quote(text or "", safe="")


def _yaml_str(text: Any) -> str:
    # JSON double-quoted strings are valid YAML scalars and neutralize newline/quote injection
    return json.dumps(str(text or ""), ensure_ascii=False)


class LinkBuilder:
    """Generates share links and Clash / V2Ray / Surge subscriptions."""

    def __init__(self, store: DataStore, sys_helper: SystemHelper):
        self.store = store
        self.sys = sys_helper

    def _has_valid_acme_cert_for(self, sni: str) -> bool:
        if not sni:
            return False
        cert_dom = self.store._read_text(self.store.cfg_dir / "cert_domain", "")
        crt = self.store.cfg_dir / "certs" / "server.crt"
        return bool(cert_dom and cert_dom == sni and crt.exists())

    def _server_addr(self) -> tuple[str, str, str]:
        ips = self.sys.get_public_ips()
        ipv4 = ips.get("ipv4", "")
        ipv6 = ips.get("ipv6", "")
        ipv4_is_nat = bool(ips.get("ipv4_is_nat", False))
        country = ips.get("country", "")

        # 1. Explicit node_address override in panel.json (e.g. bound domain or custom IPv6/IPv4)
        panel_cfg = self.store.get_panel_config()
        custom_addr = str(panel_cfg.get("node_address") or "").strip()
        if custom_addr:
            clean = custom_addr.strip("[]")
            uri_host = f"[{clean}]" if ":" in clean else clean
            return uri_host, clean, country

        # 2. NAT IPv4 + Public IPv6 VPS: never emit unreachable NAT IPv4; prefer bound cert_domain or public IPv6
        if ipv4_is_nat and ipv6:
            cert_dom = self.store._read_text(self.store.cfg_dir / "cert_domain", "")
            if cert_dom:
                return cert_dom, cert_dom, country
            return f"[{ipv6}]", ipv6, country

        # 3. Standard dual-stack / IPv4 / IPv6-only selection
        if ipv4:
            return ipv4, ipv4, country
        if ipv6:
            return f"[{ipv6}]", ipv6, country
        return "127.0.0.1", "127.0.0.1", country

    def build_instance_link(
        self,
        protocol: str,
        inst: dict[str, Any],
        override_credential: str = "",
        name_suffix: str = "",
    ) -> str:
        addr_uri, addr_raw, country = self._server_addr()
        suf = ip_suffix(addr_raw)
        prefix = f"{country}-" if country else ""
        tail = f"-{suf}" if suf else ""
        if name_suffix:
            tail += f"-{name_suffix}"

        port = int(inst.get("outer_port") or inst.get("port") or 0)
        uid = override_credential or inst.get("uuid", "")
        pw = override_credential or inst.get("password", "")
        sni = inst.get("sni", "www.microsoft.com")
        path = inst.get("path", "/")
        pbk = inst.get("public_key", "")
        sid = inst.get("short_id", "")

        if protocol == "vless":
            name = f"{prefix}VLESS+Reality{tail}"
            return f"vless://{uid}@{addr_uri}:{port}?encryption=none&security=reality&type=tcp&sni={sni}&fp=chrome&pbk={pbk}&sid={sid}&flow=xtls-rprx-vision#{_urlenc(name)}"

        if protocol == "vless-xhttp":
            name = f"{prefix}VLESS-XHTTP{tail}"
            return f"vless://{uid}@{addr_uri}:{port}?encryption=none&security=reality&type=xhttp&sni={sni}&fp=chrome&pbk={pbk}&sid={sid}&path={_urlenc(path)}&mode=auto#{_urlenc(name)}"

        if protocol == "vless-xhttp-cdn":
            domain = inst.get("domain", addr_raw)
            name = f"{prefix}XHTTP-CDN{tail}"
            return f"vless://{uid}@{domain}:{port}?encryption=none&security=tls&type=xhttp&sni={domain}&host={domain}&path={_urlenc(path)}&mode=auto#{_urlenc(name)}"

        if protocol == "vless-ws":
            name = f"{prefix}VLESS-WS{tail}"
            insec = "" if self._has_valid_acme_cert_for(sni) else "&allowInsecure=1"
            return f"vless://{uid}@{addr_uri}:{port}?encryption=none&security=tls&sni={sni}&type=ws&host={sni}&path={_urlenc(path)}{insec}#{_urlenc(name)}"

        if protocol == "vless-ws-notls":
            host = inst.get("host", "")
            name = f"{prefix}VLESS-WS-CF{tail}"
            q = f"encryption=none&security=none&type=ws&path={_urlenc(path)}"
            if host:
                q += f"&host={host}"
            return f"vless://{uid}@{addr_uri}:{port}?{q}#{_urlenc(name)}"

        if protocol == "vless-vision":
            name = f"{prefix}VLESS-Vision{tail}"
            insec = "" if self._has_valid_acme_cert_for(sni) else "&allowInsecure=1"
            return f"vless://{uid}@{addr_uri}:{port}?encryption=none&security=tls&sni={sni}&type=tcp&flow=xtls-rprx-vision{insec}#{_urlenc(name)}"

        if protocol == "vmess-ws":
            name = f"{prefix}VMess-WS{tail}"
            obj = {
                "v": "2", "ps": name, "add": addr_raw, "port": str(port),
                "id": uid, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
                "host": sni, "path": path, "tls": "tls", "sni": sni, "allowInsecure": "true",
            }
            return "vmess://" + _b64(json.dumps(obj, separators=(",", ":")))

        if protocol == "trojan":
            name = f"{prefix}Trojan{tail}"
            return f"trojan://{pw}@{addr_uri}:{port}?security=tls&sni={sni}&type=tcp&allowInsecure=1#{_urlenc(name)}"

        if protocol == "trojan-ws":
            name = f"{prefix}Trojan-WS{tail}"
            return f"trojan://{pw}@{addr_uri}:{port}?security=tls&sni={sni}&type=ws&host={sni}&path={_urlenc(path)}&allowInsecure=1#{_urlenc(name)}"

        if protocol == "hy2":
            name = f"{prefix}Hysteria2{tail}"
            return f"hysteria2://{pw}@{addr_uri}:{port}?sni={sni}&insecure=1#{_urlenc(name)}"

        if protocol == "tuic":
            name = f"{prefix}TUIC{tail}"
            return f"tuic://{uid}:{pw}@{addr_uri}:{port}?congestion_control=bbr&alpn=h3&sni={sni}&udp_relay_mode=native&allow_insecure=1#{_urlenc(name)}"

        if protocol in ("ss2022", "ss-legacy"):
            method = inst.get("method", "2022-blake3-aes-128-gcm")
            name = f"{prefix}{'SS2022' if protocol == 'ss2022' else 'SS'}{tail}"
            return f"ss://{_b64(f'{method}:{pw}')}@{addr_uri}:{port}#{_urlenc(name)}"

        if protocol == "ss2022-shadowtls":
            method = inst.get("method", "2022-blake3-aes-256-gcm")
            stls_pw = inst.get("stls_password", "")
            name = f"{prefix}SS2022-ShadowTLS{tail}"
            return f"ss://{_b64(f'{method}:{pw}')}@{addr_uri}:{port}?plugin=shadow-tls;host={sni};password={stls_pw}#{_urlenc(name)}"

        if protocol in ("snell", "snell-v5", "snell-shadowtls", "snell-v5-shadowtls"):
            ver = inst.get("version", 5 if "v5" in protocol else 4)
            psk = inst.get("psk", "")
            name = f"{prefix}Snell-v{ver}{tail}"
            return f"snell://{psk}@{addr_uri}:{port}?version={ver}#{_urlenc(name)}"

        if protocol == "anytls":
            name = f"{prefix}AnyTLS{tail}"
            return f"anytls://{pw}@{addr_uri}:{port}?sni={sni}&allowInsecure=1#{_urlenc(name)}"

        if protocol == "naive":
            domain = inst.get("domain", addr_raw)
            uname = inst.get("username", "")
            name = f"{prefix}Naive{tail}"
            return f"http2://{_urlenc(uname)}:{_urlenc(pw)}@{domain}:{port}#{_urlenc(name)}"

        if protocol == "socks":
            uname = inst.get("username", "")
            name = f"{prefix}SOCKS5{tail}"
            if inst.get("auth_mode") == "noauth" or not uname:
                return f"socks5://{addr_uri}:{port}#{_urlenc(name)}"
            tls_q = "?tls=true&sni=" + sni if str(inst.get("tls", "false")).lower() == "true" else ""
            return f"socks5://{_urlenc(uname)}:{_urlenc(pw)}@{addr_uri}:{port}{tls_q}#{_urlenc(name)}"

        if protocol == "http":
            uname = inst.get("username", "")
            name = f"{prefix}HTTP{tail}"
            if inst.get("auth_mode") == "noauth" or not uname:
                return f"http://{addr_uri}:{port}#{_urlenc(name)}"
            return f"http://{_urlenc(uname)}:{_urlenc(pw)}@{addr_uri}:{port}#{_urlenc(name)}"

        return ""

    def generate_v2ray_sub(self, username: str | None = None, protocol_filter: str | None = None) -> str:
        links: list[str] = []
        for item in self.store.list_protocols():
            proto = item["protocol"]
            if protocol_filter and proto != protocol_filter:
                continue
            for inst in item["instances"]:
                if username:
                    u = next((x for x in (inst.get("users") or []) if x.get("name") == username and x.get("enabled", True)), None)
                    if not u:
                        continue
                    link = self.build_instance_link(proto, inst, override_credential=u.get("uuid", ""), name_suffix=username)
                else:
                    link = self.build_instance_link(proto, inst)
                if link:
                    links.append(link)
        if not username:
            links.extend(self.store.get_external_links())
        return _b64("\n".join(links))

    def build_clash_proxy_entry(
        self,
        proto: str,
        inst: dict[str, Any],
        short: str = "",
        username: str | None = None,
        cred_override: str = "",
    ) -> tuple[str, str]:
        _, addr_raw, country = self._server_addr()
        suf = ip_suffix(addr_raw)
        prefix = f"{country}-" if country else ""
        label_short = short or proto
        port = int(inst.get("outer_port") or inst.get("port") or 0)
        name = f"{prefix}{label_short}-{port}" + (f"-{username}" if username else (f"-{suf}" if suf else ""))
        uid = cred_override or inst.get("uuid", "")
        pw = cred_override or inst.get("password", "")
        sni = inst.get("sni", "www.microsoft.com")
        path = inst.get("path", "/")
        skip_verify = "false" if self._has_valid_acme_cert_for(sni) else "true"
        entry = ""

        if proto == "vless":
            entry = (
                f"  - name: {_yaml_str(name)}\n    type: vless\n    server: {_yaml_str(addr_raw)}\n    port: {port}\n"
                f"    uuid: {_yaml_str(uid)}\n    network: tcp\n    tls: true\n    udp: true\n"
                f"    flow: xtls-rprx-vision\n    servername: {_yaml_str(sni)}\n"
                f"    reality-opts:\n      public-key: {_yaml_str(inst.get('public_key', ''))}\n      short-id: {_yaml_str(inst.get('short_id', ''))}\n"
                f"    client-fingerprint: chrome"
            )
        elif proto == "vless-xhttp":
            entry = (
                f"  - name: {_yaml_str(name)}\n    type: vless\n    server: {_yaml_str(addr_raw)}\n    port: {port}\n"
                f"    uuid: {_yaml_str(uid)}\n    network: xhttp\n    tls: true\n    udp: true\n    servername: {_yaml_str(sni)}\n"
                f"    xhttp-opts:\n      path: {_yaml_str(path)}\n      mode: auto\n"
                f"    reality-opts:\n      public-key: {_yaml_str(inst.get('public_key', ''))}\n      short-id: {_yaml_str(inst.get('short_id', ''))}\n"
                f"    client-fingerprint: chrome"
            )
        elif proto == "vless-ws":
            entry = (
                f"  - name: {_yaml_str(name)}\n    type: vless\n    server: {_yaml_str(addr_raw)}\n    port: {port}\n"
                f"    uuid: {_yaml_str(uid)}\n    network: ws\n    tls: true\n    udp: true\n    skip-cert-verify: {skip_verify}\n"
                f"    servername: {_yaml_str(sni)}\n    ws-opts:\n      path: {_yaml_str(path)}\n      headers:\n        Host: {_yaml_str(sni)}"
            )
        elif proto == "vless-ws-notls":
            host = inst.get("host") or addr_raw
            entry = (
                f"  - name: {_yaml_str(name)}\n    type: vless\n    server: {_yaml_str(addr_raw)}\n    port: {port}\n"
                f"    uuid: {_yaml_str(uid)}\n    network: ws\n    tls: false\n    udp: true\n"
                f"    ws-opts:\n      path: {_yaml_str(path)}\n      headers:\n        Host: {_yaml_str(host)}"
            )
        elif proto == "vless-vision":
            entry = (
                f"  - name: {_yaml_str(name)}\n    type: vless\n    server: {_yaml_str(addr_raw)}\n    port: {port}\n"
                f"    uuid: {_yaml_str(uid)}\n    network: tcp\n    tls: true\n    udp: true\n    flow: xtls-rprx-vision\n"
                f"    skip-cert-verify: {skip_verify}\n    servername: {_yaml_str(sni)}\n    client-fingerprint: chrome"
            )
        elif proto in ("ss2022", "ss-legacy"):
            entry = (
                f"  - name: {_yaml_str(name)}\n    type: ss\n    server: {_yaml_str(addr_raw)}\n    port: {port}\n"
                f"    cipher: {_yaml_str(inst.get('method', 'aes-256-gcm'))}\n    password: {_yaml_str(pw)}\n    udp: true"
            )
        elif proto == "socks":
            entry = f"  - name: {_yaml_str(name)}\n    type: socks5\n    server: {_yaml_str(addr_raw)}\n    port: {port}\n    udp: true"
            if inst.get("auth_mode") != "noauth" and inst.get("username"):
                entry += f"\n    username: {_yaml_str(inst.get('username', ''))}\n    password: {_yaml_str(pw)}"
        elif proto == "http":
            entry = f"  - name: {_yaml_str(name)}\n    type: http\n    server: {_yaml_str(addr_raw)}\n    port: {port}"
            if inst.get("auth_mode") != "noauth" and inst.get("username"):
                entry += f"\n    username: {_yaml_str(inst.get('username', ''))}\n    password: {_yaml_str(pw)}"
        return name, entry

    def build_client_outbound_json(self, proto: str, inst: dict[str, Any], short: str = "") -> tuple[str, str]:
        _, addr_raw, country = self._server_addr()
        suf = ip_suffix(addr_raw)
        prefix = f"{country}-" if country else ""
        port = int(inst.get("outer_port") or inst.get("port") or 0)
        tag = f"{prefix}{short or proto}-{port}" + (f"-{suf}" if suf else "")
        sni = inst.get("sni", "www.microsoft.com")
        path = inst.get("path", "/")
        insecure = not self._has_valid_acme_cert_for(sni)

        if proto == "vless-xhttp":
            xray_out = {
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": addr_raw,
                        "port": port,
                        "users": [{"id": inst.get("uuid", ""), "encryption": "none"}],
                    }]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": {"path": path, "mode": "auto", "host": sni},
                    "realitySettings": {
                        "serverName": sni,
                        "fingerprint": "chrome",
                        "publicKey": inst.get("public_key", ""),
                        "shortId": inst.get("short_id", ""),
                    },
                },
            }
            return "Xray Outbound JSON", json.dumps(xray_out, ensure_ascii=False, indent=2)

        out: dict[str, Any] = {}
        if proto == "vless":
            out = {
                "type": "vless",
                "tag": tag,
                "server": addr_raw,
                "server_port": port,
                "uuid": inst.get("uuid", ""),
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": True,
                        "public_key": inst.get("public_key", ""),
                        "short_id": inst.get("short_id", ""),
                    },
                },
            }
        elif proto == "vless-vision":
            out = {
                "type": "vless",
                "tag": tag,
                "server": addr_raw,
                "server_port": port,
                "uuid": inst.get("uuid", ""),
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "insecure": insecure,
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                },
            }
        elif proto == "vless-ws":
            out = {
                "type": "vless",
                "tag": tag,
                "server": addr_raw,
                "server_port": port,
                "uuid": inst.get("uuid", ""),
                "tls": {"enabled": True, "server_name": sni, "insecure": insecure},
                "transport": {"type": "ws", "path": path, "headers": {"Host": sni}},
            }
        elif proto == "vless-ws-notls":
            out = {
                "type": "vless",
                "tag": tag,
                "server": addr_raw,
                "server_port": port,
                "uuid": inst.get("uuid", ""),
                "transport": {"type": "ws", "path": path, "headers": {"Host": inst.get("host") or addr_raw}},
            }
        elif proto in ("ss2022", "ss-legacy"):
            out = {
                "type": "shadowsocks",
                "tag": tag,
                "server": addr_raw,
                "server_port": port,
                "method": inst.get("method", "aes-256-gcm"),
                "password": inst.get("password", ""),
            }
        elif proto == "socks":
            out = {"type": "socks", "tag": tag, "server": addr_raw, "server_port": port, "version": "5"}
            if inst.get("auth_mode") != "noauth" and inst.get("username"):
                out["username"] = inst.get("username", "")
                out["password"] = inst.get("password", "")
        elif proto == "http":
            out = {"type": "http", "tag": tag, "server": addr_raw, "server_port": port}
            if inst.get("auth_mode") != "noauth" and inst.get("username"):
                out["username"] = inst.get("username", "")
                out["password"] = inst.get("password", "")
        return "Sing-box Outbound JSON", (json.dumps(out, ensure_ascii=False, indent=2) if out else "")

    def build_surge_proxy_line(
        self,
        proto: str,
        inst: dict[str, Any],
        short: str = "",
        username: str | None = None,
        cred_override: str = "",
    ) -> tuple[str, str]:
        _, addr_raw, country = self._server_addr()
        suf = ip_suffix(addr_raw)
        prefix = f"{country}-" if country else ""
        port = int(inst.get("port") or 0)
        name = f"{prefix}{short or proto}-{port}" + (f"-{username}" if username else (f"-{suf}" if suf else ""))
        pw = cred_override or inst.get("password", "")
        line = ""
        if proto in ("ss2022", "ss-legacy"):
            line = f"{name} = ss, {addr_raw}, {port}, encrypt-method={inst.get('method', 'aes-256-gcm')}, password={pw}"
        elif proto == "socks":
            if inst.get("auth_mode") != "noauth" and inst.get("username"):
                line = f"{name} = socks5, {addr_raw}, {port}, username={inst.get('username', '')}, password={pw}"
            else:
                line = f"{name} = socks5, {addr_raw}, {port}"
        elif proto == "http":
            if inst.get("auth_mode") != "noauth" and inst.get("username"):
                line = f"{name} = http, {addr_raw}, {port}, username={inst.get('username', '')}, password={pw}"
            else:
                line = f"{name} = http, {addr_raw}, {port}"
        return name, line

    def generate_clash_sub(self, username: str | None = None, protocol_filter: str | None = None) -> str:
        proxies_yaml: list[str] = []
        names: list[str] = []

        for item in self.store.list_protocols():
            proto = item["protocol"]
            if protocol_filter and proto != protocol_filter:
                continue
            short = item["meta"].get("short", proto)
            for inst in item["instances"]:
                cred_override = ""
                if username:
                    u = next((x for x in (inst.get("users") or []) if x.get("name") == username and x.get("enabled", True)), None)
                    if not u:
                        continue
                    cred_override = u.get("uuid", "")
                name, entry = self.build_clash_proxy_entry(proto, inst, short=short, username=username, cred_override=cred_override)
                if entry:
                    proxies_yaml.append(entry)
                    names.append(f"      - {_yaml_str(name)}")

        if not names:
            names.append('      - "DIRECT"')

        return (
            "mixed-port: 7897\nallow-lan: false\nmode: rule\nlog-level: info\n\n"
            "proxies:\n"
            + ("\n".join(proxies_yaml) + "\n" if proxies_yaml else "")
            + "\nproxy-groups:\n"
            + '  - name: "Proxy"\n    type: select\n    proxies:\n'
            + "\n".join(names)
            + "\n\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,Proxy\n"
        )

    def generate_surge_sub(self, username: str | None = None, protocol_filter: str | None = None) -> str:
        lines: list[str] = []
        names: list[str] = []

        for item in self.store.list_protocols():
            proto = item["protocol"]
            if protocol_filter and proto != protocol_filter:
                continue
            short = item["meta"].get("short", proto)
            for inst in item["instances"]:
                cred_override = ""
                if username:
                    u = next((x for x in (inst.get("users") or []) if x.get("name") == username and x.get("enabled", True)), None)
                    if not u:
                        continue
                    cred_override = u.get("uuid", "")
                name, line = self.build_surge_proxy_line(proto, inst, short=short, username=username, cred_override=cred_override)
                if line:
                    lines.append(line)
                    names.append(name)

        group_members = ", ".join(names) if names else "DIRECT"
        return (
            "[General]\nloglevel = notify\n\n"
            "[Proxy]\n" + ("\n".join(lines) + "\n" if lines else "") + "\n"
            f"[Proxy Group]\nProxy = select, {group_members}\n\n"
            "[Rule]\nGEOIP,CN,DIRECT\nFINAL,Proxy\n"
        )

    def write_static_sub_files(self) -> dict[str, str]:
        info = self.store.get_sub_info()
        sub_uuid = info["SUB_UUID"]
        sub_dir = self.store.cfg_dir / "subscription" / sub_uuid
        sub_dir.mkdir(parents=True, exist_ok=True)
        self.store._write_text(sub_dir / "base64", self.generate_v2ray_sub(), mode=0o600)
        self.store._write_text(sub_dir / "clash.yaml", self.generate_clash_sub(), mode=0o600)
        self.store._write_text(sub_dir / "surge.conf", self.generate_surge_sub(), mode=0o600)
        return {
            "sub_uuid": sub_uuid,
            "base64_file": str(sub_dir / "base64"),
            "clash_file": str(sub_dir / "clash.yaml"),
            "surge_file": str(sub_dir / "surge.conf"),
        }


def protocol_str(p: str) -> str:
    return str(p or "")


# ═════════════════════════════════════════════════════════════════════════════
# Proxy Share Link Parser (for Chain Proxy Landing Nodes)
# ═════════════════════════════════════════════════════════════════════════════

def _b64_decode_flexible(s: str) -> str:
    raw = (s or "").strip().replace("-", "+").replace("_", "/")
    pad = (-len(raw)) % 4
    if pad:
        raw += "=" * pad
    return base64.b64decode(raw).decode("utf-8", errors="replace")


def _clean_node_name(raw_name: str, fallback: str) -> str:
    name = urllib.parse.unquote((raw_name or "").strip())
    name = " ".join(name.split())
    name = "".join(ch for ch in name if ch not in "\r\n\t\"'\\")
    if len(name) > 48:
        name = name[:48].strip()
    return name or fallback


def _split_host_port(netloc: str, default_port: int = 443) -> tuple[str, int]:
    text = netloc.strip()
    if text.startswith("["):
        if "]:" in text:
            host, ps = text[1:].rsplit("]:", 1)
            return host, int(ps)
        return text.strip("[]"), default_port
    if ":" in text:
        host, ps = text.rsplit(":", 1)
        return host, int(ps)
    return text, default_port


def parse_proxy_link(link: str, custom_name: str = "", via_warp: bool = False) -> dict[str, Any]:
    """Parse a proxy share URI (vless/vmess/trojan/ss/socks5/http/hy2/tuic/anytls/t.me) into a chain node dict."""
    s = (link or "").strip()
    if not s or "://" not in s:
        raise ValueError("无效的节点链接（需包含协议前缀如 vless://、vmess://、ss://、socks5://）")

    lower = s.lower()

    # Telegram SOCKS5 link: https://t.me/socks?server=...&port=...&user=...&pass=...
    if lower.startswith(("https://t.me/socks", "http://t.me/socks", "tg://socks")):
        parsed = urllib.parse.urlsplit(s)
        qs = urllib.parse.parse_qs(parsed.query)
        server = (qs.get("server") or [""])[0].strip()
        port = int((qs.get("port") or ["1080"])[0])
        user = (qs.get("user") or [""])[0]
        pw = (qs.get("pass") or [""])[0]
        if not server:
            raise ValueError("Telegram SOCKS 链接缺少 server 参数")
        name = _clean_node_name(custom_name or parsed.fragment, f"SOCKS5-{server}-{port}")
        return {
            "name": name, "type": "socks", "server": server, "port": port,
            "username": user, "password": pw, "via_warp": bool(via_warp), "raw_link": s,
        }

    # VMess: vmess://base64(json)
    if lower.startswith("vmess://"):
        body = s[8:].split("#", 1)[0].strip()
        frag = s[8:].split("#", 1)[1] if "#" in s[8:] else ""
        try:
            obj = json.loads(_b64_decode_flexible(body))
        except Exception as exc:
            raise ValueError(f"VMess Base64 JSON 解析失败: {exc}") from exc
        server = str(obj.get("add") or "").strip()
        port = int(obj.get("port") or 0)
        uid = str(obj.get("id") or "").strip()
        if not server or not port or not uid:
            raise ValueError("VMess 链接缺少 add / port / id 字段")
        tls_val = str(obj.get("tls") or "").lower()
        security = "tls" if tls_val in ("tls", "true", "1") else "none"
        sni = str(obj.get("sni") or obj.get("host") or server).strip()
        name = _clean_node_name(custom_name or str(obj.get("ps") or "") or frag, f"VMess-{server}-{port}")
        return {
            "name": name,
            "type": "vmess",
            "server": server,
            "port": port,
            "uuid": uid,
            "alter_id": int(obj.get("aid") or 0),
            "cipher": str(obj.get("scy") or "auto"),
            "network": str(obj.get("net") or "tcp").lower(),
            "security": security,
            "sni": sni,
            "host": str(obj.get("host") or sni),
            "path": str(obj.get("path") or "/"),
            "insecure": str(obj.get("allowInsecure", "false")).lower() in ("true", "1", "yes"),
            "via_warp": bool(via_warp),
            "raw_link": s,
        }

    # Shadowsocks / SS2022: ss://...
    if lower.startswith("ss://"):
        rest = s[5:]
        frag = ""
        if "#" in rest:
            rest, frag = rest.split("#", 1)
        query = ""
        if "?" in rest:
            rest, query = rest.split("?", 1)
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            userinfo = urllib.parse.unquote(userinfo)
            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
            else:
                decoded = _b64_decode_flexible(userinfo)
                if ":" not in decoded:
                    raise ValueError("SS 链接用户信息格式无效")
                method, password = decoded.split(":", 1)
        else:
            decoded = _b64_decode_flexible(rest)
            if "@" not in decoded or ":" not in decoded.split("@", 1)[0]:
                raise ValueError("SS Base64 链接格式无效")
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)
        server, port = _split_host_port(hostport, 8388)
        if not server or not port:
            raise ValueError("SS 链接缺少服务器地址或端口")
        name = _clean_node_name(custom_name or frag, f"SS-{server}-{port}")
        node: dict[str, Any] = {
            "name": name, "type": "shadowsocks", "server": server, "port": port,
            "method": method.strip(), "password": password, "via_warp": bool(via_warp), "raw_link": s,
        }
        if query:
            qs = urllib.parse.parse_qs(query)
            if qs.get("plugin"):
                node["plugin"] = qs["plugin"][0]
        return node

    parsed = urllib.parse.urlsplit(s)
    scheme = parsed.scheme.lower()
    qs = urllib.parse.parse_qs(parsed.query)
    qget = lambda k, default="": (qs.get(k) or [default])[0].strip()

    # Extract host/port/userinfo cleanly (handling IPv6 & raw credentials)
    netloc = parsed.netloc
    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
    server, port = _split_host_port(hostport, 443 if scheme in ("vless", "trojan", "hysteria2", "hy2", "tuic", "https", "anytls") else 1080)
    if not server or not port:
        raise ValueError(f"{scheme} 链接缺少服务器地址或端口")

    if scheme == "vless":
        uid = urllib.parse.unquote(userinfo)
        if not uid:
            raise ValueError("VLESS 链接缺少 UUID")
        network = (qget("type", "tcp") or "tcp").lower()
        security = (qget("security", "none") or "none").lower()
        sni = qget("sni") or qget("peer") or qget("host") or server
        path = urllib.parse.unquote(qget("path", "/"))
        host = qget("host") or sni
        service_name = qget("serviceName") or path.lstrip("/")
        name = _clean_node_name(custom_name or parsed.fragment, f"VLESS-{server}-{port}")
        return {
            "name": name,
            "type": "vless",
            "server": server,
            "port": port,
            "uuid": uid,
            "flow": qget("flow"),
            "network": network,
            "security": security,
            "sni": sni,
            "host": host,
            "path": path or "/",
            "mode": qget("mode", "auto"),
            "service_name": service_name,
            "fp": qget("fp", "chrome"),
            "public_key": qget("pbk"),
            "short_id": qget("sid"),
            "insecure": qget("allowInsecure", "0").lower() in ("1", "true", "yes"),
            "via_warp": bool(via_warp),
            "raw_link": s,
        }

    if scheme == "trojan":
        password = urllib.parse.unquote(userinfo)
        if not password:
            raise ValueError("Trojan 链接缺少密码")
        network = (qget("type", "tcp") or "tcp").lower()
        sni = qget("sni") or qget("peer") or qget("host") or server
        path = urllib.parse.unquote(qget("path", "/"))
        name = _clean_node_name(custom_name or parsed.fragment, f"Trojan-{server}-{port}")
        return {
            "name": name,
            "type": "trojan",
            "server": server,
            "port": port,
            "password": password,
            "network": network,
            "security": (qget("security", "tls") or "tls").lower(),
            "sni": sni,
            "host": qget("host") or sni,
            "path": path or "/",
            "service_name": qget("serviceName") or path.lstrip("/"),
            "insecure": qget("allowInsecure", "0").lower() in ("1", "true", "yes"),
            "via_warp": bool(via_warp),
            "raw_link": s,
        }

    if scheme in ("socks", "socks5", "socks5h"):
        user = pw = ""
        if userinfo:
            u_dec = urllib.parse.unquote(userinfo)
            if ":" in u_dec:
                user, pw = u_dec.split(":", 1)
            else:
                try:
                    bdec = _b64_decode_flexible(u_dec)
                    if ":" in bdec:
                        user, pw = bdec.split(":", 1)
                    else:
                        user = u_dec
                except Exception:
                    user = u_dec
        name = _clean_node_name(custom_name or parsed.fragment, f"SOCKS5-{server}-{port}")
        return {
            "name": name, "type": "socks", "server": server, "port": port,
            "username": user, "password": pw, "via_warp": bool(via_warp), "raw_link": s,
        }

    if scheme in ("http", "https"):
        user = pw = ""
        if userinfo:
            u_dec = urllib.parse.unquote(userinfo)
            if ":" in u_dec:
                user, pw = u_dec.split(":", 1)
            else:
                user = u_dec
        name = _clean_node_name(custom_name or parsed.fragment, f"HTTP-{server}-{port}")
        return {
            "name": name, "type": "http", "server": server, "port": port,
            "username": user, "password": pw, "tls": scheme == "https",
            "via_warp": bool(via_warp), "raw_link": s,
        }

    if scheme in ("hysteria2", "hy2"):
        password = urllib.parse.unquote(userinfo)
        if not password:
            raise ValueError("Hysteria2 链接缺少密码")
        sni = qget("sni") or server
        name = _clean_node_name(custom_name or parsed.fragment, f"Hy2-{server}-{port}")
        return {
            "name": name,
            "type": "hysteria2",
            "server": server,
            "port": port,
            "password": password,
            "sni": sni,
            "obfs": qget("obfs"),
            "obfs_password": qget("obfs-password"),
            "insecure": qget("insecure", "0").lower() in ("1", "true", "yes"),
            "via_warp": bool(via_warp),
            "raw_link": s,
        }

    if scheme == "tuic":
        u_dec = urllib.parse.unquote(userinfo)
        if ":" not in u_dec:
            raise ValueError("TUIC 链接缺少 uuid:password")
        uid, pw = u_dec.split(":", 1)
        sni = qget("sni") or server
        name = _clean_node_name(custom_name or parsed.fragment, f"TUIC-{server}-{port}")
        return {
            "name": name,
            "type": "tuic",
            "server": server,
            "port": port,
            "uuid": uid,
            "password": pw,
            "sni": sni,
            "alpn": qget("alpn", "h3"),
            "congestion_control": qget("congestion_control", "bbr"),
            "udp_relay_mode": qget("udp_relay_mode", "native"),
            "insecure": qget("allow_insecure", qget("insecure", "0")).lower() in ("1", "true", "yes"),
            "via_warp": bool(via_warp),
            "raw_link": s,
        }

    if scheme == "anytls":
        pw = urllib.parse.unquote(userinfo)
        sni = qget("sni") or server
        name = _clean_node_name(custom_name or parsed.fragment, f"AnyTLS-{server}-{port}")
        return {
            "name": name, "type": "anytls", "server": server, "port": port,
            "password": pw, "sni": sni, "insecure": qget("allowInsecure", "0").lower() in ("1", "true", "yes"),
            "via_warp": bool(via_warp), "raw_link": s,
        }

    raise ValueError(f"暂不支持的协议前缀: {scheme}://")


def parse_proxy_links(raw_text: str, custom_name: str = "", via_warp: bool = False) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse one or more newline-separated proxy share links (also supports Base64-encoded link bundles)."""
    text = (raw_text or "").strip()
    if not text:
        return [], ["请输入至少一条节点分享链接"]

    # If user pasted a pure base64 subscription payload without ://, try decoding it first
    if "://" not in text and "\n" not in text and len(text) > 20:
        try:
            decoded = _b64_decode_flexible(text)
            if "://" in decoded:
                text = decoded
        except Exception:
            pass

    raw_lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    nodes: list[dict[str, Any]] = []
    errors: list[str] = []
    used_names: set[str] = set()

    for idx, line in enumerate(raw_lines, 1):
        try:
            use_custom = custom_name.strip() if len(raw_lines) == 1 else ""
            node = parse_proxy_link(line, custom_name=use_custom, via_warp=via_warp)
            base_name = node["name"]
            candidate = base_name
            suffix = 2
            while candidate in used_names:
                candidate = f"{base_name}-{suffix}"
                suffix += 1
            node["name"] = candidate
            used_names.add(candidate)
            nodes.append(node)
        except Exception as exc:
            errors.append(f"第 {idx} 行解析失败: {exc}")

    return nodes, errors

