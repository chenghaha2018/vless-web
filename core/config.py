"""Constants, Sing-box-first protocol catalog, and routing preset definitions for VLESS-Web."""

from __future__ import annotations

PANEL_VERSION = "3.3.0"
DEFAULT_CFG_DIR = "/etc/vless-reality"
DEFAULT_PANEL_PORT = 2053
AUTO_PORT_MIN = 20000
AUTO_PORT_MAX = 60000
SINGBOX_CLASH_API_PORT = 19090
XRAY_API_PORT = 10085
WARP_OFFICIAL_PORT = 40000
ACME_DEFAULT_EMAIL = ""
LATENCY_TEST_URL = "https://www.gstatic.com/generate_204"

# Direct GitHub download by default; third-party mirrors are opt-in only via VLESS_GITHUB_MIRROR
GITHUB_MIRRORS = [
    "",
]

# Loopback, link-local (cloud metadata), and RFC1918/ULA private ranges blocked for proxy clients
BLOCKED_PRIVATE_CIDRS = [
    "127.0.0.0/8",
    "::1/128",
    "169.254.0.0/16",
    "fe80::/10",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "100.64.0.0/10",
    "0.0.0.0/8",
]

COMMON_SNI_LIST = [
    "www.microsoft.com",
    "www.apple.com",
    "www.bing.com",
    "www.amazon.com",
    "cdn.jsdelivr.net",
    "www.cloudflare.com",
    "www.yahoo.com",
    "learn.microsoft.com",
    "swdist.apple.com",
    "itunes.apple.com",
]

SS2022_METHODS = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
]

SS_LEGACY_METHODS = [
    "aes-256-gcm",
    "aes-128-gcm",
    "chacha20-ietf-poly1305",
]

# Primary core: Sing-box handles almost all VLESS & Landing protocols natively
SINGBOX_PROTOCOLS = [
    "vless",
    "vless-vision",
    "vless-ws",
    "vless-ws-notls",
    "ss2022",
    "ss-legacy",
    "socks",
    "http",
]

# Secondary core: Xray only used when XHTTP (SplitHTTP) transport is needed
XRAY_PROTOCOLS = [
    "vless-xhttp",
]

STANDALONE_PROTOCOLS: list[str] = []

# Streamlined, focused catalog: VLESS series + Landing protocols (SS / SS2022 / SOCKS5 / HTTP)
PROTOCOL_CATALOG: dict[str, dict] = {
    "vless": {
        "id": "vless",
        "name": "VLESS + Reality",
        "short": "VLESS+Reality",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "TCP + Reality + Vision",
        "multiuser": True,
        "multiport": True,
        "udp": True,
        "recommended": True,
        "landing": False,
        "default_port": 0,
        "description": "Sing-box 原生驱动：免域名、抗探测、XTLS-Vision 主力首选协议",
        "fields": ["port", "sni", "uuid", "private_key", "public_key", "short_id"],
    },
    "vless-vision": {
        "id": "vless-vision",
        "name": "VLESS + TLS + Vision",
        "short": "VLESS-Vision",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "TCP + TLS + Vision",
        "multiuser": True,
        "multiport": True,
        "udp": True,
        "recommended": False,
        "landing": False,
        "default_port": 0,
        "description": "Sing-box 原生驱动：标准证书 TLS + XTLS-Vision 高速协议",
        "fields": ["port", "sni", "uuid"],
    },
    "vless-ws": {
        "id": "vless-ws",
        "name": "VLESS + WS + TLS",
        "short": "VLESS-WS",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "WebSocket + TLS",
        "multiuser": True,
        "multiport": True,
        "udp": True,
        "recommended": False,
        "landing": False,
        "default_port": 0,
        "description": "Sing-box 原生驱动：WebSocket + TLS，兼容 Cloudflare 等 CDN 中转",
        "fields": ["port", "sni", "path", "uuid"],
    },
    "vless-ws-notls": {
        "id": "vless-ws-notls",
        "name": "VLESS + WS (无TLS)",
        "short": "VLESS-WS-NoTLS",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "WebSocket (无TLS)",
        "multiuser": True,
        "multiport": True,
        "udp": True,
        "recommended": False,
        "landing": False,
        "default_port": 0,
        "description": "Sing-box 原生驱动：纯 WebSocket 协议，适合搭配前置 Nginx/CDN 反代",
        "fields": ["port", "path", "host", "uuid"],
    },
    "vless-xhttp": {
        "id": "vless-xhttp",
        "name": "VLESS + Reality + XHTTP",
        "short": "VLESS-XHTTP",
        "core": "xray",
        "db_section": "xray",
        "service": "vless-reality",
        "binary": "xray",
        "transport": "XHTTP + Reality",
        "multiuser": True,
        "multiport": True,
        "udp": False,
        "recommended": True,
        "landing": False,
        "default_port": 0,
        "description": "XHTTP 分片传输结合 Reality 伪装（Xray 专属补充协议）",
        "fields": ["port", "sni", "path", "uuid", "private_key", "public_key", "short_id"],
    },
    "ss2022": {
        "id": "ss2022",
        "name": "Shadowsocks 2022",
        "short": "SS2022",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "TCP + UDP",
        "multiuser": False,
        "multiport": True,
        "udp": True,
        "recommended": False,
        "landing": True,
        "default_port": 0,
        "description": "Sing-box 落地首选：AEAD-2022 极低开销加密，完美串接中转链式代理",
        "fields": ["port", "method", "password"],
    },
    "ss-legacy": {
        "id": "ss-legacy",
        "name": "Shadowsocks (传统 SS)",
        "short": "SS",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "TCP + UDP",
        "multiuser": False,
        "multiport": True,
        "udp": True,
        "recommended": False,
        "landing": True,
        "default_port": 0,
        "description": "Sing-box 传统 AEAD Shadowsocks 落地协议，兼容各类中转端与客户端",
        "fields": ["port", "method", "password"],
    },
    "socks": {
        "id": "socks",
        "name": "SOCKS5 代理",
        "short": "SOCKS5",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "TCP + UDP",
        "multiuser": False,
        "multiport": True,
        "udp": True,
        "recommended": False,
        "landing": True,
        "default_port": 0,
        "description": "Sing-box 标准 SOCKS5 落地代理，支持账号密码认证与 UDP 转发",
        "fields": ["port", "auth_mode", "username", "password", "listen_addr"],
    },
    "http": {
        "id": "http",
        "name": "HTTP 代理",
        "short": "HTTP",
        "core": "singbox",
        "db_section": "singbox",
        "service": "vless-singbox",
        "binary": "sing-box",
        "transport": "TCP (HTTP/CONNECT)",
        "multiuser": False,
        "multiport": True,
        "udp": False,
        "recommended": False,
        "landing": True,
        "default_port": 0,
        "description": "Sing-box 标准 HTTP 落地代理，适合链式中转对接、家宽落地与脚本调用",
        "fields": ["port", "auth_mode", "username", "password", "listen_addr"],
    },
}

ROUTING_PRESETS: dict[str, dict] = {
    "ai-intl": {
        "id": "ai-intl",
        "name": "AI 服务 (国际)",
        "domains": "geosite:category-ai-!cn",
        "geoip": "",
        "sb_domains": [
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
            "claude.ai", "anthropic.com", "gemini.google.com", "makersuite.google.com",
            "perplexity.ai", "grok.com", "x.ai", "copilot.microsoft.com", "mistral.ai",
        ],
        "sb_ips": [],
        "description": "ChatGPT / Claude / Gemini / Grok / Perplexity 等国际 AI 服务",
    },
    "openai": {
        "id": "openai",
        "name": "OpenAI / ChatGPT",
        "domains": "geosite:openai",
        "geoip": "",
        "sb_domains": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com", "auth0.com"],
        "sb_ips": [],
        "description": "OpenAI / ChatGPT / Sora 专属分流",
    },
    "netflix": {
        "id": "netflix",
        "name": "Netflix",
        "domains": "geosite:netflix",
        "geoip": "geoip:netflix",
        "sb_domains": ["netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com", "fast.com"],
        "sb_ips": [],
        "description": "Netflix 流媒体解锁分流",
    },
    "disney": {
        "id": "disney",
        "name": "Disney+",
        "domains": "geosite:disney",
        "geoip": "",
        "sb_domains": ["disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com", "disneystreaming.com"],
        "sb_ips": [],
        "description": "Disney+ 流媒体解锁分流",
    },
    "youtube": {
        "id": "youtube",
        "name": "YouTube",
        "domains": "geosite:youtube",
        "geoip": "",
        "sb_domains": ["youtube.com", "ytimg.com", "googlevideo.com", "youtu.be", "yt.be", "youtube-nocookie.com"],
        "sb_ips": [],
        "description": "YouTube 视频与去广告分流",
    },
    "google": {
        "id": "google",
        "name": "Google",
        "domains": "geosite:google",
        "geoip": "geoip:google",
        "sb_domains": ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "1e100.net", "ggpht.com"],
        "sb_ips": [],
        "description": "Google 服务及搜索",
    },
    "telegram": {
        "id": "telegram",
        "name": "Telegram",
        "domains": "geosite:telegram",
        "geoip": "geoip:telegram",
        "sb_domains": ["telegram.org", "t.me", "tdesktop.com", "telegra.ph", "telesco.pe"],
        "sb_ips": [
            "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
            "91.108.16.0/22", "91.108.56.0/22", "149.154.160.0/20",
        ],
        "description": "Telegram 域名与核心 IP 段",
    },
    "tiktok": {
        "id": "tiktok",
        "name": "TikTok",
        "domains": "geosite:tiktok",
        "geoip": "",
        "sb_domains": ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com", "musical.ly"],
        "sb_ips": [],
        "description": "TikTok 国际版分流",
    },
    "spotify": {
        "id": "spotify",
        "name": "Spotify",
        "domains": "geosite:spotify",
        "geoip": "",
        "sb_domains": ["spotify.com", "scdn.co", "spotifycdn.com", "pscdn.co"],
        "sb_ips": [],
        "description": "Spotify 音乐流媒体",
    },
    "ads": {
        "id": "ads",
        "name": "广告屏蔽",
        "domains": "geosite:category-ads-all",
        "geoip": "",
        "sb_domains": ["doubleclick.net", "googlesyndication.com", "googleadservices.com", "adnxs.com", "adsrvr.org"],
        "sb_ips": [],
        "description": "常见广告追踪域名拦截（出口自动选 block）",
    },
}

SERVICE_PROCESS_MAP = {
    "vless-singbox": "sing-box",
    "vless-reality": "xray",
    "vless-watchdog": "watchdog.sh",
}
