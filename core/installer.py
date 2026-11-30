"""Core & tool binary installer, GitHub release checker, and ACME cert manager."""

from __future__ import annotations

import json
import os
import re
import shutil
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from .config import ACME_DEFAULT_EMAIL, GITHUB_MIRRORS
from .storage import DataStore
from .sysutils import SystemHelper, validate_email, validate_hostname, validate_version_tag
from .tasks import TaskLogger


def _safe_extract_zip(pkg: Path, dest: Path) -> None:
    dest_resolved = dest.resolve()
    with zipfile.ZipFile(pkg, "r") as zf:
        for info in zf.infolist():
            target = (dest_resolved / info.filename).resolve()
            if not target.is_relative_to(dest_resolved):
                raise RuntimeError(f"检测到非法压缩包路径: {info.filename}")
        zf.extractall(dest_resolved)


def _safe_extract_tar(pkg: Path, mode: str, dest: Path) -> None:
    dest_resolved = dest.resolve()
    with tarfile.open(pkg, mode) as tf:
        members = []
        for m in tf.getmembers():
            if m.issym() or m.islnk() or m.isdev():
                continue
            target = (dest_resolved / m.name).resolve()
            if not target.is_relative_to(dest_resolved):
                raise RuntimeError(f"检测到非法归档路径: {m.name}")
            members.append(m)
        tf.extractall(dest_resolved, members=members)


CORE_REPOS = {
    "sing-box": {"repo": "SagerNet/sing-box", "bin": "/usr/local/bin/sing-box", "ver_cmd": ["sing-box", "version"]},
    "xray": {"repo": "XTLS/Xray-core", "bin": "/usr/local/bin/xray", "ver_cmd": ["xray", "version"]},
    "wgcf": {"repo": "ViRb3/wgcf", "bin": "/usr/local/bin/wgcf", "ver_cmd": ["wgcf", "--version"]},
}


class BinaryInstaller:
    """Downloads and updates proxy cores and auxiliary binaries without bash dependencies."""

    def __init__(self, store: DataStore, sys_helper: SystemHelper):
        self.store = store
        self.sys = sys_helper
        self._release_cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def get_installed_version(self, name: str) -> str:
        if self.sys.demo_mode:
            return self.sys._demo_versions.get(name, "")
        meta = CORE_REPOS.get(name)
        bin_path = meta["bin"] if meta else f"/usr/local/bin/{name}"
        if not Path(bin_path).exists() and not shutil.which(name):
            return ""
        cmd = meta["ver_cmd"] if meta else [name, "--version"]
        rc, out, err = self.sys.run_cmd(cmd, timeout=5)
        text = out or err
        m = re.search(r"(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9.]+)?)", text)
        return m.group(1) if m else ("installed" if rc == 0 else "")

    def fetch_github_releases(self, repo: str, force: bool = False) -> dict[str, Any]:
        now = time.time()
        cached = self._release_cache.get(repo)
        if cached and not force and (now - cached[0] < 1800):
            return cached[1]
        if self.sys.demo_mode:
            demo_map = {
                "XTLS/Xray-core": {"stable": "25.3.6", "prerelease": "25.4.1-beta", "versions": ["25.3.6", "25.2.21", "25.1.30"]},
                "SagerNet/sing-box": {"stable": "1.11.4", "prerelease": "1.12.0-alpha.1", "versions": ["1.11.4", "1.11.3", "1.10.7"]},
            }
            data = demo_map.get(repo, {"stable": "1.0.0", "prerelease": "", "versions": ["1.0.0"]})
            self._release_cache[repo] = (now, data)
            return data

        url = f"https://api.github.com/repos/{repo}/releases?per_page=10"
        req = urllib.request.Request(url, headers={"User-Agent": "VLESS-Web/2.0", "Accept": "application/vnd.github+json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                releases = json.loads(resp.read().decode("utf-8"))
        except Exception:
            return {"stable": "", "prerelease": "", "versions": []}

        stable = ""
        prerelease = ""
        versions: list[str] = []
        for rel in releases:
            tag = str(rel.get("tag_name") or "").lstrip("v")
            if not tag:
                continue
            versions.append(tag)
            if rel.get("prerelease"):
                if not prerelease:
                    prerelease = tag
            else:
                if not stable:
                    stable = tag
        data = {"stable": stable, "prerelease": prerelease, "versions": versions[:10]}
        self._release_cache[repo] = (now, data)
        return data

    def get_cores_status(self, check_remote: bool = False) -> dict[str, Any]:
        xray_cur = self.get_installed_version("xray")
        sb_cur = self.get_installed_version("sing-box")
        xray_rel = self.fetch_github_releases("XTLS/Xray-core", force=check_remote) if (check_remote or self.sys.demo_mode) else self._release_cache.get("XTLS/Xray-core", (0, {}))[1]
        sb_rel = self.fetch_github_releases("SagerNet/sing-box", force=check_remote) if (check_remote or self.sys.demo_mode) else self._release_cache.get("SagerNet/sing-box", (0, {}))[1]
        return {
            "sing-box": {
                "installed": bool(sb_cur),
                "current": sb_cur,
                "latest_stable": sb_rel.get("stable", ""),
                "latest_pre": sb_rel.get("prerelease", ""),
                "versions": sb_rel.get("versions", []),
            },
            "xray": {
                "installed": bool(xray_cur),
                "current": xray_cur,
                "latest_stable": xray_rel.get("stable", ""),
                "latest_pre": xray_rel.get("prerelease", ""),
                "versions": xray_rel.get("versions", []),
            },
            "aux": {
                "wgcf": bool(self.get_installed_version("wgcf")),
            },
        }

    def _download_with_mirrors(self, url: str, dest: Path, log: TaskLogger) -> bool:
        mirrors = GITHUB_MIRRORS if url.startswith("https://github.com/") else [""]
        for prefix in mirrors:
            full_url = f"{prefix}{url}" if prefix else url
            log.info(f"尝试下载: {full_url}")
            try:
                req = urllib.request.Request(full_url, headers={"User-Agent": "VLESS-Web/2.0"})
                with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
                    shutil.copyfileobj(resp, out)
                if dest.stat().st_size > 1024:
                    return True
            except Exception as exc:
                log.warn(f"下载失败 ({exc}), 尝试下一源...")
        return False

    def install_xray(self, log: TaskLogger, version: str = "", channel: str = "stable") -> str:
        if self.sys.demo_mode:
            target = version or ("25.4.1-beta" if channel == "prerelease" else "25.3.6")
            log.info(f"[演示模式] 正在下载 Xray-core v{target} ...")
            time.sleep(0.3)
            self.sys._demo_versions["xray"] = target
            log.ok(f"[演示模式] Xray-core v{target} 安装/更新完成")
            return target

        if not version:
            rel = self.fetch_github_releases("XTLS/Xray-core", force=True)
            version = (rel.get("prerelease") if channel == "prerelease" else rel.get("stable")) or "25.3.6"
        version = validate_version_tag(version) or "25.3.6"
        arch = self.sys.detect_arch()
        xarch = {"amd64": "64", "arm64": "arm64-v8a", "armv7": "arm32-v7a"}.get(arch)
        if not xarch:
            raise RuntimeError(f"不支持的 CPU 架构: {arch}")

        url = f"https://github.com/XTLS/Xray-core/releases/download/v{version}/Xray-linux-{xarch}.zip"
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td) / "xray.zip"
            if not self._download_with_mirrors(url, pkg, log):
                raise RuntimeError("Xray-core 下载失败，请检查网络连接")
            _safe_extract_zip(pkg, Path(td))
            src_bin = Path(td) / "xray"
            if not src_bin.exists():
                raise RuntimeError("压缩包中未找到 xray 二进制")
            Path("/usr/local/bin").mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_bin, "/usr/local/bin/xray")
            os.chmod("/usr/local/bin/xray", 0o755)
            # Install geoip.dat & geosite.dat if present
            geo_dir = Path("/usr/local/share/xray")
            geo_dir.mkdir(parents=True, exist_ok=True)
            for dat in ("geoip.dat", "geosite.dat"):
                dp = Path(td) / dat
                if dp.exists():
                    shutil.copy2(dp, geo_dir / dat)
        log.ok(f"Xray-core v{version} 安装完成")
        return version

    def install_singbox(self, log: TaskLogger, version: str = "", channel: str = "stable") -> str:
        if self.sys.demo_mode:
            target = version or ("1.12.0-alpha.1" if channel == "prerelease" else "1.11.4")
            log.info(f"[演示模式] 正在下载 Sing-box v{target} ...")
            time.sleep(0.3)
            self.sys._demo_versions["sing-box"] = target
            log.ok(f"[演示模式] Sing-box v{target} 安装/更新完成")
            return target

        if not version:
            rel = self.fetch_github_releases("SagerNet/sing-box", force=True)
            version = (rel.get("prerelease") if channel == "prerelease" else rel.get("stable")) or "1.11.4"
        version = validate_version_tag(version) or "1.11.4"
        arch = self.sys.detect_arch()
        sarch = {"amd64": "amd64", "arm64": "arm64", "armv7": "armv7"}.get(arch)
        if not sarch:
            raise RuntimeError(f"不支持的 CPU 架构: {arch}")

        url = f"https://github.com/SagerNet/sing-box/releases/download/v{version}/sing-box-{version}-linux-{sarch}.tar.gz"
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td) / "sing-box.tar.gz"
            if not self._download_with_mirrors(url, pkg, log):
                raise RuntimeError("Sing-box 下载失败")
            _safe_extract_tar(pkg, "r:gz", Path(td))
            found = list(Path(td).rglob("sing-box"))
            bin_file = next((p for p in found if p.is_file()), None)
            if not bin_file:
                raise RuntimeError("压缩包中未找到 sing-box 二进制")
            shutil.copy2(bin_file, "/usr/local/bin/sing-box")
            os.chmod("/usr/local/bin/sing-box", 0o755)
        log.ok(f"Sing-box v{version} 安装完成")
        return version

    def install_aux_binary(self, name: str, log: TaskLogger) -> None:
        if self.sys.demo_mode:
            log.ok(f"[演示模式] {name} 二进制已就绪")
            return

        arch = self.sys.detect_arch()
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            if name in ("snell", "snell-v5"):
                sarch = {"amd64": "amd64", "arm64": "aarch64", "armv7": "armv7l"}.get(arch)
                ver = "5.0.1" if name == "snell-v5" else "4.1.1"
                dest_name = "snell-server-v5" if name == "snell-v5" else "snell-server"
                url = f"https://dl.nssurge.com/snell/snell-server-v{ver}-linux-{sarch}.zip"
                pkg = tdp / "snell.zip"
                if not self._download_with_mirrors(url, pkg, log):
                    raise RuntimeError(f"{name} 下载失败")
                _safe_extract_zip(pkg, tdp)
                shutil.copy2(tdp / "snell-server", f"/usr/local/bin/{dest_name}")
                os.chmod(f"/usr/local/bin/{dest_name}", 0o755)
                log.ok(f"{dest_name} v{ver} 安装完成")
                return

            if name == "anytls":
                rel = self.fetch_github_releases("anytls/anytls-go", force=True)
                ver = rel.get("stable") or "0.0.8"
                url = f"https://github.com/anytls/anytls-go/releases/download/v{ver}/anytls_{ver}_linux_{arch}.zip"
                pkg = tdp / "anytls.zip"
                if not self._download_with_mirrors(url, pkg, log):
                    raise RuntimeError("anytls 下载失败")
                _safe_extract_zip(pkg, tdp)
                shutil.copy2(tdp / "anytls-server", "/usr/local/bin/anytls-server")
                os.chmod("/usr/local/bin/anytls-server", 0o755)
                log.ok(f"anytls-server v{ver} 安装完成")
                return

            if name == "shadow-tls":
                rel = self.fetch_github_releases("ihciah/shadow-tls", force=True)
                ver = rel.get("stable") or "0.2.25"
                sarch = {
                    "amd64": "x86_64-unknown-linux-musl",
                    "arm64": "aarch64-unknown-linux-musl",
                    "armv7": "armv7-unknown-linux-musleabihf",
                }.get(arch)
                url = f"https://github.com/ihciah/shadow-tls/releases/download/v{ver}/shadow-tls-{sarch}"
                pkg = tdp / "shadow-tls"
                if not self._download_with_mirrors(url, pkg, log):
                    raise RuntimeError("shadow-tls 下载失败")
                shutil.copy2(pkg, "/usr/local/bin/shadow-tls")
                os.chmod("/usr/local/bin/shadow-tls", 0o755)
                log.ok(f"shadow-tls v{ver} 安装完成")
                return

            if name == "wgcf":
                rel = self.fetch_github_releases("ViRb3/wgcf", force=True)
                ver = rel.get("stable") or "2.2.29"
                url = f"https://github.com/ViRb3/wgcf/releases/download/v{ver}/wgcf_{ver}_linux_{arch}"
                pkg = tdp / "wgcf"
                if not self._download_with_mirrors(url, pkg, log):
                    raise RuntimeError("wgcf 下载失败")
                shutil.copy2(pkg, "/usr/local/bin/wgcf")
                os.chmod("/usr/local/bin/wgcf", 0o755)
                log.ok(f"wgcf v{ver} 安装完成")
                return

            if name == "naive":
                req = urllib.request.Request(
                    "https://api.github.com/repos/klzgrad/forwardproxy/releases/latest",
                    headers={"User-Agent": "VLESS-Web/2.0"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    rel_data = json.loads(resp.read().decode("utf-8"))
                pat = "amd64|x86_64" if arch == "amd64" else ("arm64|aarch64" if arch == "arm64" else "armv7")
                dl_url = ""
                for asset in rel_data.get("assets") or []:
                    aname = asset.get("name", "")
                    if "linux" in aname.lower() and re.search(pat, aname, re.I):
                        dl_url = asset.get("browser_download_url", "")
                        break
                if not dl_url:
                    raise RuntimeError("未找到适配当前架构的 NaïveProxy (Caddy) 发布包")
                pkg = tdp / "caddy.tar.xz"
                if not self._download_with_mirrors(dl_url, pkg, log):
                    raise RuntimeError("NaïveProxy (Caddy) 下载失败")
                _safe_extract_tar(pkg, "r:xz", tdp)
                found = next((p for p in tdp.rglob("caddy") if p.is_file()), None)
                if not found:
                    raise RuntimeError("解压后未找到 caddy 二进制")
                shutil.copy2(found, "/usr/local/bin/caddy")
                os.chmod("/usr/local/bin/caddy", 0o755)
                log.ok("NaïveProxy (Caddy) 安装完成")
                return

        raise RuntimeError(f"未知二进制组件: {name}")

    def issue_acme_cert(self, domain: str, log: TaskLogger, email: str = ACME_DEFAULT_EMAIL) -> dict[str, str]:
        domain = validate_hostname(domain, label="域名")
        email = validate_email(email or ACME_DEFAULT_EMAIL)
        cert_dir = self.store.cfg_dir / "certs"
        cert_file = cert_dir / "server.crt"
        key_file = cert_dir / "server.key"
        cert_dir.mkdir(parents=True, exist_ok=True)

        if self.sys.demo_mode:
            log.info(f"[演示模式] 正在为 {domain} 申请 ACME 证书...")
            time.sleep(0.3)
            self.sys.ensure_self_signed_cert(cert_file, key_file, domain)
            self.store._write_text(self.store.cfg_dir / "cert_domain", domain + "\n")
            log.ok(f"[演示模式] 证书申请完成: {domain}")
            return {"domain": domain, "cert": str(cert_file), "key": str(key_file)}

        acme = Path.home() / ".acme.sh" / "acme.sh"
        if not acme.exists():
            log.info("正在安装 acme.sh ...")
            with tempfile.TemporaryDirectory() as td:
                installer_script = Path(td) / "get-acme.sh"
                req = urllib.request.Request("https://get.acme.sh", headers={"User-Agent": "VLESS-Web/2.1"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    installer_script.write_bytes(resp.read())
                rc, out, err = self.sys.run_cmd(
                    ["sh", str(installer_script), f"email={email}"],
                    timeout=90,
                )
            if rc != 0 or not acme.exists():
                raise RuntimeError(f"acme.sh 安装失败: {err or out}")

        log.info(f"使用 standalone 模式为 {domain} 申请证书（请确保 80 端口可用且域名已解析到本机）...")
        self.sys.run_cmd([str(acme), "--set-default-ca", "--server", "letsencrypt"], timeout=30)
        rc, out, err = self.sys.run_cmd(
            [str(acme), "--issue", "-d", domain, "--standalone", "--keylength", "ec-256", "--force"],
            timeout=120,
        )
        if rc != 0 and self.sys.has_ipv6():
            log.info("IPv4 验证未通过，自动尝试 IPv6 (--listen-v6) 模式申请证书...")
            rc, out, err = self.sys.run_cmd(
                [str(acme), "--issue", "-d", domain, "--standalone", "--listen-v6", "--keylength", "ec-256", "--force"],
                timeout=120,
            )
        if rc != 0:
            raise RuntimeError(f"证书签发失败: {err or out}")

        rc, out, err = self.sys.run_cmd(
            [
                str(acme), "--install-cert", "-d", domain, "--ecc",
                "--fullchain-file", str(cert_file),
                "--key-file", str(key_file),
            ],
            timeout=30,
        )
        if rc != 0:
            raise RuntimeError(f"证书安装失败: {err or out}")
        try:
            os.chmod(str(key_file), 0o600)
        except OSError:
            pass
        self.store._write_text(self.store.cfg_dir / "cert_domain", domain + "\n")
        log.ok(f"域名 {domain} 的真实 HTTPS 证书申请并安装成功")
        return {"domain": domain, "cert": str(cert_file), "key": str(key_file)}
