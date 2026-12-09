"""Core & tool binary installer, GitHub release checker, and ACME cert manager."""

from __future__ import annotations

import hashlib
import hmac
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

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
_MAX_EXTRACT_BYTES = 512 * 1024 * 1024
_MAX_EXTRACT_FILES = 500
_ACME_SH_VERSION = "3.1.7"
_ACME_SH_SCRIPT_SHA256 = "35bf6b947478666be137f938f77c5089954f120798220e6fff390949c5ea5692"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _safe_extract_zip(pkg: Path, dest: Path) -> None:
    dest_resolved = dest.resolve()
    total_bytes = 0
    with zipfile.ZipFile(pkg, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_EXTRACT_FILES:
            raise RuntimeError("压缩包文件数量超限")
        for info in infos:
            target = (dest_resolved / info.filename).resolve()
            if not target.is_relative_to(dest_resolved):
                raise RuntimeError(f"检测到非法压缩包路径: {info.filename}")
            total_bytes += max(0, info.file_size)
            if total_bytes > _MAX_EXTRACT_BYTES:
                raise RuntimeError("压缩包解压体积超限")
        zf.extractall(dest_resolved)


def _safe_extract_tar(pkg: Path, mode: str, dest: Path) -> None:
    dest_resolved = dest.resolve()
    total_bytes = 0
    with tarfile.open(pkg, mode) as tf:
        members = []
        raw_members = tf.getmembers()
        if len(raw_members) > _MAX_EXTRACT_FILES:
            raise RuntimeError("归档文件数量超限")
        for m in raw_members:
            if m.issym() or m.islnk() or m.isdev():
                continue
            target = (dest_resolved / m.name).resolve()
            if not target.is_relative_to(dest_resolved):
                raise RuntimeError(f"检测到非法归档路径: {m.name}")
            total_bytes += max(0, m.size)
            if total_bytes > _MAX_EXTRACT_BYTES:
                raise RuntimeError("归档解压体积超限")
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

    def _fetch_github_asset_sha256(self, repo: str, tag: str, asset_name: str) -> str:
        """Fetch official SHA-256 digest from GitHub Releases API (or official .dgst/.sha256 asset)."""
        url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
        req = urllib.request.Request(url, headers={"User-Agent": "VLESS-Web/3.1", "Accept": "application/vnd.github+json"})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                rel = json.loads(resp.read(512 * 1024).decode("utf-8"))
        except Exception:
            return ""
        assets = rel.get("assets") or []
        for asset in assets:
            if asset.get("name") == asset_name:
                dig = str(asset.get("digest") or "").strip().lower()
                if dig.startswith("sha256:") and re.fullmatch(r"[0-9a-f]{64}", dig[7:]):
                    return dig[7:]
        # Fallback: official .dgst (Xray) or .sha256 / checksums file hosted directly on github.com
        for asset in assets:
            aname = str(asset.get("name") or "")
            dl = str(asset.get("browser_download_url") or "")
            if not dl.startswith("https://github.com/"):
                continue
            if aname in (f"{asset_name}.dgst", f"{asset_name}.sha256", f"{asset_name}.sha256sum"):
                try:
                    dreq = urllib.request.Request(dl, headers={"User-Agent": "VLESS-Web/3.1"})
                    with urllib.request.urlopen(dreq, timeout=12) as resp:
                        txt = resp.read(65536).decode("utf-8", errors="ignore")
                    m = re.search(r"(?:SHA2-256|SHA256)\s*=\s*([0-9a-fA-F]{64})", txt) or re.search(r"\b([0-9a-fA-F]{64})\b", txt)
                    if m:
                        return m.group(1).lower()
                except Exception:
                    pass
        return ""

    def _download_with_mirrors(self, url: str, dest: Path, log: TaskLogger) -> tuple[bool, bool]:
        """Download binary with bounded size. Returns (success, used_third_party_mirror)."""
        mirrors = list(GITHUB_MIRRORS) if url.startswith("https://github.com/") else [""]
        opt_mirror = (os.environ.get("VLESS_GITHUB_MIRROR") or "").strip()
        if opt_mirror and url.startswith("https://github.com/"):
            if opt_mirror.startswith("https://"):
                if not opt_mirror.endswith("/"):
                    opt_mirror += "/"
                if opt_mirror not in mirrors:
                    mirrors.append(opt_mirror)
        for prefix in mirrors:
            full_url = f"{prefix}{url}" if prefix else url
            log.info(f"尝试下载: {full_url}")
            try:
                req = urllib.request.Request(full_url, headers={"User-Agent": "VLESS-Web/3.1"})
                written = 0
                with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > _MAX_DOWNLOAD_BYTES:
                            raise RuntimeError("下载文件体积超过安全上限")
                        out.write(chunk)
                if dest.stat().st_size > 1024:
                    return True, bool(prefix)
            except Exception as exc:
                log.warn(f"下载失败 ({exc}), 尝试下一源...")
        return False, False

    def _verify_integrity(self, pkg: Path, expected_sha256: str, used_mirror: bool, label: str, log: TaskLogger) -> None:
        actual = _sha256_file(pkg)
        if expected_sha256:
            if not hmac.compare_digest(actual.encode("ascii"), expected_sha256.lower().encode("ascii")):
                raise RuntimeError(f"{label} SHA-256 完整性校验失败（期望 {expected_sha256[:16]}...，实际 {actual[:16]}...），已中止安装")
            log.ok(f"{label} SHA-256 完整性校验通过 ({actual[:16]}...)")
            return
        if not used_mirror and os.environ.get("VLESS_ALLOW_UNVERIFIED_DOWNLOAD") == "1":
            log.warn(f"已按环境变量显式放行未校验直连包: {label} ({actual[:16]}...)")
            return
        raise RuntimeError(f"无法获取官方 SHA-256 摘要，已按 fail-closed 策略拒绝安装 {label}")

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

        asset_name = f"Xray-linux-{xarch}.zip"
        url = f"https://github.com/XTLS/Xray-core/releases/download/v{version}/{asset_name}"
        expected_sha = self._fetch_github_asset_sha256("XTLS/Xray-core", f"v{version}", asset_name)
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td) / "xray.zip"
            ok_dl, used_mirror = self._download_with_mirrors(url, pkg, log)
            if not ok_dl:
                raise RuntimeError("Xray-core 下载失败，请检查网络连接")
            self._verify_integrity(pkg, expected_sha, used_mirror, f"Xray-core v{version}", log)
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

        asset_name = f"sing-box-{version}-linux-{sarch}.tar.gz"
        url = f"https://github.com/SagerNet/sing-box/releases/download/v{version}/{asset_name}"
        expected_sha = self._fetch_github_asset_sha256("SagerNet/sing-box", f"v{version}", asset_name)
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td) / "sing-box.tar.gz"
            ok_dl, used_mirror = self._download_with_mirrors(url, pkg, log)
            if not ok_dl:
                raise RuntimeError("Sing-box 下载失败")
            self._verify_integrity(pkg, expected_sha, used_mirror, f"Sing-box v{version}", log)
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
            if name == "wgcf":
                rel = self.fetch_github_releases("ViRb3/wgcf", force=True)
                ver = validate_version_tag(rel.get("stable") or "2.2.29") or "2.2.29"
                asset_name = f"wgcf_{ver}_linux_{arch}"
                url = f"https://github.com/ViRb3/wgcf/releases/download/v{ver}/{asset_name}"
                expected_sha = self._fetch_github_asset_sha256("ViRb3/wgcf", f"v{ver}", asset_name)
                pkg = tdp / "wgcf"
                ok_dl, used_mirror = self._download_with_mirrors(url, pkg, log)
                if not ok_dl:
                    raise RuntimeError("wgcf 下载失败")
                self._verify_integrity(pkg, expected_sha, used_mirror, f"wgcf v{ver}", log)
                shutil.copy2(pkg, "/usr/local/bin/wgcf")
                os.chmod("/usr/local/bin/wgcf", 0o755)
                log.ok(f"wgcf v{ver} 安装完成")
                return

        raise RuntimeError(f"未知二进制组件: {name}")

    def _ensure_acme_deps(self, log: TaskLogger) -> None:
        need_socat = not shutil.which("socat")
        need_cron = not shutil.which("crontab")
        if not need_socat and not need_cron:
            return
        distro = self.sys.detect_distro()
        log.info("正在补齐 ACME 依赖组件 (socat / cron)...")
        if distro in ("debian", "ubuntu"):
            self.sys.run_cmd(["apt-get", "update", "-qq"], timeout=60)
            pkgs = (["socat"] if need_socat else []) + (["cron"] if need_cron else [])
            self.sys.run_cmd(["apt-get", "install", "-y", "-qq", *pkgs], timeout=90)
            if need_cron and shutil.which("systemctl"):
                self.sys.run_cmd(["systemctl", "enable", "--now", "cron"], timeout=15)
        elif distro == "centos":
            pkgs = (["socat"] if need_socat else []) + (["cronie"] if need_cron else [])
            mgr = "dnf" if shutil.which("dnf") else "yum"
            self.sys.run_cmd([mgr, "install", "-y", "-q", *pkgs], timeout=90)
            if need_cron and shutil.which("systemctl"):
                self.sys.run_cmd(["systemctl", "enable", "--now", "crond"], timeout=15)
        elif distro == "alpine":
            pkgs = (["socat"] if need_socat else []) + (["dcron"] if need_cron else [])
            self.sys.run_cmd(["apk", "add", "--no-cache", *pkgs], timeout=60)
            if need_cron and shutil.which("rc-service"):
                self.sys.run_cmd(["rc-update", "add", "dcron", "default"], timeout=10)
                self.sys.run_cmd(["rc-service", "dcron", "start"], timeout=10)

    def issue_acme_cert(self, domain: str, log: TaskLogger, email: str = ACME_DEFAULT_EMAIL) -> dict[str, str]:
        domain = validate_hostname(domain, label="域名")
        email = validate_email(email or ACME_DEFAULT_EMAIL, allow_empty=True)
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

        self._ensure_acme_deps(log)

        acme = Path.home() / ".acme.sh" / "acme.sh"
        if not acme.exists():
            log.info(f"正在安装固定版本 acme.sh v{_ACME_SH_VERSION}（含 SHA-256 校验）...")
            acme_url = f"https://github.com/acmesh-official/acme.sh/archive/refs/tags/{_ACME_SH_VERSION}.tar.gz"
            with tempfile.TemporaryDirectory() as td:
                tdp = Path(td)
                pkg = tdp / "acme.tar.gz"
                ok_dl, _ = self._download_with_mirrors(acme_url, pkg, log)
                if not ok_dl:
                    raise RuntimeError(f"acme.sh v{_ACME_SH_VERSION} 归档下载失败")
                _safe_extract_tar(pkg, "r:gz", tdp)
                acme_src = next((p for p in tdp.rglob("acme.sh") if p.is_file()), None)
                if not acme_src:
                    raise RuntimeError("acme.sh 压缩包结构异常，未找到主脚本")
                actual_sha = _sha256_file(acme_src)
                if not hmac.compare_digest(actual_sha.encode("ascii"), _ACME_SH_SCRIPT_SHA256.encode("ascii")):
                    raise RuntimeError(f"acme.sh 主脚本 SHA-256 校验失败 ({actual_sha[:16]}...)，已中止安装")
                log.ok(f"acme.sh v{_ACME_SH_VERSION} SHA-256 校验通过 ({actual_sha[:16]}...)")
                install_cmd = ["sh", str(acme_src), "--install", "--home", str(acme.parent)]
                if not shutil.which("crontab"):
                    install_cmd.append("--force")
                if email:
                    install_cmd.extend(["--accountemail", email])
                rc, out, err = self.sys.run_cmd(install_cmd, timeout=90, cwd=acme_src.parent)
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

        reload_cmd = "systemctl restart vless-web 2>/dev/null || rc-service vless-web restart 2>/dev/null || true"
        rc, out, err = self.sys.run_cmd(
            [
                str(acme), "--install-cert", "-d", domain, "--ecc",
                "--fullchain-file", str(cert_file),
                "--key-file", str(key_file),
                "--reloadcmd", reload_cmd,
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
