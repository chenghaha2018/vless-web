#!/usr/bin/env python3
"""VLESS-Web: Zero-dependency standalone Python 3 multi-protocol proxy Web Panel."""

from __future__ import annotations

import argparse
import json
import os
import sys

from core.auth import AuthManager
from core.config import DEFAULT_CFG_DIR, DEFAULT_PANEL_PORT, PANEL_VERSION
from core.modules import PanelController
from core.server import run_server
from core.storage import DataStore
from core.sysutils import SystemHelper
from core.tasks import TaskManager


def main() -> int:
    parser = argparse.ArgumentParser(description=f"VLESS-Web 独立多协议节点管理面板 v{PANEL_VERSION}")
    parser.add_argument("--host", default=None, help="监听地址 (默认读取 panel.json 或 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help=f"监听端口 (默认 {DEFAULT_PANEL_PORT})")
    parser.add_argument("--base-path", default=None, help="面板安全入口路径，例如 /panel-abc123")
    parser.add_argument("--data-dir", default=None, help=f"数据目录 (Linux 默认 {DEFAULT_CFG_DIR})")
    parser.add_argument("--demo", action="store_true", help="演示模式（不修改宿主机系统服务，适合本地预览与测试）")
    parser.add_argument("--username", default=None, help="首次初始化时的管理员用户名")
    parser.add_argument("--password", default=None, help="首次初始化时的管理员密码")
    parser.add_argument("--reset-password", default=None, help="重置管理员密码后退出")
    parser.add_argument("--reset-password-stdin", action="store_true", help="从标准输入安全读取新密码并重置后退出")
    parser.add_argument("--show-info", action="store_true", help="显示面板端口、入口路径与用户名后退出")
    parser.add_argument("--sync-traffic", action="store_true", help="同步 Xray 用户流量并退出 (供 cron 调用)")
    parser.add_argument("--check-expire", action="store_true", help="检查用户到期与按月重置并退出 (供 cron 调用)")
    args = parser.parse_args()

    demo_mode = bool(args.demo or os.name == "nt")
    data_dir = args.data_dir or (os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_data") if demo_mode else DEFAULT_CFG_DIR)

    if args.reset_password or args.reset_password_stdin:
        new_pw = args.reset_password
        if args.reset_password_stdin:
            new_pw = sys.stdin.readline().rstrip("\r\n")
        if not new_pw or len(new_pw) < 8:
            print("错误: 新密码长度不能少于 8 位", file=sys.stderr)
            return 1
        store = DataStore(data_dir, demo_mode=demo_mode)
        auth = AuthManager(store, init_overrides={"force_reset_password": new_pw})
        info = auth.get_public_settings()
        print(f"管理员 [{info['username']}] 密码已重置成功，所有旧登录会话已立即失效。")
        return 0

    if args.show_info:
        store = DataStore(data_dir, demo_mode=demo_mode)
        auth = AuthManager(store)
        print(json.dumps(auth.get_public_settings(), ensure_ascii=False, indent=2))
        return 0

    if args.sync_traffic or args.check_expire:
        store = DataStore(data_dir, demo_mode=demo_mode)
        sys_helper = SystemHelper(demo_mode=demo_mode)
        ctrl = PanelController(store, sys_helper, TaskManager())
        if args.sync_traffic:
            print(json.dumps(ctrl.sync_traffic(reset_counters=True), ensure_ascii=False))
        if args.check_expire:
            print(json.dumps(ctrl.check_expiry_and_monthly_reset(), ensure_ascii=False))
        return 0

    run_server(
        cfg_dir=data_dir,
        host=args.host,
        port=args.port,
        base_path=args.base_path,
        demo_mode=demo_mode,
        init_username=args.username,
        init_password=args.password,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
