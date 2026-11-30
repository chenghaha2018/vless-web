"""Background task runner with live SSE log streaming."""

from __future__ import annotations

import datetime
import queue
import secrets
import threading
import traceback
from typing import Any, Callable


class TaskLogger:
    """Logger passed into background tasks; broadcasts each line to SSE listeners."""

    def __init__(self, manager: "TaskManager", task_id: str):
        self.manager = manager
        self.task_id = task_id

    def log(self, message: str, level: str = "info") -> None:
        self.manager._append_log(self.task_id, message, level)

    def info(self, message: str) -> None:
        self.log(message, "info")

    def ok(self, message: str) -> None:
        self.log(message, "ok")

    def warn(self, message: str) -> None:
        self.log(message, "warn")

    def error(self, message: str) -> None:
        self.log(message, "error")


class TaskManager:
    """Executes asynchronous server tasks and streams output via SSE."""

    MAX_HISTORY = 50

    def __init__(self):
        self._lock = threading.RLock()
        self._tasks: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        self._subscribers: dict[str, list[queue.Queue]] = {}

    def submit(self, title: str, fn: Callable[[TaskLogger], Any]) -> str:
        task_id = secrets.token_hex(6)
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        task = {
            "id": task_id,
            "title": title,
            "status": "running",
            "created_at": now,
            "finished_at": "",
            "logs": [],
            "result": None,
            "error": "",
        }
        with self._lock:
            self._tasks[task_id] = task
            self._order.append(task_id)
            self._subscribers[task_id] = []
            while len(self._order) > self.MAX_HISTORY:
                old_id = self._order.pop(0)
                if self._tasks.get(old_id, {}).get("status") != "running":
                    self._tasks.pop(old_id, None)
                    self._subscribers.pop(old_id, None)

        logger = TaskLogger(self, task_id)
        logger.info(f"开始任务: {title}")

        def _runner() -> None:
            try:
                res = fn(logger)
                with self._lock:
                    task["status"] = "success"
                    task["result"] = res
                    task["finished_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                logger.ok(f"任务完成: {title}")
            except Exception as exc:
                err_msg = str(exc) or exc.__class__.__name__
                with self._lock:
                    task["status"] = "failed"
                    task["error"] = err_msg
                    task["finished_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                logger.error(f"任务失败: {err_msg}")
                tb = traceback.format_exc().strip().splitlines()
                if tb:
                    logger.log(tb[-1], "error")
            finally:
                self._notify_done(task_id)

        t = threading.Thread(target=_runner, name=f"task-{task_id}", daemon=True)
        t.start()
        return task_id

    def _append_log(self, task_id: str, message: str, level: str) -> None:
        entry = {
            "ts": datetime.datetime.now().strftime("%H:%M:%S"),
            "level": level,
            "msg": str(message),
        }
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return
            task["logs"].append(entry)
            for q in list(self._subscribers.get(task_id, [])):
                try:
                    q.put_nowait(("log", entry))
                except queue.Full:
                    pass

    def _notify_done(self, task_id: str) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return
            payload = {
                "status": task["status"],
                "error": task["error"],
                "result": task["result"],
                "finished_at": task["finished_at"],
            }
            for q in list(self._subscribers.get(task_id, [])):
                try:
                    q.put_nowait(("done", payload))
                except queue.Full:
                    pass

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with self._lock:
            t = self._tasks.get(task_id)
            return dict(t) if t else None

    def list_tasks(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            ids = list(reversed(self._order))[:limit]
            out = []
            for tid in ids:
                t = self._tasks.get(tid)
                if t:
                    out.append({
                        "id": t["id"],
                        "title": t["title"],
                        "status": t["status"],
                        "created_at": t["created_at"],
                        "finished_at": t["finished_at"],
                        "error": t["error"],
                        "log_count": len(t["logs"]),
                    })
            return out

    def subscribe(self, task_id: str) -> tuple[list[dict[str, Any]], queue.Queue | None, dict[str, Any] | None]:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return [], None, None
            backlog = list(task["logs"])
            if task["status"] != "running":
                done_payload = {
                    "status": task["status"],
                    "error": task["error"],
                    "result": task["result"],
                    "finished_at": task["finished_at"],
                }
                return backlog, None, done_payload
            q: queue.Queue = queue.Queue(maxsize=500)
            self._subscribers.setdefault(task_id, []).append(q)
            return backlog, q, None

    def unsubscribe(self, task_id: str, q: queue.Queue) -> None:
        with self._lock:
            subs = self._subscribers.get(task_id)
            if subs and q in subs:
                subs.remove(q)
