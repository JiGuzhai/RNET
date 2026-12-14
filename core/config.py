"""运行环境解析：数据库 DSN、数据目录、抓包端口、内核后端。"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

#: 默认抓包端口（与 ARTEX 一致）。
DEFAULT_PROXY_PORT = 8788


def resolve_dsn() -> tuple[str, str]:
    """返回 ``(conninfo, 来源说明)``。

    优先级与实际实现一致（见 :func:`rnet.config.postgres_dsn`）::

        RNET_PG_DSN > ARTEX_PG_DSN > config.json 的 database.dsn > database 组件字段

    ``ARTEX_PG_DSN`` 保留是为了兼容原 ARTEX 的部署习惯。
    """
    from rnet.db import dsn

    return dsn()


def resolve_data_dir(param: str = "") -> str:
    """数据目录：``--data-dir`` > ``RNET_DATA_DIR`` > ``./data``。"""
    if param:
        return str(Path(param).expanduser().resolve())
    env = os.environ.get("RNET_DATA_DIR", "")
    if env:
        return str(Path(env).expanduser().resolve())
    return str((Path.cwd() / "data").resolve())


def resolve_proxy_port(param: int = 0) -> int:
    """抓包端口：``--proxy-port`` > ``RNET_TRAFFIC_PORT`` > 8788。"""
    if param:
        return int(param)
    raw = os.environ.get("RNET_TRAFFIC_PORT", "")
    try:
        return int(raw) if raw else DEFAULT_PROXY_PORT
    except ValueError:
        return DEFAULT_PROXY_PORT


# ---------------------------------------------------------------- 内核后端
#: 全局设置键（``settings`` 表）。
KERNEL_BACKEND_SETTING = "kernel_backend"
#: 默认内核后端。
DEFAULT_KERNEL_BACKEND = "norma_python"
#: 可选后端（与 ``rnet.agent.kernel_registry.BACKEND_NAMES`` 保持一致）。
KERNEL_BACKEND_CHOICES: tuple[str, ...] = ("norma_python", "norma_go", "rnet")


def resolve_kernel_backend(db: Any = None, task: Any = None) -> str:
    """解析本次 run 该用哪个内核后端（每次调用都重新读，不缓存）。

    优先级：``RNET_KERNEL_BACKEND`` 环境变量（显式覆盖，兼容旧的
    ``python``/``go`` 取值）> 任务级 ``tasks.kernel_backend`` >
    全局 ``settings.kernel_backend`` > 默认 ``norma_python``。
    """
    from rnet.agent.kernel_registry import resolve_for

    return resolve_for(db, task)


def set_kernel_backend(db: Any, name: str) -> str:
    """把全局默认后端写进 settings 并返回生效值；名字非法抛 ``ValueError``。"""
    from rnet.agent.kernel_registry import list_backends

    key = str(name or "").strip()
    choices = list_backends()
    if key not in choices:
        raise ValueError("未知内核后端: %r（可选: %s）" % (key, ", ".join(choices)))
    db.set_setting(KERNEL_BACKEND_SETTING, key)
    return key

# ---------------------------------------------------------------------------
# 端口探测
# ---------------------------------------------------------------------------
#: 探测 PostgreSQL 时按顺序尝试的端口（含常见自定义端口）。
PG_CANDIDATE_PORTS: tuple[int, ...] = (
    5432,
    55432,
    5433,
    5434,
    5440,
    6432,
    65432,
    55400,
    8000,
)


def parse_dsn(dsn: str) -> dict[str, str]:
    """把 DSN 拆成组件（够用即可，不追求完整 URI 语义）。"""
    from urllib.parse import unquote, urlparse

    parsed = urlparse(str(dsn or ""))
    out = {
        "scheme": parsed.scheme or "postgres",
        "user": unquote(parsed.username or ""),
        "password": unquote(parsed.password or ""),
        "host": parsed.hostname or "127.0.0.1",
        "port": str(parsed.port or 5432),
        "dbname": (parsed.path or "/").lstrip("/") or "",
        "query": parsed.query or "",
    }
    # 允许 host 列表里带逗号（多主机），只取第一个
    if "," in out["host"]:
        out["host"] = out["host"].split(",")[0]
    return out


def build_dsn(parts: dict[str, str], port: str | int | None = None) -> str:
    """从组件重新拼一个 DSN；``port`` 给了就替换。"""
    from urllib.parse import quote

    user = parts.get("user", "")
    password = parts.get("password", "")
    auth = quote(user, safe="")
    if password:
        auth += ":" + quote(password, safe="")
    host = parts.get("host", "127.0.0.1")
    actual_port = str(port if port is not None else parts.get("port", "5432"))
    dbname = parts.get("dbname", "")
    dsn = parts.get("scheme", "postgres") + "://" + (auth + "@" if auth else "")
    dsn += host + ":" + actual_port + "/" + dbname
    query = parts.get("query", "")
    if query:
        dsn += "?" + query
    return dsn


def port_open(host: str, port: int, timeout: float = 0.35) -> bool:
    """TCP 端口能不能连上。"""
    import socket

    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def scan_pg_ports(host: str = "127.0.0.1", *, extra: tuple[int, ...] = ()) -> list[int]:
    """扫出本机在跑 PostgreSQL 的端口（按候选顺序）。"""
    candidates: list[int] = []
    for port in tuple(PG_CANDIDATE_PORTS) + tuple(extra):
        if port not in candidates:
            candidates.append(int(port))
    return [port for port in candidates if port_open(host, port)]


def pick_proxy_port(preferred: int, host: str = "127.0.0.1") -> int:
    """挑一个能监听的抓包端口。

    首选端口被占就交给操作系统随机分配（``0``）。
    """
    if preferred and not port_open(host, preferred):
        return preferred
    return 0

def find_pg_port(host: str = "127.0.0.1", *, extra: tuple[int, ...] = ()) -> int:
    """返回**第一个**能连上的 PostgreSQL 端口；都没有返回 0。

    与 :func:`scan_pg_ports` 的区别：命中即返回，不把候选表全扫一遍
    （每个死端口要等一次 TCP 超时，扫全表纯浪费）。
    """
    seen: set[int] = set()
    for port in tuple(PG_CANDIDATE_PORTS) + tuple(extra):
        port = int(port)
        if port in seen:
            continue
        seen.add(port)
        if port_open(host, port):
            return port
    return 0

# ---------------------------------------------------------------------------
# 本地 PostgreSQL 自动启动
# ---------------------------------------------------------------------------
def project_root() -> str:
    """rnet 项目目录。"""
    import os

    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def display_path(path: Any) -> str:
    """把路径显示成**相对项目根**的形式（项目外的路径原样返回）。

    终端里不该刷出 ``<repo>\\data`` 这种绝对路径：同一份配置换台
    机器就变；显示 ``data`` / ``weap\\bin`` 更短、也更稳定。项目外（例如
    ``D:\\logs`` 或不同盘符）原样返回绝对路径。
    """
    raw = os.path.abspath(str(path or ""))
    root = os.path.abspath(project_root())
    try:
        rel = os.path.relpath(raw, root)
    except ValueError:  # 不同盘符（Windows）
        return raw
    if rel == ".":
        return "."
    if rel == ".." or rel.startswith(".." + os.sep):
        return raw
    return rel.replace(os.sep, "\\") if os.name == "nt" else rel


def load_local_postgres() -> dict[str, str]:
    """读 config.json 里的 ``postgres`` 段（bin / data_dir / port）。

    没有就返回空 dict —— 表示「不知道该从哪起 PG」。
    """
    import json
    import os

    path = os.path.join(project_root(), "config.json")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    block = data.get("postgres") or {}
    if not isinstance(block, dict):
        return {}
    out = {
        "bin": str(block.get("bin") or "").strip(),
        "data_dir": str(block.get("data_dir") or "").strip(),
        "port": str(block.get("port") or "").strip(),
    }
    return out if out["bin"] and out["data_dir"] else {}


def save_local_postgres(*, bin_path: str, data_dir: str, port: int) -> None:
    """把 PG 的位置写进 config.json，下次自动启动用。"""
    import json
    import os

    path = os.path.join(project_root(), "config.json")
    data: dict = {}
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    data["postgres"] = {
        "bin": str(bin_path),
        "data_dir": str(data_dir),
        "port": int(port),
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def discover_postgres() -> dict[str, str]:
    """在本机找一套 PostgreSQL（程序 + 数据目录 + 端口）。

    找法：config 里已写 > 项目附近的 .runtime/pgsql + .pgdata > PATH 里的 postgres。
    """
    import os
    import shutil

    saved = load_local_postgres()
    if saved:
        return saved

    root = project_root()
    candidates = [
        os.path.dirname(os.path.dirname(root)),      # 安装目录的上两级
        os.path.dirname(root),                        # 安装目录的上一级
        root,
    ]
    for base in candidates:
        for bin_dir in (
            os.path.join(base, "artex_trash", ".runtime", "pgsql", "bin"),
            os.path.join(base, ".runtime", "pgsql", "bin"),
            os.path.join(base, "pgsql", "bin"),
        ):
            exe = os.path.join(bin_dir, "postgres.exe")
            if not os.path.isfile(exe):
                exe = os.path.join(bin_dir, "postgres")
            if not os.path.isfile(exe):
                continue
            for data_dir in (
                os.path.join(base, "artex_trash", ".pgdata"),
                os.path.join(base, ".pgdata"),
                os.path.join(base, "pgdata"),
            ):
                if os.path.isdir(data_dir):
                    return {"bin": exe, "data_dir": data_dir, "port": "5432"}

    # 系统安装的 PostgreSQL（Windows 安装包 / Linux 包管理器）
    patterns = (
        r"C:\Program Files\PostgreSQL\*\bin",
        r"C:\Program Files (x86)\PostgreSQL\*\bin",
        "/usr/lib/postgresql/*/bin",
        "/usr/local/pgsql/bin",
    )
    import glob

    for pattern in patterns:
        for bin_dir in sorted(glob.glob(pattern), reverse=True):
            exe = os.path.join(bin_dir, "postgres.exe")
            if not os.path.isfile(exe):
                exe = os.path.join(bin_dir, "postgres")
            if not os.path.isfile(exe):
                continue
            # 数据目录：优先同级 data；没有就留空（只连不自启）
            for data_dir in (
                os.path.join(os.path.dirname(bin_dir), "data"),
                "/var/lib/postgresql/data",
            ):
                if os.path.isdir(data_dir):
                    return {"bin": exe, "data_dir": data_dir, "port": "5432"}
            return {"bin": exe, "data_dir": "", "port": "5432"}

    found = shutil.which("postgres")
    if found:
        return {"bin": found, "data_dir": "", "port": "5432"}
    return {}


def postmaster_pid(data_dir: str) -> int:
    """读 ``postmaster.pid`` 里记录的进程号（没有/非法返回 0）。"""
    import os

    path = os.path.join(str(data_dir or ""), "postmaster.pid")
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            first = handle.readline().strip()
        return int(first)
    except (OSError, ValueError):
        return 0


def pid_alive(pid: int) -> bool:
    """这个进程号还活着吗。"""
    if pid <= 0:
        return False
    try:
        import os

        if os.name == "nt":
            import subprocess

            out = subprocess.run(
                ["tasklist", "/FI", "PID eq " + str(pid), "/NH"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=0x08000000,  # CREATE_NO_WINDOW，不要弹窗
            )
            return str(pid) in (out.stdout or "")
        os.kill(pid, 0)
        return True
    except Exception:  # noqa: BLE001
        return False


def _wait_port(host: str, port: int, seconds: float) -> bool:
    import time

    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if port_open(host, port):
            return True
        time.sleep(0.25)
    return port_open(host, port)


def start_postgres(
    info: dict[str, str], wait_seconds: float = 25.0, host: str = "127.0.0.1"
) -> int:
    """确保本地 PostgreSQL 在跑，返回它监听的端口（失败 0）。

    **只会有一个实例**：
    - 端口已经活着 → 直接返回，什么都不做；
    - ``postmaster.pid`` 存在且进程还活着 → 只等它起来，绝不另起；
    - pid 文件是陈旧的（进程已死） → 清掉再起。
    启动用 ``CREATE_NO_WINDOW``，不会弹控制台窗口。
    """
    import os
    import subprocess
    import time

    exe = str(info.get("bin") or "")
    data_dir = str(info.get("data_dir") or "")
    port = int(info.get("port") or 5432)

    if port_open(host, port):
        return port

    if not exe or not data_dir or not os.path.isdir(data_dir):
        return 0
    if not os.path.isfile(exe):
        return 0

    pid = postmaster_pid(data_dir)
    if pid and pid_alive(pid):
        # 已经有实例在跑（可能是别的端口，或正在启动）——等它，不再拉第二个
        if _wait_port(host, port, wait_seconds):
            return port
        return 0
    if pid:
        # 陈旧 pid 文件，删掉才能起
        try:
            os.remove(os.path.join(data_dir, "postmaster.pid"))
        except OSError:
            pass

    # 进程间互斥：两个 pytex 同时启动时只有一个真正 spawn
    lock_path = os.path.join(data_dir, "..", ".pytex-pg-start.lock")
    lock_path = os.path.abspath(lock_path)
    lock_fd = None
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        # 别人正在起，等着就行
        try:
            age = time.time() - os.path.getmtime(lock_path)
            if age > 120:  # 陈旧的锁
                os.remove(lock_path)
                lock_fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except OSError:
            pass
    except OSError:
        pass

    try:
        if lock_fd is not None:
            if port_open(host, port):  # 拿锁之后再确认一次
                return port
            log_dir = os.path.join(project_root(), "data")
            os.makedirs(log_dir, exist_ok=True)
            log_path = os.path.join(log_dir, "postgres.log")
            out = open(log_path, "ab")
            kwargs: dict = {
                "stdin": subprocess.DEVNULL,
                "stdout": out,
                "stderr": out,
                "close_fds": True,
            }
            if os.name == "nt":
                # CREATE_NO_WINDOW 是关键：不加会弹出控制台窗口
                kwargs["creationflags"] = (
                    subprocess.CREATE_NO_WINDOW
                    | subprocess.CREATE_NEW_PROCESS_GROUP
                )
            else:
                kwargs["start_new_session"] = True
            try:
                subprocess.Popen([exe, "-D", data_dir, "-p", str(port)], **kwargs)
            except OSError:
                return 0
            finally:
                try:
                    out.close()
                except Exception:  # noqa: BLE001
                    pass
        return port if _wait_port(host, port, wait_seconds) else 0
    finally:
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
            try:
                os.remove(lock_path)
            except OSError:
                pass