"""运行时装配：数据库 + 任务注册表 + 引擎 + 抓包代理。

对应原 ``create_app`` 里那几行构造，只是没有 HTTP。``Runtime`` 同时扮演
"宿主"角色——工具层会向它要 ``pg()`` / ``traffic`` / ``manager``。
"""

from __future__ import annotations

import logging
import os
import sys
import time
from typing import Any, Iterator

from . import config

log = logging.getLogger(__name__)


class StartupError(RuntimeError):
    """启动阶段的可预期失败（配置缺失、数据库连不上）。

    入口（console / dashboard / watcher / pytex）捕获它只打印一行，不抛栈 ——
    这类问题用户看一眼就能改，堆栈纯噪音。
    """


#: 本机主机名；只有这些才允许自动拉起/扫描本地 PostgreSQL。
_LOCAL_HOSTS = frozenset({"", "127.0.0.1", "localhost", "::1"})

#: 项目根下的配置文件（first_setup.py 写入这里）。
CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json")


def launch_failure_text(task: Any, reason: str) -> str:
    """启动失败的统一提示（含下一步命令）。"""
    try:
        tid = int(getattr(task, "id", 0) or 0)
    except (TypeError, ValueError):
        tid = 0
    reason = str(reason or "")
    if reason == "no_scope":
        return (
            "任务 t%d 已创建但未设置范围。\n"
            "  scope add t%d root_domain <域名>\n"
            "  resume t%d"
        ) % (tid, tid, tid)
    if reason == "no_llm":
        try:
            from rnet.build_profile import LOCKED_BUILD

            hint = (
                "  运行 first_setup.py 填入分发的 API key"
                if LOCKED_BUILD
                else "  python first_setup.py  或  python pytex.py llm add"
            )
        except Exception:  # noqa: BLE001
            hint = "  python first_setup.py  或  python pytex.py llm add"
        return (
            "任务 t%d 已创建但未启动：未配置 LLM。\n%s\n  然后 resume t%d"
        ) % (tid, hint, tid)
    if reason == "kernel_unavailable":
        return (
            "任务 t%d 已创建但未启动：内核后端不可用。\n"
            "  python pytex.py kernel list   # 切换可用后端后 resume t%d"
        ) % (tid, tid)
    if reason == "admission":
        return (
            "任务 t%d 已创建，但已达并发上限/前方有排队任务，暂未启动。\n"
            "  稍后用 resume t%d 继续"
        ) % (tid, tid)
    if reason == "store_missing":
        return "任务 t%d 已创建但探索存储缺失，未启动；运行 pytex.py doctor 检查库结构" % tid
    return "任务 t%d 已创建但未启动（%s）" % (tid, reason or "-")


def _weapon_state(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("state") or ("installed" if item.get("installed") else "missing"))
    return str(getattr(item, "state", "") or "missing")


def _weapon_exists(item: Any, root: str) -> bool:
    """按 weap 的文件规则判断武器是否真的存在（不跑二进制）。"""
    from pathlib import Path

    if isinstance(item, dict):
        source = str(item.get("source") or "")
        raw_path = str(item.get("path") or "")
    else:
        source = str(getattr(item, "source", "") or "")
        raw_path = str(getattr(item, "path", "") or "")
    if source == "pypi:impacket":
        return (Path(root) / ".venv" / "Scripts" / "secretsdump.py").is_file()
    if not raw_path:
        return True  # 能力行（host-layer）没有文件
    path = Path(raw_path)
    if not path.is_absolute():
        path = Path(root) / "weap" / path
    return path.is_file()


def reconcile_weapon_states(db: Any) -> int:
    """把文件已不存在的武器状态降为 missing；不动用户 enabled 开关。

    迁移种子把 impacket/ffuf/nmap/httpx 写成 installed，但全新克隆没有
    ``weap/bin``。启动/doctor 各跑一次，避免横幅把缺失武器算成可用。
    """
    if db is None:
        return 0
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        items = list(db.list_weapons() or [])
    except Exception as exc:  # noqa: BLE001
        log.debug("reconcile weapons: list failed: %s", exc)
        return 0
    changed = 0
    for item in items:
        if isinstance(item, dict):
            name = str(item.get("name") or "")
        else:
            name = str(getattr(item, "name", "") or "")
        if not name:
            continue
        state = _weapon_state(item)
        if state == "missing":
            continue
        if _weapon_exists(item, root):
            continue
        try:
            mark = getattr(db, "mark_weapon_missing", None)
            if callable(mark):
                mark(name)
            else:
                # 兜底：直接写 state，保留 enabled 开关（不走状态机）。
                db.exec(
                    "UPDATE weapon_nodes SET state='missing', updated_at=now() WHERE name=%s",
                    (name,),
                )
            changed += 1
        except Exception as exc:  # noqa: BLE001 - 必须留下原因，不能静默吞
            log.warning("reconcile weapons: %s -> missing 失败: %s", name, exc)
    if changed:
        log.info("reconcile weapons: %d 项文件不存在 -> missing", changed)
    return changed


def startup_issues(rt: Any = None, *, env: bool = True) -> list[str]:
    """首次运行体检：只返回缺项，全通过返回空列表。

    ``env=True`` 时检查项目 venv 与 config.json；``rt`` 非空时再检查
    PostgreSQL / schema / LLM / 武器。
    """
    issues: list[str] = []
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if env:
        venv = os.path.realpath(os.path.join(root, ".venv"))
        exe = os.path.realpath(sys.executable)
        if not exe.startswith(venv + os.sep):
            issues.append("项目 venv 不存在：python -m venv .venv 后 pip install -r requirements.txt")
        if not os.path.exists(CONFIG_PATH):
            issues.append("缺少 config.json：cp config.example.json config.json 并填 database.dsn")
    if rt is None:
        return issues

    db = getattr(rt, "db", None)
    try:
        db.fetch_val("SELECT 1")
    except Exception as exc:  # noqa: BLE001
        issues.append("PostgreSQL 未连接：检查 database.dsn，或运行 python first_setup.py")
        log.debug("health: pg check failed: %s", exc)
        return issues

    try:
        report = schema_report(db)
        if "missing tables: -" not in report or "missing columns: -" not in report:
            issues.append("库结构不完整：运行 pytex.py doctor 查看，或 python first_setup.py")
    except Exception as exc:  # noqa: BLE001
        issues.append("库结构不完整：运行 pytex.py doctor 查看，或 python first_setup.py")
        log.debug("health: schema check failed: %s", exc)

    profile = None
    try:
        profile = db.active_profile()
    except Exception as exc:  # noqa: BLE001
        log.debug("health: active_profile failed: %s", exc)
    api_key = getattr(profile, "api_key", "") if profile is not None else ""
    if not api_key:
        try:
            from rnet.build_profile import LOCKED_BUILD

            if LOCKED_BUILD:
                issues.append("未配置 LLM：运行 first_setup.py 填入分发的 API key")
            else:
                issues.append("未配置 LLM：运行 python first_setup.py 或 pytex.py llm add")
        except Exception:  # noqa: BLE001
            issues.append("未配置 LLM：运行 python first_setup.py 或 pytex.py llm add")

    try:
        weapons = list(db.list_weapons() or [])
        states = [_weapon_state(item) for item in weapons]
        if not any(state in ("installed", "verified", "disabled") for state in states):
            issues.append("武器未安装：python weap/install.py（可选，不装则只有 Bash/curl）")
    except Exception as exc:  # noqa: BLE001
        log.debug("health: weapons check failed: %s", exc)
    return issues


def health_lines(rt: Any = None, *, env: bool = True, limit: int = 4) -> str:
    """体检输出：最多 ``limit`` 条缺项 + 一行「下一步」；全通过返回空串。"""
    issues = startup_issues(rt, env=env)
    if not issues:
        return ""
    next_steps = []
    for issue in issues:
        if "venv" in issue:
            next_steps.append("python -m venv .venv && pip install -r requirements.txt")
        elif "config.json" in issue:
            next_steps.append("cp config.example.json config.json（Windows: copy）")
        elif "PostgreSQL" in issue:
            next_steps.append("python first_setup.py")
        elif "库结构" in issue:
            next_steps.append("python first_setup.py")
        elif "LLM" in issue:
            next_steps.append("python first_setup.py")
        elif "武器" in issue:
            next_steps.append("python weap/install.py（可选）")
    lines = ["[!] " + issue for issue in issues[:limit]]
    lines.append("下一步：" + (next_steps[0] if next_steps else "运行 python pytex.py doctor"))
    return "\n".join(lines)


def _weapons_step_detail(db: Any = None) -> str:
    """启动横幅的 weapons 步骤：数量 + bin 路径 + 每个可用武器一行。"""
    import json

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bin_dir = os.path.join(root, "weap", "bin")
    manifest_path = os.path.join(root, "weap", "manifest.json")
    items: list[dict[str, Any]] = []
    if db is not None:
        try:
            items = list(db.list_weapons())
        except Exception:  # noqa: BLE001 - 旧库/未迁移时回落导出物
            items = []
    if not items:
        try:
            with open(manifest_path, encoding="utf-8") as handle:
                manifest = json.load(handle)
        except (OSError, ValueError):
            manifest = []
        raw = manifest if isinstance(manifest, list) else []
        for item in raw:
            if not isinstance(item, dict):
                continue
            copied = dict(item)
            copied.setdefault("state", "installed" if item.get("installed") else "missing")
            items.append(copied)
    weapons = [
        item
        for item in items
        if str(item.get("state") or "missing") in ("installed", "verified", "disabled")
    ]
    shown_bin = config.display_path(bin_dir)
    if not weapons:
        return "0 weapons  " + shown_bin + "（可用 pytex weap install 安装）"
    lines = ["%d weapons  %s" % (len(weapons), shown_bin)]
    from . import term as termlib

    width = termlib.term_width()
    for item in weapons:
        name = str(item.get("name") or "").strip()
        state = str(item.get("state") or "")
        enabled = item.get("enabled")
        if enabled is None:
            enabled = state != "disabled"
        status = "disabled" if (not bool(enabled) or state == "disabled") else "available"
        summary = str(item.get("summary") or "").strip()
        if bool(item.get("host_layer")):
            line = "       %-10s %-11s %-12s %s" % (name, status, "host-layer", summary)
        else:
            line = "       %-10s %-11s %s" % (name, status, summary)
        lines.append(termlib.truncate(line, width))
    return "\n".join(lines)


#: 连库超时（秒）—— 端口活着但服务异常时也别等太久。
#: 2 秒足够判断本机/同网段，"不可达主机"也能在 3 秒内给出结论。
CONNECT_TIMEOUT = 1

#: 刚拉起的 PostgreSQL 需要等它恢复完；其余情况快速失败，别让用户白等。
STARTUP_WAIT_SECONDS = 25.0
QUICK_FAIL_SECONDS = 2.5


def _with_connect_timeout(dsn: str) -> str:
    """给 DSN 补 ``connect_timeout``（已有就不动）。"""
    if "connect_timeout=" in dsn:
        return dsn
    return dsn + ("&" if "?" in dsn else "?") + "connect_timeout=" + str(CONNECT_TIMEOUT)


def _open(dsn: str) -> Any:
    from rnet.db import open_db

    return open_db(dsn)


def _probe_ready(
    dsn: str, timeout: float = 25.0, *, quiet: bool = False, single_attempt: bool = False
) -> tuple[bool, str]:
    """轻量探就绪：直接 psycopg 连一次。返回 ``(就绪, 最后一条错误)``。

    比 ``open_db`` 便宜得多 —— ``open_db`` 走连接池，PG 还在恢复数据目录时
    它内部会慢慢退避重试，一拖就是十几秒。这里每 0.3 秒试一次，就绪即返回。
    """
    import time

    import psycopg

    deadline = time.monotonic() + timeout
    started_at = time.monotonic()
    next_notice = 2.0
    last_error = ""
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(dsn, connect_timeout=2):
                return True, ""
        except Exception as exc:  # noqa: BLE001 - 还没就绪
            text = str(exc).strip()
            last_error = (text.splitlines()[0][:200] if text else type(exc).__name__)
            if single_attempt:
                return False, last_error
            waited = time.monotonic() - started_at
            if not quiet and waited >= next_notice:
                print("  等待 PostgreSQL 就绪 … " + str(int(waited)) + "s", flush=True)
                next_notice += 2.0
            time.sleep(0.3)
    return False, last_error


def _open_with_patience(
    dsn: str, seconds: float = 25.0, *, quiet: bool = False, single_attempt: bool = False
) -> tuple[Any, str]:
    """等 PG 就绪再 open_db。返回 ``(db 或 None, 最后一条错误)``。"""
    ready, detail = _probe_ready(
        dsn, seconds, quiet=quiet, single_attempt=single_attempt
    )
    if not ready:
        return None, detail
    from rnet.db.db import SchemaError

    try:
        return _open(dsn), ""
    except SchemaError:
        # 库结构问题不是「连不上」，交给 open_database 原样转成一行提示。
        raise
    except Exception as exc:  # noqa: BLE001
        text = str(exc).strip()
        log.info("连库失败: %s", text[:200])
        return None, (text.splitlines()[0][:200] if text else type(exc).__name__)


def _emit(on_notice: Any, text: str) -> None:
    """启动期提示行：有回调就交给它（Startup 会缓冲），否则直接打印。"""
    if on_notice is not None:
        try:
            on_notice(text)
            return
        except Exception:  # noqa: BLE001
            pass
    print("  " + str(text), flush=True)


def _start_local_postgres(info: dict[str, str], host: str) -> tuple[int, str]:
    """确保本机 PG 在跑，返回 ``(端口, 一行说明)``。

    三种情况日志必须能区分、不矛盾：

    - 实例本来就在跑 → ``port 5432 already running``
    - 本次真的拉起来了 → ``started local instance on 5432``
    - 起不来（没有 bin / data_dir） → ``(0, "")``，调用方继续扫端口
    """
    port = int(info.get("port") or 5432)
    already = config.port_open(host, port)
    if not already:
        try:
            pid = config.postmaster_pid(str(info.get("data_dir") or ""))
            already = bool(pid) and config.pid_alive(pid)
        except Exception:  # noqa: BLE001
            already = False
    started = config.start_postgres(info, host=host)
    if not started:
        return 0, ""
    if already:
        return started, "port %d already running" % started
    note = "started local instance on %d" % started
    data_dir = str(info.get("data_dir") or "")
    if data_dir:
        note += "   data_dir " + data_dir
    return started, note


def _schema_expected_tables() -> list[str]:
    """期望存在的表：schema.sql 的 CREATE TABLE + 代码建的表。

    迁移记录表 ``schema_migrations`` 不计入（它属于迁移机制，不是业务表），
    单独由 ``migrations applied`` 一行展示。
    """
    import re

    from rnet.db.db import schema_sql

    names = re.findall(
        r"CREATE TABLE IF NOT EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)", schema_sql()
    )
    # 这两张**不在 schema.sql 里**，由 db.py 建（计量/记录）。
    names.extend(["llm_usage", "llm_records"])
    # 记忆系统底层：只在 migrations/004_memory.sql 里建，schema.sql 保持不动。
    names.extend(
        [
            "memory_nodes",
            "memory_edges",
            "memory_items",
            "memory_injections",
            "hippo_cursor",
        ]
    )
    return names


def schema_report(db: Any = None) -> str:
    """诊断库结构：期望/实际表数、缺表、缺列、已应用迁移。

    ``python -c "from core.runtime import schema_report; print(schema_report())"``
    或 ``python pytex.py doctor``。只连库，不启动代理/引擎。
    """
    from rnet.db.db import MIGRATION_TABLE, REQUIRED_SCHEMA

    own = db is None
    if own:
        db, _source = open_database(*config.resolve_dsn())
    try:
        try:
            reconcile_weapon_states(db)
        except Exception as exc:  # noqa: BLE001 - 诊断不应被武器对账拖垮
            log.debug("schema_report: weapon reconcile failed: %s", exc)
        present = {
            str(row[0])
            for row in db.fetch_all(
                "SELECT tablename FROM pg_tables WHERE schemaname='public'"
            )
        }
        expected = _schema_expected_tables()
        missing_tables = [name for name in expected if name not in present]

        columns: dict[str, set[str]] = {}
        for table, column in db.fetch_all(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema='public'"
        ):
            columns.setdefault(str(table), set()).add(str(column))
        missing_columns = [
            "%s.%s" % (table, column)
            for table, wanted in REQUIRED_SCHEMA.items()
            for column in wanted
            if column not in columns.get(table, set())
        ]

        try:
            applied = [
                str(row[0])
                for row in db.fetch_all(
                    "SELECT version FROM " + MIGRATION_TABLE + " ORDER BY version"
                )
            ]
        except Exception:  # noqa: BLE001 - 老库还没有迁移记录表
            applied = []

        return "\n".join(
            [
                "tables: %d expected / %d present"
                % (len(expected), len([n for n in expected if n in present])),
                "missing tables: " + (", ".join(missing_tables) or "-"),
                "missing columns: " + (", ".join(missing_columns) or "-"),
                "migrations applied: " + (", ".join(applied) or "-"),
            ]
        )
    finally:
        if own:
            try:
                db.close()
            except Exception:  # noqa: BLE001
                pass


def _traffic_listen_addr(traffic: Any) -> str:
    """MITM 代理的**实际监听地址**（仅用于展示）。

    ``traffic.proxy_addr`` 表示「agent 该用的代理」（抓包关时是全局出口或空），
    不是监听地址；``port=0`` 时真实端口只在 ``RecordingProxy.addr`` 里。
    拿不到时返回 ``"auto"``（端口由系统分配但读不到），没起代理返回 ``""``。
    """
    if traffic is None:
        return ""
    proxy = getattr(traffic, "proxy", None)
    for candidate in (getattr(proxy, "addr", ""), getattr(traffic, "_addr", "")):
        text = str(candidate or "").strip()
        if text and not text.endswith(":0"):
            return text
    return "auto"


def _short_source(source: str) -> str:
    """把配置来源压成 config.json / env 这类短名。"""
    text = str(source or "")
    if "环境变量" in text:
        return "env "
    if "配置文件" in text:
        return "config.json"
    return text[:60] or "-"


def open_database(
    conninfo: str,
    source: str,
    *,
    auto_start: bool = True,
    on_step: Any = None,
    on_notice: Any = None,
) -> tuple[Any, str]:
    """连数据库；只有「代管实例 host:port 与 DSN 完全一致」时才允许自启/建库。

    规则（发布前收紧，避免 DSN 写错端口时静默连到另一个实例）：

    - config.json 有 ``postgres`` 段（bin+data_dir）→ 代管模式；
    - 代管模式下，DSN host 必须是本机且 port == ``postgres.port``，才允许
      auto_start 与 ``ensure_database``；端口不一致直接报错，不切换、不建库；
    - DSN 指向非本机 host → 完全按外部连接处理，不代管；
    - 没有 ``postgres`` 段 → 完全外部连接，只连接、不自动拉起、不建库；
    - 失败抛 :class:`StartupError`，入口打印一行即可，不抛栈。
    """
    parts = config.parse_dsn(conninfo)
    host = parts.get("host", "127.0.0.1")
    current = int(parts.get("port", "5432") or 5432)
    is_local = host in _LOCAL_HOSTS

    # 代管模式只看 config.json 的 postgres 段；不再做“项目附近自动发现”。
    managed = config.load_local_postgres() if auto_start else {}
    managed_port = int(managed.get("port") or 5432) if managed else 0
    managed_ok = bool(managed) and is_local and current == managed_port
    if managed and is_local and current != managed_port:
        raise StartupError(
            "database.dsn 指向 %s:%d，但本机代管 PostgreSQL 在 %d；"
            "请修正 config.json 的 database.dsn，或清空 postgres 段改为外部连接"
            % (host, current, managed_port)
        )

    # 先用 TCP 探测（0.35s 一次）筛掉死端口。直接连库不行：端口被系统保留段
    # 占用时 Windows 是丢包不回应，psycopg 会一直等到默认超时，看起来像卡死。
    candidates = [current]
    started_here = False
    initial_open = config.port_open(host, current)
    if not initial_open:
        if managed_ok:
            # 只有代管实例允许拉起；端口不一致在函数开头已经报错。
            started, note = _start_local_postgres(managed, host)
            if not started:
                raise StartupError(
                    "数据库连不上：%s:%d（本机代管 PostgreSQL 启动失败；"
                    "检查 config.json 的 postgres.bin/data_dir，或清空 postgres 段改为外部连接）"
                    % (host, current)
                )
            _emit(on_notice, note)
            started_here = True
            if started != current:
                parts = dict(parts, port=str(started))
                candidates = [started]
        else:
            if on_step:
                on_step("postgres", "%s:%s unreachable" % (host, current), ok=False)

    # initial_open 是「启动前」的快照：本机实例刚被拉起来时它还是 False，
    # 这里必须重新探一次，否则会跳过 ensure_database 建库、白白多等一轮超时。
    if started_here:
        initial_open = config.port_open(host, candidates[0])

    reachable = initial_open if candidates[0] == current else config.port_open(host, candidates[0])
    if on_step and reachable:
        on_step(
            "postgres",
            "%s:%s reachable" % (parts.get("host", "127.0.0.1"), candidates[0]),
        )

    last_error = ""
    for port in candidates:
        candidate = _with_connect_timeout(config.build_dsn(parts, port))
        port_open_now = initial_open if port == current else config.port_open(host, port)
        # 端口都不通就别再花一次连接超时去试 psycopg：Windows 上连不可达地址
        # 固定要 ~2s，而结论在 TCP 探测阶段就已经确定了。
        if not port_open_now and not started_here:
            last_error = "端口 %s:%s 不可达" % (host, port)
            continue
        # 只有代管实例且端口一致才允许自动建库；外部连接绝不 CREATE DATABASE。
        if port_open_now and managed_ok:
            try:
                from rnet.db.db import ensure_database

                ensure_database(candidate)
            except Exception as exc:  # noqa: BLE001 - best-effort，下面连接会报真因
                log.info("ensure_database 失败: %s", str(exc).strip().splitlines()[0][:200])
        # 刚拉起的实例要等它恢复完；其余情况 2.5 秒内连不上就报错，
        # 别让「库名写错 / 端口写错」白等半分钟。
        from rnet.db.db import SchemaError

        try:
            db, detail = _open_with_patience(
                candidate,
                STARTUP_WAIT_SECONDS if started_here else QUICK_FAIL_SECONDS,
                quiet=not started_here,
                # 非自启场景只试一次：健康的 PG 一次就通，不通用重试也没用，
                # 只会让「不可达主机」多等一个连接超时。
                single_attempt=not started_here,
            )
        except SchemaError as exc:
            raise StartupError(str(exc)) from exc
        if db is None:
            last_error = detail or ("连不上 " + host + ":" + str(port))
            continue
        if port != current:
            _emit(on_notice, "port %s unreachable, switched to %s" % (current, port))
            source += " (端口自动切到 " + str(port) + ")"
        return db, source

    raise StartupError(
        "数据库连不上：" + host + ":" + str(current)
        + ("（" + last_error + "）" if last_error else "")
        + "。请确认 PostgreSQL 在跑、库名/账号正确，或跑 python first_setup.py 重新配置"
    )



class Runtime:
    """一个 CLI 会话的全部运行时依赖。

    用法::

        with Runtime(data_dir="data") as rt:
            task = rt.new_task("扫一下 example.com")
            rt.follow(task)
    """

    def __init__(
        self,
        *,
        data_dir: str = "",
        with_proxy: bool = True,
        proxy_port: int = 0,
        verbose: bool = False,
        auto_start_pg: bool = True,
        on_step: Any = None,
        on_notice: Any = None,
    ) -> None:
        self.data_dir = config.resolve_data_dir(data_dir)
        self.with_proxy = with_proxy
        self.proxy_port = config.resolve_proxy_port(proxy_port)
        self.verbose = verbose
        #: 找不到 PostgreSQL 时是否自动拉起本机实例。
        self.auto_start_pg = auto_start_pg
        self.db: Any = None
        self.manager: Any = None
        self.engine: Any = None
        self.traffic: Any = None
        self._dsn_source = ""
        #: 启动阶段回调 (name, detail, ok=True)
        self._on_step = on_step
        #: 启动期普通提示行回调（与 on_step 一起缓冲/丢弃）
        self._on_notice = on_notice

    # ---------------------------------------------------------------- 生命周期

    def _step(self, name: str, detail: str, *, ok: bool = True) -> None:
        if self._on_step:
            try:
                self._on_step(name, detail, ok=ok)
            except Exception:  # noqa: BLE001
                pass

    def __enter__(self) -> "Runtime":
        logging.basicConfig(
            level=logging.DEBUG if self.verbose else logging.WARNING,
            format="%(asctime)s %(levelname)-5s %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        )
        os.makedirs(self.data_dir, exist_ok=True)
        self._step("data", config.display_path(self.data_dir))

        try:
            conninfo, source = config.resolve_dsn()
        except Exception as exc:  # noqa: BLE001 - 配置缺失属于可预期启动失败
            raise StartupError(str(exc)) from exc
        self._step("config", _short_source(source))
        self.db, source = open_database(
            conninfo,
            source,
            auto_start=self.auto_start_pg,
            on_step=self._on_step,
            on_notice=self._on_notice,
        )
        self._dsn_source = source
        # open_db 的启动对账结果：孤儿任务暂停/超时，必须在横幅里提示。
        orphan = getattr(self.db, "orphan_report", None) or {}
        paused_ids = [int(x) for x in (orphan.get("paused") or [])]
        timeout_ids = [int(x) for x in (orphan.get("timeout") or [])]
        if paused_ids:
            _emit(
                self._on_notice,
                "%d 个任务处于中断状态：%s，用 resume 继续"
                % (len(paused_ids), "、".join("#%d" % i for i in paused_ids)),
            )
        if timeout_ids:
            _emit(
                self._on_notice,
                "%d 个任务因进程退出且已过 deadline 已标为 timeout：%s"
                % (len(timeout_ids), "、".join("#%d" % i for i in timeout_ids)),
            )
        parts = config.parse_dsn(conninfo)
        # 武器开关闸门：agent 的 Bash 工具执行前查询 weapons.enabled，
        # 被用户关闭的武器（weap config）直接拒绝。CLI 手工命令不经过这里。
        try:
            from rnet.kernel.tools.shell import set_weapon_guard
            from rnet.server.weapon_guard import make_weapon_guard

            set_weapon_guard(make_weapon_guard(self.db))
        except Exception as exc:  # noqa: BLE001 - 闸门装不上不能挡住启动
            log.warning("武器开关闸门初始化失败: %s", exc)
        # 用服务端实际值而不是 DSN 里写的：端口自动切换后 DSN 还是旧端口，
        # 横幅却写「switched to 5432」会自相矛盾。
        try:
            dbname = str(self.db.fetch_val("SELECT current_database()") or "?")
            port = str(self.db.fetch_val("SELECT inet_server_port()") or "?")
        except Exception:  # noqa: BLE001 - 查询失败就退回 DSN 字段
            dbname = str(parts.get("dbname", "?"))
            port = str(parts.get("port", "5432"))
        self._step(
            "database",
            "%s on %s:%s" % (dbname, parts.get("host", "127.0.0.1"), port),
        )

        from rnet.server.manager import Manager
        from rnet.server.engine import Engine

        self.manager = Manager(self.db)
        try:
            self.manager.load_existing()
        except Exception as exc:  # noqa: BLE001 - 老库可能缺列，不该挡住 CLI
            log.warning("加载已有任务失败: %s", exc)
        self.engine = Engine(self.manager, data_dir=self.data_dir)

        try:
            agents = len(self.db.list_agents() or [])
            tools = len(self.db.list_tools() or [])
            mcp = len(self.db.list_mcp() or [])
            self._step("agents", "%d agents  %d tools  %d mcp" % (agents, tools, mcp))
        except Exception as exc:  # noqa: BLE001
            self._step("agents", "load failed: " + str(exc)[:80], ok=False)

        try:
            reconcile_weapon_states(self.db)
        except Exception as exc:  # noqa: BLE001 - 对账失败不能挡住启动
            log.debug("reconcile weapons at startup failed: %s", exc)
        try:
            self._step("weapons", _weapons_step_detail(self.db))
        except Exception as exc:  # noqa: BLE001 - 武器清单不能挡住启动
            self._step("weapons", "load failed: " + str(exc)[:80], ok=False)

        if self.with_proxy:
            self.start_proxy()
        return self

    def _open_db(self, conninfo: str, source: str) -> tuple[Any, str]:
        return open_database(conninfo, source, auto_start=self.auto_start_pg)
    def __exit__(self, *exc_info: Any) -> None:
        self.stop_proxy()
        engine = self.engine
        if engine is not None:
            for name in ("shutdown", "close", "stop_all"):
                fn = getattr(engine, name, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:  # noqa: BLE001
                        pass
                    break
        if self.db is not None:
            try:
                self.db.close()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------ 宿主接口
    def pg(self) -> Any:
        """工具层向宿主取 DB 的约定方法。"""
        return self.db

    # 有的工具用 ``.db`` 属性而不是 ``pg()``
    @property
    def work_dir(self) -> str:
        return self.data_dir

    # ---------------------------------------------------------------- 抓包
    def start_proxy(self) -> Any:
        """启动 MITM 录包代理；失败只警告（不阻止 CLI 用）。"""
        try:
            from rnet.traffic.service import TrafficService

            traffic_dir = os.path.join(self.data_dir, "traffic")
            port = config.pick_proxy_port(self.proxy_port)
            if port != self.proxy_port:
                log.info("抓包端口 %s 被占用，改由系统分配", self.proxy_port)
            traffic = TrafficService(traffic_dir, addr="127.0.0.1:" + str(port))
            if self.db is not None:
                traffic.set_enabled_source(
                    lambda: bool(self.db.get_bool("traffic_capture", False))
                )
                try:
                    raw, _ok = self.db.get_setting("global_proxy")
                    if str(raw or "").strip():
                        traffic.set_upstream_proxy(str(raw).strip())
                except Exception:  # noqa: BLE001
                    pass
            traffic.start()
            self.traffic = traffic
            # 展示实际监听端口：占用了首选端口时走系统分配（port=0），
            # traffic._addr 仍是 "127.0.0.1:0"，必须读 RecordingProxy.addr。
            real_addr = _traffic_listen_addr(traffic)
            self._step(
                "proxy",
                real_addr + "   capture " + ("on" if traffic.capture_enabled else "off"),
            )
            for holder, attr in ((self.manager, "traffic"), (self.engine, "traffic")):
                if holder is not None:
                    try:
                        setattr(holder, attr, traffic)
                    except Exception:  # noqa: BLE001
                        pass
            return traffic
        except Exception as exc:  # noqa: BLE001 - 抓包失败不该挡住任务
            log.warning("抓包代理启动失败（按直连处理）: %s", exc)
            return None

    def stop_proxy(self) -> None:
        if self.traffic is None:
            return
        try:
            self.traffic.close()
        except Exception:  # noqa: BLE001
            pass
        self.traffic = None

    @property
    def proxy_addr(self) -> str:
        return str(getattr(self.traffic, "proxy_addr", "") or "")

    def proxy_listen_addr(self) -> str:
        """MITM 代理实际监听地址（仅展示；空=没起代理）。"""
        return _traffic_listen_addr(self.traffic)

    # ---------------------------------------------------------------- 任务
    def new_task(
        self,
        goal: str,
        description: str = "",
        *,
        options: Any = None,
        notify: bool = True,
        **extra: Any,
    ) -> Any:
        """建任务并返回内存 ``Task``（未启动引擎/未就绪时保留任务）。

        ``options`` 传 ``rnet.db.tasks.TaskCreateOptions``（表单路径）；
        旧路径仍可直接给 ``llm_profile_id``/``timeout_seconds`` 等关键字。
        ``notify=False`` 时不打印失败原因（调用方自己展示，如 pytex/console）。
        """
        desc = description or goal
        from rnet.server.engine import launch_task

        if options is not None:
            if extra:
                raise TypeError("new_task: options 与其它关键字参数不能同时使用")
            task = self.manager.create_task_with_options(desc, goal, options)
        else:
            task = self.manager.create_task(desc, goal, **extra)
        runtime_task, _ok = self.manager.task(str(task.id))
        if runtime_task is None:
            raise RuntimeError("任务创建后无法从注册表读回: " + str(task.id))
        ok, reason = launch_task(self.engine, runtime_task)
        try:
            setattr(runtime_task, "launch_ok", bool(ok))
            setattr(runtime_task, "launch_reason", str(reason or ""))
        except Exception:  # noqa: BLE001 - 运行时 Task 可能不可写
            pass
        if not ok and notify:
            print(launch_failure_text(runtime_task, reason), file=sys.stderr)
        return runtime_task

    def store(self, task: Any) -> Any:
        """取任务对应的探索存储。"""
        exp_id = int(getattr(task, "exp_id", 0) or 0)
        return self.db.exploration(exp_id)

    def follow(
        self,
        task: Any,
        *,
        timeout: float = 0.0,
        poll: float = 1.0,
        printer: Any = None,
    ) -> Iterator[Any]:
        """轮询任务的 activity 流，逐条产出 ``Activity``。

        ``timeout=0`` 表示跑到任务终态为止。
        """
        from rnet.db.tasks import is_terminal

        store = self.store(task)
        task_id = int(getattr(task, "id", 0) or 0)
        cursor = 0
        started = time.monotonic()
        idle_rounds = 0

        while True:
            try:
                activities, cursor = store.activity_list(None, cursor, 200)
            except Exception as exc:  # noqa: BLE001
                log.warning("读取 activity 失败: %s", exc)
                activities = []

            for activity in activities:
                if printer is not None:
                    printer(activity)
                yield activity
                idle_rounds = 0

            if timeout and (time.monotonic() - started) > timeout:
                return

            row = self.db.get_task(task_id)
            if row is not None and is_terminal(str(getattr(row, "status", ""))):
                # 终态后再收一轮，避免最后几步没打印
                try:
                    tail, cursor = store.activity_list(None, cursor, 200)
                except Exception:  # noqa: BLE001
                    tail = []
                for activity in tail:
                    if printer is not None:
                        printer(activity)
                    yield activity
                return

            idle_rounds += 1
            if idle_rounds and idle_rounds % 60 == 0 and self.verbose:
                log.warning("任务 #%s 已 %d 秒无输出", task_id, int(idle_rounds * poll))
            time.sleep(poll)