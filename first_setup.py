#!/usr/bin/env python
r"""pytex 首次配置向导。

    cd <解压后的 rnet 目录>
    python first_setup.py

做完这几件事：
  1. 问数据库连接、测通、库不存在就建；
  2. 建表 + 播种（agents / tools 等内置数据）；
  3. 写 ``config.json``（之后启动不用再设环境变量）；
  4. 问 LLM 端点并存成配置 + 设为激活；
  5. 问抓包 / 证据绑定 / web_search 三个开关。

跑完直接 ``python pytex.py`` 就能进控制台。
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

CONFIG_PATH = HERE / "config.json"

#: 常见 LLM 供应商预设：(名字, 格式, 端点)。
#:
#: **故意不写默认模型名** —— 模型 id 会随供应商升级而变（写死的迟早失效）。
#: 填完 key 之后直接向端点的 ``/models`` 要列表，让用户选。
PRESETS: list[tuple[str, str, str]] = [
    ("openai", "openai", "https://api.openai.com/v1"),
    ("deepseek", "openai", "https://api.deepseek.com/v1"),
    ("anthropic", "anthropic", "https://api.anthropic.com"),
    ("自定义", "openai", ""),
]


# ---------------------------------------------------------------------------
# 交互小工具
# ---------------------------------------------------------------------------
def ask(prompt: str, default: str = "", secret: bool = False) -> str:
    """问一行，回车用默认值。"""
    shown = "[***]" if secret and default else ("[" + default + "]" if default else "")
    try:
        # getpass 在非 TTY（管道/重定向）下会读不到输入并阻塞，所以先看是不是真终端
        if secret and sys.stdin.isatty():
            import getpass

            answer = getpass.getpass(prompt + (" " + shown if shown else "") + ": ")
        else:
            answer = input(prompt + (" " + shown if shown else "") + ": ")
    except (EOFError, KeyboardInterrupt):
        print("\n已取消。")
        raise SystemExit(1)
    return answer.lstrip("\ufeff").strip() or default


def ask_yes(prompt: str, default: bool = True) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    raw = ask(prompt + " " + hint).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "是", "1")


def ask_choice(prompt: str, options: list[str], default: str = "") -> str:
    print("  " + prompt)
    for i, opt in enumerate(options, 1):
        mark = " *" if opt == default else ""
        print("    " + str(i) + ") " + opt + mark)
    while True:
        raw = ask("  选择序号或名字", default).strip()
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(options):
                return options[idx - 1]
        if raw in options:
            return raw
        print("    无效，请输入 1-" + str(len(options)) + " 或名字")


def banner(text: str) -> None:
    print()
    print("-" * 60)
    print("  " + text)
    print("-" * 60)


# ---------------------------------------------------------------------------
# 1. 数据库
# ---------------------------------------------------------------------------
#: 常见 PostgreSQL 端口，按顺序探测。
PG_PORTS = ("5432", "55432", "5433")


def _detect_port(host: str) -> str:
    """探测本机哪个端口在跑 PostgreSQL。都没开就回 5432。"""
    import socket

    for candidate in PG_PORTS:
        try:
            with socket.create_connection((host, int(candidate)), timeout=0.6):
                return candidate
        except OSError:
            continue
    return "5432"


def setup_database() -> str:
    banner("1/4  数据库")

    print("  留空表示用默认值。")
    host = ask("主机", "127.0.0.1")
    detected = _detect_port(host)
    if detected != "5432":
        print("  （检测到 " + host + ":" + detected + " 在监听，已作为默认端口）")
    port = ask("端口", detected)
    user = ask("用户", "postgres")
    password = ask("密码（可空）", "", secret=True)
    dbname = ask("库名", "rnet")
    sslmode = ask("sslmode（可空）", "")

    dsn = _build_dsn(host, port, user, password, dbname, sslmode)

    print()
    print("  测试连接 …")
    ok, detail = _probe(dsn)
    if not ok:
        print("  连接失败: " + detail)
        if ask_yes("  库可能还不存在，现在尝试创建？", True):
            ok = _create_db(host, port, user, password, dbname, sslmode)
            if ok:
                print("  库已创建。")
                ok, detail = _probe(dsn)
        if not ok:
            print()
            print("  仍然连不上: " + detail)
            print("  请确认 PostgreSQL 已启动，然后重跑 python first_setup.py")
            raise SystemExit(1)
    print("  连接 OK")

    # 建表 + 播种
    print("  建表 / 播种 …")
    try:
        from rnet.db import open_db

        db = open_db(dsn)
        db.close()
    except Exception as exc:  # noqa: BLE001
        print("  初始化表结构失败: " + str(exc)[:300])
        raise SystemExit(1)
    print("  表结构与内置数据就绪")

    _write_config({"database": {"dsn": dsn}})
    print("  已写入 " + str(CONFIG_PATH))
    _save_local_postgres(host, port)
    return dsn


def _save_local_postgres(host: str, port: str) -> None:
    """把本机 PostgreSQL 的位置记进 config.json 的 ``postgres`` 段。

    只对本机生效（远端库不该让本端去"拉起"）。记录后 ``core.runtime`` 在端口
    没开时能直接按 ``bin``/``data_dir`` 启动它，不用靠路径扫描猜。
    """
    if str(host or "").strip() not in ("127.0.0.1", "localhost", "::1"):
        return
    try:
        from core.config import discover_postgres, load_local_postgres, save_local_postgres

        info = load_local_postgres() or discover_postgres()
        if not info or not info.get("bin") or not info.get("data_dir"):
            return
        save_local_postgres(
            bin_path=str(info["bin"]),
            data_dir=str(info["data_dir"]),
            port=int(port),
        )
        print("  已记录本机 PostgreSQL 位置（下次端口没开时自动拉起）")
    except Exception as exc:  # noqa: BLE001 - 记不上不影响安装
        print("  （未能记录本机 PostgreSQL 位置: " + str(exc)[:80] + "）")


def _build_dsn(host: str, port: str, user: str, password: str, dbname: str, sslmode: str) -> str:
    from urllib.parse import quote

    auth = quote(user, safe="")
    if password:
        auth += ":" + quote(password, safe="")
    dsn = "postgres://" + auth + "@" + host + ":" + port + "/" + dbname
    if sslmode:
        dsn += "?sslmode=" + quote(sslmode, safe="")
    return dsn


def _probe(dsn: str) -> tuple[bool, str]:
    try:
        import psycopg

        with psycopg.connect(dsn, connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT version()")
                row = cur.fetchone()
        return True, str(row[0])[:60] if row else ""
    except Exception as exc:  # noqa: BLE001
        return False, str(exc).strip().splitlines()[0][:200]


def _create_db(
    host: str, port: str, user: str, password: str, dbname: str, sslmode: str
) -> bool:
    admin = _build_dsn(host, port, user, password, "postgres", sslmode)
    try:
        import psycopg

        with psycopg.connect(admin, connect_timeout=5, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute('CREATE DATABASE "' + dbname.replace('"', '""') + '"')
        return True
    except Exception as exc:  # noqa: BLE001
        msg = str(exc).strip().splitlines()[0]
        if "already exists" in msg:
            return True
        print("  创建库失败: " + msg[:200])
        return False


def _write_config(patch: dict) -> None:
    data: dict = {}
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            data = {}
    if not isinstance(data, dict):
        data = {}
    data.update(patch)
    CONFIG_PATH.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


# ---------------------------------------------------------------------------
# 2. LLM
# ---------------------------------------------------------------------------
def _unique_profile_name(db: Any, wanted: str) -> str:
    """LLM 配置名有唯一约束，重名时自动加后缀。"""
    base = str(wanted or "").strip() or "llm"
    try:
        existing = {str(getattr(p, "name", "")) for p in (db.list_profiles() or [])}
    except Exception:  # noqa: BLE001
        return base
    if base not in existing:
        return base
    for i in range(2, 1000):
        candidate = base + "-" + str(i)
        if candidate not in existing:
            return candidate
    return base + "-new"


def setup_llm(dsn: str) -> None:
    banner("2/4  LLM 端点")

    from rnet.db import open_db

    db = open_db(dsn)
    try:
        if db.active_profile() is not None:
            if not ask_yes("  已经有激活的 LLM 配置了，要新增一个吗？", False):
                return

        names = [p[0] for p in PRESETS]
        pick = ask_choice("用哪家？", names, names[0])
        preset = next(p for p in PRESETS if p[0] == pick)
        _name, fmt, base_url = preset

        if not base_url:
            base_url = ask("端点地址（如 https://api.deepseek.com/v1）")
        else:
            base_url = ask("端点地址", base_url)
        key = ask("API key", "", secret=True)
        if not key:
            print("  没有 key，跳过 LLM 配置。之后可用 pytex llm add 补。")
            return

        # 模型名不预设：向端点要列表，用户选。
        model = _pick_model(fmt, base_url, key)
        if not model:
            print("  没有选模型，跳过 LLM 配置。")
            return

        print("  测试连通性 …")
        ok, detail = _test_llm(fmt, base_url, model, key)
        if not ok:
            print("  失败: " + detail)
            if not ask_yes("  照样保存？", True):
                return
        else:
            print("  OK")

        from rnet.db.config import LLMProfile



        name = _unique_profile_name(db, ask("配置名", model))
        profile = LLMProfile(
            name=name,
            format=fmt,
            base_url=base_url,
            model=model,
            api_key=key,
        )
        try:
            new_id = db.save_profile(profile)
        except Exception as exc:  # noqa: BLE001 - 唯一约束等
            print("  保存失败: " + str(exc).strip().splitlines()[0][:200])
            return
        db.set_active_profile(int(new_id))
        print("  已保存配置 #" + str(new_id) + "  " + name)
    finally:
        db.close()


def setup_llm_locked(dsn: str) -> None:
    """分发版：只问分发的 API key，端点/模型固定。"""
    from rnet.build_profile import DEFAULT_MODEL, RELAY_BASE_URL

    banner("2/4  LLM 配置（官方中转）")
    from rnet.db import open_db

    db = open_db(dsn)
    try:
        print("  本版本固定使用官方中转，不需要填端点或模型。")
        key = ask("粘贴我们给你的 API key（rnet_ 开头）：", "", secret=True).strip()
        if not key:
            print("  没有 key，跳过 LLM 配置。之后可重跑 python first_setup.py。")
            return
        if not key.startswith("rnet_"):
            print("  key 格式不对：应以 rnet_ 开头。")
            return
        from rnet.db.config import LLMProfile

        active = db.active_profile()
        if active is not None:
            profile = db.profile_by_id(int(active.id)) or active
            profile.format = "openai"
            profile.base_url = RELAY_BASE_URL
            profile.model = DEFAULT_MODEL
            profile.api_key = key
            db.save_profile(profile)
            db.set_active_profile(int(profile.id))
            pid = int(profile.id)
        else:
            name = _unique_profile_name(db, "官方中转")
            pid = int(db.save_profile(LLMProfile(
                name=name,
                format="openai",
                base_url=RELAY_BASE_URL,
                model=DEFAULT_MODEL,
                api_key=key,
            )))
            db.set_active_profile(pid)
        print("  已配置，可以开始使用（配置 #%d，模型 %s）" % (pid, DEFAULT_MODEL))
    finally:
        db.close()


def _pick_model(fmt: str, base_url: str, key: str) -> str:
    """向端点的 /models 拉可用模型让用户选；拉不到就手动输。

    **不预设模型名** —— 供应商升级后 id 会变，写死的迟早失效。
    """
    print("  拉取可用模型 …")
    models: list[str] = []
    try:
        from rnet.server.llm_client import LLMConfig, list_models

        models = list_models(LLMConfig(provider=fmt, base_url=base_url, api_key=key))
    except Exception as exc:  # noqa: BLE001
        print("  拉不到模型列表: " + str(exc).strip().splitlines()[0][:160])

    if models:
        models = sorted(models)
        print("  端点提供 " + str(len(models)) + " 个模型：")
        for i, name in enumerate(models, 1):
            print("    " + str(i) + ") " + name)
        while True:
            raw = ask("  选择模型（序号或名字）").strip()
            if raw.isdigit():
                idx = int(raw)
                if 1 <= idx <= len(models):
                    return models[idx - 1]
                print("    序号超范围")
                continue
            if raw:
                return raw
            print("    需要选一个")

    print("  无法自动获取，请手动输入模型 id")
    return ask("  模型名").strip()


def _test_llm(fmt: str, base_url: str, model: str, key: str) -> tuple[bool, str]:
    """测一次连通性。

    ``test_connection`` 成功时返回 ``(耗时毫秒, 回复文本)``，失败时抛
    ``LLMClientError`` —— 注意第一个返回值**不是 HTTP 状态码**。
    """
    try:
        from rnet.server.llm_client import LLMClientError, LLMConfig, test_connection

        elapsed_ms, reply = test_connection(
            LLMConfig(provider=fmt, model=model, base_url=base_url, api_key=key)
        )
    except LLMClientError as exc:
        return False, str(exc)[:300]
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)[:300]
    return True, "耗时 " + str(elapsed_ms) + " ms，回复: " + str(reply)[:100]


# ---------------------------------------------------------------------------
# 3. 开关
# ---------------------------------------------------------------------------
def setup_switches(dsn: str) -> None:
    banner("3/4  运行时开关")

    from rnet.db import open_db

    db = open_db(dsn)
    try:
        capture = ask_yes("  录制流量（worker 的请求会经 MITM 录下来做证据）", True)
        db.set_bool("traffic_capture", capture)

        bind = ask_yes("  自动把流量绑定到漏洞（report_finding 的 traffic_refs 生效）", True)
        db.set_bool("agent_traffic_binding", bind)

        search = ask_yes("  给 agent 装 web_search（联网搜索）", True)
        db.set_bool("web_search_enabled", search)
        if search:
            backend = ask_choice(
                "  搜索后端", ["ddgs", "brave-free", "tavily"], "ddgs"
            )
            db.set_setting("web_search_backend", backend)
            if backend == "brave-free":
                key = ask("  Brave API key", "", secret=True)
                if key:
                    db.set_setting("brave_search_api_key", key)
            elif backend == "tavily":
                key = ask("  Tavily API key", "", secret=True)
                if key:
                    db.set_setting("tavily_search_api_key", key)
        print("  开关已保存")
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. 完成
# ---------------------------------------------------------------------------
def finish() -> None:
    banner("4/4  完成")
    print("  配置文件: " + str(CONFIG_PATH))
    print()
    print("  启动方式:")
    print("    python pytex.py                 # 进控制台（TUI）")
    print('    python pytex.py run "目标"       # 直接跑一个任务')
    print("    python pytex.py findings        # 查漏洞")
    print()


def main() -> int:
    from rnet.build_profile import LOCKED_BUILD

    args = list(sys.argv[1:])
    if LOCKED_BUILD and "--advanced" in args:
        print("分发版不支持 --advanced：端点、模型与数据库结构已固定。")
        return 1

    print()
    print("=" * 60)
    print("  pytex 首次配置" + ("（分发版）" if LOCKED_BUILD else ""))
    print("=" * 60)

    if LOCKED_BUILD:
        dsn = ""
        for name in ("RNET_PG_DSN", "ARTEX_PG_DSN"):
            value = os.environ.get(name, "").strip()
            if value:
                dsn = value
                break
        if not dsn:
            try:
                from core.config import resolve_dsn

                dsn, _source = resolve_dsn()
            except Exception:  # noqa: BLE001
                dsn = ""
        if dsn:
            ok, detail = _probe(dsn)
            if ok:
                print("  使用现有数据库配置。")
                setup_llm_locked(dsn)
                finish()
                return 0
            print("  现有数据库连不上: " + detail)
        dsn = setup_database()
        setup_llm_locked(dsn)
        finish()
        return 0

    # 已在环境变量里给了 DSN 就直接用
    env_dsn = os.environ.get("ARTEX_PG_DSN", "").strip()
    if env_dsn:
        if ask_yes("检测到环境变量 ARTEX_PG_DSN，直接用它？", True):
            ok, detail = _probe(env_dsn)
            if not ok:
                print("  连不上: " + detail)
                return 1
            _write_config({"database": {"dsn": env_dsn}})
            print("  已写入 " + str(CONFIG_PATH))
            setup_llm(env_dsn)
            setup_switches(env_dsn)
            finish()
            return 0

    dsn = setup_database()
    setup_llm(dsn)
    setup_switches(dsn)
    finish()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已取消。")
        raise SystemExit(1)