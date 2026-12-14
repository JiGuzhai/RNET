"""运行时配置:JSON 文件 + 环境变量(环境变量优先)。

标注「不翻译」的函数是因为它依赖 Go 的 ``go run`` 语义,Python 没有对应概念。

=================  ==================================  ==========================
=================  ==================================  ==========================
=================  ==================================  ==========================

行为差异(仅一处,且是必要的):
  ``base_dir()`` 在 Go 里是「可执行文件所在目录,go run 时回退 CWD」。
  Python 没有单文件可执行语义,因此取**包根目录**(本仓库根),并额外支持
  ``ARTEX_BASE_DIR`` 显式覆盖 —— 这条是 Python 侧新增,否则测试与部署
  无法在同一套逻辑下锚定数据目录。"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit


class ConfigError(Exception):
    """配置缺失或非法。等价于 Go 里 PostgresDSN 返回的 error。"""


#: Go ``url.encodeUserPassword`` 允许保留的字符集(其余 percent-encode)。
_USER_SAFE = "!$&'()*+,;=:-._~"


@dataclass(slots=True)
class Database:
    """PostgreSQL 连接配置。``Database``。

    可以只给 ``dsn``;也可以给组件字段,由 :meth:`build_dsn` 组装。"""

    dsn: str = ""
    host: str = ""
    port: int = 0
    user: str = ""
    password: str = ""
    dbname: str = ""
    sslmode: str = ""

    def build_dsn(self) -> str:
        """由组件字段组装 DSN。

        默认值:host=127.0.0.1 / port=5432 / sslmode=disable。"""
        host = self.host or "127.0.0.1"
        port = self.port or 5432
        ssl = self.sslmode or "disable"
        userinfo = ""
        if self.user:
            user = quote(self.user, safe=_USER_SAFE)
            if self.password:
                userinfo = f"{user}:{quote(self.password, safe=_USER_SAFE)}@"
            else:
                userinfo = f"{user}@"
        return f"postgres://{userinfo}{host}:{port}/{self.dbname}?sslmode={ssl}"


@dataclass(slots=True)
class Config:
    """磁盘配置文件的形状。"""

    database: Database = field(default_factory=Database)
    skill_dir: str = ""


def base_dir() -> Path:
    """所有运行时产物的锚点目录。

    Go 版取可执行文件所在目录(``go run`` 时回退 CWD);Python 版取包根,
    并允许 ``ARTEX_BASE_DIR`` 覆盖。"""
    override = os.environ.get("ARTEX_BASE_DIR", "").strip()
    if override:
        return Path(override)
    # <repo>/rnet/config/config.py -> parents[2] == <repo>
    return Path(__file__).resolve().parents[2]


def config_path() -> Path:
    """配置文件路径。

    优先级:``ARTEX_CONFIG`` 环境变量 > CWD/config.json > base_dir()/config.json。
    第一个存在的文件胜出;都不存在时返回 CWD 路径(让「未找到」的提示指向
    用户最可能期望的项目目录)。"""
    explicit = os.environ.get("ARTEX_CONFIG", "").strip()
    if explicit:
        return Path(explicit)
    candidates = [Path.cwd() / "config.json", base_dir() / "config.json"]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def load() -> Config:
    """读取并解析配置文件。

    文件缺失或不可读时返回空 Config（调用方回退默认值）；JSON 损坏时抛
    :class:`ConfigError` 并给出行列，避免被误报成“未提供 database”。"""
    try:
        raw = config_path().read_text(encoding="utf-8-sig")
    except OSError:
        return Config()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            "config.json JSON 解析失败: %d:%d（%s）；请确认 UTF-8 无 BOM"
            % (exc.lineno, exc.colno, exc.msg)
        ) from exc
    except ValueError as exc:
        raise ConfigError("config.json JSON 解析失败: %s；请确认 UTF-8 无 BOM" % exc) from exc
    if not isinstance(data, dict):
        return Config()

    db_raw = data.get("database") or {}
    if not isinstance(db_raw, dict):
        db_raw = {}
    try:
        port = int(db_raw.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    database = Database(
        dsn=str(db_raw.get("dsn") or ""),
        host=str(db_raw.get("host") or ""),
        port=port,
        user=str(db_raw.get("user") or ""),
        password=str(db_raw.get("password") or ""),
        dbname=str(db_raw.get("dbname") or ""),
        sslmode=str(db_raw.get("sslmode") or ""),
    )
    return Config(database=database, skill_dir=str(data.get("skill_dir") or ""))


def skill_dir() -> Path:
    """技能根目录。

    优先级:``ARTEX_SKILL_DIR`` > 配置文件 ``skill_dir`` > base_dir()/skills。
    目录不存在时创建。"""
    env = os.environ.get("ARTEX_SKILL_DIR", "").strip()
    if env:
        target = Path(env)
    else:
        configured = load().skill_dir.strip()
        target = Path(configured) if configured else base_dir() / "skills"
    target.mkdir(parents=True, exist_ok=True)
    return target


#: 数据库 DSN 的环境变量名，按优先级排列。
DSN_ENV_NAMES: tuple[str, ...] = ("RNET_PG_DSN", "ARTEX_PG_DSN")


def postgres_dsn() -> tuple[str, str]:
    """解析 PostgreSQL 连接串。

    优先级:``RNET_PG_DSN`` > ``ARTEX_PG_DSN`` 环境变量 > 配置文件
    ``database.dsn`` > 配置文件组件字段组装。**没有内置默认库**:两边都没有
    时报错并指出检查过的配置路径,让启动直接失败,而不是静默连到错误的库。

    ``ARTEX_PG_DSN`` 保留是为了兼容原 ARTEX 的部署习惯;``RNET_PG_DSN`` 是
    rnet 自己的名字，排前面。

    返回 ``(dsn, source)``,``source`` 用于启动日志。"""
    for name in DSN_ENV_NAMES:
        env = os.environ.get(name, "").strip()
        if env:
            return env, "环境变量 " + name

    cfg = load()
    db = cfg.database
    if db.dsn.strip():
        return db.dsn.strip(), f"配置文件 {config_path()} (database.dsn)"
    if db.host or db.dbname or db.user:
        return db.build_dsn(), f"配置文件 {config_path()} (database 字段)"
    raise ConfigError(
        f"未找到数据库配置:环境变量 {' / '.join(DSN_ENV_NAMES)} 均未设置,"
        f"且配置文件 {config_path()} 未提供 database(dsn 或 host/user/dbname)。"
        f"请先复制模板：cp config.example.json config.json（Windows: copy），"
        f"再按需修改 database.dsn；也可以设置环境变量或先跑 python first_setup.py"
    )


def redact(dsn: str) -> str:
    """把 DSN 里的密码替换成 ****。"""
    try:
        parts = urlsplit(dsn)
    except ValueError:
        return dsn
    if parts.username is None or parts.password is None:
        return dsn
    hostport = parts.netloc.rsplit("@", 1)[-1]
    userinfo = f"{quote(parts.username, safe=_USER_SAFE)}:****"
    return urlunsplit((parts.scheme, f"{userinfo}@{hostport}", parts.path, parts.query, parts.fragment))