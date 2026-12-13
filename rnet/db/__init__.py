"""db 包:ARTEX ``db/`` 的对应实现。

**导入顺序契约**:本包大量使用"模块级函数 + 末尾 monkey-patch 到类上"
(``DB.xxx = _xxx``)。这意味着**不导入某个模块,它挂在类上的方法就不存在**。
下面的 ``_register_all()`` 会导入全部子模块,保证 ``import rnet.db`` 之后
``DB`` / ``ExplorationStore`` / ``AssetStore`` 上的方法都是完整的 ——
这也是 Go 里"同一个包里所有文件天然可见"的等价物。
"""

from .constants import (
    ALL_KINDS,
    ALL_RELS,
    KIND_BEGIN,
    KIND_DIGEST,
    KIND_FACT,
    KIND_FINDING,
    KIND_GOAL,
    KIND_HINT,
    KIND_INTENT,
    REL_COVERS,
    REL_DERIVED_FROM,
    REL_PROVES,
    REL_SPAWNS,
    REL_YIELDS,
    STATE_DIGEST_ACTIVE,
    STATE_DIGEST_SUPERSEDED,
    STATE_INTENT_DELETED,
    STATE_ORIGIN,
    VALID_STATES,
    validate_state,
)
from .db import (
    MAX_OPEN_CONNS,
    SCHEMA_MIGRATION_LOCK_KEY,
    BUILTIN_AGENTS,
    DELETE_ENDPOINT_PATH_PATTERN,
    DB,
    BuiltinAgent,
    DbError,
    PromptVar,
    apply_schema_with_retry,
    coordinate_with_schema_migration,
    dsn,
    ensure_database,
    is_postgres_deadlock,
    open_db,
    schema_sql,
    with_schema_migration_lock,
)
from .settings import SettingsMixin


def _register_all() -> list[str]:
    """导入全部子模块以完成 monkey-patch 注册。

    返回按字母序导入成功的模块名(便于调试)。任一模块导入失败都会立即抛出
    带模块名的 RuntimeError —— 不许"静默少注册几个方法"。
    """
    from importlib import import_module
    from pkgutil import iter_modules

    names = sorted(
        module.name
        for module in iter_modules(__path__)  # type: ignore[name-defined]
        if not module.name.startswith("_")
    )
    loaded: list[str] = []
    for name in names:
        try:
            import_module(f"{__name__}.{name}")
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"failed to import rnet.db.{name}: {exc}") from exc
        loaded.append(name)
    return loaded


_REGISTERED_MODULES = _register_all()

__all__ = [
    "ALL_KINDS",
    "ALL_RELS",
    "BUILTIN_AGENTS",
    "BuiltinAgent",
    "DB",
    "DELETE_ENDPOINT_PATH_PATTERN",
    "DbError",
    "KIND_BEGIN",
    "KIND_DIGEST",
    "KIND_FACT",
    "KIND_FINDING",
    "KIND_GOAL",
    "KIND_HINT",
    "KIND_INTENT",
    "MAX_OPEN_CONNS",
    "PromptVar",
    "REL_COVERS",
    "REL_DERIVED_FROM",
    "REL_PROVES",
    "REL_SPAWNS",
    "REL_YIELDS",
    "SCHEMA_MIGRATION_LOCK_KEY",
    "STATE_DIGEST_ACTIVE",
    "STATE_DIGEST_SUPERSEDED",
    "STATE_INTENT_DELETED",
    "STATE_ORIGIN",
    "SettingsMixin",
    "VALID_STATES",
    "apply_schema_with_retry",
    "coordinate_with_schema_migration",
    "dsn",
    "ensure_database",
    "is_postgres_deadlock",
    "open_db",
    "schema_sql",
    "validate_state",
    "with_schema_migration_lock",
]