"""全局键值配置。

Go 用``func (d *DB) GetSetting`` 这类
方法挂在 ``DB`` 上;Python 里抽成 ``SettingsMixin``,由 ``db.DB`` 继承 ——
文件边界与 Go 一一对应,方法名与 Go 方法名一一对应。

错误约定:Go 用 ``err`` 返回值,Python 抛异常。``get_setting`` 因此只返回
``(value, ok)``;``ok=False`` 表示键未设置(Go 的 ``sql.ErrNoRows`` 分支),
与"读出错"区分开 —— 后者会抛异常。
"""

from __future__ import annotations


class SettingsMixin:
    """需要宿主提供 ``pool``(psycopg_pool.ConnectionPool)。"""

    pool: object  # 由 db.DB 提供;类型标注留宽,避免循环引用

    # ---------------------------------------------------------------- 读
    def get_setting(self, key: str) -> tuple[str, bool]:
        """读一个配置键。

        键不存在时返回 ``("", False)``,不抛异常(对应 Go 的 ErrNoRows 分支)。
        """
        with self.pool.connection() as conn:  # type: ignore[union-attr]
            row = conn.execute("SELECT value FROM settings WHERE key=%s", (key,)).fetchone()
        if row is None:
            return "", False
        return str(row[0]), True

    def get_bool(self, key: str, default: bool) -> bool:
        """读布尔配置。

        未设置或无法解析时返回 ``default``。Go 版只认 "true"/"1"。
        """
        try:
            value, ok = self.get_setting(key)
        except Exception:
            return default
        if not ok:
            return default
        return value == "true" or value == "1"

    # ---------------------------------------------------------------- 写
    def set_setting(self, key: str, value: str) -> None:
        """upsert 一个配置值。"""
        with self.pool.connection() as conn:  # type: ignore[union-attr]
            conn.execute(
                """
INSERT INTO settings(key, value) VALUES (%s, %s)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()""",
                (key, value),
            )

    def insert_setting_if_absent(self, key: str, value: str) -> bool:
        """只在键不存在时写入,返回是否真的插入。

        给 auth.password_hash 这类"只允许首次设置"的键用:判定落在数据库主键
        约束上,所以并发撞车或读出错都不会覆盖已有值。
        """
        with self.pool.connection() as conn:  # type: ignore[union-attr]
            cursor = conn.execute(
                """
INSERT INTO settings(key, value) VALUES (%s, %s)
ON CONFLICT (key) DO NOTHING""",
                (key, value),
            )
            return cursor.rowcount > 0

    def set_bool(self, key: str, val: bool) -> None:
        """存布尔配置为 "true"/"false"。"""
        self.set_setting(key, "true" if val else "false")