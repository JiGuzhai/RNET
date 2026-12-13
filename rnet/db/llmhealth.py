"""LLM 故障转移健康状态(每个 profile 一行的熔断器状态)。

权威副本在内存里(llmpool.Registry);这张表只为**重启后不丢冷却窗口**而存在。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB


@dataclass(slots=True)
class LLMHealth:
    """一个 profile 的熔断状态。"""

    profile_id: int = 0
    fails: int = 0        # 连续失败数,成功即清零
    trips: int = 0        # 累计熔断次数,驱动退避阶梯
    open_until: datetime | None = None   # None/已过 = 关闭(健康)
    last_error: str = ""
    last_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "profile_id": self.profile_id,
            "fails": self.fails,
            "trips": self.trips,
            "last_error": self.last_error,
        }
        out["open_until"] = self.open_until.isoformat() if self.open_until else None
        if self.last_at is not None:
            out["last_at"] = self.last_at.isoformat()
        return out


def _load_llm_health(self: DB) -> list[LLMHealth]:
    """返回**仍在冷却中**(未过期)的 profile。

    过期行刻意跳过:重启后刚冷却完的 profile 应按健康处理、在下一次调用时重新探测,
    而不是被"复活"成坏状态。
    """
    rows = self.fetch_all(
        """SELECT profile_id,fails,trips,open_until,COALESCE(last_error,''),last_at
FROM llm_profile_health WHERE open_until IS NOT NULL AND open_until > now()"""
    )
    return [
        LLMHealth(
            profile_id=int(row[0]),
            fails=int(row[1] or 0),
            trips=int(row[2] or 0),
            open_until=row[3],
            last_error=str(row[4] or ""),
            last_at=row[5],
        )
        for row in rows
    ]


def _save_llm_health(self: DB, health: LLMHealth) -> None:
    """upsert 一个 profile 的熔断状态。"""
    self.exec(
        """
INSERT INTO llm_profile_health(profile_id,fails,trips,open_until,last_error,last_at)
VALUES (%s,%s,%s,%s,%s,now())
ON CONFLICT (profile_id) DO UPDATE SET
  fails=EXCLUDED.fails, trips=EXCLUDED.trips, open_until=EXCLUDED.open_until,
  last_error=EXCLUDED.last_error, last_at=now()""",
        (health.profile_id, health.fails, health.trips, health.open_until, health.last_error),
    )


def _clear_llm_health(self: DB, profile_id: int) -> None:
    """清掉一个 profile 的状态(UI 上的"立即恢复")。"""
    self.exec("DELETE FROM llm_profile_health WHERE profile_id=%s", (profile_id,))


DB.load_llm_health = _load_llm_health  # type: ignore[attr-defined]
DB.save_llm_health = _save_llm_health  # type: ignore[attr-defined]
DB.clear_llm_health = _clear_llm_health  # type: ignore[attr-defined]