"""漏洞归属判定（原 ``findings.py`` 里唯一被别处依赖的部分）。

原文件是 HTTP handler 集合，CLI 版删掉了 HTTP 层，但
``reporter_tools`` 需要 ``finding_provenance_in_task`` 来判断一条漏洞
属于当前任务、还是来自它的来源任务链（继承）。
"""

from __future__ import annotations

from typing import Any


def finding_provenance_in_task(
    context_task_id: int, source_task_ids: Any, finding_task_id: Any
) -> tuple[str, bool, bool]:
    """漏洞归属判定 → ``(source_task_id, inherited, allowed)``。

    漏洞属于给定任务本身 → 放行且不算继承；
    属于其来源任务链 → 放行、``inherited=True``、``source_task_id`` 指向来源任务；
    其余（含来源任务已删的空 ``task_id``）不放行。
    """
    if context_task_id <= 0 or finding_task_id is None:
        return "", False, False
    try:
        finding_tid = int(finding_task_id)
    except (TypeError, ValueError):
        return "", False, False
    if finding_tid == int(context_task_id):
        return "", False, True
    for source_id in source_task_ids or []:
        try:
            if int(source_id) == finding_tid:
                return str(finding_tid), True, True
        except (TypeError, ValueError):
            continue
    return "", False, False


__all__ = ["finding_provenance_in_task"]