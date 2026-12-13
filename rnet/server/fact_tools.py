"""``record_fact`` 工具：把探索【事实/结论】写进探索图。

对应 Go 版 ``agent/tools.go::recordFact`` / ``recordOneFact``。这是「双图」里
**事实图**的唯一写入入口：

    intent --yields--> fact

节点特征：``kind="fact"``、``priority=5``、``state="confirmed"``、``owner=worker``。

只写工具输出里真实看到的结论；否定结论（端口关闭 / 不可注入 / 未发现入口）
同样写在这里，不要塞进资产图。
"""

from __future__ import annotations

import json
import re
from typing import Any

from rnet.kernel.tools.custom import CustomTool
from rnet.kernel.types import ToolResult

FACT_TOOL_NAME = "record_fact"

FACT_DESCRIPTION = (
    "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——"
    "包括指纹/枚举等【正向结论】，和'端口关闭'/'参数不可注入'/'未发现登录入口'等【否定结论】。\n"
    "⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条：summary=对本次结论的总结性一句话，"
    "detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 "
    "{summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=..'}，"
    "而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实。\n"
    "★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。"
    "返回 ids 数组，与 facts 等长同序。\n"
    "⚠️只写你在工具输出里【真实看到】的结论，不要脑补。"
    "evidence=支撑本结论的【一行】关键证据（命令+最能证明的一两行输出）；"
    "confidence=observed（直接看到）| inferred（据现象推断）。"
    "否定类结论只写「观察 + 试探性读法」，务必给 evidence，手段没穷尽或证据弱就标 inferred。"
    "如果本意图实际已执行工具，不要写「未执行/零请求」这类自述，系统会用 activity 对账并拒绝。"
)

FACT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "facts": {
            "type": "array",
            "description": "【有多条不同结论时用】事实数组，元素字段与顶层相同；省略 intent_id 则用顶层值。",
            "items": {"type": "object"},
        },
        "summary": {"type": "string", "description": "对本次探索结论的【总结性一句话】"},
        "intent_id": {
            "type": ["integer", "string"],
            "description": "产生本事实的意图 id（批量时作为各条默认）",
        },
        "detail": {"type": "string", "description": "本事实的相关细节，多个观察都写进这里"},
        "evidence": {"type": "string", "description": "【一行】关键证据：命令 + 最能证明的一两行输出"},
        "confidence": {"type": "string", "description": "observed | inferred"},
        "asset_ids": {
            "type": "array",
            "items": {"type": "integer"},
            "description": "相关资产 id（可选）",
        },
    },
    "required": [],
}


def _as_int(value: Any) -> int:
    """宽松转 int：``"12"``/``12``/``12.0`` 都接受，失败返回 0。"""
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(str(value).strip().lstrip("#"))
    except (TypeError, ValueError):
        return 0


def _int_list(value: Any) -> list[int]:
    if not isinstance(value, (list, tuple)):
        return []
    out: list[int] = []
    for item in value:
        parsed = _as_int(item)
        if parsed > 0:
            out.append(parsed)
    return out


#: 整意图级否定：把“本轮没干活”概括成“整个意图没干活”。出现这些断言时，
#: 必须用 activity 反证；count==0 时这些说法是真的，放行。
#: （``未向.{0,80}发出`` 是真实事故里的措辞：“未向 https://... 发出任何实际请求”。）
_SELF_REPORT_RE = re.compile(
    r"(未执行|尚未采集|没有发出|未发出|零请求|没有实际请求|"
    r"未向.{0,80}发出|本意图.{0,6}(未|没有))",
    re.IGNORECASE,
)

#: ``count>0`` 但没给 evidence：写事实没有依据。
MSG_EVIDENCE_REQUIRED = (
    "与该意图的执行记录矛盾：intent #%d 有 %d 次工具调用，"
    "写事实必须给 evidence（命令 + 关键输出片段）"
)

#: ``count>0`` 却写“整个意图没执行”：即使有 evidence 也拒绝。
MSG_WHOLE_INTENT_NEGATION = (
    "禁止写整意图级否定：该意图有 %d 次工具调用。"
    "请只描述本轮实际观察，或写成更窄的结论"
)

#: 收尾轮没有新的工具输出，只可能是推断。
MSG_WRAPUP_OBSERVED = "收尾轮不能写 observed：本轮没有新的工具输出"


def _wrapup_context(server: Any) -> tuple[bool, int, int | None]:
    """从 server shim 上取收尾上下文 ``(是否收尾轮, 收尾意图 id, 该意图 tool_use 数)``。

    只有 :func:`rnet.server.engine.run_wrapup` 会给 shim 挂这两个属性；
    正常 worker 路径没有，返回 ``(False, 0, None)``。
    """
    marker = getattr(server, "_wrapup_intent_id", None)
    if marker is None:
        return False, 0, None
    count = getattr(server, "_wrapup_activity_count", None)
    try:
        count_value: int | None = int(count) if count is not None else None
    except (TypeError, ValueError):
        count_value = None
    return True, _as_int(marker), count_value


def intent_tool_use_count(store: Any, intent_id: int) -> int:
    """统计该意图真实留下的工具调用数（不含 record_fact 自身）。

    ``record_fact`` 的 tool_use 事件先于工具执行写入 activity；如果把它算进去，
    任何一次记录事实都会让“零请求”自述看起来有工具调用，从而误拒绝真正的
    零覆盖事实。只统计其他工具。
    """
    if intent_id <= 0:
        return 0
    db = getattr(store, "db", None)
    exp_id = _as_int(getattr(store, "exp_id", 0))
    if db is None or exp_id <= 0:
        return 0
    try:
        row = db.fetch_one(
            """
            SELECT count(*) FROM activity
            WHERE exploration_id=%s AND node_id=%s AND kind='tool_use'
              AND COALESCE(tool, '') <> 'record_fact'
            """,
            (exp_id, int(intent_id)),
        )
        return int(row[0] or 0) if row is not None else 0
    except Exception:  # noqa: BLE001 - 查询失败不能阻断事实写入
        return 0


#: 兼容旧调用名（模块内部历史上用的是私有名）。
_intent_tool_use_count = intent_tool_use_count


def _store_of(server: Any, task_id: int) -> tuple[Any, Any]:
    """返回 ``(db, store)``；取不到就返回 ``(None, None)``。"""
    db = getattr(server, "db", None)
    if db is None and hasattr(server, "pg"):
        try:
            db = server.pg()
        except Exception:  # noqa: BLE001
            db = None
    if db is None:
        return None, None
    try:
        task = db.get_task(int(task_id))
    except Exception:  # noqa: BLE001
        return None, None
    if task is None:
        return db, None
    exp_id = _as_int(getattr(task, "exploration_id", 0))
    if exp_id <= 0:
        return db, None
    try:
        return db, db.exploration(exp_id)
    except Exception:  # noqa: BLE001
        return db, None


def record_one_fact(
    store: Any,
    worker: str,
    item: dict[str, Any],
    default_intent: int = 0,
    *,
    wrapup: bool = False,
    wrapup_intent: int = 0,
    wrapup_count: int | None = None,
) -> tuple[int, str]:
    """写一条 fact 节点并连到意图；返回 ``(id, error)``。

    写前校验（与 activity 对账）：

    * 意图有 ``tool_use`` 却 ``evidence`` 为空 → 拒绝；
    * 意图有 ``tool_use`` 却写“整意图未执行/未采集/零请求” → 拒绝（即使有证据）；
    * 意图 0 次工具调用 → 允许（此时“零请求”是真的）；
    * 收尾轮（``wrapup=True``）不允许 ``confidence=observed``。
    """
    if store is None:
        return 0, "没有任务上下文，无法写事实"
    summary = str((item or {}).get("summary") or "").strip()
    if not summary:
        return 0, "summary 不能为空"
    evidence = str((item or {}).get("evidence") or "").strip()
    confidence = str((item or {}).get("confidence") or "").strip()

    # 收尾轮：模型没有新的命令输出，只能是推断。
    if wrapup and confidence.lower() == "observed":
        return 0, MSG_WRAPUP_OBSERVED

    intent = _as_int((item or {}).get("intent_id")) or default_intent
    if intent <= 0 and wrapup_intent > 0:
        intent = int(wrapup_intent)
    if intent > 0:
        node = None
        try:
            node = store.get_node(int(intent))
        except Exception:  # noqa: BLE001
            node = None
        kind = str(getattr(node, "kind", "") or "")
        if node is None or kind != "intent":
            return 0, "intent_id 必须是本任务的意图（关联任务意图只读）"
        if wrapup and wrapup_count is not None and int(intent) == int(wrapup_intent):
            count = int(wrapup_count)
        else:
            count = intent_tool_use_count(store, int(intent))
        if count > 0:
            # 顺序很重要：先查“没证据”，再查“整意图级否定”。
            if not evidence:
                return 0, MSG_EVIDENCE_REQUIRED % (int(intent), count)
            if _SELF_REPORT_RE.search(summary):
                return 0, MSG_WHOLE_INTENT_NEGATION % count

    payload: dict[str, Any] = {"summary": summary}
    detail = str((item or {}).get("detail") or "").strip()
    if detail:
        payload["detail"] = detail
    if evidence:
        payload["evidence"] = evidence
    if confidence:
        payload["confidence"] = confidence

    anchors = _int_list((item or {}).get("asset_ids"))
    try:
        fact_id = int(store.add_node("fact", payload, 5, "confirmed", str(worker or "worker"), anchors))
    except Exception as exc:  # noqa: BLE001
        return 0, "写事实失败: " + str(exc)[:160]
    if intent > 0:
        try:
            store.link(intent, "yields", fact_id)
        except Exception:  # noqa: BLE001
            pass
    return fact_id, ""


def record_fact_tool(server: Any, task_id: int, *, worker: str = "worker") -> CustomTool | None:
    """构造 ``record_fact`` 工具；没有 DB 或任务时返回 None。"""
    db, store = _store_of(server, int(task_id or 0))
    if db is None or store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str | ToolResult:
        data = payload or {}
        wrapup, wrapup_intent, wrapup_count = _wrapup_context(server)
        # 收尾轮模型通常不写 intent_id：用收尾意图兜底，否则对账会落空。
        default_intent = _as_int(data.get("intent_id"))
        if default_intent <= 0 and wrapup:
            default_intent = wrapup_intent
        batch = data.get("facts")
        if isinstance(batch, list) and batch:
            ids: list[int] = []
            errors: dict[str, str] = {}
            for index, item in enumerate(batch):
                if not isinstance(item, dict):
                    errors[str(index)] = "元素必须是对象"
                    ids.append(0)
                    continue
                fact_id, error = record_one_fact(
                    store,
                    worker,
                    item,
                    default_intent,
                    wrapup=wrapup,
                    wrapup_intent=wrapup_intent,
                    wrapup_count=wrapup_count,
                )
                ids.append(fact_id)
                if error:
                    errors[str(index)] = error
            result: dict[str, Any] = {"ids": ids}
            if errors:
                result["errors"] = errors
                return ToolResult.fail(json.dumps(result, ensure_ascii=False))
            return json.dumps(result, ensure_ascii=False)
        fact_id, error = record_one_fact(
            store,
            worker,
            data,
            default_intent,
            wrapup=wrapup,
            wrapup_intent=wrapup_intent,
            wrapup_count=wrapup_count,
        )
        if error:
            return ToolResult.fail("error: " + error)
        return "fact recorded: %d" % fact_id

    return CustomTool(
        name=FACT_TOOL_NAME,
        description=FACT_DESCRIPTION,
        input_schema=dict(FACT_SCHEMA),
        fn=run,
    )


__all__ = [
    "FACT_DESCRIPTION",
    "FACT_SCHEMA",
    "FACT_TOOL_NAME",
    "MSG_EVIDENCE_REQUIRED",
    "MSG_WHOLE_INTENT_NEGATION",
    "MSG_WRAPUP_OBSERVED",
    "intent_tool_use_count",
    "record_fact_tool",
    "record_one_fact",
]