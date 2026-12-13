"""reminder 完整实现：海马体（记忆挑选 / 注入 / 压缩 / digest）。

触发口径（派单）：

- 任务开始；
- 每 N 条新 activity（``settings.memory.reminder_every``，默认 50）；
- 每次意图结束。

每次触发：

1. 伪调用 ``memory_catalog()``：宿主直接把目录文本注入 prompt，并标注
   "你已调用 memory_catalog()"；
2. 低额度 LLM（``max_tokens<=800``）返回 JSON 动作数组；
3. 宿主逐条执行 memory_read/create/update/delete、graph_upsert(LTM/STM)、
   graph_link、flow_set；单条失败只回传该条错误，不整体失败；
4. LTM > 200 时挑低分节点压缩进 Library（memory_create）后 graph_delete；
   Library 满 2000 时先 archive 最旧条目再重试；
5. 每次刷新 digest（增量 activity → 正文摘要，走硬规则/脱敏）。

硬规则（代码层）：未决措辞（未完成/待办/下一步/建议打/还需/尚未）拒绝；目标
标识走 ``rnet.memory.guard``；refs 必填。

只读 side 约束不变：本模块**不写** planner 目标、不改意图状态；失败只记 activity。
"""

from __future__ import annotations

import json
import logging
import threading
from typing import Any

from ..agent.roles.reminder import (
    FLOW_STAGES,
    FLOW_STATE_ACTIVE,
    FLOW_STATE_DONE,
    FLOW_STATE_PENDING,
    flow_get,
    flow_set,
)
from ..db.memory import MemoryCapacityError
from ..memory import library as memory_library
from ..memory import rules as memory_rules

log = logging.getLogger(__name__)

#: 默认每多少条 activity 触发一次 LLM reminder。
DEFAULT_EVERY = 50
#: 单次 catalog 注入 token 预算。
CATALOG_TOKEN_BUDGET = 4000
#: reminder LLM 输出上限（派单要求 <=800）。
LLM_MAX_TOKENS = 800
#: 单次最多执行的动作数，防止模型返回超长数组。
MAX_ACTIONS = 16
#: 注入给 reminder 的 STM digest 段落上限。
MAX_DIGEST_ACTIVITIES = 40

#: 工具名 → 阶段推进（与只读侧一致）。
_RECON_TOOLS = frozenset({"insert_assets", "record_fact"})
_EXPLOIT_TOOLS = frozenset({"report_finding"})
_REPORT_TOOLS = frozenset({"update_finding_report"})

REMINDER_SYSTEM = """你是 RNET 的海马体（reminder）。你维护长期/短期记忆与流程状态。

你**只输出 JSON**，形如：
{"actions":[
  {"action":"memory_read","item_ids":["m-0001"]},
  {"action":"graph_upsert","scope":"ltm","kind":"technique","text":"...","refs":[1],"score":1},
  {"action":"flow_set","states":{"recon":"done","exploit":"active","report":"pending"}}
]}

可用动作：
- memory_read: item_ids
- memory_create: title,text,kind,tags,refs
- memory_update: item_id,title?,text?,kind?,tags?,refs?
- memory_delete: item_id
- graph_upsert: scope(ltm|stm),kind,text,refs,score?
- graph_link: src_id,dst_ids,rel
- flow_set: states

硬规则：不要写"未完成/待办/下一步/建议打/还需/尚未"；不要写域名/IP/URL/凭据；
每条写入必须带 refs（来源节点/activity id）。没有可写内容就返回 {"actions":[]}。
"""


# ---------------------------------------------------------------- 解析工具
def _reply_text(reply: Any) -> str:
    if isinstance(reply, str):
        return reply
    if isinstance(reply, dict):
        content = reply.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            pieces = []
            for block in content:
                if isinstance(block, dict) and block.get("type") in (None, "text"):
                    pieces.append(str(block.get("text") or ""))
            return "".join(pieces)
        return ""
    content = getattr(reply, "content", "")
    if isinstance(content, str):
        return content
    return ""


def _parse_actions(text: str) -> list[dict[str, Any]]:
    """从模型输出里抽 actions 数组；失败返回空列表（不抛异常）。"""
    value = str(text or "").strip()
    if value.startswith("```"):
        lines = value.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        value = "\n".join(lines).strip()
    candidates: list[str] = [value]
    start = value.find("{")
    end = value.rfind("}")
    if start >= 0 and end > start:
        candidates.append(value[start : end + 1])
    start = value.find("[")
    end = value.rfind("]")
    if start >= 0 and end > start:
        candidates.append(value[start : end + 1])
    for candidate in candidates:
        try:
            payload = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(payload, dict):
            actions = payload.get("actions")
            if isinstance(actions, list):
                return [a for a in actions if isinstance(a, dict)][:MAX_ACTIONS]
        if isinstance(payload, list):
            return [a for a in payload if isinstance(a, dict)][:MAX_ACTIONS]
    return []


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class ReminderWorker:
    """任务级海马体；线程安全（内部锁），所有失败只记日志/活动。"""

    def __init__(self, engine: Any, task: Any, store: Any) -> None:
        self.engine = engine
        self.task = task
        self.store = store
        self.db = getattr(store, "db", None)
        self.task_id = _safe_int(getattr(task, "id", 0))
        self.library = (
            memory_library.MemoryLibrary(db=self.db) if self.db is not None else None
        )
        self.states: dict[str, str] = {
            "recon": FLOW_STATE_ACTIVE,
            "exploit": FLOW_STATE_PENDING,
            "report": FLOW_STATE_PENDING,
        }
        self._lock = threading.RLock()
        self._loaded = False
        self.every = self._setting_int("memory.reminder_every", DEFAULT_EVERY)
        self._pending_intents: list[int] = []
        self.last_run: dict[str, Any] = {}

    # -------------------------------------------------------------- 设置
    def _setting_int(self, key: str, default: int) -> int:
        try:
            value, ok = self.db.get_setting(key)
        except Exception:  # noqa: BLE001
            return default
        if not ok or not str(value or "").strip():
            return default
        try:
            parsed = int(str(value).strip())
        except ValueError:
            return default
        return parsed if parsed > 0 else default

    # -------------------------------------------------------------- 触发
    def on_task_start(self) -> dict[str, Any]:
        self._ensure_loaded()
        self._write_flow()
        result = self.run("task_start")
        self._compress_ltm_if_needed()
        return result

    def tick(self, *, force: bool = False) -> dict[str, Any]:
        """消费 activity 增量写 digest；够阈值/有意图结束时跑一次 LLM。

        ``force=True``（任务收尾）时即使没到阈值也把剩余增量落 digest + 游标。
        未到阈值的增量**不推进游标**，留给下一次 tick，避免 digest 过碎。
        """
        self._ensure_loaded()
        activities, cursor = self._read_increment()
        if not activities:
            return {}
        trigger = ""
        if self._pending_intents:
            trigger = "intent_end"
        elif len(activities) >= self.every:
            trigger = "activity"
        if trigger or force:
            self._write_digest(activities)
            self._write_cursor(cursor)
        if not trigger:
            return {}
        self._pending_intents.clear()
        result = self.run(trigger, activities=activities)
        self._compress_ltm_if_needed()
        return result

    def on_intent_end(self, intent_id: int = 0, *, role: str = "", summary: str = "") -> None:
        self._ensure_loaded()
        if intent_id:
            self._pending_intents.append(int(intent_id))
        self._advance_by_intent(role, summary)
        self._write_flow()

    def role_for_stage(self) -> str:
        """按 flow 当前 active 阶段选 worker 角色；全 done 时兜底 report。"""
        with self._lock:
            for stage in FLOW_STAGES:
                if self.states.get(stage) == FLOW_STATE_ACTIVE:
                    return {
                        "recon": "worker-recon",
                        "exploit": "worker-exploit",
                        "report": "worker-report",
                    }[stage]
        return "worker-report"

    def finish(self, done: bool) -> None:
        with self._lock:
            if done:
                for stage in FLOW_STAGES:
                    self.states[stage] = FLOW_STATE_DONE
            self._write_flow()
        try:
            self.tick(force=True)
        except Exception:  # noqa: BLE001
            pass

    # -------------------------------------------------------------- LLM 主流程
    def run(self, trigger: str, *, activities: list[Any] | None = None) -> dict[str, Any]:
        """一次完整 reminder：catalog → LLM → actions → 压缩。"""
        with self._lock:
            self._ensure_loaded()
            if self.db is None:
                return {"trigger": trigger, "skipped": "no db"}
            catalog = self._catalog_text()
            digest = self._format_increment(activities or [])
            prompt = self._build_prompt(trigger, catalog, digest)
            actions, raw = self._ask_llm(prompt)
            results, read_payload = self._execute_actions(actions)
            # 两轮：第一轮只 memory_read 时，把读到的正文回传一次再让模型写记忆。
            if read_payload and not any(
                str(r.get("action")) in ("memory_create", "graph_upsert", "memory_update")
                and r.get("ok")
                for r in results
            ):
                follow = (
                    "memory_read 结果如下（已由宿主注入，不要重复读）:\n"
                    + json.dumps(read_payload, ensure_ascii=False)[:3500]
                    + "\n\n请据此输出 JSON actions（可 graph_upsert 到 ltm）；"
                    "若无需写入返回 {\"actions\":[]}。"
                )
                actions2, raw2 = self._ask_llm(prompt + "\n\n" + follow)
                results2, _ = self._execute_actions(actions2)
                results.extend(results2)
                raw = (raw + "\n" + raw2).strip()
            summary = self._record_result(trigger, results, raw)
            self.last_run = {
                "trigger": trigger,
                "actions": len(actions),
                "results": results,
                "summary": summary,
            }
            return self.last_run

    def _ask_llm(self, prompt: str) -> tuple[list[dict[str, Any]], str]:
        """低额度调用 reminder 模型；任何失败返回空 actions。"""
        try:
            from .engine import _llm_config
            from ..kernel.llm import LLMClient
            from ..kernel.types import Message

            profile = _llm_config(self.engine.manager, self.task)
            if profile is None or not getattr(profile, "api_key", ""):
                return [], ""
            client = LLMClient(
                format=str(getattr(profile, "format", "") or "openai"),
                base_url=str(getattr(profile, "base_url", "") or ""),
                api_key=str(getattr(profile, "api_key", "") or ""),
                model=str(getattr(profile, "model", "") or ""),
                proxy=str(getattr(profile, "proxy", "") or ""),
                timeout=60,
                max_tokens=LLM_MAX_TOKENS,
            )
            reply, _usage = client.complete(
                system=[REMINDER_SYSTEM],
                messages=[Message(role="user", content=prompt)],
                tools=[],
            )
            raw = _reply_text(reply)
            return _parse_actions(raw), raw
        except Exception as exc:  # noqa: BLE001 - reminder 失败不能影响任务
            log.warning("[reminder] task %s LLM 调用失败: %s", self.task_id, exc)
            return [], ""

    def _build_prompt(self, trigger: str, catalog: str, digest: str) -> str:
        flow = " ".join("%s=%s" % (s, self.states.get(s, "pending")) for s in FLOW_STAGES)
        return (
            "[MEMORY CATALOG]（你已调用 memory_catalog()，以下是宿主返回的目录）\n"
            + catalog
            + "\n\n【STM flow】"
            + flow
            + ("\n\n【本次增量 digest】\n" + digest if digest else "")
            + "\n\n【触发原因】"
            + str(trigger)
            + "\n\n请返回 JSON actions（不要解释文字）。"
        )

    def _catalog_text(self) -> str:
        if self.library is None:
            return "(记忆库不可用)"
        try:
            return self.library.catalog_text(
                max_tokens=CATALOG_TOKEN_BUDGET,
                page_size=40,
                include_archived=True,
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("[reminder] task %s 渲染 catalog 失败: %s", self.task_id, exc)
            return "(目录渲染失败)"

    # -------------------------------------------------------------- 动作执行
    def _execute_actions(self, actions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        results: list[dict[str, Any]] = []
        read_payload: list[dict[str, Any]] = []
        for action in actions:
            name = str(action.get("action") or action.get("type") or "").strip().lower()
            try:
                result, read = self._execute_one(name, action)
                results.append({"action": name, "ok": True, "result": result})
                if read:
                    read_payload.extend(read)
            except Exception as exc:  # noqa: BLE001 - 单条失败不影响其它动作
                results.append(
                    {
                        "action": name,
                        "ok": False,
                        "error": "%s: %s" % (type(exc).__name__, exc),
                    }
                )
        return results, read_payload

    def _execute_one(self, name: str, action: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
        if name == "memory_read":
            ids = [str(i) for i in (action.get("item_ids") or []) if str(i).strip()]
            if self.library is None:
                raise RuntimeError("记忆库不可用")
            out = []
            for item_id in ids[:8]:
                item = self.library.get(item_id)
                out.append(
                    {
                        "id": item.get("id"),
                        "title": item.get("title"),
                        "text": str(item.get("text") or "")[:500],
                        "refs": item.get("refs"),
                    }
                )
            return {"read": len(out)}, out

        if name == "memory_create":
            if self.library is None:
                raise RuntimeError("记忆库不可用")
            title = str(action.get("title") or "").strip()
            text = str(action.get("text") or "").strip()
            refs = action.get("refs")
            memory_rules.assert_rememberable(text, refs=refs, title=title)
            item = self.library.create(
                title=title,
                text=text,
                kind=str(action.get("kind") or ""),
                tags=action.get("tags"),
                refs=refs,
            )
            return {"id": item.get("id")}, []

        if name == "memory_update":
            if self.library is None:
                raise RuntimeError("记忆库不可用")
            item_id = str(action.get("item_id") or "").strip()
            old = self.library.get(item_id)
            new_title = str(action.get("title") or old.get("title") or "").strip()
            new_text = str(action.get("text") or old.get("text") or "").strip()
            refs = action.get("refs") or old.get("refs") or []
            memory_rules.assert_rememberable(new_text, refs=refs, title=new_title)
            created = self.library.create(
                title=new_title,
                text=new_text,
                kind=str(action.get("kind") or old.get("kind") or ""),
                tags=action.get("tags") or old.get("tags"),
                refs=refs,
            )
            self.library.delete(item_id)
            return {"old_id": item_id, "new_id": created.get("id")}, []

        if name == "memory_delete":
            if self.library is None:
                raise RuntimeError("记忆库不可用")
            item_id = str(action.get("item_id") or "").strip()
            return {"deleted": bool(self.library.delete(item_id)), "id": item_id}, []

        if name == "graph_upsert":
            scope = str(action.get("scope") or "ltm").strip().lower()
            if scope not in ("ltm", "stm"):
                raise ValueError("scope 只能是 ltm/stm")
            text = str(action.get("text") or "").strip()
            refs = action.get("refs")
            memory_rules.assert_rememberable(text, refs=refs)
            result = self.db.memory_graph_upsert(
                scope=scope,
                kind=str(action.get("kind") or ""),
                text=text,
                refs=refs,
                score=float(action.get("score") or 0),
                task_id=None if scope == "ltm" else self.task_id,
            )
            return result, []

        if name == "graph_link":
            src = _safe_int(action.get("src_id"))
            dsts = [_safe_int(v) for v in (action.get("dst_ids") or []) if _safe_int(v) > 0]
            rel = str(action.get("rel") or "").strip()
            if src <= 0 or not rel or not dsts:
                raise ValueError("graph_link 需要 src_id/dst_ids/rel")
            created = self.db.memory_graph_add_edges(src, dsts, rel)
            return {"edges": created}, []

        if name == "flow_set":
            states = action.get("states")
            if not isinstance(states, dict):
                raise ValueError("flow_set.states 必须是对象")
            normalized = {
                stage: str(states.get(stage) or self.states.get(stage) or FLOW_STATE_PENDING)
                for stage in FLOW_STAGES
            }
            self.states.update(normalized)
            flow_set(self.db, self.task_id, self.states, refs=[self.task_id])
            return {"flow": dict(self.states)}, []

        raise ValueError("未知动作: " + (name or "(空)"))

    # -------------------------------------------------------------- digest
    def _read_increment(self) -> tuple[list[Any], int]:
        if self.store is None or self.db is None:
            return [], 0
        try:
            cursor = int(self.db.memory_cursor_get(self.task_id) or 0)
        except Exception:  # noqa: BLE001
            cursor = 0
        try:
            activities, new_cursor = self.store.activity_list(None, cursor, 200)
        except Exception as exc:  # noqa: BLE001
            log.debug("[reminder] task %s 读 activity 增量失败: %s", self.task_id, exc)
            return [], cursor
        return list(activities), int(new_cursor)

    def _format_increment(self, activities: list[Any]) -> str:
        lines: list[str] = []
        for activity in activities[-MAX_DIGEST_ACTIVITIES:]:
            activity_id = _safe_int(getattr(activity, "id", 0))
            summary = ""
            if self.store is not None and activity_id > 0:
                try:
                    summary = str(self.store.activity_detail(activity_id) or "")
                except Exception:  # noqa: BLE001
                    summary = ""
            if not summary:
                summary = str(getattr(activity, "summary", "") or "")
            label = "#%s %s/%s" % (
                activity_id or "?",
                str(getattr(activity, "worker", "") or "-"),
                str(getattr(activity, "tool", "") or getattr(activity, "kind", "") or "-"),
            )
            lines.append(memory_rules.digest_line(label, summary, limit=300))
        return "\n".join(lines)

    def _write_digest(self, activities: list[Any]) -> None:
        if self.db is None or not activities:
            return
        ids = [_safe_int(getattr(a, "id", 0)) for a in activities]
        ids = [value for value in ids if value > 0]
        body = self._format_increment(activities)
        text = "STM digest +%d activity\n%s" % (len(activities), body)
        text = memory_rules.redact_targets(text, limit=6000)
        try:
            memory_rules.assert_rememberable(text, refs=ids or [self.task_id])
        except memory_rules.MemoryRuleError as exc:
            log.info("[reminder] task %s digest 被硬规则拒绝: %s", self.task_id, exc)
            return
        try:
            self.db.memory_graph_upsert(
                scope="stm",
                kind="digest",
                text=text,
                refs=ids or [self.task_id],
                score=float(len(activities)),
                task_id=self.task_id,
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("[reminder] task %s digest 落库失败: %s", self.task_id, exc)

    def _write_cursor(self, cursor: int) -> None:
        if self.db is None or cursor <= 0:
            return
        try:
            self.db.memory_cursor_set(self.task_id, cursor)
        except Exception as exc:  # noqa: BLE001
            log.debug("[reminder] task %s 游标写入失败: %s", self.task_id, exc)

    def _record_result(self, trigger: str, results: list[dict[str, Any]], raw: str) -> str:
        ok = sum(1 for r in results if r.get("ok"))
        failed = [r for r in results if not r.get("ok")]
        summary = "reminder trigger=%s actions=%d ok=%d failed=%d" % (
            trigger,
            len(results),
            ok,
            len(failed),
        )
        detail = summary
        if failed:
            detail += "\n" + json.dumps(failed, ensure_ascii=False)[:1500]
        try:
            self.engine._emit_activity(self.task, "reminder", "text", detail)
        except Exception:  # noqa: BLE001
            pass
        return summary

    # -------------------------------------------------------------- flow / LTM
    def _advance_by_intent(self, role: str, summary: str) -> None:
        text = str(role or "") + " " + str(summary or "")
        lowered = text.lower()
        with self._lock:
            if "recon" in lowered or any(tool in lowered for tool in _RECON_TOOLS):
                if self.states.get("recon") != FLOW_STATE_DONE:
                    self.states["recon"] = FLOW_STATE_DONE
                if self.states.get("exploit") == FLOW_STATE_PENDING:
                    self.states["exploit"] = FLOW_STATE_ACTIVE
            if "exploit" in lowered or any(tool in lowered for tool in _EXPLOIT_TOOLS):
                self.states["recon"] = FLOW_STATE_DONE
                self.states["exploit"] = FLOW_STATE_DONE
                if self.states.get("report") == FLOW_STATE_PENDING:
                    self.states["report"] = FLOW_STATE_ACTIVE
            if "report" in lowered or any(tool in lowered for tool in _REPORT_TOOLS):
                self.states["report"] = FLOW_STATE_DONE

    def _write_flow(self) -> None:
        if self.db is None:
            return
        try:
            flow_set(self.db, self.task_id, self.states, refs=[self.task_id])
        except Exception as exc:  # noqa: BLE001
            log.debug("[reminder] task %s flow 写入失败: %s", self.task_id, exc)

    def _ensure_loaded(self) -> None:
        if self._loaded or self.db is None:
            self._loaded = True
            return
        self._loaded = True
        try:
            current = flow_get(self.db, self.task_id)
        except Exception:  # noqa: BLE001
            return
        if any(value != FLOW_STATE_PENDING for value in current.values()):
            self.states.update(current)

    def _compress_ltm_if_needed(self) -> dict[str, Any] | None:
        """LTM > 200：低分节点 → Library → graph_delete；库满先 archive。"""
        if self.db is None or self.library is None:
            return None
        try:
            from ..db.memory import LTM_NODE_LIMIT

            nodes = self.db.memory_graph_list(scope="ltm", limit=1000)
            if len(nodes) <= LTM_NODE_LIMIT:
                return None
            candidates = self.db.memory_graph_compress_candidates(
                scope="ltm", limit=len(nodes) - LTM_NODE_LIMIT
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("[reminder] task %s LTM 压缩扫描失败: %s", self.task_id, exc)
            return None
        compressed = 0
        archived = 0
        errors = 0
        for node in candidates:
            text = str(getattr(node, "text", "") or "").strip()
            if not text:
                continue
            refs = getattr(node, "refs", None) or [int(getattr(node, "id", 0) or 0)]
            title = text.splitlines()[0][:60] or "LTM %s" % getattr(node, "id", "?")
            try:
                memory_rules.assert_rememberable(text, refs=refs, title=title)
            except memory_rules.MemoryRuleError:
                continue
            try:
                try:
                    self.library.create(
                        title=title,
                        text=text,
                        kind=str(getattr(node, "kind", "") or "ltm"),
                        tags=["ltm", "compressed"],
                        refs=refs,
                    )
                except MemoryCapacityError:
                    oldest = self._oldest_library_item()
                    if oldest:
                        self.library.archive(oldest, True)
                        archived += 1
                    self.library.create(
                        title=title,
                        text=text,
                        kind=str(getattr(node, "kind", "") or "ltm"),
                        tags=["ltm", "compressed"],
                        refs=refs,
                    )
                self.db.memory_graph_delete(int(getattr(node, "id", 0) or 0))
                compressed += 1
            except Exception as exc:  # noqa: BLE001 - 单条失败不整体失败
                errors += 1
                log.warning("[reminder] task %s LTM 压缩单条失败: %s", self.task_id, exc)
        if compressed or archived or errors:
            summary = (
                "reminder LTM 压缩: compressed=%d archived=%d errors=%d"
                % (compressed, archived, errors)
            )
            try:
                self.engine._emit_activity(self.task, "reminder", "text", summary)
            except Exception:  # noqa: BLE001
                pass
        return {"compressed": compressed, "archived": archived, "errors": errors}

    def _oldest_library_item(self) -> str:
        try:
            items = self.library.list(include_archived=False)
        except Exception:  # noqa: BLE001
            return ""
        if not items:
            return ""
        return str(items[0].get("id") or "")


__all__ = [
    "CATALOG_TOKEN_BUDGET",
    "DEFAULT_EVERY",
    "LLM_MAX_TOKENS",
    "MAX_ACTIONS",
    "REMINDER_SYSTEM",
    "ReminderWorker",
]
