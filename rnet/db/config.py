"""配置:LLM 配置(profile)、Agent 定义、Prompt 模板。

> 早期分批翻译时这里写的是 "PARTIAL — 当前覆盖 1-184 行,DeleteProfile 之后的
> Agent 与 Prompt 部分待后续批次"。**那段注释已过期** —— 后续批次已经补完,
> 文件现在 1135 行、覆盖 LLMProfile / Agent / Prompt / MCP / Skill 可见性全部。
>
> 唯一没有同名函数的是 ``DeleteProfileContext`` —— Python 的 ``delete_profile``
> 不需要 ``context.Context`` 参数(用 ``with conn.transaction()`` 代替),
> 所以 Go 的两个函数(``DeleteProfile`` / ``DeleteProfileContext``)在这里合并成一个。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .db import DB, DbError
from .llmretry import RetryOverride, RetryRule

#: 每个 profile 的三层重试覆盖。实现与夹取在 llmretry.py。
__all__ = ["LLMProfile", "RetryOverride", "PROFILE_COLS", "PROFILE_COLS_KEY", "scan_profile"]


@dataclass(slots=True)
class LLMProfile:
    """一个 LLM 端点配置。"""

    id: int = 0
    name: str = ""
    format: str = ""
    base_url: str = ""
    proxy: str = ""       # LLM 出站代理(http/https/socks5);空=用环境变量
    model: str = ""
    api_key: str = ""     # 永不序列化给 UI
    api_key_hint: str = ""
    rate_per_second: float = 0.0
    rate_per_minute: float = 0.0
    context_window_k: int = 0   # 上下文窗口(K tokens);0=默认 200K,上限 1000
    thinking_type: str = ""     # 思考开关:""=不发;"disabled"/"enabled"
    reasoning_effort: str = ""  # 思考强度:""=不发;"low"/"medium"/"high"/"xhigh"/"max"
    is_default: bool = False
    priority: int = 0           # 故障转移链顺序:越大越前;active 恒在最前
    pool_exclude: bool = False  # true=不进故障转移链(显式绑定仍可用)
    streaming: bool = True      # true=SSE;false=真非流式
    max_tokens: int = 0         # 单次回复上限;0=不限制
    max_tokens_field: str = ""  # 仅 openai 格式:""=max_tokens;"max_completion_tokens"=新键
    session_header_key: str = ""  # 非空时每个请求带同名头,值为本次运行的 session id
    retry: RetryOverride = field(default_factory=RetryOverride)

    def to_dict(self) -> dict[str, Any]:
        """给 API 的形态(不含 api_key)。"""
        return {
            "id": self.id,
            "name": self.name,
            "format": self.format,
            "base_url": self.base_url,
            "proxy": self.proxy,
            "model": self.model,
            "api_key_hint": self.api_key_hint,
            "rate_per_second": self.rate_per_second,
            "rate_per_minute": self.rate_per_minute,
            "context_window_k": self.context_window_k,
            "thinking_type": self.thinking_type,
            "reasoning_effort": self.reasoning_effort,
            "is_default": self.is_default,
            "priority": self.priority,
            "pool_exclude": self.pool_exclude,
            "streaming": self.streaming,
            "max_tokens": self.max_tokens,
            "max_tokens_field": self.max_tokens_field,
            "session_header_key": self.session_header_key,
            "retry": {
                "connect": {"attempts": self.retry.connect.attempts, "interval_ms": self.retry.connect.interval_ms},
                "empty": {"attempts": self.retry.empty.attempts, "interval_ms": self.retry.empty.interval_ms},
                "stream": {"attempts": self.retry.stream.attempts, "interval_ms": self.retry.stream.interval_ms},
            },
        }


#: 重试列(6 列)。
PROFILE_RETRY_COLS = (
    "COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),"
    "COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),"
    "COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0)"
)

#: 列表读取列(用 hint,不含 api key)。
PROFILE_COLS = (
    "id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key_hint,''),"
    "rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,"
    "priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),"
    "COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),"
    + PROFILE_RETRY_COLS
)

#: 单行读取列(含真实 api_key)。
PROFILE_COLS_KEY = (
    "id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key,''),"
    "rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,"
    "priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),"
    "COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),"
    + PROFILE_RETRY_COLS
)


def scan_profile(row: tuple[Any, ...] | None, into_key: bool = False) -> LLMProfile | None:
    """扫描 ``PROFILE_COLS`` / ``PROFILE_COLS_KEY`` 的一行。

    第 7 列按调用方用的列集落进 ``api_key`` 或 ``api_key_hint``。
    """
    if row is None:
        return None
    profile = LLMProfile(
        id=int(row[0]),
        name=str(row[1] or ""),
        format=str(row[2] or ""),
        base_url=str(row[3] or ""),
        proxy=str(row[4] or ""),
        model=str(row[5] or ""),
        rate_per_second=float(row[7] or 0),
        rate_per_minute=float(row[8] or 0),
        context_window_k=int(row[9] or 0),
        reasoning_effort=str(row[10] or ""),
        is_default=bool(row[11]),
        priority=int(row[12] or 0),
        pool_exclude=bool(row[13]),
        thinking_type=str(row[14] or ""),
        streaming=bool(row[15]),
        max_tokens=int(row[16] or 0),
        max_tokens_field=str(row[17] or ""),
        session_header_key=str(row[18] or ""),
        retry=RetryOverride(
            connect=RetryRule(attempts=int(row[19] or 0), interval_ms=int(row[20] or 0)),
            empty=RetryRule(attempts=int(row[21] or 0), interval_ms=int(row[22] or 0)),
            stream=RetryRule(attempts=int(row[23] or 0), interval_ms=int(row[24] or 0)),
        ),
    )
    if into_key:
        profile.api_key = str(row[6] or "")
    else:
        profile.api_key_hint = str(row[6] or "")
    return profile


def _list_profiles(self: DB) -> list[LLMProfile]:
    """全部 profile(按 id)。"""
    rows = self.fetch_all("SELECT " + PROFILE_COLS + " FROM llm_profiles ORDER BY id")
    out: list[LLMProfile] = []
    for row in rows:
        profile = scan_profile(row)
        if profile is not None:
            out.append(profile)
    return out


def _active_profile(self: DB) -> LLMProfile | None:
    """默认(active)profile,带 api key。"""
    return scan_profile(
        self.fetch_one("SELECT " + PROFILE_COLS_KEY + " FROM llm_profiles WHERE is_default LIMIT 1"),
        into_key=True,
    )


def _profile_by_id(self: DB, profile_id: int) -> LLMProfile | None:
    """按 id 取一个 profile(带 api key)。"""
    return scan_profile(
        self.fetch_one(
            "SELECT " + PROFILE_COLS_KEY + " FROM llm_profiles WHERE id=%s", (profile_id,)
        ),
        into_key=True,
    )


def _pool_profiles(self: DB) -> list[LLMProfile]:
    """故障转移链(含 api key),按运行顺序。

    active 最前,然后其余有 key 且未排除的按 priority DESC、id ASC。
    没有 api key 的 profile 无法服务请求,永远不进链。
    **顺序本身就是策略** —— 调用方从前到后走这个列表。
    """
    rows = self.fetch_all(
        "SELECT " + PROFILE_COLS_KEY + " FROM llm_profiles\n"
        "WHERE COALESCE(api_key,'') <> '' AND (is_default OR NOT pool_exclude)\n"
        "ORDER BY is_default DESC, priority DESC, id ASC"
    )
    out: list[LLMProfile] = []
    for row in rows:
        profile = scan_profile(row, into_key=True)
        if profile is not None:
            out.append(profile)
    return out


def _save_profile(self: DB, profile: LLMProfile) -> int:
    """插入(id==0)或更新一个 profile。

    更新时空的 api_key 表示"保持原值"。写入前先把 retry 夹取一遍。
    """
    hint = profile.api_key_hint
    if len(profile.api_key) >= 4:
        hint = "…" + profile.api_key[-4:]
    retry = profile.retry.clamped()

    if profile.id == 0:
        row = self.fetch_one(
            """INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,streaming,max_tokens,max_tokens_field,session_header_key,retry_connect_attempts,retry_connect_interval_ms,retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms)
VALUES (%s,%s,NULLIF(%s,''),NULLIF(%s,''),%s,NULLIF(%s,''),NULLIF(%s,''),%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (
                profile.name,
                profile.format,
                profile.base_url,
                profile.proxy,
                profile.model,
                profile.api_key,
                hint,
                profile.rate_per_second,
                profile.rate_per_minute,
                profile.context_window_k,
                profile.reasoning_effort,
                profile.priority,
                profile.pool_exclude,
                profile.thinking_type,
                profile.streaming,
                profile.max_tokens,
                profile.max_tokens_field,
                profile.session_header_key,
                retry.connect.attempts,
                retry.connect.interval_ms,
                retry.empty.attempts,
                retry.empty.interval_ms,
                retry.stream.attempts,
                retry.stream.interval_ms,
            ),
        )
        if row is None:
            raise ValueError("save profile: RETURNING 没有返回 id")
        return int(row[0])

    common = (
        profile.name,
        profile.format,
        profile.base_url,
        profile.proxy,
        profile.model,
    )
    tail = (
        profile.rate_per_second,
        profile.rate_per_minute,
        profile.context_window_k,
        profile.reasoning_effort,
        profile.priority,
        profile.pool_exclude,
        profile.thinking_type,
        profile.streaming,
        profile.max_tokens,
        profile.max_tokens_field,
        profile.session_header_key,
        retry.connect.attempts,
        retry.connect.interval_ms,
        retry.empty.attempts,
        retry.empty.interval_ms,
        retry.stream.attempts,
        retry.stream.interval_ms,
    )
    if profile.api_key == "":
        self.exec(
            "UPDATE llm_profiles SET name=%s,format=%s,base_url=NULLIF(%s,''),proxy=NULLIF(%s,''),model=%s,"
            "rate_per_second=%s,rate_per_minute=%s,context_window_k=%s,reasoning_effort=%s,priority=%s,"
            "pool_exclude=%s,thinking_type=%s,streaming=%s,max_tokens=%s,max_tokens_field=%s,"
            "session_header_key=%s,retry_connect_attempts=%s,retry_connect_interval_ms=%s,"
            "retry_empty_attempts=%s,retry_empty_interval_ms=%s,retry_stream_attempts=%s,"
            "retry_stream_interval_ms=%s WHERE id=%s",
            (*common, *tail, profile.id),
        )
        return profile.id

    self.exec(
        "UPDATE llm_profiles SET name=%s,format=%s,base_url=NULLIF(%s,''),proxy=NULLIF(%s,''),model=%s,"
        "api_key=%s,api_key_hint=%s,rate_per_second=%s,rate_per_minute=%s,context_window_k=%s,"
        "reasoning_effort=%s,priority=%s,pool_exclude=%s,thinking_type=%s,streaming=%s,max_tokens=%s,"
        "max_tokens_field=%s,session_header_key=%s,retry_connect_attempts=%s,"
        "retry_connect_interval_ms=%s,retry_empty_attempts=%s,retry_empty_interval_ms=%s,"
        "retry_stream_attempts=%s,retry_stream_interval_ms=%s WHERE id=%s",
        (*common, profile.api_key, hint, *tail, profile.id),
    )
    return profile.id


DB.list_profiles = _list_profiles  # type: ignore[attr-defined]
DB.active_profile = _active_profile  # type: ignore[attr-defined]
DB.profile_by_id = _profile_by_id  # type: ignore[attr-defined]
DB.pool_profiles = _pool_profiles  # type: ignore[attr-defined]
DB.save_profile = _save_profile  # type: ignore[attr-defined]
# ================================================================
# 本段:Agent 定义与 CRUD、LLM profile 引用锁。


class LLMProfileNotFound(DbError):
    """LLM 配置不存在。"""


@dataclass(slots=True)
class Agent:
    """一个 agent 定义。"""

    id: int = 0
    key: str = ""
    name: str = ""
    description: str = ""
    role: str = ""
    builtin: bool = False
    enabled: bool = False
    #: 绑定的 LLM 配置;None=跟随任务/会话 pin,再回退全局激活
    llm_profile_id: int | None = None
    max_turns: int = 0          # 单次运行最大轮次;0=不限制
    run_secs: int = 0           # worker 单次运行墙钟上限(秒);0=不限制
    web_search: bool = False    # 是否启用网络搜索(受系统全局开关门控)
    interactive_shell: bool = False   # 是否启用交互式 shell
    wrapup_prompt: str = ""     # 收尾提示词;空=用代码内置默认
    wrapup_max_turns: int = 0   # 收尾阶段轮数预算;0=用代码内置默认
    task_timeout_wrapup_prompt: str = ""
    task_timeout_wrapup_max_turns: int = 0
    #: P3 触发后处理策略(仅自定义 agent 有意义)
    trigger_run_mode: str = ""       # serial|parallel
    trigger_merge_mode: str = ""     # by_task|all|none(仅 serial)
    trigger_max_parallel: int = 0    # 仅 parallel;0=不限

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key": self.key,
            "name": self.name,
            "description": self.description,
            "role": self.role,
            "builtin": self.builtin,
            "enabled": self.enabled,
            "llm_profile_id": self.llm_profile_id,
            "max_turns": self.max_turns,
            "run_seconds": self.run_secs,
            "web_search": self.web_search,
            "interactive_shell": self.interactive_shell,
            "wrapup_prompt": self.wrapup_prompt,
            "wrapup_max_turns": self.wrapup_max_turns,
            "task_timeout_wrapup_prompt": self.task_timeout_wrapup_prompt,
            "task_timeout_wrapup_max_turns": self.task_timeout_wrapup_max_turns,
            "trigger_run_mode": self.trigger_run_mode,
            "trigger_merge_mode": self.trigger_merge_mode,
            "trigger_max_parallel": self.trigger_max_parallel,
        }


#: Agent 列(19 列)。
AGENT_COLS = (
    "id,key,name,COALESCE(description,''),role,builtin,enabled,COALESCE(max_turns,0),"
    "COALESCE(run_seconds,600),COALESCE(web_search,false),COALESCE(interactive_shell,false),"
    "COALESCE(wrapup_prompt,''),COALESCE(wrapup_max_turns,0),"
    "COALESCE(task_timeout_wrapup_prompt,''),COALESCE(task_timeout_wrapup_max_turns,0),"
    "COALESCE(trigger_run_mode,'serial'),COALESCE(trigger_merge_mode,'all'),"
    "COALESCE(trigger_max_parallel,5),llm_profile_id"
)


def scan_agent(row: tuple[Any, ...] | None) -> Agent | None:
    """扫描一行 agent。(``llm_profile_id`` 可空)。"""
    if row is None:
        return None
    return Agent(
        id=int(row[0]),
        key=str(row[1] or ""),
        name=str(row[2] or ""),
        description=str(row[3] or ""),
        role=str(row[4] or ""),
        builtin=bool(row[5]),
        enabled=bool(row[6]),
        max_turns=int(row[7] or 0),
        run_secs=int(row[8] or 0),
        web_search=bool(row[9]),
        interactive_shell=bool(row[10]),
        wrapup_prompt=str(row[11] or ""),
        wrapup_max_turns=int(row[12] or 0),
        task_timeout_wrapup_prompt=str(row[13] or ""),
        task_timeout_wrapup_max_turns=int(row[14] or 0),
        trigger_run_mode=str(row[15] or ""),
        trigger_merge_mode=str(row[16] or ""),
        trigger_max_parallel=int(row[17] or 0),
        llm_profile_id=None if row[18] is None else int(row[18]),
    )


def _list_agents(self: DB) -> list[Agent]:
    """全部 agent(按 id)。"""
    out: list[Agent] = []
    for row in self.fetch_all("SELECT " + AGENT_COLS + " FROM agents ORDER BY id"):
        agent = scan_agent(row)
        if agent is not None:
            out.append(agent)
    return out


def _get_agent_by_key(self: DB, key: str) -> Agent | None:
    """按 key 取 agent。"""
    return scan_agent(self.fetch_one("SELECT " + AGENT_COLS + " FROM agents WHERE key=%s", (key,)))


def _agent_binding_counts(self: DB) -> tuple[dict[int, int], dict[int, int], dict[str, int]]:
    """每个 agent 的绑定计数(几条分组查询,不做 N+1)。

    返回 (mcp, skill, tools):前两个按 agent id,最后一个按 agent key
    (``tools.agents`` 是 agent key 的 JSONB 数组)。缺键即为 0。
    """
    mcp: dict[int, int] = {}
    skill: dict[int, int] = {}
    tools: dict[str, int] = {}

    for row in self.fetch_all(
        "SELECT agent_id, count(DISTINCT resource_id) FROM agent_visibility "
        "WHERE resource_kind='mcp' AND enabled GROUP BY agent_id"
    ):
        mcp[int(row[0])] = int(row[1] or 0)
    for row in self.fetch_all(
        "SELECT agent_id, count(*) FROM agent_skill_visibility WHERE enabled GROUP BY agent_id"
    ):
        skill[int(row[0])] = int(row[1] or 0)
    for row in self.fetch_all(
        "SELECT elem, count(*) FROM tools, jsonb_array_elements_text(agents) AS elem GROUP BY elem"
    ):
        tools[str(row[0] or "")] = int(row[1] or 0)
    return mcp, skill, tools


def _create_agent(self: DB, key: str, name: str, description: str) -> Agent:
    """插入一个自定义对话 agent(role='assistant')。"""
    agent = scan_agent(
        self.fetch_one(
            """
INSERT INTO agents(key, name, description, role, builtin, enabled)
VALUES (%s, %s, NULLIF(%s,''), 'assistant', false, true)
RETURNING """
            + AGENT_COLS,
            (key, name, description),
        )
    )
    if agent is None:
        raise DbError("create agent: RETURNING 没有返回行")
    return agent


def _update_agent_meta(self: DB, key: str, name: str, description: str) -> None:
    """更新自定义 agent 的显示名与描述(内置 agent 不动)。"""
    self.exec(
        "UPDATE agents SET name=%s, description=NULLIF(%s,'') WHERE key=%s AND builtin=false",
        (name, description, key),
    )


def _delete_agent(self: DB, key: str) -> None:
    """删除自定义 agent(builtin=false 守卫)。"""
    self.exec("DELETE FROM agents WHERE key=%s AND builtin=false", (key,))


def _set_agent_max_turns(self: DB, key: str, max_turns: int) -> None:
    """更新 max_turns(0=不限)。"""
    self.exec(
        "UPDATE agents SET max_turns=%s WHERE key=%s",
        (max(0, max_turns), key),
    )


def lock_llm_profile_for_reference(conn: Any, profile_id: int | None) -> None:
    """给被引用的 profile 加 KEY SHARE 锁。

    调用方必须已经持有引用它的子行锁 —— 这是"先子行后配置行"的固定加锁顺序,
    避免与 DeleteProfile 形成死锁。
    """
    if profile_id is None:
        return
    row = conn.execute(
        "SELECT id FROM llm_profiles WHERE id=%s FOR KEY SHARE", (profile_id,)
    ).fetchone()
    if row is None:
        raise LLMProfileNotFound("LLM profile not found")


def _set_agent_llm_profile(self: DB, key: str, profile_id: int | None) -> None:
    """绑定/解绑 agent 的 LLM 配置。

    运行时优先级:agent 绑定 → 任务/会话 pin → 全局激活。
    """
    with self.transaction() as conn:
        # DeleteProfile 先锁引用行再锁 profile;这里保持同样顺序
        row = conn.execute(
            "SELECT id FROM agents WHERE key=%s FOR UPDATE", (key,)
        ).fetchone()
        if row is None:
            return   # 保持旧 UPDATE 语义:未知 key 是 no-op
        agent_id = int(row[0])
        lock_llm_profile_for_reference(conn, profile_id)
        conn.execute(
            "UPDATE agents SET llm_profile_id=%s WHERE id=%s", (profile_id, agent_id)
        )


def _set_agent_web_search(self: DB, key: str, on: bool) -> None:
    """切换 agent 的网络搜索(仍受全局总开关门控)。"""
    self.exec("UPDATE agents SET web_search=%s WHERE key=%s", (on, key))


def _set_agent_interactive_shell(self: DB, key: str, on: bool) -> None:
    """切换 agent 的交互式 shell 工具族。"""
    self.exec("UPDATE agents SET interactive_shell=%s WHERE key=%s", (on, key))


def _set_agent_wrapup_prompt(self: DB, key: str, prompt: str) -> None:
    """存收尾提示词(空=用代码内置默认)。"""
    self.exec("UPDATE agents SET wrapup_prompt=%s WHERE key=%s", (prompt, key))


def _set_agent_wrapup_max_turns(self: DB, key: str, turns: int) -> None:
    """存收尾阶段轮数预算(0=默认)。"""
    self.exec("UPDATE agents SET wrapup_max_turns=%s WHERE key=%s", (turns, key))


def _set_agent_task_timeout_wrapup(self: DB, key: str, prompt: str, max_turns: int) -> None:
    """存任务级超时收尾词与轮数预算(空/0=默认)。"""
    self.exec(
        "UPDATE agents SET task_timeout_wrapup_prompt=%s, task_timeout_wrapup_max_turns=%s WHERE key=%s",
        (prompt, max_turns, key),
    )


def _set_agent_run_seconds(self: DB, key: str, run_secs: int) -> None:
    """更新 run_seconds 墙钟预算(0=不限)。"""
    self.exec("UPDATE agents SET run_seconds=%s WHERE key=%s", (max(0, run_secs), key))


def _set_agent_trigger_behavior(
    self: DB, key: str, run_mode: str, merge_mode: str, max_parallel: int
) -> None:
    """存 P3 触发后处理策略(枚举白名单校验,非法值回落默认)。"""
    if run_mode not in ("serial", "parallel"):
        run_mode = "serial"
    if merge_mode not in ("by_task", "all", "none"):
        merge_mode = "by_task"
    self.exec(
        "UPDATE agents SET trigger_run_mode=%s, trigger_merge_mode=%s, trigger_max_parallel=%s WHERE key=%s",
        (run_mode, merge_mode, max(0, max_parallel), key),
    )


DB.list_agents = _list_agents  # type: ignore[attr-defined]
DB.get_agent_by_key = _get_agent_by_key  # type: ignore[attr-defined]
DB.agent_binding_counts = _agent_binding_counts  # type: ignore[attr-defined]
DB.create_agent = _create_agent  # type: ignore[attr-defined]
DB.update_agent_meta = _update_agent_meta  # type: ignore[attr-defined]
DB.delete_agent = _delete_agent  # type: ignore[attr-defined]
DB.set_agent_max_turns = _set_agent_max_turns  # type: ignore[attr-defined]
DB.set_agent_llm_profile = _set_agent_llm_profile  # type: ignore[attr-defined]
DB.set_agent_web_search = _set_agent_web_search  # type: ignore[attr-defined]
DB.set_agent_interactive_shell = _set_agent_interactive_shell  # type: ignore[attr-defined]
DB.set_agent_wrapup_prompt = _set_agent_wrapup_prompt  # type: ignore[attr-defined]
DB.set_agent_wrapup_max_turns = _set_agent_wrapup_max_turns  # type: ignore[attr-defined]
DB.set_agent_task_timeout_wrapup = _set_agent_task_timeout_wrapup  # type: ignore[attr-defined]
DB.set_agent_run_seconds = _set_agent_run_seconds  # type: ignore[attr-defined]
DB.set_agent_trigger_behavior = _set_agent_trigger_behavior  # type: ignore[attr-defined]
# ================================================================
# 本段:删除 LLM 配置(引用锁 + 重试)、设为默认。


class ActiveLLMProfileDelete(DbError):
    """不能删除正在使用的配置。"""


class LLMProfileReferencesChanged(DbError):
    """删除期间引用发生变化,请重试。"""


def lock_profile_reference_rows(conn: Any, sql: str, profile_id: int) -> set[int]:
    """锁住一批引用行并返回 id 集合。"""
    return {int(row[0]) for row in conn.execute(sql, (profile_id,)).fetchall()}


def _delete_profile_impl(conn: Any, profile_id: int) -> bool:
    """返回 True 表示"引用发生了变化,应当重试"。

    **加锁顺序**:先锁引用行(任务/agent/会话),最后才锁 profile 行。
    反过来会与 setter 的"子行 → profile"顺序形成死锁。
    """
    # 这条 SQL 需要三个相同参数,不能用通用的单参数锁函数
    locked_tasks = {
        int(row[0])
        for row in conn.execute(
            """SELECT t.id
FROM tasks t
WHERE t.llm_profile_id=%s
   OR t.active_llm_profile_id=%s
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=%s
   )
ORDER BY t.id
FOR UPDATE OF t""",
            (profile_id, profile_id, profile_id),
        ).fetchall()
    }
    locked_agents = lock_profile_reference_rows(
        conn,
        "SELECT id FROM agents WHERE llm_profile_id=%s ORDER BY id FOR UPDATE",
        profile_id,
    )
    locked_conversations = lock_profile_reference_rows(
        conn,
        "SELECT id FROM conversations WHERE llm_profile_id=%s ORDER BY id FOR UPDATE",
        profile_id,
    )

    row = conn.execute(
        "SELECT is_default FROM llm_profiles WHERE id=%s FOR UPDATE", (profile_id,)
    ).fetchone()
    if row is None:
        raise LLMProfileNotFound("LLM profile not found")
    if bool(row[0]):
        raise ActiveLLMProfileDelete(
            "cannot delete the active LLM profile; activate another profile first"
        )

    # 事务取到 profile 锁之前,可能有任务又提交了一条新引用。这里若有未加锁的
    # 引用就重试 —— 但**绝不**在持有 profile 锁时再去锁新任务(那会重建倒序)。
    refs = conn.execute(
        """SELECT ref_kind, ref_id FROM (
	SELECT 'task'::text AS ref_kind, t.id AS ref_id
FROM tasks t
WHERE t.llm_profile_id=%s
   OR t.active_llm_profile_id=%s
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=%s
   )
	UNION ALL
	SELECT 'agent', a.id FROM agents a WHERE a.llm_profile_id=%s
	UNION ALL
	SELECT 'conversation', c.id FROM conversations c WHERE c.llm_profile_id=%s
) refs
ORDER BY ref_kind, ref_id""",
        (profile_id, profile_id, profile_id, profile_id, profile_id),
    ).fetchall()
    for ref_kind, ref_id in refs:
        kind = str(ref_kind or "")
        row_id = int(ref_id)
        if kind == "task":
            locked = row_id in locked_tasks
        elif kind == "agent":
            locked = row_id in locked_agents
        elif kind == "conversation":
            locked = row_id in locked_conversations
        else:
            locked = False
        if not locked:
            return True

    affected = [
        (int(r[0]), int(r[1] or 0), bool(r[2]))
        for r in conn.execute(
            """SELECT x.task_id, x.position, COALESCE(t.active_llm_profile_id=%s, false)
FROM task_llm_profiles x
JOIN tasks t ON t.id=x.task_id
WHERE x.profile_id=%s
ORDER BY x.task_id""",
            (profile_id, profile_id),
        ).fetchall()
    ]

    conn.execute("DELETE FROM llm_profiles WHERE id=%s", (profile_id,))

    # 只有删除游标**之后**的后继才有资格接管。找不到就清空显式链,让任务回退到
    # Agent/全局 provider;游标之前的手工选择绝不能被"复活"。
    for task_id, position, was_active in affected:
        if not was_active:
            conn.execute(
                "UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=%s",
                (task_id,),
            )
            continue
        next_row = conn.execute(
            """SELECT profile_id FROM task_llm_profiles
WHERE task_id=%s AND position>%s AND status='ready'
ORDER BY position
LIMIT 1""",
            (task_id, position),
        ).fetchone()
        if next_row is None:
            conn.execute("DELETE FROM task_llm_profiles WHERE task_id=%s", (task_id,))
            conn.execute(
                """UPDATE tasks
SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1
WHERE id=%s""",
                (task_id,),
            )
            continue
        next_profile = int(next_row[0])
        conn.execute(
            """UPDATE tasks
SET active_llm_profile_id=%s, llm_profile_id=%s, llm_chain_revision=llm_chain_revision+1
WHERE id=%s""",
            (next_profile, next_profile, task_id),
        )
    return False


def _delete_profile(self: DB, profile_id: int) -> None:
    """删除一个非默认配置,并保留任务的故障转移游标。

    引用变化要重试:任务/agent/会话可能在"初次扫描"与"profile 行锁"之间又指向它。
    8 次 / 15 秒的上界防止持续变化的工作负载把 HTTP 请求拖住。
    """
    max_attempts = 8
    import time as _time

    deadline = _time.monotonic() + 15.0
    for _attempt in range(max_attempts):
        if _time.monotonic() > deadline:
            raise LLMProfileReferencesChanged(f"LLM profile references changed while deleting: profile {profile_id}")
        retry = False
        with self.transaction() as conn:
            retry = _delete_profile_impl(conn, profile_id)
        if not retry:
            return
    raise LLMProfileReferencesChanged(
        f"LLM profile references changed while deleting: profile {profile_id}"
    )


def _set_active_profile(self: DB, profile_id: int) -> None:
    """把某个配置设为全局默认(单默认不变式)。"""
    with self.transaction() as conn:
        conn.execute("UPDATE llm_profiles SET is_default=false WHERE is_default")
        cursor = conn.execute(
            "UPDATE llm_profiles SET is_default=true WHERE id=%s", (profile_id,)
        )
        if cursor.rowcount != 1:
            raise LLMProfileNotFound("LLM profile not found")


# ================================================================
# 本段:Agent prompt 版本。


@dataclass(slots=True)
class PromptVar:
    """一个 prompt 模板变量。"""

    name: str = ""
    description: str = ""
    example: str = ""
    source: str = ""


@dataclass(slots=True)
class PromptVersion:
    """一个 prompt 版本。"""

    version: int = 0
    template: str = ""
    note: str = ""
    created_at: datetime | None = None


def _prompt_vars(self: DB, agent_id: int) -> list[PromptVar]:
    """该 agent 的模板变量(按名字)。"""
    return [
        PromptVar(
            name=str(row[0] or ""),
            description=str(row[1] or ""),
            example=str(row[2] or ""),
            source=str(row[3] or ""),
        )
        for row in self.fetch_all(
            "SELECT var_name,COALESCE(description,''),COALESCE(example,''),source "
            "FROM agent_prompt_vars WHERE agent_id=%s ORDER BY var_name",
            (agent_id,),
        )
    ]


def _current_prompt(self: DB, agent_id: int) -> str:
    """当前激活的模板文本(未设置为空串)。"""
    row = self.fetch_one(
        "SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=%s",
        (agent_id,),
    )
    return "" if row is None else str(row[0] or "")


def _seed_prompt_if_empty(self: DB, agent_id: int, template: str) -> None:
    """仅在**没有任何版本**时写入代码默认模板。

    与 ``SeedTool`` 的"只插不改"同理:用户改过的 prompt 重启后绝不被覆盖。
    """
    row = self.fetch_one("SELECT current_prompt_id FROM agents WHERE id=%s", (agent_id,))
    if row is None:
        raise DbError(f"agent {agent_id} not found")
    if row[0] is not None:
        return
    _save_prompt(self, agent_id, template, "内置默认", "system")


def _reset_prompt_to_default(self: DB, agent_id: int, template: str) -> int:
    """追加一个"恢复为内置默认"的新版本并指向它。"""
    return _save_prompt(self, agent_id, template, "恢复为内置默认", "system")


def _save_prompt(self: DB, agent_id: int, template: str, note: str = "", by: str = "") -> int:
    """追加一个新版本并更新 current_prompt_id。"""
    with self.transaction() as conn:
        row = conn.execute(
            "SELECT COALESCE(max(version),0)+1 FROM agent_prompts WHERE agent_id=%s",
            (agent_id,),
        ).fetchone()
        version = int(row[0]) if row is not None else 1
        row = conn.execute(
            "INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) "
            "VALUES (%s,%s,%s,NULLIF(%s,''),NULLIF(%s,'')) RETURNING id",
            (agent_id, version, template, note, by),
        ).fetchone()
        if row is None:
            raise DbError("save prompt: RETURNING 没有返回 id")
        conn.execute(
            "UPDATE agents SET current_prompt_id=%s WHERE id=%s", (int(row[0]), agent_id)
        )
        return version


def _list_prompt_versions(self: DB, agent_id: int) -> list[PromptVersion]:
    """该 agent 的全部 prompt 版本(最新在前)。"""
    return [
        PromptVersion(
            version=int(row[0]),
            template=str(row[1] or ""),
            note=str(row[2] or ""),
            created_at=row[3],
        )
        for row in self.fetch_all(
            "SELECT version,template_text,COALESCE(note,''),created_at "
            "FROM agent_prompts WHERE agent_id=%s ORDER BY version DESC",
            (agent_id,),
        )
    ]


# ================================================================
# 本段:MCP 服务器、技能可见性、资源可见性。


@dataclass(slots=True)
class MCPServer:
    """一个 MCP 服务器。"""

    id: int = 0
    name: str = ""
    transport: str = ""
    command: str = ""
    args: Any = None      # JSON
    env: Any = None       # JSON
    url: str = ""
    enabled: bool = False
    insecure: bool = False   # http: 跳过 TLS 证书校验
    tools: list[str] = field(default_factory=list)


@dataclass(slots=True)
class MCPTool:
    """一个 MCP 工具的缓存条目。"""

    name: str = ""
    description: str = ""


def _list_mcp(self: DB) -> list[MCPServer]:
    """全部 MCP 服务器(按 id),附带缓存的工具名。"""
    servers: list[MCPServer] = []
    for row in self.fetch_all(
        "SELECT id,name,transport,COALESCE(command,''),args,env,COALESCE(url,''),enabled,insecure "
        "FROM mcp_servers ORDER BY id"
    ):
        servers.append(
            MCPServer(
                id=int(row[0]),
                name=str(row[1] or ""),
                transport=str(row[2] or ""),
                command=str(row[3] or ""),
                args=row[4],
                env=row[5],
                url=str(row[6] or ""),
                enabled=bool(row[7]),
                insecure=bool(row[8]),
            )
        )
    for server in servers:
        try:
            server.tools = _mcp_tool_names(self, server.id)
        except DbError:
            server.tools = []
    return servers


def _mcp_tool_names(self: DB, server_id: int) -> list[str]:
    """某服务器缓存的工具名(发现之前为空)。"""
    return [
        str(row[0] or "")
        for row in self.fetch_all(
            "SELECT tool_name FROM mcp_tools_cache WHERE server_id=%s ORDER BY tool_name",
            (server_id,),
        )
    ]


def _mcp_tools_detailed(self: DB, server_id: int) -> list[MCPTool]:
    """缓存的工具(名字 + 描述)。"""
    return [
        MCPTool(name=str(row[0] or ""), description=str(row[1] or ""))
        for row in self.fetch_all(
            "SELECT tool_name, COALESCE(description,'') FROM mcp_tools_cache "
            "WHERE server_id=%s ORDER BY tool_name",
            (server_id,),
        )
    ]


def _save_mcp_tools(self: DB, server_id: int, tools: list[MCPTool]) -> None:
    """整体替换某服务器的缓存工具列表(发现之后调用)。"""
    with self.transaction() as conn:
        conn.execute("DELETE FROM mcp_tools_cache WHERE server_id=%s", (server_id,))
        for tool in tools:
            conn.execute(
                """INSERT INTO mcp_tools_cache(server_id, tool_name, description) VALUES (%s,%s,%s)
ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description""",
                (server_id, tool.name, tool.description),
            )


def _save_mcp(self: DB, server: MCPServer) -> int:
    """插入或更新一个 MCP 服务器。"""
    args = server.args if isinstance(server.args, str) and server.args else "[]"
    env = server.env if isinstance(server.env, str) and server.env else "{}"
    if server.id == 0:
        row = self.fetch_one(
            "INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure) "
            "VALUES (%s,%s,NULLIF(%s,''),%s::jsonb,%s::jsonb,NULLIF(%s,''),%s,%s) RETURNING id",
            (
                server.name,
                server.transport,
                server.command,
                args,
                env,
                server.url,
                server.enabled,
                server.insecure,
            ),
        )
        if row is None:
            raise DbError("save mcp: RETURNING 没有返回 id")
        return int(row[0])
    self.exec(
        "UPDATE mcp_servers SET name=%s,transport=%s,command=NULLIF(%s,''),args=%s::jsonb,"
        "env=%s::jsonb,url=NULLIF(%s,''),enabled=%s,insecure=%s WHERE id=%s",
        (
            server.name,
            server.transport,
            server.command,
            args,
            env,
            server.url,
            server.enabled,
            server.insecure,
            server.id,
        ),
    )
    return server.id


def _delete_mcp(self: DB, server_id: int) -> None:
    """删除 MCP 服务器并清掉它的可见性行。"""
    with self.transaction() as conn:
        conn.execute(
            "DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=%s",
            (server_id,),
        )
        conn.execute("DELETE FROM mcp_servers WHERE id=%s", (server_id,))


def _agent_skill_names(self: DB, agent_id: int) -> list[str]:
    """该 agent 可见的技能目录名。"""
    return [
        str(row[0] or "")
        for row in self.fetch_all(
            "SELECT skill_name FROM agent_skill_visibility "
            "WHERE agent_id=%s AND enabled ORDER BY skill_name",
            (agent_id,),
        )
    ]


def _skill_agents(self: DB, skill_name: str) -> list[int]:
    """能看到某个技能的 agent id。"""
    return [
        int(row[0])
        for row in self.fetch_all(
            "SELECT agent_id FROM agent_skill_visibility WHERE skill_name=%s AND enabled",
            (skill_name,),
        )
    ]


def _set_agent_skill_visibility(self: DB, agent_id: int, names: list[str]) -> None:
    """整体替换该 agent 的技能可见性。"""
    with self.transaction() as conn:
        conn.execute("DELETE FROM agent_skill_visibility WHERE agent_id=%s", (agent_id,))
        for name in names:
            conn.execute(
                """INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES (%s,%s,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true""",
                (agent_id, name),
            )


def _toggle_skill_visibility(self: DB, agent_id: int, skill_name: str, on: bool) -> None:
    """切换单个 (agent, skill) 的可见性。"""
    if on:
        self.exec(
            """INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES (%s,%s,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true""",
            (agent_id, skill_name),
        )
        return
    self.exec(
        "DELETE FROM agent_skill_visibility WHERE agent_id=%s AND skill_name=%s",
        (agent_id, skill_name),
    )


def _delete_skill_visibility(self: DB, skill_name: str) -> None:
    """删掉某技能的全部可见性行(技能被删时)。"""
    self.exec("DELETE FROM agent_skill_visibility WHERE skill_name=%s", (skill_name,))


def _agent_visible(self: DB, agent_id: int, kind: str) -> list[int]:
    """某 agent 可见的某类资源 id。"""
    return [
        int(row[0])
        for row in self.fetch_all(
            "SELECT resource_id FROM agent_visibility "
            "WHERE agent_id=%s AND resource_kind=%s AND enabled",
            (agent_id, kind),
        )
    ]


def _resource_agents(self: DB, kind: str, resource_id: int) -> list[int]:
    """能看到某资源的 agent id。"""
    return [
        int(row[0])
        for row in self.fetch_all(
            "SELECT agent_id FROM agent_visibility "
            "WHERE resource_kind=%s AND resource_id=%s AND enabled",
            (kind, resource_id),
        )
    ]


def _set_agent_visibility_kind(
    self: DB, agent_id: int, kind: str, resource_ids: list[int]
) -> None:
    """整体替换该 agent 某类资源的可见集合(agent 侧批量写)。

    与资源侧视图双向等价 —— 读写的是同一批 agent_visibility 行。
    """
    with self.transaction() as conn:
        conn.execute(
            "DELETE FROM agent_visibility WHERE agent_id=%s AND resource_kind=%s",
            (agent_id, kind),
        )
        for resource_id in resource_ids:
            conn.execute(
                """INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES (%s,%s,%s,true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true""",
                (agent_id, kind, resource_id),
            )


def _toggle_visibility(
    self: DB, agent_id: int, kind: str, resource_id: int, on: bool
) -> None:
    """切换单个 (agent, kind, resource) 可见性(幂等)。"""
    if on:
        self.exec(
            """INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES (%s,%s,%s,true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true""",
            (agent_id, kind, resource_id),
        )
        return
    self.exec(
        "DELETE FROM agent_visibility WHERE agent_id=%s AND resource_kind=%s AND resource_id=%s",
        (agent_id, kind, resource_id),
    )


DB.delete_profile = _delete_profile  # type: ignore[attr-defined]
DB.set_active_profile = _set_active_profile  # type: ignore[attr-defined]
DB.prompt_vars = _prompt_vars  # type: ignore[attr-defined]
DB.current_prompt = _current_prompt  # type: ignore[attr-defined]
DB.seed_prompt_if_empty = _seed_prompt_if_empty  # type: ignore[attr-defined]
DB.reset_prompt_to_default = _reset_prompt_to_default  # type: ignore[attr-defined]
DB.save_prompt = _save_prompt  # type: ignore[attr-defined]
DB.list_prompt_versions = _list_prompt_versions  # type: ignore[attr-defined]
DB.list_mcp = _list_mcp  # type: ignore[attr-defined]
DB.mcp_tool_names = _mcp_tool_names  # type: ignore[attr-defined]
DB.mcp_tools_detailed = _mcp_tools_detailed  # type: ignore[attr-defined]
DB.save_mcp_tools = _save_mcp_tools  # type: ignore[attr-defined]
DB.save_mcp = _save_mcp  # type: ignore[attr-defined]
DB.delete_mcp = _delete_mcp  # type: ignore[attr-defined]
DB.agent_skill_names = _agent_skill_names  # type: ignore[attr-defined]
DB.skill_agents = _skill_agents  # type: ignore[attr-defined]
DB.set_agent_skill_visibility = _set_agent_skill_visibility  # type: ignore[attr-defined]
DB.toggle_skill_visibility = _toggle_skill_visibility  # type: ignore[attr-defined]
DB.delete_skill_visibility = _delete_skill_visibility  # type: ignore[attr-defined]
DB.agent_visible = _agent_visible  # type: ignore[attr-defined]
DB.resource_agents = _resource_agents  # type: ignore[attr-defined]
DB.set_agent_visibility_kind = _set_agent_visibility_kind  # type: ignore[attr-defined]
DB.toggle_visibility = _toggle_visibility  # type: ignore[attr-defined]