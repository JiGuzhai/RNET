"""探索图的节点类型、状态与边关系常量。

Go 侧这些只是 ``const string``;各 kind 允许的 state 由 ``db/schema.sql`` 的
``ck_node_state`` CHECK 约束兜底。Python 侧没有数据库约束可用(至少在没有
PG 的单元测试里),因此把 CHECK 的内容固化到 ``VALID_STATES`` —— 它**不是新
设计**,而是 schema.sql:185-193 的直译。
"""

from __future__ import annotations

# ---------------------------------------------------------------- 节点类型
KIND_BEGIN = "begin"        # DEPRECATED:旧任务根;新任务用 fact + STATE_ORIGIN
KIND_GOAL = "goal"          # 任务目标
KIND_INTENT = "intent"      # 探索方向(planner 生成)
KIND_FACT = "fact"          # worker 的结论(含负面结果),挂在它的 intent 下
KIND_FINDING = "finding"    # 被确认的发现,与 fact 区分
KIND_HINT = "hint"
KIND_DIGEST = "digest"      # 冷节点折叠摘要;无损,成员保留

ALL_KINDS: frozenset[str] = frozenset(
    {KIND_BEGIN, KIND_GOAL, KIND_INTENT, KIND_FACT, KIND_FINDING, KIND_HINT, KIND_DIGEST}
)

# ---------------------------------------------------------------- digest 状态
STATE_DIGEST_ACTIVE = "active"
STATE_DIGEST_SUPERSEDED = "superseded"

# ---------------------------------------------------------------- 任务根
# 任务创建时种下的根 fact 用这个 state。每条 intent 都能回溯到它,
# 因此「intent 必须连接到一个 fact」从第一条 intent 起就成立。
STATE_ORIGIN = "origin"

# ---------------------------------------------------------------- 意图软删
STATE_INTENT_DELETED = "deleted"

# ---------------------------------------------------------------- 边关系
REL_SPAWNS = "spawns"
REL_DERIVED_FROM = "derived_from"
REL_YIELDS = "yields"
REL_PROVES = "proves"
REL_COVERS = "covers"       # digest --covers--> member;"哪个 digest 折叠了 X"的唯一事实源

ALL_RELS: frozenset[str] = frozenset(
    {REL_SPAWNS, REL_DERIVED_FROM, REL_YIELDS, REL_PROVES, REL_COVERS}
)

# ---------------------------------------------------------------- 状态机
# schema.sql:185-193 的 ck_node_state 直译(不是新增设计)
VALID_STATES: dict[str, frozenset[str]] = {
    KIND_BEGIN: frozenset({"open"}),
    KIND_INTENT: frozenset(
        {
            "open",
            "running",
            "paused",
            "done",
            "blocked",
            "exhausted",
            "stopped",
            "deleted",
        }
    ),
    KIND_GOAL: frozenset({"open", "met", "abandoned"}),
    KIND_FACT: frozenset({"confirmed", "dismissed", STATE_ORIGIN}),
    KIND_FINDING: frozenset({"confirmed", "dismissed"}),
    KIND_HINT: frozenset({"active", "consumed"}),
    KIND_DIGEST: frozenset({STATE_DIGEST_ACTIVE, STATE_DIGEST_SUPERSEDED}),
}


def validate_state(kind: str, state: str) -> None:
    """校验 ``state`` 对该 ``kind`` 是否合法(等价于 PG 的 CHECK 约束)。

    非法时抛 ``ValueError``,与数据库拒绝写入时的效果一致。
    """
    allowed = VALID_STATES.get(kind)
    if allowed is None:
        raise ValueError(f"未知节点类型: {kind!r}")
    if state not in allowed:
        raise ValueError(f"{kind} 不允许 state={state!r};可选: {sorted(allowed)}")