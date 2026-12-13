"""上下文压缩的纯逻辑:冷图加载、戳位映射、摘要载荷、压缩输入渲染
(对应 ``agent/compaction.go`` 的无 LLM 依赖部分)。

Agent 跑久了会积累几千个节点,全塞进提示词会爆上下文;压缩把**已探明且不再活跃**的
子图折叠成一条 digest 节点:

```
冷图 → 连续冷 ≥R 轮才合格 → 按连通性分组 → 渲染压缩输入 → [LLM 生成 body] → digest
```

``build_compression_input`` 是倒数第二步,决定模型看到什么。输入三段:成员节点、成员间
血缘边、**共同父 / 上下文锚**(§3.1 同父单例救援的配套:被救的兄弟没有直接血缘边,把
父节点作为锚告诉模型它们从哪探出,锚**不参与压缩**)。

``COMPRESSION_SYSTEM_PROMPT`` 的六条约束:综合不罗列、保留区分度、保留证据强度
(observed/inferred 要标出)、带 id、只写输入里有的、显著短于输入总和。

``Compactor`` 把纯算法、DB 与 LLM 串起来，由 planner 每轮调用
``on_planner_round(store)``：``maintain`` 先同步推进轮次/冷戳（不调 LLM），
达到阈值后再压缩冷块（默认后台线程，可用 ``wait=True`` 同步执行）。
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

from .coldgraph import (
    KIND_INTENT,
    Block,
    CGEdge,
    CGNode,
    ColdGraph,
    ColdParams,
    StampOp,
    block_signature,
    compute_stamp_ops,
    default_cold_params,
)

from ._util import node_payload

log = logging.getLogger(__name__)

#: 压缩时请求的最大输出 token。
COMPRESSION_MAX_TOKENS = 1500

#: 压缩提示词(§4 body prompt)。逐字保留 ARTEX 原文。
COMPRESSION_SYSTEM_PROMPT = """你在压缩一组【彼此关联】的探索节点，产出一段综合结论(body)，供规划者快速掌握"这一片已经探明了什么"。

输入是一个连通子图：
- 节点：每条是一个意图或事实的 summary（一句话），带 id、类型(intent/fact)、state、confidence(若有)。
- 关系：节点之间的血缘边（A 派生自 B / A 产出 B），说明它们如何串联。
- 若节点间没有直接血缘边、但同属一个上游意图（会另给出该上游意图作为"共同父 #p"），则按"这个意图（#p）探到了什么"来综合它们——共同父只是上下文锚、不是要压缩的成员。

据此写一段 body：
1. 综合、不罗列：顺着关系把因果串起来（哪个事实催生哪个意图、哪条意图产出了哪个结论），讲成"这一片探索得出了什么"，不要把每条 summary 抄一遍。
2. 保留区分度：彼此不同的结论分别说清，别揉成一句笼统的话。
3. 保留证据强度：带 confidence 的结论标出 observed / inferred；inferred 的否定/存疑结论要点明它只是推断、可复核，别写成定论。
4. 带上 id：每条结论后标注来源节点 id（如"…（#12,#28）"），让规划者能按 id 还原原节点。
5. 正向陈述、只写输入里有的：不脑补、不引入输入中没有的判断。
6. 长度随内容自适应：结论少就短，多且互不相同就写够——但整体显著短于所有输入 summary 的总和。

只输出 body 正文本身。"""

#: 渲染压缩输入时的固定小标题。
MEMBERS_HEADER = "【成员节点（要压缩的）】：\n"
EDGES_HEADER = "\n【成员之间的血缘边（父→子）】：\n"
ANCHORS_HEADER = "\n【共同父 / 上下文锚（不是成员，只用于理解这些结果从哪个意图探出）】：\n"

#: 读取整图时用的"实际上无上限"。
ALL_ROWS = 1 << 30


@dataclass(slots=True)
class NodeView:
    """压缩需要的节点视图。对应 ``db.Node`` 的鸭子类型。

    只要 ``id`` / ``kind`` / ``state`` / ``payload``。
    """

    id: int = 0
    kind: str = ""
    state: str = ""
    #: 原始 JSON 载荷(dict 或 JSON 字符串)。
    payload: Any = None


def load_cold_graph(
    nodes: Iterable[Any], edges: Iterable[Any]
) -> tuple[ColdGraph, dict[int, Any]]:
    """从节点/边构造冷图,同时返回 ``id → 原节点`` 的索引。对应 ``loadColdGraph``。

    **调用方负责传全量**(不受分页上限影响) —— 压缩必须看到整张图。
    """
    cg_nodes: list[CGNode] = []
    by_id: dict[int, Any] = {}
    for node in nodes:
        node_id = int(getattr(node, "id", 0) or 0)
        cg_nodes.append(
            CGNode(
                id=node_id,
                kind=str(getattr(node, "kind", "") or ""),
                state=str(getattr(node, "state", "") or ""),
            )
        )
        by_id[node_id] = node

    cg_edges: list[CGEdge] = []
    for edge in edges:
        cg_edges.append(
            CGEdge(
                from_id=int(getattr(edge, "from_id", getattr(edge, "From", 0)) or 0),
                rel=str(getattr(edge, "rel", "") or ""),
                to_id=int(getattr(edge, "to_id", getattr(edge, "To", 0)) or 0),
            )
        )
    return ColdGraph(cg_nodes, cg_edges), by_id


def to_db_stamp_ops(ops: Iterable[StampOp]) -> list[dict[str, Any]]:
    """把 ``StampOp`` 转成 db 层要的形状。对应 ``toDBStampOps``。"""
    return [
        {"id": op.id, "set": op.set, "round": op.round}
        for op in ops
    ]


def apply_stamps_in_place(
    stamps: dict[int, int | None], ops: Iterable[StampOp]
) -> None:
    """把刚应用的戳位折进内存映射,让资格判定能立即算出、不用重读。对应 ``applyStampsInPlace``。"""
    for op in ops:
        stamps[op.id] = op.round if op.set else None


# ---------------------------------------------------------------- 载荷


def digest_payload(
    body: str,
    block: Block,
    node_by_id: dict[int, Any],
    generation: int,
    signature: str,
) -> dict[str, Any]:
    """构造摘要节点的载荷(§1)。对应 ``digestPayload``。

    成员按 kind 拆成 ``facts`` / ``intents`` —— 这是**恢复缓存**用;
    真实来源仍是 ``covers`` 边。
    """
    facts: list[int] = []
    intents: list[int] = []
    for member in block.members:
        node = node_by_id.get(member)
        if node is not None and str(getattr(node, "kind", "") or "") == KIND_INTENT:
            intents.append(member)
        else:
            facts.append(member)

    return {
        "body": body,
        "member_ids": {"facts": facts, "intents": intents},
        "anchor_ids": list(block.anchors),
        "generation": generation,
        "signature": signature,
    }


def digest_sig_gen(node: Any) -> tuple[str, int]:
    """读摘要节点的 ``(signature, generation)``。对应 ``digestSigGen``。"""
    if node is None:
        return "", 0
    payload = node_payload(node)
    signature = payload.get("signature")
    generation = payload.get("generation")
    return (
        signature if isinstance(signature, str) else "",
        int(generation) if isinstance(generation, (int, float)) else 0,
    )


def digest_member_ids(node: Any) -> list[int]:
    """读摘要节点覆盖的成员 id(facts 在前,intents 在后)。对应 ``digestMemberIDs``。"""
    if node is None:
        return []
    payload = node_payload(node)
    member_ids = payload.get("member_ids")
    if not isinstance(member_ids, dict):
        return []
    facts = member_ids.get("facts")
    intents = member_ids.get("intents")
    out: list[int] = []
    for group in (facts, intents):
        if isinstance(group, list):
            out.extend(int(item) for item in group if isinstance(item, (int, float)))
    return out


def node_summary(node: Any) -> str:
    """读节点的 summary(回落到 text)。对应 ``nodeSummary``。"""
    if node is None:
        return ""
    payload = node_payload(node)
    summary = payload.get("summary")
    if isinstance(summary, str):
        return summary
    text = payload.get("text")
    if isinstance(text, str):
        return text
    return ""


def node_confidence(node: Any) -> str:
    """读节点的 confidence。对应 ``nodeConfidence``。"""
    if node is None:
        return ""
    payload = node_payload(node)
    confidence = payload.get("confidence")
    return confidence if isinstance(confidence, str) else ""


# ---------------------------------------------------------------- 压缩输入


def build_compression_input(
    graph: ColdGraph, block: Block, node_by_id: dict[int, Any]
) -> str:
    """渲染压缩输入(§4 的子图)。对应 ``buildCompressionInput``。

    三段:成员节点、成员间的血缘边、共同父锚。
    锚**不是成员** —— 它只用于理解"这些结果从哪个意图探出"。
    """
    member_set = set(block.members)
    parts: list[str] = [MEMBERS_HEADER]

    for member in block.members:
        node = node_by_id.get(member)
        kind = "fact"
        if node is not None and str(getattr(node, "kind", "") or "") == KIND_INTENT:
            kind = "intent"
        state = str(getattr(node, "state", "") or "") if node is not None else ""

        line = f"- #{member} [{kind}/{state}] {node_summary(node)}"
        confidence = node_confidence(node)
        if confidence:
            line += f" (confidence={confidence})"
        parts.append(line + "\n")

    # 成员之间的血缘边
    edge_lines: list[str] = []
    for member in block.members:
        for child in graph.children.get(member, []):
            if child in member_set:
                edge_lines.append(f"- #{member} 产出/派生→ #{child}")
    if edge_lines:
        parts.append(EDGES_HEADER)
        parts.append("\n".join(sorted(edge_lines)) + "\n")

    # 共同父锚(不是成员)
    if block.anchors:
        parts.append(ANCHORS_HEADER)
        for anchor in block.anchors:
            node = node_by_id.get(anchor)
            state = str(getattr(node, "state", "") or "") if node is not None else ""
            parts.append(f"- #{anchor} [{state}] {node_summary(node)}\n")

    return "".join(parts)


def generation_for(
    block: Block, active_digests: list[Any]
) -> int:
    """算一个块应当是第几代摘要。对应 ``generationFor``。

    - 没有活跃摘要 → **1**(第一代)
    - 否则找**覆盖了本块任一成员**的活跃摘要,取其中最大 generation + 1

    为什么要看"覆盖了成员的摘要"而不是全部摘要:
    只有同一片区的历史摘要才有参考意义。无关区块的代数高,
    不代表这一块也需要高代数。

    > 注意 Go 的循环里有个 ``break``:一个摘要只要**命中任一成员**就停止,
    > 取它的 generation 参与比较。所以是"每个摘要最多贡献一次"。
    """
    if not active_digests:
        return 1

    member_set = set(block.members)
    best = 0
    for digest in active_digests:
        _signature, generation = digest_sig_gen(digest)
        for member in digest_member_ids(digest):
            if member in member_set:
                if generation > best:
                    best = generation
                break   # 一个摘要最多贡献一次
    return best + 1


class CompactorLock:
    """每任务的压缩锁 + 冷却。对应 ``Compactor.tryStart`` / ``finish``。

    Go 把它放进 ``Compactor`` 结构体,与 LLM 调用混在一起。这里抽成
    独立构件 —— 它没有任何 LLM 依赖,值得被单独测试。

    两个判据:

    1. **正在跑** → 拒绝(避免同一任务并发压缩)
    2. **冷却期内** → 拒绝(避免刚压缩完又压一次)
    """

    __slots__ = ("_mu", "_running", "_last_run", "cooldown")

    def __init__(self, cooldown: float = 0.0) -> None:
        import threading

        self._mu = threading.Lock()
        self._running: dict[int, bool] = {}
        self._last_run: dict[int, float] = {}
        self.cooldown = cooldown

    def try_start(self, exploration_id: int, now: float | None = None) -> bool:
        """尝试获取某任务的压缩权。对应 ``tryStart``。

        成功返回 ``True`` 并标记为运行中;失败返回 ``False``(正在跑或冷却中)。
        """
        import time as _time

        moment = now if now is not None else _time.time()
        with self._mu:
            if self._running.get(exploration_id):
                return False
            last = self._last_run.get(exploration_id)
            if last is not None and (moment - last) < self.cooldown:
                return False
            self._running[exploration_id] = True
            return True

    def finish(self, exploration_id: int, now: float | None = None) -> None:
        """释放压缩权并记录完成时间。对应 ``finish``。"""
        import time as _time

        moment = now if now is not None else _time.time()
        with self._mu:
            self._running[exploration_id] = False
            self._last_run[exploration_id] = moment


# ================================================================ Compactor


def _reply_text(reply: Any) -> str:
    """从 LLM 回复里取正文（``content`` 字符串或 text blocks）。"""
    content = getattr(reply, "content", None)
    if isinstance(content, str) and content:
        return content
    pieces: list[str] = []
    for block in getattr(reply, "blocks", None) or []:
        if isinstance(block, dict) and block.get("type") in (None, "text"):
            pieces.append(str(block.get("text") or ""))
    return "".join(pieces) if pieces else str(content or "")


@dataclass(slots=True)
class CompactionResult:
    """一次 ``on_planner_round`` 的统计。"""

    round_no: int = 0
    uncompressed: int = 0
    active_digests: int = 0
    triggered: bool = False
    scheduled: bool = False
    created: int = 0
    reused: int = 0
    superseded: int = 0
    blocks: int = 0
    llm_calls: int = 0
    error: str = ""


@dataclass(slots=True)
class _GraphState:
    """一轮维护后的图状态（压缩算法的工作集）。"""

    round_no: int = 0
    graph: ColdGraph | None = None
    by_id: dict[int, Any] = field(default_factory=dict)
    stamps: dict[int, int | None] = field(default_factory=dict)
    cvers: dict[int, int] = field(default_factory=dict)
    eligible: set[int] = field(default_factory=set)
    covered: dict[int, int] = field(default_factory=dict)
    uncompressed: set[int] = field(default_factory=set)
    active: list[Any] = field(default_factory=list)


class Compactor:
    """冷节点压缩器：维护冷戳 → 触发阈值 → 调 LLM 生成 body → 落 digest。

    构造参数与 Go ``NewCompactor`` 对齐：``N=20``（未压缩冷节点阈值）、
    ``M=8``（活跃摘要阈值，触发回源重压）、冷却 60s。测试可传更小阈值或
    ``cooldown=0``。

    ``provider`` 需要实现 ``complete(*, system, messages, tools) ->
    (Message, Usage)``（与 ``kernel.llm.LLMClient`` 相同）。``background=True``
    时压缩跑在后台线程（planner 不被 LLM 调用拖慢，与 Go 的 detached
    goroutine 一致）；``wait=True`` 强制同步，便于测试/收尾。
    """

    def __init__(
        self,
        provider: Any = None,
        model: str = "",
        *,
        params: ColdParams | None = None,
        minor_threshold: int = 20,
        major_threshold: int = 8,
        cooldown: float = 60.0,
        background: bool = True,
    ) -> None:
        self.provider = provider
        self.model = str(model or "")
        self.params = params or default_cold_params()
        self.n = max(1, int(minor_threshold))
        self.m = max(1, int(major_threshold))
        self.background = bool(background)
        self._lock = CompactorLock(cooldown=cooldown)

    # ------------------------------------------------------------ 入口
    def on_planner_round(self, store: Any, *, wait: bool = False) -> CompactionResult:
        """planner 每轮调用一次。同步维护冷戳；达阈值时才压缩。

        永不抛异常（压缩失败只能影响压缩本身，不能把 planner 打断）。
        """
        result = CompactionResult()
        if store is None or self.provider is None:
            return result
        try:
            state = self.maintain(store)
        except Exception as exc:  # noqa: BLE001
            result.error = str(exc)
            log.warning("[compaction] maintain exp=%s: %s", _exp_id(store), exc)
            return result
        result.round_no = state.round_no
        result.uncompressed = len(state.uncompressed)
        result.active_digests = len(state.active)
        need_minor = result.uncompressed >= self.n
        need_major = result.active_digests >= self.m
        result.triggered = need_minor or need_major
        if not result.triggered:
            return result

        exp_id = _exp_id(store)
        if not self._lock.try_start(exp_id):
            return result   # 正在压或冷却中：下轮再压（派生态最终一致）

        if self.background and not wait:
            def _target() -> None:
                try:
                    self._compact(store, need_major=need_major, result=result)
                finally:
                    self._lock.finish(exp_id)

            threading.Thread(
                target=_target, name=f"compactor-exp{exp_id}", daemon=True
            ).start()
            result.scheduled = True
            return result
        try:
            self._compact(store, need_major=need_major, result=result)
        finally:
            self._lock.finish(exp_id)
        return result

    # ------------------------------------------------------------ 维护
    def maintain(self, store: Any) -> _GraphState:
        """推进轮次 + 重算冷戳。返回本轮状态（此时还没压缩）。"""
        round_no = int(store.bump_round())
        return self._state(store, round_no=round_no, apply_ops=True)

    def _state(
        self, store: Any, *, round_no: int | None = None, apply_ops: bool = False
    ) -> _GraphState:
        current_round = int(store.round_no()) if round_no is None else int(round_no)
        nodes = store.nodes(ALL_ROWS)
        edges = store.edges(ALL_ROWS)
        graph, by_id = load_cold_graph(nodes, edges)
        stamps = dict(store.cold_stamps())
        structural_cold = graph.structural_cold(graph.hot_set())
        if apply_ops:
            ops = compute_stamp_ops(structural_cold, stamps, current_round)
            if ops:
                store.apply_stamp_ops(ops)
            apply_stamps_in_place(stamps, ops)
        eligible = graph.eligible_cold(structural_cold, stamps, current_round, self.params)
        covered = dict(store.covered_members())
        active = list(store.active_digests())
        return _GraphState(
            round_no=current_round,
            graph=graph,
            by_id=by_id,
            stamps=stamps,
            cvers=dict(store.content_versions()),
            eligible=eligible,
            covered=covered,
            uncompressed={node_id for node_id in eligible if node_id not in covered},
            active=active,
        )

    # ------------------------------------------------------------ 压缩
    def _compact(self, store: Any, *, need_major: bool, result: CompactionResult) -> None:
        try:
            state = self._state(store)
        except Exception as exc:  # noqa: BLE001
            result.error = str(exc)
            log.warning("[compaction] reload exp=%s: %s", _exp_id(store), exc)
            return
        if need_major:
            self._major(store, state, result)
        else:
            self._minor(store, state, result)
        # minor 可能把摘要数推过 M → 同一轮立刻回源重压（与 Go 一致）
        try:
            if len(store.active_digests()) >= self.m:
                self._major(store, self._state(store), result)
        except Exception as exc:  # noqa: BLE001
            log.warning("[compaction] post-minor major exp=%s: %s", _exp_id(store), exc)

    def _minor(self, store: Any, state: _GraphState, result: CompactionResult) -> None:
        if state.graph is None:
            return
        blocks = state.graph.group(state.uncompressed, self.params)
        if not blocks:
            return
        result.blocks += len(blocks)
        for block in blocks:
            self._fold(store, state, block, generation_for(block, []), result)

    def _major(self, store: Any, state: _GraphState, result: CompactionResult) -> None:
        if state.graph is None:
            return
        blocks = state.graph.group(state.eligible, self.params)
        if not blocks:
            return
        result.blocks += len(blocks)
        by_sig: dict[str, Any] = {}
        for digest in state.active:
            signature, _generation = digest_sig_gen(digest)
            if signature:
                by_sig[signature] = digest
        desired: set[str] = set()
        to_create: list[Block] = []
        for block in blocks:
            signature = block_signature(block, state.cvers)
            desired.add(signature)
            if signature in by_sig:
                result.reused += 1   # 签名没变：复用旧摘要，跳过 LLM（§5.3）
                continue
            to_create.append(block)
        stale = [
            int(getattr(digest, "id", 0) or 0)
            for digest in state.active
            if digest_sig_gen(digest)[0] not in desired
        ]
        stale = [digest_id for digest_id in stale if digest_id > 0]
        if stale:
            store.supersede_digests(stale)
            result.superseded += len(stale)
        for block in to_create:
            self._fold(store, state, block, generation_for(block, state.active), result)

    def _fold(
        self,
        store: Any,
        state: _GraphState,
        block: Block,
        generation: int,
        result: CompactionResult,
    ) -> None:
        if state.graph is None or len(block.members) < self.params.k:
            return
        try:
            body = self._compress(state.graph, block, state.by_id, result)
        except Exception as exc:  # noqa: BLE001 - 单块失败不影响其它块
            result.error = str(exc)
            log.warning("[compaction] compress exp=%s block=%s: %s", _exp_id(store), block.members, exc)
            return
        if not body.strip():
            result.error = "compressor returned empty body"
            return
        # commit-time liveness recheck：生成 body 期间复活(变热)的成员必须剔除。
        try:
            fresh = self._state(store)
        except Exception as exc:  # noqa: BLE001
            result.error = str(exc)
            return
        if fresh.graph is None:
            return
        fresh_hot = fresh.graph.hot_set()
        members = [member for member in block.members if member not in fresh_hot]
        if len(members) < self.params.k:
            return
        final = Block(members=members, anchors=list(block.anchors))
        signature = block_signature(final, fresh.cvers)
        payload = digest_payload(body, final, fresh.by_id, generation, signature)
        try:
            store.add_digest(payload, members)
        except Exception as exc:  # noqa: BLE001
            result.error = str(exc)
            log.warning("[compaction] add digest exp=%s: %s", _exp_id(store), exc)
            return
        result.created += 1

    def _compress(
        self,
        graph: ColdGraph,
        block: Block,
        by_id: dict[int, Any],
        result: CompactionResult,
    ) -> str:
        from ..kernel.types import Message

        input_text = build_compression_input(graph, block, by_id)
        reply, _usage = self.provider.complete(
            system=[COMPRESSION_SYSTEM_PROMPT],
            messages=[Message(role="user", content=input_text)],
            tools=[],
        )
        result.llm_calls += 1
        return _reply_text(reply)


def _exp_id(store: Any) -> int:
    """取探索 id（``ExplorationStore.exp_id``；测试替身可用 ``id()``）。"""
    try:
        return int(getattr(store, "exp_id", 0) or 0)
    except (TypeError, ValueError):
        return 0


__all__ = [
    "ALL_ROWS",
    "CompactionResult",
    "Compactor",
    "CompactorLock",
    "ANCHORS_HEADER",
    "COMPRESSION_MAX_TOKENS",
    "COMPRESSION_SYSTEM_PROMPT",
    "EDGES_HEADER",
    "MEMBERS_HEADER",
    "NodeView",
    "apply_stamps_in_place",
    "build_compression_input",
    "digest_member_ids",
    "digest_payload",
    "digest_sig_gen",
    "generation_for",
    "load_cold_graph",
    "node_confidence",
    "node_summary",
    "to_db_stamp_ops",
]