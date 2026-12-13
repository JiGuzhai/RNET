"""冷节点的图算法:热/冷判定、连通分组、同父单例救援(对应 ``agent/coldgraph.go``)。

纯图算法,不依赖 DB / LLM:调用方把 ``db.Node`` / ``db.Edge`` 翻译成轻量 ``CGNode`` /
``CGEdge`` 喂进来。**边的方向统一为 From→To = 父/上游→子/下游**。

- ``hot_set``:能沿下游到达某个 live intent、本身是 live intent、或是 live intent 的
  直接子节点即算热。迭代实现,容忍深链与环。
- ``compute_stamp_ops``:只在节点**第一次**变冷时打戳、恢复热时清除,**绝不重打** ——
  重打会把"冷了多久"重置成 0,``eligible_cold`` 永远等不到 R 轮。
- ``group``:两趟并查集 —— ①真实冷↔冷边相连;②剩余**单例**共享同一父节点的连起来,
  解决「热中枢 + 一堆扁平死叶子」的扇出。规则②只救单例,不动已成形的 ≥2 块。

与 Go 的两处刻意差异:``group`` 输出按成员 id 排序后比较,保证完全确定;
``block_signature`` 先拼字符串再一次性哈希(字节序列与 Go 相同,摘要一致)。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

#: 派生视图层的关系名 —— 构造时过滤掉,它不参与因果可达性。
REL_COVERS = "covers"

#: 节点 kind:意图。
KIND_INTENT = "intent"

#: 节点 kind:事实。
KIND_FACT = "fact"

#: 节点 kind:摘要(派生视图,不参与折叠的判定本身)。
KIND_DIGEST = "digest"

#: 「活的」意图状态:paused 也算 —— 它可能恢复。
LIVE_INTENT_STATES: frozenset[str] = frozenset({"open", "running", "paused"})


@dataclass(slots=True, frozen=True)
class CGNode:
    """冷图算法需要的最小节点视图。对应 ``cgNode``。"""

    id: int = 0
    kind: str = ""
    state: str = ""


@dataclass(slots=True, frozen=True)
class CGEdge:
    """一条探索边(``from`` = 父/上游,``to`` = 子/下游)。对应 ``cgEdge``。"""

    from_id: int = 0
    rel: str = ""
    to_id: int = 0


@dataclass(slots=True)
class ColdParams:
    """可调阈值(§7)。对应 ``coldParams``。

    - ``r``:防抖 —— 一个节点必须连续不活跃 ≥R 轮才算冷
    - ``k``:最小折叠块大小 —— K=2 只跳过退化的单例
    """

    r: int = 6
    k: int = 2


def default_cold_params() -> ColdParams:
    """默认阈值 R=6 / K=2。对应 ``defaultColdParams``。"""
    return ColdParams(r=6, k=2)


@dataclass(slots=True)
class StampOp:
    """一次 ``cold_since_round`` 记账变更。对应 ``stampOp``。

    ``set=True`` 打戳(节点变冷的那一轮);
    ``set=False`` 清戳(节点复活/变热)。
    """

    id: int = 0
    set: bool = False
    round: int = 0


@dataclass(slots=True)
class Block:
    """一组要折叠成一条摘要的冷节点 + 锚定它们的外部父节点。对应 ``block``。

    ``anchors`` 只作为上下文喂给压缩器,**不成为成员、不产生 covers 边**。
    """

    members: list[int] = field(default_factory=list)
    anchors: list[int] = field(default_factory=list)


def is_live_intent(node: CGNode) -> bool:
    """是否"尚未定局的意图"。对应 ``isLiveIntent``。

    ``paused`` 也算 —— 它可能恢复。定局 = done / blocked / exhausted / stopped。
    """
    if node.kind != KIND_INTENT:
        return False
    return node.state in LIVE_INTENT_STATES


def foldable_kind(kind: str) -> bool:
    """这个 kind 是否可折叠。对应 ``foldableKind``。

    **只有 fact 与 intent 可折叠**;finding / goal / hint / begin / digest
    永不折叠。
    """
    return kind in (KIND_INTENT, KIND_FACT)


class ColdGraph:
    """真实探索边上的内存邻接视图。对应 ``coldGraph``。

    派生的视图层(kind=digest 节点、rel=covers 边)在构造时被过滤掉 ——
    它绝不能扭曲因果可达性判定。
    """

    __slots__ = ("nodes", "children", "parents")

    def __init__(self, nodes: list[CGNode], edges: list[CGEdge]) -> None:
        self.nodes: dict[int, CGNode] = {node.id: node for node in nodes}
        self.children: dict[int, list[int]] = {}   # from → [to]
        self.parents: dict[int, list[int]] = {}    # to → [from]

        for edge in edges:
            if edge.rel == REL_COVERS:
                # 派生视图层,不是探索因果
                continue
            if edge.from_id not in self.nodes or edge.to_id not in self.nodes:
                continue
            self.children.setdefault(edge.from_id, []).append(edge.to_id)
            self.parents.setdefault(edge.to_id, []).append(edge.from_id)

    # ---------------------------------------------------------- 热/冷

    def hot_set(self) -> set[int]:
        """算出"热"节点集合。对应 ``hotSet``。

        热的三种情况见模块文档。用**迭代**(显式栈)而不是递归,
        以容忍深链和环。
        """
        hot: set[int] = set()
        stack: list[int] = [
            node.id for node in self.nodes.values() if is_live_intent(node)
        ]

        # 从每个 live intent 沿**上游**走,把所有祖先标热
        while stack:
            node_id = stack.pop()
            if node_id in hot:
                continue
            hot.add(node_id)
            stack.extend(self.parents.get(node_id, []))

        # 一个 live intent 的**直接子节点**(它刚产出的事实)也保持热
        for node in self.nodes.values():
            if not is_live_intent(node):
                continue
            for child in self.children.get(node.id, []):
                hot.add(child)

        return hot

    def structural_cold(self, hot: set[int]) -> set[int]:
        """"结构上可折叠且当前不热"的节点(还没应用 R 轮防抖)。对应 ``structuralCold``。"""
        return {
            node_id
            for node_id, node in self.nodes.items()
            if foldable_kind(node.kind) and node_id not in hot
        }

    def eligible_cold(
        self,
        struct_cold: set[int],
        cold_since: dict[int, int | None],
        round_no: int,
        params: ColdParams | None = None,
    ) -> set[int]:
        """把 ``structural_cold`` 收窄到"连续冷了 ≥R 轮"的节点。对应 ``eligibleCold``。

        没有戳、或还没满 R 轮的,继续留在热区 —— **偏保守**。
        """
        thresholds = params or default_cold_params()
        out: set[int] = set()
        for node_id in struct_cold:
            stamp = cold_since.get(node_id)
            if stamp is not None and round_no - stamp >= thresholds.r:
                out.add(node_id)
        return out

    # ---------------------------------------------------------- 分组

    def group(
        self, selection: set[int], params: ColdParams | None = None
    ) -> list[Block]:
        """把 ``selection`` 划分成可折叠块。对应 ``group``。

        两趟并查集:

        - **规则①** —— 用真实探索边连接冷↔冷节点
        - **规则②** —— 连接共享同一父节点的**剩余单例**
          (救「热枢纽 + 扁平死叶」的扇出),**不扰动**任何已形成的 ≥2 块

        只有大小 ≥K 的组件保留。
        """
        thresholds = params or default_cold_params()
        uf = UnionFind(selection)

        # 规则①:真实的冷↔冷边
        for from_id in selection:
            for to_id in self.children.get(from_id, []):
                if to_id in selection:
                    uf.union(from_id, to_id)

        # 规则②:共享同一父节点的剩余单例
        by_parent: dict[int, list[int]] = {}
        for ids in uf.components().values():
            if len(ids) != 1:
                continue   # 只救单例;绝不重排 ≥2 块
            single = ids[0]
            for parent in self.parents.get(single, []):
                parent_node = self.nodes.get(parent)
                if parent_node is not None and parent_node.kind == KIND_DIGEST:
                    continue   # 锚必须是真实节点,不是 digest
                by_parent.setdefault(parent, []).append(single)

        for siblings in by_parent.values():
            if len(siblings) < 2:
                continue   # 父节点下唯一一个冷子节点保持为真正的单例
            for index in range(1, len(siblings)):
                uf.union(siblings[0], siblings[index])

        # 把幸存的组件作为块输出,每块带上它的外部父锚
        blocks: list[Block] = []
        for ids in uf.components().values():
            if len(ids) < thresholds.k:
                continue
            members = sorted(ids)
            member_set = set(members)
            anchor_set: set[int] = set()
            for member in members:
                for parent in self.parents.get(member, []):
                    if parent in member_set:
                        continue
                    parent_node = self.nodes.get(parent)
                    if parent_node is None or parent_node.kind == KIND_DIGEST:
                        continue
                    anchor_set.add(parent)
            blocks.append(Block(members=members, anchors=sorted(anchor_set)))

        # 确定性顺序:按最小成员 id
        blocks.sort(key=lambda item: item.members[0] if item.members else 0)
        return blocks


def compute_stamp_ops(
    struct_cold: set[int],
    cold_since: dict[int, int | None],
    round_no: int,
) -> list[StampOp]:
    """推导本轮的 ``cold_since_round`` 更新。对应 ``computeStampOps``。

    - 首次变冷(空 → round_no):打戳
    - 不再冷(复活/变热):清戳
    - **已打戳的冷节点不重打** —— 这保住了"冷了多久"

    结果按 id 升序(确定性)。
    """
    ops: list[StampOp] = []
    seen: set[int] = set()

    for node_id in struct_cold:
        seen.add(node_id)
        if cold_since.get(node_id) is None:
            ops.append(StampOp(id=node_id, set=True, round=round_no))

    # 清掉"有戳但已不再冷"的节点
    for node_id, stamp in cold_since.items():
        if stamp is not None and node_id not in seen:
            ops.append(StampOp(id=node_id, set=False))

    ops.sort(key=lambda op: op.id)
    return ops


def block_signature(block: Block, content_version: dict[int, int]) -> str:
    """块的变更检测键。对应 ``blockSignature``。

    对"排序后的成员 id + 各自的内容版本"以及"锚 id + 版本"做哈希 ——
    这样**锚的摘要/状态变化也会让缓存失效**。

    签名命中已有活跃摘要时,重新压缩可以直接复用存储的正文、**完全跳过 LLM**。
    """
    parts: list[str] = []
    for member in block.members:
        parts.append(f"m:{member}:{content_version.get(member, 0)};")
    for anchor in block.anchors:
        parts.append(f"a:{anchor}:{content_version.get(anchor, 0)};")
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


class UnionFind:
    """并查集(路径压缩)。对应 ``unionFind``。"""

    __slots__ = ("_parent",)

    def __init__(self, selection: set[int]) -> None:
        self._parent: dict[int, int] = {node_id: node_id for node_id in selection}

    def find(self, item: int) -> int:
        """找根,顺路做路径压缩。"""
        parent = self._parent
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def union(self, left: int, right: int) -> None:
        """合并两个集合。"""
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self._parent[left_root] = right_root

    def components(self) -> dict[int, list[int]]:
        """返回 ``根 → [成员]``。"""
        out: dict[int, list[int]] = {}
        for node_id in self._parent:
            root = self.find(node_id)
            out.setdefault(root, []).append(node_id)
        return out


__all__ = [
    "Block",
    "CGEdge",
    "CGNode",
    "ColdGraph",
    "ColdParams",
    "KIND_DIGEST",
    "KIND_FACT",
    "KIND_INTENT",
    "LIVE_INTENT_STATES",
    "REL_COVERS",
    "StampOp",
    "UnionFind",
    "block_signature",
    "compute_stamp_ops",
    "default_cold_params",
    "foldable_kind",
    "is_live_intent",
]