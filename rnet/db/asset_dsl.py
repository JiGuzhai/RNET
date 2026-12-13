"""资产查询 DSL:词法、语法、SQL 构建。

语法(AND 比 OR 结合更紧)::

    expr     = or_expr
    or_expr  = and_expr (OR and_expr)*
    and_expr = atom    (AND atom)*
    atom     = FIELD | BARE | '(' expr ')'

运算符语义:

===================  ==========================================
``field=value``      模糊匹配(ILIKE '%value%')
``field==value``     精确匹配
``field!=value``     排除模糊
``port>8080``        数值比较
裸词                  在全部主文本字段上做全文模糊
===================  ==========================================
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .db import DbError as DslError

# ── 字段白名单 ────────────────────────────────────────────────────────────────

#: DSL 字段名 → SQL 列(string)。**故意不含 type**:它走独立参数,不是 DSL 字段。
KNOWN_STRING_FIELDS: dict[str, str] = {
    "domain": "domain",
    "root_domain": "root_domain",
    "ip": "ip",
    "url": "url",
    "page_title": "page_title",
    "title": "page_title",
    "icp": "icp",
    "service_name": "service_name",
    "app_name": "app_name",
    "bundle_id": "bundle_id",
    "category": "category",
    "app_icp": "app_icp",
    "method": "method",
    "service_type": "service_type",
    "record_type": "record_type",
}

#: DSL 字段名 → SQL 列(array)。
KNOWN_ARRAY_FIELDS: dict[str, str] = {
    "technology": "technologies",
    "technologies": "technologies",
    "tech": "technologies",
}

#: DSL 字段名 → SQL 列(integer)。
KNOWN_NUMERIC_FIELDS: dict[str, str] = {
    "port": "port",
    "status_code": "status_code",
    "status": "status_code",
}


def is_known_field(name: str) -> bool:
    """字段名是否在白名单里。"""
    lowered = name.lower()
    return (
        lowered in KNOWN_STRING_FIELDS
        or lowered in KNOWN_ARRAY_FIELDS
        or lowered in KNOWN_NUMERIC_FIELDS
        or lowered in ("company_id", "task_id")
    )


@dataclass(slots=True)
class Expr:
    """一个叶子子句。``field`` 为空 = 裸词全文检索。"""

    field: str = ""
    op: str = "="
    value: str = ""


@dataclass(slots=True)
class ASTNode:
    """解析树的节点。"""

    kind: str = ""                       # "and" | "or" | "leaf"
    children: list["ASTNode"] = field(default_factory=list)
    expr: Expr | None = None             # 仅 leaf


def and_node(children: list[ASTNode]) -> ASTNode:
    return ASTNode(kind="and", children=children)


def or_node(children: list[ASTNode]) -> ASTNode:
    return ASTNode(kind="or", children=children)


def leaf_node(expr: Expr) -> ASTNode:
    return ASTNode(kind="leaf", expr=expr)


# ── 词法 ──────────────────────────────────────────────────────────────────────

TK_FIELD = "FIELD"
TK_BARE = "BARE"
TK_AND = "AND"
TK_OR = "OR"
TK_LP = "LPAREN"
TK_RP = "RPAREN"
TK_EOF = "EOF"


@dataclass(slots=True)
class Token:
    kind: str = ""
    expr: Expr | None = None


def tokenize(source: str) -> list[Token]:
    """把 DSL 字符串切成 token。"""
    tokens: list[Token] = []
    index = 0
    length = len(source)
    while index < length:
        while index < length and source[index].isspace():
            index += 1
        if index >= length:
            break
        char = source[index]
        if char == "(":
            tokens.append(Token(kind=TK_LP))
            index += 1
        elif char == ")":
            tokens.append(Token(kind=TK_RP))
            index += 1
        else:
            parsed, end, ok = try_parse_field_expr(source, index)
            if ok:
                tokens.append(Token(kind=TK_FIELD, expr=parsed))
                index = end
                continue
            word, end = read_token(source, index)
            if not word:
                index += 1
                continue
            upper = word.upper()
            if upper == "AND":
                tokens.append(Token(kind=TK_AND))
            elif upper == "OR":
                tokens.append(Token(kind=TK_OR))
            else:
                tokens.append(Token(kind=TK_BARE, expr=Expr(field="", op="=", value=word)))
            index = end
    tokens.append(Token(kind=TK_EOF))
    return tokens


# ── 解析 ──────────────────────────────────────────────────────────────────────

class DslParser:
    """递归下降解析器。"""

    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> Token:
        if self.pos >= len(self.tokens):
            return Token(kind=TK_EOF)
        return self.tokens[self.pos]

    def consume(self) -> Token:
        token = self.peek()
        self.pos += 1
        return token

    def parse_or(self) -> ASTNode:
        left = self.parse_and()
        children = [left]
        while self.peek().kind == TK_OR:
            self.consume()
            children.append(self.parse_and())
        return children[0] if len(children) == 1 else or_node(children)

    def parse_and(self) -> ASTNode:
        left = self.parse_atom()
        children = [left]
        while self.peek().kind == TK_AND:
            self.consume()
            children.append(self.parse_atom())
        return children[0] if len(children) == 1 else and_node(children)

    def parse_atom(self) -> ASTNode:
        token = self.peek()
        if token.kind in (TK_FIELD, TK_BARE):
            self.consume()
            if token.expr is None:
                raise DslError("DSL 语法错误：缺少表达式")
            return leaf_node(token.expr)
        if token.kind == TK_LP:
            self.consume()
            node = self.parse_or()
            if self.peek().kind != TK_RP:
                raise DslError("DSL 语法错误：缺少右括号 ')'")
            self.consume()
            return node
        if token.kind == TK_EOF:
            raise DslError("DSL 语法错误：表达式不完整")
        raise DslError(f"DSL 语法错误：意外的 token '{token.kind}'")


def parse_dsl(source: str) -> ASTNode | None:
    """解析 DSL 字符串成表达式树(空串返回 None)。"""
    if not source.strip():
        return None
    parser = DslParser(tokenize(source))
    node = parser.parse_or()
    if parser.peek().kind != TK_EOF:
        raise DslError(f"DSL 语法错误：意外的内容 '{parser.peek().kind}'")
    return node


# ── SQL 构建 ──────────────────────────────────────────────────────────────────

#: 裸词检索覆盖的主文本列。
FULL_TEXT_COLS = [
    "domain",
    "root_domain",
    "ip",
    "url",
    "page_title",
    "icp",
    "service_name",
    "app_name",
    "app_description",
]


@dataclass(slots=True)
class WhereBuilder:
    """把解析树编译成 SQL 片段。

    ``base`` 在 Go 里是占位符起始偏移(例如 scope CTE 占掉 $1);Python 用位置
    参数,``base`` 只保留以对照原实现,不影响参数顺序。
    """

    base: int = 0
    args: list[Any] = field(default_factory=list)

    def _next(self, value: Any) -> str:
        self.args.append(value)
        return "%s"

    def build(self, node: ASTNode | None) -> str:
        if node is None:
            return "1=1"
        if node.kind in ("and", "or"):
            joiner = " AND " if node.kind == "and" else " OR "
            return joiner.join("(" + self.build(child) + ")" for child in node.children)
        if node.kind == "leaf":
            if node.expr is None:
                raise DslError("leaf 节点缺少表达式")
            return self.build_leaf(node.expr)
        raise DslError(f"unknown node kind: {node.kind}")

    def build_leaf(self, expr: Expr) -> str:
        name = expr.field.lower()

        # 裸词:所有文本列 + 两个数组列做 OR
        if not name:
            pattern = "%" + expr.value + "%"
            self.args.append(pattern)
            # Go 复用同一个 $N 共 11 次;psycopg 必须重复传参
            self.args.extend([pattern] * (len(FULL_TEXT_COLS) + 2 - 1))
            parts = [col + " ILIKE %s" for col in FULL_TEXT_COLS]
            parts.append("EXISTS (SELECT 1 FROM unnest(technologies) t(v) WHERE v ILIKE %s)")
            parts.append("EXISTS (SELECT 1 FROM unnest(bound_domains) t(v) WHERE v ILIKE %s)")
            return "(" + " OR ".join(parts) + ")"

        # task_id: $N = ANY(task_ids)
        if name == "task_id":
            try:
                number = int(expr.value)
            except ValueError as exc:
                raise DslError(f"task_id 需要整数值: {expr.value}") from exc
            return self._next(number) + " = ANY(task_ids)"

        # company_id: 精确整数
        if name == "company_id":
            try:
                number = int(expr.value)
            except ValueError as exc:
                raise DslError(f"company_id 需要整数值: {expr.value}") from exc
            return "company_id = " + self._next(number)

        # 数值字段
        column = KNOWN_NUMERIC_FIELDS.get(name)
        if column is not None:
            try:
                number = int(expr.value)
            except ValueError as exc:
                raise DslError(f"字段 {name} 需要整数值: {expr.value}") from exc
            op = "=" if expr.op == "==" else expr.op
            if op not in ("=", "!=", ">", ">=", "<", "<="):
                raise DslError(f"字段 {name} 不支持运算符 {expr.op}")
            return f"{column} {op} " + self._next(number)

        # 数组字段
        column = KNOWN_ARRAY_FIELDS.get(name)
        if column is not None:
            if expr.op == "==":
                return self._next(expr.value) + f" = ANY({column})"
            if expr.op == "!=":
                return "NOT (" + self._next(expr.value) + f" = ANY({column}))"
            if expr.op == "=":
                return (
                    f"EXISTS (SELECT 1 FROM unnest({column}) t(v) WHERE v ILIKE "
                    + self._next("%" + expr.value + "%")
                    + ")"
                )
            raise DslError(f"数组字段 {name} 不支持运算符 {expr.op}")

        # 字符串字段
        column = KNOWN_STRING_FIELDS.get(name)
        if column is not None:
            if expr.op == "=":
                return column + " ILIKE " + self._next("%" + expr.value + "%")
            if expr.op == "==":
                return column + " = " + self._next(expr.value)
            if expr.op == "!=":
                return column + " NOT ILIKE " + self._next("%" + expr.value + "%")
            raise DslError(f"字符串字段 {name} 不支持运算符 {expr.op}")

        raise DslError(f"未知字段: {name}")


def build_dsl_where(node: ASTNode | None) -> tuple[str, list[Any]]:
    """把解析树编译成 WHERE 片段与参数。"""
    builder = WhereBuilder()
    return builder.build(node), builder.args


# ── 共享辅助 ──────────────────────────────────────────────────────────────────

def try_parse_field_expr(source: str, pos: int) -> tuple[Expr, int, bool]:
    """尝试在 pos 处解析 "field op value"。"""
    index = pos
    length = len(source)
    if index >= length or not is_ident_start(source[index]):
        return Expr(), pos, False
    while index < length and is_ident_char(source[index]):
        index += 1
    field_name = source[pos:index].lower()
    if not is_known_field(field_name):
        return Expr(), pos, False
    if index >= length:
        return Expr(), pos, False

    if index + 1 < length and source[index] in "=!><" and source[index + 1] == "=":
        op = source[index : index + 2]
        index += 2
    elif source[index] in "><=":
        op = source[index]
        index += 1
    else:
        return Expr(), pos, False

    value, end = read_token(source, index)
    if end == index:
        return Expr(), pos, False
    return Expr(field=field_name, op=op, value=value), end, True


def read_token(source: str, pos: int) -> tuple[str, int]:
    """读一个带引号或不带引号的 token。"""
    if pos >= len(source):
        return "", pos
    if source[pos] == '"':
        index = pos + 1
        while index < len(source) and source[index] != '"':
            index += 1
        value = source[pos + 1 : index]
        if index < len(source):
            index += 1
        return value, index
    index = pos
    while index < len(source) and not source[index].isspace() and source[index] not in "()":
        index += 1
    return source[pos:index], index


def is_ident_start(char: str) -> bool:
    """标识符首字符。"""
    return char == "_" or char.isalpha() and char.isascii()


def is_ident_char(char: str) -> bool:
    """标识符后续字符。"""
    return is_ident_start(char) or (char.isdigit() and char.isascii())


def validate_dsl(dsl: str) -> None:
    """只解析+编译,不碰数据库。

    HTTP 调用方用它区分"客户端语法错误"与"查询失败"(后者必须继续是 500)。
    """
    node = parse_dsl(dsl)
    build_dsl_where(node)
# ================================================================
# 本段:计数、查询、范围限定查询、按 id 取(均带范围)。

from .assets import ASSET_SELECT_COLS, AssetStore, scan_assets
from .task_assets_context import SCOPE_TARGET_CTE


def _hydrate_sources(store: AssetStore, task_id: int, assets: list[Any]) -> None:
    """补齐每行的 task 来源元数据。对应 assets.go 的 hydrateTaskAssetSources。

    该函数尚未翻译时不做静默伪造 —— 直接返回,调用方看到的是未水合的资产行。
    """
    hydrate = getattr(store, "hydrate_task_asset_sources", None)
    if callable(hydrate):
        hydrate(task_id, assets)


def _count_dsl(self: AssetStore, dsl: str, typ: str = "", task_id: int = 0) -> int:
    """DSL 匹配的资产总数(供服务端分页)。

    WHERE 与 ``query_dsl`` 完全一致,只是没有 LIMIT/OFFSET。``task_id > 0`` 时
    限定在该任务挂靠的资产上。
    """
    node = parse_dsl(dsl)
    where, args = build_dsl_where(node)
    if typ:
        args.append(typ)
        where += " AND type = %s"
    if task_id > 0:
        args.append(task_id)
        where += " AND %s = ANY(task_ids)"
    row = self.db.fetch_one("SELECT count(*) FROM assets WHERE " + where, tuple(args))
    return int(row[0] or 0) if row else 0


def _query_dsl(
    self: AssetStore,
    dsl: str,
    typ: str = "",
    task_id: int = 0,
    limit: int = 0,
    offset: int = 0,
) -> list[Any]:
    """执行 DSL 查询。

    ``typ`` 是独立于 DSL 的类型过滤;``task_id > 0`` 时限定结果并水合每行的
    task 来源元数据。
    """
    size = limit if limit > 0 else 50
    start = offset if offset >= 0 else 0
    node = parse_dsl(dsl)
    where, args = build_dsl_where(node)
    if typ:
        args.append(typ)
        where += " AND type = %s"
    if task_id > 0:
        args.append(task_id)
        where += " AND %s = ANY(task_ids)"
    args.extend([size, start])
    rows = self.db.fetch_all(
        ASSET_SELECT_COLS
        + " WHERE "
        + where
        + " ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s",
        tuple(args),
    )
    assets = scan_assets(rows)
    if task_id > 0:
        _hydrate_sources(self, task_id, assets)
    return assets


def _query_dsl_in_scope(
    self: AssetStore,
    dsl: str,
    typ: str = "",
    task_id: int = 0,
    limit: int = 0,
    offset: int = 0,
) -> list[Any]:
    """DSL 查询限定在任务(及其直接来源任务)的声明范围内。

    "在范围内"是**成员关系**,不是字面相等:root_domain 范围会返回它下面所有
    subdomain/service/endpoint。这是 agent 的 ``list_assets`` 路径,让 agent 查
    任务相关资产而不是整个共享库。

    ``task_id <= 0``(非任务上下文:Auto / pentest / chat)没有范围可遵守,
    退化成全局 ``query_dsl``。
    """
    if task_id <= 0:
        return _query_dsl(self, dsl, typ, 0, limit, offset)
    size = limit if limit > 0 else 50
    start = offset if offset >= 0 else 0
    node = parse_dsl(dsl)
    where, dsl_args = build_dsl_where(node)
    # 范围 CTE 有两个 %s(task_id);随后才是 DSL 参数
    args: list[Any] = [task_id, task_id, *dsl_args]
    if typ:
        args.append(typ)
        where += " AND type = %s"
    where += " AND id IN (SELECT id FROM target)"
    args.extend([size, start])
    rows = self.db.fetch_all(
        "WITH " + SCOPE_TARGET_CTE + " " + ASSET_SELECT_COLS
        + " WHERE " + where
        + " ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s",
        tuple(args),
    )
    assets = scan_assets(rows)
    _hydrate_sources(self, task_id, assets)
    return assets


def _get_by_ids_in_scope(self: AssetStore, task_id: int, ids: list[int]) -> list[Any]:
    """按 id 取资产,但限定在任务声明范围内。

    agent 因此无法通过 id 越界到范围外资产。``task_id <= 0`` 退化成全局。
    范围外的 id 被**静默丢弃**(不是错误)。
    """
    if task_id <= 0:
        get_by_ids = getattr(self, "get_by_ids", None)
        if not callable(get_by_ids):
            raise DslError("get_by_ids 尚未翻译(assets.go)")
        return get_by_ids(ids)
    if not ids:
        return []
    marks = ",".join(["%s"] * len(ids))
    rows = self.db.fetch_all(
        "WITH " + SCOPE_TARGET_CTE + " " + ASSET_SELECT_COLS
        + " WHERE id IN (" + marks + ")"
        + " AND id IN (SELECT id FROM target) ORDER BY last_seen DESC, id DESC",
        tuple([task_id, task_id, *ids]),
    )
    assets = scan_assets(rows)
    _hydrate_sources(self, task_id, assets)
    return assets


AssetStore.count_dsl = _count_dsl  # type: ignore[attr-defined]
AssetStore.query_dsl = _query_dsl  # type: ignore[attr-defined]
AssetStore.query_dsl_in_scope = _query_dsl_in_scope  # type: ignore[attr-defined]
AssetStore.get_by_ids_in_scope = _get_by_ids_in_scope  # type: ignore[attr-defined]