"""最小 Go ``text/template`` 解释器。

ARTEX 让用户用 **Go 模板语法**自定义 Webhook 的请求体::

## 支持的子集

| 语法 | 说明 |
| --- | --- |
| ``{{.Field}}`` | 取字段 |
| ``{{$var.Field}}`` | 取 range 变量的字段 |
| ``{{.}}`` | 当前上下文 |
| ``{{json X}}`` | 把值序列化成 JSON(**不带**外层引号) |

**不支持**:``with``、``template``、``define``、``block``、管道 ``|``、
函数链、``{{else if}}``(可以用嵌套 ``if`` 代替)。
遇到不支持的语法**抛异常**,而不是静默渲染错 —— 静默出错会让用户拿到一个"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, is_dataclass
from typing import Any


class TemplateError(Exception):
    """模板语法或渲染错误。"""


#: 匹配 `{{ ... }}`,含可选的空白裁剪标记。
_TOKEN = re.compile(r"\{\{(-?)\s*(.*?)\s*(-?)\}\}", re.DOTALL)


class StrictDict(dict):
    """缺键时抛错的 dict。

    Go 的 ``Option("missingkey=error")`` 只在**实际取值**时报错 —— 未执行的
    ``{{if}}`` 分支里引用了不存在的变量是合法的。所以严格模式必须是
    **惰性**的，不能渲染前扫一遍变量表。

    ``render_prompt`` / ``render_template`` 用这个类包上下文；
    webhook 那条路径用普通 dict（缺失字段渲染成空，是可选的语义）。
    """

    #: ``_to_value`` 检查这个属性决定缺键时是否抛错。
    strict_missing = True


def _to_value(source: Any, name: str) -> Any:
    """从 dataclass / dict / 对象里取一个字段。"""
    if is_dataclass(source) and not isinstance(source, type):
        if name in getattr(source, "__dataclass_fields__", {}):
            return getattr(source, name)
    if isinstance(source, dict):
        # 允许大小写不敏感(Go 的模板按导出名匹配,Python 字段是小写)
        if name in source:
            return source[name]
        for key in source:
            if str(key).lower() == name.lower():
                return source[key]
        # 严格模式（提示词渲染）：缺键即报错，复刻 missingkey=error。
        # 惰性 —— 只有真正取到这一步才抛，未执行的分支不受影响。
        if getattr(source, "strict_missing", False):
            raise TemplateError(f'map has no entry for key "{name}"')
        return None
    if hasattr(source, name):
        return getattr(source, name)
    lowered = name.lower()
    for attr in dir(source):
        if attr.lower() == lowered and not attr.startswith("_"):
            return getattr(source, attr)
    return None


def _resolve(path: str, context: Any, variables: dict[str, Any]) -> Any:
    """解析 ``.Field`` / ``$it.Field`` / ``.``。"""
    path = path.strip()
    if not path:
        raise TemplateError("空表达式")

    # 变量:$it.Foo
    if path.startswith("$"):
        match = re.match(r"\$(\w+)(.*)$", path)
        if not match:
            raise TemplateError(f"非法变量引用: {path}")
        name, rest = match.group(1), match.group(2)
        if name not in variables:
            raise TemplateError(f"未定义的变量 ${name}")
        value = variables[name]
        rest = rest.lstrip(".")
        if not rest:
            return value
        for part in rest.split("."):
            if not part:
                continue
            value = _to_value(value, part)
        return value

    # 当前上下文:. 或 .Field 或 .Field.Sub
    if path == ".":
        return context
    if path.startswith("."):
        value = context
        for part in path[1:].split("."):
            if not part:
                continue
            value = _to_value(value, part)
        return value

    raise TemplateError(f"不支持的表达式: {path!r}")


def _json_dump(value: Any) -> str:
    """对应模板函数 ``json``。"""
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError) as exc:
        raise TemplateError(f"序列化失败: {exc}") from exc


def _jsons_dump(value: Any) -> str:
    """对应模板函数 ``jsons``:序列化后再做一层字符串转义,去掉外层引号。"""
    raw = _json_dump(value)
    quoted = json.dumps(raw, ensure_ascii=False)
    return quoted[1:-1]


def _eval_action(action: str, context: Any, variables: dict[str, Any]) -> str:
    """求值一个输出动作(不含控制关键字)。"""
    action = action.strip()
    if not action:
        return ""
    # 管道不支持,但要给出明确错误
    if "|" in action:
        raise TemplateError("不支持管道操作符 |")

    tokens = action.split(None, 1)
    head = tokens[0]
    rest = tokens[1] if len(tokens) > 1 else ""

    if head == "json":
        return _json_dump(_resolve(rest, context, variables))
    if head == "jsons":
        return _jsons_dump(_resolve(rest, context, variables))
    if head in ("printf", "html", "urlquery"):
        raise TemplateError(f"不支持模板函数 {head}")

    value = _resolve(action, context, variables)
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return _json_dump(value)
    return str(value)


@dataclass(slots=True)
class _Node:
    """解析后的节点。"""

    kind: str = "text"          # text | action | if | range
    text: str = ""
    action: str = ""            # action / if 条件 / range 表达式
    body: list["_Node"] = None  # type: ignore[assignment]
    otherwise: list["_Node"] = None  # type: ignore[assignment]
    item_var: str = ""
    index_var: str = ""

    def __post_init__(self) -> None:
        if self.body is None:
            self.body = []
        if self.otherwise is None:
            self.otherwise = []


def _tokenize(template: str) -> list[tuple[str, str]]:
    """切成 (类型, 内容) 序列。类型:``text`` / ``action``。"""
    pieces: list[tuple[str, str]] = []
    position = 0
    for match in _TOKEN.finditer(template):
        trim_left, inner, trim_right = match.group(1), match.group(2), match.group(3)
        text = template[position : match.start()]
        if trim_left == "-":
            text = text.rstrip()
        if text:
            pieces.append(("text", text))
        pieces.append(("action", inner))
        position = match.end()
        if trim_right == "-":
            # 记住:下个 text 片段要 lstrip
            following = template[position:]
            stripped = following.lstrip()
            consumed = len(following) - len(stripped)
            position += consumed
    tail = template[position:]
    if tail:
        pieces.append(("text", tail))
    return pieces


def parse(template: str) -> list[_Node]:
    """把模板解析成节点树。

    异常 ``TemplateError``。
    """
    pieces = _tokenize(template)
    root: list[_Node] = []
    # 栈:每一层是 (容器节点, 当前追加到的列表, 是否在 else 分支)
    stack: list[tuple[_Node | None, list[_Node], bool]] = [(None, root, False)]
    index = 0
    while index < len(pieces):
        kind, content = pieces[index]
        index += 1
        container, target, in_else = stack[-1]
        if kind == "text":
            target.append(_Node(kind="text", text=content))
            continue

        action = content.strip()
        if action.startswith("range "):
            expression = action[len("range ") :].strip()
            item_var = ""
            index_var = ""
            if ":=" in expression:
                left, right = expression.split(":=", 1)
                names = [n.strip() for n in left.split(",") if n.strip()]
                expression = right.strip()
                if len(names) == 1:
                    item_var = names[0].lstrip("$")
                elif len(names) == 2:
                    index_var = names[0].lstrip("$")
                    item_var = names[1].lstrip("$")
            node = _Node(kind="range", action=expression, item_var=item_var, index_var=index_var)
            target.append(node)
            stack.append((node, node.body, False))
            continue
        if action.startswith("if "):
            node = _Node(kind="if", action=action[len("if ") :].strip())
            target.append(node)
            stack.append((node, node.body, False))
            continue
        if action == "else":
            if container is None or container.kind not in ("if", "range"):
                raise TemplateError("else 没有匹配的 if/range")
            stack[-1] = (container, container.otherwise, True)
            continue
        if action == "end":
            if container is None:
                raise TemplateError("多余的 end")
            stack.pop()
            continue
        if action.startswith("else if"):
            raise TemplateError("不支持 else if,请改用嵌套 if")
        if action.startswith("with ") or action.startswith("template ") or action.startswith("define "):
            raise TemplateError(f"不支持 {action.split()[0]} 语句")

        target.append(_Node(kind="action", action=action))
    if len(stack) != 1:
        raise TemplateError("缺少 end")
    return root


#: 条件表达式里的布尔函数。
_COND_FUNCS = frozenset({"not", "and", "or", "eq", "ne", "lt", "le", "gt", "ge"})


def _eval_condition(expression: str, context: Any, variables: dict[str, Any]) -> Any:
    """求值 ``if`` 的条件表达式。

    Go 的 ``{{if}}`` 接受的不只是单个变量 —— 还有布尔函数。这里覆盖
    提示词与 webhook 模板实际会用到的子集："""
    parts = expression.split()
    if not parts:
        raise TemplateError("空条件")

    head = parts[0]
    if head not in _COND_FUNCS:
        return _resolve(expression, context, variables)

    args = [_eval_operand(token, context, variables) for token in parts[1:]]

    if head == "not":
        if len(args) != 1:
            raise TemplateError("not 需要正好一个参数")
        return not _truthy(args[0])
    if head == "and":
        if not args:
            raise TemplateError("and 至少需要一个参数")
        return all(_truthy(value) for value in args)
    if head == "or":
        if not args:
            raise TemplateError("or 至少需要一个参数")
        return any(_truthy(value) for value in args)

    # 比较类都要两个参数
    if len(args) != 2:
        raise TemplateError(f"{head} 需要正好两个参数")
    left, right = args
    if head == "eq":
        return left == right
    if head == "ne":
        return left != right
    try:
        if head == "lt":
            return left < right  # type: ignore[operator]
        if head == "le":
            return left <= right  # type: ignore[operator]
        if head == "gt":
            return left > right  # type: ignore[operator]
        if head == "ge":
            return left >= right  # type: ignore[operator]
    except TypeError as exc:
        raise TemplateError(f"{head} 的类型不可比较: {exc}") from exc
    raise TemplateError(f"未知的条件函数: {head}")


def _eval_operand(token: str, context: Any, variables: dict[str, Any]) -> Any:
    """条件里的一个参数：变量引用、数字、布尔、或带引号的字符串。"""
    token = token.strip()
    if not token:
        raise TemplateError("空参数")
    if token in ("true", "false"):
        return token == "true"
    if token == "nil":
        return None
    # 带引号
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    # 数字
    try:
        if "." in token:
            return float(token)
        return int(token)
    except ValueError:
        pass
    # 变量 / 字段
    if token.startswith((".", "$")):
        return _resolve(token, context, variables)
    raise TemplateError(f"不支持的参数: {token!r}")


def _truthy(value: Any) -> bool:
    """Go 模板的真值判定:零值/空容器为假。"""
    if value is None or value is False:
        return False
    if isinstance(value, (int, float)) and value == 0:
        return False
    if isinstance(value, str) and value == "":
        return False
    if isinstance(value, (list, dict, tuple)) and len(value) == 0:
        return False
    return True


def _render_nodes(nodes: list[_Node], context: Any, variables: dict[str, Any]) -> str:
    out: list[str] = []
    for node in nodes:
        if node.kind == "text":
            out.append(node.text)
        elif node.kind == "action":
            out.append(_eval_action(node.action, context, variables))
        elif node.kind == "if":
            condition = _eval_condition(node.action, context, variables)
            branch = node.body if _truthy(condition) else node.otherwise
            out.append(_render_nodes(branch, context, dict(variables)))
        elif node.kind == "range":
            collection = _resolve(node.action, context, variables)
            if collection is None:
                continue
            if not isinstance(collection, (list, tuple)):
                collection = list(collection) if hasattr(collection, "__iter__") else []
            for item_index, item in enumerate(collection):
                scope = dict(variables)
                if node.item_var:
                    scope[node.item_var] = item
                if node.index_var:
                    scope[node.index_var] = item_index
                # 有 item 变量时 ` . ` 仍指向外层上下文(Go 的行为)
                inner_context = item if not node.item_var else context
                out.append(_render_nodes(node.body, inner_context, scope))
    return "".join(out)


def render(template: str, data: Any) -> str:
    """解析并渲染模板。

    异常 ``TemplateError``。
    """
    nodes = parse(template)
    return _render_nodes(nodes, data, {})


__all__ = ["TemplateError", "parse", "render"]