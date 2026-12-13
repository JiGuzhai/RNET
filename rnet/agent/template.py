"""Go ``text/template`` 的**最小子集**:变量替换 + 条件块。

提示词是用户可编辑的 Go 模板(如 ``{{if .ProxyAddr}}走代理…{{else}}…{{end}}``)。只支持
``{{.Var}}`` 会让这类模板**渲染失败并按三级回落静默丢弃用户自定义** —— 用户改了提示词却
不生效,这是行为偏差。

支持 ``{{.Var}}`` / ``{{if .Var}}…{{else}}…{{end}}`` / ``{{if not .Var}}`` / 嵌套;
不支持 ``{{range}}`` / ``{{with}}`` / 管道 / 函数 —— 遇到**抛 ``TemplateError``** 让调用
方回落默认模板,**不能静默当空串**(会"看起来成功但内容缺失")。

复刻 Go 的三个语义:①``missingkey=error``(变量缺失即报错,不渲染成空);②未执行分支里
的变量**不校验**(惰性求值);③Go 真值 —— ``""``/``0``/``None``/空容器为假,
**``"false"`` 字符串为真**。"""

from __future__ import annotations

from typing import Any

class TemplateError(RuntimeError):
    """模板解析或渲染失败。调用方据此回落到默认模板。"""


def render_template(template: str, variables: dict[str, Any]) -> str:
    """渲染模板。对应 ``renderTmpl``。

    渲染交给 ``notify/gotemplate.py`` —— 与 ``server/template.py`` 用同一套
    解释器，行为统一：``{{if}}`` / ``{{range}}`` / ``{{json}}`` / 空白控制都支持。

    这里额外保留两个本模块原有的语义：

    * ``missingkey=error`` —— 缺失变量抛错（默认模板回落依赖它）
    * 不支持的语法抛 ``TemplateError`` 而不是静默渲染
    """
    from ..notify.gotemplate import StrictDict
    from ..notify.gotemplate import TemplateError as GoTemplateError
    from ..notify.gotemplate import render as go_render

    # 惰性严格模式：未执行分支里的缺失变量不报错（与 Go 一致）
    try:
        return go_render(template or "", StrictDict(variables or {}))
    except GoTemplateError as exc:
        raise TemplateError(str(exc)) from exc


def supports_template(template: str) -> bool:
    """这个模板能否被本实现渲染(不实际渲染,只看语法)。

    用于诊断:用户可以据此知道某段提示词是否需要降级到默认。
    """
    from ..notify.gotemplate import TemplateError as GoTemplateError
    from ..notify.gotemplate import parse as go_parse
    from ..notify.gotemplate import render as go_render

    try:
        go_parse(template or "")
    except GoTemplateError:
        return False

    # 解析通过不代表动作合法：``{{bogus .X}}`` 会被当成普通 action 解析成功，
    # 到渲染才报「不支持的表达式」。试渲一次，但把「缺变量」排除在外 ——
    # 那是调用方没给数据，不是模板本身坏了。
    try:
        go_render(template or "", {})
    except GoTemplateError as exc:
        message = str(exc)
        if "不存在的变量" in message or "未定义的变量" in message:
            return True
        return False
    return True


__all__ = [
    "TemplateError",
    "render_template",
    "supports_template",
]