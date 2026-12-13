"""通知子系统的**残留部分**。

CLI 版删掉了通知投递（飞书/邮件/Telegram/webhook 等），但
``agent/template.py`` 的 Go 模板渲染仍依赖 ``notify.gotemplate`` —— 提示词
里的 ``{{.Var}}`` 就是它渲染的。所以这里只保留 gotemplate。
"""

from .gotemplate import StrictDict, TemplateError, parse, render

__all__ = ["StrictDict", "TemplateError", "parse", "render"]