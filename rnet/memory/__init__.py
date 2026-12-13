"""记忆系统：DB 底层（rnet.db.memory）+ JSON 文件库 + 目录渲染 + 写入守卫。

本包只提供底层能力，**不做注入/提示词**（那是 Task C）。为避开循环导入，
``__init__`` 不预先导入子模块；按需 ``from rnet.memory.library import MemoryLibrary``。
"""

__all__ = ["catalog", "guard", "library"]