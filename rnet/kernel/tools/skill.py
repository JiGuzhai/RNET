"""``Skill`` 工具：把技能文档（SKILL.md + 引用文件）加载进上下文。

对应 norma harness 的 ``Skill`` 工具（ARTEX 侧只在 ``agent/deferred.py``
里用到它的历史重放）。技能按 agentskills.io 规范放在
``skill_dir()/<name>/SKILL.md``，目录里的其它文件可用 ``file`` 参数单独读取。

可见性由宿主控制：engine 在每次 agent 运行前调用
:func:`set_skill_access` 传入该 agent 允许使用的技能集合；没设置时全部允许
（命令行走单独任务时的默认行为）。
"""

from __future__ import annotations

import os
from typing import Any, Callable, Iterable

from ...kernel.types import ToolResult

SKILL_TOOL_NAME = "Skill"

#: 单次加载的最大字符数（超出截断，避免一次塞爆上下文）。
MAX_SKILL_CHARS = 60_000
#: 单个引用文件的最大字符数。
MAX_FILE_CHARS = 30_000
#: 可用技能 listing 的总字符预算(对应 norma maxSkillListingChars)。
SKILL_LISTING_BUDGET = 8000
#: 单个技能 description 的最大字符数(对应 norma maxSkillDescChars)。
SKILL_DESC_BUDGET = 500

_SKILL_ROOT: str = ""
_ALLOWED: set[str] | None = None
_VISIBILITY_GETTER: Callable[[], Iterable[str]] | None = None


def set_skill_root(path: str) -> None:
    """覆盖技能根目录（默认走 ``rnet.config.skill_dir()``）。"""
    global _SKILL_ROOT
    _SKILL_ROOT = str(path or "")


def set_skill_access(allowed: Iterable[str] | None, getter: Callable[[], Iterable[str]] | None = None) -> None:
    """设置当前 agent 可见的技能集合；``None`` = 不限制。"""
    global _ALLOWED, _VISIBILITY_GETTER
    _ALLOWED = None if allowed is None else {str(a) for a in allowed if str(a)}
    _VISIBILITY_GETTER = getter


def _root() -> str:
    if _SKILL_ROOT:
        return _SKILL_ROOT
    try:
        from rnet.config import skill_dir

        return str(skill_dir())
    except Exception:  # noqa: BLE001
        return os.path.join(os.getcwd(), "skills")


def _allowed_names() -> set[str] | None:
    if _ALLOWED is not None:
        return _ALLOWED
    if _VISIBILITY_GETTER is not None:
        try:
            return {str(x) for x in _VISIBILITY_GETTER()}
        except Exception:  # noqa: BLE001
            return None
    return None


def list_skills() -> list[str]:
    """磁盘上存在的技能名（按目录）。"""
    root = _root()
    if not os.path.isdir(root):
        return []
    out = []
    for name in sorted(os.listdir(root)):
        if os.path.isfile(os.path.join(root, name, "SKILL.md")):
            out.append(name)
    return out


def visible_skills() -> list[str]:
    """当前 agent 可见且磁盘上确实存在的技能。"""
    names = list_skills()
    allowed = _allowed_names()
    if allowed is None:
        return names
    return [n for n in names if n in allowed]


def _read_text(path: str, limit: int) -> tuple[str, bool]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        data = handle.read()
    if len(data) > limit:
        return data[:limit], True
    return data, False


def load_skill(name: str, file: str = "") -> tuple[str, str]:
    """读技能内容；返回 ``(文本, 错误)``。"""
    skill = str(name or "").strip()
    if not skill:
        return "", "name 不能为空"
    if "/" in skill or "\\" in skill or skill.startswith("."):
        return "", "非法技能名: " + skill
    allowed = _allowed_names()
    if allowed is not None and skill not in allowed:
        return "", "技能 %s 未对本 agent 开放（可见: %s）" % (
            skill, ", ".join(sorted(allowed)) or "无")

    root = os.path.join(_root(), skill)
    if not os.path.isdir(root):
        return "", "技能不存在: %s（可用: %s）" % (skill, ", ".join(list_skills()) or "无")

    rel = str(file or "SKILL.md").strip()
    # 反斜杠在 Windows 上也当分隔符；绝对路径一律拒绝
    if os.path.isabs(rel) or rel.startswith(("/", "\\")):
        return "", "file 必须是技能内的相对路径"
    rel = rel.replace("\\", "/").lstrip("/")
    parts = [p for p in rel.split("/") if p]
    if any(part == ".." for part in parts):
        return "", "file 不能跳出技能目录"
    path = os.path.join(root, *parts)
    # 最后再用 realpath 兜一次（软链接/大小写之类的绕过）
    root_real = os.path.realpath(root)
    path_real = os.path.realpath(path)
    if not (path_real == root_real or path_real.startswith(root_real + os.sep)):
        return "", "file 不能跳出技能目录"
    if not os.path.isfile(path_real):
        return "", "技能 %s 里没有文件 %s" % (skill, rel)

    limit = MAX_FILE_CHARS if rel != "SKILL.md" else MAX_SKILL_CHARS
    try:
        # 用 **校验后的 realpath** 打开，避免校验与 open 之间被软链接替换（TOCTOU）。
        body, truncated = _read_text(path_real, limit)
    except OSError as exc:
        return "", "读取失败: " + str(exc)[:160]

    files = []
    for base, _dirs, names in os.walk(root_real):
        for fn in names:
            full = os.path.join(base, fn)
            files.append(os.path.relpath(full, root_real).replace(os.sep, "/"))
    files.sort()

    head = "技能: %s   (目录 %s)\n文件: %s\n\n" % (
        skill, root, ", ".join(files[:40]) or "-")
    if truncated:
        head += "（内容超过 %d 字，已截断；需要后续内容请用 file 参数按文件读取）\n" % limit
    return head + body, ""


class SkillTool:
    """把技能文档加载进对话。"""

    name = SKILL_TOOL_NAME
    description = (
        "加载一个技能（agentskills.io 规范）的 SKILL.md 到上下文。技能里有"
        "该任务的领域流程、检查清单和脚本路径；复杂任务（如 API 侦察、浏览器操作）"
        "开始前应先加载对应技能。也可用 file 参数单独读技能内的引用文件或脚本。"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "技能名（skill 目录名）"},
            "file": {
                "type": "string",
                "description": "可选：技能内相对路径，如 references/xxx.md 或 scripts/a.py；默认 SKILL.md",
            },
        },
        "required": ["name"],
    }

    def call(self, payload: dict[str, Any], *, workdir: str = "") -> ToolResult:
        text, error = load_skill(
            str((payload or {}).get("name") or ""),
            str((payload or {}).get("file") or ""),
        )
        if error:
            return ToolResult.fail("Error: " + error)
        return ToolResult.ok(text)


def skill_tool() -> SkillTool:
    return SkillTool()


def _skill_description(name: str) -> str:
    """从 SKILL.md 的 YAML frontmatter 取 description；解析失败返回空串。"""
    path = os.path.join(_root(), name, "SKILL.md")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return ""
    in_front = False
    for line in lines[:80]:
        stripped = line.strip()
        if stripped == "---":
            if not in_front:
                in_front = True
                continue
            break
        if not in_front:
            continue
        if stripped.lower().startswith("description:"):
            value = stripped.split(":", 1)[1].strip()
            if value[:1] in ("'", '"') and len(value) >= 2:
                quote = value[0]
                end = value.find(quote, 1)
                return value[1:end] if end > 0 else value[1:]
            return value
    return ""


def skill_listing() -> str:
    """按 ARTEX/norma 规则生成可用技能 listing。

    格式 ``Available skills:\\n- name: description``；每项 description 最多
    ``SKILL_DESC_BUDGET`` 字符，总预算 ``SKILL_LISTING_BUDGET`` 字符，超预算后
    降级为只列名字(技能永不丢弃)。
    """
    names = visible_skills()
    if not names:
        return ""
    out = ["Available skills:"]
    used = len(out[0])
    names_only = False
    for name in names:
        desc = _skill_description(name)
        if len(desc) > SKILL_DESC_BUDGET:
            desc = desc[:SKILL_DESC_BUDGET] + "…"
        line = "\n- " + name
        if not names_only:
            full = line + (": " + desc if desc else "")
            if used + len(full) > SKILL_LISTING_BUDGET:
                names_only = True
            else:
                line = full
        out.append(line)
        used += len(line)
    return "".join(out)


def skills_prompt_block() -> str:
    """注入到系统提示里的「可用技能」段（代码固定，不可编辑）。"""
    listing = skill_listing()
    return "\n\n" + listing if listing else ""


def set_agent_skill_access(db: Any, agent_key: str) -> None:
    """按 ``agent_skill_visibility`` 设置当前 agent 的技能可见性。"""
    allowed: Any = None
    try:
        get_agent = getattr(db, "get_agent_by_key", None)
        agent = get_agent(agent_key) if callable(get_agent) else None
        if agent is not None:
            getter = getattr(db, "agent_skill_names", None)
            if callable(getter):
                allowed = getter(int(getattr(agent, "id", 0) or 0))
    except Exception:  # noqa: BLE001 - 读不到就保持不限制
        allowed = None
    set_skill_access(allowed)


def skills_prompt_block_for_agent(db: Any, agent_key: str) -> str:
    """4 个角色共用的「技能 listing」入口：先设可见性，再生成同一段文本。"""
    set_agent_skill_access(db, agent_key)
    return skills_prompt_block()


__all__ = [
    "MAX_FILE_CHARS",
    "MAX_SKILL_CHARS",
    "SKILL_DESC_BUDGET",
    "SKILL_LISTING_BUDGET",
    "SKILL_TOOL_NAME",
    "SkillTool",
    "list_skills",
    "load_skill",
    "set_skill_access",
    "set_skill_root",
    "skill_listing",
    "skill_tool",
    "skills_prompt_block",
    "skills_prompt_block_for_agent",
    "set_agent_skill_access",
    "visible_skills",
]