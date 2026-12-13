"""内核文件工具:Read / Write / Edit / MultiEdit / LS / Glob / Grep。

对应 norma ``tool/`` 包(``files.go`` / ``multiedit.go`` / ``ls.go`` / ``search.go``)
的同名工具,按 Python 内核的公共契约重写:

- 接口是 :class:`rnet.kernel.types.Tool`,结果用 ``ToolResult``;
- 所有路径参数都相对 ``workdir`` 解析,``..`` 逃出 workdir 一律拒绝;
- 任何失败都转成 ``ToolResult.fail(...)``,**绝不抛异常**。

与 Go 版的故意差异:

1. **路径越界拦截**。norma 的 ``resolvePath`` 只做拼接,不做校验;这里工具跑在宿主
   进程里,越界等于把整个文件系统交给模型,所以必须拦。
2. **参数名对齐 Go**:Read/Write/Edit/MultiEdit 的主参数是 ``file_path``,旧调用方
   的 ``path`` 作为兼容别名保留(``file_path`` 优先);LS/Glob/Grep 与 Go 一致用 ``path``。
3. **Grep 参数补齐**(R3):``case_insensitive`` / ``context_lines`` / ``glob`` /
   ``head_limit`` / ``output_mode``;``multiline`` / ``type`` / ``offset`` 仍未实现。
4. 输出文案用中文;只有两个字符串刻意保持英文契约:

   - 路径越界:``"path escapes working directory"``
   - Glob / Grep 无匹配:``"no matches"``

读写一律 UTF-8、``errors="replace"``;Edit / MultiEdit 直接对原始字节解码后的文本
做替换,因此 **原文件的换行符(CRLF/LF)原样保留**。
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any

from ..types import ToolResult

#: Read 默认(也是单次上限)行数。
READ_DEFAULT_LIMIT = 2000
#: Read 单次输出的字节上限(50KB)。
READ_MAX_BYTES = 50 * 1024
#: Read 单行的字符上限(再长就截断并标注)。
READ_MAX_LINE_CHARS = 2000
#: Read 允许打开的文件大小上限;再大就拒绝,避免把整个文件读进内存。
READ_MAX_INPUT_BYTES = 32 * 1024 * 1024
#: 二进制嗅探范围(前 N 字节里出现 NUL 就判定为二进制)。
BINARY_SNIFF_BYTES = 8000
#: Grep 默认 head_limit(不传时最多返回的匹配行数,与旧版行为一致)。
GREP_MAX_MATCHES = 250
#: Grep head_limit 的上限(超过按上限截断)。
GREP_MAX_HEAD_LIMIT = 1000
#: Grep 上下文行的上限(``context_lines`` 是匹配行前后各 N 行)。
GREP_MAX_CONTEXT_LINES = 100
#: Grep 扫描阶段最多收集的匹配数(只用于判断是否截断,再多没有意义)。
GREP_MAX_SCAN_MATCHES = 2000
#: 路径参数的键名顺序:Go 的 Read/Write/Edit/MultiEdit 用 ``file_path``,``path`` 是别名。
PATH_KEYS: tuple[str, ...] = ("file_path", "path")
#: Glob 单次最多返回的文件数。
GLOB_MAX_RESULTS = 100
#: LS 单次最多返回的条目数。
LS_MAX_ENTRIES = 500
#: 递归搜索/匹配时跳过的目录名。
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

#: 路径越界的统一错误文本(契约字符串,勿改)。
ESCAPE_MESSAGE = "path escapes working directory"
#: 二进制文件的统一错误文本。
BINARY_MESSAGE = "不能读二进制文件"
#: 无匹配结果的统一文本(契约字符串,勿改)。
NO_MATCHES = "no matches"

# ================================================================ 通用辅助

def _workdir_path(workdir: Any) -> tuple[Path | None, str]:
    """把 ``workdir`` 规范成绝对路径;空值退化成进程 cwd。"""
    raw = str(workdir or "").strip()
    try:
        base = Path(raw).resolve() if raw else Path.cwd().resolve()
    except (OSError, RuntimeError, ValueError) as exc:  # pragma: no cover - 环境异常
        return None, f"无效的工作目录: {exc}"
    return base, ""

def _resolve_target(workdir: Any, raw: Any) -> tuple[Path | None, Path | None, str]:
    """把工具参数里的 ``path`` 解析到 workdir 之下。

    返回 ``(workdir, 目标绝对路径, 错误文本)``。绝对路径也允许,但解析后必须仍在
    workdir 内;``..`` 跳出去、符号链接指到外面,都返回 :data:`ESCAPE_MESSAGE`。
    """
    base, err = _workdir_path(workdir)
    if base is None:
        return None, None, err
    if not isinstance(raw, str) or not raw.strip():
        return base, None, "path 不能为空"
    try:
        candidate = Path(raw.strip())
        if not candidate.is_absolute():
            candidate = base / candidate
        target = candidate.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        return base, None, f"无法解析路径 {raw!r}: {exc}"
    if target != base and not target.is_relative_to(base):
        return base, None, ESCAPE_MESSAGE
    return base, target, ""

def _display_path(base: Path, target: Path) -> str:
    """workdir 相对路径(用于输出);不在 workdir 内时回退成绝对路径。"""
    try:
        rel = target.relative_to(base)
    except ValueError:  # pragma: no cover - 调用前已保证在 base 下
        return str(target)
    text = rel.as_posix()
    return "." if text in ("", ".") else text

def _within(base: Path, path: Path) -> bool:
    """``path.resolve()`` 之后是否仍在 workdir 内(用于过滤符号链接)。"""
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    return resolved == base or resolved.is_relative_to(base)

def _is_binary(data: bytes) -> bool:
    """前 :data:`BINARY_SNIFF_BYTES` 字节里有 NUL 就当作二进制。"""
    return b"\x00" in data[:BINARY_SNIFF_BYTES]

def _read_text_file(base: Path, target: Path) -> tuple[str | None, str]:
    """读文本文件;失败返回 ``(None, 错误文本)``,二进制返回 :data:`BINARY_MESSAGE`。"""
    shown = _display_path(base, target)
    try:
        if not target.exists():
            return None, f"文件不存在: {shown}"
        if target.is_dir():
            return None, f"{shown} 是目录,不是文件;用 LS 或 Glob 查看目录内容"
        size = target.stat().st_size
        if size > READ_MAX_INPUT_BYTES:
            return None, f"文件过大({size} 字节),超过 {READ_MAX_INPUT_BYTES} 字节上限"
        data = target.read_bytes()
    except (OSError, RuntimeError, ValueError) as exc:
        return None, f"读取 {shown} 失败: {exc}"
    if _is_binary(data):
        return None, BINARY_MESSAGE
    return data.decode("utf-8", errors="replace"), ""

def _write_text_file(base: Path, target: Path, text: str) -> str:
    """写文本文件(自动建父目录);失败返回错误文本。"""
    shown = _display_path(base, target)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8", errors="replace"))
    except (OSError, RuntimeError, ValueError) as exc:
        return f"写入 {shown} 失败: {exc}"
    return ""

def _string_field(
    payload: dict[str, Any], key: str, *, required: bool = True, allow_empty: bool = False
) -> tuple[str | None, str]:
    """取字符串参数;``allow_empty=True`` 时允许空串(如 Write 的 content)。"""
    value = payload.get(key)
    if value is None:
        if required:
            return None, f"缺少必填参数 {key}"
        return "", ""
    if not isinstance(value, str):
        return None, f"参数 {key} 必须是字符串"
    if not allow_empty and not value:
        return None, f"参数 {key} 不能为空"
    return value, ""

def _path_of(payload: dict[str, Any]) -> str:
    """取路径参数。Go schema 用 ``file_path``,旧调用方用 ``path``(前者优先)。"""
    for key in PATH_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""

def _path_error(payload: dict[str, Any]) -> str:
    """路径参数缺失或类型不对时的错误文本。"""
    for key in PATH_KEYS:
        if key in payload:
            return "参数 file_path/path 必须是字符串"
    return "缺少必填参数 file_path(兼容别名 path)"

def _path_schema(required: bool = True) -> dict[str, Any]:
    """构造含两个键的 schema —— 主键是 Go 的 ``file_path``,``path`` 是兼容别名。"""
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "file_path": {"type": "string", "description": "文件路径(相对 workdir)"},
            "path": {"type": "string", "description": "``file_path`` 的别名(兼容旧调用方)"},
        },
    }
    if required:
        schema["required"] = ["file_path"]
    return schema

def _schema_with_path(
    extra: dict[str, Any],
    *,
    required_extra: tuple[str, ...] = (),
) -> dict[str, Any]:
    """路径工具的统一 schema:``file_path`` 主键 + ``path`` 别名 + 各工具专属字段。

    ``required`` 只写 ``file_path``(Go 的名字),模型会优先用它;旧调用方传 ``path``
    仍然能执行(``_path_of`` 两个键都认)。
    """
    schema = _path_schema()
    schema["properties"].update(extra)
    if required_extra:
        schema["required"] = list(schema.get("required", [])) + list(required_extra)
    return schema
def _int_field(payload: dict[str, Any], key: str) -> tuple[int | None, str]:
    """取整数参数;缺省为 0,类型不对返回错误文本(不接受 bool)。"""
    value = payload.get(key)
    if value is None:
        return 0, ""
    if isinstance(value, bool):
        return None, f"参数 {key} 必须是整数"
    if isinstance(value, int):
        return int(value), ""
    if isinstance(value, float) and value.is_integer():
        return int(value), ""
    return None, f"参数 {key} 必须是整数"

def _bool_field(payload: dict[str, Any], key: str) -> tuple[bool | None, str]:
    """取布尔参数;缺省 False。"""
    value = payload.get(key)
    if value is None:
        return False, ""
    if not isinstance(value, bool):
        return None, f"参数 {key} 必须是布尔值"
    return value, ""

def _as_payload(payload: Any) -> tuple[dict[str, Any] | None, str]:
    """工具入参必须是 JSON 对象。"""
    if payload is None:
        return {}, ""
    if not isinstance(payload, dict):
        return None, "参数必须是 JSON 对象"
    return payload, ""

def _crlf_hint(content: str) -> str:
    """old_string 没匹配上时,若文件是 CRLF 就补一句提示。"""
    return "(该文件使用 CRLF 换行,old_string 里需要包含 \\r\\n)" if "\r\n" in content else ""

def _apply_replacement(
    content: str, old: str, new: str, replace_all: bool, *, label: str = ""
) -> tuple[str, int, str]:
    """在内存里做一次精确替换,返回 ``(新内容, 替换次数, 错误文本)``。"""
    prefix = f"{label}: " if label else ""
    if old == new:
        return content, 0, prefix + "old_string 与 new_string 相同,没有可替换的内容"
    if old == "":
        return content, 0, prefix + "old_string 不能为空"
    count = content.count(old)
    if count == 0:
        hint = _crlf_hint(content)
        return content, 0, prefix + "old_string 未找到" + hint
    if count > 1 and not replace_all:
        return (
            content,
            0,
            prefix
            + f"old_string 出现 {count} 次,不唯一;请提供更多上下文或设置 replace_all=true",
        )
    if replace_all:
        return content.replace(old, new), count, ""
    return content.replace(old, new, 1), 1, ""

def _walk_files(root: Path) -> list[Path]:
    """列出 root 下的普通文件(跳过 :data:`SKIP_DIRS`),顺序确定。"""
    if root.is_file():
        return [root]
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _exc: None):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            out.append(Path(dirpath) / name)
    return out

def _include_match(include: str, rel: str, name: str) -> bool:
    """文件 glob 过滤(``glob`` / 旧别名 ``include``):带分隔符按相对路径,否则按文件名。"""
    pattern = include.strip()
    if not pattern:
        return True
    if "/" in pattern or "\\" in pattern:
        return fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(name, pattern)
    return fnmatch.fnmatch(name, pattern)

def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except (OSError, RuntimeError, ValueError):
        return 0.0

# ================================================================ Read

class ReadTool:
    """读文件,输出 ``     1→内容`` 形式的带行号文本。"""

    name = "Read"
    description = (
        """Reads a file from the local filesystem and returns its contents with line numbers. Use offset/limit for large files. Always read a file before editing it."""
    )
    input_schema = _schema_with_path(
        {
            "offset": {"type": "integer", "description": "1-based line to start from."},
            "limit": {
                "type": "integer",
                "description": "Max lines to read (default 2000, max 2000).",
            },
        }
    )

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            return self._call(payload, workdir)
        except Exception as exc:  # noqa: BLE001 - 契约要求绝不抛异常
            return ToolResult.fail(f"Read 执行失败: {exc}")

    def _call(self, payload: dict[str, Any], workdir: str) -> ToolResult:
        data, err = _as_payload(payload)
        if data is None:
            return ToolResult.fail(err)
        raw_path = _path_of(data)
        if not raw_path:
            return ToolResult.fail(_path_error(data))
        offset, err = _int_field(data, "offset")
        if offset is None:
            return ToolResult.fail(err)
        limit, err = _int_field(data, "limit")
        if limit is None:
            return ToolResult.fail(err)

        base, target, err = _resolve_target(workdir, raw_path)
        if base is None or target is None:
            return ToolResult.fail(err)
        text, err = _read_text_file(base, target)
        if text is None:
            return ToolResult.fail(err)

        lines = text.splitlines()
        total = len(lines)
        start = offset - 1 if offset > 0 else 0
        if start > total:
            start = total
        if limit <= 0:
            limit = READ_DEFAULT_LIMIT
        limit = min(limit, READ_DEFAULT_LIMIT)
        end = min(start + limit, total)

        rendered: list[str] = []
        used = 0
        next_offset = start
        for index in range(start, end):
            line = lines[index]
            if len(line) > READ_MAX_LINE_CHARS:
                line = line[:READ_MAX_LINE_CHARS] + "… [行被截断]"
            row = f"{index + 1:>6}→{line}"
            size = len(row.encode("utf-8")) + (1 if rendered else 0)
            if rendered and used + size > READ_MAX_BYTES:
                break
            rendered.append(row)
            used += size
            next_offset = index + 1

        if not rendered:
            if total == 0:
                return ToolResult.ok("(文件为空)")
            return ToolResult.ok("(请求范围内没有行)")

        out = "\n".join(rendered)
        if next_offset < end:
            out += (
                f"\n... [输出超过 {READ_MAX_BYTES // 1024}KB,已截断;"
                f"继续读取用 Read offset={next_offset + 1}]"
            )
        return ToolResult.ok(out)

# ================================================================ Write

class WriteTool:
    """整文件写入(覆盖已有文件;权限由上层负责,不在工具里确认)。"""

    name = "Write"
    description = (
        """Writes a file to the local filesystem, creating parent directories and overwriting any existing file. Prefer Edit for modifying existing files."""
    )
    input_schema = _schema_with_path(
        {"content": {"type": "string", "description": "Full file contents."}},
        required_extra=("content",),
    )

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            return self._call(payload, workdir)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"Write 执行失败: {exc}")

    def _call(self, payload: dict[str, Any], workdir: str) -> ToolResult:
        data, err = _as_payload(payload)
        if data is None:
            return ToolResult.fail(err)
        raw_path = _path_of(data)
        if not raw_path:
            return ToolResult.fail(_path_error(data))
        content, err = _string_field(data, "content", allow_empty=True)
        if content is None:
            return ToolResult.fail(err)

        base, target, err = _resolve_target(workdir, raw_path)
        if base is None or target is None:
            return ToolResult.fail(err)
        shown = _display_path(base, target)
        try:
            if target.is_dir():
                return ToolResult.fail(f"{shown} 是已存在的目录,不是文件")
            existed = target.exists()
        except (OSError, RuntimeError, ValueError) as exc:  # pragma: no cover - 环境异常
            return ToolResult.fail(f"检查 {shown} 失败: {exc}")
        err = _write_text_file(base, target, content)
        if err:
            return ToolResult.fail(err)
        written = len(content.encode("utf-8", errors="replace"))
        verb = "已覆盖" if existed else "已创建"
        return ToolResult.ok(f"{verb} {shown}({written} 字节)")

# ================================================================ Edit

class EditTool:
    """精确字符串替换(默认要求 old_string 恰好出现一次)。"""

    name = "Edit"
    description = (
        """Performs an exact string replacement in a file. old_string must match exactly once unless replace_all is set. Read the file first so old_string matches precisely."""
    )
    input_schema = _schema_with_path(
        {
            "old_string": {"type": "string", "description": "Exact text to replace."},
            "new_string": {"type": "string", "description": "Replacement text."},
            "replace_all": {
                "type": "boolean",
                "description": "Replace every occurrence instead of requiring uniqueness.",
            },
        },
        required_extra=("old_string", "new_string"),
    )

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            return self._call(payload, workdir)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"Edit 执行失败: {exc}")

    def _call(self, payload: dict[str, Any], workdir: str) -> ToolResult:
        data, err = _as_payload(payload)
        if data is None:
            return ToolResult.fail(err)
        raw_path = _path_of(data)
        if not raw_path:
            return ToolResult.fail(_path_error(data))
        old, err = _string_field(data, "old_string", allow_empty=True)
        if old is None:
            return ToolResult.fail(err)
        new, err = _string_field(data, "new_string", allow_empty=True)
        if new is None:
            return ToolResult.fail(err)
        replace_all, err = _bool_field(data, "replace_all")
        if replace_all is None:
            return ToolResult.fail(err)

        base, target, err = _resolve_target(workdir, raw_path)
        if base is None or target is None:
            return ToolResult.fail(err)
        content, err = _read_text_file(base, target)
        if content is None:
            return ToolResult.fail(err)

        updated, count, err = _apply_replacement(content, old, new, replace_all)
        if err:
            return ToolResult.fail(err)
        err = _write_text_file(base, target, updated)
        if err:
            return ToolResult.fail(err)
        return ToolResult.ok(f"已编辑 {_display_path(base, target)}({count} 处替换)")

# ================================================================ MultiEdit

class MultiEditTool:
    """同一文件的多次替换:全部在内存里做,任一失败则不写盘。"""

    name = "MultiEdit"
    description = (
        """Applies several exact string replacements to a single file in one atomic operation. Edits are applied in order; if any old_string fails to match (or isn't unique without replace_all), the whole operation aborts and the file is left unchanged."""
    )
    input_schema = _schema_with_path(
        {
            "edits": {
                "type": "array",
                "description": "Edits applied in order.",
                "items": {
                    "type": "object",
                    "properties": {
                        "old_string": {"type": "string", "description": "Exact text to replace."},
                        "new_string": {"type": "string", "description": "Replacement text."},
                        "replace_all": {
                            "type": "boolean",
                            "description": "Replace every occurrence instead of requiring uniqueness.",
                        },
                    },
                    "required": ["old_string", "new_string"],
                },
            },
        },
        required_extra=("edits",),
    )

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            return self._call(payload, workdir)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"MultiEdit 执行失败: {exc}")

    def _call(self, payload: dict[str, Any], workdir: str) -> ToolResult:
        data, err = _as_payload(payload)
        if data is None:
            return ToolResult.fail(err)
        raw_path = _path_of(data)
        if not raw_path:
            return ToolResult.fail(_path_error(data))
        edits = data.get("edits")
        if not isinstance(edits, list):
            return ToolResult.fail("参数 edits 必须是数组")
        if not edits:
            return ToolResult.fail("没有提供任何编辑")

        base, target, err = _resolve_target(workdir, raw_path)
        if base is None or target is None:
            return ToolResult.fail(err)
        content, err = _read_text_file(base, target)
        if content is None:
            return ToolResult.fail(err)

        original = content
        total = 0
        for index, raw_edit in enumerate(edits, start=1):
            if not isinstance(raw_edit, dict):
                return ToolResult.fail(f"第 {index} 个编辑必须是对象")
            old, err = _string_field(raw_edit, "old_string", allow_empty=True)
            if old is None:
                return ToolResult.fail(f"第 {index} 个编辑: {err}")
            new, err = _string_field(raw_edit, "new_string", allow_empty=True)
            if new is None:
                return ToolResult.fail(f"第 {index} 个编辑: {err}")
            replace_all, err = _bool_field(raw_edit, "replace_all")
            if replace_all is None:
                return ToolResult.fail(f"第 {index} 个编辑: {err}")
            content, count, err = _apply_replacement(
                content, old, new, replace_all, label=f"第 {index} 个编辑"
            )
            if err:
                # 还没写盘,文件仍然是调用前的样子。
                return ToolResult.fail(f"{err};未写入任何改动(原文件 {len(original)} 字符保持)")
            total += count

        err = _write_text_file(base, target, content)
        if err:
            return ToolResult.fail(err)
        return ToolResult.ok(
            f"已应用 {len(edits)} 个编辑到 {_display_path(base, target)}(共 {total} 处替换)"
        )

# ================================================================ LS

class LSTool:
    """列目录(非递归):目录在前并带 ``/`` 后缀。"""

    name = "LS"
    description = (
        """Lists the files and subdirectories of a directory (non-recursive). Use Glob to match by pattern across depth, or Grep to search contents."""
    )
    input_schema = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Directory to list (defaults to the working directory).",
            }
        },
        "required": [],
    }

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            return self._call(payload, workdir)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"LS 执行失败: {exc}")

    def _call(self, payload: dict[str, Any], workdir: str) -> ToolResult:
        data, err = _as_payload(payload)
        if data is None:
            return ToolResult.fail(err)
        raw_path = data.get("path")
        if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
            base, err = _workdir_path(workdir)
            if base is None:
                return ToolResult.fail(err)
            target = base
        else:
            base, target, err = _resolve_target(workdir, raw_path)
            if base is None or target is None:
                return ToolResult.fail(err)

        shown = _display_path(base, target)
        try:
            if not target.exists():
                return ToolResult.fail(f"目录不存在: {shown}")
            if not target.is_dir():
                return ToolResult.fail(f"{shown} 不是目录")
            entries: list[tuple[bool, str, int]] = []
            with os.scandir(target) as iterator:
                for entry in iterator:
                    try:
                        is_dir = entry.is_dir()
                        size = 0 if is_dir else entry.stat().st_size
                    except OSError:  # pragma: no cover - 竞态删除
                        is_dir, size = False, 0
                    entries.append((is_dir, entry.name, size))
        except (OSError, RuntimeError, ValueError) as exc:
            return ToolResult.fail(f"列目录 {shown} 失败: {exc}")

        if not entries:
            return ToolResult.ok("(空目录)")
        entries.sort(key=lambda item: (not item[0], item[1].lower(), item[1]))

        truncated = len(entries) > LS_MAX_ENTRIES
        if truncated:
            entries = entries[:LS_MAX_ENTRIES]
        lines = [
            f"{name}/" if is_dir else f"{name}\t{size} bytes"
            for is_dir, name, size in entries
        ]
        if truncated:
            lines.append(f"... [目录条目超过 {LS_MAX_ENTRIES} 个,已截断]")
        return ToolResult.ok("\n".join(lines))

# ================================================================ Glob

class GlobTool:
    """按 glob 找文件,按 mtime 倒序返回,最多 :data:`GLOB_MAX_RESULTS` 条。"""

    name = "Glob"
    description = (
        """Finds files whose path matches a glob pattern (supports ** for any depth, e.g. "**/*.go"). Returns paths sorted by modification time, newest first."""
    )
    input_schema = {
        "type": "object",
        "properties": {
            "pattern": {"type": "string", "description": "Glob pattern, e.g. src/**/*.py"},
            "path": {
                "type": "string",
                "description": "Directory to search (defaults to the working directory).",
            },
        },
        "required": ["pattern"],
    }

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            return self._call(payload, workdir)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"Glob 执行失败: {exc}")

    def _call(self, payload: dict[str, Any], workdir: str) -> ToolResult:
        data, err = _as_payload(payload)
        if data is None:
            return ToolResult.fail(err)
        pattern, err = _string_field(data, "pattern")
        if pattern is None:
            return ToolResult.fail(err)
        raw_path = data.get("path")
        if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
            base, err = _workdir_path(workdir)
            if base is None:
                return ToolResult.fail(err)
            root = base
        else:
            base, root, err = _resolve_target(workdir, raw_path)
            if base is None or root is None:
                return ToolResult.fail(err)

        try:
            if not root.exists():
                return ToolResult.fail(f"目录不存在: {_display_path(base, root)}")
            if not root.is_dir():
                return ToolResult.fail(f"{_display_path(base, root)} 不是目录")
        except (OSError, RuntimeError, ValueError) as exc:  # pragma: no cover
            return ToolResult.fail(f"检查路径失败: {exc}")
        # Windows 上 "/etc/*" 这种「根相对」路径的 is_absolute() 是 False,所以要连
        # 前导分隔符和盘符一起判;绝对/带盘符的 pattern 直接拒绝。
        pattern_path = Path(pattern)
        if pattern_path.is_absolute() or pattern_path.drive or pattern.startswith(("/", "\\")):
            return ToolResult.fail("pattern 必须是相对路径")

        try:
            candidates = list(root.glob(pattern))
        except (OSError, ValueError, RuntimeError, NotImplementedError) as exc:
            return ToolResult.fail(f"无效的 glob: {exc}")

        seen: set[str] = set()
        matches: list[Path] = []
        for candidate in candidates:
            try:
                if not candidate.is_file():
                    continue
                resolved = candidate.resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            # 符号链接可能指到 workdir 外 —— 静默剔除。
            if resolved != base and not resolved.is_relative_to(base):
                continue
            if any(part in SKIP_DIRS for part in resolved.relative_to(base).parts[:-1]):
                continue
            key = str(resolved)
            if key in seen:
                continue
            seen.add(key)
            matches.append(resolved)

        if not matches:
            return ToolResult.ok(NO_MATCHES)
        matches.sort(key=lambda item: (-_mtime(item), _display_path(base, item)))
        truncated = len(matches) > GLOB_MAX_RESULTS
        if truncated:
            matches = matches[:GLOB_MAX_RESULTS]
        lines = [_display_path(base, item) for item in matches]
        if truncated:
            lines.append(f"... [匹配超过 {GLOB_MAX_RESULTS} 个文件,已截断]")
        return ToolResult.ok("\n".join(lines))

# ================================================================ Grep

class GrepTool:
    """用 Python ``re`` 搜内容;参数向 Go 的 Grep 看齐(见 ``input_schema``)。"""

    name = "Grep"
    description = (
        """Searches file contents with a Python regular expression. Default output is 'path:line:text' for matching lines (context lines use 'path-line-text'); supports case_insensitive, context_lines, glob/include, head_limit and output_mode ('content' or 'files_with_matches'). 'path' may be a file or a directory."""
    )
    input_schema = {
        "type": "object",
        "properties": {
            "pattern": {"type": "string", "description": "Python regular expression."},
            "path": {
                "type": "string",
                "description": "File or directory to search (defaults to the working directory).",
            },
            "glob": {
                "type": "string",
                "description": "Only search files matching this glob (Go's `glob`), e.g. *.py or **/*.py.",
            },
            "include": {
                "type": "string",
                "description": "`glob` 的兼容别名(旧调用方使用)。两个都给时以 glob 为准。",
            },
            "case_insensitive": {
                "type": "boolean",
                "description": "Case-insensitive match (Go's -i).",
            },
            "context_lines": {
                "type": "integer",
                "description": "Lines of context before and after each match (Go's -C).",
            },
            "head_limit": {
                "type": "integer",
                "description": "Max output lines (default 250, max 1000; <=0 means max).",
            },
            "output_mode": {
                "type": "string",
                "enum": ["content", "files_with_matches"],
                "description": "content = path:line:text (default); files_with_matches = 只列文件名。",
            },
        },
        "required": ["pattern"],
    }

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            return self._call(payload, workdir)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"Grep 执行失败: {exc}")

    def _call(self, payload: dict[str, Any], workdir: str) -> ToolResult:
        data, err = _as_payload(payload)
        if data is None:
            return ToolResult.fail(err)
        pattern, err = _string_field(data, "pattern")
        if pattern is None:
            return ToolResult.fail(err)

        # file_glob:Go 叫 glob,旧调用方叫 include;两个都给时 glob 优先。
        raw_glob = data.get("glob")
        if raw_glob is None:
            raw_glob = data.get("include")
        if raw_glob is not None and not isinstance(raw_glob, str):
            return ToolResult.fail("参数 glob/include 必须是字符串")
        file_glob = str(raw_glob or "").strip()

        case_insensitive, err = _bool_field(data, "case_insensitive")
        if case_insensitive is None:
            return ToolResult.fail(err)
        raw_context, err = _int_field(data, "context_lines")
        if raw_context is None:
            return ToolResult.fail(err)
        context_lines = max(0, min(raw_context, GREP_MAX_CONTEXT_LINES))
        raw_head, err = _int_field(data, "head_limit")
        if raw_head is None:
            return ToolResult.fail(err)
        if "head_limit" in data:
            # Go 的语义:0 表示不限制;这里按 task 契约封顶 1000。
            head_limit = GREP_MAX_HEAD_LIMIT if raw_head <= 0 else min(raw_head, GREP_MAX_HEAD_LIMIT)
        else:
            head_limit = GREP_MAX_MATCHES
        output_mode = str(data.get("output_mode") or "content").strip() or "content"
        if output_mode not in ("content", "files_with_matches"):
            return ToolResult.fail("参数 output_mode 只支持 content / files_with_matches")

        raw_path = data.get("path")
        if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
            base, err = _workdir_path(workdir)
            if base is None:
                return ToolResult.fail(err)
            root = base
        else:
            base, root, err = _resolve_target(workdir, raw_path)
            if base is None or root is None:
                return ToolResult.fail(err)

        try:
            regex = re.compile(pattern, re.IGNORECASE if case_insensitive else 0)
        except re.error as exc:
            return ToolResult.fail(f"无效的正则: {exc}")
        try:
            if not root.exists():
                return ToolResult.fail(f"路径不存在: {_display_path(base, root)}")
        except (OSError, RuntimeError, ValueError) as exc:  # pragma: no cover
            return ToolResult.fail(f"检查路径失败: {exc}")

        root_is_file = root.is_file()
        files = [root] if root_is_file else _walk_files(root)
        # 每个命中文件:相对路径 / 全部行 / {行号: 是否命中};context_lines 只影响渲染。
        groups: list[tuple[str, list[str], dict[int, bool]]] = []
        total_matches = 0
        scan_truncated = False
        for file_path in files:
            rel = _display_path(base, file_path)
            if not root_is_file and file_glob and not _include_match(file_glob, rel, file_path.name):
                continue
            if not _within(base, file_path):
                continue
            text, _err = _read_text_file(base, file_path)
            if text is None:
                continue  # 二进制 / 读不了的文件静默跳过
            lines = text.splitlines()
            hits: dict[int, bool] = {}
            file_matched = False
            for index, line in enumerate(lines, start=1):
                if not regex.search(line):
                    continue
                file_matched = True
                hits[index] = True
                total_matches += 1
                if context_lines:
                    first = max(1, index - context_lines)
                    last = min(len(lines), index + context_lines)
                    for row in range(first, last + 1):
                        hits.setdefault(row, False)
                if total_matches >= GREP_MAX_SCAN_MATCHES:
                    scan_truncated = True
                    break
            if file_matched:
                groups.append((rel, lines, hits))
            if scan_truncated:
                break

        if not groups:
            return ToolResult.ok(NO_MATCHES)

        rendered: list[str] = []
        for rel, lines, hits in groups:
            if output_mode == "files_with_matches":
                rendered.append(rel)
                continue
            for row in sorted(hits):
                body = lines[row - 1] if 0 < row <= len(lines) else ""
                sep = ":" if hits[row] else "-"
                rendered.append(f"{rel}{sep}{row}{sep}{body}")

        truncated = scan_truncated or len(rendered) > head_limit
        rendered = rendered[:head_limit]
        if truncated:
            rendered.append(f"... [输出超过 head_limit={head_limit} 条,已截断(truncated)]")
        return ToolResult.ok("\n".join(rendered))

# ================================================================ 注册表

#: 本模块提供的工具名(顺序与内核工具白名单一致,不含 Bash)。
FS_TOOL_NAMES: tuple[str, ...] = ("Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep")

def builtin_fs_tools() -> dict[str, Any]:
    """返回 ``{工具名: 工具实例}``,供内核按白名单装配。"""
    return {
        "Read": ReadTool(),
        "Write": WriteTool(),
        "Edit": EditTool(),
        "MultiEdit": MultiEditTool(),
        "LS": LSTool(),
        "Glob": GlobTool(),
        "Grep": GrepTool(),
    }

__all__ = [
    "BINARY_MESSAGE",
    "ESCAPE_MESSAGE",
    "EditTool",
    "FS_TOOL_NAMES",
    "GLOB_MAX_RESULTS",
    "GREP_MAX_CONTEXT_LINES",
    "GREP_MAX_HEAD_LIMIT",
    "GREP_MAX_MATCHES",
    "GlobTool",
    "GrepTool",
    "LS_MAX_ENTRIES",
    "LSTool",
    "MultiEditTool",
    "NO_MATCHES",
    "PATH_KEYS",
    "READ_DEFAULT_LIMIT",
    "READ_MAX_BYTES",
    "ReadTool",
    "SKIP_DIRS",
    "WriteTool",
    "builtin_fs_tools",
]