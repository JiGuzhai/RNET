"""记忆库文件存储：``data/memory/library/`` 下的 ``catalog.json`` + ``items/<id>.json``。

- 条目 id 形如 ``m-0001``，单调递增；
- 所有写盘都是**原子写**（同目录临时文件 + ``os.replace``）；
- 条目正文在 ``items/<id>.json``，``catalog.json`` 只是轻量索引（渲染目录用）；
- 给了 ``db`` 时顺带镜像到 ``memory_items`` 表（镜像失败不影响文件真相源）；
- 写入前一律过 :mod:`rnet.memory.guard`。
"""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from rnet.db.memory import LIBRARY_ITEM_LIMIT, MemoryCapacityError
from . import guard
from . import catalog as catalog_render

CATALOG_NAME = "catalog.json"
ITEMS_DIR_NAME = "items"
CATALOG_VERSION = 1

_ITEM_ID_RE = re.compile(r"^m-(\d+)$")


def default_library_root() -> Path:
    """默认库目录：项目根 ``data/memory/library``。"""
    return Path(__file__).resolve().parents[2] / "data" / "memory" / "library"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _atomic_write_text(path: Path, text: str) -> None:
    """同目录临时文件 + ``os.replace``，避免读到半截文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(
        ".%s.%d.%d.tmp" % (path.name, os.getpid(), threading.get_ident())
    )
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _atomic_write_json(path: Path, payload: Any) -> None:
    _atomic_write_text(
        path, json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    )


def _normalize_tags(tags: Any) -> list[str]:
    if tags is None:
        return []
    if isinstance(tags, str):
        raw: Iterable[Any] = [part.strip() for part in tags.split(",")]
    elif isinstance(tags, (list, tuple, set)):
        raw = list(tags)
    else:
        raw = [tags]
    out: list[str] = []
    for tag in raw:
        value = str(tag or "").strip()
        if value and value not in out:
            out.append(value)
    return out


def _normalize_refs(refs: Any) -> Any:
    if refs is None:
        return []
    if isinstance(refs, (list, tuple)):
        return [item for item in refs if item not in (None, "")]
    return refs


def _catalog_entry(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(item["id"]),
        "title": str(item.get("title") or ""),
        "kind": str(item.get("kind") or ""),
        "tags": list(item.get("tags") or []),
        "chars": len(str(item.get("text") or "")),
        "refs": item.get("refs") or [],
        "hits": int(item.get("hits") or 0),
        "adopted": int(item.get("adopted") or 0),
        "archived": bool(item.get("archived", False)),
        "created_at": str(item.get("created_at") or _utc_now()),
    }


class MemoryLibrary:
    """一个记忆库目录。线程内安全；跨进程写并发不在本层保证。"""

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        db: Any = None,
        limit: int = LIBRARY_ITEM_LIMIT,
    ) -> None:
        self.root = Path(root) if root is not None else default_library_root()
        self.catalog_path = self.root / CATALOG_NAME
        self.items_dir = self.root / ITEMS_DIR_NAME
        self.db = db
        self.limit = int(limit)
        self._lock = threading.RLock()
        self.last_db_error: Exception | None = None

    # ------------------------------------------------------------ 基础读写
    def _ensure_dirs(self) -> None:
        self.items_dir.mkdir(parents=True, exist_ok=True)

    def _item_path(self, item_id: str) -> Path:
        return self.items_dir / ("%s.json" % item_id)

    def _load_catalog(self) -> dict[str, Any]:
        if not self.catalog_path.exists():
            return self._rebuild_catalog()
        try:
            data = json.loads(self.catalog_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self._rebuild_catalog()
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            return self._rebuild_catalog()
        data.setdefault("version", CATALOG_VERSION)
        return data

    def _save_catalog(self, data: dict[str, Any]) -> None:
        data["version"] = CATALOG_VERSION
        data["updated_at"] = _utc_now()
        _atomic_write_json(self.catalog_path, data)

    def _rebuild_catalog(self) -> dict[str, Any]:
        """catalog 缺失/损坏时从 items/*.json 重建。"""
        items: list[dict[str, Any]] = []
        if self.items_dir.is_dir():
            for path in sorted(self.items_dir.glob("*.json")):
                try:
                    item = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(item, dict) and str(item.get("id") or "").strip():
                    items.append(_catalog_entry(item))
        items.sort(key=lambda entry: str(entry.get("id") or ""))
        data = {"version": CATALOG_VERSION, "items": items}
        try:
            self._save_catalog(data)
        except OSError:
            pass
        return data

    def _next_id(self, data: dict[str, Any]) -> str:
        used = 0
        for entry in data.get("items") or []:
            match = _ITEM_ID_RE.match(str(entry.get("id") or ""))
            if match:
                used = max(used, int(match.group(1)))
        if self.items_dir.is_dir():
            for path in self.items_dir.glob("m-*.json"):
                match = _ITEM_ID_RE.match(path.stem)
                if match:
                    used = max(used, int(match.group(1)))
        return "m-%04d" % (used + 1)

    def _sync_db_upsert(self, item: dict[str, Any]) -> None:
        if self.db is None:
            return
        try:
            self.db.memory_item_upsert(item)
            self.last_db_error = None
        except Exception as exc:  # noqa: BLE001 - 文件才是真相源
            self.last_db_error = exc

    # ------------------------------------------------------------ CRUD
    def create(
        self,
        *,
        title: str,
        text: str,
        kind: str = "",
        tags: Any = None,
        refs: Any = None,
    ) -> dict[str, Any]:
        """新建条目。守卫不过 / 超 2000 条都会抛异常。"""
        title = str(title or "").strip()
        text = str(text or "").strip()
        if not title:
            raise ValueError("title 不能为空")
        if not text:
            raise ValueError("text 不能为空")
        refs = _normalize_refs(refs)
        guard.assert_allowed(title=title, text=text, refs=refs)
        tag_list = _normalize_tags(tags)

        with self._lock:
            self._ensure_dirs()
            data = self._load_catalog()
            current = len(data.get("items") or [])
            if current >= self.limit:
                raise MemoryCapacityError("记忆库条目", self.limit, current)
            item_id = self._next_id(data)
            now = _utc_now()
            item = {
                "id": item_id,
                "title": title,
                "kind": str(kind or ""),
                "text": text,
                "tags": tag_list,
                "refs": refs,
                "hits": 0,
                "adopted": 0,
                "archived": False,
                "created_at": now,
                "updated_at": now,
            }
            # 先写正文，再更新索引：任何一步失败都不会让 catalog 指向不存在的文件。
            _atomic_write_json(self._item_path(item_id), item)
            data["items"].append(_catalog_entry(item))
            self._save_catalog(data)
            self._sync_db_upsert(item)
            return dict(item)

    def get(self, item_id: str) -> dict[str, Any]:
        """读完整条目（正文来自 items/<id>.json）。"""
        item_id = str(item_id or "").strip()
        if not _ITEM_ID_RE.match(item_id):
            raise ValueError("item id 必须形如 m-0001")
        path = self._item_path(item_id)
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise KeyError("记忆库条目不存在: " + item_id) from None
        except (OSError, ValueError) as exc:
            raise KeyError("记忆库条目损坏: %s (%s)" % (item_id, exc)) from None
        if not isinstance(item, dict):
            raise KeyError("记忆库条目损坏: " + item_id)
        return item

    def list(self, *, include_archived: bool = True) -> list[dict[str, Any]]:
        """目录索引（不含正文）。"""
        with self._lock:
            data = self._load_catalog()
        items = [dict(entry) for entry in data.get("items") or []]
        if not include_archived:
            items = [entry for entry in items if not entry.get("archived")]
        items.sort(key=lambda entry: str(entry.get("id") or ""))
        return items

    def delete(self, item_id: str) -> bool:
        """删除条目文件与索引；不存在返回 False。"""
        item_id = str(item_id or "").strip()
        if not _ITEM_ID_RE.match(item_id):
            raise ValueError("item id 必须形如 m-0001")
        with self._lock:
            data = self._load_catalog()
            before = len(data.get("items") or [])
            data["items"] = [
                entry for entry in data.get("items") or [] if str(entry.get("id")) != item_id
            ]
            existed = len(data["items"]) != before
            path = self._item_path(item_id)
            if path.exists():
                existed = True
                try:
                    path.unlink()
                except OSError:
                    pass
            self._save_catalog(data)
            if self.db is not None and existed:
                try:
                    self.db.memory_item_delete(item_id)
                except Exception as exc:  # noqa: BLE001
                    self.last_db_error = exc
            return existed

    def archive(self, item_id: str, archived: bool = True) -> dict[str, Any]:
        """归档/取消归档；条目仍在库中（正文保留）。"""
        with self._lock:
            item = self.get(item_id)
            item["archived"] = bool(archived)
            item["updated_at"] = _utc_now()
            _atomic_write_json(self._item_path(str(item["id"])), item)
            data = self._load_catalog()
            for entry in data.get("items") or []:
                if str(entry.get("id")) == str(item["id"]):
                    entry["archived"] = bool(archived)
                    break
            self._save_catalog(data)
            if self.db is not None:
                try:
                    self.db.memory_item_archive(str(item["id"]), bool(archived))
                except Exception as exc:  # noqa: BLE001
                    self.last_db_error = exc
            return item

    def mark(
        self, item_id: str, *, hits_delta: int = 0, adopted_delta: int = 0
    ) -> dict[str, Any]:
        """累计命中/采纳次数（Task C 注入后回写用）。"""
        with self._lock:
            item = self.get(item_id)
            item["hits"] = int(item.get("hits") or 0) + int(hits_delta)
            item["adopted"] = int(item.get("adopted") or 0) + int(adopted_delta)
            item["updated_at"] = _utc_now()
            _atomic_write_json(self._item_path(str(item["id"])), item)
            data = self._load_catalog()
            for entry in data.get("items") or []:
                if str(entry.get("id")) == str(item["id"]):
                    entry["hits"] = item["hits"]
                    entry["adopted"] = item["adopted"]
                    break
            self._save_catalog(data)
            if self.db is not None:
                try:
                    self.db.memory_item_mark(
                        str(item["id"]),
                        hits_delta=int(hits_delta),
                        adopted_delta=int(adopted_delta),
                    )
                except Exception as exc:  # noqa: BLE001
                    self.last_db_error = exc
            return item

    # ------------------------------------------------------------ 目录渲染
    def catalog_text(
        self,
        *,
        page: int = 1,
        page_size: int = catalog_render.DEFAULT_PAGE_SIZE,
        max_tokens: int = catalog_render.DEFAULT_MAX_TOKENS,
        include_archived: bool = True,
    ) -> str:
        return catalog_render.render_catalog(
            self.list(include_archived=include_archived),
            page=page,
            page_size=page_size,
            max_tokens=max_tokens,
        )

    def sync_to_db(self) -> int:
        """把全部索引条目重新镜像到 ``memory_items``；返回成功条数。"""
        if self.db is None:
            return 0
        count = 0
        for entry in self.list():
            try:
                self.db.memory_item_upsert(entry)
                count += 1
            except Exception as exc:  # noqa: BLE001
                self.last_db_error = exc
        return count


# ---------------------------------------------------------------- 模块级便捷入口
def memory_create(
    *,
    title: str,
    text: str,
    kind: str = "",
    tags: Any = None,
    refs: Any = None,
    root: str | Path | None = None,
    db: Any = None,
) -> dict[str, Any]:
    return MemoryLibrary(root=root, db=db).create(
        title=title, text=text, kind=kind, tags=tags, refs=refs
    )


def memory_get(item_id: str, *, root: str | Path | None = None, db: Any = None) -> dict[str, Any]:
    return MemoryLibrary(root=root, db=db).get(item_id)


def memory_delete(item_id: str, *, root: str | Path | None = None, db: Any = None) -> bool:
    return MemoryLibrary(root=root, db=db).delete(item_id)


def memory_archive(
    item_id: str,
    *,
    archived: bool = True,
    root: str | Path | None = None,
    db: Any = None,
) -> dict[str, Any]:
    return MemoryLibrary(root=root, db=db).archive(item_id, archived=archived)


def memory_list(
    *, include_archived: bool = True, root: str | Path | None = None, db: Any = None
) -> list[dict[str, Any]]:
    return MemoryLibrary(root=root, db=db).list(include_archived=include_archived)


def memory_catalog_text(
    *,
    root: str | Path | None = None,
    db: Any = None,
    page: int = 1,
    page_size: int = catalog_render.DEFAULT_PAGE_SIZE,
    max_tokens: int = catalog_render.DEFAULT_MAX_TOKENS,
) -> str:
    return MemoryLibrary(root=root, db=db).catalog_text(
        page=page, page_size=page_size, max_tokens=max_tokens
    )


__all__ = [
    "CATALOG_NAME",
    "ITEMS_DIR_NAME",
    "MemoryLibrary",
    "default_library_root",
    "memory_archive",
    "memory_catalog_text",
    "memory_create",
    "memory_delete",
    "memory_get",
    "memory_list",
]