"""``evidence`` 命令域：查看 / 导出漏洞的证据私有副本。

模块由 console 自动发现，暴露：

- ``HELP``
- ``handle(session, cmd, rest)``
- ``json_payload(session, cmd, rest)``

证据正文只从 ``<data_dir>/evidence`` 的私有副本读，**不依赖** traffic 索引/原文件。
"""

from __future__ import annotations

import json
import os
from typing import Any

HELP: dict[str, str] = {
    "evidence": (
        "漏洞证据：evidence <finding_id> 列出绑定 | evidence <finding_id> <binding_id> "
        "看正文（--side req|resp --offset N --len N）| evidence export <finding_id> [--out 目录]"
    ),
}


# ---------------------------------------------------------------------------
# 基础
# ---------------------------------------------------------------------------
def _db(session: Any) -> Any:
    return getattr(session, "db", None)


def _store(session: Any) -> Any:
    from rnet.server.support import evidence_store_for

    return evidence_store_for(str(getattr(session, "data_dir", "") or ""))


def _json_mode(session: Any) -> bool:
    return bool(getattr(session, "json_mode", False))


def _dump(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


def _parse(rest: list[str]) -> tuple[dict[str, str], list[str]]:
    from core.views import parse_args

    return parse_args(list(rest or []))


def _finding(session: Any, finding_id: int) -> Any:
    db = _db(session)
    if db is None:
        return None
    try:
        from rnet.db.findings import FindingFilter

        rows = db.list_findings_for_export(FindingFilter(), [int(finding_id)])
    except Exception:  # noqa: BLE001
        try:
            rows = [row for row in (db.list_findings(500) or []) if int(getattr(row, "id", 0)) == int(finding_id)]
        except Exception:  # noqa: BLE001
            return None
    return rows[0] if rows else None


def _bindings(finding: Any) -> list[Any]:
    return list(getattr(finding, "traffic_bindings", None) or [])


def _snapshot(binding: Any) -> Any:
    return getattr(binding, "snapshot", None)


def _body_len(store: Any, digest: str) -> int:
    if not digest:
        return 0
    try:
        return int(store.body_size(str(digest)))
    except (FileNotFoundError, OSError, Exception):  # noqa: BLE001
        return 0


def _read_body(store: Any, digest: str) -> bytes | None:
    if not digest:
        return None
    try:
        handle, _size = store.open_body(str(digest))
    except (FileNotFoundError, OSError, Exception):  # noqa: BLE001
        return None
    try:
        return handle.read()
    finally:
        close = getattr(handle, "close", None)
        if callable(close):
            close()


def _binding_record(store: Any, binding: Any) -> dict[str, Any]:
    snap = _snapshot(binding)
    req_hash = str(getattr(snap, "req_hash", "") or "") if snap is not None else ""
    resp_hash = str(getattr(snap, "resp_hash", "") or "") if snap is not None else ""
    req_len = _body_len(store, req_hash) if store is not None else 0
    resp_len = _body_len(store, resp_hash) if store is not None else 0
    present = []
    if req_len:
        present.append("req")
    if resp_len:
        present.append("resp")
    return {
        "binding_id": int(getattr(binding, "id", 0) or 0),
        "role": str(getattr(binding, "role", "") or ""),
        "source_traffic_id": str(getattr(snap, "source_traffic_id", "") or "") if snap is not None else "",
        "method": str(getattr(snap, "method", "") or "") if snap is not None else "",
        "url": str(getattr(snap, "url", "") or "") if snap is not None else "",
        "req_hash": req_hash,
        "resp_hash": resp_hash,
        "req_len": req_len,
        "resp_len": resp_len,
        "present": "+".join(present) if present else "缺失",
        "exists": bool(present),
    }


def _list_payload(session: Any, finding_id: int) -> dict[str, Any]:
    finding = _finding(session, finding_id)
    if finding is None:
        return {"finding_id": finding_id, "error": f"漏洞 #{finding_id} 不存在", "bindings": []}
    store = _store(session)
    records = [_binding_record(store, binding) for binding in _bindings(finding)]
    return {
        "finding_id": finding_id,
        "name": str(getattr(finding, "name", "") or ""),
        "severity": str(getattr(finding, "severity", "") or ""),
        "status": str(getattr(finding, "status", "") or ""),
        "bindings": records,
        "store_dir": str(getattr(store, "base_dir", "") or "") if store is not None else "",
    }


def _cmd_list(session: Any, finding_id: int) -> str:
    payload = _list_payload(session, finding_id)
    if _json_mode(session):
        return _dump(payload)
    if payload.get("error"):
        return str(payload["error"])
    records = payload["bindings"]
    if not records:
        return f"漏洞 #{finding_id} 没有流量证据绑定"
    from core.table import Table, num_col, text_col

    table = Table(
        [
            num_col("binding_id", "#", 6),
            text_col("role", "role", 10),
            text_col("source", "source_traffic_id", 18),
            text_col("req_hash", "req_hash", 14),
            text_col("resp_hash", "resp_hash", 14),
            num_col("req_len", "req_len", 8),
            num_col("resp_len", "resp_len", 8),
            text_col("present", "存在", 8),
        ]
    )
    table.extend(
        [
            {
                "binding_id": item["binding_id"],
                "role": item["role"],
                "source": item["source_traffic_id"],
                "req_hash": (item["req_hash"][:12] + "…") if len(item["req_hash"]) > 12 else item["req_hash"],
                "resp_hash": (item["resp_hash"][:12] + "…") if len(item["resp_hash"]) > 12 else item["resp_hash"],
                "req_len": item["req_len"],
                "resp_len": item["resp_len"],
                "present": item["present"],
            }
            for item in records
        ]
    )
    lines = [
        f"finding #{finding_id}  {payload.get('severity') or '-'}  {payload.get('name') or '-'}",
        f"store {payload.get('store_dir') or '-'}",
        "",
        table.render(total=110, indent="  "),
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 看正文
# ---------------------------------------------------------------------------
def _find_binding(session: Any, finding_id: int, binding_id: int) -> tuple[Any, Any]:
    finding = _finding(session, finding_id)
    if finding is None:
        raise ValueError(f"漏洞 #{finding_id} 不存在")
    for binding in _bindings(finding):
        if int(getattr(binding, "id", 0) or 0) == int(binding_id):
            return finding, binding
    raise ValueError(f"漏洞 #{finding_id} 没有 binding #{binding_id}")


def _show_payload(session: Any, finding_id: int, binding_id: int, opts: dict[str, str]) -> dict[str, Any]:
    _finding_obj, binding = _find_binding(session, finding_id, binding_id)
    snap = _snapshot(binding)
    side = "resp" if str(opts.get("side", "req")).lower().startswith("resp") else "req"
    digest = ""
    if snap is not None:
        digest = str(
            getattr(snap, "resp_hash" if side == "resp" else "req_hash", "") or ""
        )
    store = _store(session)
    if store is None:
        return {
            "finding_id": finding_id, "binding_id": binding_id, "side": side,
            "exists": False, "error": "证据目录不存在", "text": "", "length": 0, "total": 0,
        }
    data = _read_body(store, digest) if digest else None
    total = len(data or b"")
    offset = max(0, int(str(opts.get("offset", "0") or 0)))
    chunk_len = max(1, min(int(str(opts.get("len", str(64 * 1024)) or (64 * 1024))), 4 * 1024 * 1024))
    chunk = (data or b"")[offset: offset + chunk_len]
    return {
        "finding_id": finding_id,
        "binding_id": binding_id,
        "side": side,
        "hash": digest,
        "exists": data is not None,
        "offset": offset,
        "length": len(chunk),
        "total": total,
        "text": chunk.decode("utf-8", "replace"),
        "truncated": offset + len(chunk) < total,
        "head": str(getattr(snap, "req_head" if side == "req" else "resp_head", "") or "") if snap is not None else "",
    }


def _cmd_show(session: Any, finding_id: int, binding_id: int, opts: dict[str, str]) -> str:
    try:
        payload = _show_payload(session, finding_id, binding_id, opts)
    except ValueError as exc:
        return str(exc)
    if _json_mode(session):
        return _dump(payload)
    if not payload["exists"]:
        return (
            f"binding #{binding_id} 的 {payload['side']} 正文缺失"
            f"（hash={payload.get('hash') or '-'}；私有副本未找到）"
        )
    lines = [
        f"finding #{finding_id} binding #{binding_id} side={payload['side']} "
        f"hash={payload['hash']} total={payload['total']} bytes",
        "",
        payload["text"].replace("\r", ""),
    ]
    if payload["truncated"]:
        lines.append(
            f"[分页] 还有 {payload['total'] - payload['offset'] - payload['length']} bytes；"
            f"继续: evidence {finding_id} {binding_id} --side {payload['side']} "
            f"--offset {payload['offset'] + payload['length']} --len {payload['length'] or 65536}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 导出
# ---------------------------------------------------------------------------
def _cmd_export(session: Any, finding_id: int, opts: dict[str, str]) -> str:
    finding = _finding(session, finding_id)
    if finding is None:
        return f"漏洞 #{finding_id} 不存在"
    bindings = _bindings(finding)
    if not bindings:
        return f"漏洞 #{finding_id} 没有流量证据绑定"
    store = _store(session)
    if store is None:
        return "证据目录不存在，无法导出"
    out_dir = str(opts.get("out", "") or "").strip() or os.path.join(os.getcwd(), f"evidence-{finding_id}")
    os.makedirs(out_dir, exist_ok=True)
    files: list[str] = []
    missing: list[str] = []
    for binding in bindings:
        binding_id = int(getattr(binding, "id", 0) or 0)
        target = out_dir if len(bindings) == 1 else os.path.join(out_dir, f"binding-{binding_id}")
        os.makedirs(target, exist_ok=True)
        snap = _snapshot(binding)
        for side, hash_attr, head_attr, name in (
            ("req", "req_hash", "req_head", "request.http"),
            ("resp", "resp_hash", "resp_head", "response.http"),
        ):
            digest = str(getattr(snap, hash_attr, "") or "") if snap is not None else ""
            head = str(getattr(snap, head_attr, "") or "") if snap is not None else ""
            body = _read_body(store, digest) if digest else None
            if body is None:
                missing.append(
                    f"binding #{binding_id} {side}: 私有副本缺失"
                    + (f"（hash={digest[:12]}…）" if digest else "（无 hash）")
                )
                if not head:
                    continue
                body = b""
            path = os.path.join(target, name)
            head_bytes = (head.rstrip("\r\n") + "\n\n").encode("utf-8") if head else b""
            with open(path, "wb") as handle:
                handle.write(head_bytes + body)
            files.append(path)
    if _json_mode(session):
        return _dump(
            {
                "finding_id": finding_id,
                "out_dir": out_dir,
                "files": files,
                "missing": missing,
            }
        )
    lines = [f"导出漏洞 #{finding_id} 证据到 {out_dir}"]
    lines.extend("  " + path for path in files)
    lines.extend("  缺失: " + note for note in missing)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if str(cmd or "").lower() not in ("evidence", "ev"):
        return None
    args = list(rest or [])
    if not args:
        return "用法: evidence <finding_id> | evidence <finding_id> <binding_id> | evidence export <finding_id> [--out 目录]"
    if str(args[0]).lower() == "export":
        opts, pos = _parse(args[1:])
        if not pos:
            return "用法: evidence export <finding_id> [--out 目录]"
        try:
            finding_id = int(str(pos[0]).lstrip("#"))
        except ValueError:
            return "finding_id 必须是整数"
        return _cmd_export(session, finding_id, opts)

    opts, pos = _parse(args)
    if not pos:
        return "用法: evidence <finding_id> [<binding_id>]"
    try:
        finding_id = int(str(pos[0]).lstrip("#"))
    except ValueError:
        return "finding_id 必须是整数"
    if len(pos) >= 2:
        try:
            binding_id = int(str(pos[1]).lstrip("#"))
        except ValueError:
            return "binding_id 必须是整数"
        return _cmd_show(session, finding_id, binding_id, opts)
    return _cmd_list(session, finding_id)


def json_payload(session: Any, cmd: str, rest: list[str]) -> Any:
    args = list(rest or [])
    if not args:
        return None
    if str(args[0]).lower() == "export":
        return None
    opts, pos = _parse(args)
    if not pos:
        return None
    try:
        finding_id = int(str(pos[0]).lstrip("#"))
    except ValueError:
        return None
    if len(pos) >= 2:
        try:
            binding_id = int(str(pos[1]).lstrip("#"))
        except ValueError:
            return None
        try:
            return _show_payload(session, finding_id, binding_id, opts)
        except ValueError as exc:
            return {"error": str(exc)}
    return _list_payload(session, finding_id)


__all__ = ["HELP", "handle", "json_payload"]