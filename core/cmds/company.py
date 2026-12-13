"""公司命令（``core/cmds/company.py``）。

    company                         列表
    company add <名称> [logo]       新建公司（按名称幂等）
    company show <id>               详情：名称/logo/域名/ICP/资产数/范围
    company edit <id> <字段>=<值>   当前支持 name / logo（后端 companies 表只有这两列）
    company scope add <id> <范围行> 追加一条范围（ParseAutoScopeLine 语义）
    company scope rm <id> <scope_id>
    company rm <id> [--with-assets] 删除；有资产时必须带 --with-assets 并输入公司名

范围编辑/删除走 ``rnet.db.companies.CompanyStore`` 的后端方法；本模块只做参数
解析、展示和确认，不修改 schema。
"""

from __future__ import annotations

from typing import Any

HELP: dict[str, str] = {
    "company": (
        "公司：list | add <名称> | show <id> | edit <id> <name|logo>=<值> | "
        "scope add <id> <范围行> | scope rm <id> <scope_id> | rm <id> [--with-assets]"
    ),
}

VIEW_NAMES: tuple[str, ...] = ()

#: 交给模块抢先的子命令；add 仍走 console 的旧 `company add <名称> <范围行...>`
#: 路径（保持范围行语义），不要包含在这里。
SUBCOMMANDS = {"company": ("list", "show", "edit", "scope", "rm")}


def _store(session: Any) -> Any:
    return session.db.companies()


def _rows(session: Any) -> list[Any]:
    try:
        return list(_store(session).list_companies() or [])
    except Exception:  # noqa: BLE001
        return []


def _find_row(rows: list[Any], company_id: int) -> Any:
    for row in rows:
        if int(getattr(row, "id", 0) or 0) == company_id:
            return row
    return None


def _scope_text(rule: Any) -> str:
    raw = str(getattr(rule, "raw", "") or "")
    if raw:
        return raw
    return str(
        getattr(rule, "domain", "")
        or getattr(rule, "net", "")
        or getattr(rule, "value", "")
        or ""
    )


def _show_text(session: Any, company_id: int) -> str:
    store = _store(session)
    company = store.get_company(company_id)
    if company is None:
        return "没有公司 #%d" % company_id
    row = _find_row(_rows(session), company_id)
    scope = list(getattr(row, "scope", None) or (store.get_scope(company_id) or []))
    domains = [_scope_text(r) for r in scope if str(getattr(r, "kind", "")) == "domain"]
    icps = [
        str(getattr(r, "value", "") or _scope_text(r))
        for r in scope
        if str(getattr(r, "kind", "")) == "icp"
    ]
    lines = [
        "公司 #%d  %s" % (company.id, company.name),
        "nkey   %s" % company.nkey,
        "logo   %s" % (company.logo or "-"),
        "资产   %d" % int(getattr(row, "asset_count", 0) or 0),
        "范围   %d 行" % len(scope),
        "域名   %s" % (", ".join(domains) or "-"),
        "ICP    %s" % (", ".join(icps) or "-"),
        "创建   %s" % (company.created_at or "-"),
        "更新   %s" % (company.updated_at or "-"),
        "",
        "范围规则:",
    ]
    if scope:
        for rule in scope:
            lines.append(
                "  #%-4s %-9s %s"
                % (
                    int(getattr(rule, "id", 0) or 0),
                    str(getattr(rule, "kind", "") or ""),
                    _scope_text(rule),
                )
            )
    else:
        lines.append("  -")
    return "\n".join(lines)


def _list_text(session: Any) -> str:
    rows = _rows(session)
    if not rows:
        return "没有公司。用 company add <名称> 新建"
    lines = ["%d companies" % len(rows), ""]
    lines.append("%-5s %-24s %8s %8s" % ("id", "name", "assets", "scope"))
    for row in rows:
        lines.append(
            "%-5d %-24s %8d %8d"
            % (
                int(getattr(row, "id", 0) or 0),
                str(getattr(row, "name", "") or "")[:24],
                int(getattr(row, "asset_count", 0) or 0),
                len(getattr(row, "scope", None) or []),
            )
        )
    return "\n".join(lines)


def _edit(session: Any, rest: list[str]) -> str:
    if len(rest) < 2:
        return "用法: company edit <id> <字段>=<值>"
    try:
        company_id = int(str(rest[0]).lstrip("#"))
    except ValueError:
        return "id 必须是数字"
    store = _store(session)
    company = store.get_company(company_id)
    if company is None:
        return "没有公司 #%d" % company_id
    name = company.name
    logo = company.logo or ""
    changed: list[str] = []
    for token in rest[1:]:
        if "=" not in token:
            return "字段格式应为 字段=值: %s" % token
        key, value = token.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key in ("name", "名称"):
            if not value:
                return "name 不能为空"
            name = value
            changed.append("name")
        elif key in ("logo", "官网", "logo_url"):
            logo = value
            changed.append("logo")
        else:
            return "不支持的字段: %s（后端 companies 表当前只有 name/logo）" % key
    if not changed:
        return "没有要修改的字段"
    # companies 表没有独立的 update API；用同一 DB 句柄执行一条最小 UPDATE。
    from rnet.db.companies import company_n_key

    session.db.exec(
        "UPDATE companies SET name=%s, nkey=%s, logo=%s WHERE id=%s",
        (name, company_n_key(name), logo or None, company_id),
    )
    return "已更新公司 #%d: %s" % (company_id, ", ".join(changed))


def _scope_add(session: Any, rest: list[str]) -> str:
    if len(rest) < 2:
        return "用法: company scope add <id> <范围行>"
    try:
        company_id = int(str(rest[0]).lstrip("#"))
    except ValueError:
        return "id 必须是数字"
    line = " ".join(rest[1:]).strip()
    if not line:
        return "范围行不能为空"
    store = _store(session)
    if store.get_company(company_id) is None:
        return "没有公司 #%d" % company_id
    added, skipped, invalid, errors = store.add_scope(company_id, [line], reason="CLI")
    text = "范围 add: added=%d skipped=%d invalid=%d" % (added, skipped, invalid)
    if errors:
        text += "\n" + "\n".join(str(e) for e in errors[:10])
    return text


def _scope_rm(session: Any, rest: list[str]) -> str:
    if len(rest) < 2:
        return "用法: company scope rm <id> <scope_id>"
    try:
        company_id = int(str(rest[0]).lstrip("#"))
        scope_id = int(str(rest[1]).lstrip("#"))
    except ValueError:
        return "id 必须是数字"
    store = _store(session)
    if store.get_company(company_id) is None:
        return "没有公司 #%d" % company_id
    scope = list(store.get_scope(company_id) or [])
    target = next((r for r in scope if int(getattr(r, "id", 0) or 0) == scope_id), None)
    if target is None:
        return "没有范围规则 #%d（公司 #%d）" % (scope_id, company_id)
    remaining = [_scope_text(r) for r in scope if int(getattr(r, "id", 0) or 0) != scope_id]
    added, invalid, errors = store.update_scope(company_id, remaining, reason="CLI")
    text = "范围 rm #%d: 剩余 added=%d invalid=%d" % (scope_id, added, invalid)
    if errors:
        text += "\n" + "\n".join(str(e) for e in errors[:10])
    return text


def _confirm(session: Any, question: str, *, default: bool = False) -> bool:
    fn = getattr(session, "confirm_fn", None)
    if callable(fn):
        try:
            return bool(fn(question, default=default))
        except Exception:  # noqa: BLE001
            return False
    try:
        answer = input(question + (" [Y/n] " if default else " [y/N] ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if not answer:
        return default
    return answer in ("y", "yes", "是", "1")


def _rm(session: Any, rest: list[str]) -> str:
    with_assets = "--with-assets" in rest
    args = [x for x in rest if x != "--with-assets"]
    if not args:
        return "用法: company rm <id> [--with-assets]"
    try:
        company_id = int(str(args[0]).lstrip("#"))
    except ValueError:
        return "id 必须是数字"
    row = _find_row(_rows(session), company_id)
    store = _store(session)
    company = store.get_company(company_id)
    if company is None:
        return "没有公司 #%d" % company_id
    asset_count = int(getattr(row, "asset_count", 0) or 0)
    if not _confirm(session, "删除公司 #%d %s？" % (company_id, company.name)):
        return "已取消删除公司 #%d" % company_id
    if asset_count and not with_assets:
        return (
            "公司 #%d 还有 %d 个资产；确认要连同资产一起删除请加 --with-assets"
            % (company_id, asset_count)
        )
    if with_assets and asset_count:
        try:
            typed = input("请输入公司名以确认删除（%s）: " % company.name).strip()
        except (EOFError, KeyboardInterrupt):
            typed = ""
        if typed != company.name:
            return "公司名不匹配，已取消删除 #%d" % company_id
    try:
        if with_assets:
            deleted = int(store.delete_company_with_assets(company_id, True))
            return "已删除公司 #%d（连带资产 %d 个）" % (company_id, deleted)
        store.delete_company(company_id)
        return "已删除公司 #%d" % company_id
    except Exception as exc:  # noqa: BLE001
        return "删除公司失败: %s: %s" % (type(exc).__name__, str(exc)[:160])


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if cmd != "company":
        return None
    sub = rest[0].lower() if rest else ""
    try:
        if sub in ("", "list"):
            return _list_text(session)
        if sub == "add":
            if len(rest) < 2:
                return "用法: company add <名称> [logo]"
            company_id, created = _store(session).upsert_company(
                str(rest[1]).strip(), str(rest[2]).strip() if len(rest) > 2 else ""
            )
            return ("已新建" if created else "已存在") + "公司 #%d" % company_id
        if sub == "show":
            if len(rest) < 2:
                return "用法: company show <id>"
            return _show_text(session, int(str(rest[1]).lstrip("#")))
        if sub == "edit":
            return _edit(session, rest[1:])
        if sub == "scope":
            if len(rest) < 2:
                return "用法: company scope add|rm ..."
            action = rest[1].lower()
            if action == "add":
                return _scope_add(session, rest[2:])
            if action == "rm":
                return _scope_rm(session, rest[2:])
            return "用法: company scope add|rm ..."
        if sub == "rm":
            return _rm(session, rest[1:])
        return "用法: " + HELP["company"]
    except ValueError:
        return "id 必须是数字"
    except Exception as exc:  # noqa: BLE001
        return "公司操作失败: %s: %s" % (type(exc).__name__, str(exc)[:180])


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict | None:
    if cmd != "company":
        return None
    sub = rest[0].lower() if rest else ""
    if sub in ("", "list"):
        return {
            "view": "company",
            "companies": [
                {
                    "id": int(getattr(row, "id", 0) or 0),
                    "name": str(getattr(row, "name", "") or ""),
                    "asset_count": int(getattr(row, "asset_count", 0) or 0),
                    "scope_count": len(getattr(row, "scope", None) or []),
                }
                for row in _rows(session)
            ],
        }
    if sub == "show" and len(rest) >= 2:
        try:
            company_id = int(str(rest[1]).lstrip("#"))
        except ValueError:
            return {"error": "id 必须是数字"}
        store = _store(session)
        company = store.get_company(company_id)
        if company is None:
            return {"error": "没有公司 #%d" % company_id}
        row = _find_row(_rows(session), company_id)
        scope = list(getattr(row, "scope", None) or (store.get_scope(company_id) or []))
        data = company.to_dict()
        data["asset_count"] = int(getattr(row, "asset_count", 0) or 0)
        data["scope"] = [rule.to_dict() for rule in scope]
        data["domains"] = [
            _scope_text(rule) for rule in scope if str(getattr(rule, "kind", "")) == "domain"
        ]
        data["icp"] = [
            str(getattr(rule, "value", "") or _scope_text(rule))
            for rule in scope
            if str(getattr(rule, "kind", "")) == "icp"
        ]
        return {"view": "company", "company": data}
    return None


__all__ = ["HELP", "VIEW_NAMES", "handle", "json_payload"]
