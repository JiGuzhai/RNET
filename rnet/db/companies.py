"""公司主体层:公司表与范围规则。

``AddScope*`` / ``UpdateScope*`` / ``RecomputeAttribution`` / ``ResolveCompany*``

范围写入会重建全局的资产归属,所以全部串行在一把 advisory xact 锁上:
``7337741001`` 是 schema 锁、``7337741002`` 是跨包测试锁、这里用 ``7337741003``。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from .company_scope import (
    ParsedScope,
    ScopeError,
    ScopeInput,
    normalize_icp,
    parse_scope_input,
    _parse_ip,
)
from .db import DB, DbError


class CompanyNameConflict(DbError):
    """公司名已存在。``ErrCompanyNameConflict``。"""


class CompanyNotFound(DbError):
    """公司不存在。``ErrCompanyNotFound``。"""


class CompanyScopeValidationError(ValueError):
    """可被客户端修正的范围错误(存储/事务失败用普通异常)。"""


#: 单条范围规则的原始值上限(按 Unicode rune 计,不是字节)。
MAX_COMPANY_SCOPE_RAW_RUNES = 1024
MAX_COMPANY_SCOPE_VALUE_RUNES = 1024

#: 公司范围写入的全局 advisory xact 锁。
COMPANY_SCOPE_MUTATION_LOCK = 7337741003


@dataclass(slots=True)
class Company:
    """companies 表的一行。"""

    id: int
    name: str
    nkey: str
    logo: str | None = None
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "nkey": self.nkey,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if self.logo:
            out["logo"] = self.logo
        return out


@dataclass(slots=True)
class ScopeRule:
    """company_scope 表的一行。"""

    id: int
    company_id: int
    kind: str
    raw: str
    domain: str = ""
    net: str = ""
    value: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "company_id": self.company_id,
            "kind": self.kind,
            "raw": self.raw,
        }
        if self.domain:
            out["domain"] = self.domain
        if self.net:
            out["net"] = self.net
        if self.value:
            out["value"] = self.value
        if self.reason:
            out["reason"] = self.reason
        return out


@dataclass(slots=True)
class CompanyWithScope(Company):
    """公司 + 范围规则 + 资产数。"""

    scope: list[ScopeRule] = field(default_factory=list)
    asset_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        # 注意:不能用无参 super()。父类 Company 是 @dataclass(slots=True),
        # slots 类会把 __class__ cell 处理掉,super() 会抛
        # "TypeError: super(type, obj): obj must be an instance or subtype of type"。
        out = Company.to_dict(self)
        out["scope"] = [rule.to_dict() for rule in self.scope]
        out["asset_count"] = self.asset_count
        return out


class CompanyStore:
    """操作 companies + company_scope 两张表。"""

    def __init__(self, db: DB) -> None:
        self.db = db


def company_n_key(name: str) -> str:
    """公司名归一化:小写 + 按空白切分后再用单空格连接。"""
    return " ".join(name.lower().split())


def _companies(self: DB) -> CompanyStore:
    """返回公司 store。"""
    return CompanyStore(self)


def _upsert_company(self: CompanyStore, name: str, logo: str = "") -> tuple[int, bool]:
    """按名字创建或更新公司,返回 (id, 是否新建)。

    用 PG 的 ``xmax = 0`` 判断本次是插入还是更新。
    """
    nkey = company_n_key(name)
    row = self.db.fetch_one(
        """
INSERT INTO companies(name, nkey, logo)
VALUES (%s, %s, %s)
ON CONFLICT (nkey) DO UPDATE SET
    name = EXCLUDED.name,
    logo = COALESCE(EXCLUDED.logo, companies.logo),
    updated_at = now()
RETURNING id, (xmax = 0)""",
        (name, nkey, logo or None),
    )
    if row is None:
        raise DbError("upsert company: RETURNING 没有返回行")
    return int(row[0]), bool(row[1])


def _get_company(self: CompanyStore, company_id: int) -> Company | None:
    """按 id 取公司;不存在返回 None。"""
    row = self.db.fetch_one(
        """
SELECT id, name, nkey, logo, created_at::text, updated_at::text
FROM companies WHERE id = %s""",
        (company_id,),
    )
    return None if row is None else _scan_company(row)


def _get_company_by_name(self: CompanyStore, name: str) -> Company | None:
    """按归一化名字取公司;不存在返回 None。"""
    row = self.db.fetch_one(
        """
SELECT id, name, nkey, logo, created_at::text, updated_at::text
FROM companies WHERE nkey = %s""",
        (company_n_key(name),),
    )
    return None if row is None else _scan_company(row)


def _upsert_by_name(self: CompanyStore, name: str) -> int:
    """不存在就建,返回 id。"""
    company_id, _created = _upsert_company(self, name, "")
    return company_id


def _scan_company(row: tuple[Any, ...]) -> Company:
    return Company(
        id=int(row[0]),
        name=str(row[1]),
        nkey=str(row[2]),
        logo=None if row[3] is None else str(row[3]),
        created_at=str(row[4]),
        updated_at=str(row[5]),
    )


def _list_companies(self: CompanyStore) -> list[CompanyWithScope]:
    """列出全部公司(带范围与资产数)。"""
    rows = self.db.fetch_all(
        """
SELECT c.id, c.name, c.nkey, c.logo, c.created_at::text, c.updated_at::text,
       COUNT(DISTINCT a.id) AS asset_count
FROM companies c
LEFT JOIN assets a ON a.company_id = c.id
GROUP BY c.id
ORDER BY c.name"""
    )
    out: list[CompanyWithScope] = []
    for row in rows:
        out.append(
            CompanyWithScope(
                id=int(row[0]),
                name=str(row[1]),
                nkey=str(row[2]),
                logo=None if row[3] is None else str(row[3]),
                created_at=str(row[4]),
                updated_at=str(row[5]),
                asset_count=int(row[6] or 0),
            )
        )
    # 逐个补齐范围规则(与 Go 一致:主查询先跑完,再逐公司取 scope)
    for company in out:
        company.scope = _get_scope(self, company.id)
    return out


def _get_scope(self: CompanyStore, company_id: int) -> list[ScopeRule]:
    """某公司的全部范围规则。"""
    rows = self.db.fetch_all(
        """
SELECT id, company_id, kind,
       COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), raw, COALESCE(reason,'')
FROM company_scope
WHERE company_id = %s
ORDER BY id""",
        (company_id,),
    )
    return [
        ScopeRule(
            id=int(r[0]),
            company_id=int(r[1]),
            kind=str(r[2]),
            domain=str(r[3]),
            net=str(r[4]),
            value=str(r[5]),
            raw=str(r[6]),
            reason=str(r[7]),
        )
        for r in rows
    ]


def lock_company_scope_mutation(conn: Any) -> None:
    """在事务上取公司范围写锁。"""
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (COMPANY_SCOPE_MUTATION_LOCK,))


CompanyStore.upsert_company = _upsert_company  # type: ignore[attr-defined]
CompanyStore.get_company = _get_company  # type: ignore[attr-defined]
CompanyStore.get_company_by_name = _get_company_by_name  # type: ignore[attr-defined]
CompanyStore.upsert_by_name = _upsert_by_name  # type: ignore[attr-defined]
CompanyStore.list_companies = _list_companies  # type: ignore[attr-defined]
CompanyStore.get_scope = _get_scope  # type: ignore[attr-defined]
DB.companies = _companies  # type: ignore[attr-defined]
# ================================================================ 341-774
# 本段：范围写入、归属重算、归属解析。

MAX_COMPANY_SCOPE_RAW_RUNES_BOUND = MAX_COMPANY_SCOPE_RAW_RUNES

#: 一条告警最多点名多少个坏 ip 资产。
MALFORMED_IP_ASSETS_SAMPLED = 5

_logger = logging.getLogger(__name__)


class ScopeUpdateError(CompanyScopeValidationError):
    """UpdateScopeInputsChecked 的可修正错误,携带 invalid 数与逐条错误。

    对应 Go 里同时返回 ``invalid``、``validationErrors`` 和 ``err`` 的形状 ——
    异常携带前两者,调用方的 UpdateScopeInputs 就能像 Go 一样把它们拼回来。
    """

    def __init__(self, message: str, invalid: int = 0, errors: list[str] | None = None) -> None:
        super().__init__(message)
        self.invalid = invalid
        self.errors = list(errors or [])


def validate_company_scope_input_bounds(inputs: list[ScopeInput]) -> None:
    """解析前先做请求级长度上限。

    store 方法内部也会再调一次,所以非 HTTP 调用方绕不过去。
    只约束单条规则的长度,不限制条数。
    """
    for index, input in enumerate(inputs):
        if len(input.value) > MAX_COMPANY_SCOPE_RAW_RUNES:
            raise CompanyScopeValidationError(
                f"企业范围第 {index + 1} 条原始值过长: 最多 {MAX_COMPANY_SCOPE_RAW_RUNES} 个字符"
            )


def parse_scope_inputs(inputs: list[ScopeInput]) -> tuple[list[ParsedScope], int, list[str]]:
    """逐条解析,坏条目计数并记录错误,不影响好条目。"""
    rules: list[ParsedScope] = []
    invalid = 0
    errors: list[str] = []
    for input in inputs:
        try:
            rule = parse_scope_input(input)
        except ScopeError as exc:
            invalid += 1
            errors.append(f"{input.value}: {exc}")
            continue
        rules.append(rule)
    return rules, invalid, errors


def validate_parsed_scope_bounds(rules: list[ParsedScope]) -> None:
    """校验解析后规则的 raw / value 长度。"""
    for index, rule in enumerate(rules):
        if len(rule.raw) > MAX_COMPANY_SCOPE_RAW_RUNES:
            raise CompanyScopeValidationError(
                f"企业范围第 {index + 1} 条原始值过长: 最多 {MAX_COMPANY_SCOPE_RAW_RUNES} 个字符"
            )
        if len(rule.value) > MAX_COMPANY_SCOPE_VALUE_RUNES:
            raise CompanyScopeValidationError(
                f"企业范围第 {index + 1} 条规范化值过长: 最多 {MAX_COMPANY_SCOPE_VALUE_RUNES} 个字符"
            )


def ensure_company_exists_tx(conn: Any, company_id: int) -> None:
    """事务内确认公司存在,否则抛 CompanyNotFound。"""
    row = conn.execute(
        "SELECT EXISTS(SELECT 1 FROM companies WHERE id = %s)", (company_id,)
    ).fetchone()
    if not row or not row[0]:
        raise CompanyNotFound()


def insert_scope_rule_tx(
    conn: Any, company_id: int, rule: ParsedScope, reason: str
) -> bool:
    """插入一条范围规则。返回 False 表示被 ON CONFLICT 忽略(重复,不是错误)。

    """
    if rule.kind == "domain":
        cursor = conn.execute(
            """
INSERT INTO company_scope(company_id, kind, domain, raw, reason)
VALUES (%s, 'domain', %s, %s, %s)
ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING""",
            (company_id, rule.domain, rule.raw, reason),
        )
    elif rule.kind in ("ip", "cidr"):
        cursor = conn.execute(
            """
INSERT INTO company_scope(company_id, kind, net, raw, reason)
VALUES (%s, %s, %s::cidr, %s, %s)
ON CONFLICT ON CONSTRAINT uq_sv2_net DO NOTHING""",
            (company_id, rule.kind, rule.net, rule.raw, reason),
        )
    elif rule.kind in ("icp", "keyword"):
        cursor = conn.execute(
            """
INSERT INTO company_scope(company_id, kind, value, raw, reason)
VALUES (%s, %s, %s, %s, %s)
ON CONFLICT (company_id, kind, value) WHERE kind IN ('icp','keyword') DO NOTHING""",
            (company_id, rule.kind, rule.value, rule.raw, reason),
        )
    else:
        raise DbError(f'unsupported company scope kind "{rule.kind}"')
    return cursor.rowcount > 0


def insert_scope_rules_tx(
    conn: Any, company_id: int, rules: list[ParsedScope], reason: str
) -> tuple[int, int, bool]:
    """批量插入,返回 (added, skipped, 是否需要重算归属)。

    关键词规则不参与归属,所以只有非 keyword 的新增才触发重算。
    """
    added = 0
    skipped = 0
    needs_attribution = False
    for rule in rules:
        if insert_scope_rule_tx(conn, company_id, rule, reason):
            added += 1
            needs_attribution = needs_attribution or rule.kind != "keyword"
        else:
            skipped += 1
    return added, skipped, needs_attribution


def recompute_attribution_tx(conn: Any) -> str:
    """重建 scope 派生的归属,返回坏 ip 资产的告警。

    只清 ``company_source='scope'`` 的行 —— 显式归属在范围编辑下不可变。
    优先级:域名 → IP/CIDR → 归一化 ICP 精确匹配;keyword 从不归属。
    """
    conn.execute(
        """
UPDATE assets
SET company_id = NULL, company_source = 'scope'
WHERE company_source = 'scope'"""
    )
    conn.execute(
        """
WITH matched AS (
    SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
    FROM assets a
    JOIN company_scope cs ON cs.kind = 'domain' AND a.root_domain = cs.domain
    WHERE a.company_id IS NULL
      AND a.type IN ('root_domain','subdomain','service','endpoint')
      AND a.root_domain IS NOT NULL
    ORDER BY a.id, length(cs.domain) DESC, cs.company_id
)
UPDATE assets a
SET company_id = matched.company_id, company_source = 'scope'
FROM matched
WHERE a.id = matched.asset_id"""
    )
    conn.execute(
        """
WITH matched AS (
    SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
    FROM assets a
    JOIN company_scope cs ON cs.kind IN ('ip','cidr') AND cs.net >>= try_inet(a.ip)
    WHERE a.company_id IS NULL
      AND a.type IN ('ip','subdomain','service','endpoint')
      AND a.ip IS NOT NULL
    ORDER BY a.id, masklen(cs.net) DESC, cs.company_id
)
UPDATE assets a
SET company_id = matched.company_id, company_source = 'scope'
FROM matched
WHERE a.id = matched.asset_id"""
    )
    conn.execute(
        """
WITH matched AS (
    SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
    FROM assets a
    JOIN company_scope cs ON cs.kind = 'icp'
      AND (
        lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = cs.value
        OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = cs.value
      )
	WHERE a.company_id IS NULL
      AND (COALESCE(a.icp,'') <> '' OR COALESCE(a.app_icp,'') <> '')
    ORDER BY a.id, cs.company_id
)
UPDATE assets a
SET company_id = matched.company_id, company_source = 'scope'
FROM matched
WHERE a.id = matched.asset_id"""
    )
    return malformed_ip_asset_warning(conn)


def log_attribution_warning(warning: str) -> None:
    """把重算告警写进服务端日志。

    每条重算路径都调用它,所以没有逐请求响应通道的触发点(删公司、资产写入)
    也能把告警报出来。
    """
    if warning:
        _logger.warning("[assets] %s", warning)


def _fetch_val(q: Any, sql: str, params: Any = None) -> Any:
    """在 DB 或事务连接上取单值。

    Go 的 ``companyScopeQueryer``/``malformedIPAssetQueryer`` 用 QueryRow/Query
    统一了 ``*DB`` 与 ``*sql.Tx``;psycopg 里 ``DB`` 有 fetch_val/fetch_all 而
    连接只有 ``execute()`` 返回 cursor,所以这里做最小适配。
    """
    fn = getattr(q, "fetch_val", None)
    if callable(fn):
        return fn(sql, params)
    row = q.execute(sql, params).fetchone()
    return None if row is None else row[0]


def _fetch_all(q: Any, sql: str, params: Any = None) -> list[Any]:
    fn = getattr(q, "fetch_all", None)
    if callable(fn):
        return fn(sql, params)
    return q.execute(sql, params).fetchall()


def malformed_ip_asset_warning(q: Any) -> str:
    """描述 ip 列不是合法地址的资产。

    这些行对网络归属不可见,必须明确点名让运营去修 —— 静默跳过会表现成
    "范围规则不生效"。
    """
    rows = _fetch_all(q, 
        """
SELECT id, ip, count(*) OVER () AS total
FROM assets
WHERE ip IS NOT NULL AND ip <> '' AND try_inet(ip) IS NULL
  AND type IN ('ip','subdomain','service','endpoint')
ORDER BY id
LIMIT %s""",
        (MALFORMED_IP_ASSETS_SAMPLED,),
    )
    total = 0
    samples: list[str] = []
    for row in rows:
        total = int(row[2] or 0)
        samples.append(f"#{row[0]} {row[1]}")
    if total == 0:
        return ""
    warning = (
        f"{total} 条资产的 ip 字段不是合法 IP，已跳过 IP/CIDR 范围匹配"
        f"（这些资产不会被网段规则归属到企业）：" + "、".join(samples)
    )
    if total > len(samples):
        warning += f" 等 {total} 条"
    return warning


def resolve_company_with_icp(
    q: Any, root_domain: str, ip_str: str, icp: str
) -> int | None:
    """按 域名 → IP/CIDR → ICP 的顺序解析归属;无匹配返回 None。

    与 RecomputeAttribution 的优先级一致。
    """
    if root_domain:
        value = _fetch_val(q, 
            """
SELECT company_id FROM company_scope
WHERE kind = 'domain'
  AND domain = %s
ORDER BY length(domain) DESC, company_id
LIMIT 1""",
            (root_domain,),
        )
        if value is not None:
            return int(value)
    if ip_str and _parse_ip(ip_str) is not None:
        value = _fetch_val(q, 
            """
SELECT company_id FROM company_scope
WHERE kind IN ('ip','cidr')
  AND net >>= %s::inet
ORDER BY masklen(net) DESC, company_id
LIMIT 1""",
            (ip_str,),
        )
        if value is not None:
            return int(value)
    normalized = normalize_icp(icp)
    if normalized:
        value = _fetch_val(q, 
            """
SELECT company_id FROM company_scope
WHERE kind = 'icp' AND value = %s
ORDER BY company_id
LIMIT 1""",
            (normalized,),
        )
        if value is not None:
            return int(value)
    return None


# ---------------------------------------------------------------- 绑定
def _add_scope(self: CompanyStore, company_id: int, lines: list[str], reason: str = "") -> tuple[int, int, int, list[str]]:
    """把纯文本行转成 ScopeInput 后插入。"""
    return _add_scope_inputs(self, company_id, [ScopeInput(value=line) for line in lines], reason)


def _add_scope_inputs(
    self: CompanyStore, company_id: int, inputs: list[ScopeInput], reason: str = ""
) -> tuple[int, int, int, list[str]]:
    """插入结构化范围规则。

    存储/事务错误被追加到 validation errors(与 Go 一致),而不是抛出。
    """
    try:
        return _add_scope_inputs_checked(self, company_id, inputs, reason)
    except Exception as exc:  # noqa: BLE001 —— Go 把它拼进 validationErrors
        return 0, 0, 0, [str(exc)]


def _add_scope_inputs_checked(
    self: CompanyStore, company_id: int, inputs: list[ScopeInput], reason: str = ""
) -> tuple[int, int, int, list[str]]:
    """插入结构化范围规则,校验错误与存储错误分开。"""
    validate_company_scope_input_bounds(inputs)
    rules, invalid, errors = parse_scope_inputs(inputs)
    validate_parsed_scope_bounds(rules)
    with self.db.transaction() as conn:
        lock_company_scope_mutation(conn)
        ensure_company_exists_tx(conn, company_id)
        if not rules:
            return 0, 0, invalid, errors
        added, skipped, needs_attribution = insert_scope_rules_tx(conn, company_id, rules, reason)
        if needs_attribution:
            try:
                warning = recompute_attribution_tx(conn)
            except Exception as exc:  # noqa: BLE001
                raise DbError(f"重新计算企业归属失败: {exc}") from exc
            log_attribution_warning(warning)
        return added, skipped, invalid, errors


def _recompute_attribution(self: CompanyStore) -> None:
    """重建 scope 派生归属。"""
    with self.db.transaction() as conn:
        lock_company_scope_mutation(conn)
        warning = recompute_attribution_tx(conn)
        log_attribution_warning(warning)


def _update_scope(
    self: CompanyStore, company_id: int, lines: list[str], reason: str = ""
) -> tuple[int, int, list[str]]:
    """用纯文本行**替换**全部范围。"""
    return _update_scope_inputs(self, company_id, [ScopeInput(value=line) for line in lines], reason)


def _update_scope_inputs(
    self: CompanyStore, company_id: int, inputs: list[ScopeInput], reason: str = ""
) -> tuple[int, int, list[str]]:
    """用结构化集合替换全部范围。"""
    try:
        return _update_scope_inputs_checked(self, company_id, inputs, reason)
    except ScopeUpdateError as exc:
        return 0, exc.invalid, [*exc.errors, str(exc)]
    except Exception as exc:  # noqa: BLE001
        return 0, 0, [str(exc)]


def _update_scope_inputs_checked(
    self: CompanyStore, company_id: int, inputs: list[ScopeInput], reason: str = ""
) -> tuple[int, int, list[str]]:
    """替换全部范围,校验反馈与存储错误分离。

    即使替换为空也要重算:删掉旧规则可能让资产脱离 scope 归属,
    或暴露出优先级更低的企业匹配。
    """
    validate_company_scope_input_bounds(inputs)
    rules, invalid, errs = parse_scope_inputs(inputs)
    if invalid > 0:
        raise ScopeUpdateError(
            f"企业范围包含 {invalid} 条无效规则，未覆盖原有范围", invalid, errs
        )
    validate_parsed_scope_bounds(rules)
    with self.db.transaction() as conn:
        lock_company_scope_mutation(conn)
        ensure_company_exists_tx(conn, company_id)
        conn.execute("DELETE FROM company_scope WHERE company_id = %s", (company_id,))
        added, _skipped, _needs = insert_scope_rules_tx(conn, company_id, rules, reason)
        try:
            warning = recompute_attribution_tx(conn)
        except Exception as exc:  # noqa: BLE001
            raise DbError(f"重新计算企业归属失败: {exc}") from exc
        log_attribution_warning(warning)
        return added, invalid, errs


def _resolve_company(self: CompanyStore, root_domain: str, ip_str: str) -> int | None:
    """按域名/IP 解析归属(不含 ICP)。"""
    return resolve_company_with_icp(self.db, root_domain, ip_str, "")


def _resolve_company_with_icp(
    self: CompanyStore, root_domain: str, ip_str: str, icp: str
) -> int | None:
    """解析插入时的归属。"""
    return resolve_company_with_icp(self.db, root_domain, ip_str, icp)


def _malformed_ip_asset_warning(self: CompanyStore) -> str:
    """独立读取坏 ip 告警(扩容到查询)。"""
    return malformed_ip_asset_warning(self.db)


CompanyStore.add_scope = _add_scope  # type: ignore[attr-defined]
CompanyStore.add_scope_inputs = _add_scope_inputs  # type: ignore[attr-defined]
CompanyStore.add_scope_inputs_checked = _add_scope_inputs_checked  # type: ignore[attr-defined]
CompanyStore.recompute_attribution = _recompute_attribution  # type: ignore[attr-defined]
CompanyStore.update_scope = _update_scope  # type: ignore[attr-defined]
CompanyStore.update_scope_inputs = _update_scope_inputs  # type: ignore[attr-defined]
CompanyStore.update_scope_inputs_checked = _update_scope_inputs_checked  # type: ignore[attr-defined]
CompanyStore.resolve_company = _resolve_company  # type: ignore[attr-defined]
CompanyStore.resolve_company_with_icp = _resolve_company_with_icp  # type: ignore[attr-defined]
CompanyStore.malformed_ip_asset_warning = _malformed_ip_asset_warning  # type: ignore[attr-defined]
# ================================================================/ 206-260
# 本段补齐之前遗漏的两个方法(建企业带范围、删企业)。


def _create_company_with_scope(
    self: CompanyStore, name: str, logo: str, inputs: list[Any], reason: str
) -> tuple[int, int, int, int, list[str]]:
    """建企业 + 合法初始范围规则 + 归属重算,同一事务。

    **建而不改**:与 ``upsert_company`` 不同,这里遇到同名冲突是错误
    (``CompanyNameConflict``),不会更新已有行。

    非法输入沿用"部分校验"契约:合法规则照常入库,非法的通过返回值报告,
    不阻止整体成功。
    """
    validate_company_scope_input_bounds(inputs)
    rules, invalid, validation_errors = parse_scope_inputs(inputs)
    validate_parsed_scope_bounds(rules)

    with self.db.transaction() as conn:
        lock_company_scope_mutation(conn)
        nkey = company_n_key(name)
        logo_value = logo if logo else None
        row = conn.execute(
            """INSERT INTO companies(name, nkey, logo)
VALUES (%s, %s, %s)
ON CONFLICT (nkey) DO NOTHING
RETURNING id""",
            (name, nkey, logo_value),
        ).fetchone()
        if row is None:
            raise CompanyNameConflict("company name already exists")
        company_id = int(row[0])

        added, skipped, needs_attribution = insert_scope_rules_tx(
            conn, company_id, rules, reason
        )
        if needs_attribution:
            warning = recompute_attribution_tx(conn)
            log_attribution_warning(warning)
    return company_id, added, skipped, invalid, validation_errors


def _delete_company(self: CompanyStore, company_id: int) -> None:
    """删企业,并在同一事务里对剩余企业重算自动归属。"""
    _delete_company_with_assets(self, company_id, False)


def _delete_company_with_assets(
    self: CompanyStore, company_id: int, delete_assets: bool
) -> int:
    """删企业(可选连带删其资产),再对剩余企业重算归属。

    显式归属的资产由外键解除、之后可能回落到剩余范围匹配。
    返回被连带删除的资产数。
    """
    with self.db.transaction() as conn:
        lock_company_scope_mutation(conn)
        assets_deleted = 0
        if delete_assets:
            cursor = conn.execute("DELETE FROM assets WHERE company_id = %s", (company_id,))
            assets_deleted = cursor.rowcount or 0
        cursor = conn.execute("DELETE FROM companies WHERE id = %s", (company_id,))
        if (cursor.rowcount or 0) == 0:
            raise CompanyNotFound("company not found")
        # 这条路径没有按请求的告警通道,日志是运维唯一能看到畸形 ip 行的地方
        warning = recompute_attribution_tx(conn)
        log_attribution_warning(warning)
    return assets_deleted


CompanyStore.create_company_with_scope = _create_company_with_scope  # type: ignore[attr-defined]
CompanyStore.delete_company = _delete_company  # type: ignore[attr-defined]
CompanyStore.delete_company_with_assets = _delete_company_with_assets  # type: ignore[attr-defined]