"""交换查询:搜索 / 分页 / 详情 / 主机列表。

## 三条安全设计

**① 排序字段走白名单** —— ``order by`` 拼接 SQL 时不能直接塞调用方的
字符串。``SORT_COLUMNS`` 只允许 ``ts`` / ``status`` / ``resp_len``,
不在表里的一律回落到 ``ts``。

**② FTS 词必须转义** —— ``ftsQuote`` 把词包成 FTS5 字符串字面量,
让其中的引号、``AND`` / ``OR`` / ``NEAR`` / ``*`` / ``^`` 都被当作普通字符,
而不是查询语法。不加这层,用户输入 ``a" OR "*`` 能构造出任意查询。

**③ 短词回退而不是猜** —— trigram 分词器匹配不了少于 3 个字符的词。
此时 ``fts_filter`` 返回 ``ok=False``,调用方退回到元数据 LIKE,
**不**去猜用户想要什么。"""

from __future__ import annotations
from urllib.parse import urlsplit

import os
import sqlite3
from dataclasses import dataclass
from typing import Any

from .bodies import MIN_TRIGRAM

#: 单页最大条数。
MAX_PAGE_SIZE = 500

#: 默认每页条数。
DEFAULT_PAGE_SIZE = 100

#: ``Page`` 允许的排序列(白名单)。对应 ``sortColumns``。
SORT_COLUMNS: dict[str, str] = {"ts": "ts", "status": "status", "resp_len": "resp_len"}

#: ``select`` 里固定的列顺序。对应 Go 的 ``SELECT id,ts,host,...``。
_SELECT_COLUMNS = (
    "id,ts,host,method,url_template,url,status,content_type,resp_len,path"
)

#: ``Query`` 搜索框覆盖的元数据列。对应 Go 里的 ``const meta``。
_META_LIKE = (
    "host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? "
    "OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?"
)


@dataclass(slots=True)
class ExchangeMeta:
    """一条交换的元数据(**不含正文**)。对应 ``ExchangeMeta``。"""

    id: str = ""
    ts: int = 0
    host: str = ""
    method: str = ""
    url_template: str = ""
    url: str = ""
    status: int = 0
    content_type: str = ""
    resp_len: int = 0
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "host": self.host,
            "method": self.method,
            "url_template": self.url_template,
            "url": self.url,
            "status": self.status,
            "content_type": self.content_type,
            "resp_len": self.resp_len,
            "path": self.path,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "ExchangeMeta":
        return cls(
            id=str(row["id"] or ""),
            ts=_int(row["ts"]),
            host=str(row["host"] or ""),
            method=str(row["method"] or ""),
            url_template=str(row["url_template"] or ""),
            url=str(row["url"] or ""),
            status=_int(row["status"]),
            content_type=str(row["content_type"] or ""),
            resp_len=_int(row["resp_len"]),
            path=str(row["path"] or ""),
        )


@dataclass(slots=True)
class HostCount:
    """一个主机 + 它的交换条数。对应 ``HostCount``。"""

    host: str = ""
    count: int = 0


@dataclass(slots=True)
class PageQuery:
    """``page()`` 的过滤条件与排序。对应 ``PageQuery``。

    每个过滤条件之间是 AND。空串表示跳过该条件;
    ``resp_min`` / ``resp_max`` 为 -1 表示不设界。
    """

    host: str = ""        # 主机子串
    method: str = ""      # 精确方法(大小写不敏感)
    query: str = ""       # 宽搜索框:元数据列 OR 抓到的正文
    body: str = ""        # 正文框:只搜抓到的请求/响应正文(全文索引)
    path: str = ""        # url_template 子串 —— 漏洞所在路径
    status: str = ""      # 精确码("404")或类别("4xx")
    resp_min: int = -1    # 响应长度下界
    resp_max: int = -1    # 响应长度上界
    sort: str = ""        # ts | status | resp_len(默认 ts)
    order: str = ""       # asc | desc(默认 desc)


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _clamp_page_size(size: int) -> int:
    """限制每页条数。对应 ``if size <= 0 || size > 500 { size = 100 }``。"""
    if size <= 0 or size > MAX_PAGE_SIZE:
        return DEFAULT_PAGE_SIZE
    return size


def fts_quote(term: str) -> str:
    """把词包成 FTS5 字符串字面量。对应 ``ftsQuote``。

    内部的双引号要**成对**转义 —— 这是 SQL 字符串字面量的规则,
    不是转义成 ``\\"``。

    例:``a" OR "*`` → ``"a"" OR ""*"``
    """
    return '"' + (term or "").replace('"', '""') + '"'


def fts_filter(term: str, fts_enabled: bool) -> tuple[str, Any, bool]:
    """构造全文匹配条件。对应 ``ftsFilter``。

    返回 ``(条件, 参数, ok)``。``ok=False`` 表示 FTS 服务不了这个词:

    - 这个构建没编译 FTS5(``fts_enabled=False``)
    - 少于 ``MIN_TRIGRAM``(3)个字符 —— trigram 分词器匹配不了

    调用方此时应退回到元数据 LIKE,而不是猜。
    """
    text = (term or "").strip()
    if not fts_enabled or len(text) < MIN_TRIGRAM:
        return "", None, False
    return "rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)", fts_quote(text), True


def status_filter(token: str) -> tuple[str, list[Any], bool]:
    """把状态标记转成 SQL 条件。对应 ``statusFilter``。

    - 精确码 ``"404"`` → ``status=?``
    - 类别 ``"4xx"`` → ``status>=? AND status<?``(整百区间)
    - 其它 → ``ok=False``
    """
    text = (token or "").strip().lower()
    if not text:
        return "", [], False

    if (
        len(text) == 3
        and "1" <= text[0] <= "5"
        and text[1] == "x"
        and text[2] == "x"
    ):
        base = int(text[0]) * 100
        return "status>=? AND status<?", [base, base + 100], True

    try:
        return "status=?", [int(text)], True
    except ValueError:
        return "", [], False


def _build_where(
    page_query: PageQuery, fts_enabled: bool
) -> tuple[str, list[Any]]:
    """把过滤条件拼成 ``WHERE`` 子句与参数。对应 ``page()`` 里的 ``add`` 闭包。"""
    clauses: list[str] = []
    args: list[Any] = []

    def add(condition: str, *values: Any) -> None:
        clauses.append(condition)
        args.extend(values)

    host = (page_query.host or "").strip()
    if host:
        add("host LIKE ?", f"%{host}%")

    method = (page_query.method or "").strip()
    if method:
        add("method=?", method.upper())

    path = (page_query.path or "").strip()
    if path:
        add("url_template LIKE ?", f"%{path}%")

    condition, values, ok = status_filter(page_query.status)
    if ok:
        add(condition, *values)

    if page_query.resp_min >= 0:
        add("resp_len>=?", page_query.resp_min)
    if page_query.resp_max >= 0:
        add("resp_len<=?", page_query.resp_max)

    keyword = (page_query.query or "").strip()
    if keyword:
        like = f"%{keyword}%"
        likes = [like] * 6
        cond, arg, fts_ok = fts_filter(keyword, fts_enabled)
        if fts_ok:
            # 元数据命中 OR 全文命中 —— 一个搜索框,召回最宽
            add(f"(({_META_LIKE}) OR {cond})", *likes, arg)
        else:
            add(f"({_META_LIKE})", *likes)

    body = (page_query.body or "").strip()
    if body:
        # 正文框只走全文索引,没有元数据兜底。词太短就直接跳过,
        # 而不是猜用户想搜什么 —— UI 会提示至少 3 个字符。
        cond, arg, fts_ok = fts_filter(body, fts_enabled)
        if fts_ok:
            add(cond, arg)

    if not clauses:
        return "", []
    return " WHERE " + " AND ".join(clauses), args


def search(
    connection: sqlite3.Connection,
    host: str = "",
    page: int = 0,
    size: int = 0,
) -> list[ExchangeMeta]:
    """按主机分页返回交换元数据(**永不返回正文**)。对应 ``Search``。"""
    page_size = _clamp_page_size(size)
    sql = f"SELECT {_SELECT_COLUMNS} FROM exchanges"
    args: list[Any] = []
    if host:
        sql += " WHERE host=?"
        args.append(host)
    sql += " ORDER BY ts DESC LIMIT ? OFFSET ?"
    args.extend([page_size, max(0, page) * page_size])

    rows = connection.execute(sql, args).fetchall()
    return [ExchangeMeta.from_row(row) for row in rows]


def page(
    connection: sqlite3.Connection,
    page_query: PageQuery | None = None,
    page: int = 0,
    size: int = 0,
    fts_enabled: bool = False,
) -> tuple[list[ExchangeMeta], int]:
    """返回一页交换元数据 + 命中总数。对应 ``Page``。

    ``total`` 是**整个过滤集合**的大小,不是当前页 —— UI 用它算总页数。
    """
    filters = page_query or PageQuery()
    page_size = _clamp_page_size(size)
    offset_page = max(0, page)

    where, args = _build_where(filters, fts_enabled)

    total_row = connection.execute(
        f"SELECT COUNT(*) AS n FROM exchanges{where}", args
    ).fetchone()
    total = _int(total_row["n"] if total_row is not None else 0)

    column = SORT_COLUMNS.get((filters.sort or "").strip().lower(), "ts")
    direction = "ASC" if (filters.order or "").strip().lower() == "asc" else "DESC"

    # 末尾追加 id DESC:让顺序成为全序,并列时翻页也稳定
    sql = (
        f"SELECT {_SELECT_COLUMNS} FROM exchanges{where} "
        f"ORDER BY {column} {direction}, id DESC LIMIT ? OFFSET ?"
    )
    rows = connection.execute(
        sql, [*args, page_size, offset_page * page_size]
    ).fetchall()
    return [ExchangeMeta.from_row(row) for row in rows], total


def assemble_raw(head: str, body: bytes | None, blob: str, total: int) -> str:
    """把一侧的原始 HTTP 文本拼回来:头、空行、正文。对应 ``assembleRaw``。

    溢出的正文显示内联预览 + blob 指针,这样读者能知道它是什么,
    并按哈希去取剩下的部分。
    """
    parts: list[str] = [head or "", "\n", (body or b"").decode("utf-8", "replace")]
    if blob:
        parts.append(f"\n…[truncated] @blob sha256:{blob} (len={total})")
    return "".join(parts)


@dataclass(slots=True)
class ExchangeDetailMeta:
    """``traffic_get`` 头部要用的录包元信息(截断/原始长度/协议/blob)。"""

    id: str = ""
    req_len: int = 0
    resp_len: int = 0
    req_total_len: int = 0
    resp_total_len: int = 0
    req_truncated: bool = False
    resp_truncated: bool = False
    req_blob: str = ""
    resp_blob: str = ""
    client_proto: str = "HTTP/1.1"
    target_proto: str = "HTTP/1.1"


def _head_length(head: str, name: str = "content-length") -> int:
    """从录下来的头里取一个数字头(老索引没有 exchange_meta 时的兜底)。"""
    try:
        lines = str(head or "").splitlines()
    except Exception:  # noqa: BLE001
        return 0
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip().lower() != name.lower():
            continue
        try:
            number = int(value.strip())
        except (TypeError, ValueError):
            return 0
        return number if number > 0 else 0
    return 0


def get_meta(
    connection: sqlite3.Connection, exchange_id: str
) -> ExchangeDetailMeta | None:
    """取一条交换的截断/原始长度/协议/blob 元信息。

    新记录直接读 ``exchange_meta``；老记录/旧索引没有该表时从
    ``req_head``/``resp_head`` 的 Content-Length 兜底推断。
    """
    row = connection.execute(
        """SELECT e.id,e.req_len,e.resp_len,b.req_head,b.resp_head,
                  b.req_blob,b.resp_blob
           FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id
           WHERE e.id=?""",
        (exchange_id,),
    ).fetchone()
    if row is None:
        return None

    req_len = _int(row["req_len"])
    resp_len = _int(row["resp_len"])
    detail = ExchangeDetailMeta(
        id=str(row["id"] or ""),
        req_len=req_len,
        resp_len=resp_len,
        req_total_len=req_len,
        resp_total_len=resp_len,
    )
    try:
        meta = connection.execute(
            """SELECT req_truncated,resp_truncated,req_total_len,resp_total_len,
                      client_proto,target_proto
               FROM exchange_meta WHERE id=?""",
            (exchange_id,),
        ).fetchone()
    except sqlite3.Error:
        meta = None

    if meta is not None:
        detail.req_truncated = bool(_int(meta["req_truncated"]))
        detail.resp_truncated = bool(_int(meta["resp_truncated"]))
        detail.req_total_len = _int(meta["req_total_len"]) or req_len
        detail.resp_total_len = _int(meta["resp_total_len"]) or resp_len
        detail.client_proto = str(meta["client_proto"] or "HTTP/1.1")
        detail.target_proto = str(meta["target_proto"] or "HTTP/1.1")
    else:
        detail.req_total_len = _head_length(str(row["req_head"] or "")) or req_len
        detail.resp_total_len = _head_length(str(row["resp_head"] or "")) or resp_len
        req_head = str(row["req_head"] or "").splitlines()
        if req_head:
            parts = req_head[0].split()
            if len(parts) >= 3 and parts[-1].upper().startswith("HTTP/"):
                detail.client_proto = parts[-1].upper()

    # 即使 exchange_meta 标记为 false，recorded < total 也必须是 truncated。
    detail.req_truncated = bool(detail.req_truncated or detail.req_total_len > req_len)
    detail.resp_truncated = bool(detail.resp_truncated or detail.resp_total_len > resp_len)
    detail.req_blob = str(row["req_blob"] or "")
    detail.resp_blob = str(row["resp_blob"] or "")
    return detail


def get(
    connection: sqlite3.Connection,
    traffic_dir: str,
    exchange_id: str,
) -> tuple[str, str]:
    """返回一条交换的完整请求/响应文本。对应 ``Get``。

    正文来自数据库;**老格式**(正文移到 SQLite 之前录的)行有非空
    ``path``,从磁盘目录读 —— 这样历史数据不用迁移也能看。

    异常 ``RuntimeError``(找不到 / 无正文)。
    """
    row = connection.execute(
        """SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,
                  b.resp_blob,e.req_len,e.resp_len
           FROM exchange_bodies b JOIN exchanges e ON e.id=b.id
           WHERE b.id=?""",
        (exchange_id,),
    ).fetchone()

    if row is not None:
        request = assemble_raw(
            str(row["req_head"] or ""),
            row["req_body"],
            str(row["req_blob"] or ""),
            _int(row["req_len"]),
        )
        response = assemble_raw(
            str(row["resp_head"] or ""),
            row["resp_body"],
            str(row["resp_blob"] or ""),
            _int(row["resp_len"]),
        )
        return request, response

    legacy = connection.execute(
        "SELECT path FROM exchanges WHERE id=?", (exchange_id,)
    ).fetchone()
    if legacy is None:
        raise RuntimeError(f"exchange {exchange_id} 不存在")

    rel = str(legacy["path"] or "")
    if not rel.strip():
        raise RuntimeError(f"exchange {exchange_id} 无正文记录")

    request = _read_text_or_empty(os.path.join(traffic_dir, rel, "request.http"))
    response = _read_text_or_empty(os.path.join(traffic_dir, rel, "response.http"))
    return request, response


def hosts(connection: sqlite3.Connection) -> list[HostCount]:
    """返回主机列表 + 各自条数,最近的在前。对应 ``Hosts``。

    SQL 里多选了 ``MAX(ts) AS last`` 用于排序,但不返回给调用方
    (对应 Go 里 ``Scan(&h.Host, &h.Count, &last)`` 后丢弃 ``last``)。
    """
    rows = connection.execute(
        """SELECT host, COUNT(*) AS n, MAX(ts) AS last
           FROM exchanges GROUP BY host ORDER BY last DESC"""
    ).fetchall()
    return [HostCount(host=str(row["host"] or ""), count=_int(row["n"])) for row in rows]


def count(connection: sqlite3.Connection) -> int:
    """返回交换总数。对应 ``Count``。"""
    row = connection.execute("SELECT COUNT(*) AS n FROM exchanges").fetchone()
    return _int(row["n"] if row is not None else 0)


def _read_text_or_empty(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


__all__ = [
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE_SIZE",
    "SORT_COLUMNS",
    "ExchangeMeta",
    "ExchangeDetailMeta",
    "HostCount",
    "PageQuery",
    "assemble_raw",
    "count",
    "fts_filter",
    "fts_quote",
    "get",
    "get_meta",
    "hosts",
    "page",
    "search",
    "status_filter",
]
#: ``traffic_search`` 默认每页条数。对应 Go ``query`` 里的默认值。
TOOL_SEARCH_DEFAULT_LIMIT = 3
#: ``traffic_search`` 每页最大条数。
TOOL_SEARCH_MAX_LIMIT = 10


def _go_split_host_port(raw: str) -> tuple[str, str] | None:
    """近似 Go ``net.SplitHostPort``:只在明确的 ``host:port`` 形态上成功。"""
    text = raw
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or not text[end + 1 :].startswith(":"):
            return None
        host = text[1:end]
        port = text[end + 2 :]
        return (host, port) if host and port else None
    if text.count(":") != 1:
        return None
    host, port = text.split(":", 1)
    return (host, port) if host and port else None


def normalize_search_host(raw: str) -> tuple[str, str]:
    """把 agent 手里的 host 归一成 ``(host, port)``。对应 ``normalizeSearchHost``。

    支持裸主机、``host:port``、``[ipv6]:port`` 与完整 URL;存储侧的 host 是
    ``URL.Hostname()``(不带端口),所以端口单独返回,由调用方用 URL authority
    约束,避免同一 IP 不同端口串包。
    """
    text = str(raw or "").strip()
    if not text:
        raise ValueError("host 为必填参数")
    host, port = "", ""
    if "://" in text:
        try:
            parts = urlsplit(text)
        except ValueError as exc:
            raise ValueError(f"无法解析 host：{text!r}") from exc
        if not parts.hostname:
            raise ValueError(f"无法解析 host：{text!r}")
        host = parts.hostname
        try:
            port = str(parts.port) if parts.port is not None else ""
        except ValueError as exc:
            raise ValueError(f"无法解析 host：{text!r}") from exc
    else:
        parsed = _go_split_host_port(text)
        if parsed is not None:
            host, port = parsed
        elif text.startswith("[") and text.endswith("]"):
            host = text[1:-1]
        else:
            host = text
    host = host.strip().strip("[]")
    if not host:
        raise ValueError(f"无法解析 host：{text!r}")
    if port:
        try:
            value = int(port)
        except ValueError as exc:
            raise ValueError(f"端口无效：{port!r}") from exc
        if value < 1 or value > 65535:
            raise ValueError(f"端口无效：{port!r}")
        port = str(value)
    return host.lower(), port


def tool_query(
    connection: sqlite3.Connection,
    host: str,
    contains: str = "",
    body_contains: str = "",
    page: int = 0,
    limit: int = 0,
    fts_enabled: bool = False,
) -> list[ExchangeMeta]:
    """``traffic_search`` 用的查询。对应 Go ``Traffic.query``。

    与 :func:`page` 的区别是**主机是精确匹配 + 端口约束**:

    - 存储的 ``host`` 是 URL 主机名(不含端口);端口用 URL authority 约束,
      所以同一 IP 上不同服务的流量不会串在一起(工具描述里的承诺)。
    - ``contains`` 只搜 URL / URL 模板;``body_contains`` 走全文索引,
      未启用索引或词太短时**报错**(而不是静默放宽),与 Go 一致。
    """
    if limit <= 0:
        limit = TOOL_SEARCH_DEFAULT_LIMIT
    if limit > TOOL_SEARCH_MAX_LIMIT:
        limit = TOOL_SEARCH_MAX_LIMIT
    if page < 0:
        page = 0

    host_name, port = normalize_search_host(host)
    where = " WHERE 1=1"
    args: list[Any] = []
    where += " AND host=?"
    args.append(host_name)
    if port:
        authority = f"[{host_name}]:{port}" if ":" in host_name else f"{host_name}:{port}"
        where += " AND (url LIKE ? OR url LIKE ? OR url LIKE ?)"
        args.extend(
            [
                f"%://{authority}/%",
                f"%://{authority}?%",
                f"%://{authority}",
            ]
        )
    contains = (contains or "").strip()
    if contains:
        where += " AND (url LIKE ? OR url_template LIKE ?)"
        args.extend([f"%{contains}%", f"%{contains}%"])
    body = (body_contains or "").strip()
    if body:
        condition, arg, ok = fts_filter(body, fts_enabled)
        if not ok:
            if not fts_enabled:
                raise RuntimeError("当前实例未启用全文索引，无法按正文搜索")
            raise RuntimeError(
                f"正文搜索关键词至少需要 {MIN_TRIGRAM} 个字符（当前 {len(body)} 个）"
            )
        where += " AND " + condition
        args.append(arg)

    sql = (
        "SELECT " + _SELECT_COLUMNS + " FROM exchanges" + where
        + " ORDER BY ts DESC LIMIT ? OFFSET ?"
    )
    args.extend([limit, page * limit])
    rows = connection.execute(sql, args).fetchall()
    return [ExchangeMeta.from_row(row) for row in rows]