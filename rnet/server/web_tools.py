"""Web 搜索与页面抓取工具。

对应 norma 的 ``tool/websearch.go`` 与 ``tool/webfetch.go``。两个工具都是**面向外部网络**
的，所以不是内核内置工具，而是由宿主装配（见 ``agent_tool_resolver``）。

- ``web_search``：按后端（``ddgs`` / ``brave-free`` / ``tavily``）搜索，只返回
  title / url / description 元数据，正文要靠 ``WebFetch`` 读。
- ``WebFetch``：抓取 HTTP(S) 页面并转成 Markdown；``extract=true`` 时额外输出
  注释、脚本、表单、链接、meta 等侦察信息。

工具名、描述、参数 schema 与 norma **逐字对齐**，因为模型是按那些描述来决定调不调的。
"""

from __future__ import annotations

import html as html_module
import json
import logging
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

import httpx

from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult

log = logging.getLogger(__name__)

#: ``web_search`` 的描述 —— 逐字对应 norma ``tool/websearch.go:78``。
WEB_SEARCH_DESCRIPTION = (
    "Search the web and return a ranked list of results (title, URL, description) — "
    "metadata only, up to 5 by default. Use WebFetch to read the full content of a "
    "specific URL. This makes an external network request."
)

#: ``WebFetch`` 的描述 —— 逐字对应 norma ``tool/webfetch.go:47``。
WEB_FETCH_DESCRIPTION = (
    "Fetches an HTTP(S) HTML page, documentation page, or API response and returns it "
    "as Markdown. Do not use this tool for static assets, including JavaScript, CSS, "
    "source maps, images, fonts, audio, or video—even if their URLs are found in a "
    "fetched page or explicitly requested. Fetch the owning page instead. Set "
    "`extract=true` to list comments, scripts, stylesheets, endpoints, forms, links, "
    "and meta tags. Listed asset URLs are for inspection only and must not be fetched. "
    "Large responses may be truncated. This makes an external network request."
)

WEB_SEARCH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "query": {"type": "string", "description": "The search query."},
        "limit": {
            "type": "integer",
            "description": "Maximum number of results to return (1-20). Default 5.",
            "minimum": 1,
            "maximum": 20,
        },
    },
    "required": ["query"],
}

WEB_FETCH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {
            "type": "string",
            "description": "The absolute http(s) URL to fetch. JS/CSS/static-asset suffix URLs are not allowed.",
        },
        "extract": {
            "type": "boolean",
            "description": (
                "When true, append a RECON section preserving HTML comments, "
                "<script src>, inline-script endpoints, forms/inputs (including hidden), "
                "links and meta tags. Default false."
            ),
        },
    },
    "required": ["url"],
}

# -- 搜索后端 ---------------------------------------------------------------
BACKEND_DDGS = "ddgs"
BACKEND_BRAVE = "brave-free"
BACKEND_TAVILY = "tavily"
#: 与 ARTEX 一致：不设后端时用 ddgs（无需 API key）。
DEFAULT_BACKEND = BACKEND_DDGS

SETTING_BACKEND = "web_search_backend"
SETTING_BRAVE_KEY = "brave_search_api_key"
SETTING_TAVILY_KEY = "tavily_search_api_key"
SETTING_ENABLED = "web_search_enabled"
SETTING_WEB_SEARCH_PROXY = "web_search_proxy"
SETTING_GLOBAL_PROXY = "global_proxy"

BRAVE_ENDPOINT = "https://api.search.brave.com/res/v1/web/search"
TAVILY_ENDPOINT = "https://api.tavily.com/search"
DDGS_ENDPOINT = "https://html.duckduckgo.com/html/"

#: 搜索的硬墙钟上限（norma ``webSearchRunner`` 里是 30s）。
SEARCH_TIMEOUT_SECONDS = 30.0
SEARCH_DEFAULT_LIMIT = 5
SEARCH_MAX_LIMIT = 20
#: 搜索输出上限（norma ``truncate(string(out), 50000)``）。
SEARCH_OUTPUT_LIMIT = 50_000

#: 抓取上限（norma ``maxFetchBytes = 2 << 20``）。
FETCH_TIMEOUT_SECONDS = 30.0
FETCH_MAX_BYTES = 2 << 20

#: 静态资源后缀 —— norma 明确禁止抓取这些，否则模型会把 JS/CSS 当页面读。
ASSET_SUFFIXES: tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".css", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".wav", ".ogg", ".mp4", ".webm", ".mov", ".avi",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z",
)

#: 抓取时带的请求头（部分站点没有 UA 会直接拒绝）。
_FETCH_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8",
}


# -- 依赖解析：从 server 上拿 db / traffic -----------------------------------
def _db_of(server: Any) -> Any:
    """从宿主对象上取 Database（可能是 ``.pg()`` / ``.db`` / ``.manager.pg``）。"""
    for attr in ("pg", "db"):
        getter = getattr(server, attr, None)
        if callable(getter):
            try:
                db = getter()
            except Exception:  # noqa: BLE001
                db = None
            if db is not None:
                return db
        elif getter is not None:
            return getter
    manager = getattr(server, "manager", None)
    if manager is not None:
        return getattr(manager, "pg", None) or getattr(manager, "db", None)
    return None


def _setting(db: Any, key: str) -> str:
    """读一个字符串设置；读不到返回空串。"""
    if db is None:
        return ""
    try:
        value, ok = db.get_setting(key)
    except Exception:  # noqa: BLE001
        return ""
    return str(value or "") if ok else ""


def _traffic_of(server: Any) -> Any:
    """取抓包服务（可能没有）。"""
    return getattr(server, "traffic", None)


#: httpx ``proxy=`` 允许的 scheme。httpx 0.28 要求代理必须是带 scheme 的完整 URL，
#: 而抓包服务的 ``proxy_addr`` 是裸 ``host:port``（如 ``127.0.0.1:8788``），直接用会报
#: ``Unknown scheme for proxy URL``。
ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5"})


def normalize_proxy(proxy: str) -> str:
    """把代理地址归一化成 httpx 能接受的 URL；非法值返回空串（= 直连）。

    - 空串 → ``""``
    - 无 scheme（``127.0.0.1:8788``）→ 补 ``http://``
    - 已带 ``http://`` / ``https://`` / ``socks5://`` → 原样
    - scheme 非法或没有主机（``bad://x``）→ 记一行 warning 并返回 ``""``，**不抛异常**

    注意不能用 ``urlsplit(...).scheme`` 判断"有没有 scheme"：``localhost:8788`` 和
    ``proxy.example.com:8080`` 会被解析成 scheme（scheme 允许点和数字），所以这里以
    ``://`` 是否存在为准。
    """
    raw = str(proxy or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
    except ValueError:
        parts = None
    scheme = (parts.scheme.lower() if parts is not None else "")
    if parts is None or scheme not in ALLOWED_PROXY_SCHEMES or not parts.netloc:
        log.warning(
            "[web] 忽略非法代理地址 %r: scheme=%r（不传 proxy，改为直连）", raw, scheme
        )
        return ""
    return candidate


def _search_proxy(db: Any) -> str:
    """搜索用的出口代理。

    ARTEX 有一个**独立**的 ``web_search_proxy``（只影响搜索后端，与记录流量的 MITM
    代理无关），空则直连。未设置时回落到 ``global_proxy``，避免用户配了全局出口
    却发现搜索直连。
    """
    own = _setting(db, SETTING_WEB_SEARCH_PROXY).strip()
    return normalize_proxy(own or _setting(db, SETTING_GLOBAL_PROXY).strip())


def _fetch_transport(server: Any, db: Any) -> dict[str, Any]:
    """``WebFetch`` 的 httpx.Client 参数。

    抓包开启时走 MITM 代理并信任它的 CA —— 这样抓来的页面会被录进流量证据，
    与 ARTEX 的 ``EnableWebFetch: true, WebFetchProxy: proxyAddr`` 语义一致。
    抓包关闭时退回 ``global_proxy`` 或直连。
    """
    opts: dict[str, Any] = {}
    traffic = _traffic_of(server)
    proxy = ""
    ca = ""
    if traffic is not None:
        try:
            proxy = str(getattr(traffic, "proxy_addr", "") or "")
            ca = str(getattr(traffic, "ca_cert_path", "") or "")
        except Exception:  # noqa: BLE001
            proxy = ca = ""
    if not proxy:
        proxy = _search_proxy(db)
        ca = ""
    proxy = normalize_proxy(proxy)
    if proxy:
        opts["proxy"] = proxy
    if ca:
        opts["verify"] = ca
    return opts


# -- DuckDuckGo -------------------------------------------------------------
def _ddgs_unescape(text: str) -> str:
    """DDG 结果里的 HTML 实体与标签清理（标题有 ``<b>`` 高亮）。"""
    plain = re.sub(r"<[^>]+>", "", text or "")
    plain = html_module.unescape(plain)
    return re.sub(r"\s+", " ", plain).strip()


def _ddgs_hop_link(href: str) -> str:
    """DDG 的结果链接是重定向（``/l/?uddg=<urlencoded>``），解出真实 URL。"""
    if not href:
        return ""
    parsed = urlparse(href)
    if parsed.path.startswith("/l/"):
        target = parse_qs(parsed.query).get("uddg", [""])[0]
        if target:
            return unquote(target)
    if href.startswith("//"):
        return "https:" + href
    if href.startswith("/"):
        return "https://duckduckgo.com" + href
    return href


def _search_ddgs(query: str, limit: int, proxy: str) -> list[dict[str, str]]:
    """抓 DuckDuckGo 的 HTML 结果页（无公开 API，与 norma 同样做法）。"""
    kwargs: dict[str, Any] = {
        "headers": _FETCH_HEADERS,
        "params": {"q": query, "kl": "wt-wt"},
        "timeout": SEARCH_TIMEOUT_SECONDS,
        "follow_redirects": True,
    }
    if proxy:
        kwargs["proxy"] = proxy

    try:
        with httpx.Client(**kwargs) as client:
            response = client.get(DDGS_ENDPOINT)
    except httpx.HTTPError as exc:
        raise RuntimeError(f"request failed: {exc}") from exc

    if response.status_code == 429:
        raise RuntimeError("DuckDuckGo is rate-limiting (HTTP 429); try again later")
    if response.status_code != 200:
        raise RuntimeError(f"HTTP {response.status_code}: {response.text[:200]}")

    out: list[dict[str, str]] = []
    for block in re.split(r'<div class="result(?![a-z_-])', response.text)[1:]:
        title_match = re.search(
            r'class="result__a"[^>]*href="([^"]*)"[^>]*>(.*?)</a>', block, re.S
        )
        if not title_match:
            continue
        url = _ddgs_hop_link(title_match.group(1))
        title = _ddgs_unescape(title_match.group(2))
        snippet_match = re.search(
            r'class="result__snippet[^"]*"[^>]*>(.*?)</a>', block, re.S
        )
        description = _ddgs_unescape(snippet_match.group(1)) if snippet_match else ""
        if not url and not title:
            continue
        out.append({"title": title, "url": url, "description": description})
        if len(out) >= limit:
            break

    if not out:
        raise RuntimeError("no results (anti-scraping page or the layout changed)")
    return out


# -- Brave ------------------------------------------------------------------
def _search_brave(
    api_key: str, query: str, limit: int, proxy: str
) -> list[dict[str, str]]:
    kwargs: dict[str, Any] = {
        "headers": {
            "Accept": "application/json",
            "X-Subscription-Token": api_key,
        },
        "params": {"q": query, "count": str(limit)},
        "timeout": SEARCH_TIMEOUT_SECONDS,
    }
    if proxy:
        kwargs["proxy"] = proxy

    try:
        with httpx.Client(**kwargs) as client:
            response = client.get(BRAVE_ENDPOINT)
    except httpx.HTTPError as exc:
        raise RuntimeError(f"request failed: {exc}") from exc

    if response.status_code == 401:
        raise RuntimeError("Brave rejected the API key (HTTP 401)")
    if response.status_code == 429:
        raise RuntimeError("Brave is rate-limiting (HTTP 429); try again later")
    if response.status_code != 200:
        raise RuntimeError(f"HTTP {response.status_code}: {response.text[:200]}")

    try:
        payload = response.json()
    except ValueError as exc:
        raise RuntimeError(f"response is not JSON: {exc}") from exc

    web = payload.get("web") if isinstance(payload, dict) else None
    rows = web.get("results") if isinstance(web, dict) else None
    out: list[dict[str, str]] = []
    for item in rows if isinstance(rows, list) else []:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "title": str(item.get("title") or ""),
                "url": str(item.get("url") or ""),
                "description": str(item.get("description") or ""),
            }
        )
        if len(out) >= limit:
            break
    return out


# -- Tavily -----------------------------------------------------------------
def _search_tavily(
    api_key: str, query: str, limit: int, proxy: str
) -> list[dict[str, str]]:
    kwargs: dict[str, Any] = {"timeout": SEARCH_TIMEOUT_SECONDS}
    if proxy:
        kwargs["proxy"] = proxy

    body = {
        "api_key": api_key,
        "query": query,
        "max_results": limit,
        "search_depth": "basic",
    }
    try:
        with httpx.Client(**kwargs) as client:
            response = client.post(TAVILY_ENDPOINT, json=body)
    except httpx.HTTPError as exc:
        raise RuntimeError(f"request failed: {exc}") from exc

    if response.status_code == 401:
        raise RuntimeError("Tavily rejected the API key (HTTP 401)")
    if response.status_code == 429:
        raise RuntimeError("Tavily is rate-limiting (HTTP 429); try again later")
    if response.status_code != 200:
        raise RuntimeError(f"HTTP {response.status_code}: {response.text[:200]}")

    try:
        payload = response.json()
    except ValueError as exc:
        raise RuntimeError(f"response is not JSON: {exc}") from exc

    rows = payload.get("results") if isinstance(payload, dict) else None
    out: list[dict[str, str]] = []
    for item in rows if isinstance(rows, list) else []:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "title": str(item.get("title") or ""),
                "url": str(item.get("url") or ""),
                "description": str(item.get("content") or item.get("description") or ""),
            }
        )
        if len(out) >= limit:
            break
    return out


def resolve_backend(db: Any) -> tuple[str, dict[str, str]]:
    """解析后端名与密钥。未知后端回落到 ddgs（不报错，避免工具整个不可用）。"""
    backend = (_setting(db, SETTING_BACKEND) or DEFAULT_BACKEND).strip().lower()
    keys = {
        SETTING_BRAVE_KEY: _setting(db, SETTING_BRAVE_KEY).strip(),
        SETTING_TAVILY_KEY: _setting(db, SETTING_TAVILY_KEY).strip(),
    }
    if backend not in (BACKEND_DDGS, BACKEND_BRAVE, BACKEND_TAVILY):
        backend = BACKEND_DDGS
    return backend, keys


def search(
    backend: str, keys: dict[str, str], query: str, limit: int, proxy: str = ""
) -> list[dict[str, str]]:
    """按后端分派搜索。异常 ``RuntimeError``（消息直接回给模型）。"""
    if backend == BACKEND_BRAVE:
        key = keys.get(SETTING_BRAVE_KEY, "")
        if not key:
            raise RuntimeError("backend brave-free requires a Brave Search API key")
        return _search_brave(key, query, limit, proxy)
    if backend == BACKEND_TAVILY:
        key = keys.get(SETTING_TAVILY_KEY, "")
        if not key:
            raise RuntimeError("backend tavily requires a Tavily API key")
        return _search_tavily(key, query, limit, proxy)
    return _search_ddgs(query, limit, proxy)


def web_search_available(db: Any) -> bool:
    """工具是否可用：显式关闭则不装配。"""
    if db is None:
        return True
    value = _setting(db, SETTING_ENABLED)
    if not value:
        return True
    return value.strip().lower() not in ("0", "false", "off", "no")


# -- WebFetch: HTML -> Markdown ---------------------------------------------
def _looks_like_asset(url: str) -> bool:
    """静态资源后缀的 URL 不允许抓（norma 的硬规则）。"""
    path = urlparse(url).path.lower()
    return any(path.endswith(suffix) for suffix in ASSET_SUFFIXES)


def _html_to_markdown(body: str) -> str:
    """HTML -> Markdown。用 html2text；没有就退化成去标签的纯文本。"""
    try:
        import html2text  # type: ignore[import-not-found]

        converter = html2text.HTML2Text()
        converter.ignore_links = False
        converter.ignore_images = True
        converter.body_width = 0
        text = converter.handle(body)
    except Exception:  # noqa: BLE001 - 退化路径比报错有用
        text = html_module.unescape(re.sub(r"<[^>]+>", "", body))
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _recon_section(body: str, base_url: str) -> str:
    """``extract=true`` 的侦察段：注释 / 脚本 / 表单 / 链接 / meta。"""
    try:
        from lxml import html as lxml_html
    except Exception:  # noqa: BLE001
        return ""

    try:
        tree = lxml_html.fromstring(body)
    except Exception:  # noqa: BLE001
        return ""

    lines: list[str] = ["", "## RECON", ""]

    comments: list[str] = []
    for token in body.split("<!--")[1:]:
        text = token.split("-->")[0].strip()
        if text:
            comments.append(re.sub(r"\s+", " ", text)[:500])
    if comments:
        lines.append("### Comments")
        lines.extend("- `" + c + "`" for c in comments[:50])
        lines.append("")

    scripts = [s for s in (el.get("src") for el in tree.iter("script")) if s]
    styles = []
    for el in tree.iter("link"):
        rel = el.get("rel") or []
        href = el.get("href")
        if href and any("stylesheet" in str(r).lower() for r in rel):
            styles.append(href)
    if scripts:
        lines.append("### Scripts")
        lines.extend("- `" + s + "`" for s in dict.fromkeys(scripts))
        lines.append("")
    if styles:
        lines.append("### Stylesheets")
        lines.extend("- `" + s + "`" for s in dict.fromkeys(styles))
        lines.append("")

    endpoints: list[str] = []
    for el in tree.iter("script"):
        if el.get("src"):
            continue
        text = el.text or ""
        endpoints.extend(re.findall(r"""["'](/[A-Za-z0-9_\-./]{2,120})["']""", text))
        endpoints.extend(
            re.findall(r"""["'](https?://[A-Za-z0-9_\-.:/]{6,160})["']""", text)
        )
    endpoints = [e for e in dict.fromkeys(endpoints) if not _looks_like_asset(e)]
    if endpoints:
        lines.append("### Endpoints found in inline scripts")
        lines.extend("- `" + e + "`" for e in endpoints[:100])
        lines.append("")

    forms = list(tree.iter("form"))
    if forms:
        lines.append("### Forms")
        for form in forms:
            action = form.get("action") or ""
            method = (form.get("method") or "get").upper()
            fields = []
            for field in form.iter("input", "textarea", "select"):
                name = field.get("name")
                if not name:
                    continue
                kind = field.get("type") or field.tag
                hidden = " (hidden)" if (field.get("type") or "").lower() == "hidden" else ""
                fields.append(name + ":" + str(kind) + hidden)
            lines.append(
                "- `" + method + " " + (action or base_url) + "` — "
                + (", ".join(fields) or "(no named fields)")
            )
        lines.append("")

    links = [a.get("href") for a in tree.iter("a") if a.get("href")]
    links = [l for l in dict.fromkeys(links) if not _looks_like_asset(l)]
    if links:
        lines.append("### Links")
        lines.extend("- `" + l + "`" for l in links[:200])
        lines.append("")

    metas = []
    for el in tree.iter("meta"):
        name = el.get("name") or el.get("property") or el.get("http-equiv")
        if name and el.get("content"):
            metas.append(str(name) + ": " + str(el.get("content"))[:200])
    if metas:
        lines.append("### Meta")
        lines.extend("- " + m for m in metas[:50])
        lines.append("")

    return "\n".join(lines).rstrip()


def fetch(url: str, extract: bool = False, *, transport: dict[str, Any] | None = None) -> str:
    """抓一个 URL 并返回 Markdown（抓取失败抛 ``RuntimeError``）。"""
    target = (url or "").strip()
    if not target:
        raise RuntimeError("Error: url must not be empty")
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        raise RuntimeError("Error: only absolute http(s) URLs are allowed")
    if _looks_like_asset(target):
        raise RuntimeError(
            "Error: refusing to fetch a static asset (JS/CSS/image/font/media). "
            "Fetch the owning page instead."
        )

    kwargs: dict[str, Any] = {
        "headers": _FETCH_HEADERS,
        "timeout": FETCH_TIMEOUT_SECONDS,
        "follow_redirects": True,
    }
    if transport:
        kwargs.update(transport)

    try:
        with httpx.Client(**kwargs) as client:
            with client.stream("GET", target) as response:
                if response.status_code >= 400:
                    raise RuntimeError(f"HTTP {response.status_code} for {target}")
                chunks: list[bytes] = []
                total = 0
                truncated = False
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > FETCH_MAX_BYTES:
                        truncated = True
                        break
                    chunks.append(chunk)
                raw = b"".join(chunks)
                content_type = response.headers.get("content-type", "")
                encoding = response.encoding or "utf-8"
    except httpx.HTTPError as exc:
        raise RuntimeError(f"request failed: {exc}") from exc

    if any(tag in content_type for tag in ("image/", "audio/", "video/", "font/")):
        raise RuntimeError("Error: refusing to fetch " + content_type + " content")

    try:
        text = raw.decode(encoding, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")

    lowered = content_type.lower()
    if "html" in lowered or text.lstrip().lower().startswith(("<!doctype html", "<html")):
        markdown = _html_to_markdown(text)
        if extract:
            markdown += _recon_section(text, target)
        if truncated:
            markdown += "\n\n[truncated: response exceeded 2 MiB]"
        return markdown

    return text


# -- CustomTool 包装 --------------------------------------------------------
def _make_web_search(server: Any, task_id: Any) -> Any:
    def run(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        query = str((payload or {}).get("query") or "").strip()
        if not query:
            return ToolResult.ok("Error: query must not be empty")
        try:
            limit = int((payload or {}).get("limit") or 0) or SEARCH_DEFAULT_LIMIT
        except (TypeError, ValueError):
            limit = SEARCH_DEFAULT_LIMIT
        limit = max(1, min(SEARCH_MAX_LIMIT, limit))

        backend, keys = resolve_backend(db)
        proxy = _search_proxy(db)
        try:
            results = search(backend, keys, query, limit, proxy)
        except RuntimeError as exc:
            return ToolResult.ok("Error searching web via " + backend + ": " + str(exc))
        except Exception as exc:  # noqa: BLE001 - 工具协议的最后兜底
            log.warning("[web_search] 未预期异常: %s", exc)
            return ToolResult.ok("Error searching web via " + backend + ": " + str(exc))

        out = json.dumps(
            {"backend": backend, "query": query, "results": results},
            ensure_ascii=False,
            indent=2,
        )
        return ToolResult.ok(out[:SEARCH_OUTPUT_LIMIT])

    return CustomTool(
        name="web_search",
        description=WEB_SEARCH_DESCRIPTION,
        input_schema=WEB_SEARCH_SCHEMA,
        fn=run,
    )


def _make_web_fetch(server: Any, task_id: Any) -> Any:
    def run(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        url = str((payload or {}).get("url") or "").strip()
        extract = bool((payload or {}).get("extract") or False)
        try:
            text = fetch(url, extract, transport=_fetch_transport(server, db))
        except RuntimeError as exc:
            return ToolResult.ok(str(exc))
        except Exception as exc:  # noqa: BLE001
            log.warning("[WebFetch] 未预期异常: %s", exc)
            return ToolResult.ok("Error fetching " + url + ": " + str(exc))
        return ToolResult.ok(text)

    return CustomTool(
        name="WebFetch",
        description=WEB_FETCH_DESCRIPTION,
        input_schema=WEB_FETCH_SCHEMA,
        fn=run,
    )


def web_tools(server: Any, task_id: Any = 0) -> list[CustomTool]:
    """构造 ``web_search`` + ``WebFetch``。搜索被显式关闭时只给 ``WebFetch``。"""
    tools: list[CustomTool] = []
    db = _db_of(server)
    try:
        if web_search_available(db):
            tools.append(_make_web_search(server, task_id))
    except Exception as exc:  # noqa: BLE001
        log.warning("[web] web_search 装配失败: %s", exc)
    try:
        tools.append(_make_web_fetch(server, task_id))
    except Exception as exc:  # noqa: BLE001
        log.warning("[web] WebFetch 装配失败: %s", exc)
    return tools


__all__ = [
    "WEB_SEARCH_DESCRIPTION",
    "WEB_FETCH_DESCRIPTION",
    "WEB_SEARCH_SCHEMA",
    "WEB_FETCH_SCHEMA",
    "web_tools",
    "web_search_available",
    "resolve_backend",
    "search",
    "fetch",
]