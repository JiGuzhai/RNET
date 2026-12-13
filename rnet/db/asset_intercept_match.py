"""资产拦截规则的匹配/执行层。

``asset_intercept.py`` 只负责规则**存储**;这里把「目标资产」的域名/IP/URL 与
启用中的规则做**匹配**。agent 工具(add_intent / insert_assets)在下发意图或
插入资产前调用,命中则拒绝。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .asset_intercept import AssetInterceptRule
from .assets import Asset, AssetStore
from .db import DbError

_KIND_LABELS = {
    "exact_domain": "域名(全等)",
    "exact_ip": "IP(全等)",
    "exact_url": "URL(全等)",
    "fuzzy_domain": "域名(模糊)",
    "fuzzy_ip": "IP(模糊)",
    "fuzzy_url": "URL(模糊)",
    "cidr": "CIDR 网段",
}


def asset_intercept_kind_label(kind: str) -> str:
    """kind 的中文标签。"""
    return _KIND_LABELS.get(kind, kind)


def rule_reason(rule: AssetInterceptRule) -> str:
    """可读的命中原因。

    形如:命中资产拦截规则 [域名(模糊): .gov.cn]（备注）
    """
    text = f"命中资产拦截规则 [{asset_intercept_kind_label(rule.kind)}: {rule.pattern}]"
    note = (rule.note or "").strip()
    if note:
        text += f"（{note}）"
    return text


def _contains_case_insensitive(haystack: str, needle_lower: str) -> bool:
    return haystack != "" and needle_lower in haystack.lower()


def _ip_in_cidr(ip: str, network: Any) -> bool:
    try:
        parsed = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    try:
        return parsed in network
    except TypeError:
        return False


def match_one(
    rule: AssetInterceptRule, domains: list[str], ips: list[str], urls: list[str]
) -> tuple[str, bool]:
    """单条启用规则是否命中给定候选串,返回命中的具体值。"""
    pattern = (rule.pattern or "").strip()
    if not pattern:
        return "", False

    if rule.kind == "exact_domain":
        for domain in domains:
            if (domain or "").strip().lower() == pattern.lower():
                return domain, True
    elif rule.kind == "exact_ip":
        for ip in ips:
            if (ip or "").strip() == pattern:
                return ip, True
    elif rule.kind == "exact_url":
        for url in urls:
            if (url or "").strip() == pattern:
                return url, True
    elif rule.kind == "fuzzy_domain":
        lowered = pattern.lower()
        for domain in domains:
            if _contains_case_insensitive(domain, lowered):
                return domain, True
    elif rule.kind == "fuzzy_ip":
        for ip in ips:
            if ip and pattern in ip:
                return ip, True
    elif rule.kind == "fuzzy_url":
        lowered = pattern.lower()
        for url in urls:
            if _contains_case_insensitive(url, lowered):
                return url, True
    elif rule.kind == "cidr":
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return "", False
        for ip in ips:
            if _ip_in_cidr(ip, network):
                return ip, True
    return "", False


def match_asset_intercept_rules(
    rules: list[AssetInterceptRule], domains: list[str], ips: list[str], urls: list[str]
) -> tuple[AssetInterceptRule | None, str, bool]:
    """返回第一条命中的**启用**规则及命中值。"""
    for rule in rules:
        if not rule.enabled:
            continue
        hit, ok = match_one(rule, domains, ips, urls)
        if ok:
            return rule, hit, True
    return None, "", False


def intercept_candidates(asset: Asset) -> tuple[list[str], list[str], list[str]]:
    """提取一个已落库资产的 (domains, ips, urls) 候选串。

    URL 的 host 会被拆出并按 IP/域名归类,使"只带 URL"的服务类资产也能被
    域名/IP 规则命中。
    """
    domains: list[str] = []
    ips: list[str] = []
    urls: list[str] = []

    def add(target: list[str], value: str | None) -> None:
        text = (value or "").strip()
        if text:
            target.append(text)

    add(domains, getattr(asset, "domain", ""))
    add(domains, getattr(asset, "root_domain", ""))
    for item in getattr(asset, "bound_domains", None) or []:
        add(domains, item)
    add(ips, getattr(asset, "ip", ""))
    add(urls, getattr(asset, "url", ""))

    url = getattr(asset, "url", "") or ""
    if url:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        if host:
            try:
                ipaddress.ip_address(host)
                add(ips, host)
            except ValueError:
                add(domains, host)
    return domains, ips, urls


def intercept_label(asset: Asset) -> str:
    """资产的简短标识。"""
    if getattr(asset, "domain", ""):
        target = asset.domain
    elif getattr(asset, "url", ""):
        target = asset.url
    elif getattr(asset, "ip", ""):
        target = asset.ip
    else:
        target = f"#{asset.id}"
    return f"资产#{asset.id}[{asset.type}] {target}"


def has_enabled_rule(rules: list[AssetInterceptRule]) -> bool:
    """规则集里是否存在任一启用规则。"""
    return any(rule.enabled for rule in rules)


@dataclass(slots=True)
class AssetGateDecision:
    """「先拦截后允许」闸门对一组候选串的判定。"""

    allowed: bool = True
    reason: str = ""   # 被拒原因(不含资产标识);allowed=True 时为空


def evaluate_asset_gate(
    block_rules: list[AssetInterceptRule],
    allow_rules: list[AssetInterceptRule],
    domains: list[str],
    ips: list[str],
    urls: list[str],
) -> AssetGateDecision:
    """任务级闸门判定。

    1. 命中任一启用的 block 规则 → 拒绝;
    2. 否则若 allow 规则存在启用项且都不命中 → 拒绝(不在允许范围);
    3. 否则放行。

    ``allow_rules`` 为空或无启用项时,允许闸门**不生效**(即不启用白名单),
    避免"未配置允许规则"把所有资产挡掉。
    """
    rule, _hit, hit_ok = match_asset_intercept_rules(block_rules, domains, ips, urls)
    if hit_ok and rule is not None:
        return AssetGateDecision(allowed=False, reason=rule_reason(rule))
    if has_enabled_rule(allow_rules):
        _allow_rule, _value, allow_ok = match_asset_intercept_rules(
            allow_rules, domains, ips, urls
        )
        if not allow_ok:
            return AssetGateDecision(
                allowed=False, reason="不在任务允许(白名单)范围内，不允许测试"
            )
    return AssetGateDecision(allowed=True)


@dataclass(slots=True)
class AssetInterceptHit:
    """一个被闸门拒绝的资产。"""

    asset: Asset | None = None
    reason: str = ""

    def describe(self) -> str:
        """可读说明:资产信息 + 原因。"""
        if self.asset is None:
            return self.reason
        return f"{intercept_label(self.asset)} → {self.reason}"


def _store_list_asset_intercept_rules(self: AssetStore) -> list[AssetInterceptRule]:
    """透传给 *DB 的同名方法,让只持有 AssetStore 的调用方也能读规则。"""
    return self.db.list_asset_intercept_rules()


def _check_assets_intercept(
    self: AssetStore, task_id: int, ids: list[int]
) -> list[AssetInterceptHit]:
    """按 id 载入资产并逐个判定闸门,返回所有被拒的资产。

    拦截规则 = 全局 ∪ 任务级 block;允许规则 = 任务级 allow(仅本任务)。
    用全局 ``get_by_ids``(不受任务范围过滤)保证拦截不被 scope 削弱。
    """
    if not ids:
        return []
    block_rules = list(self.db.list_asset_intercept_rules())
    allow_rules: list[AssetInterceptRule] = []
    if task_id > 0:
        task_block, task_allow = self.task_intercept_rules_split(task_id)
        block_rules.extend(task_block)
        allow_rules = task_allow
    # 既无拦截规则、也无启用的允许规则 → 无需判定,全部放行
    if not block_rules and not has_enabled_rule(allow_rules):
        return []

    get_by_ids = getattr(self, "get_by_ids", None)
    if not callable(get_by_ids):
        raise DbError("get_by_ids 尚未翻译(assets.go)")
    assets = get_by_ids(ids)
    hits: list[AssetInterceptHit] = []
    for asset in assets:
        domains, ips, urls = intercept_candidates(asset)
        decision = evaluate_asset_gate(block_rules, allow_rules, domains, ips, urls)
        if not decision.allowed:
            hits.append(AssetInterceptHit(asset=asset, reason=decision.reason))
    return hits


AssetStore.list_asset_intercept_rules = _store_list_asset_intercept_rules  # type: ignore[attr-defined]
AssetStore.check_assets_intercept = _check_assets_intercept  # type: ignore[attr-defined]