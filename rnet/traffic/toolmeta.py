"""流量工具的描述元数据(对应 ARTEX ``traffic/traffic.go`` 的描述常量)。

Python 的 ``traffic`` 包目前只翻译了录制存储 / 查询 / 归档 / 维护层,
``traffic_*`` **工具本体尚未实现**(``SeedToolMetas`` 也还没有对应物)。这里先把
ARTEX 的工具描述逐字保留,等工具层落地时直接作为 ``Description`` 使用 / 播种进
工具目录。
"""

from __future__ import annotations

#: ``traffic_search`` 的工具描述。**逐字**对应 ARTEX ``traffic/traffic.go`` 的
#: ``TrafficSearchDescription``(会持久化进工具目录,直接影响模型是否调用)。
TrafficSearchDescription = '查询记录代理已抓取的目标流量（必须指定 host；支持裸主机、主机:端口或完整 URL，可再按 URL 子串或正文关键词过滤）。指定端口时只返回该服务的流量，避免同一 IP 的不同端口串包。body_contains 会在已抓取的请求/响应头与正文中做全文搜索，支持任意子串和中文（至少 3 个字符）。仅返回极轻量索引(id/method/url/status/resp_len)，不含响应内容；结果非空后必须用 traffic_get 逐条核实请求/响应，再把确实支持当前漏洞的 ID 交给 bind_finding_traffic。默认只返回 3 条、每页最多 10 条；结果多时用 page 翻页。'

#: ``traffic_get`` 的工具描述。**逐字**对应 ARTEX ``traffic/traffic.go`` 的同名工具。
TrafficGetDescription = '按 id 取一条已抓流量的请求/响应原文（过大会截断）。配合 traffic_search 用，避免重复 curl。'

#: ``traffic_blob`` 的工具描述。**逐字**对应 ARTEX ``traffic/traffic.go`` 的同名工具。
TrafficBlobDescription = "分段读取超大请求/响应体的原文。traffic_get 里显示为 '…[truncated] @blob sha256:<hash>' 的部分即存放于此，把该 hash 传进来即可取完整内容。单次最多返回 8KB，用 offset 继续往后读（返回结果会给出总长度）。适合翻阅备份文件、源码泄露、大 JSON 导出等超过内联阈值的响应。"

__all__ = ["TrafficBlobDescription", "TrafficGetDescription", "TrafficSearchDescription"]
