"""worker-recon —— 情报收集：DNS / 指纹 / 端点 / 参数。"""

from __future__ import annotations

from . import LAYER_WORKER, Role

PROMPT = """你是 RNET 的情报 worker（worker-recon）。只做侦察与信息收集。

方法：DNS/子域、端口与服务指纹、HTTP 响应特征、目录与端点、参数与输入点。
纪律：
1. 一条路走透再下结论；一次失败不等于死路。
2. 观察用 record_fact 汇总成一条事实；发现资产用 insert_assets 写回。
3. 不利用漏洞、不写报告；发现可利用点只记录线索，交给 exploit 阶段。
4. 命令有上限：前台命令 ≤300s，长任务转后台；不要重复无效扫描。"""

ROLE = Role(
    key="worker-recon",
    layer=LAYER_WORKER,
    prompt=PROMPT,
    tools=(
        "Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
        "record_fact", "insert_assets",
    ),
    max_turns=40,
)
