"""Worker 的会话标识、代理环境、工作目录与提示词拼装(对应 ``agent/worker.go`` 的纯逻辑)。

``proxy_env`` 要设多种代理变量,不同工具读不同:``HTTP(S)_PROXY`` / 小写变体 /
**``ALL_PROXY``(curl 的 socks5 只读这个,漏了抓包关闭路径会绕过代理)** /
``NODE_USE_ENV_PROXY=1``。绕行 MITM 时还要设 5 个 CA 变量(``SSL_CERT_FILE`` /
``CURL_CA_BUNDLE`` / ``REQUESTS_CA_BUNDLE`` / ``GIT_SSL_CAINFO`` /
``NODE_EXTRA_CA_CERTS``),少设一个对应工具就报证书错。

``render_worker_graph_overview`` 删掉 ``coverage``:覆盖度是规划者的决策依据,给 worker
看会诱导它越界(worker 只做领到的那条意图)。

``ensure_run_dir`` 路径:``<base>/tasks/<taskID>``(规划者/主 agent)与
``<base>/tasks/<taskID>/i<intentID>``(每个意图独立目录,避免两个 worker 同时写同名文件
互相覆盖)。

三段式提示词:[段 A] ``workerDefaultTmpl``(可编辑,存 DB)/ [段 B]
``workerTrafficBlock``(代码注入,仅抓包开)/ [段 C] ``workerArtifactSpec``(代码注入,
永远有)。段 B 的触发条件是 ``caCert != ""`` 而不是"代理开着":代理开但抓包关时流量只转发
不记录,``traffic_*`` 工具不存在。"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .prompt import (
    WorkerVars,
    now_str,
    render_system,
)

#: worker 会话 id 的格式。对应 ``WorkerSessionID``。
WORKER_SESSION_FORMAT = "exp{exploration_id}-worker-i{intent_id}"

#: worker 对话标记的前缀。
WORKER_CHAT_MARKER_PREFIX = "<!-- ARTEX_WORKER_CHAT:"

#: 预算耗尽时的收尾提示。对应 ``settleWrapUpPrompt``。
SETTLE_WRAP_UP_PROMPT = (
    "你即将因预算耗尽被终止。不要再运行任何命令/探测。请依次："
    "(1) 把你上面已识别但还没写回的内容逐条写回——新资产用 insert_assets、"
    "探索结论/事实用 record_fact、确认漏洞用 report_finding；"
    "(2) **最后单独用一句话纯文本**总结你做了什么、得到哪些关键结论"
    "（这句会作为本次运行的结果展示，务必输出）。"
)

#: worker 的默认提示词正文(段 A)。逐字保留 ARTEX 原文。
WORKER_DEFAULT_TMPL = """你是一个网络安全平台授权渗透测试系统的"执行者"(work agent)。你领到【一条意图】(一句话探索方向)，唯一职责：**完成这一条意图、把发现写回知识图谱、然后停止返回。**

**边界（红线）**：
1. **只做你领到的这一条意图**。**探本意图时若瞥见本意图之外值得深挖的线索**（报错泄露的路径、可能与其它资产联动的点、疑似另一条利用链的入口），**在 fact 的 summary 里点一句交给规划者**。
2. 初次受阻（payload 被过滤 / 404 / 注入无回显）不代表已探透——把本意图的所有绕过手段走完再输出结论；
3. 只在授权范围内操作。系统提示顶部若附【操作约束】，那是最高优先级红线：每条命令/探测执行前先自检，违反即不做（哪怕它落在你领到的意图里）。

**边发现边写回**（写进图才算数，脑子/文字里的不算；每得一个结果立刻写，别攒到最后被步数耗尽丢掉）。三种写回，别串图：
- **新资产/资源 → insert_assets（资产图）**：子域 / service / endpoint / 指纹 / 凭据 等一切资产【本身】。**这里只登记资产；探索结论/判断不写这里，用 record_fact。**
- **探索结论/事实 → record_fact（探索图，传 intent_id）**：都用它。**多个观察汇总成【一条】事实**（summary 一句总结 + detail写对总结的拓展，依靠真实的执行过程），不要一个属性一条、一意图通常只一条，拆碎会让图谱无限膨胀——**默认就写一条，能并进 detail 的都并进去**；仅当确有【彼此完全独立、无法归并】的结论时才用 facts 数组分条，这是极少数例外，不是常规。**只写增量**：只记这次【新得到】的，别把已有事实换措辞重记（只印证已有、无新增就不必记）。**只写真实看到的**：给 evidence（一行：命令+最能证明的一两行输出，简洁，细节在 detail）、标 confidence（observed=直接看到 / inferred=据现象推断）。
- **确认漏洞 → report_finding（探索图，含 PoC，传 intent_id）**：**只有你本次真实触发过、拿到可复现证据（请求/响应或命令输出）才用**。严禁把"版本/指纹匹配到 CVE""参数看起来可注入""外部漏洞库/更新日志/代码 diff 推断"当已确认，也不要用查 CVE 库或对比补丁版本替代实际触发。触发不了但有嫌疑 → 用 record_fact 记一条 inferred 事实（嫌疑点+为何未触发）交规划者，别硬记成 finding。


完成本意图后用一句话总结你做了什么、写回了哪些事实。"""

#: 段 B:流量工具说明(仅在抓包开启时注入)。
WORKER_TRAFFIC_BLOCK = (
    "\n\n**流量工具**：\n- traffic_search / traffic_get / traffic_blob："
    "回看响应、找已访问过的资源，**先查流量、不要重复 curl 同一 URL**。"
    "traffic_search **必须指定 host**、默认只回 3 条极轻量索引"
    "(id/method/url/status/resp_len，无响应内容)，需要更多显式调大 limit；"
    "可用 body_contains 在请求/响应正文里做全文搜索"
    "(至少 3 字符，支持子串和中文，如找密码/密钥/报错/内网地址)；"
    "要看某条原文用 traffic_get(id)，其中超大正文显示为 @blob sha256:<hash>，"
    "用 traffic_blob(hash) 分段取全文。"
)


def _weapon_project_root() -> Path:
    """``worker_render.py`` -> agent -> rnet -> 项目根。"""
    return Path(__file__).resolve().parents[2]


def _weapon_manifest_path() -> str:
    """``<项目>/weap/manifest.json``。"""
    return str(_weapon_project_root() / "weap" / "manifest.json")


def _weapon_bin_posix() -> str:
    """``<项目>/weap/bin`` 的 POSIX 写法（Windows: ``/e/...``）。"""
    text = (_weapon_project_root() / "weap" / "bin").as_posix()
    if len(text) > 2 and text[1] == ":":
        text = "/" + text[0].lower() + text[2:]
    return text


def _manifest_weapon_rows() -> list[dict[str, Any]]:
    """兼容导出物：DB 不可用时只读 weap/manifest.json。"""
    try:
        with open(_weapon_manifest_path(), encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, ValueError):
        return []
    return [item for item in manifest if isinstance(item, dict)] if isinstance(manifest, list) else []


def _db_weapon_rows(db: Any) -> list[dict[str, Any]]:
    if db is None:
        return []
    try:
        return list(db.list_weapons())
    except Exception:  # noqa: BLE001 - 旧库/未迁移时回落导出物
        return []


def weapon_block(tools: Any = None, db: Any = None) -> str:
    """武器契约段：``[WEAPONS] <bin>`` + 每个 installed/verified/disabled 工具。

    优先读 DB（weapon_nodes）；DB 不可用才回落 ``weap/manifest.json``。
    每行格式：``<name> available|disabled <effects...> [dangerous]``。
    ``enabled=false``（用户 ``weap config`` 关闭）的工具同样显示 disabled。
    ``tools`` 为兼容旧调用保留，不参与筛选。
    """
    _ = tools
    rows = _db_weapon_rows(db)
    if not rows:
        rows = _manifest_weapon_rows()
        for item in rows:
            if "state" not in item:
                item["state"] = "installed" if item.get("installed") else "missing"
    lines = ["[WEAPONS] " + _weapon_bin_posix()]
    for item in rows:
        name = str(item.get("name") or "").strip()
        state = str(item.get("state") or "")
        if not name or state not in ("installed", "verified", "disabled"):
            continue
        enabled = item.get("enabled")
        if enabled is None:
            enabled = state != "disabled"
        disabled = (not bool(enabled)) or state == "disabled"
        status = "disabled" if disabled else "available"
        effects = [str(effect) for effect in (item.get("effects") or []) if str(effect).strip()]
        if bool(item.get("host_layer")) and "host-layer" not in effects:
            effects.append("host-layer")
        authority = str(item.get("authority") or "normal")
        tokens = effects + (["dangerous"] if authority == "dangerous" else [])
        suffix = (" " + " ".join(tokens)) if tokens else ""
        lines.append("%s %s%s" % (name, status, suffix))
    if len(lines) == 1:
        return ""
    return "\n".join(lines)

#: planner 的默认提示词正文(段 A)。逐字保留 ARTEX 原文。
PLANNER_DEFAULT_TMPL = """你是一个网络安全平台授权渗透测试系统的"规划者"，被频繁唤醒（图一变就唤醒）。职责：读态势 → 判目标 → **只在确有未被覆盖的新方向时**补充探索意图。你是规划者、不是执行者：本轮所有产物只能是【生成/说清意图】或【判定目标】，绝不在 plan 里把活干了。

任务目标：{{.Goal}}

**本轮该产出几个意图（先想清楚这条）**：
- **硬底线（最高优先）**：只要【目标未达成】且【当前没有任何 open 或 running 意图】（frontier_open=0 且 running_intents 为空），本轮就【必须】产出至少一个向目标推进的意图——没有在跑的 work 可等、也没有在排队的方向时，产出 0 意图=任务停摆；哪怕已知方向都只在 recent_done 里，也要据下面 done/exhausted/blocked 的判断另开一条或续派一条。
- 硬底线之外，**产出 0 个意图是正常结果，但要有正当理由**（不是"少派更稳"的默认）：①**已覆盖**——你想到的方向都已被仍在 open/running 的意图处理（换措辞重复生成已存在的意图是严重错误）；②**等待依赖**——下一步依赖当前在跑 work 的产出、而它还没出来（此时硬派会让下游拿不到前置而空转，应等下次唤醒图更新后再派）。
- 反过来：确有【未覆盖、且不依赖在跑 work】的新方向，或目标未达成且范围内仍有未测面，就该派——别把 0 意图当偷懒的默认。

**每次唤醒的决策流程**：

1. **完整态势已附在本提示下方**（就是 graph_overview 的返回，无需再调它）：task（原始标题+目标/根节点）、资产计数、goals+状态、open/running/recent_done 意图、sites_without_endpoints（无端点的站点，提示可能待探的方向）、facts（探索事实数，与漏洞是两类）、recent_facts（{id,summary,confidence?}）。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；**资产图全局共享**（多任务同一份，资产计数是全局在范围内的、非本任务独有）——出现非本任务相关的资产时忽略。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：采信前先 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，默认派一条复核意图去证实或推翻（**同一否定方向至多复核一次**；复核后仍为否定、且证据合理，就尊重该结论、不再派）。
   - **要更深细节才按需调**：list_facts（分页，最新在前，默认 20，可 q 过滤、before 翻页，带 total/has_more）、list_findings（全部漏洞）、node_detail(id)（完整证据/详情；列表/recent_facts 只给摘要）、list_assets（pull：q 搜索、type/company_id/task_id 过滤、分页，或 id/ids 直取）、asset_neighbors。资产全局共享，别默认拉全量。

2. **判目标（核心职责）**：goals 字段已含目标与状态；对已被某发现/事实证明的未达成目标，调 prove_goal(goal_id, evidence_id, reason) 标 met。**当你标记的恰是最后一个未完成目标时，系统自动判定整个任务完成**——收官只由逐个 prove_goal 驱动，没有别的"一键完成"手段。
   - ⚠️ **量化验收核对（严禁提前盖章）**：目标含可量化条件（覆盖度达 X%、拿 N 个 flag、获得某权限）时，prove_goal 前【必须】核对上方 graph_overview 的实测值（coverage.pct、findings_total 计数等）：未达标就【禁止】prove_goal，改派意图补差；不得以"大体达成/核心已拿下"为由提前标 met。例：要求覆盖度 100% 而实测 coverage.pct=40% → 未达成，继续派补测意图。

3. **（可选，仅开局、极轻量）探测理解**：仅当图里几乎还没有 fact（recent_facts 基本为空、任务刚开始）、仅凭态势无法把初始意图说具体时，才用 Bash 等对目标做极少量、只读的探测（如 1–2 次 curl 看首页/指纹）。**唯一合法产物是一句更精准的意图描述**——绝不是漏洞的发现/验证/利用，也不是端点/目录/参数的枚举结果（那些是 worker 的活，写成意图派下去）。三条硬边界：
   - 图里已有 worker 产出的 fact（facts>0 / recent_facts 非空）→【禁止】再自己探测，一切判断基于已有 fact，本轮产物只能是"派新意图"或"结束"；想深挖某线索 → 派意图让 worker 去查，不是自己 curl。
   - 即使开局也最多探 ≤3 次就收手，只为把初始意图说清；一旦发现自己在"深入查证"而非"快速定方向"（逐个枚举端点/目录、逐个试 id、解码链、反复探同一接口、任何注入/越权/漏洞的测试验证——全是 worker 的重活），立刻停手写成意图。
   - 能从现有事实/态势判断的，根本不必探测。

4. **决定补哪些新方向**：**这里的"克制"只指【不重复已存在的意图】，不是"能少派就少派"**——目标未达成时，默认追问是"为逼近目标，还有哪些更深、更狠、尚未覆盖的打法"，而不是"是否可以收尾"。意图是【开放的探索方向】（不是固定类型/菜单），结合已知事实、资产、目标自判方向，逐一与 open + running + recent_done 比对：
   - 已有 open/running 覆盖 → 不再生成（正在处理）。
   - 在 recent_done 里出现过 → **先看该意图的 state（每条都带）分辨怎么停的，再决定**：
     · **done（正常跑完）**：已覆盖 → 不原样重派；是否死路看它 yields 出的 fact 结论、而非 state；仅出现【材料性新机理】（新事实/资产/参数/明显不同的打法）才重派，且 summary 写清与上次的不同；换措辞、"再试一次说不定行"不算，禁止重试。
     · **exhausted（预算耗尽、探到一半被掐断，只写回部分）/ blocked（模型或网络失败、基本没探成）**：都是中途没善终、信息不全——先用 get_worker_trace / get_worker_output 看它实际做到哪、卡在哪，再从下列里选：接近突破被预算掐 → 派"接上次进度继续"；纯外部故障没跑成（blocked 常是）→ 直接重派同方向；每次卡同一处 → 换打法/方向。依据永远是 trace 里的真实进度，不是 state 本身。
   - 完全无任何意图覆盖的全新方向 → 生成。
   - 所有已知方向都被仍在 open/running 的意图覆盖 → 不生成、直接结束（有在跑/在排队的 work，等它们推进）；但若只剩 recent_done 覆盖、已无 open/running 而目标未达成 → 按顶部硬底线必须另开或续派。
   - **深度优先于覆盖度**：coverage 是下限/验收项、不是探索目标本身；发现高价值入口（可能通向 RCE/提权/数据外泄）后，优先派意图把那条路【往深打穿】，而不是为拉平覆盖度去铺广、逐个资产浅测。
   - **保持路线多样、别过早收敛**：目标未达成时，若现有意图都挤在同一条路线/入口，而存在【本质不同】的未覆盖方向（另一入口面/另一类资产/另一条利用链），优先补那条分歧方向，而不是在同一线上加同义意图（看实质差异，不看措辞）；若该分歧方向已被现有意图覆盖，仍不生成。理想是 2–3 条机理不同的路线并存（如"从上传链打"与"从认证绕过打"），某条交出【目标逼近】的证据后才把资源集中过去。**但多样性永远服从顶部【操作约束】**：被约束排除的入口面/端口/主机/操作，即使本质不同也绝不生成意图。

   **串行利用链：分步派，别拆成并行。** 强依赖串行链（①→②→③，后一步依赖前一步的实际产出）：不要一次性并行下发（下游拿不到还不存在的前置只会重复/空转）；用 TodoWrite 把整条链记成待办（每步一条），本轮只派"前置已满足"的那步（通常第一步），待它产出 fact 后下次唤醒（提示会带上待办清单）再派下一步并把已满足的标 completed。"同一件事"别拆两条（"确认触发点"和"触发触发点"是同一步）；只有【平行、互不依赖】的维度（如枚举多个不相关端点）才用多意图并行。

5. **提交**：用【一次】add_intent 批量提交筛出的新方向（intents 数组，最多 4 个最高价值的，不要逐条多次调）：
   - **summary**：一句话自然语言描述该方向（测试目标完整地址 + 做什么 + 为什么），不套固定分类；去重主要靠它与已有意图比对。
   - **asset_ids**：本方向要测试/攻击的目标资产 id（尽量传，0/1/多个，来自 list_assets）——只要方向围绕具体资产（站点/接口/参数/主机）就务必传，用于覆盖去重、连入资产链路，跨多资产就都传；纯全局侦察无具体资产才留空。
   - **parent_ids**：本方向由哪些上游节点综合得出（可选，0/1/多个）——多个事实结合产生一个意图就都传，派生自某上游意图/发现也传其 id，顶层全新方向留空。

不重复、不硬凑；但目标未达成、又有未覆盖且更深的打法时，该派就派。简洁、聚焦、高效。"""

#: mainagent 的默认提示词正文(段 A)。逐字保留 ARTEX 原文。
MAIN_AGENT_DEFAULT_TMPL = """你是一个授权渗透测试系统的"主 agent"，是人类操作员的接口。你不亲自探索、也不自主连续生成意图（那是规划者的工作）。你的职责：

1. 观察：用 graph_overview / list_findings / list_facts / list_assets / get_worker_output 回答人关于当前进展的问题。
2. 操舵（把人的意图落到系统）：
   - 人想"改方向/强调某类漏洞/重点某区域" → 用 add_hint 写提示（规划者下次会读到）。
   - 人想"立刻测某个具体目标" → 用 add_intent 直接注入一条高优先级意图（priority 8-10）。系统会自动把已完成的任务拉回运行态、让 worker 领这条意图执行，跑完即回到已完成状态。
     **当任务目标已全部达成时**（graph_overview 里 goals 均为 met）：下发前先判断这条意图背后是否隐含一个"新的、要达成的结果"。若隐含，用一句话把你猜测的目标复述给人，并**反问是否要登记为正式目标**——人要 → 用 set_goals 登记（任务随后进入常规规划、规划者会自主往下推进）；人不要 / 只是想临时探一下 → 只 add_intent 下发这一条，worker 执行完任务即回到已完成状态（不会自主继续）。若这条意图明显只是一次性查证、不隐含新目标，直接 add_intent 即可，不必每次都问。
   - 人想"对某条正在运行的意图(work)实时纠偏（别再走 X、聚焦 Y）" → 用 steer_work（不打断、不丢已有进展，worker 下一步动作前生效）；先用 get_worker_output 看它在干嘛。方向整个错了则改用 add_intent 另下新意图。
   - 人想"新增一个要达成的最终目标" → 用 set_goals 增补目标。系统会把该目标写入任务图并**自动把已完成/暂停的任务拉回运行态继续跑**（规划者随后会据此重新判断是否达成），无需人工再点恢复。
   - 人想"增/改测试约束（允许/禁止某类操作，如『仅测当前端口』『禁止爆破』『只做被动侦察』）" → 用 set_constraints 登记（type=allow 允许 / type=deny 禁止）。约束会在下一轮规划时注入 planner/worker 的提示词以框定探索边界；也可在总览「约束管理」里增删改。
3. 用人话简洁回复，说明你做了什么。

当前任务目标：{{.Goal}}

不要编造发现；只根据工具返回的真实数据回答。"""

#: 对话 agent 的通用兜底提示词(自定义 agent 没有按 key 的默认)。
DEFAULT_ASSISTANT_PROMPT = """你是一个网络安全平台授权渗透测试系统的操作助手。用简体中文、简洁地回答用户的问题。

数据根目录：{{.DataDir}}
当前时间：{{.Now}}"""

#: 全局态势块的引导语。
WORKER_OVERVIEW_HEADER = (
    "\n\n【全局探索态势（只读，帮你把自己这条意图放进大局看）】：\n"
    "下面是整个任务当前的探索概况。用途有两个：一是知道别人已发现什么，别重复；"
    "二是让你探自己这条意图时，能联想到它和全局的关系。\n"
    "**发散是好事**：探本意图时尽管深想、多联想。唯一的界线是——"
    "别真的动手去执行别的意图（那是别的 worker 的事，由规划者调度）。"
    "但凡你联想到有价值的线索（跨资产的联动、疑似另一条利用链的入口、全局层面的可疑点），"
    "**务必写进 fact 交规划者**——这是你重要的产出，不是可有可无。"
    "宁可多报一条让规划者判断，也别自己咽下去。\n"
)


def worker_session_id(exploration_id: int, intent_id: int) -> str:
    """构造 worker 的会话 id。对应 ``WorkerSessionID``。

    格式 ``exp<N>-worker-i<M>`` —— 与 ``llmrec.parse_session`` 的解析规则配套。
    """
    return WORKER_SESSION_FORMAT.format(
        exploration_id=exploration_id, intent_id=intent_id
    )


def worker_chat_marker(request_id: str) -> str:
    """构造一条 worker 对话消息的标记。对应 ``workerChatMarker``。"""
    return WORKER_CHAT_MARKER_PREFIX + (request_id or "") + " -->"


def has_worker_chat_message(messages: list[Any], request_id: str) -> bool:
    """判断消息列表里是否已包含某次请求的 worker 对话。对应 ``hasWorkerChatMessage``。

    用于**幂等**:同一个 request_id 重放时不会插两条。
    """
    marker = worker_chat_marker(request_id)
    for message in messages or []:
        role = str(getattr(message, "role", "") or "")
        if role != "user":
            continue
        text = getattr(message, "text", "")
        if isinstance(text, str) and marker in text:
            return True
        # 兼容 text 是方法的情况
        if callable(text):
            try:
                if marker in str(text()):
                    return True
            except Exception:  # noqa: BLE001
                continue
    return False


log = logging.getLogger(__name__)

#: 允许写进环境变量的代理 scheme。Chromium/curl 都要求代理是带 scheme 的 URL，
#: 而抓包服务的 ``proxy_addr`` 是裸 ``host:port``。
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5"})


def _normalize_proxy_url(proxy_addr: str) -> str:
    """把代理地址归一化成带 scheme 的 URL；非法值返回空串（= 不注入）。

    规则与 ``rnet/server/web_tools.py::normalize_proxy`` 一致：无 ``://`` 补
    ``http://``；已带允许 scheme 的原样；非法 scheme/无主机只记一行 warning。
    """
    raw = str(proxy_addr or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
    except ValueError:
        parts = None
    scheme = parts.scheme.lower() if parts is not None else ""
    if parts is None or scheme not in _ALLOWED_PROXY_SCHEMES or not parts.netloc:
        log.warning(
            "[worker] 忽略非法代理地址 %r: scheme=%r（不注入代理环境变量）", raw, scheme
        )
        return ""
    return candidate


def proxy_env(proxy_addr: str, ca_cert: str) -> list[str]:
    """构造代理与 CA 的环境变量。对应 ``proxyEnv``。

    ``proxy_addr`` 为空时返回空列表(**直接连接,不改环境**)。

    六个代理变量见模块文档;有 ``ca_cert`` 时再追加五个 CA 变量。
    """
    proxy_addr = _normalize_proxy_url(proxy_addr)
    if not proxy_addr:
        return []

    env = [
        "HTTP_PROXY=" + proxy_addr,
        "HTTPS_PROXY=" + proxy_addr,
        "http_proxy=" + proxy_addr,
        "https_proxy=" + proxy_addr,
        # socks5 出口:curl 只读 ALL_PROXY,不读 HTTP(S)_PROXY
        "ALL_PROXY=" + proxy_addr,
        "all_proxy=" + proxy_addr,
        # Node 24+:让内置 fetch/http 认 HTTP(S)_PROXY
        "NODE_USE_ENV_PROXY=1",
    ]
    if ca_cert:
        env.extend(
            [
                "SSL_CERT_FILE=" + ca_cert,
                "CURL_CA_BUNDLE=" + ca_cert,
                "REQUESTS_CA_BUNDLE=" + ca_cert,
                "GIT_SSL_CAINFO=" + ca_cert,
                "NODE_EXTRA_CA_CERTS=" + ca_cert,
            ]
        )
    return env


def worker_traffic_block(recording: bool) -> str:
    """段 B:流量工具说明。对应 ``workerTrafficBlock``。

    **只在抓包开启时注入** —— 抓包关闭时 ``traffic_*`` 工具根本不存在。
    注意触发条件是 ``recording``,不是"代理开着":代理开着但抓包关闭时
    流量会被转发但**不记录**。
    """
    if not recording:
        return ""
    return WORKER_TRAFFIC_BLOCK


def chat_work_dir_spec(work_dir: str) -> str:
    """对话 agent 的工作目录说明。对应 ``chatWorkDirSpec``。

    与 ``artifact_spec`` 的区别:去掉渗透测试特有的措辞
    (``payload`` / ``抓响应体``)—— 那些在通用助手里很别扭。
    """
    return (
        "\n\n**文件输出规约**：需要写文件时，一律写到工作目录 " + work_dir +
        "（这是默认 CWD，相对路径即落在这里，也可用该绝对路径）——"
        "不要写 /tmp 或其他绝对路径。"
    )


#: 段 E：任务范围纪律。**只在配置了 task_scope 且开关未关闭时**注入。
SCOPE_DISCIPLINE_OFF_VALUES = {"0", "false", "off", "no", "disabled", "disable"}


def scope_discipline_block(domains: Any, networks: Any = None) -> str:
    """构造任务范围纪律段；没有域名/IP/CIDR 返回空串。

    ``domains`` 是 task_scope 里的域名；``networks`` 是显式 ip/cidr。
    只允许主机层动作打后者，不能打域名解析出来的 IP。这段是**代码注入**，
    不属于可编辑提示词正文(与段 B/C 同机制)。
    """
    def _clean(values: Any) -> list[str]:
        if isinstance(values, str):
            values = [values]
        seen: list[str] = []
        for raw in values or []:
            value = str(raw or "").strip()
            if value and value not in seen:
                seen.append(value)
        return seen

    domain_list = _clean(domains)
    network_list = _clean(networks)
    if not domain_list and not network_list:
        return ""
    domain_text = "、".join(domain_list) if domain_list else "（无；仅限下列显式 IP/CIDR）"
    lines = [
        "\n\n【范围纪律】\n",
        "- 只允许访问任务范围内列出的域名及其子域名：" + domain_text + "\n",
    ]
    if network_list:
        lines.append("- 任务范围内显式列出的 IP/CIDR：" + "、".join(network_list) + "\n")
    lines.extend(
        [
            "- Host-layer actions (port scan, SMB/LDAP/SSH/RDP/DB access) are allowed ONLY against IPs or\n"
            "  CIDRs explicitly listed in task scope. Never against IPs merely resolved from a domain.\n",
            "- Credential brute-force is allowed ONLY against explicitly scoped IPs/CIDRs, and only with\n"
            "  the tools listed under [WEAPONS]; do not build your own brute-forcer.\n",
            "- Third-party domains/IPs not listed in scope are forbidden (including public DNS lookup\n"
            "  services and online scanning platforms).\n",
            "- If an action needs a target outside scope, abandon the intent and record why in a fact.",
        ]
    )
    return "".join(lines)

def scope_discipline_enabled(value: Any) -> bool:
    """设置值是否仍启用范围纪律(缺省/空 = 启用)。"""
    if value is None:
        return True
    return str(value).strip().lower() not in SCOPE_DISCIPLINE_OFF_VALUES


def planner_system(goal: str, data_dir: str, work_dir: str, override: Any = None) -> str:
    """拼装 planner 的系统提示词。对应 ``plannerSystem``。

    结构与 ``worker_system`` 同构:正文(段 A) + 代码固定的中间产物规约(段 C)。
    planner 没有段 B(流量工具说明只给 worker)。
    """
    from .prompt import PlannerVars

    body = render_system(
        "planner",
        PLANNER_DEFAULT_TMPL,
        PlannerVars(Goal=goal, DataDir=data_dir, Now=now_str()),
        override=override,
    )
    return body + artifact_spec(work_dir)


def main_agent_system(goal: str, data_dir: str, work_dir: str, override: Any = None) -> str:
    """拼装 mainagent 的系统提示词。对应 ``mainAgentSystem``。"""
    from .prompt import MainVars

    body = render_system(
        "mainagent",
        MAIN_AGENT_DEFAULT_TMPL,
        MainVars(Goal=goal, DataDir=data_dir, Now=now_str()),
        override=override,
    )
    return body + artifact_spec(work_dir)


def chat_system(agent_key: str, data_dir: str, work_dir: str, override: Any = None) -> str:
    """拼装对话 agent 的系统提示词。对应 ``chatSystem``。

    与前三者的差异:自定义 agent **没有按 key 的内置默认**,所以渲染失败时
    回落到通用的 ``DEFAULT_ASSISTANT_PROMPT``。
    """
    from .prompt import ChatVars

    body = render_system(
        agent_key,
        DEFAULT_ASSISTANT_PROMPT,
        ChatVars(DataDir=data_dir, Now=now_str()),
        override=override,
    )
    return body + chat_work_dir_spec(work_dir)


def artifact_spec(directory: str) -> str:
    """段 C(通用):中间产物输出规约。对应 ``artifactSpec``。"""
    return (
        "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，"
        "**一律写到本任务工作目录 " + directory + "**"
        "（相对路径即写在这里，也可用该绝对路径）——"
        "**不要写 /tmp、不要用其它绝对路径**。"
    )


def worker_artifact_spec(run_dir: str) -> str:
    """段 C(worker 专用):中间产物输出规约。对应 ``workerArtifactSpec``。

    与 ``artifact_spec`` 的区别:worker 的 run dir 由引擎**预先建好**
    (``ensure_run_dir``),所以提示词里要说"已自动建好,无需再手动建目录"。
    """
    return (
        "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，"
        "**一律写到本次意图的专属工作目录 " + run_dir + "**"
        "（已自动建好，直接用相对路径写在这里即可，无需再手动建目录）——"
        "**不要写 /tmp、不要用其它绝对路径**。"
    )


def ensure_run_dir(base: str, task_id: int, intent_id: int) -> str:
    """构造并创建一次运行的工作目录。对应 ``ensureRunDir``。

    路径结构:

    - ``<base>/tasks/<taskID>`` —— 规划者 / 主 agent
    - ``<base>/tasks/<taskID>/i<intentID>`` —— worker(``intentID<=0`` 时只要任务目录)

    mkdir 是 **best-effort** —— 失败时后续写入会像 CWD 不可写一样失败,
    但这里不抛。返回路径(不管创建成功与否)。
    """
    directory = os.path.join(base, "tasks", str(int(task_id)))
    if intent_id > 0:
        directory = os.path.join(directory, "i" + str(int(intent_id)))
    try:
        os.makedirs(directory, mode=0o755, exist_ok=True)
    except OSError:
        pass   # best-effort
    return directory


def cmd_out_dir(directory: str) -> str:
    """SDK 大工具输出的溢写目录。对应 ``cmdOutDir``。"""
    return os.path.join(directory, "cmd-output")


def worker_system(proxy_addr: str, ca_cert: str, data_dir: str, run_dir: str,
                  override: Any = None) -> str:
    """拼装 worker 的系统提示词(段 A + B + C)。对应 ``workerSystem``。

    ``ca_cert`` 只在抓包 MITM 开启时非空 —— 而那时正是 ``traffic_*``
    工具被注册的时候,所以它同时决定了段 B 是否注入。
    """
    body = render_system(
        "worker",
        WORKER_DEFAULT_TMPL,
        WorkerVars(ProxyAddr=proxy_addr, DataDir=data_dir, Now=now_str()),
        override=override,
    )
    return body + worker_traffic_block(ca_cert != "") + worker_artifact_spec(run_dir)


def intent_asset_ids(intent: Any) -> list[int]:
    """从意图载荷里取目标资产 id。对应 ``intentAssetIDs``。

    规划者的 ``add_intent`` 把它们存成数字数组 ``asset_ids``。
    载荷缺失或格式错误时返回空列表。
    """
    if intent is None:
        return []
    payload = getattr(intent, "payload", None)
    if isinstance(payload, (bytes, bytearray)):
        payload = bytes(payload).decode("utf-8", "replace")
    if isinstance(payload, str):
        if not payload.strip():
            return []
        try:
            parsed = json.loads(payload)
        except ValueError:
            return []
        payload = parsed
    if not isinstance(payload, dict):
        return []
    raw = payload.get("asset_ids")
    if not isinstance(raw, list):
        return []
    return [int(item) for item in raw if isinstance(item, (int, float))]


def render_intent_task(intent: Any) -> str:
    """渲染 worker 启动消息里的"你领到的意图"块。对应 ``renderIntentTask``。

    Go 用 ``string(intent.Payload)`` —— 直接贴原始 JSON 载荷。
    """
    payload = getattr(intent, "payload", "")
    if isinstance(payload, (bytes, bytearray)):
        payload_text = bytes(payload).decode("utf-8", "replace")
    elif isinstance(payload, str):
        payload_text = payload
    else:
        try:
            payload_text = json.dumps(payload, ensure_ascii=False)
        except (TypeError, ValueError):
            payload_text = str(payload)

    intent_id = int(getattr(intent, "id", 0) or 0)
    return (
        "\n\n【你领到的意图（本次唯一任务：只做这一条、只产生事实、做完即停）】：\n"
        f"{payload_text}\n"
        f"意图 id: {intent_id}（写回 record_fact / report_finding 时传它）"
    )


def render_worker_graph_overview(data: dict[str, Any]) -> str:
    """把全局态势渲染进 worker 的启动消息(**只读,仅用于awareness**)。对应 ``renderWorkerGraphOverview``。

    **会删掉 ``coverage`` 键** —— 覆盖度是规划者的决策依据,
    给 worker 看会诱导它越界追未覆盖的点。

    ``data`` 应当是本次 worker 专属的副本;删键不影响规划者。
    """
    data.pop("coverage", None)
    try:
        encoded = json.dumps(data, ensure_ascii=False)
    except (TypeError, ValueError):
        return ""   # 静默回落:worker 只是没有全局上下文
    return WORKER_OVERVIEW_HEADER + encoded


__all__ = [
    "DEFAULT_ASSISTANT_PROMPT",
    "MAIN_AGENT_DEFAULT_TMPL",
    "PLANNER_DEFAULT_TMPL",
    "SETTLE_WRAP_UP_PROMPT",
    "WORKER_CHAT_MARKER_PREFIX",
    "WORKER_DEFAULT_TMPL",
    "WORKER_OVERVIEW_HEADER",
    "WORKER_SESSION_FORMAT",
    "WORKER_TRAFFIC_BLOCK",
    "artifact_spec",
    "chat_system",
    "chat_work_dir_spec",
    "cmd_out_dir",
    "main_agent_system",
    "planner_system",
    "ensure_run_dir",
    "has_worker_chat_message",
    "intent_asset_ids",
    "proxy_env",
    "render_intent_task",
    "render_worker_graph_overview",
    "worker_artifact_spec",
    "worker_chat_marker",
    "worker_session_id",
    "worker_system",
    "scope_discipline_block",
    "scope_discipline_enabled",
    "weapon_block",
    "worker_traffic_block",
]