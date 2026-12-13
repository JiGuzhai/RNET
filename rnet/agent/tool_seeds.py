"""内置工具目录(播种用,对应 ``agent.BuiltinToolSeeds()``)。

只存元数据(key / 描述 / 默认绑定的 agent)。key 与 handler 死绑、UI 改不了;描述与
schema 可改,``len(schema)==0`` 时运行时回落到代码定义。由 ``tools/_gen_tool_seeds.py``
从 Go 源码生成,不要手改。"""

from __future__ import annotations

from typing import Any

from ..traffic.toolmeta import (
    TrafficBlobDescription,
    TrafficGetDescription,
    TrafficSearchDescription,
)

# 每个工具的默认 agent 绑定（代码里的初值；用户可以在 UI 改）
TOOL_SEEDS: list[dict[str, Any]] = [
    {
        "key": 'add_company_scope',
        "desc": '把域名/IP/CIDR/ICP备案/企业关键词加入某公司的【资产范围】——域名、网络和ICP会自动认领命中的资产，关键词只提供给Agent作为范围提示。\n公司名唯一：company 不存在则新建，已存在则复用(只把范围并进去)。\nscope 一行一条，系统自动识别：根域名 / URL / 单个 IP / CIDR 网段 / ICP备案 / 企业关键词。\n务必给 reason 说明归属依据(whois/证书/ASN 等)。\n护栏：拒绝裸 TLD 与过宽网段(IPv4前缀需为/16-/32、IPv6前缀需为/32-/128)，非法行会被跳过并在 errors 返回。',
        "agents": ['mainagent', 'planner'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'add_hint',
        "desc": '把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。',
        "agents": ['mainagent'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'add_intent',
        "desc": '生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。',
        "agents": ['mainagent', 'planner'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'add_task_scope',
        "desc": '把测试范围加入【本任务】——这是本任务的授权边界，也是资产测试覆盖度的分母。\nkind 支持：company(整个公司名下资产) / root_domain(整个根域，含所有子域) / subdomain(单个精确子域) / ip / cidr / icp / keyword。\n说明：worker 逐个碰到的主机会被系统【自动】加进范围(精确子域)；本工具用于【主动扩大】——把整个根域/整个公司纳入，或补充指定某子域/IP。\nvalue：company 传公司名或 id(公司须已存在)；root_domain/subdomain 传域名；ip/cidr 传 IP 或网段；icp/keyword 传备案号或企业关键词。\n务必给 reason 说明依据(可审计)。多条用 entries 数组。',
        "agents": ['mainagent', 'planner'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'get_worker_output',
        "desc": '取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。',
        "agents": ['mainagent', 'planner'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'get_worker_trace',
        "desc": '查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给最终结论）。三种用法：\n① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。',
        "agents": ['mainagent', 'planner', 'worker'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'goal_met',
        "desc": '【立即结束整个任务】——仅当你确认任务的【全部目标都已真正达成、整体收官】时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。⚠️它不是用来“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal 逐个证明目标；goal_met 只是绕过逐个证明、直接从全局收官的手段。',
        "agents": ['planner'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'graph_overview',
        "desc": '(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。',
        "agents": ['mainagent', 'planner'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'insert_assets',
        "desc": '批量登记新发现的资产，一次可混合多种类型（type 见枚举）。\n各类型必填字段：root_domain→domain；ip→ip（须为 IPv4/IPv6，非主机名）；subdomain→domain；app→app_name；service(HTTP)→url；service(非HTTP)→service_name+port（ip/domain 至少填一个）；endpoint→url+method。其余字段含义见各自说明。\nauth/technologies/params 为追加合并(append)，不覆盖原值。\n返回：{results:[{index,id,type}], errors:[{index,error}]}',
        "agents": ['mainagent', 'worker'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'kill_work',
        "desc": '终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。',
        "agents": ['planner'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'list_assets',
        "desc": '查询资产库：DSL 表达式搜索，或按 id/ids 直取；支持分页。只返回【本任务及直接关联任务】测试范围内的资产。\nDSL：field=value 模糊(ILIKE) | field==value 精确 | field!=value 排除 | 数字字段支持 > >= < <= | 裸词=全文模糊；AND/OR 组合(AND 优先级高)，可用括号分组。资产类型用独立 type 参数，不写进 DSL。\n未传 id/ids 时 dsl 必须非空（不允许无条件全量查询）。\n可用字段：domain(根/子/服务域名)、root_domain、ip、url、page_title、icp、service_name、app_name、method(如 GET/POST)、service_type(http|other)、record_type(如 A/CNAME)、technology(数组，=模糊 ==精确)、port/status_code/company_id(整数)。\n示例：status_code>=400 AND technology=shiro ；(port==80 OR port==443) AND technology=nginx',
        "agents": ['mainagent', 'planner', 'worker'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'list_companies',
        "desc": '列出资产库中的【企业/公司】及其资产范围(scope)与已归属资产数。用于查看有哪些公司、拿到 company_id（insert_assets 关联 app、list_assets 按 company_id 过滤时用）。可选 search 按公司名模糊过滤(不区分大小写)，留空返回全部。',
        "agents": ['planner'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'list_facts',
        "desc": '分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。',
        "agents": ['mainagent', 'planner'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'list_findings',
        "desc": '列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。',
        "agents": ['mainagent', 'planner', 'worker'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'list_goals',
        "desc": '列出本任务的目标节点及其状态（open/met），用于判断是否达成。',
        "agents": ['planner'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'list_untested_assets',
        "desc": '查询【本任务及直接关联任务】范围内、还没被事实锚点覆盖的资产（关联范围只读，供你自己判断要不要补测，不代替你决策）。\n可选按资产类型过滤：root_domain/subdomain/service/app/endpoint/ip。\n分页：page 从 1 起、page_size 默认 10。返回 {assets:[{id,type,label}], total, page, page_size}。仅任务上下文可用。',
        "agents": ['mainagent', 'planner'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'list_worker_traces',
        "desc": '【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。',
        "agents": ['mainagent', 'planner'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'node_detail',
        "desc": '按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets/asset_neighbors。',
        "agents": ['mainagent', 'planner', 'worker'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'prove_goal',
        "desc": '当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。',
        "agents": ['planner'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'record_fact',
        "desc": '把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括指纹/枚举等【正向结论】，和\'端口关闭\'/\'参数不可注入\'/\'未发现登录入口\'等【否定结论】。\n⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 {summary:\'识别了 X 站点的技术栈与响应特征\', detail:\'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..\'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n⚠️只写你在工具输出里【真实看到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n  · evidence=支撑本结论的【一行】关键证据（命令+最能证明的那一两行输出），**务必简洁**——细节已在 detail，这里不要再粘大段输出。\n  · confidence=observed（输出里直接看到）| inferred（据现象推断）。\n  · **否定类结论**（不可注入/端口关闭/未发现入口等）只写"观察 + 试探性读法"——陈述你实际看到什么，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（含只探一次、看起来像）标 inferred，确已穷尽且直接看到才标 observed。',
        "agents": ['mainagent', 'worker'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'report_finding',
        "desc": '记录确认的漏洞，用 evidence 提供命令输出、日志等可验证证据。任务上下文传当前 intent_id。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。',
        "agents": ['mainagent', 'planner', 'worker'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'search_all_worker_traces',
        "desc": '【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。已自动排除你自己这条意图的步骤（那些本就在你上下文里）。只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。',
        "agents": ['mainagent', 'planner', 'worker'],
        "readonly": True,
        "schema": {},
    },
    {
        "key": 'set_constraints',
        "desc": '给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。',
        "agents": ['mainagent'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'set_goals',
        "desc": '给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\nvulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。',
        "agents": ['mainagent'],
        "readonly": False,
        "schema": {},
    },
    {
        "key": 'steer_work',
        "desc": "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
        "agents": ['mainagent', 'planner'],
        "readonly": False,
        "schema": {},
    },
]

#: ARTEX ``traffic.SeedToolMetas()`` 播种的 3 个流量工具 —— **不在**
#: ``BuiltinToolSeeds()`` 里,但同样进工具目录、可被 UI 编辑/重绑。
#: 默认绑定取 ARTEX 迁移后的最终状态:worker(查包) + reporter(写报告前核实证据)。
TRAFFIC_TOOL_SEEDS: list[dict[str, Any]] = [
    {
        "key": "traffic_search",
        "desc": TrafficSearchDescription,
        "agents": ["worker", "reporter"],
        "readonly": True,
        "schema": {},
    },
    {
        "key": "traffic_get",
        "desc": TrafficGetDescription,
        "agents": ["worker", "reporter"],
        "readonly": True,
        "schema": {},
    },
    {
        "key": "traffic_blob",
        "desc": TrafficBlobDescription,
        "agents": ["worker", "reporter"],
        "readonly": True,
        "schema": {},
    },
]


def traffic_tool_seeds() -> list[dict[str, Any]]:
    """返回 traffic 工具的播种快照(对应 Go ``traffic.SeedToolMetas()``)。"""
    return [
        {
            "key": seed["key"],
            "desc": seed["desc"],
            "agents": list(seed["agents"]),
            "schema": dict(seed["schema"]),
        }
        for seed in TRAFFIC_TOOL_SEEDS
    ]


# 默认不给任何 agent 的工具（入目录但需手动绑）。保留空集合作为兼容出口；
# goal_met 不是手动绑定项，planner 默认必须拿到它。
DEFAULT_UNBOUND: set[str] = set()

#: 旧库里被历史 seed 留空、但代码已有 builder 的工具：启动时只补空绑定，
#: 绝不覆盖用户已经手工改过的非空绑定。fresh DB 由 TOOL_SEEDS 直接绑好。
TOOL_BINDING_BACKFILL: dict[str, list[str]] = {
    "goal_met": ["planner"],
    "list_worker_traces": ["mainagent", "planner"],
}


def tool_binding_backfill() -> dict[str, list[str]]:
    """返回旧库需要补绑的工具（仅空绑定会被补）。"""
    return {key: list(agents) for key, agents in TOOL_BINDING_BACKFILL.items()}


def builtin_tool_seeds() -> list[dict[str, Any]]:
    """返回内置工具的播种快照。

    与 Go 的 ``BuiltinToolSeeds()`` 一致：DEFAULT_UNBOUND 里的工具绑定为空列表。
    """
    out: list[dict[str, Any]] = []
    for seed in [*TOOL_SEEDS, *TRAFFIC_TOOL_SEEDS]:
        agents = [] if seed["key"] in DEFAULT_UNBOUND else list(seed["agents"])
        out.append(
            {
                "key": seed["key"],
                "desc": seed["desc"],
                "agents": agents,
                "schema": dict(seed["schema"]),
            }
        )
    return out


def tool_seed_by_key(key: str) -> dict[str, Any] | None:
    """按 key 找内置定义（重置用）。找不到返回 None。"""
    for seed in builtin_tool_seeds():
        if seed["key"] == key:
            return seed
    return None


__all__ = [
    "DEFAULT_UNBOUND",
    "TOOL_BINDING_BACKFILL",
    "TOOL_SEEDS",
    "TRAFFIC_TOOL_SEEDS",
    "builtin_tool_seeds",
    "tool_binding_backfill",
    "tool_seed_by_key",
    "traffic_tool_seeds",
]
