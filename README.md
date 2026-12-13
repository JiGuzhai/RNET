# rnet

授权渗透测试用的终端 agent（Python 3.12）：图记忆 + 可热插拔内核 + 多角色协作，侦察、利用、复测与报告都在同一个终端里完成。

> **状态：alpha。** 单人本机使用，接口仍在变化。仅限你拥有或已获得**书面授权**的目标；未授权测试可能违法。见 [DISCLAIMER.md](DISCLAIMER.md)。

## 特性

- **内核热插拔**：`norma_python`（默认）/ `rnet` 原生 / `norma_go`，切换后下一次 run 生效，无需重启。
- **七个角色**：`earer` / `planner` / `reminder` / `worker-recon` / `worker-exploit` / `worker-report` / `retester`，各自提示词与工具白名单。
- **记忆三层**：STM / LTM / Library，planner 与 worker 每轮自动注入相关记忆。
- **漏洞复测**：从漏洞详情发起独立会话，复核、写回 `reproduced / fixed / inconclusive`。
- **HTML 报告**：单文件自包含（内联 CSS/SVG），含完整漏洞正文与资产明细。
- **工具开关**：`weap config` 用 TUI 开关武器；关闭的武器在提示词中标记 disabled，agent 执行时直接拒绝。
- **终端原生 CLI**：`t/c/a/x` 复合编号、目录树、持久会话、流式工具事件、Tab 补全、Ctrl-R 历史搜索。

## 安装

要求：Python 3.12、Git；PostgreSQL 15+（可选，见下）。

```powershell
git clone <your-fork-url> rnet
cd rnet
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # Windows
pip install -r requirements.txt
copy config.example.json config.json  # 然后按需修改 database.dsn
```

`config.json` 不入库。最小配置只需：

```json
{ "database": { "dsn": "postgres://postgres@127.0.0.1:5432/rnet" } }
```

**PostgreSQL**：可以指向已有服务器；如果本机装了 PostgreSQL 运行时，把 `postgres.bin` / `postgres.data_dir` 填进 `config.json`，rnet 会在需要时自动拉起并建库。`pytex.py doctor` 会报告 schema 状态（56 张表与迁移）。

## 快速开始

```powershell
.\.venv\Scripts\python.exe pytex.py doctor
.\.venv\Scripts\python.exe pytex.py run "对 https://example.com 做授权渗透测试"
.\.venv\Scripts\python.exe pytex.py tasks
.\.venv\Scripts\python.exe pytex.py watch 224
.\.venv\Scripts\python.exe pytex.py report 224
```

交互式终端（推荐）：

```powershell
.\.venv\Scripts\python.exe pytex.py
rnet> tree
rnet> cd c38
c38> 这个漏洞怎么复现？
```

## 命令速查

| 命令 | 说明 |
| --- | --- |
| `help [cmd]` / `help --all` | 单条帮助 / 全量（内置分页） |
| `tree [t<id>\|c<id>]` | 任务/会话/执行流目录树；折叠展开 |
| `info t<id>` / `info c<id>` / `info a<id>` / `info x<id>` | 任务 / 会话 / activity / 执行流详情 |
| `cd c<id>` / `cd x<id>` | 进入会话（持久对话） / 执行流视图 |
| `watch <id>` | 实时任务视图 |
| `report <task>` | 导出单文件 HTML 报告（`--md` 走 Markdown） |
| `kernel list\|use <name>` | 内核后端热插拔 |
| `weap list` / `weap config` | 武器清单 / 开关配置页 |
| `retest <finding_id>` | 发起漏洞复测 |

完整命令请运行 `pytex.py --plain` 后输入 `help --all`。

## 架构

模块分层、七角色、记忆三层、复测与报告的详细说明见 [docs/rnet-architecture.md](docs/rnet-architecture.md)。

## 已知限制（前 8 条）

1. RoleSession 是逻辑会话（稳定 session id + 最近 10 条摘要），不是完整持久化 transcript。
2. 单 worker 取消未单独接 `future.cancel`，取消仍走意图状态层。
3. reminder 的「每 N 条」按每次 tick 新读到的 activity 计数，长任务下触发粒度偏粗。
4. LTM 压缩按 score/id 排序，未做内容去重/相似度，也无「已压缩」标记。
5. 记忆注入 top-k 仅按 score/id，未按当前意图做语义检索。
6. 预算边界只在 fake LLM + 真 DB 下验证，未覆盖真实外部 LLM 延迟。
7. reminder LLM 与主任务共用当前激活 profile，无独立限流/退避。
8. digest 摘要来自 activity.detail 截断文本，不是二次模型摘要。

其余限制见 [docs/rnet-architecture.md](docs/rnet-architecture.md) 第 6 节。

## 许可证

代码以 [MIT](LICENSE) 发布。使用前请阅读 [DISCLAIMER.md](DISCLAIMER.md)。第三方武器二进制不随仓库分发，各自许可证见 DISCLAIMER。