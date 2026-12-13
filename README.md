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

### 依赖（全部必须）

| 组件 | 版本 | 说明 |
| --- | --- | --- |
| Python | 3.12+ | 运行环境；后续命令统一用 `.venv\Scripts\python.exe`（Windows）或 `.venv/bin/python`（Linux/macOS） |
| Git | 任意较新版本 | `git clone` |
| PostgreSQL | **15+** | 任务、记忆、报告全部落库；**没有数据库无法启动** |

> Python 版本低于 3.12、或 PostgreSQL 版本低于 15，安装步骤会失败。

### 1. 克隆仓库

```powershell
git clone <your-fork-url> rnet
cd rnet
```

### 2. 建虚拟环境并安装依赖

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Linux/macOS：

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` 里 Windows 专属包（`pywinpty` / `pyreadline3`）带环境标记
`; sys_platform == "win32"`，Linux/macOS 会自动跳过。

### 3. 配置数据库（二选一）

```powershell
copy config.example.json config.json     # Linux/macOS: cp
```

**方式 A：连接已有的 PostgreSQL 实例**（最常见）。填 `database.dsn`，密码示例：

```json
{
  "database": {
    "dsn": "postgres://postgres:你的密码@127.0.0.1:5432/rnet"
  }
}
```

> 示例文件里的 `postgres://postgres@127.0.0.1:5432/rnet` **不带密码**，只适用于
> `pg_hba.conf` 配了 `trust`（本地免密）的库。共享实例或生产库必须写密码。

**方式 B：本机安装 PostgreSQL，由 rnet 代管启动**。把安装目录的 `bin` 与数据
目录填进 `config.json`，连接失败时 rnet 会自动拉起实例并建库：

```json
{
  "database": {
    "dsn": "postgres://postgres:你的密码@127.0.0.1:5433/rnet"
  },
  "postgres": {
    "bin": "C:\\Program Files\\PostgreSQL\\15\\bin",
    "data_dir": "C:\\Program Files\\PostgreSQL\\15\\data",
    "port": 5433
  }
}
```

### 4. 初始化（探测数据库 + 建库 + 配 LLM）

```powershell
.\.venv\Scripts\python.exe first_setup.py
```

向导会：探测/拉起 PostgreSQL → 按 DSN 建库（默认 `rnet`）→ 建 schema 并执行
迁移 → 询问 LLM 名称/模型/端点/API key 并设为激活。已有 `config.json` 时可重复
运行改配置。

### 5. 安装武器（可选）

```powershell
.\.venv\Scripts\python.exe weap\install.py --help
.\.venv\Scripts\python.exe weap\install.py install --only httpx,ffuf,nmap --dry-run   # 只看下载地址/体积
.\.venv\Scripts\python.exe weap\install.py install --only httpx,ffuf,nmap
.\.venv\Scripts\python.exe weap\install.py doctor
```

不安装武器只有 Bash/curl 等基础能力，`weap list` 会显示 `missing`。体积参考
（Windows amd64；解压后）：

| 工具 | 压缩包 | 解压后 | 说明 |
| --- | --- | --- | --- |
| httpx | 18.6 MB | 53.0 MB | GitHub Release ZIP |
| ffuf | 4.5 MB | 10.4 MB | GitHub Release ZIP |
| nmap | 22.9 MB | 41.2 MB | nmap.org win32 zip（含 scripts/nselib） |
| impacket | — | 随 `.venv` | 走 pip（PyPI），不单独下载二进制 |

主机层工具（hydra / masscan / naabu）只登记、不自动下载，需自行安装并放入 PATH。

### 6. 自检

```powershell
.\.venv\Scripts\python.exe pytex.py doctor
```

期望输出：

```
tables: 56 expected / 56 present
missing tables: -
missing columns: -
migrations applied: 001_stopped_status, 002_direct_first_intent, 003_weapon_graph,
                    004_kernel_backend, 004_memory
```

迁移条数随版本增加（当前 5 条），只要 `missing tables/columns` 为 `-` 即正常。

### 7. 建任务并跑一轮

```powershell
.\.venv\Scripts\python.exe pytex.py new "https://example.com"
.\.venv\Scripts\python.exe pytex.py scope add <task_id> root_domain example.com
.\.venv\Scripts\python.exe pytex.py resume <task_id>
.\.venv\Scripts\python.exe pytex.py watch <task_id>
.\.venv\Scripts\python.exe pytex.py report <task_id>
```

交互式终端（推荐）：

```powershell
.\.venv\Scripts\python.exe pytex.py
rnet> new "https://example.com"
rnet> scope add <task_id> root_domain example.com
rnet> resume <task_id>
rnet> watch <task_id>
rnet> report <task_id>
```

> `scope add` 的 `<kind>` 取 `company / root_domain / subdomain / ip / cidr / icp / keyword`。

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