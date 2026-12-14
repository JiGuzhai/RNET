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
>
> 仓库放在 **exFAT / 网络盘**（不记录文件所有权的文件系统）时，git 会报
> `dubious ownership`，之后任何 git 命令都被拒。一次性放行：
>
> ```powershell
> git config --global --add safe.directory <仓库绝对路径>
> ```

### 1. 克隆仓库

```powershell
git clone https://github.com/JiGuzhai/RNET.git rnet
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

> `config.json` 必须是 **UTF-8 无 BOM**。Windows PowerShell 5.1 的
> `Set-Content -Encoding utf8` / `Out-File` 默认会写 BOM，rnet 会把它当成空配置
> 并报「未提供 database」。用 PowerShell 7 的 `-Encoding utf8NoBOM`、或记事本
> 「另存为 → UTF-8（无 BOM）」、或直接用编辑器手写都可以。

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

**方式 B：本机安装 PostgreSQL，由 rnet 代管启动**。把 **`postgres.exe` 的完整
路径**与数据目录填进 `config.json`，连接失败时 rnet 会自动拉起实例并建库：

```json
{
  "database": {
    "dsn": "postgres://postgres:你的密码@127.0.0.1:5433/rnet"
  },
  "postgres": {
    "bin": "C:\\Program Files\\PostgreSQL\\15\\bin\\postgres.exe",
    "data_dir": "C:\\Program Files\\PostgreSQL\\15\\data",
    "port": 5433
  }
}
```

> `postgres.bin` 要填到 **`postgres.exe` 文件**，不是 `bin` 目录。
>
> - 正确：`C:\Program Files\PostgreSQL\15\bin\postgres.exe`
> - 错误：`C:\Program Files\PostgreSQL\15\bin`（目录）
>
> 填目录时 rnet 不会自动拉起实例（会静默跳过），表现为连不上库。

### 4. 初始化（配置 LLM；建库可选）

```powershell
.\.venv\Scripts\python.exe first_setup.py
```

这一步主要是**配置 LLM**：询问名称/模型/端点/API key 并设为激活；已有
`config.json` 时可重复运行改配置。建库不是必需——只要 `config.json` 里
`postgres` 段与 DSN 端口一致，`pytex.py doctor` 会自动建库并执行迁移。

### 5. 安装武器（可选）

```powershell
.\.venv\Scripts\python.exe weap\install.py --help
.\.venv\Scripts\python.exe weap\install.py install --only httpx,ffuf,nmap --dry-run   # 只看下载地址/体积
.\.venv\Scripts\python.exe weap\install.py install --only httpx,ffuf,nmap
.\.venv\Scripts\python.exe weap\install.py doctor
```

Linux/macOS：

```bash
.venv/bin/python weap/install.py --help
.venv/bin/python weap/install.py install --only httpx,ffuf,nmap
.venv/bin/python weap/install.py doctor
```

> 尚未配置 LLM 时，`weap` 相关命令也会先打印 `[!] 未配置 LLM：…` 到 stderr ——
> 这是启动体检的提示，不影响 `weap list` / `weap doctor` / `weap install` 正常使用。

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

推荐**一次性跑到底**（建任务并跟随到结束，最适合新用户）：

```powershell
.\.venv\Scripts\python.exe pytex.py run "对 https://example.com 做授权渗透测试"
```

分步控制也可以：

```powershell
.\.venv\Scripts\python.exe pytex.py new "https://example.com"
.\.venv\Scripts\python.exe pytex.py scope add <task_id> root_domain example.com
.\.venv\Scripts\python.exe pytex.py resume <task_id>      # 非交互 CLI 下会跟随到终态；Ctrl-C 只脱离，不停止任务
.\.venv\Scripts\python.exe pytex.py report <task_id>
```

交互式控制台（推荐；`resume` 与 `watch` 在同一窗口里）：

```powershell
.\.venv\Scripts\python.exe pytex.py
rnet> new "https://example.com"
rnet> scope add <task_id> root_domain example.com
rnet> resume <task_id>
rnet> watch <task_id>
rnet> report <task_id>
```

> `scope add` 的 `<kind>` 取 `company / root_domain / subdomain / ip / cidr / icp / keyword`。
>
> `new` **只创建任务，不会立即开始跑**；需要 `scope add` 再 `resume` 才会启动。

## 全新克隆后的第一件事

干净机器上装完依赖后，**先做这两步再建任务**：

```powershell
.\.venv\Scripts\python.exe pytex.py doctor
.\.venv\Scripts\python.exe weap\install.py doctor
```

Linux/macOS：

```bash
.venv/bin/python pytex.py doctor
.venv/bin/python weap/install.py doctor
```

- `pytex.py doctor`：确认 schema 完整（期望 `56/56`；有 `postgres` 段且端口一致时
  会自动建库并应用迁移）；
- `weap/install.py doctor`：校准武器状态。全新克隆的 `weap/bin` 是空的，启动横幅
  里的武器数量可能来自库内种子、并不代表文件存在；doctor 会把缺失的标成 `BROKEN`，
  再按第 5 步 `install --only ...` 安装。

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