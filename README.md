RNET 是授权渗透测试的终端 agent：Python 3.12 + PostgreSQL，图记忆内核可热插拔（norma_python / rnet / norma_go）。
任务由后台 runner 执行，Ctrl-C 或直接关掉终端窗口都不会中断，日志在 data/logs/runner-<id>.log。
所有动作只发生在你显式声明的 scope 内，没有范围的任务不会启动。

```
python -m venv .venv                             建虚拟环境
.\.venv\Scripts\python.exe -m pip install -r requirements.txt   装依赖
copy config.example.json config.json             写 database.dsn（必须是 UTF-8 无 BOM）
.\.venv\Scripts\python.exe first_setup.py        配置 LLM（建库可以跳过）
.\.venv\Scripts\python.exe weap/install.py install --only httpx,ffuf,nmap   下载三个武器（impacket 已在依赖里）
.\.venv\Scripts\python.exe pytex.py doctor       检查库结构与迁移，期望 56 张表
.\.venv\Scripts\python.exe pytex.py new "对 https://example.com 做授权测试"   建任务，此时不启动
.\.venv\Scripts\python.exe pytex.py scope add t1 root_domain example.com   声明测试范围
.\.venv\Scripts\python.exe pytex.py resume t1    启动并跟随，Ctrl-C 只脱离不停任务
.\.venv\Scripts\python.exe pytex.py tasks        任务列表
.\.venv\Scripts\python.exe pytex.py watch t1     实时看执行流
.\.venv\Scripts\python.exe pytex.py report t1    导出单文件 HTML 报告
.\.venv\Scripts\python.exe pytex.py setup        分类配置页：LLM / 并发 / 抓包 / 内核
.\.venv\Scripts\python.exe pytex.py weap config  逐个开关武器
.\.venv\Scripts\python.exe pytex.py kernel list  查看可用内核
```

需要 Python 3.12、PostgreSQL 15+ 和一个 LLM API key；架构与 13 条已知限制见 docs/rnet-architecture.md。仅限你拥有或已获得书面授权的目标，使用者自负法律责任。