"""运行时层：任务编排、agent 工具装配与支撑逻辑。

原来这个包叫「HTTP 服务层」，装的是 handler + DTO。CLI 版删掉了全部 HTTP
外壳，只留真正干活的部分：

- ``engine.py``               任务执行引擎（planner 循环 + worker 池）
- ``manager.py``              内存里的任务注册表
- ``*_tools.py``              按 agent 分组装配的工具
- ``agent_tool_resolver.py``  按 DB 绑定装配 CustomTool
- ``shell_tools.py`` / ``vt_screen.py``  交互式 shell（含真 PTY）
- ``web_tools.py``            ``web_search`` + ``WebFetch``
- ``finding_evidence.py``     FindingRecorder（traffic_refs → 证据快照）
- ``support.py``              时间 / 导出 / 报告 / 拦截规则校验
- ``mcp_client.py`` / ``llm_client.py``  外部集成
"""