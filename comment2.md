## 方案变更说明

原始方案：Prompt 改为信任 AST 输出，不再要求逐条验证

实际执行：**相反的方向** — Prompt 强制要求 LLM 调用 ast_scan 后逐条 read_file 验证并 submit_finding，不允许跳过。同时增加了 agent.py 中的兜底检查（前5轮未调用 ast_scan 则注入强制提醒）。

原因："信任不验证"会导致 LLM 直接照搬 AST 结果提交误报。正确做法是"强制使用工具 + 强制逐条验证"，但验证的对象是 ast_scan 工具返回的结构化结果而非预注入文本。

替代实现见 commit fc09aac，与 #1 一起被新方案取代。

本 issue 的原始方案不再适用，关闭为 not planned。
