## 方案变更说明

原始方案：精简 AST 线索注入量（只传 HIGH+CRITICAL，合并同根因）

实际执行：**完全不同的方案** — AST 结果不再预注入 prompt，改为 LLM 必须通过 `ast_scan` 工具按需查询并逐条验证。

原因：预注入文本无论精简到什么程度，本质上仍是把静态分析结果当"预习材料"塞给 LLM。正确做法是让 AST 成为 Agent 的一个可查询工具，LLM 自主决定何时查、查什么。

替代实现见 commit fc09aac，效果：findings 从 12 提升到 18。

本 issue 的原始方案不再适用，关闭为 not planned。
