# SecAgent 差距分析

## 已解决

| 原 P0/P1 项 | 状态 | 解决方式 |
|-------------|:----:|---------|
| AST 线索注入效率低 | ✅ | 改为 OWASP checklist 驱动，Stage 2 零 LLM 轮次 |
| Prompt 过拟合 | ✅ | OWASP 模块提供通用检查项，不含框架特定代码 |
| CVSS 硬编码规则 | ✅ | 改为 LLM 评分 + 代码验证格式/计算 |
| 缺少业务逻辑检测 | ✅ | Biz pipeline + OWASP modules |
| Stage 间上下文丢失 | ✅ | KB (save_state/load_state) 结构化传递 |
| 报告无标准依据 | ✅ | 每条 finding 关联 ASVS 编号 |
| Biz findings 无独立复核（v0.3 四阶段改写回归） | ✅ | 恢复 Biz Stage 5 独立复核，Unified 合并报告汇总两管线复核；Main 的 Reviewer 仍只复核 Main 发现 |

## 待改进

### P1

| # | 问题 | 影响 | 方案 |
|---|------|------|------|
| 1 | Main/Biz 重复发现 | 合并后需手动去重 | Biz Stage 1.5 读取 main findings 标记已覆盖检查项（已部分实现） |
| 2 | Reviewer 覆盖率 | 已改为按 finding 数量自动上调轮次（`max(review_max_turns, 5×finding 数)`）；极端数量下仍建议分批复核 | 保留可配置下限，必要时分批复核或按剩余条目二次复核 |
| 3 | Stage 1 项目画像轮次过多 | 76 轮读文件 | 限制 max_turns=25 + prompt 限定输出格式 |

### P2

| # | 问题 | 影响 | 方案 |
|---|------|------|------|
| 4 | OWASP 模块仅 2 个 | 只覆盖认证+访问控制 | 增加 input_validation, output_encoding, cryptography, error_handling, data_protection, api_security |
| 5 | 总耗时 ~25min | CI/CD 不适用 | Main/Biz 并行化 + 增量分析 |
| 6 | 缺少 self.attr 跨方法传播 | AST 引擎漏报 Model.save() 类漏洞 | taint_analyzer.py 增加 self_tainted 字典 |
| 7 | 缺少轻量 CFG | 无法路径敏感分析 | taint_analyzer.py 增加条件栈 |
| 8 | http_probe 无缓存 | Stage 4 重复探测同一 URL | tools.py 增加结果缓存 |

### 长期

| # | 方向 |
|---|------|
| 9 | SARIF 输出，接入 GitHub Security / SonarQube |
| 10 | RAG 历史漏洞库 |
| 11 | 多语言支持 (Java/Go/JS) |
| 12 | IDE 插件 (VS Code) |
