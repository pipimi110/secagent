# SecAgent vs 业界开源白盒安全 Agent — 差距分析与改进路线

## 一、业界对标项目

| 项目 | Stars | 核心能力 | 与 SecAgent 的关系 |
|------|:-----:|---------|------------------|
| **[Vulnhuntr](https://github.com/nicholasgasior/vulnhuntr)** | 1.5k+ | LLM + AST 混合分析，Python/JS/Go，跨函数污点追踪，自动 PoC | 最直接对标 |
| **[AutoCodeRover](https://github.com/nus-apr/auto-code-rover)** | 2k+ | LLM 驱动的漏洞定位+修复，Spectrum-based fault localization | 修复能力对标 |
| **[SWE-agent](https://github.com/SWE-agent/SWE-agent)** | 15k+ | Agent-Computer Interface，工具设计范式 | 工具设计参考 |
| **[OpenAI Agents SDK](https://github.com/openai/openai-agents-python)** | 8k+ | Tool schema / guardrail / handoff 标准 | 架构参考 |
| **[LangGraph](https://github.com/langchain-ai/langgraph)** | 12k+ | 有状态图编排，checkpoint，human-in-the-loop | 编排参考 |
| **[Semgrep](https://github.com/semgrep/semgrep)** | 10k+ | 规则引擎 + taint mode + AI 辅助规则生成 | 规则引擎对标 |
| **[CodeQL](https://github.com/github/codeql)** | 8k+ | 完整数据流/污点分析框架，QL 查询语言 | 分析深度对标 |
| **[Pysa/Mariana Trench](https://github.com/facebook/mariana-trench)** | 1k+ | Meta 出品，跨过程污点分析，模型文件 | 污点分析对标 |
| **[CAI](https://github.com/aliasrobotics/cai)** | 500+ | 安全领域专用 Agent，scope/授权意识 | 安全约束参考 |
| **[Garak](https://github.com/NVIDIA/garak)** | 3k+ | LLM 安全测试探针框架 | 动态测试参考 |

---

## 二、逐维度对比

### 2.1 分析引擎

| 维度 | Vulnhuntr | CodeQL | Semgrep | SecAgent A | SecAgent B | 差距 |
|------|-----------|--------|---------|-----------|-----------|------|
| 跨过程污点追踪 | ✅ 完整 CFG | ✅ 全量 SSA | ⚠️ 规则级 | ❌ 无 | ⚠️ 一层 caller→callee | **大** |
| 控制流图 (CFG) | ✅ | ✅ | ❌ | ❌ | ❌ | **大** |
| SSA / 数据流 | ✅ | ✅ | ❌ | ❌ | ❌ | **大** |
| 多语言支持 | Py/JS/Go | 10+ 语言 | 30+ 语言 | Python only | Python 2 only | 中 |
| Python 2 支持 | ❌ | ⚠️ deprecated | ⚠️ 部分 | ✅ | ✅ 97% | **优势** |
| 模板分析 | ⚠️ 有限 | ✅ Jinja/Django | ✅ 多引擎 | ❌ | ⚠️ 正则 \|safe | 中 |
| 框架语义建模 | ⚠️ Django/Flask | ✅ 完整 | ✅ 完整 | ❌ | ❌ | **大** |
| 自定义规则 DSL | ❌ | QL 语言 | YAML | ❌ | Python matcher | 中 |

**关键差距：** 缺少 CFG 和 SSA 是最大短板。没有控制流图就无法做真正的路径敏感分析（如"这个 if 条件为 true 时 tainted 变量是否一定到达 sink"）。当前只有语法级的传播追踪。

### 2.2 Agent 架构

| 维度 | Vulnhuntr | SWE-agent | LangGraph | SecAgent A | SecAgent B | 差距 |
|------|-----------|-----------|-----------|-----------|-----------|------|
| Tool Calling | ✅ OpenAI | ✅ ACI | ✅ | ✅ OpenAI | ❌ 非 Agent | - |
| 多 Agent 协作 | ❌ 单 Agent | ❌ 单 Agent | ✅ 图编排 | ✅ Analyst+Reviewer | ❌ | 小 |
| Human-in-the-loop | ❌ | ✅ | ✅ | ❌ | ❌ | 中 |
| 状态持久化/恢复 | ❌ | ✅ checkpoint | ✅ | ⚠️ trace.jsonl | ❌ | 中 |
| Guardrails | ❌ | ✅ | ✅ | ✅ 证据校验 | ❌ | 小 |
| 流式输出 | ❌ | ✅ | ✅ | ❌ | ❌ | 小 |
| 上下文压缩 | ✅ 摘要 | ✅ | ✅ window | ❌ | ❌ | **大** |
| 并行工具调用 | ❌ | ✅ | ✅ | ⚠️ 有限 | ❌ | 中 |

**关键差距：** 缺少上下文压缩/摘要机制。长分析中 context window 耗尽后丢失早期发现。Vulnhuntr 用分层摘要解决这个问题。

### 2.3 验证与可信度

| 维度 | Vulnhuntr | CAI | SecAgent A | SecAgent B | 差距 |
|------|-----------|-----|-----------|-----------|------|
| 证据校验 | ⚠️ 简单 | ✅ scope 检查 | ✅ path+line+quote | ❌ | A 领先 |
| 独立复核 | ❌ | ❌ | ✅ 新上下文 Agent | ❌ | A 领先 |
| PoC 自动生成 | ✅ 自动 | ❌ | ⚠️ prompt 要求 | ❌ | 中 |
| PoC 强制执行 | ❌ | ❌ | ✅ HIGH/CRIT 必填 | ❌ | A 领先 |
| 截图证据 | ❌ | ❌ | ✅ 强制 | ❌ | A 领先 |
| CVSS 评分 | ❌ | ❌ | ✅ 3.1 自动+说明 | ❌ | A 领先 |
| 误报率控制 | ⚠️ | ✅ | ✅ 复核+校验 | ⚠️ | A 领先 |
| 运行可复现性 | ❌ | ❌ | ⚠️ trace 但 LLM 不确定 | ✅ 确定性 | B 领先 |

**SecAgent A 在验证可信度方面已超越多数开源项目。** 这是核心竞争力。

### 2.4 工程完成度

| 维度 | Vulnhuntr | SWE-agent | SecAgent A | SecAgent B | 差距 |
|------|-----------|-----------|-----------|-----------|------|
| 单元测试 | ✅ | ✅ | ❌ | ❌ | **大** |
| CI/CD | ✅ | ✅ | ❌ | ❌ | **大** |
| 文档质量 | ✅ | ✅ | ✅ | ✅ | 持平 |
| 包管理/pip install | ✅ | ✅ | ⚠️ pyproject.toml | ❌ | 中 |
| Docker 支持 | ✅ | ✅ | ❌ | ❌ | 中 |
| SARIF 输出 | ❌ | ❌ | ❌ | ❌ | 持平 |
| IDE 集成 | VS Code | VS Code | ❌ | ❌ | 中 |
| 性能基准 | ❌ | ✅ | ✅ AST vs regex | ✅ | 持平 |

---

## 三、优先级排序的改进清单

### P0 — 影响分析能力的核心缺陷

| # | 改进 | 对标 | 预期收益 | 工作量 |
|---|------|------|---------|:------:|
| 1 | **构建轻量 CFG** | Vulnhuntr, CodeQL | 路径敏感分析，减少 50%+ 误报 | 高 |
| 2 | **self.attr 跨方法传播** | Pysa | 检出 Model.save() 类漏洞（当前漏报核心 XSS 链的中间环节） | 中 |
| 3 | **上下文压缩/摘要** | Vulnhuntr, LangGraph | 长分析不丢失早期发现，支持更大项目 | 中 |
| 4 | **框架语义模型** | CodeQL, Semgrep | Django Form/ORM/Auth 的 source/sink/sanitizer 预定义模型 | 高 |

### P1 — 影响工程质量和可用性

| # | 改进 | 对标 | 预期收益 | 工作量 |
|---|------|------|---------|:------:|
| 5 | **单元测试** | SWE-agent, Vulnhuntr | 防回归，每个 matcher/validator 有测试 | 中 |
| 6 | **SARIF 输出** | Semgrep, CodeQL | 接入 GitHub Security / VS Code / SonarQube | 低 |
| 7 | **Human-in-the-loop** | SWE-agent, LangGraph | 关键节点人工确认/修正，提升可信度 | 中 |
| 8 | **增量分析 + 缓存** | CodeQL | 大项目重分析时间从分钟降到秒 | 中 |
| 9 | **Docker 一键部署** | Vulnhuntr | 消除环境依赖问题 | 低 |

### P2 — 锦上添花

| # | 改进 | 对标 | 预期收益 | 工作量 |
|---|------|------|---------|:------:|
| 10 | 多语言支持（Java/Go/JS） | Vulnhuntr, Semgrep | 扩大适用范围 | 高 |
| 11 | RAG 历史漏洞库 | - | 相似漏洞模式匹配 | 中 |
| 12 | 自动修复建议生成 | AutoCodeRover | 不只发现问题，还给出 patch | 高 |
| 13 | 实时 Web Dashboard | - | WebSocket 推送分析进度 | 中 |
| 14 | IDE 插件（VS Code） | SWE-agent | 编辑器内查看 finding + 跳转代码 | 高 |
| 15 | 并行分析（多文件/多 Agent） | LangGraph | 大项目分析速度提升 N 倍 | 中 |

---

## 四、SecAgent 的独特优势（不要丢掉的）

在追赶业界的同时，以下能力是 SecAgent **已经超越或持平**多数开源项目的，应继续保持：

| 优势 | 说明 | 哪些项目没有 |
|------|------|-------------|
| **独立复核 Agent** | 新上下文交叉验证，非自证清白 | Vulnhuntr, SWE-agent, CodeQL 均无 |
| **证据原文校验** | path+line+quote 逐字节比对 | 多数项目只做格式校验 |
| **PoC + 截图强制闭环** | HIGH/CRITICAL 必须验证+截图 | 几乎没有开源项目强制要求 |
| **CVSS 3.1 自动评分 + 文字说明** | 基于实际代码上下文生成 | 多数项目不含 CVSS 或仅手动填写 |
| **Python 2 原生支持** | 97% 解析率，shim 保留行号 | CodeQL deprecated, Vulnhuntr 不支持 |
| **双 Agent 交叉验证** | LLM + AST 互相印证 | 业界通常只用一种方法 |
| **Sanitizer bypass 检测** | if/elif/else 净化不对称 | 多数 SAST 只看"有没有 sanitizer" |
| **Auth 结构审计** | AST 检测视图鉴权缺失 | 通常需要专门的 IAM 分析工具 |

---

## 五、推荐改进路线图

```
Phase 1 (2周)          Phase 2 (4周)           Phase 3 (持续)
━━━━━━━━━━━━━         ━━━━━━━━━━━━━          ━━━━━━━━━━━━━
✅ self.attr 传播      🔲 轻量 CFG            🔲 多语言
✅ 单元测试            🔲 上下文压缩           🔲 RAG 漏洞库  
✅ SARIF 输出          🔲 Django 语义模型      🔲 自动修复
✅ Docker 部署         🔲 Human-in-the-loop    🔲 IDE 插件
                       🔲 增量分析             🔲 并行分析
```

---

*Gap Analysis v1.0 | 2026-12-29 | 对标项目截至 2025 Q4*
