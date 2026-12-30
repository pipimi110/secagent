# SecAgent 交付说明

## 题目要求回应

### 要求一：具备真正的 Tool Calling 结构

**满足。** Agent 拥有 14 个工具，LLM 在每一轮自主决定调用哪些工具、以什么顺序调用。控制器中没有任何预设的工具调用序列。

工具清单：

| 类别 | 工具 | 用途 |
|------|------|------|
| 代码导航 | repo_overview, list_files, read_file, search | 项目结构和源码访问 |
| 静态分析 | ast_scan, scan_rules | AST 污点追踪 + 正则规则扫描 |
| 业务分析 | compile_rule, run_custom_scan, get_attack_surface | LLM 动态编写规则并执行全项目扫描 |
| 知识管理 | save_state, load_state | Stage 间结构化数据传递 |
| 动态测试 | http_probe | 只读 HTTP 验证 |
| 提交 | submit_finding | CVSS 校验 + 证据校验 + PoC 强制 |
| 控制 | finish | 结束分析 |

实际运行 trace 可验证 LLM 的自主决策过程：[main trace](runs/final_main_80/main/trace.jsonl) · [biz trace](runs/test_biz/biz/trace.jsonl)

### 要求二：能完成一个完整闭环

**满足。** 设计了 Main + Biz 双管线架构，每条管线都是完整闭环：

**Main Pipeline（危险函数/注入/配置）：**
```
AST 预扫描(0.3s) → LLM 逐条验证(80轮) → Reviewer 独立复核(40轮) → 报告+Dashboard
```

**Biz Pipeline（业务逻辑/OWASP合规）：**
```
Stage 1: LLM 项目画像 → Stage 1.5: 代码选择 OWASP 模块+生成 checklist
→ Stage 3: LLM 按 checklist 逐项验证(80轮) → Stage 4: 动态验证(80轮) → 报告
```

**Unified 模式：** Main → Biz → 合并去重 → 统一报告

环节划分依据：
- Main/Biz 分离是因为两类漏洞需要不同的分析方法（数据流追踪 vs 业务语义理解）
- Biz 四阶段设计参考了人类安全工程师的工作流程：理解项目 → 确定检查标准 → 逐项验证 → 动态确认
- Reviewer 独立上下文确保不是自证清白

### 分析范围

自行界定为两大类：

1. **危险函数/注入/配置类**（Main Pipeline 覆盖）：SQL注入、命令注入、XSS、反序列化、路径遍历、CSRF缺失、DEBUG泄露、硬编码凭证、弱加密等
2. **业务逻辑/OWASP合规类**（Biz Pipeline 覆盖）：基于 OWASP ASVS V2（认证）和 V4（访问控制）共 13 项检查，包括 IDOR、权限提升、用户枚举、令牌安全、文件上传控制、API 鉴权等

---

## 交付物清单

### 1. 可运行的代码

| 文件/目录 | 说明 |
|-----------|------|
| [`secagent/`](secagent/) | Python 包，核心 Agent 代码 |
| [`src/sec_agent/taint_analyzer.py`](src/sec_agent/taint_analyzer.py) | AST 污点分析引擎（纯 Python，零依赖） |
| [`secagent/owasp_modules/`](secagent/owasp_modules/) | OWASP 检查项定义（YAML） |
| [`pyproject.toml`](pyproject.toml) | 包配置，`pip install -e .` 即可使用 |
| [`requirements.txt`](requirements.txt) | 唯一依赖：httpx |
| [`.env.example`](.env.example) | API 配置模板 |

**运行方式：**
```bash
pip install -e .
cp .env.example .env  # 填入 API key
secagent run --mode unified --repo ./ylinux_old --live-url http://target:8001
```

### 2. README

[`README.md`](README.md) — 包含快速开始、三种运行模式、参数说明、架构图、产出物列表、OWASP 模块说明

### 3. Agent 实际运行结果

| 运行 | 模式 | Findings | 耗时 | 产出目录 |
|------|------|:--------:|:----:|---------|
| Main (80轮) | AST + LLM | 15 | ~8min | [`runs/final_main_80/main/`](runs/final_main_80/main/) |
| Biz (OWASP) | Checklist + LLM | 14 | ~17min | [`runs/test_biz/biz/`](runs/test_biz/biz/) |
| 合并 | Main + Biz | **26** | — | [`runs/final/findings.json`](runs/final/findings.json) |

### 4. 人类可读的分析报告

| 报告 | 路径 |
|------|------|
| Main 报告 | [`runs/final_main_80/main/report.md`](runs/final_main_80/main/report.md) |
| Biz 报告 | [`runs/test_biz/biz/report.md`](runs/test_biz/biz/report.md) |
| Biz Stage 1 项目画像 | [`runs/test_biz/biz/stage1_report.md`](runs/test_biz/biz/stage1_report.md) |
| Biz Stage 2 OWASP Checklist | [`runs/test_biz/biz/stage2_report.md`](runs/test_biz/biz/stage2_report.md) |
| Biz Stage 3 验证结果 | [`runs/test_biz/biz/stage3_report.md`](runs/test_biz/biz/stage3_report.md) |
| Biz Stage 4 动态验证 | [`runs/test_biz/biz/stage4_report.md`](runs/test_biz/biz/stage4_report.md) |
| Main Dashboard | [`runs/final_main_80/main/dashboard.html`](runs/final_main_80/main/dashboard.html) |
| Biz Dashboard | [`runs/test_biz/biz/dashboard.html`](runs/test_biz/biz/dashboard.html) |
| Main 运行可视化 | [`runs/final_main_80/main/run_visualizer.html`](runs/final_main_80/main/run_visualizer.html) |
| Biz 运行可视化 | [`runs/test_biz/biz/run_visualizer.html`](runs/test_biz/biz/run_visualizer.html) |

### 5. 设计思路文档

| 文档 | 内容 |
|------|------|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | 完整架构：双管线、工具清单、OWASP checklist 流程、CVSS 评分机制、强制闭环 |
| [`GAP_ANALYSIS.md`](GAP_ANALYSIS.md) | 与业界对标（Vulnhuntr/CodeQL/Semgrep/SWE-agent）、已解决/待改进项 |
| [`CHANGELOG.md`](CHANGELOG.md) | 版本演进：v0.1→v0.2→v0.3，每次架构变更的原因和内容 |
| [`secagent/owasp_modules/README.md`](secagent/owasp_modules/README.md) | OWASP 模块格式说明和扩展指南 |

### 6. 准确性确认方法

Agent 输出结果通过以下机制确认准确性：

1. **独立 Reviewer Agent**：新上下文交叉验证每条 finding，给出 confirmed/refuted/uncertain 判定
2. **证据原文校验**：submit_finding 时自动比对 evidence 中的 path+line+quote 与仓库原文
3. **CVSS 格式校验**：validate_cvss_vector 确保向量合法，分数由公式精确计算
4. **PoC 强制闭环**：HIGH/CRITICAL finding 必须附带验证状态和截图
5. **外部交叉对比**：与 Shannon 3.7.0 的 19 组根因对比，覆盖率 78%+（详见 GAP_ANALYSIS.md）

### 7. 主要问题和取舍

详见 [`GAP_ANALYSIS.md`](GAP_ANALYSIS.md) 和 [`CHANGELOG.md`](CHANGELOG.md)，关键取舍包括：

- **AST vs 正则**：选择纯 AST 结构匹配避免误报，代价是需要 Python 2 shim 且无法分析模板
- **预注入 vs 工具化**：从把 AST 结果塞进 prompt 改为让 LLM 通过 ast_scan 工具按需查询，减少 token 浪费
- **自由探索 vs OWASP checklist**：从 LLM 自主决定查什么改为按 OWASP 标准逐项检查，提高可重复性和可追溯性
- **代码规则 vs LLM 推理**：不在代码中硬编码安全检测逻辑，所有"查什么"由 OWASP 模块定义、"怎么查"由 LLM 决定
- **单 Agent vs 双管线**：Main 和 Biz 分离因为两类漏洞需要不同分析方法，通过 KB 共享数据避免重复

---

*GitHub: https://github.com/pipimi110/secagent*
