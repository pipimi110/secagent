# SecAgent 架构文档

## 系统总览

SecAgent 是一个 AI 安全分析 Agent，采用**双管线架构**：

- **Main Pipeline**: AST 静态分析 + LLM 验证，覆盖危险函数、注入、配置问题
- **Biz Pipeline**: OWASP checklist 驱动 + LLM 验证，覆盖业务逻辑漏洞

两条管线通过 **Knowledge Base (KB)** 共享数据，Unified 模式下自动合并去重。

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SecAgent                                      │
│                                                                      │
│  ┌────────────────────────────┐    ┌──────────────────────────────┐  │
│  │       MAIN PIPELINE        │    │        BIZ PIPELINE          │  │
│  │                            │    │                              │  │
│  │ Phase 0: AST Pre-scan      │    │ Stage 1: Project Profile     │  │
│  │   taint_analyzer.py        │    │   LLM reads code → KB        │  │
│  │   • Source/Sink matchers   │    │                              │  │
│  │   • Cross-file tracking    │    │ Stage 1.5: Module Selection  │  │
│  │   • Sanitizer bypass       │    │   Code: match profile →      │  │
│  │   • Auth audit             │    │   OWASP modules → checklist  │  │
│  │   • Template |safe         │    │   Default: auth + access_ctl │  │
│  │         ↓                  │    │         ↓                    │  │
│  │ Phase 1: LLM Analyst       │    │ Stage 3: Checklist Verify    │  │
│  │   ast_scan → read_file →   │    │   LLM verifies each check:   │  │
│  │   submit_finding           │    │   read_file / compile_rule /  │  │
│  │         ↓                  │    │   run_custom_scan / http_probe│  │
│  │ Phase 2: LLM Reviewer      │    │   → submit_finding           │  │
│  │   confirmed/refuted/       │    │         ↓                    │  │
│  │   uncertain                │    │ Stage 4: Dynamic Validation   │  │
│  │         ↓                  │    │   http_probe → verify         │  │
│  │ main/findings.json         │    │         ↓                    │  │
│  │                            │    │ Stage 5: LLM Reviewer        │  │
│  │                            │    │   confirmed/refuted/uncertain│  │
│  │                            │    │         ↓                    │  │
│  └────────────┬───────────────┘    │ biz/findings.json            │  │
│               │ KB                 └──────────────┬───────────────┘  │
│               └────────────────┬──────────────────┘                  │
│                                ↓                                     │
│                    Merge + Dedup                                     │
│                                ↓                                     │
│              report.md · dashboard.html                               │
│              run_visualizer.html · trace.jsonl                       │
└─────────────────────────────────────────────────────────────────────┘
```

## 模块清单

### secagent/ (Python 包)

| 模块 | 职责 |
|------|------|
| `cli.py` | CLI 入口，--mode main/biz/unified |
| `runner.py` | 原始 Agent B pipeline（保留兼容） |
| `unified_runner.py` | Main/Biz/Unified 三种 pipeline 编排 |
| `agent.py` | ReAct 循环核心，工具调度，预算提醒，上下文压缩 |
| `llm.py` | OpenAI 兼容 API 客户端 |
| `tools.py` | 14 个工具实现 + CVSS 校验 + 证据校验 |
| `prompts.py` | System/User prompt 模板 |
| `schema.py` | Finding schema + CVSS 3.1 计算器 + CWE 映射 |
| `rules.py` | 轻量正则规则扫描（Python 2 兼容） |
| `owasp_loader.py` | OWASP 模块加载 + checklist 生成 + 模块选择 |
| `config.py` | 配置管理 |
| `report.py` | Markdown 报告生成 |
| `dashboard.py` | HTML 漏洞看板生成 |
| `run_visualizer.html` | Agent 运行过程可视化面板 |
| `util.py` | 文件遍历等工具函数 |

### src/sec_agent/ (AST 引擎)

| 模块 | 职责 |
|------|------|
| `taint_analyzer.py` | 纯 AST 污点分析引擎，零外部依赖 |

### secagent/owasp_modules/ (OWASP 检查项)

| 模块 | 检查项数 | ASVS 参考 |
|------|:-------:|----------|
| `authentication.yaml` | 6 | V2, V3 |
| `access_control.yaml` | 7 | V4 |

## 工具清单 (14 个)

| 类别 | 工具 | 说明 |
|------|------|------|
| 代码导航 | repo_overview, list_files, read_file, search | 项目结构和源码访问 |
| 静态分析 | ast_scan, scan_rules | AST 污点分析 + 正则规则 |
| 业务分析 | compile_rule, run_custom_scan, get_attack_surface | 动态规则编写和执行 |
| 知识管理 | save_state, load_state | KB 读写，Stage 间数据传递 |
| 动态测试 | http_probe | 只读 HTTP 探测 |
| 提交 | submit_finding | CVSS 校验 + 证据校验 + PoC 强制 |
| 控制 | finish | 结束分析 |

## OWASP Checklist 流程

```
project_profile (from Stage 1)
        ↓
select_modules(profile)  ← 代码匹配 applicable_when
        ↓
build_checklist(modules, main_findings)  ← 标记主线已覆盖项
        ↓
format_checklist_for_prompt(checklist)  ← 注入 Stage 3 prompt
        ↓
LLM 逐项验证 → submit_finding / save_state
        ↓
Report: 覆盖率 + 每条 finding 关联 ASVS 编号
```

## CVSS 评分

- LLM 提供 `cvss_vector` + `cvss_explanations`（每项指标的文字说明）
- 代码验证向量格式 (`validate_cvss_vector`)
- 代码计算公式 (`calculate_cvss`)
- severity 由分数自动决定，LLM 不能手动指定

## 强制闭环

HIGH/CRITICAL finding 提交时强制校验：
- verification.status ≠ not_executed
- verification.screenshot 必填
- cvss_vector 格式合法
- evidence path+line+quote 原文比对
