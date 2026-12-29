# SecAgent — AI 安全分析 Agent 架构文档

## 一、系统总览

SecAgent 是**一个统一的 AI 安全分析 Agent**。LLM 是决策核心，AST 静态分析是它的一个工具——与 read_file、search、http_probe 等工具平级。Agent 自主决定何时调用 AST 扫描、如何解读结果、是否需要进一步验证。

```
┌─────────────────────────────────────────────────────────────┐
│                    SecAgent (一个 Agent)                      │
│                                                             │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              LLM ReAct 决策核心                        │  │
│  │   Think → Select Tool → Execute → Observe → Repeat    │  │
│  └──────────────────────┬────────────────────────────────┘  │
│                         │ tool_calls                        │
│  ┌──────────────────────▼────────────────────────────────┐  │
│  │                  Tool Registry                        │  │
│  │                                                       │  │
│  │  📂 代码导航          🔍 静态分析         🌐 动态测试   │  │
│  │  • repo_overview     • ast_scan ←──────  • http_probe │  │
│  │  • list_files          (AST taint        • login      │  │
│  │  • read_file           analyzer)        • test_sqli   │  │
│  │  • search            • scan_rules       • test_xss    │  │
│  │                                        • screenshot   │  │
│  │  📝 记录与报告        ⚙️ 基础设施                     │  │
│  │  • submit_finding    • finish                           │  │
│  │    (CVSS+PoC+截图)                                      │  │
│  └───────────────────────────────────────────────────────┘  │
│                                                             │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              独立复核 Agent (可选)                      │  │
│  │   新上下文交叉验证 → confirmed / uncertain / refuted   │  │
│  └───────────────────────────────────────────────────────┘  │
│                                                             │
│  ┌───────────────────────────────────────────────────────┐  │
│  │                    产出层                              │  │
│  │  findings.json · report.md · dashboard.html           │  │
│  │  poc_evidence/ · trace.jsonl                          │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### 核心理念

- **一个 Agent，多种工具**：AST 不是独立的 Agent，它是 `ast_scan` 工具，和 `read_file`、`http_probe` 一样由 LLM 按需调用
- **LLM 是决策者**：AST 提供结构化线索，LLM 判断哪些值得深入、如何验证、是否误报
- **闭环验证**：每个 HIGH/CRITICAL finding 必须经过 PoC + 截图验证才能进入最终报告
- **CVSS 量化**：所有发现自动计算 CVSS 3.1 分数，severity 由分数决定而非主观判断

---

## 二、模块架构

```
secagent/
├── cli.py              ← CLI 入口: secagent run / report / rules
├── runner.py           ← 编排器: 分析 → 复核 → 报告
├── unified_runner.py   ← 统一编排: AST预扫描 → LLM分析 → 复核 → Dashboard
├── agent.py            ← ReAct 核心循环: LLM ↔ Tool, 预算提醒, 终止控制
├── llm.py              ← LLM 客户端: OpenAI 兼容 API, 重试, token 统计
├── tools.py            ← 工具实现 + submit_finding 校验 + CVSS 计算
├── prompts.py          ← Prompt 模板 (含强制闭环规则)
├── schema.py           ← Finding Schema + CVSS 3.1 计算器 + CWE 映射
├── rules.py            ← 轻量正则规则扫描 (Python 2 兼容, 作为 ast_scan 的补充)
├── config.py           ← 配置管理
├── report.py           ← Markdown 报告生成器
├── dashboard.py        ← HTML 可视化面板生成器
└── util.py             ← 文件遍历等工具函数

src/sec_agent/
└── taint_analyzer.py   ← AST 污点分析引擎 (被 tools.py 的 ast_scan 调用)
```

### 各模块职责

| 模块 | 职责 | 关键能力 |
|------|------|---------|
| **agent.py** | ReAct 循环 | LLM 自主选工具、预算提醒、上下文压缩 |
| **tools.py** | 工具注册与执行 | 8+ 工具、证据校验、CVSS 自动评分、PoC/截图强制 |
| **taint_analyzer.py** | AST 静态分析引擎 | Source/Sink/Propagation/Sanitizer/Auth/Template 全 AST 匹配 |
| **schema.py** | 数据结构定义 | CVSS 3.1 精确计算 + 基于 finding 上下文的每项文字说明 |
| **unified_runner.py** | 流水线编排 | Phase0(AST) → Phase1(LLM) → Phase2(Review) → Phase3(Artifacts) |
| **dashboard.py** | 可视化 | 严重度分布、验证状态、CVSS 说明、截图缩略图、过滤器 |

---

## 三、工具清单

### 代码导航
| 工具 | 功能 |
|------|------|
| `repo_overview` | 项目概览：文件数、扩展名统计、关键入口 |
| `list_files` | 列出目录内容 |
| `read_file` | 读取源码（带行号） |
| `search` | 正则搜索代码库 |

### 静态分析
| 工具 | 功能 |
|------|------|
| `ast_scan` | **AST 污点分析**：Source/Sink/Propagation/Auth/Template 全结构匹配，零正则 |
| `scan_rules` | 轻量正则规则扫描（ast_scan 的补充，覆盖 AST 不便表达的模式） |

### 动态测试
| 工具 | 功能 |
|------|------|
| `http_probe` | HTTP GET/HEAD 探针（只读，有状态变更拒绝名单） |
| `login` | Django admin 登录（CSRF token 自动提取） |
| `test_sqli` | SQL 注入安全检测 |
| `test_xss` | XSS 安全检测 |
| `screenshot` | 浏览器截图作为 PoC 证据 |

### 记录与报告
| 工具 | 功能 |
|------|------|
| `submit_finding` | 提交发现（强制 CVSS + PoC + 截图校验） |
| `finish` | 结束分析 |

---

## 四、AST 引擎详解 (`taint_analyzer.py`)

AST 引擎是 `ast_scan` 工具的后端，**纯 Python AST 结构匹配，零外部依赖**。

### 分析能力

| 能力 | 实现方式 | 说明 |
|------|---------|------|
| Python 2 解析 | shim_py2_to_py3() | print/except/backtick/L后缀 → Python 3 可解析，97% 成功率 |
| Source 检测 | 10 个 AST matcher | request.POST/GET/FILES/META/COOKIES/body/session/XML-RPC/URL捕获 |
| Sink 检测 | 14 个 AST matcher | os.system/popen, pickle, eval/exec, cursor.execute, redirect, HttpResponse |
| 函数内传播 | TaintTracker.visit_Assign | 赋值、%格式化、+拼接、递归表达式搜索 |
| 跨文件追踪 | 两遍扫描 + 全局签名表 | Pass1: 356函数签名 → Pass2: 构造→方法调用链 |
| Sanitizer bypass | visit_If + flatten elif | 检测 if/elif/else 中净化不对称 |
| Auth 审计 | AuthAuditScanner | 视图函数缺少 @login_required/permission/is_authenticated |
| 模板 \|safe | 正则扫描 .html | 模板非 Python，合理使用正则 |

### 为什么用 AST 而非正则

| 维度 | 正则 | AST |
|------|------|-----|
| `my_request.POST.get()` | ❌ 误匹配 | ✅ Name.id ≠ 'request' |
| 注释中的 `os.system` | ❌ 误匹配 | ✅ AST 不含注释 |
| `cursor.execute(sql)` vs `(sql, [params])` | ❌ 无法区分 | ✅ len(node.args) |
| `eval` vs `execute` | ❌ 子串误匹配 | ✅ Name.id == 'eval' 精确 |

---

## 五、CVSS 3.1 评分

每个 finding 自动计算 CVSS 3.1 Base Score，**severity 由分数决定**：

| 分数 | 级别 |
|-----:|------|
| ≥ 9.0 | CRITICAL |
| ≥ 7.0 | HIGH |
| ≥ 4.0 | MEDIUM |
| > 0.0 | LOW |

评分流程：
1. Agent 可提供自定义 `cvss_vector` → 直接计算
2. 未提供 → `cvss_from_finding()` 根据 category/preconditions/source/sink/evidence **自动生成向量**
3. 每个指标（AV/AC/PR/UI/S/C/I/A）附带**基于实际代码的文字说明**

---

## 六、强制闭环机制

HIGH/CRITICAL finding 必须通过以下校验才能提交：

```
submit_finding(finding)
    │
    ├── 13 项字段格式校验
    ├── evidence path+line+quote 原文比对
    ├── CWE-category 一致性检查
    ├── 重复检测（同分类+同位置）
    ├── CVSS 自动计算
    │
    ├── 🔒 HIGH/CRITICAL: verification.status ≠ not_executed
    ├── 🔒 HIGH/CRITICAL: verification.screenshot 必填
    └── 🔒 verified: observed ≥ 20 字符
    
    ↓ 全部通过
    finding 入库
```

---

## 七、运行方式

```bash
# 统一模式（推荐）: AST预扫描 → LLM深度分析 → 复核 → 报告+Dashboard
secagent run --unified --repo ./target --live-url http://target:8001

# 传统模式: 纯 LLM 分析
secagent run --repo ./target

# 仅 AST 扫描（不调用 LLM）
python src/sec_agent/taint_analyzer.py ./target

# 从已有产物重新生成报告
secagent report --run-dir runs/target/

# 仅规则扫描
secagent rules --repo ./target
```

---

## 八、可扩展性

| 扩展方向 | 接入点 | 工作量 |
|---------|--------|:------:|
| 新 Source/Sink 类型 | taint_analyzer.py SOURCE/SINK_MATCHERS | 低 |
| 新框架支持 | 新建 django_models.json + 加载器 | 中 |
| SARIF 输出 | 新增 sarif_exporter.py | 低 |
| CI/CD 集成 | CLI + JSON 输出已就绪 | 低 |
| 更深跨函数追踪 | taint_analyzer.py extract_signatures | 中 |
| 更多动态测试工具 | tools.py 注册新工具 | 低 |
| RAG 历史漏洞库 | findings.json 格式统一，可直接 embedding | 中 |

---

*Architecture v2.0 | 2026-12-30 | 一个 Agent，AST 是工具*
