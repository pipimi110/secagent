# SecAgent 安全分析 Agent — 完整架构与功能清单

## 一、系统总览

本项目包含**两套互补的安全分析 Agent**，针对同一目标（ylinux_old）独立运行，互相验证：

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        SecAgent 安全分析平台                             │
│                                                                         │
│  ┌──────────────────────┐          ┌──────────────────────────────────┐ │
│  │   Agent A (secagent/) │          │  Agent B (src/sec_agent/)       │ │
│  │   ReAct LLM Agent     │          │  AST Taint Analyzer             │ │
│  │                       │          │                                 │ │
│  │ • LLM 驱动工具调用    │          │ • 纯 AST 结构匹配              │ │
│  │ • 82 轮自主分析       │          │ • 零字符串/正则匹配            │ │
│  │ • 独立复核 Agent      │          │ • Python 2 兼容 shim           │ │
│  │ • 证据校验器          │          │ • 跨文件签名表                 │ │
│  │ • HTTP 动态探针       │          │ • Sanitizer bypass 检测        │ │
│  │ • CVSS 3.1 评分      │          │ • Auth 审计扫描器              │ │
│  │ • PoC + 截图强制闭环  │          │ • 模板 |safe 扫描              │ │
│  └──────────┬───────────┘          └──────────────┬───────────────────┘ │
│             │                                      │                     │
│             ▼                                      ▼                     │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │                    共享产出层                                     │   │
│  │  findings.json · taint_rules_ylinux.json · poc_evidence/        │   │
│  │  dashboard.html · report.md · trace.jsonl                       │   │
│  └──────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 二、Agent A — ReAct LLM Agent (`secagent/`)

### 2.1 模块架构

```
secagent/
├── cli.py          ← CLI 入口：secagent analyze / secagent report / secagent rules
├── runner.py       ← 编排器：初始化 → 分析循环 → 复核循环 → 报告生成
├── agent.py        ← ReAct 核心循环：LLM ↔ Tool 交互，预算提醒，终止控制
├── llm.py          ← LLM 客户端封装：OpenAI 兼容 API，重试，token 统计
├── tools.py        ← 8 个工具实现 + submit_finding 校验 + CVSS 计算
├── prompts.py      ← System/User Prompt 模板（含强制闭环规则）
├── schema.py       ← Finding JSON Schema + CVSS 3.1 计算器 + CWE 映射
├── rules.py        ← 15 条确定性规则扫描器（Python 2 兼容）
├── config.py       ← 配置管理（API key, model, repo, live_url, budget）
├── report.py       ← Markdown 报告生成器（含截图嵌入）
├── dashboard.py    ← HTML 可视化面板生成器
├── util.py         ← 文件遍历、文本读取等工具函数
└── __main__.py     ← python -m secagent 入口
```

### 2.2 功能清单

| # | 功能 | 模块 | 说明 | 可扩展 |
|---|------|------|------|:------:|
| 1 | **ReAct 工具调用循环** | agent.py | LLM 自主决定调用哪个工具、什么顺序，非固定流水线 | ✅ 加工具即可 |
| 2 | **代码导航** | tools.py | repo_overview / list_files / search / read_file | ✅ |
| 3 | **确定性规则扫描** | rules.py | 15 条 Python 2 兼容规则，产出线索供 LLM 核实 | ✅ 加规则即可 |
| 4 | **HTTP 动态探针** | tools.py | http_probe：只读 GET/HEAD，状态变更 GET 拒绝名单 | ✅ 加方法/端点 |
| 5 | **证据校验器** | tools.py | path+line+quote 与仓库原文逐字节比对，防编造 | ✅ |
| 6 | **独立复核 Agent** | runner.py | 新上下文复核每条 finding：confirmed/uncertain/refuted | ✅ |
| 7 | **submit_finding 强制校验** | tools.py | 13 项字段校验 + CWE-category 一致性 + 重复检测 | ✅ |
| 8 | **CVSS 3.1 自动评分** | schema.py | 精确计算器 + 基于 finding 上下文的自动向量生成 + 每项文字说明 | ✅ |
| 9 | **PoC + 截图强制闭环** | tools.py + prompts.py | HIGH/CRITICAL 必须 verified + screenshot，否则拒绝提交 | ✅ |
| 10 | **轮次预算管理** | agent.py | 60%/85% 提醒，防止超预算 | ✅ |
| 11 | **Markdown 报告生成** | report.py | 含复核意见、动态证据、截图嵌入 | ✅ |
| 12 | **HTML 可视化面板** | dashboard.py | 严重度分布、验证状态、CVSS 说明、过滤器、截图缩略图 | ✅ |
| 13 | **全量运行留痕** | runner.py | trace.jsonl（每轮 LLM 交互）、run.json（元数据） | ✅ |
| 14 | **安全边界** | tools.py | 工作区隔离、只读 HTTP、输出大小限制、状态变更 GET 拒绝 | ✅ |

### 2.3 数据流

```
                    ┌─────────────┐
                    │  LLM (API)  │
                    └──────┬──────┘
                           │ tool_calls / content
                    ┌──────▼──────┐
                    │  agent.py   │ ← 轮次计数、预算提醒、终止判断
                    │  ReAct Loop │
                    └──────┬──────┘
                           │ execute(tool, args)
              ┌────────────┼────────────────┐
              ▼            ▼                ▼
        ┌──────────┐ ┌──────────┐    ┌──────────────┐
        │ 代码导航  │ │ HTTP探针 │    │submit_finding│
        │read_file │ │http_probe│    │  + 证据校验   │
        │search    │ │(GET only)│    │  + CVSS 计算  │
        │list_files│ │          │    │  + PoC 强制   │
        │scan_rules│ │          │    │  + 截图检查   │
        └──────────┘ └──────────┘    └──────┬───────┘
                                             │ validated finding
                                      ┌──────▼───────┐
                                      │ findings[]   │
                                      │ (in memory)  │
                                      └──────┬───────┘
                                             │ after finish
                          ┌──────────────────┼──────────────────┐
                          ▼                  ▼                  ▼
                   ┌────────────┐    ┌──────────────┐    ┌────────────┐
                   │ Reviewer   │    │  report.py   │    │dashboard.py│
                   │ Agent      │    │  Markdown    │    │ HTML Panel │
                   │ (新上下文)  │    │  + 截图嵌入  │    │ + CVSS说明 │
                   └─────┬──────┘    └──────────────┘    └────────────┘
                         │ verdict
                   ┌─────▼──────┐
                   │ 最终报告    │
                   │ + 复核意见  │
                   └────────────┘
```

---

## 三、Agent B — AST Taint Analyzer (`src/sec_agent/`)

### 3.1 模块架构

```
src/sec_agent/
└── taint_analyzer.py   ← 单文件，63KB，零外部依赖
    ├── shim_py2_to_py3()           ← Python 2→3 语法转换（97% 解析率）
    ├── parse_py2_file()            ← 解析入口
    ├── _match_attr_chain()         ← AST 属性链结构匹配器
    ├── _match_subscript()          ← AST 下标访问匹配器
    ├── SOURCE_MATCHERS[]           ← 10 个 source AST matcher
    ├── SINK_MATCHERS[]             ← 14 个 sink AST matcher
    ├── TaintTracker(NodeVisitor)   ← 函数内污点追踪
    │   ├── visit_Assign()          ← 赋值传播 + source 识别
    │   ├── visit_Call()            ← sink 检测 + 参数 tainted 检查
    │   ├── visit_Return()          ← 返回值 tainted 检查
    │   └── visit_If()              ← sanitizer bypass 检测（合并）
    ├── FunctionSignature           ← 函数/方法签名提取
    ├── extract_signatures()        ← Pass1: 全局签名表构建
    ├── analyze_cross_function()    ← Pass2: 跨文件构造→方法调用追踪
    ├── DangerousSinkScanner        ← 无 source 也标记的危险 sink
    ├── scan_templates_for_safe()   ← Django 模板 |safe 正则扫描
    ├── AuthAuditScanner            ← 视图函数鉴权缺失检测
    └── main()                      ← CLI 入口
```

### 3.2 功能清单

| # | 功能 | 技术 | 说明 | 可扩展 |
|---|------|------|------|:------:|
| 1 | **Python 2 AST 解析** | shim + ast.parse | 97% 解析率（102/105），保留行号映射 | ✅ 修 shim 规则 |
| 2 | **纯 AST Source 匹配** | 10 个结构 matcher | request.POST/GET/FILES/META/COOKIES/body，零字符串操作 | ✅ 加 matcher |
| 3 | **纯 AST Sink 匹配** | 14 个结构 matcher | os.system/popen, pickle, eval/exec, cursor.execute, redirect 等 | ✅ 加 matcher |
| 4 | **函数内污点传播** | NodeVisitor | 赋值、%格式化、+拼接、递归表达式搜索 | ✅ 加传播规则 |
| 5 | **跨文件追踪** | 两遍扫描 + 全局签名表 | Pass1 建 356 函数签名，Pass2 跨文件匹配构造→方法调用 | ✅ 加深追踪深度 |
| 6 | **Sanitizer Bypass 检测** | visit_If + flatten elif | 检测 if/elif/else 中净化不对称，关联 tainted 变量 | ✅ |
| 7 | **模板 \|safe 扫描** | 正则（模板非 Python） | 7 个模板文件 14 处 \|safe | ✅ 加模板模式 |
| 8 | **Auth 审计扫描** | AST 装饰器+函数体检查 | 仅扫描 views.py，检测缺少鉴权的状态变更函数 | ✅ 加鉴权模式 |
| 9 | **参数化 SQL 识别** | len(node.args) ≥ 2 | 区分 cursor.execute(sql) vs cursor.execute(sql, [params]) | ✅ |
| 10 | **CLI + JSON 输出** | main() | 命令行运行，结构化 JSON 结果 | ✅ SARIF 输出 |

### 3.3 分析流水线

```
                    ylinux_old-master/
                           │
              ┌────────────┴────────────┐
              ▼                         ▼
     Pass 1: 全局签名表           Pass 2: 逐文件分析
     (356 functions/methods)      (35 .py files)
              │                         │
              │                    ┌────┴────────────────────────┐
              │                    ▼            ▼           ▼    ▼
              │              TaintTracker  CrossFunc  DangerSink Auth
              │              (intra-proc)  (inter-file) Scanner  Scanner
              │                    │            │           │    │
              │                    └────┬───────┘───────────┘────┘
              │                         │
              ▼                         ▼
     extract_signatures()         findings[]
     • params, kw_params          • INTRA_PROCEDURAL
     • has_sink                   • CROSS_FUNCTION  
     • has_sanitizer_bypass       • DANGEROUS_SINK
     • bypass_details             • AUTH_MISSING
     • sink_details               • SANITIZER_BYPASS
                                            │
                                            ▼
                                   Template Scanner
                                   (regex on .html)
                                            │
                                            ▼
                                   TEMPLATE_SAFE findings
                                            │
                                            ▼
                                    taint_results.json
```

---

## 四、共享产出与可视化

### 4.1 产出文件

| 文件 | 来源 | 内容 |
|------|------|------|
| `runs/ylinux_old/findings.json` | Agent A | 10 条 finding + 复核 + CVSS + PoC + 截图路径 |
| `runs/ylinux_old/report.md` | Agent A | 953KB 完整报告（含复核意见、动态证据） |
| `runs/ylinux_old/trace.jsonl` | Agent A | 541KB 全量 LLM 交互日志（82 轮） |
| `taint_results.json` | Agent B | 19 条 AST 发现（含跨文件 XSS 链） |
| `taint_rules_ylinux.json` | Agent B | v2.0 规则集（10 source + 12 sink + 8 prop + 10 san 模式） |
| `taint_rules_documented.md` | Agent B | v3.0 规则文档（AST 匹配原理 + 攻击链图） |
| `poc_evidence/*.png` | 手动 PoC | 8 张截图（反射 XSS、开放重定向、DEBUG、未鉴权等） |
| `dashboard.html` | dashboard.py | 自包含 HTML 面板（CVSS + 截图 + 过滤器） |

### 4.2 Dashboard 功能

```
┌─────────────────────────────────────────────────────────────┐
│ 🛡️ SecAgent Vulnerability Dashboard                        │
│ ylinux_old · 10 findings · 70% verified with PoC           │
├──────────┬──────────┬──────────┬──────────┐                │
│ 10 Total │ 7 Verified│ 2 Partial│ 1 Untested│               │
├──────────┴──────────┴──────────┴──────────┤                │
│ By Severity          │ Verification Status │                │
│ ████████ HIGH   6    │ ✅ Verified: 7 (70%)│                │
│ ████ MEDIUM     3    │ ⚠️ Partial: 2 (20%) │                │
│ █ LOW           1    │ ❌ Untested: 1 (10%)│                │
├──────────────────────┴────────────────────┤                │
│ [All] [Critical] [High] [Medium] [✅] [❌] │ ← 过滤器      │
├───────────────────────────────────────────┤                │
│ F-008 [HIGH (8.1)] ✅ Verified  access_control             │
│ XML-RPC 高风险方法仅做登录认证...                            │
│ CVSS 3.1: 8.1/10.0                                         │
│ CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L             │
│ ┌──────────────────────────────────────┐                   │
│ │ AV  Network — 攻击者可通过网络远程利用 │ ← 每项文字说明   │
│ │ AC  Low — 无需特殊条件即可触发        │                   │
│ │ PR  None — 仅需有效凭证，非管理员     │                   │
│ │ UI  None — 无需受害者参与            │                   │
│ │ C   None — 不直接泄露机密数据        │                   │
│ │ I   High — 可删除全站主题数据        │                   │
│ │ A   Low — 批量删除致服务部分不可用    │                   │
│ └──────────────────────────────────────┘                   │
│ 📷 [PoC Screenshot]                                        │
│ Remediation: ...                                           │
└─────────────────────────────────────────────────────────────┘
```

---

## 五、可扩展性矩阵

| 扩展方向 | 当前基础 | 扩展方式 | 工作量 |
|---------|---------|---------|:------:|
| **支持 Flask/FastAPI** | rules.py + SOURCE_MATCHERS | 加 Flask request 的 source matcher + 路由规则 | 低 |
| **支持 Java/Go** | taint_analyzer.py 架构 | 换 AST 解析器（javaparser/go-ast），复用追踪引擎 | 中 |
| **SARIF 输出** | taint_results.json | 加 sarif_exporter.py 转换格式 | 低 |
| **CI/CD 集成** | CLI + JSON 输出 | GitHub Action / GitLab CI 调用，fail on HIGH+ | 低 |
| **增量分析** | 全局签名表 | 缓存签名表 + 文件 hash，只重分析变更文件 | 中 |
| **更深跨函数追踪** | 一层 caller→callee | 构建调用图 + BFS/DFS 多层传播 | 高 |
| **self.attr 传播** | 局部变量追踪 | TaintTracker 增加 self.xxx  tainted 跟踪 | 中 |
| **更多 SAST 集成** | rules.py 框架 | Bandit/Semgrep 结果导入为线索 | 低 |
| **RAG 历史漏洞库** | findings.json 格式统一 | Embedding + 向量检索相似历史漏洞 | 中 |
| **多 Agent 协作** | Agent A 已有 reviewer | 加 Scanner Agent / Exploit Agent / Report Agent | 高 |
| **实时 Web Dashboard** | dashboard.html 静态 | WebSocket + Flask/FastAPI 实时更新 | 中 |
| **自定义规则 DSL** | rules.py 硬编码 | YAML/JSON 规则文件热加载 | 中 |

---

## 六、两个 Agent 的互补关系

```
Agent A (LLM)                          Agent B (AST)
━━━━━━━━━━━━━━━                        ━━━━━━━━━━━━━
✅ 语义理解（框架行为、业务逻辑）        ✅ 精确结构匹配（零误报）
✅ 跨多层调用链推理                     ✅ 毫秒级全量扫描
✅ 自然语言报告                         ✅ 可形式化验证
✅ 动态验证（HTTP + 浏览器）            ✅ Python 2 原生支持
✅ 独立复核                            ✅ 确定性结果（可复现）
⚠️ 成本高（API 调用）                   ⚠️ 无语义理解
⚠️ 不可完全复现                         ⚠️ 跨函数追踪有限
                                       ⚠️ 不理解模板/配置语义

最佳实践：Agent B 做快速初筛 → Agent A 做深度验证 → 交叉比对
```

---

*Architecture v1.0 | 2026-12-29*
