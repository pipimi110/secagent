# SecAgent — AI 安全分析 Agent

基于 OWASP ASVS 的 AI 驱动白盒安全审计工具。双管线架构：AST 静态分析检测危险函数/注入，LLM + OWASP checklist 检测业务逻辑漏洞。支持 CVSS 3.1 自动评分、PoC 验证、独立复核和可视化报告。

## 快速开始

### 环境要求

- Python ≥ 3.10
- OpenAI 兼容 API（支持 tool calling）
- 唯一依赖：`httpx`

```bash
pip install -r requirements.txt
# 或安装为命令
pip install -e .
```

### 配置

复制 `.env.example` 为 `.env`，填入 API key：

```dotenv
SECAGENT_API_KEY=sk-your-key
SECAGENT_API_BASE=https://token-plan.maas.qianwenaiapi.com/compatible-mode/v1
SECAGENT_MODEL=deepseek-v4.1-flash-1214
```

也支持环境变量 `OPENAI_API_KEY` / `DEEPSEEK_API_KEY`，以及 CLI `--api-key` 参数。

### 运行

```bash
# Main 模式: AST 污点分析 + LLM 验证 (危险函数/注入/配置)
secagent run --mode main --repo ./target --live-url http://target:8001

# Biz 模式: OWASP checklist 驱动的业务逻辑审计
secagent run --mode biz --repo ./target --live-url http://target:8001

# Unified 模式: Main + Biz 合并 (推荐)
secagent run --mode unified --repo ./target --live-url http://target:8001

# 仅规则扫描 (不调用 LLM)
secagent rules --repo ./target

# 从已有产物重新渲染报告
secagent report --run-dir runs/target/
```

### 参数

| 参数 | 默认 | 说明 |
|------|------|------|
| `--mode` | unified | main / biz / unified |
| `--repo` | . | 目标源码路径 |
| `--out` | out | 产物输出目录 |
| `--live-url` | 无 | 只读动态验证目标 (GET/HEAD) |
| `--model` | deepseek-chat | LLM 模型名 |
| `--max-turns` | 80 | 每阶段最大轮次 |
| `--review-max-turns` | 40 | 复核阶段最大轮次（按 finding 数自动上调，至少每条 5 轮） |
| `--no-review` | 关 | 跳过独立复核 |
| `--verbose` | 关 | 实时打印工具调用 |

## 架构

```
┌─────────────────────────────────────────────────────────┐
│                   Unified Pipeline                       │
│                                                          │
│  ┌──────────────────────┐    ┌────────────────────────┐  │
│  │    MAIN PIPELINE     │    │     BIZ PIPELINE        │  │
│  │                      │    │                         │  │
│  │ AST Scan (0.3s)      │    │ Stage 1: 项目画像(LLM)  │  │
│  │   ↓                  │    │   ↓                     │  │
│  │ LLM Verify (80轮)    │→KB→│ Stage 1.5: OWASP模块选择│  │
│  │   ↓                  │    │   (代码, 0s)             │  │
│  │ Reviewer (40轮)      │    │   ↓                     │  │
│  │   ↓                  │    │ Stage 3: Checklist验证  │  │
│  │ main/findings.json   │    │   (LLM, 80轮)           │  │
│  └──────────────────────┘    │   ↓                     │  │
│                              │ Stage 4: 动态验证(LLM)    │  │
│                              │   ↓                     │  │
│                              │ Stage 5: Reviewer(40轮)  │  │
│                              │   ↓                     │  │
│                              │ biz/findings.json       │  │
│                              └────────────────────────┘  │
│                    ↓                                     │
│              Merge + Dedup                               │
│                    ↓                                     │
│         report.md + dashboard.html                       │
│         run_visualizer.html + trace.jsonl                │
└─────────────────────────────────────────────────────────┘
```

详见 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 产出物

每次运行生成：

| 文件 | 说明 |
|------|------|
| `findings.json` | 结构化发现（含 CVSS、证据、PoC） |
| `report.md` | Markdown 审计报告 |
| `dashboard.html` | 漏洞可视化面板（严重度/CVSS/验证状态/截图） |
| `run_visualizer.html` | Agent 运行过程可视化（Phase Timeline + Tool Flow） |
| `trace.jsonl` | 全量 LLM 交互日志 |
| `stage1-4_report.md` | Biz 各阶段独立报告 |
| `owasp_checklist.json` | OWASP 检查项状态追踪 |
| `kb.json` | 共享知识库 |

## OWASP 模块

Biz pipeline 基于 OWASP ASVS 检查项驱动。默认启用：

- `authentication.yaml` — 6 项检查（ASVS V2）
- `access_control.yaml` — 7 项检查（ASVS V4）

扩展新模块只需在 `secagent/owasp_modules/` 下添加 YAML 文件，无需改代码。详见 [owasp_modules/README.md](secagent/owasp_modules/README.md)。

## License

MIT
