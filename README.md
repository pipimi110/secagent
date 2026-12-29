# SecAgent：工具调用式安全分析 Agent

以 `ylinux_old`（<https://github.com/gwind/ylinux_old>，Python 2 / Django 1.x 时代社区源码）为分析对象的安全审计 Agent。核心特点：**模型自主决定调用哪些工具、调用顺序与调查深度**，从项目概览一直走到「代码证据校验 → 登记发现 → 独立复核 → PoC 验证 → 报告」。它不是固定顺序的脚本，也不是把规则结果一次性拼进 prompt。

> **重要提示（请先读）**
>
> 1. Agent 自动流程只使用匿名、同源的 GET/HEAD，不登录、不发送写方法，并且对已知会修改全局状态的 GET 路径有拒绝名单。
> 2. 为满足“报告包含明确的漏洞验证 PoC 和验证效果”，后续由人工/实验室脚本 **`scripts/lab_poc_verify.py`** 使用用户提供的管理员凭据、临时普通用户和**专用测试目录**做了主动验证。
> 3. 主动验证期间，清理一个创建在**已有** Wiki 目录中的测试主题，触发了被测应用的目录级联删除：**原 Catalog 1 及其全部主题丢失**。这是真实事故，原 Wiki 内容未恢复（容器镜像、host 工程目录、Docker 卷和 SQLite 残留中都没有找到备份/种子）。事后已通过 Docker 管理端口把测试环境**重置为干净基线**（应用与 admin 登录可用，无 Catalog/Topic）；重置恢复的是可用性，不是原数据。
> 4. 详见 [`docs/VALIDATION.md`](docs/VALIDATION.md) 第 5A 节、[`runs/ylinux_old/manual_notes.md`](runs/ylinux_old/manual_notes.md) 与 [`runs/ylinux_old/poc_lab_results.json`](runs/ylinux_old/poc_lab_results.json)。

## 1. 快速开始

### 1.1 环境与依赖

- Python ≥ 3.10
- 一个支持 OpenAI 兼容 `chat/completions` + `tools` 的模型 API
- 唯一第三方运行依赖：`httpx`

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt
# 可选：安装为命令
pip install -e .
```

### 1.2 配置模型 API

复制 `.env.example` 为 `.env`，填入 API key；也可以直接设置环境变量（已有环境变量优先于 `.env`）：

```dotenv
# 公共 DeepSeek API
SECAGENT_API_KEY=sk-...
SECAGENT_API_BASE=https://api.deepseek.com
SECAGENT_MODEL=deepseek-chat
```

或本次实际运行使用的 Qwen Token Plan 端点：

```dotenv
SECAGENT_API_KEY=sk-sp-...
SECAGENT_API_BASE=https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1
SECAGENT_MODEL=deepseek-v4.1-flash-1214
```

也支持任意本地 OpenAI 兼容服务（如 Ollama/vLLM），只要支持 tool calling。key 也接受 `SECAGENT_API_KEY`、`OPENAI_API_KEY`、`DEEPSEEK_API_KEY` 环境变量；`--api-key` 优先级最高。**API key 不会写入任何输出文件**（`run.json` 只记录模型名与 base URL）。

### 1.3 运行

```bash
# 0) 目标仓库（本工作区已经克隆在 ylinux_old/，提交 8a7316d…）
git clone --depth 1 https://github.com/gwind/ylinux_old.git ylinux_old

# 1) 只跑确定性规则线索（不调用 LLM）
python -m secagent rules --repo ylinux_old

# 2) 完整闭环：分析 → 独立复核 → 报告
#    动态探测可选；不给 --live-url 就只做静态分析
python -m secagent run \
  --repo ylinux_old \
  --out runs/ylinux_old \
  --live-url http://192.168.229.128:8001 \
  --api-base https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1 \
  --model deepseek-v4.1-flash-1214 \
  --max-turns 44 \
  --review-max-turns 48 \
  --max-findings 10 \
  --max-context-chars 600000

# 3) 只做分析、不复核
python -m secagent analyze --repo ylinux_old --out runs/analyze_only

# 4) 从既有产物重新渲染报告（会附加 manual_notes.md，不调用 LLM）
#    --embed-images 把截图以 data URI 写入 report.md（当前交付报告就是这样生成的，单文件自包含）
python -m secagent report --run-dir runs/ylinux_old --embed-images
```

参数默认值：

| 参数 | 默认 | 说明 |
|---|---|---|
| `--repo` | `.` | 目标源码仓库 |
| `--out` | `out` | 产物目录 |
| `--live-url` | 无 | 只读动态目标；仅允许同源 GET/HEAD |
| `--model` | `SECAGENT_MODEL` / `deepseek-chat` | 模型名 |
| `--api-base` | `https://api.deepseek.com` | OpenAI 兼容 base URL |
| `--max-turns` | 36 | 分析端 LLM 轮次预算 |
| `--review-max-turns` | 24 | 复核端轮次预算 |
| `--max-findings` | 20 | 最多登记发现数 |
| `--max-context-chars` | 160000 | 上下文压缩阈值；1M 上下文模型可调大 |
| `--no-review` | 关 | 跳过独立复核 |
| `--verbose` | 关 | 实时打印每轮工具调用 |

## 2. 它怎么工作

```
                 ┌─────────────────── 分析 Agent（模型自主决策） ───────────────────┐
 repo + rules ──▶│  repo_overview / list_files / search / read_file / scan_rules    │
   + live-url    │  ──▶ 模型选择下一步 ──▶ 工具返回 ──▶ 模型继续/结束                 │
                 │  submit_finding ──▶ 证据校验（原文、行号容错、去重、schema、PoC） │
                 │  finish ──▶ 总结 + 覆盖声明 + 未决问题                            │
                 └───────────────────────────┬───────────────────────────────────────┘
                                             │ findings + 证据
                                             ▼
                 ┌─────────────────── 复核 Agent（独立上下文） ────────────────────┐
                 │  只拿到发现列表，不继承分析对话；自主读代码/探测；给 verdict    │
                 └───────────────────────────┬───────────────────────────────────────┘
                                             ▼
        人工/实验室 PoC 验证阶段（可选，scripts/lab_poc_verify.py）
        ── 写 poc/verification 字段，执行浏览器/HTTP/XML-RPC 验证并记录
                                             ▼
                      确定性渲染：report.md / findings.json / run.json / trace.jsonl
```

工具清单：

| 工具 | 作用 | 边界 |
|---|---|---|
| `repo_overview` | 仓库概览：文件数、扩展名、最大文件、入口配置 | 只读 |
| `list_files` | 列文件，可 glob 过滤 | 只读，跳过 `.git` 等 |
| `search` | 文本/正则搜索，返回 `路径:行号:内容` | 只读 |
| `read_file` | 按行读文件（带行号） | 路径限制在仓库内 |
| `scan_rules` | 16 个兼容 Python 2 的确定性规则函数（`config_settings` 内含多个子规则），给出**线索** | 只读 |
| `http_probe` | 对同源目标发起 GET/HEAD，记录状态码/响应头/正文 | 拒绝写方法；对已知修改全局状态的 GET 路径有拒绝名单 |
| `submit_finding` | 提交发现；校验证据、schema、poc/verification，通过才登记 | 分析端 |
| `finish` | 结束分析，给出 summary/coverage/open_questions | 终态工具 |
| `submit_review` | 对单条发现给出独立结论与理由 | 复核端，必须覆盖全部 finding_id |
| `finish_review` | 结束复核 | 终态工具 |

**模型自主性**：控制器只提供 tool schema、执行模型选择的工具并管理轮次预算；具体工具顺序没有状态机。实际运行里出现过先 `scan_rules` 再定向读模板、先 `http_probe` 再回读代码、证据被拒后重读重提等多种顺序。

**每条发现现在必须包含**：

- `evidence`：至少一条 `path/line/quote`，quote 必须与仓库原文匹配（校验器支持行号 ±20 行自动纠正；证据被拒会在工具结果中返回附近真实代码供修正）；
- `poc`：具体可复现的请求/步骤/payload 与预期效果（凭据用占位符）；
- `verification`：`{status, method, observed, artifact?}`，`status` 为 `verified` / `partially_verified` / `not_executed`。**未实际执行必须写 `not_executed`，禁止编造动态结果**；报告中逐条显示“漏洞验证 PoC”和“验证效果”。

**独立复核**：复核 Agent 使用全新上下文，只读取 findings，不继承分析端论证；可 `read_file`/`http_probe` 重新核实，并可把发现判为 `refuted`。最终运行 10 条全部 `confirmed`，但复核人纠正了 F-003/F-009/F-010 的表述；历史尝试中曾出现 `uncertain` 与未复核项。复核不是无条件盖章。

**预算与收口**：分析/复核端在约 55%/75%/90% 轮次收到提醒；最后一轮若仍未 finish，控制器会通过 `tool_choice` 强制终态工具。实际最终运行双方都自然调用 finish，未触犯强制路径。

## 3. 分析范围

重点类别：`xss`、`access_control`、`csrf`、`authentication`、`injection`、`file_handling`、`deserialization`、`misconfiguration`、`open_redirect`、`crypto`、`denial_of_service`。

**不在本轮范围**：第三方依赖 CVE 扫描、供应链、前端业务逻辑深度审计、运行环境配置差异、并发竞态、密码学协议实现、完整登录后利用。目标项目是 2011 年左右的 Django 1.x/Python 2 代码，现代 SAST 工具无法可靠解析，因此自带 15 条规则作为**线索**，规则命中永不直接成为结论。

## 4. 产物

一次完整运行会在 `--out` 下生成：

| 文件 | 内容 |
|---|---|
| `report.md` | 人类可读报告：摘要、发现表、逐条证据、**PoC/验证效果**、复核意见、覆盖声明、附录 C（人工验证/事故）；当前交付版的截图已 base64 内嵌 |
| `findings.json` | 最终结构化发现（含 `review`、`poc`、`verification`） |
| `findings_initial.json` | 分析端原始提交（复核前；不含后补 PoC） |
| `run.json` | 目标 commit、模型/端点、轮次、停止原因、token 用量、工具统计、探测列表 |
| `trace.jsonl` | 逐事件追踪（assistant/工具调用/结果/耗时/错误/压缩/预算提醒） |
| `analyst_messages.json` / `reviewer_messages.json` | 两端实际消息 |
| `rule_leads.json` | 确定性规则线索原始列表 |
| `poc_lab_results.json` | 主动 PoC 验证的 HTTP/XML-RPC/哈希/清理/事故记录（本次补充） |
| `manual_notes.md` | 人工验证补充与目录级联删除事故（本次补充，渲染进报告附录 C） |
| `poc_screenshots/` | 全部 10 条发现的验证截图源文件（3 张 Chromium 实际页面 + 7 张验证记录截图）；`evidence/` 为证据卡 HTML |

报告与发现不包含 API key；测试账号口令只通过环境变量传入，不写入产物。

## 5. 本次实际运行

报告：[`runs/ylinux_old/report.md`](runs/ylinux_old/report.md)；结构化发现：[`findings.json`](runs/ylinux_old/findings.json)；追踪：[`trace.jsonl`](runs/ylinux_old/trace.jsonl)；运行元数据：[`run.json`](runs/ylinux_old/run.json)。

- 首次使用 DeepSeek 公共 API 时返回 HTTP 402（余额不足），随后改用 Qwen Token Plan 的 OpenAI 兼容端点与 `deepseek-v4.1-flash-1214`。
- 分析端 43 轮、复核端 39 轮；两端均自然 `finish`。共 **10 条发现：high 6 / medium 4，复核 10/10 confirmed**；68 条 finding/review 证据重新校验 68/68 通过。分析端有一次证据行号不匹配被拒、下一轮修正后成功登记。
- 10 条发现覆盖：注册/重置密码页反射型 XSS；回复 `markup='none'` 存储型 XSS；`editPostAJAX` IDOR；Login/Logout 开放重定向；缺失 CSRF 中间件；匿名 `/lab/update_post_profile` 写库；DEBUG + 目录索引；XML-RPC 仅认证不鉴权删除；上传文件名进入 JS/HTML；单轮 SHA1 弱口令哈希。
- **PoC 验证状态：9 条 `verified`、1 条 `partially_verified`（F-009）**。已验证项包括：
  - 反射型/存储型 XSS：Chromium 实际执行，`document.title` 被改写、页面注入可见标记（`poc_screenshots/`）；
  - F-003/F-005/F-008：用管理员创建的**无 staff/superuser 权限**临时普通用户，实际执行 IDOR 改帖、无 CSRF token 的 POST、XML-RPC `delete_topic`（返回 `True`）；
  - F-004：匿名 logout 与登录后 next 均 302 到外域；
  - F-007：404/500 调试页与 `/ymedia/js/` 目录索引；
  - F-010：离线按应用哈希格式复现，6 位数字空间 1,000,000 在约 0.088 秒内还原；
  - F-006 使用原复核运行的 `GET /lab/update_post_profile` 证据，未重复执行（会改库）；F-009 只验证了匿名 `/lab/uploadsf` 的文件名反射，`</script>` 因 basename 去掉 `/` 未能确认执行，主路径未执行，见 `findings.json` 的 `verification`。
- **事故**：第一次主动测试在已有目录里创建测试主题；清理时调用被测应用自己的删除路由，触发 `Catalog.last_topic/last_post` 等外键的默认 CASCADE，**原 Catalog 1 及全部主题被删除**。之后所有测试改用专用目录、临时普通用户，并在结束时清理；最终测试环境只有 admin 用户、没有 Catalog/Topic。**事后已通过 Docker 管理端口重置为干净基线**（`/`、`/wiki/`、`/admin/login/` 返回 200，admin 登录成功，容器 healthy）；但**原始 Wiki 内容未恢复**，因为容器、镜像层、host 工程目录和 Docker 卷中都没有备份/种子。这个级联删除问题不在 Agent 的 10 条发现中，作为额外人工发现在报告附录 C 中记录。详见 [`docs/VALIDATION.md`](docs/VALIDATION.md) 第 5A 节。
- **截图**：报告为全部 10 条发现都直接内嵌了截图（位于各条的“验证效果”下）。当前 `report.md` 用 `data:image/png;base64,...` 把 PNG 写入文件本身（单文件自包含，移动 report.md 不会丢图）；源 PNG 和证据卡 HTML 仍在 `poc_screenshots/`。其中 F-001、F-002、F-007 是 Chromium 实际页面截图；F-003/F-004/F-005/F-006/F-008/F-009/F-010 是**明确标注的验证记录截图**（由实际 HTTP/XML-RPC/CLI 结果渲染，不是重新执行时的现场浏览器画面）。生成脚本为 `scripts/render_evidence_cards.py`。重新渲染时加 `--embed-images` 可保持 base64 内嵌。

主动 PoC 验证的复现命令（**只在授权的测试环境、已备份/可恢复、并确认操作边界时使用**）：

```bash
# 凭据只放环境变量，不写入文件
export POC_USER='<test-admin>'
export POC_PASS='<test-admin-password>'
export SECAGENT_LIVE_URL='http://192.168.229.128:8001'

python scripts/lab_poc_verify.py prepare   # 创建专用目录、测试主题与 XSS 回复
# 可选：用浏览器打开 prepare 输出的 browse_url，确认 document.title 是否被改写
python scripts/lab_poc_verify.py finish    # IDOR/CSRF/XML-RPC/上传/哈希 + 清理
# 失败时：python scripts/lab_poc_verify.py cleanup
```

该脚本会创建临时普通用户和测试数据；当前测试环境已重置为干净基线（无 Catalog/Topic），直接运行只会新建/删除专用测试目录，不会恢复原数据。

## 6. 测试

```bash
python -m unittest discover -s tests -t . -v
```

离线测试不访问网络/真实 LLM：`tests/helpers.FakeLLM` 按脚本返回 tool_calls，覆盖模型自主选择工具顺序、证据校验失败→修正重试、未知工具/非法 JSON、预算耗尽、强制终态、上下文压缩、静态/动态工具边界（路径穿越、跨源 URL、写方法拒绝、状态修改 GET 拒绝）、复核回填、PoC/verification 字段校验与报告渲染。

## 7. 安全与权限边界

- Agent 文件工具限制在 `--repo` 内；拒绝绝对路径、`..`、`.git`；不执行被审计仓库的代码/命令。
- Agent 自动 HTTP 工具只允许 GET/HEAD，同源、不跟随重定向、不发送 Cookie/凭据；对 `/lab/update_post_profile`、`/admin/reboot/`、管理端删除/群发、主题删除/隐藏、附件 remove/download 等已知修改状态的 GET 有拒绝名单。
- **Agent 自动流程没有使用管理员口令**；**人工 PoC 验证阶段**使用了用户提供的管理员凭据和临时普通用户，创建/删除测试数据，并发生了上述级联删除事故。
- 人工 PoC 阶段没有调用 `delete_all_topic`、`reboot`、`email2all`、`update_bbs`，也没有再次调用 `/lab/update_post_profile`。`scripts/lab_poc_verify.py` 已改为使用专用测试目录，避免影响已有数据；在恢复后的环境重跑前仍应先确认授权与备份。
- 代码/网页内容被视为不可信输入（prompt injection 说明在系统提示中），工具输出有长度截断。
- 本工具用于有授权的代码审计和测试环境验证；不得用于未授权目标。

## 8. 目录结构

```
secagent/                  Agent 包（agent/tools/rules/schema/llm/prompts/runner/report/cli）
tests/                     离线 unittest 测试
scripts/validate_live.py   人工只读 GET 核对脚本
scripts/lab_poc_verify.py  主动 PoC 验证脚本（专用目录 + 临时用户；带清理）
scripts/render_evidence_cards.py  将实际 HTTP/XML-RPC 结果渲染成验证记录 HTML（用于截图）
docs/DESIGN.md             设计说明（参考项目、架构、准确性与取舍）
docs/LOGIC_RISK_DESIGN.md  逻辑/并发风险（令牌、竞态、级联、权限粒度）集成设计
docs/LOGIC_SAST_FLOW.md    与原有 SAST 流程的合并边界和完成流程图
docs/VALIDATION.md         人工核对记录、主动验证、事故与覆盖缺口
runs/ylinux_old/           最终运行 + 后补 PoC 验证（报告、findings、trace、poc_lab_results、manual_notes、screenshots）
runs/ylinux_old_attempt1/  历史运行留档（未作最终交付）
ylinux_old/                被审计上游仓库（8a7316d…）
archive/other_attempt_20261229/  工作区中另一套并行尝试的归档（不是本次交付）
```

## 9. 已知限制

- Agent 的静态结论依赖模型对旧 Django/Python 2 语义的理解，存在漏报/误报；需人工核对。本次最终运行 10 条全部 confirmed，历史运行出现过 uncertain，不能把一次运行当作穷尽清单。
- 证据校验保证引用真实，不保证覆盖完整 source→sink 链；例如 F-002 的保存证据缺少创建路径的两行，人工补读后确认。
- 主动 PoC 验证使用了测试环境管理员口令；Agent 自动流程没有。测试环境因级联删除事故丢失原始数据；事后已通过 Docker API 重置为干净基线并验证可用，但原始 Catalog 1 内容未恢复。
- **F-009 仅部分验证**；F-005 未做浏览器级跨站端到端复现（现代 SameSite 会影响跨站 POST，但 GET 状态变更入口不受影响）；F-003 的 finding impact 文本仍偏大，复核人已纠正为“只能修改他人帖子”。
- 没有做依赖 CVE 关联；`lib/` 下的 vendor 代码属于阅读范围但重点在业务路径。
- 独立复核降低但不能消除同族模型偏差。

## 10. 参考

- [ylinux_old（gwind）](https://github.com/gwind/ylinux_old)
- OWASP Top 10 2021 / CWE 分类
- OpenAI Chat Completions tools 协议
- 设计参考：[OpenAI Agents SDK](https://github.com/openai/openai-agents-python)、[LangGraph](https://github.com/langchain-ai/langgraph)、[SWE-agent](https://github.com/SWE-agent/SWE-agent)、[AutoGen](https://github.com/microsoft/autogen)、[CrewAI](https://github.com/crewAIInc/crewAI)、[CAI](https://github.com/aliasrobotics/cai)、[Semgrep](https://github.com/semgrep/semgrep)、[Bandit](https://github.com/PyCQA/bandit)。具体借鉴/裁剪见 [`docs/DESIGN.md`](docs/DESIGN.md) 第 1.1 节。
