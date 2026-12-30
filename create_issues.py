"""Create GitHub issues for identified problems and add to project."""
import json, subprocess, time

REPO = "pipimi110/secagent"
PROJECT_ID = "PVT_kwHOA5Tl784Bxi4I"

def gh(args):
    r = subprocess.run(["gh"] + args, capture_output=True, encoding="utf-8", errors="replace")
    return (r.stdout or "").strip(), (r.stderr or "").strip()

def create_issue(title, body, labels):
    out, err = gh(["issue", "create", "--repo", REPO, "--title", title, "--body", body] + 
                  [f"--label={l}" for l in labels])
    # Extract issue number from URL
    if out.startswith("http"):
        num = out.rstrip("/").split("/")[-1]
        return num
    return None

def add_to_project(issue_num):
    # Get issue node ID
    out, _ = gh(["issue", "view", issue_num, "--repo", REPO, "--json", "id"])
    data = json.loads(out)
    node_id = data["id"]
    
    mutation = json.dumps({"query": f'mutation {{ addProjectV2ItemById(input: {{projectId: "{PROJECT_ID}", contentId: "{node_id}"}}) {{ item {{ id }} }} }}'})
    with open("_t.json", "w") as f:
        f.write(mutation)
    gh(["api", "graphql", "--input", "_t.json"])
    time.sleep(0.3)

issues = [
    {
        "title": "[Main] AST预扫描结果被LLM部分忽略，召回率损失",
        "labels": ["bug", "P1"],
        "body": """## 问题
ast_scan返回31条发现，但main pipeline只提交了14条。LLM验证过程中将部分真实漏洞判定为误报后跳过（如Pickle RCE在某些运行中未出现）。

## 原因
LLM对AST发现的信任度不够，倾向于自行判断而非信任结构化扫描结果。

## 改进方向
- 在prompt中明确区分"AST已确认的结构化发现"和"需要LLM自行探索的区域"
- 对AST HIGH/CRITICAL发现设置更强的提交倾向（不允许轻易跳过）
- 增加AST发现的confidence字段，让LLM知道哪些是高置信度的

## 涉及模块
secagent/prompts.py, secagent/unified_runner.py (main pipeline)"""
    },
    {
        "title": "[Main] Reviewer覆盖率不完整，部分finding未被复核",
        "labels": ["enhancement", "P1"],
        "body": """## 问题
Main reviewer 40轮未能覆盖所有finding，存在unreviewed项。且部分confirmed仅靠代码审查，未做http_probe动态验证。

## 改进方向
- 增加review_max_turns或根据finding数量动态调整
- Reviewer prompt中强调每条finding必须http_probe验证（如有live_url）
- 考虑reviewer也使用ast_scan交叉验证

## 涉及模块
secagent/unified_runner.py, secagent/prompts.py (reviewer prompt)"""
    },
    {
        "title": "[Unified] Main和Biz重复发现，去重逻辑不够精确",
        "labels": ["bug", "P1"],
        "body": """## 问题
合并后24条中有重复（CSRF、DEBUG、Open Redirect等两条线都报了）。当前去重按category+evidence location匹配，同一漏洞不同证据位置被当作两条。

## 改进方向
- 去重时增加语义相似度比较（标题关键词重叠度）
- 合并重复finding时保留两条线的证据和CVSS评分
- 或在Biz Stage 3注入Main的findings列表，让Biz主动避免重复

## 涉及模块
secagent/unified_runner.py (run_unified_pipeline merge logic)"""
    },
    {
        "title": "[Biz] Stage 1项目画像消耗过多轮次",
        "labels": ["optimization", "P1"],
        "body": """## 问题
Stage 1用了57-72轮才输出项目画像，占总轮次1/3。LLM读了太多文件试图全面理解，没有明确停止条件。

## 数据
- biz_v4_cn: Stage 1 = 57 turns
- biz_v3: Stage 1 = 72 turns (达到max_turns被截断)

## 改进方向
- 限制Stage 1 max_turns为20-25
- Prompt中明确画像的输出格式和范围，避免无限探索
- 提供关键文件列表作为起点（urls.py, settings.py, models/*.py），而非让LLM自己找

## 涉及模块
secagent/unified_runner.py (stage1 max_turns), secagent/prompts.py"""
    },
    {
        "title": "[Biz] Stage 2 compile_rule产出质量不稳定",
        "labels": ["enhancement", "P2"],
        "body": """## 问题
LLM写了~30条规则，但很多search_pattern过于宽泛或狭窄，run_custom_scan返回噪音大。LLM缺乏对正则精确度的反馈机制。

## 改进方向
- run_custom_scan返回匹配数量统计，让LLM能评估规则质量
- 增加refine_rule工具：LLM可以根据初扫结果调整pattern
- compile_rule时做基本的正则语法校验
- 在prompt中给出好的规则示例

## 涉及模块
secagent/tools.py (compile_rule, run_custom_scan)"""
    },
    {
        "title": "[Biz] Stage 3首次submit过晚，读代码时间过长",
        "labels": ["optimization", "P1"],
        "body": """## 问题
Stage 3前39轮都在read_file/http_probe，Turn 40才首次submit_finding。prompt中的'验证一条提交一条'指令未被充分遵循。

## 数据
- biz_v4_cn: first submit at Turn 40 (out of 80)
- v3 (旧架构): first submit at Turn 19

## 改进方向
- 在Stage 3 prompt开头更强调即时提交
- agent.py中对biz stage增加submit频率检查（类似ast_scan nudge）
- Stage 2输出的扫描结果应包含足够上下文，减少Stage 3重新read_file的需要

## 涉及模块
secagent/prompts.py (biz stage3), secagent/agent.py"""
    },
    {
        "title": "[Biz] Stage 4动态验证效率低，重复probe同一URL",
        "labels": ["optimization", "P2"],
        "body": """## 问题
Stage 4用66轮做了大量http_probe，很多是对同一URL的重复探测。LLM没有缓存之前的probe结果。

## 改进方向
- http_probe工具增加结果缓存（同path+method不重复请求）
- Stage 4 prompt中提醒LLM利用已有probe结果
- 限制Stage 4 max_turns为30-40

## 涉及模块
secagent/tools.py (http_probe caching), secagent/unified_runner.py (stage4 max_turns)"""
    },
    {
        "title": "[Biz] 阶段间上下文传递丢失细节",
        "labels": ["enhancement", "P2"],
        "body": """## 问题
Stage 2扫描结果以文本传给Stage 3，但Stage 3经常需要重新read_file查看同样代码。Stage 2的文本摘要不够详细，或compaction压缩掉了关键信息。

## 改进方向
- Stage 2输出结构化JSON而非自由文本（包含file:line:snippet）
- Stage 3 prompt中直接嵌入Stage 2的结构化结果
- 增加context carry-over机制：Stage N的关键发现自动注入Stage N+1的初始消息

## 涉及模块
secagent/unified_runner.py (stage间数据传递), secagent/prompts.py"""
    },
    {
        "title": "[Architecture] 缺少跨阶段去重和反馈循环",
        "labels": ["enhancement", "P2"],
        "body": """## 问题
1. Main和Biz独立运行，同一漏洞可能被两条线以不同角度报告两次
2. Biz Stage 3发现的漏洞不会反馈给Main的AST引擎生成新规则
3. 两条线是完全串行的单向流，没有互相学习

## 改进方向
- Unified模式增加post-merge dedup阶段（语义级去重）
- Biz发现的新模式可以compile_rule后供后续Main运行使用
- 考虑并行运行Main和Biz，共享findings列表实时去重

## 涉及模块
secagent/unified_runner.py"""
    },
    {
        "title": "[Performance] 总耗时过长(~33min)，不适合CI/CD",
        "labels": ["optimization", "P2"],
        "body": """## 问题
完整unified运行约33分钟。瓶颈分布：
- Main: ~8min (76 analyst + 39 reviewer turns)
- Biz Stage 1: ~8min (57 turns)
- Biz Stage 2: ~6min (46 turns)  
- Biz Stage 3: ~10min (80 turns, hit max)
- Biz Stage 4: ~9min (66 turns)

## 改进方向
- Stage 1限轮次(20-25)可省~5min
- Stage 3/4限轮次+提高提交效率可省~8min
- Main和Biz并行运行(需重构为async)可省~8min
- 增加增量分析能力(只分析变更文件)

## 目标
快速模式(CI): <5min, 标准模式: <15min, 深度模式: <30min

## 涉及模块
secagent/unified_runner.py, secagent/config.py"""
    },
    {
        "title": "[Feature] 缺少增量分析能力",
        "labels": ["enhancement", "P2"],
        "body": """## 问题
每次运行都从头开始。如果代码只改了一个文件，仍然要重新跑全部阶段。没有缓存、没有diff检测。

## 改进方向
- 基于git diff检测变更文件
- 缓存AST签名表和上轮findings
- 只对变更文件重新执行相关阶段的分析
- 未变更文件的findings直接继承

## 涉及模块
新增 secagent/incremental.py, 修改 unified_runner.py"""
    },
]

created = []
for issue in issues:
    print(f"Creating: {issue['title'][:60]}...")
    num = create_issue(issue["title"], issue["body"], issue["labels"])
    if num:
        print(f"  -> #{num}")
        add_to_project(num)
        created.append(num)
    else:
        print(f"  -> FAILED")
    time.sleep(0.5)

print(f"\nCreated {len(created)} issues: {created}")

import os
if os.path.exists("_t.json"):
    os.remove("_t.json")
