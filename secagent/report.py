"""Deterministic rendering of artifacts into a human-readable Markdown report."""

from __future__ import annotations

import base64
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from .util import now_iso

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
VERDICT_LABEL = {
    "confirmed": "✅ 复核确认",
    "uncertain": "⚠️ 存疑",
    "refuted": "❌ 复核否定",
    "unreviewed": "— 未复核",
}
VERIFICATION_LABEL = {
    "verified": "✅ 已验证",
    "partially_verified": "⚠️ 部分验证",
    "not_executed": "— 未执行",
    "missing": "— 未提供",
}


def _finding_review(f: dict) -> dict:
    return f.get("review") or {"verdict": "unreviewed", "reason": "复核环节未覆盖该发现", "evidence": []}


def _finding_verification(f: dict) -> dict:
    v = f.get("verification")
    return v if isinstance(v, dict) else {"status": "missing", "method": "", "observed": ""}


def _loc(f: dict) -> str:
    ev = (f.get("evidence") or [{}])[0]
    return f"{ev.get('path', '?')}:{ev.get('line', '?')}"


def _cell(value: Any) -> str:
    """Escape a value for a GitHub-flavoured Markdown table cell."""
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").strip()


def _code_block(text: str, lang: str = "python") -> str:
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}{lang}\n{text}\n{fence}"


def render_report(
    meta: dict,
    analyst: dict,
    reviewer: Optional[dict],
    findings: List[dict],
    rule_leads: List[dict],
    probes: List[dict],
    manual_notes: Optional[str] = None,
    embed_images: bool = False,
    image_base_dir: Optional[Path] = None,
) -> str:
    cfg = meta.get("config", {})
    lines: List[str] = []
    add = lines.append

    add("# SecAgent 安全分析报告")
    add("")
    add(f"- 目标仓库: `{cfg.get('repo', '')}`")
    add(f"- 提交: `{meta.get('target_commit', 'unknown')}`")
    add(f"- 生成时间: {meta.get('generated_at') or now_iso()}")
    add(f"- 模型: `{cfg.get('model', '')}` (OpenAI-compatible endpoint)")
    add(f"- 动态目标: `{cfg.get('live_url') or '未配置（仅静态分析）'}`")
    add(f"- 分析端: {analyst.get('turns', 0)} 轮 / 停止原因 `{analyst.get('stop_reason', '')}`；"
        f"复核端: {reviewer.get('turns', 0) if reviewer else 0} 轮 / 停止原因 `{reviewer.get('stop_reason', '') if reviewer else 'N/A'}`")
    add("")
    add("> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。"
        "结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。")
    if manual_notes:
        add("")
        add("> ⚠️ 本报告含人工验证补充/事故记录（附录 C）；在复现或继续测试前请先阅读。")
    add("")

    # -------------------------------------------------------------- summary
    add("## 1. 结论摘要")
    add("")
    counted = [f for f in findings if _finding_review(f).get("verdict") != "refuted"]
    by_sev = Counter(f.get("severity", "unknown") for f in counted)
    by_verdict = Counter(_finding_review(f).get("verdict", "unreviewed") for f in findings)
    by_verification = Counter(_finding_verification(f).get("status", "missing") for f in findings)
    add(
        f"- 共登记 **{len(findings)}** 条发现；排除复核否定后保留 **{len(counted)}** 条"
        f"（critical {by_sev.get('critical', 0)} / high {by_sev.get('high', 0)} /"
        f" medium {by_sev.get('medium', 0)} / low {by_sev.get('low', 0)}）。"
    )
    add(
        "- 复核结果: "
        + "，".join(f"{VERDICT_LABEL.get(k, k)} {v}" for k, v in sorted(by_verdict.items()))
        + "。"
    )
    add(
        "- PoC 验证状态: "
        + "，".join(f"{VERIFICATION_LABEL.get(k, k)} {v}" for k, v in sorted(by_verification.items()))
        + "（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。"
    )
    if reviewer and reviewer.get("final"):
        add("")
        add("**复核人总结**")
        add("")
        add(reviewer["final"].get("summary", "") or "（空）")
    add("")
    add("**分析 Agent 工作总结**")
    add("")
    add(analyst.get("final", {}).get("summary", "") or "（空）")
    add("")

    # ------------------------------------------------------------- findings
    ordered = sorted(
        findings,
        key=lambda f: (
            1 if _finding_review(f).get("verdict") == "refuted" else 0,
            SEVERITY_ORDER.get(f.get("severity", "low"), 9),
            _finding_review(f).get("verdict") != "confirmed",
            f.get("id", ""),
        ),
    )
    add("## 2. 发现总览")
    add("")
    if not findings:
        add("未提交任何发现。可能是代码确实未发现该类问题，也可能是 Agent 覆盖不足——请结合第 5 节的覆盖说明判断。")
    else:
        add("| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |")
        add("|---|---|---|---|---|---|---|---|---|")
        for f in ordered:
            rv = _finding_review(f).get("verdict", "unreviewed")
            vs = _finding_verification(f).get("status", "missing")
            add(
                f"| {_cell(f.get('id'))} | {_cell(f.get('title'))} | {_cell(f.get('category'))} | {_cell(f.get('cwe'))} |"
                f" {_cell(f.get('severity'))} | {_cell(f.get('confidence'))} | {_cell(VERDICT_LABEL.get(rv, rv))} |"
                f" {_cell(VERIFICATION_LABEL.get(vs, vs))} | {_cell(_loc(f))} |"
            )
    add("")

    add("## 3. 详细发现")
    add("")
    if not findings:
        add("（无）")
        add("")
    for f in ordered:
        review = _finding_review(f)
        add(f"### {f.get('id')} · {f.get('title')} `[{f.get('severity')}]`")
        add("")
        add(f"- 类别: `{f.get('category')}` · CWE: `{f.get('cwe')}` · 置信度: `{f.get('confidence')}`")
        add(f"- 复核: {VERDICT_LABEL.get(review.get('verdict'), review.get('verdict'))}")
        add(f"- 前置条件: {f.get('preconditions', '')}")
        add("")
        add("**问题描述**")
        add("")
        add(f.get("summary", ""))
        add("")
        add(f"- **输入来源 (source)**: {f.get('source', '')}")
        add(f"- **危险点 (sink)**: {f.get('sink', '')}")
        add(f"- **影响 (impact)**: {f.get('impact', '')}")
        add(f"- **修复建议**: {f.get('remediation', '')}")
        add("")
        add("**代码证据**")
        add("")
        for ev in f.get("evidence", []):
            add(f"`{ev.get('path')}:{ev.get('line')}`")
            add("")
            add(_code_block(str(ev.get("quote", "")).rstrip()))
            add("")
        if f.get("dynamic_evidence"):
            add("**动态观察**")
            add("")
            add(f.get("dynamic_evidence", ""))
            add("")
        add("**漏洞验证 PoC**")
        add("")
        if f.get("poc"):
            add(str(f.get("poc")))
        else:
            add("（该发现未提供 PoC；详见覆盖说明与人工核对记录。）")
        add("")
        verification = _finding_verification(f)
        vs = verification.get("status", "missing")
        method = verification.get("method", "")
        add(
            f"**验证效果**（{VERIFICATION_LABEL.get(vs, vs)}"
            + (f"，方法: {method}" if method else "")
            + "）"
        )
        add("")
        add(str(verification.get("observed") or "（未提供验证观察）"))
        screenshot = verification.get("screenshot")
        if screenshot:
            caption = str(verification.get("screenshot_caption") or f"{f.get('id')} 验证截图")
            caption = caption.replace("]", "\\]")
            image_ref = screenshot
            if embed_images and image_base_dir is not None:
                base = Path(image_base_dir).resolve()
                candidate = (base / screenshot).resolve()
                try:
                    inside = candidate.is_relative_to(base)
                except AttributeError:  # pragma: no cover - Python < 3.9 fallback
                    inside = str(candidate).startswith(str(base))
                if inside and candidate.is_file():
                    mime = "image/png" if candidate.suffix.lower() == ".png" else "image/jpeg"
                    encoded = base64.b64encode(candidate.read_bytes()).decode("ascii")
                    image_ref = f"data:{mime};base64,{encoded}"
            add("")
            add(f"![{caption}]({image_ref})")
        if verification.get("artifact"):
            add("")
            add(f"验证记录: `{verification.get('artifact')}`")
        add("")
        if review.get("reason"):
            add(f"**复核意见**（{VERDICT_LABEL.get(review.get('verdict'), review.get('verdict'))}）: {review.get('reason')}")
            add("")
        add("---")
        add("")

    # --------------------------------------------------- rejected/uncertain
    rejected = [f for f in findings if _finding_review(f).get("verdict") == "refuted"]
    uncertain = [f for f in findings if _finding_review(f).get("verdict") in ("uncertain", "unreviewed")]
    add("## 4. 复核否定的发现")
    add("")
    if rejected:
        for f in rejected:
            add(f"- **{f.get('id')} {f.get('title')}**（{f.get('category')} / {f.get('cwe')}，"
                f"{f.get('severity')}）: {_finding_review(f).get('reason', '')}")
    else:
        add("无。")
    add("")
    add("## 5. 存疑或未复核的发现")
    add("")
    if uncertain:
        for f in uncertain:
            add(f"- **{f.get('id')} {f.get('title')}**（{f.get('category')}，复核: "
                f"{VERDICT_LABEL.get(_finding_review(f).get('verdict'), '')}）: "
                f"{_finding_review(f).get('reason', '')}")
    else:
        add("无。")
    add("")

    # ------------------------------------------------------- scope/method
    add("## 6. 范围、方法与覆盖")
    add("")
    add("- **目标**: ylinux_old 的 Web 应用源码（Django 1.x / Python 2 风格）。")
    add("- **类别**: xss、csrf、访问控制/授权、认证与会话、注入、文件处理、反序列化、安全配置、开放重定向、密码学、拒绝服务（以代码证据为准）。")
    add("- **方法**: 模型自主决定工具调用顺序的 ReAct 式循环（repo_overview / list_files / search / read_file / scan_rules / submit_finding / finish"
        + ("；并可用 http_probe 做非破坏性 GET/HEAD" if cfg.get("live_url") else "")
        + "）。确定性规则只提供线索；每条发现必须通过代码证据校验；随后由独立的复核 Agent 逐条确认/存疑/否定。")
    add("- **分析/复核 Agent 的动态边界**: 只允许同源 GET/HEAD；拒绝 POST/PUT/DELETE；对已知会修改全局状态的 GET 路径有拒绝名单；不登录、不使用管理员口令、不发送 Cookie。")
    add("- **PoC 验证（人工/实验室）**: 在用户授权的测试环境中，验证脚本使用测试账号登录、创建并清理专用测试数据，执行了匿名 GET、登录后 POST、XML-RPC 与浏览器级 XSS 检查；"
        "未执行 delete_all_topic、reboot 等破坏性接口。测试账号/口令不会写入报告或仓库；每条观察与清理结果见 `poc_lab_results.json`。")
    add("")
    add("**分析 Agent 的覆盖声明**")
    add("")
    add(analyst.get("final", {}).get("coverage", "") or "（Agent 未提供覆盖声明）")
    add("")
    if reviewer and reviewer.get("final"):
        add("**复核 Agent 的覆盖声明**")
        add("")
        add(reviewer["final"].get("coverage", "") or "（未提供）")
        add("")
    add("**未决问题（分析 Agent）**")
    add("")
    add(analyst.get("final", {}).get("open_questions", "") or "（无）")
    add("")

    add("## 7. 过程可追溯性")
    add("")
    add(f"- 分析端工具调用统计: {', '.join(f'{k}={v}' for k, v in sorted((analyst.get('stats') or {}).items())) or '无'}")
    if reviewer:
        add(f"- 复核端工具调用统计: {', '.join(f'{k}={v}' for k, v in sorted((reviewer.get('stats') or {}).items())) or '无'}")
    files_read = analyst.get("files_read") or {}
    add(f"- 分析端读取的文件数: {len(files_read)}")
    if files_read:
        add("  - " + "，".join(f"`{k}`" for k in sorted(files_read)[:40]) + (" …" if len(files_read) > 40 else ""))
    add(f"- 动态探测次数: {len(probes)}")
    if probes:
        add("")
        add("| # | 方法 | 路径 | 状态码 | Location |")
        add("|---|---|---|---|---|")
        for i, p in enumerate(probes, 1):
            add(f"| {i} | {p.get('method')} | `{p.get('path')}` | {p.get('status')} | {p.get('location', '')} |")
    add("")
    add("- 完整对话/工具参数与结果见 `trace.jsonl`；结构化发现见 `findings.json`；运行元数据见 `run.json`。")
    add("")

    if rule_leads:
        add("## 附录 A. 确定性规则线索（未作为结论）")
        add("")
        add("这些线索用于提示模型可能的风险点，均未被直接当漏洞提交；只有经过代码核实并通过证据校验的条目才可能进入发现列表。")
        add("")
        add("| 规则 | 位置 | 类别 | 提示 |")
        add("|---|---|---|---|")
        for h in rule_leads:
            snippet = str(h.get("snippet", "")).replace("|", "\\|")[:160]
            add(f"| {h.get('rule')} | `{h.get('path')}:{h.get('line')}` | {h.get('category')} | {snippet} |")
        add("")

    add("## 附录 B. 已知局限")
    add("")
    add("- 仅做了源码静态审计与有限动态验证；未做权限组合、并发/竞态、第三方依赖 CVE 扫描与 fuzz。")
    add("- 目标代码基于已停止维护的 Django 1.x/Python 2，部分现代工具无法解析；Agent 对旧框架语义的判断可能存在错误，需人工核对。")
    add("- 报告中的严重性由模型给出，属于初步定级；实际风险需结合部署配置（DEBUG、WSGI 服务器、反向代理）确认。")
    add("- LLM 可能漏报或误报；规则线索与独立复核只能降低而不能消除该风险。")
    add("- PoC 验证使用了授权测试环境的临时账号与专用测试目录；详见 `poc_lab_results.json` 与附录 C。")
    add("")
    if manual_notes:
        add("## 附录 C. 人工验证补充与事件")
        add("")
        add(manual_notes.rstrip())
        add("")
    return "\n".join(lines) + "\n"
