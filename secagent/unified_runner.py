"""Unified SecAgent: AST Taint Analyzer + LLM ReAct Agent + Reviewer.

Pipeline:
  Phase 0: AST static analysis (fast, deterministic, zero LLM cost)
           → taint findings + auth audit + template |safe + sanitizer bypass
  Phase 1: LLM Analyst (guided by AST findings as high-priority leads)
           → deep semantic analysis + PoC verification + CVSS scoring
  Phase 2: LLM Reviewer (independent cross-validation)
           → confirmed / uncertain / refuted
  Phase 3: Report + Dashboard generation

The AST phase runs first (~250ms for medium projects) and produces structured
findings that are injected into the LLM analyst's prompt as prioritized leads.
This means the LLM starts with known-hot spots instead of blind exploration.
"""

from __future__ import annotations

import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

# Add src to path for taint_analyzer import
_src_path = str(Path(__file__).resolve().parent.parent / "src")
if _src_path not in sys.path:
    sys.path.insert(0, _src_path)

from . import __version__
from .agent import AgentResult, ToolAgent
from .config import Config
from .llm import LLMClient
from .prompts import (
    analyst_system_prompt,
    analyst_user_prompt,
    reviewer_system_prompt,
    reviewer_user_prompt,
)
from .report import render_report
from .rules import scan_rules
from .tools import ReviewerTools, SecurityTools
from .util import git_commit, iter_repo_files, now_iso, to_json


def _write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def _apply_reviews(findings: List[dict], reviews: List[dict]) -> None:
    rmap = {r["finding_id"]: r for r in reviews}
    for f in findings:
        r = rmap.get(f.get("id"))
        if r:
            f["review"] = {
                "verdict": r.get("verdict", "uncertain"),
                "reason": r.get("reason", ""),
                "evidence": r.get("evidence", []),
            }
        else:
            f["review"] = {
                "verdict": "unreviewed",
                "reason": "复核 Agent 未覆盖该发现",
                "evidence": [],
            }


# ============================================================
# Phase 0: AST Static Analysis
# ============================================================

def run_ast_analysis(repo_path: str) -> Dict[str, Any]:
    """Run the AST taint analyzer and return structured results.
    
    This is Phase 0 — runs before any LLM calls, typically <1 second.
    """
    try:
        from sec_agent.taint_analyzer import analyze_directory
    except ImportError:
        print("[WARN] sec_agent.taint_analyzer not available, skipping AST phase")
        return {"findings": [], "stats": {}, "error": "import_failed"}
    
    print("[Phase 0] Running AST taint analysis...")
    t0 = time.time()
    result = analyze_directory(repo_path)
    elapsed = round(time.time() - t0, 2)
    
    ast_findings = result.get("findings", [])
    stats = result.get("stats", {})
    
    print(f"[Phase 0] Complete in {elapsed}s: "
          f"{len(ast_findings)} findings, "
          f"{stats.get('files_parsed', 0)} files parsed, "
          f"{stats.get('template_findings', 0)} template |safe hits")
    
    return {
        "findings": ast_findings,
        "stats": stats,
        "elapsed_seconds": elapsed,
    }


def format_ast_leads_for_llm(ast_result: Dict[str, Any]) -> str:
    """Convert AST findings into a prioritized lead summary for the LLM analyst.
    
    Groups by category, ranks by severity, includes file:line references.
    This becomes part of the analyst's user prompt so the LLM knows
    exactly where to look first.
    """
    findings = ast_result.get("findings", [])
    if not findings:
        return "AST 静态分析未发现显著问题（仍需手工检查）。"
    
    # Group and sort
    by_cat: Dict[str, list] = {}
    for f in findings:
        cat = f.get("category", "OTHER")
        by_cat.setdefault(cat, []).append(f)
    
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    
    lines = [f"## 🔍 AST 静态分析预扫描结果（{len(findings)} 条，按优先级排序）\n"]
    lines.append("**以下是确定性较高的线索，请优先验证这些位置：**\n")
    
    for cat in ["CROSS_FUNCTION", "SANITIZER_BYPASS", "AUTH", "COMMAND_INJECTION", 
                "DESERIALIZATION", "INJECTION", "XSS", "OPEN_REDIRECT", "PATH_TRAVERSAL"]:
        items = by_cat.get(cat, [])
        if not items:
            continue
        items.sort(key=lambda x: severity_order.get(x.get("severity", "LOW"), 9))
        
        lines.append(f"\n### {cat} ({len(items)} 条)")
        for item in items[:10]:  # cap per category
            sev = item.get("severity", "?")
            fp = item.get("file_path", "?")
            desc = item.get("description", "")[:120]
            src_line = item.get("source_line", "?")
            sink_line = item.get("sink_line", "?")
            path_str = " → ".join(item.get("propagation_path", [])[:3])
            lines.append(f"- **[{sev}]** `{fp}:{src_line}-{sink_line}`: {desc}")
            if path_str:
                lines.append(f"  - 传播路径: {path_str}")
    
    # Remaining categories
    for cat, items in by_cat.items():
        if cat in ["CROSS_FUNCTION", "SANITIZER_BYPASS", "AUTH", "COMMAND_INJECTION",
                    "DESERIALIZATION", "INJECTION", "XSS", "OPEN_REDIRECT", "PATH_TRAVERSAL"]:
            continue
        lines.append(f"\n### {cat} ({len(items)} 条)")
        for item in items[:5]:
            sev = item.get("severity", "?")
            fp = item.get("file_path", "?")
            desc = item.get("description", "")[:120]
            lines.append(f"- **[{sev}]** `{fp}`: {desc}")
    
    lines.append("\n**注意：** AST 分析是结构性的，可能缺少语义上下文。请用 read_file 验证每条线索，"
                 "确认实际代码后再 submit_finding。AST 未覆盖的区域（如业务逻辑、配置语义）仍需你主动探索。")
    
    return "\n".join(lines)


# ============================================================
# Unified Pipeline
# ============================================================

def run_unified_pipeline(
    config: Config,
    verbose: bool = False,
    llm: Optional[Any] = None,
    out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run the unified SecAgent pipeline: AST → LLM Analyst → Reviewer → Report."""
    
    config.validate()
    out = Path(out or config.out)
    out.mkdir(parents=True, exist_ok=True)
    trace_path = out / "trace.jsonl"
    trace_file = trace_path.open("w", encoding="utf-8")

    def make_callback(role: str):
        def cb(event: dict) -> None:
            record = {"role": role}
            record.update(event)
            trace_file.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            trace_file.flush()
        return cb

    owned_llm = llm is None
    if llm is None:
        llm = LLMClient(config.api_base, config.api_key, config.model, timeout=config.request_timeout)

    started = now_iso()
    t0 = time.time()
    
    # ── Phase 0: AST Analysis (results saved to file, NOT injected into prompt) ──
    ast_result = run_ast_analysis(str(config.repo))
    _write_json(out / "ast_findings.json", ast_result)
    ast_count = len(ast_result.get("findings", []))
    
    # Build mandatory task instruction (replaces pre-injected AST leads)
    mandatory_task = (
        f"⚠️ **强制任务（必须在自主探索之前完成）**\n\n"
        f"AST 污点分析引擎已预扫描发现 **{ast_count}** 条结构化漏洞线索。\n"
        f"你必须按以下步骤处理：\n"
        f"1. 调用 `ast_scan(min_severity='LOW')` 获取完整列表\n"
        f"2. 对每一条发现用 `read_file` 查看实际代码，确认上下文\n"
        f"3. 确认为真实漏洞 → 立即 `submit_finding`\n"
        f"4. 确认为误报 → 记录原因后跳过，继续下一条\n"
        f"5. **全部处理完毕后**才能进入自主探索阶段\n\n"
        f"不要跳过任何一条。每条 AST 发现都经过结构化验证，值得你花时间确认。\n"
        f"ast_scan 返回的结果包含精确的 file:line 和传播路径，可直接信任其定位精度。"
    )
    
    # Also run traditional rule scanner
    rule_leads = scan_rules(config.repo, categories=None, limit=40)
    repo_files = list(iter_repo_files(config.repo))
    commit = git_commit(config.repo)
    
    from .runner import _rule_summary
    rules_summary_text = _rule_summary(rule_leads) if rule_leads else ""

    analyst_result: Optional[AgentResult] = None
    reviewer_result: Optional[AgentResult] = None
    reviewer_impl: Optional[ReviewerTools] = None
    analyst_impl: Optional[SecurityTools] = None
    
    try:
        # ── Phase 1: LLM Analyst ──
        print("[Phase 1] Starting LLM Analyst...")
        analyst_impl = SecurityTools(config)
        analyst_tools = analyst_impl.registry(role="analyst")
        analyst_agent = ToolAgent(
            config=config,
            role="analyst",
            system_prompt=analyst_system_prompt(config.live_url),
            user_prompt=analyst_user_prompt(
                repo_name=config.repo.name,
                commit=commit,
                file_count=len(repo_files),
                rules_summary=rules_summary_text,
                live_url=config.live_url,
                max_turns=config.max_turns,
                mandatory_task=mandatory_task,
            ),
            tools_impl=analyst_impl,
            tools=analyst_tools,
            llm=llm,
            max_turns=config.max_turns,
            temperature=config.temperature,
            verbose=verbose,
            event_callback=make_callback("analyst"),
        )
        analyst_result = analyst_agent.run()
        findings_initial = [dict(f) for f in analyst_result.findings]

        # ── Phase 2: LLM Reviewer ──
        findings_for_review = [dict(f) for f in findings_initial]
        if config.enable_review and findings_initial:
            print("[Phase 2] Starting LLM Reviewer...")
            reviewer_impl = ReviewerTools(config, findings_for_review)
            reviewer_tools = reviewer_impl.registry(role="reviewer")
            reviewer_agent = ToolAgent(
                config=config,
                role="reviewer",
                system_prompt=reviewer_system_prompt(config.live_url),
                user_prompt=reviewer_user_prompt(findings_for_review, max_turns=config.review_max_turns),
                tools_impl=reviewer_impl,
                tools=reviewer_tools,
                llm=llm,
                max_turns=config.review_max_turns,
                temperature=config.temperature,
                verbose=verbose,
                event_callback=make_callback("reviewer"),
            )
            reviewer_result = reviewer_agent.run()
            _apply_reviews(findings_initial, reviewer_impl.reviews)
        else:
            _apply_reviews(findings_initial, [])
    finally:
        trace_file.close()
        if analyst_impl is not None:
            analyst_impl.close()
        if reviewer_impl is not None:
            reviewer_impl.close()
        if owned_llm:
            try:
                llm.close()
            except Exception:
                pass

    # ── Phase 3: Artifacts ──
    print("[Phase 3] Generating artifacts...")
    
    def compact_result(res: Optional[AgentResult]) -> Optional[dict]:
        if res is None:
            return None
        return {
            "role": res.role,
            "turns": res.turns,
            "stop_reason": res.stop_reason,
            "error": res.error,
            "usage": res.usage,
            "stats": res.stats,
            "files_read": res.files_read,
            "probes": res.probes,
            "final": res.final,
            "started_at": res.started_at,
            "finished_at": res.finished_at,
        }

    meta = {
        "tool": "SecAgent-Unified",
        "version": __version__,
        "generated_at": now_iso(),
        "elapsed_seconds": round(time.time() - t0, 2),
        "target_commit": commit,
        "phases": {
            "ast": {"elapsed": ast_result.get("elapsed_seconds", 0),
                     "findings": len(ast_result.get("findings", [])),
                     "stats": ast_result.get("stats", {})},
            "analyst": compact_result(analyst_result),
            "reviewer": compact_result(reviewer_result),
        },
        "config": {
            "repo": str(config.repo),
            "model": config.model,
            "api_base": config.api_base,
            "live_url": config.live_url,
            "enable_review": config.enable_review,
            "max_turns": config.max_turns,
            "review_max_turns": config.review_max_turns,
            "temperature": config.temperature,
            "max_findings": config.max_findings,
            "file_count": len(repo_files),
        },
    }
    
    probes = []
    if analyst_result is not None:
        probes.extend(analyst_result.probes)
    if reviewer_result is not None:
        probes.extend(reviewer_result.probes)

    all_findings = findings_initial if analyst_result is not None else []
    _write_json(out / "findings_initial.json", analyst_result.findings if analyst_result else [])
    _write_json(out / "findings.json", all_findings)
    _write_json(out / "rule_leads.json", rule_leads)
    _write_json(out / "run.json", {
        **meta,
        "reviews": reviewer_impl.reviews if reviewer_impl is not None else [],
        "finding_counts": {
            "total": len(all_findings),
            "by_severity": dict(Counter(f.get("severity") for f in all_findings)),
            "by_verdict": dict(Counter((f.get("review") or {}).get("verdict") for f in all_findings)),
        },
    })
    if analyst_result is not None:
        _write_json(out / "analyst_messages.json", analyst_result.messages)
    if reviewer_result is not None:
        _write_json(out / "reviewer_messages.json", reviewer_result.messages)

    report = render_report(
        meta=meta,
        analyst=compact_result(analyst_result) or {},
        reviewer=compact_result(reviewer_result),
        findings=all_findings,
        rule_leads=rule_leads,
        probes=probes,
    )
    (out / "report.md").write_text(report, encoding="utf-8")
    
    # Generate dashboard
    try:
        from .dashboard import generate_dashboard
        dashboard_path = out / "dashboard.html"
        generate_dashboard(all_findings, str(dashboard_path), embed=False, 
                          findings_path=str(out / "findings.json"))
        print(f"[Phase 3] Dashboard: {dashboard_path}")
    except Exception as e:
        print(f"[WARN] Dashboard generation failed: {e}")

    print(f"\n✅ Unified pipeline complete in {round(time.time()-t0, 1)}s")
    print(f"   AST findings: {len(ast_result.get('findings', []))}")
    print(f"   LLM findings: {len(all_findings)}")
    print(f"   Report: {out / 'report.md'}")
    print(f"   Dashboard: {out / 'dashboard.html'}")

    return {
        "meta": meta,
        "ast_result": ast_result,
        "result": analyst_result,
        "reviewer_result": reviewer_result,
        "findings": all_findings,
        "report_path": str(out / "report.md"),
        "findings_path": str(out / "findings.json"),
        "dashboard_path": str(out / "dashboard.html"),
        "trace_path": str(trace_path),
        "run_path": str(out / "run.json"),
        "rule_leads": rule_leads,
    }
