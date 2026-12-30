"""SecAgent pipelines: main / biz / unified.

main:  AST taint scan → LLM verify → review → report  (dangerous functions, config)
biz:   Attack surface → invariant checks → custom rules → review → report  (business logic)
unified: run main then biz, merge findings, combined report + dashboard
"""

from __future__ import annotations

import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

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
    biz_analyst_user_prompt,
    reviewer_system_prompt,
    reviewer_user_prompt,
)
from .report import render_report
from .rules import scan_rules
from .tools import ReviewerTools, SecurityTools
from .util import git_commit, iter_repo_files, now_iso


def _write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def _apply_reviews(findings: List[dict], reviews: List[dict]) -> None:
    rmap = {r["finding_id"]: r for r in reviews}
    for f in findings:
        r = rmap.get(f.get("id"))
        if r:
            f["review"] = {"verdict": r.get("verdict", "uncertain"),
                           "reason": r.get("reason", ""),
                           "evidence": r.get("evidence", [])}
        else:
            f["review"] = {"verdict": "unreviewed",
                           "reason": "Reviewer did not cover this finding",
                           "evidence": []}


def _compact_result(res: Optional[AgentResult]) -> Optional[dict]:
    if res is None:
        return None
    return {
        "role": res.role, "turns": res.turns, "stop_reason": res.stop_reason,
        "error": res.error, "usage": res.usage, "stats": res.stats,
        "files_read": res.files_read, "probes": res.probes,
        "final": res.final, "started_at": res.started_at, "finished_at": res.finished_at,
    }


def _combined_reviewer_report(main_rv: Optional[AgentResult],
                              biz_rv: Optional[AgentResult]) -> Optional[dict]:
    """Compact both reviewer runs into one reviewer blob for the merged report."""
    a = _compact_result(main_rv)
    b = _compact_result(biz_rv)
    if a is None:
        return b
    if b is None:
        return a
    af = dict(a.get("final") or {})
    bf = b.get("final") or {}
    merged = dict(a)
    merged["final"] = {
        "summary": (((af.get("summary") or "") + "\n\n**Biz 管线独立复核**\n"
                     + (bf.get("summary") or "")).strip()),
        "coverage": (((af.get("coverage") or "") + "\n\n**Biz 管线**\n"
                      + (bf.get("coverage") or "")).strip()),
    }
    merged["turns"] = (a.get("turns") or 0) + (b.get("turns") or 0)
    stats = dict(a.get("stats") or {})
    for k, v in (b.get("stats") or {}).items():
        stats[k] = stats.get(k, 0) + v
    merged["stats"] = stats
    return merged


def _run_ast_analysis(repo_path: str) -> Dict[str, Any]:
    try:
        from sec_agent.taint_analyzer import analyze_directory
    except ImportError:
        return {"findings": [], "stats": {}, "elapsed_seconds": 0, "error": "import_failed"}
    t0 = time.time()
    result = analyze_directory(repo_path)
    result["elapsed_seconds"] = round(time.time() - t0, 2)
    return result


def _biz_pre_scan(repo_path: str) -> Dict[str, Any]:
    """Automated business logic invariant pre-scan.
    
    Checks ALL view functions for auth/ownership/sanitization/scope invariants.
    Returns structured violation list — no LLM needed.
    """
    import ast as _ast
    
    try:
        from sec_agent.taint_analyzer import parse_py2_file
    except ImportError:
        return {"violations": [], "stats": {}, "elapsed_seconds": 0}
    
    t0 = time.time()
    violations = []
    total_views = 0
    
    AUTH_DECORATORS = {"login_required", "permission_required", "staff_member_required", "user_passes_test"}
    OWNERSHIP_PATTERNS = {".user", "request.user", "!= request", "== request"}
    SANITIZE_PATTERNS = {"safe_mode", "escape", "clean", "sanitize", "strip_tags", "bleach"}
    SCOPE_PATTERNS = {"has_access", "has_perm", "can_edit", "can_access", "is_owner"}
    
    for pyfile in Path(repo_path).rglob("*.py"):
        if "views.py" not in str(pyfile):
            continue
        
        tree = parse_py2_file(str(pyfile))
        if tree is None:
            continue
        
        rel = str(pyfile.relative_to(repo_path))
        
        for node in _ast.walk(tree):
            if not isinstance(node, _ast.FunctionDef):
                continue
            if node.name.startswith("_"):
                continue
            
            # Detect ACTUAL write operations via AST Call nodes (not string matching)
            writes_found = []
            for child in _ast.walk(node):
                if isinstance(child, _ast.Call) and isinstance(child.func, _ast.Attribute):
                    method = child.func.attr
                    if method in ("save", "delete", "create", "update", "bulk_create",
                                  "write", "remove", "send_mail"):
                        writes_found.append(method)
                elif isinstance(child, _ast.Call) and isinstance(child.func, _ast.Name):
                    if child.func.id in ("send_mail",):
                        writes_found.append(child.func.id)
            
            if not writes_found:
                continue  # Skip read-only views
            
            total_views += 1
            
            # Check decorators
            decorators = []
            for dec in node.decorator_list:
                if isinstance(dec, _ast.Name):
                    decorators.append(dec.id)
                elif isinstance(dec, _ast.Call) and isinstance(dec.func, _ast.Name):
                    decorators.append(dec.func.id)
                elif isinstance(dec, _ast.Attribute):
                    decorators.append(dec.attr)
            
            has_auth = any(d in AUTH_DECORATORS for d in decorators)
            
            # Get raw source for pattern matching (only within function body)
            try:
                source = pyfile.read_text(encoding="utf-8", errors="replace")
                source_lines = source.split("\n")
                start = node.lineno - 1
                # Find end of function by looking for next def/class at same or lower indent
                end = start + 1
                func_indent = len(source_lines[start]) - len(source_lines[start].lstrip())
                for li in range(start + 1, len(source_lines)):
                    line = source_lines[li]
                    if line.strip() == "":
                        end = li + 1
                        continue
                    line_indent = len(line) - len(line.lstrip())
                    if line_indent <= func_indent and line.strip():
                        break
                    end = li + 1
                func_source = "\n".join(source_lines[start:end]).lower()
            except Exception:
                func_source = ""
            
            has_ownership = any(p in func_source for p in OWNERSHIP_PATTERNS)
            has_sanitize = any(p in func_source for p in SANITIZE_PATTERNS)
            has_scope = any(p in func_source for p in SCOPE_PATTERNS)
            
            # Determine violations
            violated = []
            satisfied = []
            
            if has_auth:
                satisfied.append("auth")
            else:
                violated.append("auth")
            
            if has_ownership:
                satisfied.append("ownership")
            else:
                violated.append("ownership")
            
            if has_sanitize:
                satisfied.append("sanitization")
            else:
                violated.append("sanitization")
            
            if has_scope:
                satisfied.append("scope")
            else:
                violated.append("scope")
            
            if violated:
                violations.append({
                    "view": node.name,
                    "file": rel,
                    "line": node.lineno,
                    "violated": violated,
                    "satisfied": satisfied,
                    "decorators": decorators,
                    "write_ops": writes_found,
                    "risk_score": len(violated),  # simple risk ranking
                })
    
    # Sort by risk score descending
    violations.sort(key=lambda v: -v["risk_score"])
    
    elapsed = round(time.time() - t0, 3)
    return {
        "violations": violations,
        "stats": {
            "total_views_checked": total_views,
            "violations_found": len(violations),
            "elapsed_seconds": elapsed,
        },
        "elapsed_seconds": elapsed,
    }


# ================================================================
# MAIN PIPELINE: AST taint analysis + LLM verification
# ================================================================

def run_main_pipeline(
    config: Config, verbose: bool = False,
    llm: Optional[Any] = None, out: Optional[Path] = None,
) -> Dict[str, Any]:
    """AST pre-scan → LLM analyst verifies each finding → reviewer → report."""
    config.validate()
    out = Path(out or config.out) / "main"
    out.mkdir(parents=True, exist_ok=True)
    trace_path = out / "trace.jsonl"
    trace_file = trace_path.open("w", encoding="utf-8")

    def cb(role):
        def _cb(event):
            record = {"role": role}
            record.update(event)
            trace_file.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            trace_file.flush()
        return _cb

    owned_llm = llm is None
    if llm is None:
        llm = LLMClient(config.api_base, config.api_key, config.model, timeout=config.request_timeout)

    t0 = time.time()
    repo_files = list(iter_repo_files(config.repo))
    commit = git_commit(config.repo)
    rule_leads = scan_rules(config.repo, categories=None, limit=40)
    from .runner import _rule_summary
    rules_text = _rule_summary(rule_leads) if rule_leads else ""

    # Phase 0: AST
    print("[Main/Phase 0] AST taint analysis...")
    ast_result = _run_ast_analysis(str(config.repo))
    _write_json(out / "ast_findings.json", ast_result)
    ast_count = len(ast_result.get("findings", []))

    mandatory_task = (
        f"**强制任务**\n\n"
        f"AST 引擎已发现 **{ast_count}** 条漏洞线索。\n"
        f"1. 调用 `ast_scan(min_severity='LOW')` 获取完整列表\n"
        f"2. 对每条用 `read_file` 确认上下文\n"
        f"3. 确认为真 → 立即 `submit_finding`；误报 → 跳过\n"
        f"4. 全部处理完后可自主探索补充\n\n"
        f"验证一条就提交一条，不要攒着。"
    )

    analyst_result = None
    reviewer_result = None
    analyst_impl = None
    reviewer_impl = None

    try:
        # Phase 1: Analyst
        print(f"[Main/Phase 1] LLM Analyst ({config.max_turns} turns)...")
        analyst_impl = SecurityTools(config)
        analyst_agent = ToolAgent(
            config=config, role="analyst",
            system_prompt=analyst_system_prompt(config.live_url),
            user_prompt=analyst_user_prompt(
                repo_name=config.repo.name, commit=commit,
                file_count=len(repo_files), rules_summary=rules_text,
                live_url=config.live_url, max_turns=config.max_turns,
                mandatory_task=mandatory_task,
            ),
            tools_impl=analyst_impl, tools=analyst_impl.registry("analyst"),
            llm=llm, max_turns=config.max_turns,
            temperature=config.temperature, verbose=verbose, event_callback=cb("analyst"),
        )
        analyst_result = analyst_agent.run()
        findings = [dict(f) for f in analyst_result.findings]

        # Phase 2: Reviewer
        if config.enable_review and findings:
            # ~4-5 turns per finding is typical; scale the budget so every
            # finding gets a verdict instead of stopping at a fixed cap.
            review_turns = max(config.review_max_turns, len(findings) * 5)
            print(f"[Main/Phase 2] LLM Reviewer ({review_turns} turns)...")
            reviewer_impl = ReviewerTools(config, findings)
            reviewer_agent = ToolAgent(
                config=config, role="reviewer",
                system_prompt=reviewer_system_prompt(config.live_url),
                user_prompt=reviewer_user_prompt(findings, max_turns=review_turns),
                tools_impl=reviewer_impl, tools=reviewer_impl.registry("reviewer"),
                llm=llm, max_turns=review_turns,
                temperature=config.temperature, verbose=verbose, event_callback=cb("reviewer"),
            )
            reviewer_result = reviewer_agent.run()
            _apply_reviews(findings, reviewer_impl.reviews)
        else:
            _apply_reviews(findings, [])
    finally:
        trace_file.close()
        if analyst_impl: analyst_impl.close()
        if reviewer_impl: reviewer_impl.close()
        if owned_llm:
            try: llm.close()
            except Exception: pass

    # Phase 3: Artifacts
    print("[Main/Phase 3] Generating artifacts...")
    meta = _build_meta(config, commit, len(repo_files), t0, ast_result,
                       analyst_result, reviewer_result, "main")
    _save_artifacts(out, meta, findings, rule_leads, analyst_result, reviewer_result, reviewer_impl)

    elapsed = round(time.time() - t0, 1)
    print(f"\n[Main] Complete in {elapsed}s | {len(findings)} findings")
    return {"meta": meta, "findings": findings, "ast_result": ast_result,
            "result": analyst_result, "reviewer_result": reviewer_result,
            "out_dir": str(out)}


# ================================================================
# BIZ PIPELINE: Planner + 4-Stage Executor
# ================================================================

def _run_executor_stage(
    stage_name: str,
    system_prompt: str,
    user_prompt: str,
    config: Config,
    llm: Any,
    out: Path,
    max_turns: int,
    verbose: bool,
    trace_file,
    allowed_tools: List[str],
) -> Dict[str, Any]:
    """Run a single executor stage as an independent ToolAgent session."""
    print(f"[Biz/{stage_name}] Starting ({max_turns} turns)...")
    
    impl = SecurityTools(config)
    all_tools = impl.registry("analyst")
    # Filter to allowed tools only
    tools = [t for t in all_tools if t.name in allowed_tools]
    
    events = []
    def cb(event):
        record = {"role": stage_name}
        record.update(event)
        trace_file.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        trace_file.flush()
        events.append(record)
    
    agent = ToolAgent(
        config=config, role=stage_name,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        tools_impl=impl, tools=tools,
        llm=llm, max_turns=max_turns,
        temperature=config.temperature, verbose=verbose, event_callback=cb,
    )
    result = agent.run()
    impl.close()
    
    # Extract final text response
    final_text = ""
    if result.final:
        final_text = result.final.get("summary", "")
    
    return {
        "findings": [dict(f) for f in result.findings],
        "final_text": final_text,
        "turns": result.turns,
        "stop_reason": result.stop_reason,
        "usage": result.usage,
        "events": events,
    }


def run_biz_pipeline(
    config: Config, verbose: bool = False,
    llm: Optional[Any] = None, out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Planner-driven 4-stage business logic analysis.
    
    Stage 1: Project Analysis — understand the project
    Stage 2: Rule Writing + Info Collection — write & execute scan rules
    Stage 3: Analysis + Verification — review scan results, submit findings
    Stage 4: Dynamic Validation — PoC + screenshots
    
    Planner contains ZERO security knowledge. All decisions come from LLM understanding.
    """
    config.validate()
    out = Path(out or config.out) / "biz"
    out.mkdir(parents=True, exist_ok=True)
    trace_path = out / "trace.jsonl"
    trace_file = trace_path.open("w", encoding="utf-8")

    owned_llm = llm is None
    if llm is None:
        llm = LLMClient(config.api_base, config.api_key, config.model, timeout=config.request_timeout)

    t0 = time.time()
    commit = git_commit(config.repo)
    stage_results = {}
    findings = []
    reviewer_result = None
    reviewer_impl = None

    system_base = "你是安全分析执行器。严格按照指令操作，使用工具获取信息，按要求输出结构化结果。所有输出必须使用中文。"

    try:
        # ── Stage 1: 项目分析 ──
        s1_result = _run_executor_stage(
            stage_name="stage1_profile",
            system_prompt=system_base,
            user_prompt=(
                f"分析位于 {config.repo} 的项目代码。\n\n"
                "阅读关键文件，理解以下内容：\n"
                "- 技术栈和框架\n"
                "- 认证和授权机制\n"
                "- 数据模型和实体关系\n"
                "- API 端点和路由结构\n"
                "- 模板渲染方式\n"
                "- 自定义的安全模式或约定\n\n"
                "输出一份结构化的项目画像（纯文本）。尽可能详尽——这份画像将驱动后续所有分析阶段。"
            ),
            config=config, llm=llm, out=out,
            max_turns=80, verbose=verbose, trace_file=trace_file,
            allowed_tools=["repo_overview", "list_files", "read_file", "search"],
        )
        stage_results["stage1"] = s1_result
        profile_text = s1_result["final_text"]
        (out / "stage1_report.md").write_text(
            f"# 阶段一：项目画像\n\n{profile_text}\n", encoding="utf-8")
        print(f"[Biz/Stage 1] Done: {s1_result['turns']} turns")

        # ── Stage 1.5: OWASP Module Selection + Checklist Init (code, not LLM) ──
        print("[Biz/Stage 1.5] Selecting OWASP modules and building checklist...")
        from .owasp_loader import select_modules, build_checklist, format_checklist_for_prompt
        
        selected_modules = select_modules(profile_text)
        print(f"  Selected modules: {selected_modules}")
        
        # Load main findings from KB if available
        main_findings = None
        kb_path = out / "kb.json"
        if kb_path.exists():
            try:
                kb_data_existing = json.loads(kb_path.read_text(encoding="utf-8"))
                main_findings = kb_data_existing.get("main_findings", [])
            except Exception:
                pass
        
        checklist = build_checklist(selected_modules, main_findings)
        _write_json(out / "owasp_checklist.json", checklist)
        
        # Save to KB
        kb_data = {}
        if kb_path.exists():
            try:
                kb_data = json.loads(kb_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        kb_data["owasp_checklist"] = checklist
        kb_data["project_profile"] = profile_text
        kb_path.write_text(json.dumps(kb_data, ensure_ascii=False, indent=2), encoding="utf-8")
        
        checklist_text = format_checklist_for_prompt(checklist)
        (out / "stage2_report.md").write_text(
            f"# 阶段二：OWASP 检查清单初始化\n\n"
            f"选中模块: {', '.join(selected_modules)}\n\n"
            f"{checklist_text}\n", encoding="utf-8")
        print(f"  Checklist: {checklist['summary']['total']} total, "
              f"{checklist['summary']['pending']} pending, "
              f"{checklist['summary']['covered_by_main']} covered by main")

        # ── Stage 3: OWASP Checklist Verification ──
        s3_result = _run_executor_stage(
            stage_name="stage3_verify",
            system_prompt=(
                "你是安全分析师。按照 OWASP 检查清单逐项验证项目的安全性。"
                "所有输出使用中文。"
            ),
            user_prompt=(
                f"## 项目画像\n{profile_text}\n\n"
                f"{checklist_text}\n\n"
                "## 你的任务\n"
                "对上述每个待验证(pending)的检查项：\n"
                "1. 用 read_file/search/http_probe 查看实际代码\n"
                "2. 判断该项目是否满足此安全要求\n"
                "3. 如果违反 → 立即 submit_finding，在 description 中标注 OWASP 编号(如 ASVS V4.2.1)\n"
                "4. 如果满足 → 用 save_state 更新该检查项状态为 satisfied\n"
                "5. 验证一项就处理一项，不要攒着\n\n"
                "你可以自由选择验证方式：\n"
                "- 模式可能在多处出现 → compile_rule + run_custom_scan\n"
                "- 只涉及少数函数 → 直接 read_file\n"
                "- 需要运行时确认 → http_probe\n\n"
                "每条 finding 必须包含 cvss_vector、cvss_explanations、poc、verification。"
            ),
            config=config, llm=llm, out=out,
            max_turns=80, verbose=verbose, trace_file=trace_file,
            allowed_tools=[
                "read_file", "search", "list_files", "http_probe",
                "compile_rule", "run_custom_scan",
                "submit_finding", "save_state", "load_state",
            ],
        )
        stage_results["stage3"] = s3_result
        findings = s3_result["findings"]
        (out / "stage3_report.md").write_text(
            f"# 阶段三：OWASP 检查项验证结果\n\n"
            f"共提交 {len(findings)} 条发现\n\n"
            + s3_result["final_text"] + "\n", encoding="utf-8")
        print(f"[Biz/Stage 3] Done: {s3_result['turns']} turns, {len(findings)} findings")

        # ── Stage 4: 动态验证 ──
        if config.live_url and findings:
            findings_summary = "\n".join(
                f"- {f.get('id')}: {f.get('title', '')[:60]}" for f in findings
            )
            s4_result = _run_executor_stage(
                stage_name="stage4_validate",
                system_prompt="你是渗透测试员。对已确认的漏洞进行安全的动态验证。只发送 GET/HEAD 请求，不发送任何破坏性请求。所有输出使用中文。",
                user_prompt=(
                    f"动态目标：{config.live_url}\n\n"
                    f"待验证的发现：\n{findings_summary}\n\n"
                    "对每条发现：\n"
                    "1. 用 http_probe 测试漏洞是否可观察\n"
                    "2. 记录观察到的结果\n"
                    "3. 更新 finding 的验证状态\n\n"
                    "输出验证总结。"
                ),
                config=config, llm=llm, out=out,
                max_turns=80, verbose=verbose, trace_file=trace_file,
                allowed_tools=["http_probe", "read_file", "search"],
            )
            stage_results["stage4"] = s4_result
            (out / "stage4_report.md").write_text(
                f"# 阶段四：动态验证\n\n"
                f"目标：{config.live_url}\n\n"
                + s4_result["final_text"] + "\n", encoding="utf-8")
            print(f"[Biz/Stage 4] Done: {s4_result['turns']} turns")
        else:
            stage_results["stage4"] = {"findings": [], "final_text": "跳过（无动态目标或无发现）", "turns": 0}
            (out / "stage4_report.md").write_text("# 阶段四：已跳过\n", encoding="utf-8")

        # ── Stage 5: Independent Reviewer (restored: the 4-stage rewrite dropped it) ──
        if config.enable_review and findings:
            review_turns = max(config.review_max_turns, len(findings) * 5)
            print(f"[Biz/Reviewer] LLM Reviewer ({review_turns} turns)...")
            reviewer_impl = ReviewerTools(config, findings)

            def _biz_review_cb(event):
                record = {"role": "biz_reviewer"}
                record.update(event)
                trace_file.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
                trace_file.flush()

            reviewer_agent = ToolAgent(
                config=config, role="reviewer",
                system_prompt=reviewer_system_prompt(config.live_url),
                user_prompt=reviewer_user_prompt(findings, max_turns=review_turns),
                tools_impl=reviewer_impl, tools=reviewer_impl.registry("reviewer"),
                llm=llm, max_turns=review_turns,
                temperature=config.temperature, verbose=verbose,
                event_callback=_biz_review_cb,
            )
            reviewer_result = reviewer_agent.run()
            _apply_reviews(findings, reviewer_impl.reviews)
            stage_results["reviewer"] = {"turns": reviewer_result.turns, "findings": []}
            if reviewer_result.messages:
                (out / "reviewer_messages.json").write_text(
                    json.dumps(reviewer_result.messages, ensure_ascii=False, indent=2),
                    encoding="utf-8")
            print(f"[Biz/Reviewer] Done: {reviewer_result.turns} turns, "
                  f"{len(reviewer_impl.reviews)}/{len(findings)} reviewed")
        else:
            _apply_reviews(findings, [])

    finally:
        trace_file.close()
        if reviewer_impl:
            reviewer_impl.close()
        if owned_llm:
            try: llm.close()
            except Exception: pass

    # ── Generate Final Artifacts ──
    print("[Biz/Final] Generating artifacts...")
    
    # Save findings
    _write_json(out / "findings.json", findings)
    
    # Build meta
    repo_files = list(iter_repo_files(config.repo))
    total_turns = sum(s.get("turns", 0) for s in stage_results.values())
    meta = {
        "tool": "SecAgent-Biz",
        "version": __version__,
        "generated_at": now_iso(),
        "elapsed_seconds": round(time.time() - t0, 2),
        "target_commit": commit,
        "mode": "biz",
        "stages": {k: {"turns": v.get("turns", 0), "findings": len(v.get("findings", []))}
                   for k, v in stage_results.items()},
        "reviewer": _compact_result(reviewer_result),
        "config": {
            "repo": str(config.repo), "model": config.model,
            "live_url": config.live_url, "max_turns": config.max_turns,
        },
    }
    _write_json(out / "run.json", {
        **meta,
        "finding_counts": {
            "total": len(findings),
            "by_severity": dict(Counter(f.get("severity") for f in findings)),
        },
    })
    
    # Report
    report = render_report(
        meta=meta, analyst=_compact_result(None) or {},
        reviewer=_compact_result(reviewer_result), findings=findings,
        rule_leads=[], probes=[],
    )
    (out / "report.md").write_text(report, encoding="utf-8")
    
    # Dashboard
    try:
        from .dashboard import generate_dashboard
        dp = out / "dashboard.html"
        generate_dashboard(findings, str(dp), embed=False, findings_path=str(out / "findings.json"))
        print(f"  Dashboard: {dp}")
    except Exception as e:
        print(f"  [WARN] Dashboard failed: {e}")
    
    # Visualizer
    try:
        viz_src = Path(__file__).resolve().parent / "run_visualizer.html"
        if viz_src.exists():
            (out / "run_visualizer.html").write_text(viz_src.read_text(encoding="utf-8"), encoding="utf-8")
            print(f"  Visualizer: {out / 'run_visualizer.html'}")
    except Exception:
        pass

    elapsed = round(time.time() - t0, 1)
    print(f"\n[Biz] Complete in {elapsed}s | {len(findings)} findings | {total_turns} total turns")
    print(f"  Stage reports: stage1_report.md, stage2_report.md, stage3_report.md, stage4_report.md")
    
    return {
        "meta": meta, "findings": findings,
        "stage_results": stage_results,
        "reviewer_result": reviewer_result,
        "out_dir": str(out),
    }


# ================================================================
# UNIFIED: main + biz merged
# ================================================================

def run_unified_pipeline(
    config: Config, verbose: bool = False,
    llm: Optional[Any] = None, out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run main pipeline then biz pipeline, merge findings, generate combined report."""
    out = Path(out or config.out)
    out.mkdir(parents=True, exist_ok=True)

    owned_llm = llm is None
    if llm is None:
        llm = LLMClient(config.api_base, config.api_key, config.model, timeout=config.request_timeout)

    t0 = time.time()

    # Run main
    print("=" * 60)
    print("  PHASE A: MAIN PIPELINE (AST + Dangerous Functions)")
    print("=" * 60)
    main_result = run_main_pipeline(config, verbose=verbose, llm=llm, out=out)

    # Run biz
    print("\n" + "=" * 60)
    print("  PHASE B: BIZ PIPELINE (Business Logic)")
    print("=" * 60)
    biz_result = run_biz_pipeline(config, verbose=verbose, llm=llm, out=out)

    if owned_llm:
        try: llm.close()
        except Exception: pass

    # Merge findings (deduplicate by category + evidence location)
    all_findings = list(main_result["findings"])
    existing_keys = set()
    for f in all_findings:
        evs = f.get("evidence", [])
        loc = evs[0].get("path", "") + ":" + str(evs[0].get("line", "")) if evs else ""
        existing_keys.add((f.get("category", ""), loc))

    for f in biz_result["findings"]:
        evs = f.get("evidence", [])
        loc = evs[0].get("path", "") + ":" + str(evs[0].get("line", "")) if evs else ""
        key = (f.get("category", ""), loc)
        if key not in existing_keys:
            all_findings.append(f)
            existing_keys.add(key)

    # Renumber
    for i, f in enumerate(all_findings, 1):
        f["id"] = f"F-{i:03d}"

    # Save merged artifacts
    _write_json(out / "findings.json", all_findings)

    commit = git_commit(config.repo)
    meta = {
        "tool": "SecAgent-Unified",
        "version": __version__,
        "generated_at": now_iso(),
        "elapsed_seconds": round(time.time() - t0, 2),
        "target_commit": commit,
        "mode": "unified",
        "config": {
            "repo": str(config.repo), "model": config.model,
            "api_base": config.api_base, "live_url": config.live_url,
            "enable_review": config.enable_review,
            "max_turns": config.max_turns, "review_max_turns": config.review_max_turns,
            "file_count": ((main_result.get("meta") or {}).get("config") or {}).get("file_count", 0),
        },
        "main": main_result["meta"],
        "biz": biz_result["meta"],
    }
    _write_json(out / "run.json", {
        **meta,
        "finding_counts": {
            "total": len(all_findings),
            "main": len(main_result["findings"]),
            "biz": len(biz_result["findings"]),
            "by_severity": dict(Counter(f.get("severity") for f in all_findings)),
            "by_verdict": dict(Counter((f.get("review") or {}).get("verdict") for f in all_findings)),
        },
    })

    # Combined report
    probes = []
    for r in [main_result, biz_result]:
        ar = r.get("result")
        rr = r.get("reviewer_result")
        if ar: probes.extend(ar.probes)
        if rr: probes.extend(rr.probes)

    report = render_report(
        meta=meta,
        analyst=_compact_result(main_result.get("result")) or {},
        reviewer=_combined_reviewer_report(
            main_result.get("reviewer_result"),
            biz_result.get("reviewer_result"),
        ),
        findings=all_findings,
        rule_leads=[],
        probes=probes,
    )
    (out / "report.md").write_text(report, encoding="utf-8")

    # Dashboard
    try:
        from .dashboard import generate_dashboard
        dp = out / "dashboard.html"
        generate_dashboard(all_findings, str(dp), embed=False, findings_path=str(out / "findings.json"))
        print(f"\nDashboard: {dp}")
    except Exception as e:
        print(f"[WARN] Dashboard failed: {e}")

    elapsed = round(time.time() - t0, 1)
    print(f"\n{'='*60}")
    print(f"  UNIFIED COMPLETE in {elapsed}s")
    print(f"  Main findings: {len(main_result['findings'])}")
    print(f"  Biz findings:  {len(biz_result['findings'])}")
    print(f"  Merged total:  {len(all_findings)}")
    print(f"  Report: {out / 'report.md'}")
    print(f"{'='*60}")

    return {
        "meta": meta, "findings": all_findings,
        "main": main_result, "biz": biz_result,
        "report_path": str(out / "report.md"),
        "findings_path": str(out / "findings.json"),
        "dashboard_path": str(out / "dashboard.html"),
    }


# ================================================================
# Shared helpers
# ================================================================

def _build_meta(config, commit, file_count, t0, ast_result, analyst_result, reviewer_result, mode):
    return {
        "tool": f"SecAgent-{mode}",
        "version": __version__,
        "generated_at": now_iso(),
        "elapsed_seconds": round(time.time() - t0, 2),
        "target_commit": commit,
        "mode": mode,
        "phases": {
            "ast": {"elapsed": ast_result.get("elapsed_seconds", 0),
                     "findings": len(ast_result.get("findings", [])),
                     "stats": ast_result.get("stats", {})},
            "analyst": _compact_result(analyst_result),
            "reviewer": _compact_result(reviewer_result),
        },
        "config": {
            "repo": str(config.repo), "model": config.model,
            "api_base": config.api_base, "live_url": config.live_url,
            "enable_review": config.enable_review,
            "max_turns": config.max_turns,
            "review_max_turns": config.review_max_turns,
            "file_count": file_count,
        },
    }


def _save_artifacts(out, meta, findings, rule_leads, analyst_result, reviewer_result, reviewer_impl):
    _write_json(out / "findings.json", findings)
    if rule_leads:
        _write_json(out / "rule_leads.json", rule_leads)
    _write_json(out / "run.json", {
        **meta,
        "reviews": reviewer_impl.reviews if reviewer_impl else [],
        "finding_counts": {
            "total": len(findings),
            "by_severity": dict(Counter(f.get("severity") for f in findings)),
            "by_verdict": dict(Counter((f.get("review") or {}).get("verdict") for f in findings)),
        },
    })
    if analyst_result:
        _write_json(out / "analyst_messages.json", analyst_result.messages)
    if reviewer_result:
        _write_json(out / "reviewer_messages.json", reviewer_result.messages)

    probes = []
    if analyst_result: probes.extend(analyst_result.probes)
    if reviewer_result: probes.extend(reviewer_result.probes)

    report = render_report(
        meta=meta,
        analyst=_compact_result(analyst_result) or {},
        reviewer=_compact_result(reviewer_result),
        findings=findings,
        rule_leads=rule_leads,
        probes=probes,
    )
    (out / "report.md").write_text(report, encoding="utf-8")

    try:
        from .dashboard import generate_dashboard
        dp = out / "dashboard.html"
        generate_dashboard(findings, str(dp), embed=False, findings_path=str(out / "findings.json"))
        print(f"  Dashboard: {dp}")
    except Exception as e:
        print(f"  [WARN] Dashboard failed: {e}")

    # Copy run visualizer to output directory
    try:
        viz_src = Path(__file__).resolve().parent / "run_visualizer.html"
        if viz_src.exists():
            viz_dst = out / "run_visualizer.html"
            viz_dst.write_text(viz_src.read_text(encoding="utf-8"), encoding="utf-8")
            print(f"  Visualizer: {viz_dst}")
    except Exception as e:
        print(f"  [WARN] Visualizer copy failed: {e}")
