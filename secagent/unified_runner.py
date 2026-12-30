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
            print(f"[Main/Phase 2] LLM Reviewer ({config.review_max_turns} turns)...")
            reviewer_impl = ReviewerTools(config, findings)
            reviewer_agent = ToolAgent(
                config=config, role="reviewer",
                system_prompt=reviewer_system_prompt(config.live_url),
                user_prompt=reviewer_user_prompt(findings, max_turns=config.review_max_turns),
                tools_impl=reviewer_impl, tools=reviewer_impl.registry("reviewer"),
                llm=llm, max_turns=config.review_max_turns,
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
# BIZ PIPELINE: Business logic analysis via invariants
# ================================================================

def run_biz_pipeline(
    config: Config, verbose: bool = False,
    llm: Optional[Any] = None, out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Attack surface extraction → invariant checks → custom rules → reviewer → report."""
    config.validate()
    out = Path(out or config.out) / "biz"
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

    # Phase 0: Automated business logic invariant pre-scan
    print("[Biz/Phase 0] Running business logic invariant pre-scan...")
    biz_scan = _biz_pre_scan(str(config.repo))
    _write_json(out / "biz_pre_scan.json", biz_scan)
    violation_count = len(biz_scan.get("violations", []))
    print(f"[Biz/Phase 0] Complete: {biz_scan['stats']['total_views_checked']} views checked, "
          f"{violation_count} violations found in {biz_scan['elapsed_seconds']}s")

    # Format violations as mandatory task for LLM
    violation_lines = []
    for i, v in enumerate(biz_scan.get("violations", [])[:30], 1):
        violated_str = ", ".join(v["violated"])
        satisfied_str = ", ".join(v["satisfied"]) if v["satisfied"] else "none"
        writes_str = ", ".join(v["write_ops"][:3])
        violation_lines.append(
            f"{i}. [{v['risk_score']} violations] `{v['view']}` @ `{v['file']}:{v['line']}`\n"
            f"   Missing: {violated_str} | Has: {satisfied_str} | Writes: {writes_str}"
        )
    
    mandatory_task = (
        f"**强制任务：业务逻辑不变量预扫描已完成**\n\n"
        f"自动检查了 {biz_scan['stats']['total_views_checked']} 个视图函数，"
        f"发现 **{violation_count}** 处不变量违规。\n\n"
        f"## 待验证违规清单（按风险排序）\n\n"
        + "\n".join(violation_lines) + "\n\n"
        f"## 你必须执行的步骤\n"
        f"1. 对上述每条违规用 `read_file` 查看实际代码确认上下文\n"
        f"2. 确认为真实漏洞 → 立即 `submit_finding`\n"
        f"3. 确认为误报（如框架隐式保护、非敏感操作）→ 跳过并记录原因\n"
        f"4. 处理完清单后，如果发现可复用模式，用 `compile_rule` + `run_custom_scan` 搜索同类问题\n"
        f"5. 最后自主探索清单未覆盖的业务逻辑（差异化响应、状态机、流程绕过等）\n\n"
        f"验证一条就提交一条。不要攒着。"
    )

    analyst_result = None
    reviewer_result = None
    analyst_impl = None
    reviewer_impl = None

    try:
        # Phase 1: Biz Analyst
        print(f"[Biz/Phase 1] Business Logic Analyst ({config.max_turns} turns)...")
        analyst_impl = SecurityTools(config)
        biz_prompt = biz_analyst_user_prompt(
            repo_name=config.repo.name, commit=commit,
            file_count=len(repo_files), live_url=config.live_url,
            max_turns=config.max_turns,
            mandatory_task=mandatory_task,
            violation_count=violation_count,
        )
        analyst_agent = ToolAgent(
            config=config, role="analyst",
            system_prompt=analyst_system_prompt(config.live_url),
            user_prompt=biz_prompt,
            tools_impl=analyst_impl, tools=analyst_impl.registry("analyst"),
            llm=llm, max_turns=config.max_turns,
            temperature=config.temperature, verbose=verbose, event_callback=cb("biz_analyst"),
        )
        analyst_result = analyst_agent.run()
        findings = [dict(f) for f in analyst_result.findings]

        # Phase 2: Reviewer
        if config.enable_review and findings:
            print(f"[Biz/Phase 2] Reviewer ({config.review_max_turns} turns)...")
            reviewer_impl = ReviewerTools(config, findings)
            reviewer_agent = ToolAgent(
                config=config, role="reviewer",
                system_prompt=reviewer_system_prompt(config.live_url),
                user_prompt=reviewer_user_prompt(findings, max_turns=config.review_max_turns),
                tools_impl=reviewer_impl, tools=reviewer_impl.registry("reviewer"),
                llm=llm, max_turns=config.review_max_turns,
                temperature=config.temperature, verbose=verbose, event_callback=cb("biz_reviewer"),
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
    print("[Biz/Phase 3] Generating artifacts...")
    # Wrap biz_scan as ast_result-compatible dict for _build_meta
    biz_scan_compat = {
        "findings": biz_scan.get("violations", []),
        "stats": biz_scan.get("stats", {}),
        "elapsed_seconds": biz_scan.get("elapsed_seconds", 0),
    }
    meta = _build_meta(config, commit, len(repo_files), t0, biz_scan_compat,
                       analyst_result, reviewer_result, "biz")
    _save_artifacts(out, meta, findings, [], analyst_result, reviewer_result, reviewer_impl)

    elapsed = round(time.time() - t0, 1)
    print(f"\n[Biz] Complete in {elapsed}s | {len(findings)} findings")
    return {"meta": meta, "findings": findings, "biz_scan": biz_scan,
            "result": analyst_result, "reviewer_result": reviewer_result,
            "out_dir": str(out)}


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
        reviewer=_compact_result(main_result.get("reviewer_result")),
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
