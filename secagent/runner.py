"""End-to-end orchestration: rule leads -> analyst agent -> reviewer agent -> artifacts."""

from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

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


def _rule_summary(leads: List[dict]) -> str:
    if not leads:
        return "规则未命中（仍需手工检查）"
    cnt = Counter(h.get("category") for h in leads)
    parts = [f"{k}×{v}" for k, v in cnt.most_common()]
    return "；".join(parts)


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
                "reason": "复核 Agent 未覆盖该发现（轮次预算或提前停止）",
                "evidence": [],
            }


def rerender_report(run_dir: Path, embed_images: bool = False) -> Path:
    """Re-render report.md from saved JSON artifacts (no LLM needed)."""
    run_dir = Path(run_dir).resolve()
    run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    findings = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    leads_path = run_dir / "rule_leads.json"
    rule_leads = json.loads(leads_path.read_text(encoding="utf-8")) if leads_path.is_file() else []
    meta = {
        key: run.get(key)
        for key in ("tool", "version", "generated_at", "elapsed_seconds", "target_commit", "config")
    }
    analyst = run.get("analyst") or {}
    reviewer = run.get("reviewer")
    probes = list(analyst.get("probes") or []) + list((reviewer or {}).get("probes") or [])
    notes_path = run_dir / "manual_notes.md"
    manual_notes = notes_path.read_text(encoding="utf-8") if notes_path.is_file() else None
    report = render_report(
        meta=meta,
        analyst=analyst,
        reviewer=reviewer,
        findings=findings,
        rule_leads=rule_leads,
        probes=probes,
        manual_notes=manual_notes,
        embed_images=embed_images,
        image_base_dir=run_dir if embed_images else None,
    )
    path = run_dir / "report.md"
    path.write_text(report, encoding="utf-8")
    return path


def run_pipeline(
    config: Config,
    verbose: bool = False,
    llm: Optional[Any] = None,
    out: Optional[Path] = None,
) -> Dict[str, Any]:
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
    rule_leads = scan_rules(config.repo, categories=None, limit=40)
    repo_files = list(iter_repo_files(config.repo))
    commit = git_commit(config.repo)

    analyst_result: Optional[AgentResult] = None
    reviewer_result: Optional[AgentResult] = None
    reviewer_impl: Optional[ReviewerTools] = None
    analyst_impl: Optional[SecurityTools] = None
    try:
        # ---------------------------------------------------------- analyst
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
                rules_summary=_rule_summary(rule_leads),
                live_url=config.live_url,
                max_turns=config.max_turns,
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

        # --------------------------------------------------------- reviewer
        findings_for_review = [dict(f) for f in findings_initial]
        if config.enable_review and findings_initial:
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

    # ------------------------------------------------------------- artifacts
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
        "tool": "SecAgent",
        "version": __version__,
        "generated_at": now_iso(),
        "elapsed_seconds": round(time.time() - t0, 2),
        "target_commit": commit,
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
        "analyst": compact_result(analyst_result),
        "reviewer": compact_result(reviewer_result),
    }
    probes = []
    if analyst_result is not None:
        probes.extend(analyst_result.probes)
    if reviewer_result is not None:
        probes.extend(reviewer_result.probes)

    # Reviewer may probe too; keep order and record role.
    all_findings = findings_initial if analyst_result is not None else []
    _write_json(out / "findings_initial.json", analyst_result.findings if analyst_result else [])
    _write_json(out / "findings.json", all_findings)
    _write_json(out / "rule_leads.json", rule_leads)
    _write_json(
        out / "run.json",
        {
            **meta,
            "reviews": reviewer_impl.reviews if reviewer_impl is not None else [],
            "finding_counts": {
                "total": len(all_findings),
                "by_severity": dict(Counter(f.get("severity") for f in all_findings)),
                "by_verdict": dict(Counter((f.get("review") or {}).get("verdict") for f in all_findings)),
            },
        },
    )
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

    return {
        "meta": meta,
        "result": analyst_result,
        "reviewer_result": reviewer_result,
        "findings": all_findings,
        "report_path": str(out / "report.md"),
        "findings_path": str(out / "findings.json"),
        "trace_path": str(trace_path),
        "run_path": str(out / "run.json"),
        "rule_leads": rule_leads,
    }
