# Changelog

## v0.3.0 (2026-12-31)

### Added
- OWASP-driven biz pipeline with checklist verification
- `owasp_modules/` with authentication.yaml (6 checks) and access_control.yaml (7 checks)
- `owasp_loader.py` for module selection and checklist generation
- Knowledge Base tools: `save_state` / `load_state` for inter-stage data sharing
- `run_visualizer.html` for agent execution flow visualization
- Stage reports (stage1-4_report.md) for each biz pipeline phase
- CVSS 3.1 scoring by LLM with per-metric explanations
- Mandatory PoC + screenshot enforcement for HIGH/CRITICAL findings

### Changed
- Biz pipeline restructured from free exploration to 4-stage OWASP checklist flow
- Stage 2 replaced LLM rule writing with code-driven module selection (0 LLM turns)
- Prompts fully in Chinese
- `max_context_chars` default increased to 300K
- `review_max_turns` default increased to 40

### Removed
- Hardcoded `_biz_pre_scan()` function (replaced by OWASP checklist)
- `cvss_from_finding()` category-to-impact mapping (replaced by LLM scoring)
- `biz_analyst_user_prompt()` (replaced by inline OWASP prompt)

## v0.2.0 (2026-12-30)

### Added
- Unified pipeline: main (AST) + biz (business logic) merged
- `ast_scan` tool integrating taint_analyzer.py
- `compile_rule` / `run_custom_scan` for dynamic rule generation
- `get_attack_surface` / `check_invariant` tools
- Dashboard HTML with CVSS scores and screenshots
- Independent reviewer agent

### Changed
- AST engine uses pure structural matching (no regex for source/sink)
- Python 2 shim achieves 97% parse rate

## v0.1.0 (2026-12-29)

- Initial release based on Agent B (ReAct LLM + evidence validation)
