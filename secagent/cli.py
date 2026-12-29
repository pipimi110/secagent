"""Command line entry point: `python -m secagent`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .config import Config
from .runner import rerender_report, run_pipeline
from .rules import scan_rules
from .unified_runner import run_main_pipeline, run_biz_pipeline, run_unified_pipeline


def load_dotenv(path: Path) -> None:
    """Tiny .env loader (KEY=VALUE lines); never overrides existing env vars."""
    if not path.is_file():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export ") :]
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, value)
    except OSError:
        pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secagent",
        description="SecAgent: 由模型自主决定工具调用的白盒安全审计 Agent（分析 + 独立复核 + 报告）。",
    )
    p.add_argument("--version", action="version", version=f"secagent {__version__}")
    sub = p.add_subparsers(dest="command")

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--repo", default=os.environ.get("SECAGENT_REPO", "."), help="目标源码仓库路径（默认 .）")
        sp.add_argument("--out", default=os.environ.get("SECAGENT_OUT", "out"), help="产物输出目录（默认 out）")
        sp.add_argument("--live-url", default=os.environ.get("SECAGENT_LIVE_URL"), help="只读动态探测目标（同源 GET/HEAD）")
        sp.add_argument("--model", default=None, help="模型名（默认取 SECAGENT_MODEL / OPENAI_MODEL / deepseek-chat）")
        sp.add_argument("--api-base", default=None, help="OpenAI-compatible API base（默认 https://api.deepseek.com）")
        sp.add_argument("--api-key", default=None, help="API key（也可用 SECAGENT_API_KEY / OPENAI_API_KEY / DEEPSEEK_API_KEY）")
        sp.add_argument("--max-turns", type=int, default=None, help="分析端最大 LLM 轮次")
        sp.add_argument("--review-max-turns", type=int, default=None, help="复核端最大 LLM 轮次")
        sp.add_argument("--temperature", type=float, default=None)
        sp.add_argument("--max-findings", type=int, default=None)
        sp.add_argument(
            "--max-context-chars",
            type=int,
            default=None,
            help="上下文预算（字符数，超出后压缩早期工具结果；默认 160000）",
        )
        sp.add_argument("--timeout", type=float, default=None, help="单次 LLM 请求超时秒数")
        sp.add_argument("--env-file", default=".env", help="可选 .env 文件（默认 .env）")
        sp.add_argument("--verbose", action="store_true", help="实时打印工具调用")

    runp = sub.add_parser("run", help="运行安全分析：分析 → 独立复核 → 报告")
    add_common(runp)
    runp.add_argument("--no-review", action="store_true", help="跳过独立复核")
    runp.add_argument("--mode", choices=["main", "biz", "unified"], default="unified",
                      help="运行模式: main=AST主线, biz=业务逻辑副线, unified=两者合并 (默认 unified)")

    anp = sub.add_parser("analyze", help="只运行分析端，不做复核")
    add_common(anp)

    rp = sub.add_parser("rules", help="只运行确定性规则扫描（不调用 LLM）")
    rp.add_argument("--repo", default=os.environ.get("SECAGENT_REPO", "."))
    rp.add_argument("--out", default=None, help="可选：将线索写入该目录 rule_leads.json")
    rp.add_argument("--limit", type=int, default=40)

    rep = sub.add_parser("report", help="从已有 run 产物重新渲染 report.md（不调用 LLM）")
    rep.add_argument("--run-dir", required=True, help="包含 run.json/findings.json 的运行目录")
    rep.add_argument("--embed-images", action="store_true",
                     help="把 verification.screenshot 指向的图片以 data URI 嵌入 report.md，生成单文件自包含报告")

    return p


def _config_from_args(args: argparse.Namespace) -> Config:
    overrides = {
        "model": args.model,
        "api_base": args.api_base,
        "api_key": args.api_key,
        "live_url": args.live_url,
        "max_turns": args.max_turns,
        "review_max_turns": args.review_max_turns,
        "temperature": args.temperature,
        "max_findings": args.max_findings,
        "max_context_chars": args.max_context_chars,
        "request_timeout": args.timeout,
        "enable_review": not getattr(args, "no_review", False) if args.command == "run" else False,
    }
    return Config.from_env(Path(args.repo), Path(args.out), **overrides)


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    load_dotenv(Path(getattr(args, "env_file", ".env")))

    if args.command == "report":
        run_dir = Path(args.run_dir)
        if not (run_dir / "run.json").is_file() or not (run_dir / "findings.json").is_file():
            print(f"运行目录缺少 run.json 或 findings.json: {run_dir}", file=sys.stderr)
            return 2
        path = rerender_report(run_dir, embed_images=bool(getattr(args, "embed_images", False)))
        print(f"已重新渲染: {path}")
        return 0

    if args.command == "rules":
        repo = Path(args.repo).resolve()
        if not repo.is_dir():
            print(f"目标仓库不存在: {repo}", file=sys.stderr)
            return 2
        leads = scan_rules(repo, limit=args.limit)
        print(f"规则线索 {len(leads)} 条（仅线索，不是结论）:")
        for h in leads:
            print(f"- [{h['rule']}] {h['path']}:{h['line']} ({h['category']}) {h['snippet']}")
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / "rule_leads.json").write_text(json.dumps(leads, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"已写入 {out / 'rule_leads.json'}")
        return 0

    try:
        config = _config_from_args(args)
        mode = getattr(args, "mode", "unified")
        if mode == "main":
            result = run_main_pipeline(config, verbose=args.verbose)
        elif mode == "biz":
            result = run_biz_pipeline(config, verbose=args.verbose)
        else:
            result = run_unified_pipeline(config, verbose=args.verbose)
    except ValueError as exc:
        print(f"配置错误: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("已中断", file=sys.stderr)
        return 130
    except Exception as exc:  # unexpected failure -> non-zero, readable message
        print(f"运行失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    meta = result["meta"]
    analyst = meta.get("analyst") or {}
    reviewer = meta.get("reviewer") or {}
    findings = result["findings"]
    print("")
    print("==== SecAgent 运行完成 ====")
    print(f"分析: {analyst.get('turns')} 轮, stop={analyst.get('stop_reason')}, 发现 {len(findings)} 条")
    if analyst.get("error"):
        print(f"分析端错误: {analyst['error']}")
    if reviewer:
        print(f"复核: {reviewer.get('turns')} 轮, stop={reviewer.get('stop_reason')}")
        if reviewer.get("error"):
            print(f"复核端错误: {reviewer['error']}")
    for f in findings:
        rv = (f.get("review") or {}).get("verdict", "unreviewed")
        print(f"- {f['id']} [{f.get('severity')}] {f.get('title')} | {f.get('category')} | {f.get('cwe')} | review={rv}")
    print(f"报告: {result.get('report_path', result.get('out_dir', '?'))}")
    print(f"发现: {result.get('findings_path', 'see out_dir/findings.json')}")
    print(f"追踪: {result.get('trace_path', 'see out_dir/trace.jsonl')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
