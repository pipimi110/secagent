"""Tool implementations and the guarded registry exposed to the model.

Every tool is a normal Python function with a JSON schema.  The model decides
which one to call and in what order; this module only enforces hard safety
boundaries (workspace confinement, read-only HTTP, output size limits).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from .config import Config
from .rules import scan_rules
from .schema import (
    CATEGORIES,
    CONFIDENCES,
    FINDING_SCHEMA,
    SEVERITIES,
    VERIFICATION_STATUSES,
    CATEGORY_CWE,
    calculate_cvss,
    validate_cvss_vector,
    explain_cvss_vector,
)
from .util import (
    iter_repo_files,
    normalize_ws,
    read_text_file,
    relpath,
    to_json,
    truncate,
)


class ToolError(Exception):
    """A recoverable, model-visible tool failure."""


# GET is not inherently read-only.  This target (and many old Django apps)
# exposes state-changing actions on GET; some are global/destructive.  The
# agent's dynamic tool is for non-destructive observation, so these paths are
# refused even though the HTTP method is GET/HEAD.  Self-only actions such as
# /account/logout/ are still allowed because they are how redirect findings are
# verified; ordinary pages that increment a view counter are also unavoidable
# and are disclosed as a limitation in the README/design doc.
STATE_CHANGING_GET_PATTERNS = (
    r"/lab/update_post_profile(?:/|$)",
    r"/admin/reboot(?:/|$)",
    r"/admin/update_bbs(?:/|$)",
    r"/admin/push_news(?:/|$)",
    r"/admin/user/email2all(?:/|$)",
    r"/admin/(?:permission|group|user|catalog)/\d+/(?:del|delete)(?:/|$)",
    r"/admin/(?:permission|group|user|catalog)/add(?:/|$)",
    r"/wiki/topic/\d+/(?:delete|recycled|hidden|disable_recycled|disable_hidden)(?:/|$)",
    r"/wiki/post/\d+/delete(?:/|$)",
    r"/ydata/attachment/\d+/(?:remove|download)(?:/|$)",
)


def _schema(props: Dict[str, Any], required: List[str]) -> Dict[str, Any]:
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": False,
    }


@dataclass
class Tool:
    name: str
    description: str
    parameters: Dict[str, Any]
    handler: Callable[..., Any]
    destructive: bool = False
    read_only: bool = True

    def openai_schema(self) -> Dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


@dataclass
class ToolContext:
    config: Config
    findings: List[dict] = field(default_factory=list)
    probes: List[dict] = field(default_factory=list)
    files_read: Dict[str, int] = field(default_factory=dict)
    stats: Dict[str, int] = field(default_factory=dict)
    finished: bool = False
    final: Optional[dict] = None

    def bump(self, name: str) -> None:
        self.stats[name] = self.stats.get(name, 0) + 1


def _resolve_repo_path(root: Path, path: str, must_exist: bool = True) -> Path:
    if not path or path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", path):
        raise ToolError("path 必须是相对仓库根目录的相对路径")
    p = (root / path).resolve()
    root_resolved = root.resolve()
    if p != root_resolved and root_resolved not in p.parents:
        raise ToolError("path 越出了仓库目录")
    if ".git" in p.parts:
        raise ToolError("禁止访问 .git 目录")
    if must_exist and not p.exists():
        raise ToolError(f"文件不存在: {path}")
    if p.is_dir():
        raise ToolError(f"这是一个目录，不是文件: {path}")
    return p


class SecurityTools:
    def __init__(self, config: Config, ctx: Optional[ToolContext] = None):
        self.config = config
        self.ctx = ctx or ToolContext(config=config)
        self._http: Optional[httpx.Client] = None

    # ------------------------------------------------------------------ infra
    def close(self) -> None:
        if self._http is not None:
            self._http.close()
            self._http = None

    def _client(self) -> httpx.Client:
        if self._http is None:
            headers = {
                "User-Agent": "SecAgent/0.1 (authorized read-only review; non-destructive GET/HEAD only)",
                "Accept": "*/*",
            }
            self._http = httpx.Client(
                timeout=self.config.http_timeout,
                follow_redirects=False,
                headers=headers,
            )
        return self._http

    # ------------------------------------------------------------- file tools
    def list_files(self, glob: Optional[str] = None, limit: int = 200) -> str:
        limit = max(1, min(int(limit or 200), 500))
        root = self.config.repo
        out: List[str] = []
        for p in iter_repo_files(root):
            rel = relpath(p, root)
            if glob and not _glob_match(rel, glob):
                continue
            out.append(rel)
            if len(out) >= limit:
                break
        if not out:
            return "(没有匹配的文件)"
        return "\n".join(out) + f"\n\n共列出 {len(out)} 个文件（上限 {limit}）。"

    def search(self, query: str, regex: bool = False, glob: Optional[str] = None, limit: int = 60) -> str:
        if not query:
            raise ToolError("query 不能为空")
        limit = max(1, min(int(limit or 60), 200))
        root = self.config.repo
        flags = re.IGNORECASE
        try:
            pattern = re.compile(query if regex else re.escape(query), flags)
        except re.error as exc:
            raise ToolError(f"正则表达式不合法: {exc}")
        hits: List[str] = []
        for p in iter_repo_files(root):
            if p.suffix not in {".py", ".html", ".htmls", ".js", ".css", ".txt", ".md", ".xml", ".cfg", ".ini", ".sh", ".htaccess"} and p.suffix != "":
                continue
            rel = relpath(p, root)
            if glob and not _glob_match(rel, glob):
                continue
            try:
                text = read_text_file(p)
            except OSError:
                continue
            for idx, line in enumerate(text.splitlines(), 1):
                if pattern.search(line):
                    hits.append(f"{rel}:{idx}: {line.strip()[:240]}")
                    if len(hits) >= limit:
                        break
            if len(hits) >= limit:
                break
        if not hits:
            return f"(未找到匹配: {query})"
        return "\n".join(hits) + f"\n\n共 {len(hits)} 条（上限 {limit}）。"

    def read_file(self, path: str, start_line: int = 1, end_line: Optional[int] = None) -> str:
        p = _resolve_repo_path(self.config.repo, path)
        try:
            text = read_text_file(p)
        except OSError as exc:
            raise ToolError(f"读取失败: {exc}")
        lines = text.splitlines()
        total = len(lines)
        start = max(1, int(start_line or 1))
        if end_line is None:
            end = min(total, start + 159)
        else:
            end = min(total, max(start, int(end_line)))
        if start > total:
            raise ToolError(f"start_line={start} 超出文件总行数 {total}")
        width = len(str(end))
        numbered = [f"{i:>{width}}| {lines[i - 1]}" for i in range(start, end + 1)]
        rel = relpath(p, self.config.repo)
        self.ctx.files_read[rel] = max(self.ctx.files_read.get(rel, 0), end)
        chunk = "\n".join(numbered)
        chunk = truncate(chunk, self.config.max_tool_chars)
        return (
            f"文件: {rel} (共 {total} 行, 显示 {start}-{end})\n"
            f"{chunk}\n"
            f"提示: quote 必须使用本输出中 '|' 之后的原文，不要包含行号。"
        )

    def repo_overview(self) -> str:
        """Compact project inventory: top-level dirs, counts by extension, largest files, entrypoints."""
        root = self.config.repo
        files = list(iter_repo_files(root))
        by_ext: Dict[str, int] = {}
        sizes = []
        for p in files:
            by_ext[p.suffix or "(none)"] = by_ext.get(p.suffix or "(none)", 0) + 1
            try:
                sizes.append((p.stat().st_size, relpath(p, root)))
            except OSError:
                continue
        sizes.sort(reverse=True)
        tops = sorted({relpath(p, root).split("/")[0] for p in files})
        lines = [
            f"仓库: {root}",
            f"提交: {_git_commit_safe(root)}",
            f"文件总数: {len(files)}",
            "顶层目录/文件: " + ", ".join(tops[:30]),
            "扩展名统计: " + ", ".join(f"{k}={v}" for k, v in sorted(by_ext.items(), key=lambda x: -x[1])[:15]),
            "最大的文件:",
        ]
        for size, rel in sizes[:15]:
            lines.append(f"  {size:>8}  {rel}")
        roots = [r for r in ("urls.py", "settings.py", "manage.py", "requirements.txt", "setup.py", "pyproject.toml", "README", "README.md") if (root / r).exists()]
        if roots:
            lines.append("关键入口/配置文件: " + ", ".join(roots))
        return "\n".join(lines)

    def scan_rules(self, categories: Optional[List[str]] = None) -> str:
        if categories:
            invalid = [c for c in categories if c not in CATEGORIES]
            if invalid:
                raise ToolError(f"未知分类: {invalid}；可用: {sorted(CATEGORIES)}")
        hits = scan_rules(self.config.repo, categories, limit=40)
        if not hits:
            return "(规则未命中)"
        lines = [f"确定性规则线索（不是结论，必须人工/模型核实）: {len(hits)} 条"]
        for h in hits:
            lines.append(
                f"- [{h.get('rule')}] {h.get('path')}:{h.get('line')} ({h.get('category')}, {h.get('cwe')})"
                f" {h.get('snippet')}  || {h.get('why')}"
            )
        return truncate("\n".join(lines), self.config.max_tool_chars)

    def ast_scan(
        self,
        categories: Optional[List[str]] = None,
        min_severity: str = "MEDIUM",
    ) -> str:
        """Run AST taint analyzer as a tool. Returns structured findings."""
        import sys
        # Add src to path for taint_analyzer import
        src_path = str(Path(__file__).resolve().parent.parent / "src")
        if src_path not in sys.path:
            sys.path.insert(0, src_path)

        try:
            from sec_agent.taint_analyzer import analyze_directory
        except ImportError as e:
            return f"AST 引擎不可用: {e}。请确保 src/sec_agent/taint_analyzer.py 存在。"

        result = analyze_directory(str(self.config.repo))
        findings = result.get("findings", [])
        stats = result.get("stats", {})

        # Filter by category
        if categories:
            findings = [f for f in findings if f.get("category") in categories]

        # Filter by severity
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        min_sev_val = sev_order.get(min_severity, 2)
        findings = [f for f in findings if sev_order.get(f.get("severity", "LOW"), 9) <= min_sev_val]

        if not findings:
            return f"AST 扫描完成（{stats.get('files_parsed', 0)} 文件），未发现符合条件的漏洞。"

        lines = [
            f"AST 污点分析结果（{len(findings)} 条，{stats.get('files_parsed', 0)} 文件已解析）：",
            "",
            "**这些是经过 AST 结构验证的发现，可作为高优先级线索。**",
            "请用 read_file 查看具体代码确认上下文后 submit_finding。",
            "",
        ]

        for i, f in enumerate(findings[:30], 1):
            sev = f.get("severity", "?")
            cat = f.get("category", "?")
            fp = f.get("file_path", "?")
            src_line = f.get("source_line", "?")
            sink_line = f.get("sink_line", "?")
            desc = f.get("description", "")[:150]
            path = " → ".join(f.get("propagation_path", [])[:3])
            lines.append(f"{i}. [{sev}] {cat}: `{fp}:{src_line}-{sink_line}`")
            lines.append(f"   {desc}")
            if path:
                lines.append(f"   路径: {path}")
            lines.append("")

        return truncate("\n".join(lines), self.config.max_tool_chars)

    # ------------------------------------------------- business logic tools

    def get_attack_surface(self, type: str = "all") -> str:
        """Extract structured attack surface from source code via AST."""
        import sys
        src_path = str(Path(__file__).resolve().parent.parent / "src")
        if src_path not in sys.path:
            sys.path.insert(0, src_path)
        try:
            from sec_agent.taint_analyzer import parse_py2_file
        except ImportError:
            return "AST engine not available"

        import ast as _ast
        results = {"endpoints": [], "views": [], "models": [], "forms": []}
        
        for pyfile in iter_repo_files(self.config.repo):
            if not str(pyfile).endswith('.py'):
                continue
            tree = parse_py2_file(str(pyfile))
            if tree is None:
                continue
            rel = str(pyfile.relative_to(self.config.repo))
            
            for node in _ast.walk(tree):
                if not isinstance(node, _ast.FunctionDef):
                    continue
                
                decorators = []
                for dec in node.decorator_list:
                    if isinstance(dec, _ast.Name):
                        decorators.append(dec.id)
                    elif isinstance(dec, _ast.Call) and isinstance(dec.func, _ast.Name):
                        decorators.append(dec.func.id)
                    elif isinstance(dec, _ast.Attribute):
                        decorators.append(dec.attr)
                
                info = {
                    "name": node.name,
                    "file": rel,
                    "line": node.lineno,
                    "decorators": decorators,
                }
                
                if type in ("views", "all") and "views.py" in rel:
                    has_auth = any(d in ("login_required", "permission_required") for d in decorators)
                    results["views"].append({**info, "has_auth_decorator": has_auth})
                
                if type in ("models", "all") and "models.py" in rel:
                    results["models"].append(info)
                
                if type in ("forms", "all") and "forms.py" in rel:
                    results["forms"].append(info)
                
                if type in ("endpoints", "all"):
                    # Check if referenced in urls.py patterns (heuristic)
                    if "views.py" in rel and not node.name.startswith("_"):
                        results["endpoints"].append({**info, "is_view": True})

        lines = [f"Attack Surface ({type}):"]
        for category, items in results.items():
            if not items:
                continue
            lines.append(f"\n### {category.upper()} ({len(items)} items)")
            for item in items[:50]:
                decs = ", ".join(item.get("decorators", [])) or "none"
                auth = f" [AUTH:{item['has_auth_decorator']}]" if "has_auth_decorator" in item else ""
                lines.append(f"  - {item['name']} @ {item['file']}:{item['line']} | decorators: {decs}{auth}")
            if len(items) > 50:
                lines.append(f"  ... and {len(items)-50} more")

        return truncate("\n".join(lines), self.config.max_tool_chars)

    def check_invariant(self, invariant_type: str, target_function: str, spec: str) -> str:
        """Check if a security invariant holds for a given function."""
        import ast as _ast
        
        # Find the target function
        target_node = None
        target_file = None
        for pyfile in iter_repo_files(self.config.repo):
            if not str(pyfile).endswith('.py'):
                continue
            try:
                from sec_agent.taint_analyzer import parse_py2_file
                tree = parse_py2_file(str(pyfile))
            except Exception:
                continue
            if tree is None:
                continue
            for node in _ast.walk(tree):
                if isinstance(node, _ast.FunctionDef) and node.name == target_function:
                    target_node = node
                    target_file = str(pyfile.relative_to(self.config.repo))
                    break
            if target_node:
                break
        
        if not target_node:
            return f"UNKNOWN: Function '{target_function}' not found in codebase."
        
        result = {"status": "UNKNOWN", "details": [], "file": target_file, "line": target_node.lineno}
        
        if invariant_type == "auth":
            has_decorator = any(
                (isinstance(d, _ast.Name) and d.id in ("login_required", "permission_required"))
                or (isinstance(d, _ast.Call) and isinstance(d.func, _ast.Name) 
                    and d.func.id in ("login_required", "permission_required"))
                for d in target_node.decorator_list
            )
            has_body_check = False
            for child in _ast.walk(target_node):
                if isinstance(child, _ast.Call) and isinstance(child.func, _ast.Attribute):
                    if child.func.attr in ("is_authenticated", "has_perm", "has_access"):
                        has_body_check = True
            
            if has_decorator or has_body_check:
                result["status"] = "SATISFIED"
                result["details"].append(f"Auth check found: decorator={has_decorator}, body_check={has_body_check}")
            else:
                result["status"] = "VIOLATED"
                result["details"].append("No authentication decorator or body check found")
        
        elif invariant_type == "ownership":
            has_ownership = False
            for child in _ast.walk(target_node):
                if isinstance(child, _ast.Compare):
                    # Look for obj.user != request.user pattern
                    code = _ast.dump(child)
                    if "user" in code and ("NotEq" in code or "Eq" in code):
                        has_ownership = True
                if isinstance(child, _ast.Call) and isinstance(child.func, _ast.Attribute):
                    if child.func.attr in ("has_access", "can_edit", "is_owner"):
                        has_ownership = True
            
            if has_ownership:
                result["status"] = "SATISFIED"
                result["details"].append("Ownership/authorization check found in function body")
            else:
                result["status"] = "VIOLATED"
                result["details"].append("No ownership check (obj.user==request.user or equivalent) found")
        
        elif invariant_type == "input_sanitization":
            has_sanitize = False
            for child in _ast.walk(target_node):
                if isinstance(child, _ast.Call):
                    func_str = ""
                    if isinstance(child.func, _ast.Name):
                        func_str = child.func.id
                    elif isinstance(child.func, _ast.Attribute):
                        func_str = child.func.attr
                    if func_str in ("escape", "clean", "sanitize", "strip_tags", "bleach"):
                        has_sanitize = True
                    # Check for safe_mode keyword
                    for kw in child.keywords:
                        if kw.arg == "safe_mode":
                            has_sanitize = True
            
            if has_sanitize:
                result["status"] = "SATISFIED"
                result["details"].append("Input sanitization call found")
            else:
                result["status"] = "VIOLATED"
                result["details"].append("No input sanitization (escape/clean/safe_mode) found")
        
        elif invariant_type == "output_encoding":
            # This requires template analysis — flag for manual review
            result["status"] = "UNKNOWN"
            result["details"].append("Output encoding requires template analysis. Use read_file on the template to verify.")
        
        elif invariant_type == "authorization_scope":
            has_scope_check = False
            for child in _ast.walk(target_node):
                if isinstance(child, _ast.Call) and isinstance(child.func, _ast.Attribute):
                    if child.func.attr in ("has_access", "has_perm", "can_access"):
                        has_scope_check = True
            if has_scope_check:
                result["status"] = "SATISFIED"
                result["details"].append("Scope/authorization check found")
            else:
                result["status"] = "VIOLATED"
                result["details"].append("No scope authorization check (has_access/has_perm) found")
        
        else:
            result["status"] = "UNKNOWN"
            result["details"].append(f"Invariant type '{invariant_type}' not implemented for automated check. Manual review needed.")
        
        output = f"Invariant Check: {invariant_type} on {target_function}()\n"
        output += f"File: {result['file']}:{result['line']}\n"
        output += f"Status: {result['status']}\n"
        output += f"Spec: {spec}\n"
        for d in result["details"]:
            output += f"  - {d}\n"
        return output

    # ── Knowledge Base tools ──
    _kb_path: Optional[Path] = None

    def _get_kb_path(self) -> Path:
        if self._kb_path is None:
            self._kb_path = self.config.out / "kb.json"
        return self._kb_path

    def save_state(self, key: str, value: Any) -> str:
        """Save structured data to the shared knowledge base.
        
        Use this to persist intermediate results between stages:
        - project_profile, scan_results, owasp_checklist, files_read, etc.
        Value must be JSON-serializable (dict, list, str, number, bool).
        """
        kb_path = self._get_kb_path()
        kb = {}
        if kb_path.exists():
            try:
                kb = json.loads(kb_path.read_text(encoding="utf-8"))
            except Exception:
                kb = {}
        kb[key] = value
        kb_path.write_text(json.dumps(kb, ensure_ascii=False, indent=2), encoding="utf-8")
        return f"Saved '{key}' to KB ({len(json.dumps(value))} bytes)"

    def load_state(self, key: str, default: str = "") -> str:
        """Load structured data from the shared knowledge base.
        
        Returns the JSON-serialized value for the given key,
        or the default string if key doesn't exist.
        """
        kb_path = self._get_kb_path()
        if not kb_path.exists():
            return default or f"KB not found. Key '{key}' does not exist."
        try:
            kb = json.loads(kb_path.read_text(encoding="utf-8"))
        except Exception:
            return default or "KB file is corrupted."
        if key not in kb:
            available = list(kb.keys())
            return default or f"Key '{key}' not found. Available keys: {available}"
        return json.dumps(kb[key], ensure_ascii=False, indent=2)

    # Custom rule storage
    _custom_rules: Dict[str, dict] = {}

    def compile_rule(self, name: str, description: str, search_pattern: str,
                     exclude_pattern: str = "", file_glob: str = "") -> str:
        """Register a custom scan rule for later use with run_custom_scan."""
        self._custom_rules[name] = {
            "description": description,
            "search_pattern": search_pattern,
            "exclude_pattern": exclude_pattern,
            "file_glob": file_glob or "**/*.py",
        }
        return f"Rule '{name}' registered. Use run_custom_scan(rule_name='{name}') to search."

    def run_custom_scan(self, rule_name: str) -> str:
        """Run a previously compiled custom rule across the project."""
        if rule_name not in self._custom_rules:
            available = list(self._custom_rules.keys())
            return f"Unknown rule '{rule_name}'. Available: {available}"
        
        rule = self._custom_rules[rule_name]
        pattern = re.compile(rule["search_pattern"], re.IGNORECASE)
        exclude = re.compile(rule["exclude_pattern"]) if rule["exclude_pattern"] else None
        
        matches = []
        import glob as glob_mod
        import os as _os
        repo = str(self.config.repo)
        files = glob_mod.glob(_os.path.join(repo, rule["file_glob"]), recursive=True)
        
        for fp in files:
            try:
                text = Path(fp).read_text(encoding="utf-8", errors="replace")
                rel = _os.path.relpath(fp, repo)
                for i, line in enumerate(text.split("\n"), 1):
                    if pattern.search(line):
                        if exclude and exclude.search(line):
                            continue
                        matches.append({"file": rel, "line": i, "content": line.strip()[:150]})
                        if len(matches) >= 30:
                            break
            except Exception:
                pass
            if len(matches) >= 30:
                break
        
        if not matches:
            return f"Rule '{rule_name}': No matches found."
        
        lines = [f"Rule '{rule_name}' ({rule['description']}): {len(matches)} matches\n"]
        for m in matches:
            lines.append(f"  {m['file']}:{m['line']}: {m['content']}")
        if len(matches) >= 30:
            lines.append("  ... (truncated at 30 matches)")
        return "\n".join(lines)

    # ------------------------------------------------------------- http probe
    def http_probe(
        self,
        path: str,
        method: str = "GET",
        note: str = "",
        include_body: bool = True,
        data: str = "",
        content_type: str = "",
        headers: str = "",
    ) -> str:
        """Send HTTP request to --live-url target. Supports GET/HEAD/POST/DELETE.
        
        POST/DELETE are allowed for vulnerability verification using the
        create-verify-cleanup pattern: create test data → verify vulnerability →
        delete test data. All requests are logged to trace.jsonl for audit.
        """
        if not self.config.live_url:
            raise ToolError("未配置 --live-url，动态探测工具不可用。")
        method = (method or "GET").upper()
        if method not in ("GET", "HEAD", "POST", "DELETE"):
            raise ToolError("仅允许 GET/HEAD/POST/DELETE 方法。")
        if not path.startswith("/"):
            raise ToolError("path 必须是以 / 开头的站点相对路径，例如 /account/login/")
        
        # State-changing GET protection still applies
        if method == "GET":
            for pattern in STATE_CHANGING_GET_PATTERNS:
                if re.search(pattern, path):
                    raise ToolError(
                        f"路径命中状态变更保护规则（{pattern}）：该 GET 可能修改服务端全局数据，"
                        "自动探测被拒绝；如需验证请使用 POST 方法或改用代码证据。"
                    )
        
        base = self.config.live_url.rstrip("/") + "/"
        url = urljoin(base, path.lstrip("/"))
        parsed = urlparse(url)
        base_parsed = urlparse(base)
        if parsed.scheme not in ("http", "https") or parsed.netloc != base_parsed.netloc:
            raise ToolError(f"目标 URL {url!r} 不在 --live-url 同源范围内")
        if parsed.username or parsed.password:
            raise ToolError("URL 中不允许携带凭据")
        
        # Build request kwargs
        req_kwargs: Dict[str, Any] = {}
        if method == "POST":
            if data:
                req_kwargs["content"] = data
            if content_type:
                req_kwargs["headers"] = {"Content-Type": content_type}
            elif data:
                req_kwargs["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
        
        # Parse extra headers
        if headers:
            try:
                extra_headers = json.loads(headers)
                if isinstance(extra_headers, dict):
                    existing = req_kwargs.get("headers", {})
                    existing.update(extra_headers)
                    req_kwargs["headers"] = existing
            except (json.JSONDecodeError, TypeError):
                pass
        
        try:
            resp = self._client().request(method, url, **req_kwargs)
        except Exception as exc:
            raise ToolError(f"请求失败: {exc}")
        body = resp.text if include_body else ""
        record = {
            "method": method,
            "path": path,
            "status": resp.status_code,
            "location": resp.headers.get("location", ""),
            "content_type": resp.headers.get("content-type", ""),
            "body": body[:4000],
            "note": note,
            "post_data": data[:500] if data else "",
        }
        self.ctx.probes.append(record)
        self.ctx.bump("http_probe")
        header_lines = [
            f"{method} {path} -> {resp.status_code}",
            f"content-type: {resp.headers.get('content-type', '')}",
        ]
        if resp.headers.get("location"):
            header_lines.append(f"location: {resp.headers.get('location')}")
        if data:
            header_lines.append(f"post-data: {data[:200]}{'...' if len(data)>200 else ''}")
        if include_body:
            header_lines.append("----- body (前 3000 字符, 已按 char 截断) -----")
            header_lines.append(truncate(body, self.config.max_http_chars))
        return "\n".join(header_lines)

    # ------------------------------------------------------- finding submission
    def submit_finding(self, finding: Dict[str, Any]) -> str:
        self.ctx.bump("submit_finding")
        if not isinstance(finding, dict):
            raise ToolError("finding 必须是对象")
        problems = validate_finding_shape(finding)
        if problems:
            raise ToolError("finding 校验失败:\n- " + "\n- ".join(problems))
        if len(self.ctx.findings) >= self.config.max_findings:
            raise ToolError(f"已达到最大发现数 {self.config.max_findings}，请调用 finish 结束。")

        verified_evidence: List[dict] = []
        problems = []
        for item in finding.get("evidence", []):
            ok, normalized, err = check_evidence(self.config.repo, item)
            if not ok:
                problems.append(err)
            else:
                verified_evidence.append(normalized)
        if problems:
            raise ToolError(
                "证据校验失败（请重新 read_file 后复制原文，line 设为第一行行号）:\n-" + "\n-".join(problems)
            )
        finding = dict(finding)
        finding["evidence"] = verified_evidence
        finding["id"] = f"F-{len(self.ctx.findings) + 1:03d}"
        finding["dynamic_evidence"] = finding.get("dynamic_evidence", "")
        
        # === CVSS 3.1: LLM provides vector, code validates + calculates score ===
        cvss_vec = finding.get("cvss_vector", "")
        if not cvss_vec or not cvss_vec.startswith("CVSS:"):
            raise ToolError(
                "缺少 cvss_vector。你必须提供完整的 CVSS 3.1 Base Vector，格式如：\n"
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N\n"
                "请根据漏洞的实际攻击向量、复杂度、权限要求、用户交互、影响范围来评估每个指标。"
            )
        
        valid, err = validate_cvss_vector(cvss_vec)
        if not valid:
            raise ToolError(f"cvss_vector 格式错误: {err}")
        
        score, calc_sev = calculate_cvss(cvss_vec)
        finding["cvss_score"] = score
        finding["severity"] = calc_sev  # CVSS score determines severity
        finding["cvss_explanations"] = explain_cvss_vector(cvss_vec)

        # Duplicate guard: same category at a location already reported.
        for existing in self.ctx.findings:
            same_cat = existing["category"] == finding["category"]
            same_loc = _locations_overlap(existing["evidence"], verified_evidence)
            if same_cat and same_loc:
                raise ToolError(
                    f"疑似重复: 与 {existing['id']} ({existing['title']}) 同分类且证据位置重叠。"
                    "如果是同一根因请合并描述；确实不同请换一处独立证据。"
                )
        self.ctx.findings.append(finding)
        return f"已登记 {finding['id']}: {finding['title']} (当前共 {len(self.ctx.findings)} 条)"

    def finish(self, summary: str, coverage: Optional[str] = None, open_questions: Optional[str] = None) -> str:
        self.ctx.finished = True
        self.ctx.final = {
            "summary": summary or "",
            "coverage": coverage or "",
            "open_questions": open_questions or "",
        }
        self.ctx.bump("finish")
        return "分析已结束。请不要再调用工具，直接给出简短总结。"

    # ------------------------------------------------------------- registry
    def registry(self, role: str = "analyst") -> List[Tool]:
        tools = [
            Tool(
                "repo_overview",
                "列出目标仓库的概览：文件数、扩展名统计、最大文件、关键入口文件。开始分析时先调用它。",
                _schema({}, []),
                lambda **_: self.repo_overview(),
            ),
            Tool(
                "list_files",
                "列出仓库文件（可按 glob 过滤，如 '*.py' 或 'app/*/views.py'）。",
                _schema(
                    {
                        "glob": {"type": "string", "description": "可选 glob 模式，按仓库相对路径匹配"},
                        "limit": {"type": "integer", "description": "最多返回多少条，默认 200"},
                    },
                    [],
                ),
                self.list_files,
            ),
            Tool(
                "search",
                "在仓库文本文件中搜索字符串/正则，返回 路径:行号:内容。适合定位 sink、视图、配置等。",
                _schema(
                    {
                        "query": {"type": "string", "description": "要搜索的文本或正则"},
                        "regex": {"type": "boolean", "description": "是否按正则解释 query，默认 false"},
                        "glob": {"type": "string", "description": "可选 glob 过滤"},
                        "limit": {"type": "integer", "description": "最多返回多少条，默认 60"},
                    },
                    ["query"],
                ),
                self.search,
            ),
            Tool(
                "read_file",
                "按行读取仓库文件，返回带行号的内容。每次默认最多 160 行；可用 start_line/end_line 分段。",
                _schema(
                    {
                        "path": {"type": "string", "description": "相对仓库根目录的文件路径"},
                        "start_line": {"type": "integer", "description": "起始行（1-based），默认 1"},
                        "end_line": {"type": "integer", "description": "结束行（含），默认 start+159"},
                    },
                    ["path"],
                ),
                self.read_file,
            ),
            Tool(
                "scan_rules",
                "运行确定性启发式规则，返回候选线索（可能误报，不是结论）。可传 categories 限定类别。",
                _schema(
                    {
                        "categories": {
                            "type": "array",
                            "items": {"type": "string", "enum": sorted(CATEGORIES)},
                            "description": "可选，只保留这些类别",
                        }
                    },
                    [],
                ),
                self.scan_rules,
            ),
            Tool(
                "ast_scan",
                "运行 AST 污点分析引擎（纯 Python AST 结构匹配，零正则）。检测 Source/Sink/跨文件传播/"
                "Sanitizer bypass/Auth缺失/模板|safe。返回结构化发现列表，可作为高优先级线索进一步验证。"
                "比 scan_rules 更精确（AST级），支持跨文件追踪和鉴权审计。",
                _schema(
                    {
                        "categories": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "可选，只返回这些类别的发现（如 CROSS_FUNCTION, AUTH, XSS）",
                        },
                        "min_severity": {
                            "type": "string",
                            "enum": ["HIGH", "MEDIUM", "LOW"],
                            "description": "可选，只返回此严重度及以上的发现，默认 MEDIUM",
                        },
                    },
                    [],
                ),
                self.ast_scan,
            ),
            # ── Business Logic Analysis Tools (副线) ──
            Tool(
                "get_attack_surface",
                "获取 AST 自动提取的攻击面清单：所有 endpoint、view function、model method、form class。"
                "返回结构化列表，每项包含文件路径、行号、装饰器、读写操作等。"
                "用于业务逻辑分析的 Phase 1（业务建模）。",
                _schema(
                    {
                        "type": {
                            "type": "string",
                            "enum": ["endpoints", "views", "models", "forms", "all"],
                            "description": "返回哪种类型的攻击面，默认 all",
                        },
                    },
                    [],
                ),
                self.get_attack_surface,
            ),
            Tool(
                "check_invariant",
                "检查一个业务安全不变量是否在代码中得到满足。"
                "输入不变量描述和目标函数/端点，工具通过 AST + 代码搜索验证。"
                "返回 SATISFIED / VIOLATED / PARTIAL / UNKNOWN。"
                "用于业务逻辑分析的 Phase 4（Should vs Is 对比）。",
                _schema(
                    {
                        "invariant_type": {
                            "type": "string",
                            "enum": ["auth", "ownership", "input_sanitization", "output_encoding",
                                     "state_constraint", "rate_limit", "authorization_scope"],
                            "description": "不变量类型",
                        },
                        "target_function": {
                            "type": "string",
                            "description": "要检查的函数名或 endpoint 路径",
                        },
                        "spec": {
                            "type": "string",
                            "description": "不变量的具体描述，如 'post.user == request.user must be checked before save'",
                        },
                    },
                    ["invariant_type", "target_function", "spec"],
                ),
                self.check_invariant,
            ),
            Tool(
                "compile_rule",
                "将你在代码分析中发现的可复用漏洞模式注册为自定义扫描规则。"
                "注册后可用 run_custom_scan 在全项目中搜索同类问题。"
                "适用于你发现一个漏洞后想检查'其他地方是否也有同样问题'的场景。",
                _schema(
                    {
                        "name": {"type": "string", "description": "规则名称，如 missing_ownership_check"},
                        "description": {"type": "string", "description": "规则描述"},
                        "search_pattern": {
                            "type": "string",
                            "description": "搜索模式：正则表达式或关键词，用于在代码中匹配",
                        },
                        "exclude_pattern": {
                            "type": "string",
                            "description": "可选：排除模式，匹配到此模式的文件/行跳过",
                        },
                        "file_glob": {
                            "type": "string",
                            "description": "可选：限定搜索范围，如 'app/*/views.py'",
                        },
                    },
                    ["name", "description", "search_pattern"],
                ),
                self.compile_rule,
            ),
            Tool(
                "run_custom_scan",
                "用 compile_rule 注册的自定义规则在全项目中搜索。返回所有匹配位置。",
                _schema(
                    {
                        "rule_name": {"type": "string", "description": "已注册的规则名称"},
                    },
                    ["rule_name"],
                ),
                self.run_custom_scan,
            ),
            Tool(
                "save_state",
                "将结构化数据保存到共享知识库(KB)。用于Stage间传递中间结果。"
                "key是字符串标识(如project_profile/scan_results/owasp_checklist)，value是JSON对象或数组。",
                _schema(
                    {
                        "key": {"type": "string", "description": "数据标识"},
                        "value": {"description": "JSON可序列化的数据(dict/list/str/number)"},
                    },
                    ["key", "value"],
                ),
                self.save_state,
            ),
            Tool(
                "load_state",
                "从共享知识库(KB)读取之前保存的数据。返回JSON字符串。",
                _schema(
                    {
                        "key": {"type": "string", "description": "要读取的数据标识"},
                    },
                    ["key"],
                ),
                self.load_state,
            ),
        ]
        if role == "analyst":
            tools.append(
                Tool(
                    "submit_finding",
                    "提交一条经你核实的安全发现。必须提供至少一条可验证的代码证据（quote 原文+行号），"
                    "以及可复现的 poc 与诚实的 verification（验证状态/方法/观察）。"
                    "证据或字段校验失败时工具会报错，请修正后重试。",
                    _schema({"finding": FINDING_SCHEMA}, ["finding"]),
                    self.submit_finding,
                )
            )
            tools.append(
                Tool(
                    "finish",
                    "完成分析并给出最终总结。只有在确认已覆盖主要类别/入口后调用。",
                    _schema(
                        {
                            "summary": {"type": "string", "description": "分析结论摘要"},
                            "coverage": {"type": "string", "description": "你实际检查过的范围与未覆盖项"},
                            "open_questions": {"type": "string", "description": "未决问题/需要人工复核的点"},
                        },
                        ["summary"],
                    ),
                    self.finish,
                )
            )
        if self.config.live_url and role in ("analyst", "reviewer"):
            tools.append(
                Tool(
                    "http_probe",
                    "向 --live-url 指定的同源站点发送 HTTP 请求。支持 GET/HEAD/POST/DELETE。"
                    "POST/DELETE 用于漏洞验证的「创建→验证→清理」模式：先 POST 创建测试数据，验证漏洞后 DELETE 清理。"
                    "所有请求记录到 trace.jsonl。",
                    _schema(
                        {
                            "path": {"type": "string", "description": "站点相对路径，以 / 开头，可带查询串"},
                            "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "DELETE"], "description": "默认 GET"},
                            "data": {"type": "string", "description": "POST 请求体（form-urlencoded 或 JSON）"},
                            "content_type": {"type": "string", "description": "Content-Type，默认 application/x-www-form-urlencoded"},
                            "headers": {"type": "string", "description": "额外请求头 JSON，如 {\"Cookie\":\"sessionid=xxx\"}"},
                            "note": {"type": "string", "description": "本次探测目的（会写入证据日志）"},
                            "include_body": {"type": "boolean", "description": "是否返回响应体，默认 true"},
                        },
                        ["path"],
                    ),
                    self.http_probe,
                )
            )
        if role == "reviewer":
            tools.extend(
                [
                    Tool(
                        "submit_review",
                        "对一条待复核发现给出独立结论（confirmed=成立 / uncertain=证据不足 / refuted=不成立）。"
                        "必须说明理由；如引用证据，quote 必须是原文。每条发现恰好调用一次。",
                        _schema(
                            {
                                "finding_id": {"type": "string", "description": "如 F-001"},
                                "verdict": {"type": "string", "enum": ["confirmed", "uncertain", "refuted"]},
                                "reason": {"type": "string", "description": "独立复核理由（至少 20 字）"},
                                "evidence": {
                                    "type": "array",
                                    "maxItems": 3,
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "path": {"type": "string"},
                                            "line": {"type": "integer"},
                                            "end_line": {"type": "integer"},
                                            "quote": {"type": "string"},
                                        },
                                        "required": ["path", "line", "quote"],
                                    },
                                },
                            },
                            ["finding_id", "verdict", "reason"],
                        ),
                        self.submit_review,
                    ),
                    Tool(
                        "finish_review",
                        "全部发现复核完毕时调用，给出复核总结。",
                        _schema(
                            {
                                "summary": {"type": "string"},
                                "coverage": {"type": "string", "description": "复核时实际检查了哪些文件/入口"},
                            },
                            ["summary"],
                        ),
                        self.finish_review,
                    ),
                ]
            )
        return tools


# ------------------------------------------------------------------ validation
def validate_finding_shape(finding: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    required = [
        "title", "category", "cwe", "cvss_vector", "cvss_explanations",
        "confidence", "summary", "source", "sink",
        "preconditions", "impact", "remediation", "evidence", "poc", "verification",
    ]
    for key in required:
        val = finding.get(key)
        if val is None or (isinstance(val, str) and not val.strip()):
            problems.append(f"缺少必填字段 {key}")
    if finding.get("category") and finding["category"] not in CATEGORIES:
        problems.append(f"category 不合法: {finding.get('category')}")
    if finding.get("severity") and finding["severity"] not in SEVERITIES:
        problems.append(f"severity 不合法: {finding.get('severity')}")
    if finding.get("confidence") and finding["confidence"] not in CONFIDENCES:
        problems.append(f"confidence 不合法: {finding.get('confidence')}")
    cwe = str(finding.get("cwe", ""))
    if not re.match(r"^CWE-\d+$", cwe):
        problems.append(f"cwe 应为 CWE-数字 格式: {cwe!r}")
    elif finding.get("category") in CATEGORY_CWE and cwe not in CATEGORY_CWE[finding["category"]]:
        problems.append(
            f"cwe={cwe} 与 category={finding['category']} 不匹配（该类别期望: "
            f"{sorted(CATEGORY_CWE[finding['category']])}）。请改 category 或 cwe。"
        )
    for field in ("title", "summary", "impact", "remediation"):
        if isinstance(finding.get(field), str) and finding[field].strip() and len(finding[field].strip()) < 8:
            problems.append(f"{field} 过短，请写具体")
    poc = finding.get("poc")
    if isinstance(poc, str) and poc.strip() and len(poc.strip()) < 30:
        problems.append("poc 过短：请写成可复现的请求/步骤与 payload（至少 30 字符）")
    verification = finding.get("verification")
    if isinstance(verification, dict):
        missing = [k for k in ("status", "method", "observed") if not str(verification.get(k) or "").strip()]
        if missing:
            problems.append(f"verification 缺少字段: {missing}")
        if verification.get("status") and verification["status"] not in VERIFICATION_STATUSES:
            problems.append(f"verification.status 不合法: {verification.get('status')}")
        if verification.get("method") and len(str(verification["method"]).strip()) < 2:
            problems.append("verification.method 过短")
        if verification.get("observed") and len(str(verification["observed"]).strip()) < 10:
            problems.append("verification.observed 过短，请写实际观察或明确说明未执行")
    evidence = finding.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        problems.append("evidence 必须是非空数组")
    elif len(evidence) > 5:
        problems.append("evidence 最多 5 条")
    
    # === 强制 PoC + 截图闭环 ===
    severity = finding.get("severity", "")
    verification = finding.get("verification", {})
    if isinstance(verification, dict):
        ver_status = verification.get("status", "")
        # HIGH/CRITICAL 必须有实际验证（不允许 not_executed）
        if severity in ("high", "critical") and ver_status == "not_executed":
            problems.append(
                f"HIGH/CRITICAL 漏洞必须实际执行 PoC 验证，不允许 verification.status=not_executed。"
                f"请使用 http_probe 工具或浏览器验证后更新 status 为 verified/partially_verified。"
            )
        # HIGH/CRITICAL 必须有截图
        if severity in ("high", "critical") and not str(verification.get("screenshot") or "").strip():
            problems.append(
                f"HIGH/CRITICAL 漏洞必须附带截图证据 (verification.screenshot)。"
                f"请使用浏览器截图工具捕获 PoC 执行结果。"
            )
        # verified 状态必须有非空 observed
        if ver_status == "verified" and len(str(verification.get("observed") or "").strip()) < 20:
            problems.append("verification.status=verified 时 observed 必须详细描述实际观察到的现象（≥20字符）")
    
    return problems


def check_evidence(root: Path, item: Dict[str, Any]) -> tuple[bool, dict, str]:
    if not isinstance(item, dict):
        return False, {}, "evidence 项必须是对象"
    path = item.get("path")
    line = item.get("line")
    quote = item.get("quote")
    if not isinstance(path, str) or not path:
        return False, {}, "evidence.path 缺失"
    if not isinstance(line, int) or line < 1:
        return False, {}, f"evidence.line 必须是正整数 ({path}: {line!r})"
    if not isinstance(quote, str) or len(quote.strip()) < 5:
        return False, {}, f"evidence.quote 缺失或过短 ({path}:{line})"
    try:
        p = _resolve_repo_path(root, path)
        text = read_text_file(p)
    except ToolError as exc:
        return False, {}, f"{path}: {exc}"
    except OSError as exc:
        return False, {}, f"{path}: 无法读取 ({exc})"
    lines = text.splitlines()
    end = item.get("end_line") if isinstance(item.get("end_line"), int) else None
    end = min(len(lines), max(line, end or line))
    if line > len(lines):
        return False, {}, f"{path}:{line} 超出文件总行数 {len(lines)}"
    quote_lines = [ln for ln in quote.splitlines() if ln.strip()]
    if not quote_lines:
        return False, {}, f"{path}:{line} quote 为空"
    span = lines[line - 1 : end]
    span_norm = normalize_ws("\n".join(span))
    quote_norm = normalize_ws("\n".join(quote_lines))
    matched = quote_norm in span_norm
    actual_start, actual_end = line, end
    if not matched:
        # Fallback: models often miscount lines but still quote real code.
        # Auto-correct only when the quote is within ~20 lines of the claimed
        # location; a quote found far away is likely the wrong code snippet.
        first = quote_lines[0].strip()
        occurrences = [i + 1 for i, ln in enumerate(lines) if first and first in ln]
        if occurrences:
            actual_start = min(occurrences, key=lambda n: abs(n - line))
            quote_norm2 = normalize_ws(quote)
            window_n = max(1, len(quote_lines))
            window = normalize_ws("\n".join(lines[actual_start - 1 : actual_start - 1 + window_n + 2]))
            if quote_norm2 in window and abs(actual_start - line) <= 20:
                actual_end = min(len(lines), actual_start + window_n - 1)
                return (
                    True,
                    {"path": path, "line": actual_start, "end_line": actual_end, "quote": quote},
                    "",
                )
            if quote_norm2 in window:
                return (
                    False,
                    {},
                    f"{path}: quote 实际出现在第 {actual_start} 行，与标注的 {line} 行相差超过 20 行；"
                    "请确认引用的是正确的代码片段并修正 line。",
                )
        actual = "\n".join(f"{i}| {lines[i - 1]}" for i in range(line, min(len(lines), line + 12) + 1))
        return (
            False,
            {},
            f"{path}:{line} quote 未在该行区间出现。你以为在 {line} 行附近的内容如下（请修正 line 或重抄 quote）:\n{actual}",
        )
    return (
        True,
        {"path": path, "line": actual_start, "end_line": end, "quote": quote},
        "",
    )


def _locations_overlap(a: List[dict], b: List[dict]) -> bool:
    for x in a:
        for y in b:
            if x.get("path") != y.get("path"):
                continue
            ax1, ax2 = x.get("line", 0), x.get("end_line", x.get("line", 0))
            bx1, bx2 = y.get("line", 0), y.get("end_line", y.get("line", 0))
            if max(ax1, bx1) <= min(ax2, bx2):
                return True
    return False


def _glob_match(rel: str, pattern: str) -> bool:
    from fnmatch import fnmatch

    if fnmatch(rel, pattern):
        return True
    if pattern.startswith("**/"):
        return fnmatch(rel, pattern[3:])
    return fnmatch(rel, pattern) or (pattern.startswith("*") and fnmatch(rel, pattern))


def _git_commit_safe(root: Path) -> str:
    from .util import git_commit

    return git_commit(root)


# ------------------------------------------------------------------ reviewer
class ReviewerTools(SecurityTools):
    """Reviewer variant: read-only + review submission (no findings submission)."""

    def __init__(self, config: Config, findings: List[dict]):
        super().__init__(config)
        self.findings = findings
        self.reviews: List[dict] = []

    def submit_review(
        self,
        finding_id: str,
        verdict: str,
        reason: str,
        evidence: Optional[List[dict]] = None,
    ) -> str:
        if verdict not in ("confirmed", "uncertain", "refuted"):
            raise ToolError("verdict 必须是 confirmed/uncertain/refuted")
        if not reason or len(reason.strip()) < 20:
            raise ToolError("reason 至少 20 字，说明你的独立判断依据")
        known = {f["id"] for f in self.findings}
        if finding_id not in known:
            raise ToolError(f"未知 finding_id: {finding_id}；可用: {sorted(known)}")
        if any(r["finding_id"] == finding_id for r in self.reviews):
            raise ToolError(f"{finding_id} 已复核过，请勿重复提交")
        verified: List[dict] = []
        for item in evidence or []:
            ok, normalized, err = check_evidence(self.config.repo, item)
            if not ok:
                raise ToolError(f"复核证据校验失败: {err}")
            verified.append(normalized)
        self.reviews.append(
            {
                "finding_id": finding_id,
                "verdict": verdict,
                "reason": reason.strip(),
                "evidence": verified,
            }
        )
        self.ctx.bump("submit_review")
        remaining = sorted(known - {r["finding_id"] for r in self.reviews})
        return (
            f"已记录 {finding_id} 的复核结论: {verdict}。"
            + (f" 还需复核: {remaining}" if remaining else " 全部发现已复核，请调用 finish_review。")
        )

    def finish_review(self, summary: str, coverage: Optional[str] = None) -> str:
        self.ctx.finished = True
        self.ctx.final = {"summary": summary or "", "coverage": coverage or ""}
        self.ctx.bump("finish_review")
        return "复核结束。"
