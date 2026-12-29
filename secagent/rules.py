"""Cheap, deterministic heuristics used as *leads*, never as verdicts.

These rules exist because the target is Python 2 / Django 1.x code: modern
Python SAST tools (Bandit, Semgrep's Python rules) cannot parse much of it.
The rules deliberately over-report; the LLM agent still has to read the code,
trace reachability/preconditions, and submit grounded evidence.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, Iterable, Optional

from .util import iter_repo_files, read_text_file, relpath

ROOT_LIMIT = 40
PER_RULE_LIMIT = 7


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(line: str, limit: int = 220) -> str:
    s = line.strip().replace("\t", " ")
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _iter_py_files(root: Path) -> Iterable[Path]:
    for p in iter_repo_files(root):
        if p.suffix in {".py", ".html", ".js"}:
            yield p


def _find_functions(lines: list[str]) -> list[dict]:
    """Very small Python 2-compatible function block extractor."""
    funcs: list[dict] = []
    n = len(lines)
    i = 0
    while i < n:
        line = lines[i]
        m = re.match(r"^(\s*)def\s+([A-Za-z_]\w*)\s*\(", line)
        if not m:
            i += 1
            continue
        indent = len(m.group(1))
        name = m.group(2)
        # collect contiguous decorators directly above the def
        decs: list[str] = []
        j = i - 1
        while j >= 0:
            s = lines[j].strip()
            if s.startswith("@"):
                decs.append(s)
                j -= 1
            elif s == "":
                # allow one blank line between decorators? conservatively stop
                break
            else:
                break
        decs.reverse()
        body_start = i + 1
        k = body_start
        while k < n:
            s = lines[k]
            if s.strip() and not s.startswith((" ", "\t")):
                # next top-level statement / decorator
                if s.lstrip().startswith(("def ", "class ", "@")):
                    break
            k += 1
        funcs.append(
            {
                "name": name,
                "def_line": i + 1,
                "decorators": decs,
                "body": lines[body_start:k],
                "indent": indent,
            }
        )
        i = k
    return funcs


def _rule_unsafe_template(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"\|\s*safe\b")
    for p in iter_repo_files(root):
        if p.suffix != ".html":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "django_safe_filter",
                        "category": "xss",
                        "cwe": "CWE-79",
                        "severity_hint": "high",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "模板使用了 |safe，若内容可被用户控制且未净化则可能形成 XSS。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_unsafe_markdown(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"Markdown\([^\n]*\)\.convert(?:File)?\(")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line) and "safe_mode" not in line:
                out.append(
                    {
                        "rule": "markdown_without_safe_mode",
                        "category": "xss",
                        "cwe": "CWE-79",
                        "severity_hint": "medium",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "Markdown 转换未指定 safe_mode，原始 HTML 可能被保留；需检查输出是否被渲染为 HTML。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_markup_none(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"markup\s*=\s*['\"]none['\"]|markup\s*==\s*['\"]none['\"]")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "markup_none_bypass",
                        "category": "xss",
                        "cwe": "CWE-79",
                        "severity_hint": "high",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "markup='none' 分支可能绕过 Markdown 的 safe_mode 过滤，需检查是否保留原始 HTML。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_unescaped_http_response(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"HttpResponse(?:Forbidden|ServerError)?\([^\n]*%[^\n]*\)")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "http_response_string_format",
                        "category": "xss",
                        "cwe": "CWE-79",
                        "severity_hint": "medium",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "HTTP 响应通过 % 拼接了变量；若变量来自请求则可能反射型 XSS。检查变量来源。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_pickle(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"\b(?:pickle|cPickle)\.loads?\s*\(")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "pickle_loads",
                        "category": "deserialization",
                        "cwe": "CWE-502",
                        "severity_hint": "medium",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "反序列化 pickle 数据；要确认数据是否可由攻击者控制（服务端 session 存储本身不等于可利用）。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_os_command(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:call|Popen|run|check_output)\s*\(|\bcommands\.(?:getoutput|getstatusoutput)\s*\(")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "os_command_execution",
                        "category": "injection",
                        "cwe": "CWE-78",
                        "severity_hint": "high",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "调用系统命令；确认命令字符串中是否含外部输入。常量/本地命令不等于命令注入。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_raw_sql(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"cursor\.execute\s*\(|\.raw\s*\(|\.extra\s*\(")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if rx.search(line):
                out.append(
                    {
                        "rule": "raw_sql",
                        "category": "injection",
                        "cwe": "CWE-89",
                        "severity_hint": "medium",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "存在原生 SQL；检查拼接方式与参数化（参数化查询本身不是 SQL 注入）。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_login_only_mutation(root: Path) -> list[dict]:
    out = []
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        lines = text.splitlines()
        for fn in _find_functions(lines):
            decs = " ".join(fn["decorators"])
            if "@login_required" not in decs or "permission_required" in decs:
                continue
            body = "\n".join(fn["body"])
            if not re.search(r"\.(save|delete|save_file)\s*\(|os\.(system|popen)\s*\(|\.objects\.\w+\.(create|delete)\s*\(", body):
                continue
            if not re.search(r"\bid\b|\bpk\b|request\.POST|request\.FILES", body):
                continue
            out.append(
                {
                    "rule": "login_only_state_change",
                    "category": "access_control",
                    "cwe": "CWE-639",
                    "severity_hint": "medium",
                    "path": relpath(p, root),
                    "line": fn["def_line"],
                    "snippet": _snippet(f"def {fn['name']}  {decs}"),
                    "why": "状态变更视图只有 @login_required；检查是否基于对象所有权/对象级权限做校验。",
                }
            )
            if len(out) >= PER_RULE_LIMIT:
                return out
    return out


def _rule_unauth_state_change(root: Path) -> list[dict]:
    """Views that write state but lack any auth/permission decorator."""
    out = []
    for p in _iter_py_files(root):
        if p.suffix != ".py" or not p.name.endswith("views.py"):
            continue
        lines = read_text_file(p).splitlines()
        for fn in _find_functions(lines):
            decs = " ".join(fn["decorators"])
            if "@login_required" in decs or "permission_required" in decs:
                continue
            body = "\n".join(fn["body"])
            if not re.search(r"\.(save|delete|save_file)\s*\(|\.objects\.\w+\.(create|delete)\s*\(", body):
                continue
            out.append(
                {
                    "rule": "unauthenticated_state_change",
                    "category": "access_control",
                    "cwe": "CWE-862",
                    "severity_hint": "high",
                    "path": relpath(p, root),
                    "line": fn["def_line"],
                    "snippet": _snippet(f"def {fn['name']}  {decs}"),
                    "why": "视图会修改数据库/状态，但没有 @login_required 或 permission_required；确认是否本应公开（如注册/登录）以及写操作是否可被任意匿名用户触发。",
                }
            )
            if len(out) >= PER_RULE_LIMIT:
                return out
    return out


def _rule_permission_danger(root: Path) -> list[dict]:
    out = []
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        lines = read_text_file(p).splitlines()
        for fn in _find_functions(lines):
            decs = " ".join(fn["decorators"])
            if "permission_required" not in decs:
                continue
            body = "\n".join(fn["body"])
            if re.search(r"os\.(system|popen)\s*\(|subprocess\.|killall|/etc/init\.d|systemctl", body):
                out.append(
                    {
                        "rule": "permission_guarded_dangerous_action",
                        "category": "access_control",
                        "cwe": "CWE-269",
                        "severity_hint": "medium",
                        "path": relpath(p, root),
                        "line": fn["def_line"],
                        "snippet": _snippet(f"def {fn['name']}  @{decs}"),
                        "why": "高影响操作仅由一个业务权限保护；确认权限是否与操作风险相称，以及是否可被普通用户获得。",
                    }
                )
            if len(out) >= PER_RULE_LIMIT:
                return out
    return out


def _rule_xmlrpc_delete(root: Path) -> list[dict]:
    out = []
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        if "xmlrpc" not in p.name.lower() and "has_auth" not in text:
            continue
        lines = text.splitlines()
        for fn in _find_functions(lines):
            if not fn["name"].startswith("delete_"):
                continue
            body = "\n".join(fn["body"])
            if "has_auth" not in body and "authenticate" not in body:
                continue
            out.append(
                {
                    "rule": "xmlrpc_authenticated_delete",
                    "category": "access_control",
                    "cwe": "CWE-862",
                    "severity_hint": "high",
                    "path": relpath(p, root),
                    "line": fn["def_line"],
                    "snippet": _snippet(f"def {fn['name']}"),
                    "why": "XML-RPC 删除接口只做身份认证；检查是否缺少对象所有权/管理员权限校验。",
                }
            )
            if len(out) >= PER_RULE_LIMIT:
                return out
    return out


def _rule_open_redirect(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"HttpResponseRedirect\s*\([^\n]*(?:request\.|next|previous|redirect|\.GET|\.POST)")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "redirect_from_user_input",
                        "category": "open_redirect",
                        "cwe": "CWE-601",
                        "severity_hint": "low",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "重定向目标可能来自请求参数或 session 中的 next；检查是否做了同源/白名单校验。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_config(root: Path) -> list[dict]:
    out = []
    for p in iter_repo_files(root):
        if p.suffix != ".py":
            continue
        name = p.name.lower()
        if name not in {"settings.py", "local_settings.py", "settings_local.py"}:
            continue
        text = read_text_file(p)
        lines = text.splitlines()
        for idx, line in enumerate(lines, 1):
            s = line.strip()
            if re.match(r"^DEBUG\s*=\s*True\b", s):
                out.append(
                    {
                        "rule": "debug_true",
                        "category": "misconfiguration",
                        "cwe": "CWE-489",
                        "severity_hint": "medium",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "DEBUG=True 在生产环境会泄露堆栈、URL 配置与设置项。",
                    }
                )
            if re.match(r"^(?:SECRET_KEY|.*PASSWORD|.*API_KEY|.*TOKEN)\s*=\s*['\"][^'\"]+['\"]", s):
                out.append(
                    {
                        "rule": "hardcoded_secret",
                        "category": "misconfiguration",
                        "cwe": "CWE-798",
                        "severity_hint": "medium",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "配置文件中存在硬编码的密钥/口令；检查是否用于安全控制及是否可轮换。",
                    }
                )
            if re.match(r"^XMLRPC_DEBUG\s*=\s*True\b", s):
                out.append(
                    {
                        "rule": "xmlrpc_debug_true",
                        "category": "misconfiguration",
                        "cwe": "CWE-489",
                        "severity_hint": "low",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "XML-RPC 调试模式打开。",
                    }
                )
        # CSRF middleware absence (Django 1.3 style)
        mw = re.search(r"MIDDLEWARE_CLASSES\s*=\s*\((.*?)\)", text, re.S)
        if mw and "CsrfViewMiddleware" not in mw.group(1) and "CsrfResponseMiddleware" not in mw.group(1):
            line_no = _line_of(text, mw.start())
            out.append(
                {
                    "rule": "csrf_middleware_missing",
                    "category": "csrf",
                    "cwe": "CWE-352",
                    "severity_hint": "medium",
                    "path": relpath(p, root),
                    "line": line_no,
                    "snippet": _snippet(lines[line_no - 1] if line_no <= len(lines) else ""),
                    "why": "MIDDLEWARE_CLASSES 中未见 CSRF 中间件；若确有状态变更的 POST 视图则将缺少 CSRF 防护。",
                }
            )
    return out


def _rule_static_serve(root: Path) -> list[dict]:
    out = []
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        lines = text.splitlines()
        for idx, line in enumerate(lines, 1):
            if "static.serve" in line:
                window = "\n".join(lines[idx - 1 : idx + 4])
                if "show_indexes" in window and "True" in window:
                    out.append(
                        {
                            "rule": "static_serve_directory_listing",
                            "category": "misconfiguration",
                            "cwe": "CWE-548",
                            "severity_hint": "low",
                            "path": relpath(p, root),
                            "line": idx,
                            "snippet": _snippet(line),
                            "why": "调试模式静态服务开启了目录索引；确认是否可用于枚举上传文件。",
                        }
                    )
    return out


def _rule_upload_filename(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"(?:AfterSubmit|UploadError|window\.parent)[^\n]*%|local_name\s*=.*f\.name|os\.path\.join\([^\n]*f\.name")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "uploaded_filename_in_output_or_path",
                        "category": "file_handling",
                        "cwe": "CWE-79",
                        "severity_hint": "low",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "上传文件名进入响应/路径；检查浏览器端转义、路径规范化与文件存储位置。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


def _rule_weak_password(root: Path) -> list[dict]:
    out = []
    rx = re.compile(r"salt\s*=\s*get_hexdigest\(algo, str\(random\.random\(\)\)|random\.choice\(allowed_chars\)|sha_constructor\(str\(random\.random\(\)\)")
    for p in _iter_py_files(root):
        if p.suffix != ".py":
            continue
        text = read_text_file(p)
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append(
                    {
                        "rule": "weak_password_or_token_randomness",
                        "category": "crypto",
                        "cwe": "CWE-338",
                        "severity_hint": "low",
                        "path": relpath(p, root),
                        "line": idx,
                        "snippet": _snippet(line),
                        "why": "口令/令牌生成使用非密码学随机源或弱哈希；确认影响范围。",
                    }
                )
                if len(out) >= PER_RULE_LIMIT:
                    return out
    return out


RULES: list[tuple[str, Callable[[Path], list[dict]]]] = [
    ("django_safe_filter", _rule_unsafe_template),
    ("markdown_without_safe_mode", _rule_unsafe_markdown),
    ("markup_none_bypass", _rule_markup_none),
    ("http_response_string_format", _rule_unescaped_http_response),
    ("pickle_loads", _rule_pickle),
    ("os_command_execution", _rule_os_command),
    ("raw_sql", _rule_raw_sql),
    ("login_only_state_change", _rule_login_only_mutation),
    ("unauthenticated_state_change", _rule_unauth_state_change),
    ("permission_guarded_dangerous_action", _rule_permission_danger),
    ("xmlrpc_authenticated_delete", _rule_xmlrpc_delete),
    ("redirect_from_user_input", _rule_open_redirect),
    ("config_settings", _rule_config),
    ("static_serve_directory_listing", _rule_static_serve),
    ("uploaded_filename_in_output_or_path", _rule_upload_filename),
    ("weak_password_or_token_randomness", _rule_weak_password),
]


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}


def scan_rules(root: Path, categories: Optional[Iterable[str]] = None, limit: int = ROOT_LIMIT) -> list[dict]:
    """Collect all leads, then keep the most severe ones.

    Collecting everything first matters: truncating rule-by-rule in definition
    order would drop the configuration rules (DEBUG/secret/CSRF) whenever the
    earlier template rules already filled the quota.
    """
    wanted = set(categories) if categories else None
    results: list[dict] = []
    for _name, fn in RULES:
        try:
            hits = fn(root)
        except Exception as exc:  # a broken rule must not abort the scan
            results.append(
                {
                    "rule": "rule_error",
                    "category": "other",
                    "cwe": "",
                    "severity_hint": "",
                    "path": "",
                    "line": 0,
                    "snippet": "",
                    "why": f"规则执行失败: {exc}",
                }
            )
            continue
        for hit in hits:
            if wanted and hit.get("category") not in wanted:
                continue
            results.append(hit)
    results.sort(key=lambda h: _SEV_RANK.get(str(h.get("severity_hint", "")), 4))
    return results[: max(1, limit)]


def available_rules() -> list[str]:
    return [name for name, _ in RULES]
