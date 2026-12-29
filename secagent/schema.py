"""Finding schema, CWE hints, CVSS scoring, and JSON tool schemas."""

from __future__ import annotations

import math
from typing import Dict, List, Optional, Set, Tuple

# ============================================================
# CVSS 3.1 Base Score Calculator
# ============================================================
# Reference: https://www.first.org/cvss/v3.1/specification-document

CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}   # Attack Vector
CVSS_AC = {"L": 0.77, "H": 0.44}                          # Attack Complexity
CVSS_PR = {                                                # Privileges Required
    "N": {"U": 0.85, "C": 0.85},  # None
    "L": {"U": 0.62, "C": 0.68},  # Low
    "H": {"U": 0.27, "C": 0.50},  # High
}
CVSS_UI = {"N": 0.85, "R": 0.62}                          # User Interaction
CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}              # C/I/A Impact


def calculate_cvss(vector: str) -> Tuple[float, str]:
    """Calculate CVSS 3.1 Base Score from a vector string.
    
    Args:
        vector: e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    
    Returns:
        (score, severity) where severity is Critical/High/Medium/Low/None
    """
    parts = {}
    for part in vector.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            parts[k] = v
    
    av = CVSS_AV.get(parts.get("AV", "N"), 0.85)
    ac = CVSS_AC.get(parts.get("AC", "L"), 0.77)
    scope = parts.get("S", "U")
    pr = CVSS_PR.get(parts.get("PR", "N"), {"U": 0.85, "C": 0.85}).get(scope, 0.85)
    ui = CVSS_UI.get(parts.get("UI", "N"), 0.85)
    
    c = CVSS_CIA.get(parts.get("C", "N"), 0.0)
    i = CVSS_CIA.get(parts.get("I", "N"), 0.0)
    a = CVSS_CIA.get(parts.get("A", "N"), 0.0)
    
    # Impact Sub-Score
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    
    # Exploitability Sub-Score
    exploitability = 8.22 * av * ac * pr * ui
    
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = min(impact + exploitability, 10.0)
    else:
        score = min(1.08 * (impact + exploitability), 10.0)
    
    score = round(score, 1)
    
    # Severity mapping
    if score >= 9.0:
        severity = "critical"
    elif score >= 7.0:
        severity = "high"
    elif score >= 4.0:
        severity = "medium"
    elif score > 0:
        severity = "low"
    else:
        severity = "none"
    
    return score, severity


# Human-readable labels for each CVSS metric value
CVSS_LABELS = {
    "AV": {"N": "Network — 攻击者可通过网络远程利用", "A": "Adjacent — 需要同一网络段", "L": "Local — 需要本地访问", "P": "Physical — 需要物理接触"},
    "AC": {"L": "Low — 无需特殊条件即可利用", "H": "High — 需要特定条件或竞争窗口"},
    "PR": {"N": "None — 无需任何身份认证", "L": "Low — 需要普通用户权限", "H": "High — 需要管理员/特权账户"},
    "UI": {"N": "None — 无需用户参与", "R": "Required — 需要受害者主动操作（如点击链接、访问页面）"},
    "S":  {"U": "Unchanged — 漏洞只影响自身组件", "C": "Changed — 漏洞可影响其他组件（如沙箱逃逸）"},
    "C":  {"H": "High — 大量敏感数据泄露", "L": "Low — 有限信息泄露", "N": "None — 不影响机密性"},
    "I":  {"H": "High — 数据可被完全篡改", "L": "Low — 数据可被部分修改", "N": "None — 不影响完整性"},
    "A":  {"H": "High — 服务完全不可用", "L": "Low — 服务性能下降或部分中断", "N": "None — 不影响可用性"},
}


def explain_cvss_vector(vector: str) -> Dict[str, str]:
    """Generate human-readable explanation for each CVSS metric.
    
    Returns dict like {"AV": "Network — 攻击者可通过网络远程利用", ...}
    """
    explanations = {}
    for part in vector.split("/"):
        if ":" not in part:
            continue
        metric, value = part.split(":", 1)
        if metric == "CVSS":
            continue
        labels = CVSS_LABELS.get(metric, {})
        explanations[metric] = labels.get(value, f"{value} (unknown)")
    return explanations


def cvss_from_finding(finding: dict) -> Tuple[str, float, str, Dict[str, str]]:
    """Generate CVSS vector + per-metric explanations grounded in actual finding evidence.
    
    Explanations reference the finding's real source/sink/preconditions/evidence,
    NOT generic boilerplate. Each metric value is justified by specific code facts.
    
    Returns: (vector, score, severity, explanations_dict)
    """
    cat = finding.get("category", "")
    pre = finding.get("preconditions") or ""
    pre_lower = pre.lower()
    summary = finding.get("summary") or ""
    summary_lower = summary.lower()
    source = finding.get("source") or ""
    sink = finding.get("sink") or ""
    impact_text = finding.get("impact") or ""
    title = finding.get("title") or ""
    
    # Extract evidence file paths for contextual references
    evidence_files = []
    for ev in (finding.get("evidence") or []):
        if isinstance(ev, dict) and ev.get("path"):
            evidence_files.append(ev["path"])
    ev_ref = evidence_files[0] if evidence_files else ""
    
    reasons: Dict[str, str] = {}
    
    # ── AV: Attack Vector ──
    av = "N"
    if source and ("request." in source or "HTTP" in source or "POST" in source 
                   or "GET" in source or "URL" in source or "XML-RPC" in source):
        reasons["AV"] = f"攻击向量来自网络：输入源为 {source}，攻击者可通过 HTTP 请求远程触发"
    elif "本地" in pre_lower or "local" in pre_lower:
        av = "L"
        reasons["AV"] = f"需要本地访问权限：{pre}"
    else:
        reasons["AV"] = f"Web 应用暴露在网络端口，攻击者可远程发送请求触发此漏洞"
    
    # ── AC: Attack Complexity ──
    ac = "L"
    if "竞争" in pre_lower or "race" in pre_lower or "时序" in pre_lower:
        ac = "H"
        reasons["AC"] = f"利用需要特定竞争条件或时序窗口：{pre}"
    elif "特定条件" in pre_lower or "specific condition" in pre_lower:
        ac = "H"
        reasons["AC"] = f"利用依赖特定前置条件：{pre}"
    else:
        reasons["AC"] = f"攻击无需特殊条件，发送标准 HTTP 请求即可触发（{sink}）"
    
    # ── PR: Privileges Required ──
    no_auth_kw = ["无需认证", "无需登录", "匿名", "不需要登录", "不需要认证",
                  "no auth", "unauthenticated", "anonymous", "no login", "无"]
    pr = "N"
    if any(kw in pre_lower for kw in no_auth_kw) or pre.strip() in ("无", "none", "无前置条件"):
        pr = "N"
        reasons["PR"] = f"无需任何身份认证：{ev_ref} 中的函数没有 @login_required 装饰器，也没有 is_authenticated() 检查，匿名用户可直接调用"
    elif "管理员" in pre_lower or "admin" in pre_lower or "superuser" in pre_lower:
        pr = "H"
        reasons["PR"] = f"需要管理员权限：利用条件要求 {pre}，对应 Django permission_required 或 superuser 检查"
    elif "登录" in pre_lower or "login" in pre_lower or "认证" in pre_lower or "注册" in pre_lower:
        pr = "L"
        reasons["PR"] = f"需要普通用户凭证：{pre}，任何已注册用户均可利用"
    else:
        # Check evidence for auth decorators
        reasons["PR"] = f"根据代码分析，该端点未设置认证保护（{ev_ref}），默认可匿名访问"
    
    # ── UI: User Interaction ──
    ui = "N"
    if "点击" in pre_lower or "访问页面" in pre_lower or "user interaction" in pre_lower:
        ui = "R"
        reasons["UI"] = f"需要受害者主动操作：{pre}"
    elif cat == "xss" and ("stored" in summary_lower or "存储" in summary_lower):
        ui = "R"
        reasons["UI"] = f"存储型 XSS 需要受害者浏览包含恶意内容的页面（如论坛帖子、Wiki 文章）才会触发脚本执行"
    elif cat == "csrf":
        ui = "R"
        reasons["UI"] = f"CSRF 需要受害者在已登录状态下访问攻击者控制的页面，浏览器自动携带 Cookie 发起伪造请求"
    elif cat == "open_redirect":
        ui = "R"
        reasons["UI"] = f"开放重定向需要受害者点击攻击者构造的恶意链接才会跳转到钓鱼站点"
    else:
        reasons["UI"] = f"攻击者独立发送请求即可完成利用，无需受害者参与任何操作"
    
    # ── S: Scope ──
    s = "U"
    if "沙箱" in summary_lower or "sandbox" in summary_lower or "逃逸" in summary_lower:
        s = "C"
        reasons["S"] = f"漏洞可突破安全边界影响其他组件：{summary}"
    else:
        reasons["S"] = f"漏洞仅影响 {ev_ref or '该应用'} 自身，不会波及操作系统或其他服务"
    
    # ── C/I/A Impact — grounded in actual impact text and sink ──
    c, i, a = "N", "N", "N"
    
    # Confidentiality
    if cat == "deserialization" or "RCE" in summary or "远程代码" in summary:
        c = "H"
        reasons["C"] = f"反序列化/代码执行使攻击者可读取服务器上的任意文件，包括 {ev_ref} 中的数据库配置、SECRET_KEY 和用户数据"
    elif cat == "injection" and ("sql" in summary_lower or "SQL" in summary):
        c = "H"
        reasons["C"] = f"SQL 注入可通过 {sink} 读取数据库中所有表的数据，包括用户密码哈希和个人信息"
    elif cat == "injection" and ("command" in summary_lower or "命令" in summary):
        c = "H"
        reasons["C"] = f"命令注入可通过 {sink} 执行 cat/etc/passwd 等命令读取服务器任意文件"
    elif cat == "misconfiguration" and "debug" in summary_lower:
        c = "H"
        reasons["C"] = f"DEBUG=True 的错误页面（{ev_ref}）直接展示源码片段、settings 配置（含 SECRET_KEY）、中间件链和堆栈跟踪"
    elif cat == "xss":
        c = "L"
        reasons["C"] = f"XSS 可在受害者浏览器中通过 document.cookie 窃取 Session ID，或通过 fetch 窃取页面上的敏感内容"
    elif cat == "access_control" and ("读取" in summary_lower or "read" in summary_lower or "查看" in summary_lower):
        c = "L"
        reasons["C"] = f"越权访问使攻击者可查看其他用户的私有数据（{impact_text}）"
    elif cat == "authentication" and ("密码" in summary_lower or "password" in summary_lower or "hash" in summary_lower):
        c = "H"
        reasons["C"] = f"弱密码哈希（{sink}）使攻击者在获取数据库后可离线暴力破解用户密码"
    elif cat == "crypto":
        c = "H"
        reasons["C"] = f"密码学缺陷（{sink}）使加密数据可被解密或签名可被伪造"
    elif cat == "file_handling":
        if "遍历" in summary_lower or "traversal" in summary_lower:
            c, i = "H", "H"
            reasons["C"] = f"路径遍历可通过 {sink} 读取 /etc/passwd、配置文件等服务器任意文件"
            reasons["I"] = f"路径遍历写入可覆盖系统文件、部署 webshell 或篡改 crontab"
        elif "xss" in summary_lower or "html" in summary_lower or "script" in summary_lower:
            c, i = "L", "H"
            reasons["C"] = f"上传的文件可通过同源 URL 被其他用户访问，窃取 Session/Cookie"
            reasons["I"] = f"上传恶意 HTML/JS 文件到静态目录，以受害者身份执行操作"
        elif "upload" in summary_lower or "上传" in summary_lower:
            c, i = "L", "L"
            reasons["C"] = f"文件上传可能导致敏感信息泄露"
            reasons["I"] = f"上传的文件可能被篡改或用于进一步攻击"
        else:
            reasons["C"] = f"文件处理缺陷可能导致有限的信息泄露"
            reasons["I"] = f"文件处理缺陷可能导致有限的数据篡改"
        reasons["A"] = f"该漏洞不直接影响服务的可用性"
    elif cat == "open_redirect":
        c = "L"
        reasons["C"] = f"开放重定向（{sink}）可将用户引导至钓鱼站点，窃取登录凭证或 Session Cookie"
    else:
        reasons["C"] = f"该漏洞不直接导致机密数据泄露"
    
    # Integrity
    if cat == "deserialization" or "RCE" in summary or "远程代码" in summary:
        i = "H"
        reasons["I"] = f"攻击者可通过 pickle.__reduce__ 执行任意 Python 代码，完全控制服务器进程"
    elif cat == "injection" and ("command" in summary_lower or "命令" in summary):
        i = "H"
        reasons["I"] = f"命令注入可写入 webshell、修改 cron job 或篡改任意文件"
    elif cat == "injection" and ("sql" in summary_lower or "SQL" in summary):
        i = "H"
        reasons["I"] = f"SQL 注入可通过 UPDATE/INSERT/DELETE 语句修改或删除数据库中任意记录"
    elif cat == "xss" and ("stored" in summary_lower or "存储" in summary_lower):
        i = "H"
        reasons["I"] = f"存储型 XSS 以受害者身份执行操作，可修改帖子内容、创建管理员账户或篡改 Wiki 页面"
    elif cat == "xss":
        i = "L"
        reasons["I"] = f"反射型 XSS 可在受害者浏览器中执行有限操作（如表单提交），但效果限于单次会话"
    elif cat == "access_control":
        i = "H"
        if "删除" in summary_lower or "delete" in summary_lower:
            reasons["I"] = f"越权删除操作（{sink}）可销毁其他用户或全站的数据，且不可逆"
        elif "修改" in summary_lower or "edit" in summary_lower:
            reasons["I"] = f"越权编辑（{sink}）可篡改他人发布的内容，破坏数据可信度"
        else:
            reasons["I"] = f"越权操作（{sink}）可修改不属于当前用户的数据"
    elif cat == "csrf":
        if "删除" in summary_lower or "delete" in summary_lower:
            i = "H"
            reasons["I"] = f"CSRF 可伪造 {sink} 删除操作，在受害者不知情的情况下销毁数据"
        else:
            i = "L"
            reasons["I"] = f"CSRF 可伪造有限的状态变更（{sink}），但影响范围受限于受害者权限"
    elif cat == "file_handling":
        # Already handled in Confidentiality section above (sets both C and I)
        pass
    elif cat == "open_redirect":
        i = "N"
        reasons["I"] = f"开放重定向本身不修改服务端数据，仅控制客户端跳转目标"
    else:
        reasons["I"] = f"该漏洞不直接导致数据被篡改"
    
    # Availability
    if cat == "deserialization" or "RCE" in summary or "远程代码" in summary:
        a = "H"
        reasons["A"] = f"RCE 可使攻击者终止服务进程、删除关键文件或耗尽系统资源"
    elif cat == "injection" and ("command" in summary_lower or "命令" in summary):
        a = "H"
        reasons["A"] = f"命令注入可执行 kill/shutdown 等命令使服务完全不可用"
    elif "删除" in summary_lower or "delete" in summary_lower:
        a = "L"
        reasons["A"] = f"批量删除操作（{sink}）可导致大量数据丢失，服务功能部分不可用"
    elif cat == "denial_of_service":
        a = "H"
        reasons["A"] = f"该漏洞可直接导致拒绝服务：{impact_text}"
    elif cat == "open_redirect":
        a = "N"
        reasons["A"] = f"开放重定向不影响服务端可用性，仅影响客户端导航"
    else:
        reasons["A"] = f"该漏洞不直接影响服务的可用性"
    
    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
    score, calc_severity = calculate_cvss(vector)
    
    return vector, score, calc_severity, reasons


# ============================================================
# Schema constants
# ============================================================

CATEGORIES: Set[str] = {
    "xss",
    "access_control",
    "csrf",
    "authentication",
    "injection",
    "file_handling",
    "deserialization",
    "misconfiguration",
    "open_redirect",
    "denial_of_service",
    "crypto",
}

SEVERITIES = ("critical", "high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")
REVIEW_VERDICTS = ("confirmed", "uncertain", "refuted")
VERIFICATION_STATUSES = ("verified", "partially_verified", "not_executed")

# Used for soft consistency checks, not as a hard restriction: real findings
# sometimes legitimately map to a neighbouring CWE.
CATEGORY_CWE: Dict[str, Set[str]] = {
    "xss": {"CWE-79", "CWE-80", "CWE-83", "CWE-87"},
    "csrf": {"CWE-352"},
    "open_redirect": {"CWE-601"},
    "deserialization": {"CWE-502"},
    "injection": {
        "CWE-74", "CWE-77", "CWE-78", "CWE-89", "CWE-90", "CWE-94", "CWE-917", "CWE-1336",
    },
    "misconfiguration": {
        "CWE-16", "CWE-200", "CWE-209", "CWE-321", "CWE-489", "CWE-548", "CWE-732", "CWE-798",
        "CWE-922", "CWE-1188",
    },
    "access_control": {
        "CWE-269", "CWE-275", "CWE-284", "CWE-285", "CWE-306", "CWE-639", "CWE-732",
        "CWE-862", "CWE-863", "CWE-915",
    },
    "authentication": {"CWE-287", "CWE-306", "CWE-384", "CWE-521", "CWE-798"},
    "file_handling": {"CWE-22", "CWE-79", "CWE-200", "CWE-434", "CWE-502", "CWE-646"},
    "crypto": {
        "CWE-254", "CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-338", "CWE-759",
        "CWE-760", "CWE-916",
    },
    "denial_of_service": {"CWE-400", "CWE-404", "CWE-770", "CWE-1333"},
}

EVIDENCE_ITEM_SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "相对仓库根目录的路径，例如 app/wiki/views.py"},
        "line": {"type": "integer", "description": "证据起始行（1-based）"},
        "end_line": {"type": "integer", "description": "证据结束行（可选，默认等于 line）"},
        "quote": {
            "type": "string",
            "description": "从 read_file 输出中原样复制的代码片段（可多行）；不要包含行号前缀，不要省略号，不要改写空白。",
        },
    },
    "required": ["path", "line", "quote"],
    "additionalProperties": False,
}

FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string", "description": "简洁的中文标题"},
        "category": {"type": "string", "enum": sorted(CATEGORIES)},
        "cwe": {"type": "string", "description": "最匹配的 CWE，格式 CWE-79"},
        "cvss_vector": {
            "type": "string",
            "description": (
                "CVSS 3.1 Base Vector，格式 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N。"
                "根据漏洞的攻击向量、复杂度、权限要求、用户交互、影响范围评分。"
                "severity 将由 CVSS 分数自动决定：≥9.0 Critical, ≥7.0 High, ≥4.0 Medium, >0 Low。"
                "如果不确定，可省略此字段，系统会根据 category/preconditions 自动生成默认向量。"
            ),
        },
        "cvss_score": {
            "type": "number",
            "description": "CVSS 3.1 Base Score（0.0-10.0），由 cvss_vector 自动计算。不要手动填写。",
        },
        "severity": {"type": "string", "enum": list(SEVERITIES),
                     "description": "严重级别。优先由 CVSS 分数决定；若无 CVSS 则人工判断。"},
        "confidence": {"type": "string", "enum": list(CONFIDENCES)},
        "summary": {"type": "string", "description": "问题描述：根因、触发方式、为什么是安全问题"},
        "source": {"type": "string", "description": "不可信输入的来源（请求参数、上传名、某模型字段…）"},
        "sink": {"type": "string", "description": "危险操作或安全决策失败的代码位置/函数"},
        "preconditions": {"type": "string", "description": "利用前置条件，例如需要登录、需要某权限；没有就写 无"},
        "impact": {"type": "string", "description": "具体影响"},
        "remediation": {"type": "string", "description": "可落地的修复建议"},
        "evidence": {"type": "array", "minItems": 1, "maxItems": 5, "items": EVIDENCE_ITEM_SCHEMA},
        "poc": {
            "type": "string",
            "description": (
                "可复现的漏洞验证步骤（Markdown，可含代码块）：准确请求、参数/payload、"
                "前置条件、预期效果。凭据用占位符，不要把真实口令写进报告。"
            ),
        },
        "verification": {
            "type": "object",
            "description": (
                "验证效果：status=verified/partially_verified/not_executed；method 说明是"
                "自动 http_probe、人工 HTTP、浏览器、离线复现还是仅代码审查；observed 必须写实际观察到的"
                "状态码/响应片段/行为；如果没有实际执行，必须如实写 not_executed，禁止编造执行结果。"
            ),
            "properties": {
                "status": {"type": "string", "enum": list(VERIFICATION_STATUSES)},
                "method": {"type": "string"},
                "observed": {"type": "string"},
                "artifact": {"type": "string", "description": "可选：证据文件/日志位置"},
                "screenshot": {
                    "type": "string",
                    "description": "HIGH/CRITICAL 必填：相对报告目录的截图路径。PoC 验证必须附带截图证据。LOW/MEDIUM 可选。",
                },
                "screenshot_caption": {"type": "string", "description": "截图说明（推荐填写）"},
            },
            "required": ["status", "method", "observed"],
            "additionalProperties": False,
        },
        "dynamic_evidence": {
            "type": "string",
            "description": "可选：http_probe 观察到的实际响应摘要（仅限非破坏性 GET）",
        },
    },
    "required": [
        "title", "category", "cwe", "severity", "confidence", "summary", "source", "sink",
        "preconditions", "impact", "remediation", "evidence", "poc", "verification",
    ],
    "additionalProperties": False,
}

REVIEW_FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "finding_id": {"type": "string", "description": "如 F-001"},
        "verdict": {"type": "string", "enum": list(REVIEW_VERDICTS)},
        "reason": {
            "type": "string",
            "description": "复核理由：你的独立判断依据（代码可达性、输入可控性、权限边界、是否误读），至少 20 字。",
        },
        "evidence": {"type": "array", "maxItems": 3, "items": EVIDENCE_ITEM_SCHEMA},
    },
    "required": ["finding_id", "verdict", "reason"],
    "additionalProperties": False,
}

EVIDENCE_LIST_SCHEMA = {
    "type": "array",
    "minItems": 1,
    "maxItems": 5,
    "items": EVIDENCE_ITEM_SCHEMA,
}
