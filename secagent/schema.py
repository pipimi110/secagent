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


def validate_cvss_vector(vector: str) -> Tuple[bool, str]:
    """Validate CVSS 3.1 vector format. Returns (is_valid, error_message)."""
    if not vector.startswith("CVSS:3.1/"):
        return False, "Vector must start with CVSS:3.1/"
    
    required_metrics = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    valid_values = {
        "AV": {"N", "A", "L", "P"},
        "AC": {"L", "H"},
        "PR": {"N", "L", "H"},
        "UI": {"N", "R"},
        "S": {"U", "C"},
        "C": {"H", "L", "N"},
        "I": {"H", "L", "N"},
        "A": {"H", "L", "N"},
    }
    
    parts = vector.split("/")
    found_metrics = set()
    for part in parts[1:]:  # skip "CVSS:3.1"
        if ":" not in part:
            return False, f"Invalid segment: {part}"
        metric, value = part.split(":", 1)
        if metric not in required_metrics:
            return False, f"Unknown metric: {metric}"
        if value not in valid_values.get(metric, set()):
            return False, f"Invalid value for {metric}: {value} (expected one of {valid_values[metric]})"
        found_metrics.add(metric)
    
    missing = required_metrics - found_metrics
    if missing:
        return False, f"Missing metrics: {missing}"
    
    return True, ""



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
                "必填。CVSS 3.1 Base Vector，格式 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N。"
                "你必须根据漏洞实际情况评估每个指标。severity 由分数自动决定，不要手动填。"
            ),
        },
        "cvss_explanations": {
            "type": "object",
            "description": "必填。为 CVSS 每个指标(AV/AC/PR/UI/S/C/I/A)写一句中文说明，引用实际代码事实。",
        },
        "cvss_score": {
            "type": "number",
            "description": "CVSS 3.1 Base Score（0.0-10.0），由系统从 cvss_vector 自动计算。不要手动填写。",
        },
        "severity": {"type": "string", "enum": list(SEVERITIES),
                     "description": "严重级别。由 CVSS 分数自动决定，不要手动填写。"},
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
