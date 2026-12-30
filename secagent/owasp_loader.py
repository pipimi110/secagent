"""OWASP module loader and checklist initializer.

Loads YAML module definitions, selects applicable modules based on project profile,
and generates a structured OWASP checklist for the biz pipeline.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

# Try to import yaml, fallback to simple parser
try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


MODULES_DIR = Path(__file__).parent / "owasp_modules"

# Default modules (always loaded unless explicitly excluded)
DEFAULT_MODULES = ["authentication", "access_control"]


def _parse_yaml_simple(text: str) -> dict:
    """Minimal YAML parser for our module format (no external dependency)."""
    # This is a simplified parser that handles our specific YAML structure.
    # For production, install pyyaml.
    result = {}
    current_key = None
    current_list = None
    current_dict = None
    
    for line in text.split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        
        indent = len(line) - len(line.lstrip())
        
        if indent == 0 and ":" in stripped:
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if val.startswith("[") and val.endswith("]"):
                result[key] = [v.strip().strip('"').strip("'") for v in val[1:-1].split(",")]
            elif val:
                result[key] = val
            else:
                result[key] = []
                current_key = key
                current_list = result[key]
                current_dict = None
        elif indent > 0 and current_key:
            if stripped.startswith("- "):
                item = stripped[2:].strip()
                if ":" in item and not item.startswith('"'):
                    # Start of a dict in list
                    k, _, v = item.partition(":")
                    current_dict = {k.strip(): v.strip().strip('"').strip("'")}
                    current_list.append(current_dict)
                else:
                    current_list.append(item.strip('"').strip("'"))
                    current_dict = None
            elif ":" in stripped and current_dict is not None:
                k, _, v = stripped.partition(":")
                v = v.strip().strip('"').strip("'")
                if v.startswith("[") and v.endswith("]"):
                    current_dict[k.strip()] = [x.strip().strip('"').strip("'") for x in v[1:-1].split(",")]
                else:
                    current_dict[k.strip()] = v
    
    return result


def load_module(module_id: str) -> Optional[Dict[str, Any]]:
    """Load a single OWASP module from YAML file."""
    path = MODULES_DIR / f"{module_id}.yaml"
    if not path.exists():
        return None
    
    text = path.read_text(encoding="utf-8")
    if HAS_YAML:
        return yaml.safe_load(text)
    else:
        return _parse_yaml_simple(text)


def load_all_modules(module_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Load multiple OWASP modules."""
    if module_ids is None:
        module_ids = DEFAULT_MODULES
    
    modules = []
    for mid in module_ids:
        m = load_module(mid)
        if m:
            modules.append(m)
    return modules


def select_modules(project_profile: str, available_modules: Optional[List[str]] = None) -> List[str]:
    """Select applicable modules based on project profile text.
    
    Uses simple keyword matching against each module's applicable_when conditions.
    Always includes DEFAULT_MODULES.
    """
    if available_modules is None:
        available_modules = [p.stem for p in MODULES_DIR.glob("*.yaml")]
    
    selected = list(DEFAULT_MODULES)  # Always include defaults
    profile_lower = project_profile.lower()
    
    for mid in available_modules:
        if mid in selected:
            continue
        module = load_module(mid)
        if not module:
            continue
        
        conditions = module.get("applicable_when", [])
        # If any condition keyword appears in profile, include the module
        for cond in conditions:
            keywords = [w.lower() for w in cond.split() if len(w) > 3]
            if any(kw in profile_lower for kw in keywords):
                selected.append(mid)
                break
    
    return selected


def build_checklist(
    module_ids: List[str],
    main_findings: Optional[List[dict]] = None,
) -> Dict[str, Any]:
    """Build an OWASP checklist from selected modules.
    
    Returns a structured checklist with all checks, their status,
    and any pre-covered items from main pipeline findings.
    """
    modules = load_all_modules(module_ids)
    checklist = {
        "modules": [],
        "checks": [],
        "summary": {
            "total": 0,
            "pending": 0,
            "covered_by_main": 0,
            "violated": 0,
            "satisfied": 0,
        },
    }
    
    # Map main findings to check IDs (heuristic matching)
    main_covered = set()
    if main_findings:
        MAIN_TO_CHECK = {
            "csrf": ["AC-003"],
            "access_control": ["AC-001", "AC-002", "AC-006"],
            "authentication": ["AUTH-001", "AUTH-005", "AUTH-006"],
            "crypto": ["AUTH-001", "AUTH-003"],
            "file_handling": ["AC-004", "AC-005"],
            "xss": [],  # Not in auth/access modules
            "injection": [],  # Not in auth/access modules
        }
        for f in main_findings:
            cat = f.get("category", "")
            for check_id in MAIN_TO_CHECK.get(cat, []):
                main_covered.add(check_id)
    
    for module in modules:
        mod_info = {
            "id": module.get("id", ""),
            "name": module.get("name", ""),
            "owasp_refs": module.get("owasp_refs", []),
        }
        checklist["modules"].append(mod_info)
        
        for check in module.get("checks", []):
            check_id = check.get("id", "")
            status = "covered_by_main" if check_id in main_covered else "pending"
            
            entry = {
                "id": check_id,
                "module": module.get("id", ""),
                "title": check.get("title", ""),
                "owasp": check.get("owasp", ""),
                "description": check.get("description", ""),
                "severity_if_violated": check.get("severity_if_violated", "MEDIUM"),
                "verification_hints": check.get("verification_hints", []),
                "status": status,
                "finding_id": None,  # Will be filled when verified
                "evidence": None,
            }
            checklist["checks"].append(entry)
            checklist["summary"]["total"] += 1
            if status == "pending":
                checklist["summary"]["pending"] += 1
            else:
                checklist["summary"]["covered_by_main"] += 1
    
    return checklist


def format_checklist_for_prompt(checklist: Dict[str, Any]) -> str:
    """Format checklist as concise prompt text for LLM."""
    lines = [
        f"## OWASP 安全检查清单 ({checklist['summary']['total']} 项，"
        f"待验证 {checklist['summary']['pending']} 项，"
        f"主线已覆盖 {checklist['summary']['covered_by_main']} 项)\n"
    ]
    
    current_module = ""
    for check in checklist["checks"]:
        if check["status"] == "covered_by_main":
            continue  # Skip already covered
        
        if check["module"] != current_module:
            current_module = check["module"]
            mod_name = next(
                (m["name"] for m in checklist["modules"] if m["id"] == current_module),
                current_module
            )
            lines.append(f"\n### {mod_name} ({current_module})")
        
        hints = "; ".join(check.get("verification_hints", [])[:2])
        lines.append(
            f"- **{check['id']}** [{check['owasp']}] {check['title']} "
            f"(违规严重度: {check['severity_if_violated']})\n"
            f"  说明: {check['description'][:100]}\n"
            f"  验证提示: {hints}"
        )
    
    return "\n".join(lines)
