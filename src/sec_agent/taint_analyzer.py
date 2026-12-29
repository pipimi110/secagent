"""
Lightweight intra-procedural taint analyzer for Python 2 / Django 1.x.

Design:
- Uses a Python 2→3 syntax shim to parse with stdlib `ast` (no external deps)
- Tracks taint within each function (intra-procedural)
- Django 1.x-aware source/sink/propagation rules
- Outputs structured findings compatible with SecAgent's FindingsStore

Limitations (by design):
- Intra-procedural only (no cross-function tracking)
- No inter-file analysis
- Simplified propagation (assignment, concatenation, formatting)
- Cannot track taint through class attributes or globals
"""

import ast
import json
import os
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional


# ============================================================
# Python 2 → 3 Syntax Shim
# ============================================================

def shim_py2_to_py3(code: str) -> str:
    """Transform Python 2 syntax to Python 3-parseable form.
    
    Preserves line numbers (1:1 mapping) so findings reference original source.
    """
    lines = code.split('\n')
    result = []
    for line in lines:
        s = line
        
        # print statement → print()  (but not already print(...))
        m = re.match(r'^(\s*)print\s+(.+)$', s)
        if m and not re.match(r'^\s*print\s*\(', s):
            s = f'{m.group(1)}print({m.group(2)})'
        
        # except Type, var → except Type as var
        s = re.sub(r'(except\s+\w+)\s*,\s*(\w+)', r'\1 as \2', s)
        
        # raise Type, msg → raise Type(msg)
        s = re.sub(r'(raise\s+\w+)\s*,\s*(.+)$', r'\1(\2)', s)
        
        # .has_key(x) → .get(x)  (semantically different but parseable)
        s = s.replace('.has_key(', '.get(')
        
        # exec 'str' → exec('str')
        m2 = re.match(r'^(\s*)exec\s+([^(].+)$', s)
        if m2:
            s = f'{m2.group(1)}exec({m2.group(2)})'
        
        # backtick repr: `expr` → repr(expr)
        s = re.sub(r'`([^`]+)`', r'repr(\1)', s)
        
        # long literals: 123L → 123
        s = re.sub(r'(\d+)[lL]\b', r'\1', s)
        
        # unicode prefix u'...' is valid in Python 3, no change needed
        # raw unicode ur'...' → r'...' (lose unicode flag, but parseable)
        s = re.sub(r"\bur(['\"])", r"r\1", s)
        
        result.append(s)
    return '\n'.join(result)


def parse_py2_file(filepath: str) -> Optional[ast.Module]:
    """Parse a Python 2 file, returning AST or None on failure."""
    try:
        code = Path(filepath).read_text(encoding='utf-8', errors='replace')
        shimmed = shim_py2_to_py3(code)
        return ast.parse(shimmed, filename=filepath)
    except SyntaxError:
        return None


# ============================================================
# Taint Tracking Engine
# ============================================================

@dataclass
class TaintFinding:
    """A confirmed taint flow from source to sink."""
    source_type: str          # e.g., "request.GET", "request.POST"
    source_line: int
    sink_type: str            # e.g., "cursor.execute", "|safe", "os.system"
    sink_line: int
    variable: str             # tainted variable name
    propagation_path: list    # intermediate steps
    severity: str             # HIGH / MEDIUM / LOW
    category: str             # INJECTION / XSS / COMMAND_INJECTION / etc.
    description: str
    confidence: str           # HIGH / MEDIUM / LOW


# ============================================================
# AST Structure Matchers (not string matching!)
# ============================================================
# Each matcher is a function that takes an AST node and returns
# match info if the node matches the pattern, or None otherwise.
# This uses AST structure, NOT string conversion + regex.

def _match_attr_chain(node, *attrs):
    """Match an attribute chain like request.POST.get
    
    For attrs=('request', 'POST', 'get'), matches:
      Call(func=Attribute(value=Attribute(value=Name('request'), attr='POST'), attr='get'))
    
    Works for both Call nodes (matches .func) and Attribute nodes directly.
    """
    target = node
    if isinstance(target, ast.Call):
        target = target.func
    
    # Walk the chain from outermost to innermost
    for attr in reversed(attrs[1:]):
        if not isinstance(target, ast.Attribute) or target.attr != attr:
            return None
        target = target.value
    
    # Innermost should be a Name
    if isinstance(target, ast.Name) and target.id == attrs[0]:
        return True
    return None


def _match_subscript(node, obj_name, key_name):
    """Match request.POST['key'] or request.GET['key']"""
    if not isinstance(node, ast.Subscript):
        return None
    if not isinstance(node.value, ast.Attribute):
        return None
    if node.value.attr != key_name:
        return None
    if not isinstance(node.value.value, ast.Name):
        return None
    if node.value.value.id != obj_name:
        return None
    return True


def _match_simple_call(node, func_name):
    """Match a simple function call like eval(x), exec(x), pickle.loads(x)"""
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    if isinstance(func, ast.Name) and func.id == func_name:
        return True
    if '.' in func_name:
        parts = func_name.split('.')
        return _match_attr_chain(node, *parts)
    return None


# --- Source matchers (AST-based, not string-based) ---
# Each entry: (matcher_function, source_info)
# The matcher receives an AST node and returns True/None

SOURCE_MATCHERS = [
    # request.POST.get(...) / request.GET.get(...) / request.REQUEST.get(...)
    (lambda n: _match_attr_chain(n, 'request', 'POST', 'get'),
     {'type': 'HTTP_PARAM', 'severity': 'HIGH', 'detail': 'request.POST.get()'}),
    (lambda n: _match_attr_chain(n, 'request', 'GET', 'get'),
     {'type': 'HTTP_PARAM', 'severity': 'HIGH', 'detail': 'request.GET.get()'}),
    (lambda n: _match_attr_chain(n, 'request', 'REQUEST', 'get'),
     {'type': 'HTTP_PARAM', 'severity': 'HIGH', 'detail': 'request.REQUEST.get()'}),
    
    # request.POST[...] / request.GET[...] / request.REQUEST[...]
    (lambda n: _match_subscript(n, 'request', 'POST'),
     {'type': 'HTTP_PARAM', 'severity': 'HIGH', 'detail': 'request.POST[...]'}),
    (lambda n: _match_subscript(n, 'request', 'GET'),
     {'type': 'HTTP_PARAM', 'severity': 'HIGH', 'detail': 'request.GET[...]'}),
    (lambda n: _match_subscript(n, 'request', 'REQUEST'),
     {'type': 'HTTP_PARAM', 'severity': 'HIGH', 'detail': 'request.REQUEST[...]'}),
    
    # request.META.get(...)
    (lambda n: _match_attr_chain(n, 'request', 'META', 'get'),
     {'type': 'HTTP_HEADER', 'severity': 'MEDIUM', 'detail': 'request.META.get()'}),
    
    # request.COOKIES.get(...)
    (lambda n: _match_attr_chain(n, 'request', 'COOKIES', 'get'),
     {'type': 'HTTP_COOKIE', 'severity': 'MEDIUM', 'detail': 'request.COOKIES.get()'}),
    
    # request.FILES (attribute access, not a call)
    (lambda n: isinstance(n, ast.Attribute) and n.attr == 'FILES'
               and isinstance(n.value, ast.Name) and n.value.id == 'request',
     {'type': 'HTTP_UPLOAD', 'severity': 'HIGH', 'detail': 'request.FILES'}),
    
    # request.body / request.raw_post_data
    (lambda n: isinstance(n, ast.Attribute) and n.attr in ('body', 'raw_post_data')
               and isinstance(n.value, ast.Name) and n.value.id == 'request',
     {'type': 'HTTP_BODY', 'severity': 'HIGH', 'detail': 'request.body/raw_post_data'}),
]

# --- Sink matchers (AST-based) ---

SINK_MATCHERS = [
    # SQL
    (lambda n: _match_attr_chain(n, 'cursor', 'execute'),
     {'category': 'INJECTION', 'severity': 'HIGH', 'desc': 'Raw SQL execution'}),
    
    # Command Injection
    (lambda n: _match_attr_chain(n, 'os', 'system'),
     {'category': 'COMMAND_INJECTION', 'severity': 'HIGH', 'desc': 'Shell command via os.system'}),
    (lambda n: _match_attr_chain(n, 'os', 'popen'),
     {'category': 'COMMAND_INJECTION', 'severity': 'HIGH', 'desc': 'Shell command via os.popen'}),
    (lambda n: _match_attr_chain(n, 'subprocess', 'call'),
     {'category': 'COMMAND_INJECTION', 'severity': 'HIGH', 'desc': 'subprocess.call'}),
    (lambda n: _match_attr_chain(n, 'subprocess', 'Popen'),
     {'category': 'COMMAND_INJECTION', 'severity': 'HIGH', 'desc': 'subprocess.Popen'}),
    (lambda n: _match_attr_chain(n, 'subprocess', 'check_output'),
     {'category': 'COMMAND_INJECTION', 'severity': 'HIGH', 'desc': 'subprocess.check_output'}),
    
    # Deserialization
    (lambda n: _match_attr_chain(n, 'pickle', 'loads') or _match_attr_chain(n, 'pickle', 'load'),
     {'category': 'DESERIALIZATION', 'severity': 'HIGH', 'desc': 'Pickle deserialization'}),
    (lambda n: _match_attr_chain(n, 'yaml', 'load'),
     {'category': 'DESERIALIZATION', 'severity': 'HIGH', 'desc': 'YAML load (unsafe)'}),
    (lambda n: _match_attr_chain(n, 'marshal', 'loads'),
     {'category': 'DESERIALIZATION', 'severity': 'HIGH', 'desc': 'Marshal deserialization'}),
    
    # Code Execution (exact name match to avoid execute/execfile false positives)
    (lambda n: isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'eval',
     {'category': 'CODE_EXECUTION', 'severity': 'HIGH', 'desc': 'eval()'}),
    (lambda n: isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'exec',
     {'category': 'CODE_EXECUTION', 'severity': 'HIGH', 'desc': 'exec()'}),
    
    # XSS
    (lambda n: isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'mark_safe',
     {'category': 'XSS', 'severity': 'HIGH', 'desc': 'mark_safe()'}),
    
    # Redirect
    (lambda n: isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
               and n.func.id == 'HttpResponseRedirect',
     {'category': 'OPEN_REDIRECT', 'severity': 'MEDIUM', 'desc': 'HttpResponseRedirect'}),
    
    # HTTP Response (reflected XSS)
    (lambda n: isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
               and n.func.id in ('HttpResponse', 'HttpResponseForbidden'),
     {'category': 'XSS', 'severity': 'MEDIUM', 'desc': 'HttpResponse/HttpResponseForbidden'}),
]

# --- Propagation operators ---
# These preserve taint when applied to tainted variables
TAINT_PRESERVING_OPS = {
    ast.Add, ast.Mod, ast.Mult,  # string concat, %, *
}


class TaintTracker(ast.NodeVisitor):
    """Intra-procedural taint tracker for a single function."""
    
    def __init__(self, func_name: str, filepath: str):
        self.func_name = func_name
        self.filepath = filepath
        self.tainted: dict[str, dict] = {}  # var_name → {source_type, source_line, path}
        self.findings: list[TaintFinding] = []
    
    def _is_source(self, node: ast.expr) -> Optional[dict]:
        """Check if an AST node is a taint source using STRUCTURAL matching.
        
        Uses AST node types (Name, Attribute, Call, Subscript) to match patterns.
        NOT string conversion + regex. This avoids false positives from variable
        names that happen to contain 'request' or 'GET'.
        
        Example: request.POST.get("body") matches because:
          - node is ast.Call
          - node.func is ast.Attribute(attr='get')
          - node.func.value is ast.Attribute(attr='POST')  
          - node.func.value.value is ast.Name(id='request')
        """
        for matcher, info in SOURCE_MATCHERS:
            try:
                if matcher(node):
                    return info
            except Exception:
                pass
        return None
    
    def _is_sink(self, node: ast.Call) -> Optional[dict]:
        """Check if a Call AST node is a taint sink using STRUCTURAL matching."""
        for matcher, info in SINK_MATCHERS:
            try:
                if matcher(node):
                    return info
            except Exception:
                pass
        return None
    
    def _node_to_str(self, node: ast.expr) -> str:
        """Best-effort AST node to string (Python 3.8 compat)."""
        if hasattr(ast, 'unparse'):
            return ast.unparse(node)
        # Fallback for older Python
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return f'{self._node_to_str(node.value)}.{node.attr}'
        if isinstance(node, ast.Subscript):
            return f'{self._node_to_str(node.value)}[...]'
        if isinstance(node, ast.Call):
            return f'{self._node_to_str(node.func)}(...)'
        return '?'
    
    def _call_to_str(self, node: ast.Call) -> str:
        """Convert a Call node to a recognizable string."""
        return self._node_to_str(node.func)
    
    def _get_tainted_args(self, node: ast.Call) -> list[str]:
        """Return names of tainted arguments in a call."""
        tainted_args = []
        for arg in node.args:
            if isinstance(arg, ast.Name) and arg.id in self.tainted:
                tainted_args.append(arg.id)
            elif isinstance(arg, ast.BinOp):
                # Check if either operand is tainted
                for operand in [arg.left, arg.right]:
                    if isinstance(operand, ast.Name) and operand.id in self.tainted:
                        tainted_args.append(operand.id)
        # Also check keyword arguments
        for kw in node.keywords:
            if isinstance(kw.value, ast.Name) and kw.value.id in self.tainted:
                tainted_args.append(kw.value.id)
        return tainted_args
    
    def _check_string_formatting(self, node: ast.expr) -> list[str]:
        """Check if a BinOp with % involves tainted variables."""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            tainted = []
            # Right side of % is the format args
            right = node.right
            if isinstance(right, ast.Name) and right.id in self.tainted:
                tainted.append(right.id)
            elif isinstance(right, ast.Tuple):
                for elt in right.elts:
                    if isinstance(elt, ast.Name) and elt.id in self.tainted:
                        tainted.append(elt.id)
            return tainted
        return []
    
    def visit_Assign(self, node: ast.Assign):
        """Track taint propagation through assignments."""
        # Check if RHS is a source
        source_info = self._is_source(node.value)
        if source_info:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted[target.id] = {
                        'source_type': source_info['type'],
                        'source_line': node.lineno,
                        'path': [f'L{node.lineno}: {target.id} = <{source_info["type"]}>']
                    }
        
        # Check if RHS propagates taint
        elif isinstance(node.value, ast.Name) and node.value.id in self.tainted:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    prev = self.tainted[node.value.id]
                    self.tainted[target.id] = {
                        'source_type': prev['source_type'],
                        'source_line': prev['source_line'],
                        'path': prev['path'] + [f'L{node.lineno}: {target.id} = {node.value.id}']
                    }
        
        # Check string formatting: x = "...%s..." % tainted_var
        elif isinstance(node.value, ast.BinOp):
            fmt_tainted = self._check_string_formatting(node.value)
            if fmt_tainted:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        var = fmt_tainted[0]
                        prev = self.tainted[var]
                        self.tainted[target.id] = {
                            'source_type': prev['source_type'],
                            'source_line': prev['source_line'],
                            'path': prev['path'] + [f'L{node.lineno}: {target.id} = "...%s..." % {var}']
                        }
        
        # Check concatenation: x = "prefix" + tainted_var
        elif isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Add):
            for operand in [node.value.left, node.value.right]:
                if isinstance(operand, ast.Name) and operand.id in self.tainted:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            prev = self.tainted[operand.id]
                            self.tainted[target.id] = {
                                'source_type': prev['source_type'],
                                'source_line': prev['source_line'],
                                'path': prev['path'] + [f'L{node.lineno}: {target.id} = ... + {operand.id}']
                            }
        
        self.generic_visit(node)
    
    def _collect_all_tainted_in_expr(self, node: ast.expr) -> list[str]:
        """Recursively find all tainted variable references in an expression."""
        tainted = []
        if isinstance(node, ast.Name) and node.id in self.tainted:
            tainted.append(node.id)
        elif isinstance(node, ast.BinOp):
            tainted.extend(self._collect_all_tainted_in_expr(node.left))
            tainted.extend(self._collect_all_tainted_in_expr(node.right))
        elif isinstance(node, ast.Call):
            for arg in node.args:
                tainted.extend(self._collect_all_tainted_in_expr(arg))
            for kw in node.keywords:
                tainted.extend(self._collect_all_tainted_in_expr(kw.value))
        elif isinstance(node, ast.Tuple):
            for elt in node.elts:
                tainted.extend(self._collect_all_tainted_in_expr(elt))
        elif isinstance(node, ast.List):
            for elt in node.elts:
                tainted.extend(self._collect_all_tainted_in_expr(elt))
        return tainted
    
    def visit_Call(self, node: ast.Call):
        """Check if a call is a sink receiving tainted data."""
        sink_info = self._is_sink(node)
        if sink_info:
            tainted_args = self._get_tainted_args(node)
            
            # Deep search: check ALL arguments recursively for tainted data
            for arg in node.args:
                deep_tainted = self._collect_all_tainted_in_expr(arg)
                tainted_args.extend(deep_tainted)
            
            # Deduplicate
            tainted_args = list(dict.fromkeys(tainted_args))
            
            if tainted_args:
                var = tainted_args[0]
                taint_info = self.tainted[var]
                sink_code = self._call_to_str(node)
                
                finding = TaintFinding(
                    source_type=taint_info['source_type'],
                    source_line=taint_info['source_line'],
                    sink_type=sink_code,
                    sink_line=node.lineno,
                    variable=var,
                    propagation_path=taint_info['path'] + [f'L{node.lineno}: {sink_code}({var})'],
                    severity=sink_info['severity'],
                    category=sink_info['category'],
                    description=f"Tainted {taint_info['source_type']} flows into {sink_info['desc']} via '{var}'",
                    confidence='HIGH' if len(taint_info['path']) <= 3 else 'MEDIUM'
                )
                self.findings.append(finding)
        
        self.generic_visit(node)
    
    def visit_Return(self, node: ast.Return):
        """Check if a return value contains tainted data (for view functions)."""
        if node.value:
            tainted_vars = []
            if isinstance(node.value, ast.Name) and node.value.id in self.tainted:
                tainted_vars.append(node.value.id)
            elif isinstance(node.value, ast.Call):
                tainted_vars.extend(self._get_tainted_args(node.value))
            
            if tainted_vars:
                var = tainted_vars[0]
                taint_info = self.tainted[var]
                finding = TaintFinding(
                    source_type=taint_info['source_type'],
                    source_line=taint_info['source_line'],
                    sink_type='return (view response)',
                    sink_line=node.lineno,
                    variable=var,
                    propagation_path=taint_info['path'] + [f'L{node.lineno}: return {var}'],
                    severity='MEDIUM',
                    category='XSS',
                    description=f"Tainted {taint_info['source_type']} returned in view response via '{var}'",
                    confidence='MEDIUM'
                )
                self.findings.append(finding)
        
        self.generic_visit(node)
    
    # --- Sanitizer bypass detection (merged into TaintTracker) ---
    
    @staticmethod
    def _subtree_has_sanitizer(node: ast.AST) -> bool:
        """Check if an AST subtree contains a sanitizer call (AST-based)."""
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                # safe_mode keyword argument
                for kw in child.keywords:
                    if kw.arg == 'safe_mode':
                        return True
                # escape() / conditional_escape()
                if isinstance(child.func, ast.Name) and child.func.id in ('escape', 'conditional_escape'):
                    return True
                if isinstance(child.func, ast.Attribute) and child.func.attr == 'escape':
                    return True
        return False
    
    @staticmethod
    def _subtree_has_unsanitized_danger(node: ast.AST) -> bool:
        """Check if subtree has a dangerous call WITHOUT sanitizer protection."""
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                # Markdown.convert() without safe_mode
                if isinstance(child.func, ast.Attribute) and child.func.attr == 'convert':
                    if not any(kw.arg == 'safe_mode' for kw in child.keywords):
                        return True
        return False
    
    @staticmethod
    def _flatten_if_elif_else(node: ast.If) -> list[tuple[str, list[ast.stmt]]]:
        """Flatten if/elif/elif/else into a list of (label, body) pairs.
        
        Python AST represents elif as nested If in orelse:
          If(test=A, body=[...], orelse=[If(test=B, body=[...], orelse=[...])])
        
        This flattens to: [('if', [...]), ('elif', [...]), ('else', [...])]
        """
        branches = []
        current = node
        depth = 0
        while True:
            label = 'if' if depth == 0 else 'elif'
            branches.append((label, current.body))
            if not current.orelse:
                break
            if len(current.orelse) == 1 and isinstance(current.orelse[0], ast.If):
                current = current.orelse[0]
                depth += 1
            else:
                branches.append(('else', current.orelse))
                break
        return branches
    
    def visit_If(self, node: ast.If):
        """Handle taint propagation through if/elif/else branches.
        
        Logic: tainted data enters the branch structure.
        - Branch HAS sanitizer → taint is BLOCKED in that path
        - Branch LACKS sanitizer → taint CONTINUES to propagate out
        
        If ANY branch lets taint through without sanitization, the variable
        remains tainted after the if/elif/else block (because at runtime,
        execution could take that branch).
        
        Also reports SANITIZER_BYPASS when some branches sanitize but others don't,
        as this indicates inconsistent security handling.
        """
        branches = self._flatten_if_elif_else(node)
        
        # Check which tainted variables enter this if/elif/else
        entering_tainted = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self.tainted:
                entering_tainted.add(child.id)
        
        if not entering_tainted:
            self.generic_visit(node)
            return
        
        # For each branch: does it sanitize? does it have unsanitized danger?
        branch_results = []  # [(label, has_sanitizer, has_unsanitized_danger)]
        for label, body in branches:
            wrapper = ast.Module(body=body, type_ignores=[])
            has_san = self._subtree_has_sanitizer(wrapper)
            has_danger = self._subtree_has_unsanitized_danger(wrapper)
            branch_results.append((label, has_san, has_danger))
        
        # A branch that lacks sanitizer AND has dangerous ops = taint escapes
        escaping_branches = [b for b in branch_results if not b[1] and b[2]]
        sanitizing_branches = [b for b in branch_results if b[1]]
        
        if escaping_branches and entering_tainted:
            var = next(iter(entering_tainted))
            taint_info = self.tainted[var]
            esc_labels = [b[0] for b in escaping_branches]
            san_labels = [b[0] for b in sanitizing_branches] if sanitizing_branches else ['(none)']
            
            self.findings.append(TaintFinding(
                source_type=taint_info['source_type'],
                source_line=taint_info['source_line'],
                sink_type=f'Taint escapes via {",".join(esc_labels)} branch (no sanitizer)',
                sink_line=node.lineno,
                variable=var,
                propagation_path=taint_info['path'] + [
                    f'L{node.lineno}: {var} enters if/elif/else → '
                    f'{san_labels} sanitize, {esc_labels} do NOT → taint continues'
                ],
                severity='HIGH',
                category='SANITIZER_BYPASS',
                description=(
                    f'Tainted "{var}" enters if/elif/else. '
                    f'{san_labels} branch(es) apply sanitizer, but '
                    f'{esc_labels} branch(es) process data WITHOUT sanitization. '
                    f'Taint escapes through the unsanitized branch.'
                ),
                confidence='HIGH'
            ))
        
        self.generic_visit(node)


# ============================================================
# Module-Level Analyzer
# ============================================================

def analyze_function(func_node: ast.FunctionDef, filepath: str) -> list[TaintFinding]:
    """Run taint analysis on a single function."""
    tracker = TaintTracker(func_node.name, filepath)
    tracker.visit(func_node)
    return tracker.findings


class DangerousSinkScanner(ast.NodeVisitor):
    """Find dangerous sinks even without confirmed taint source.
    
    Uses pure AST structural matching — no string conversion.
    These are "potential vulnerability markers" that need human/LLM review
    to determine if the data flowing in is actually attacker-controlled.
    """
    
    # Each entry: (matcher_function, category, severity, description)
    # Matchers receive an ast.Call node and return True/None
    DANGEROUS_SINK_MATCHERS = [
        # Deserialization
        (lambda n: _match_attr_chain(n, 'pickle', 'loads') or _match_attr_chain(n, 'pickle', 'load'),
         'DESERIALIZATION', 'HIGH', 'Pickle deserialization of potentially untrusted data'),
        (lambda n: _match_attr_chain(n, 'yaml', 'load'),
         'DESERIALIZATION', 'HIGH', 'YAML load (use yaml.safe_load instead)'),
        (lambda n: _match_attr_chain(n, 'marshal', 'loads'),
         'DESERIALIZATION', 'HIGH', 'Marshal deserialization'),
        
        # Code Execution — exact Name match to avoid execute/execfile
        (lambda n: isinstance(n.func, ast.Name) and n.func.id == 'eval',
         'CODE_EXECUTION', 'HIGH', 'Dynamic code evaluation via eval()'),
        (lambda n: isinstance(n.func, ast.Name) and n.func.id == 'exec',
         'CODE_EXECUTION', 'HIGH', 'Dynamic code execution via exec()'),
        (lambda n: isinstance(n.func, ast.Name) and n.func.id == '__import__',
         'CODE_EXECUTION', 'LOW', 'Dynamic import via __import__()'),
        
        # Command Injection
        (lambda n: _match_attr_chain(n, 'os', 'system'),
         'COMMAND_INJECTION', 'HIGH', 'Shell command execution via os.system'),
        (lambda n: _match_attr_chain(n, 'os', 'popen'),
         'COMMAND_INJECTION', 'HIGH', 'Shell command via os.popen'),
        (lambda n: _match_attr_chain(n, 'subprocess', 'Popen'),
         'COMMAND_INJECTION', 'MEDIUM', 'Subprocess Popen with potential shell injection'),
        (lambda n: _match_attr_chain(n, 'subprocess', 'call'),
         'COMMAND_INJECTION', 'MEDIUM', 'Subprocess call'),
        
        # SQL — AST can distinguish parameterized vs formatted!
        (lambda n: _match_attr_chain(n, 'cursor', 'execute'),
         'INJECTION', 'LOW', 'Raw SQL execution (check for string formatting)'),
        
        # Django queryset
        (lambda n: isinstance(n.func, ast.Attribute) and n.func.attr == 'raw',
         'INJECTION', 'MEDIUM', 'Django .raw() queryset'),
        
        # XSS
        (lambda n: isinstance(n.func, ast.Name) and n.func.id == 'mark_safe',
         'XSS', 'MEDIUM', 'Django mark_safe bypasses auto-escaping'),
    ]
    
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.findings: list[TaintFinding] = []
    
    @staticmethod
    def _sink_label(node: ast.Call) -> str:
        """Generate a human-readable label from AST structure (not string parsing)."""
        func = node.func
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            # Walk up the attribute chain structurally
            parts = []
            current = func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return '.'.join(reversed(parts))
        return '<unknown>'
    
    def visit_Call(self, node: ast.Call):
        for matcher, category, severity, desc in self.DANGEROUS_SINK_MATCHERS:
            try:
                if not matcher(node):
                    continue
            except Exception:
                continue
            
            # AST-based: check if any argument uses string formatting (% or +)
            has_formatting = any(
                isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add))
                for arg in node.args
            )
            
            confidence = 'MEDIUM'
            extra = ''
            if has_formatting:
                confidence = 'HIGH'
                extra = ' (with string formatting in argument!)'
            
            # AST-based: cursor.execute with 2+ args = parameterized (safe)
            if category == 'INJECTION' and severity == 'LOW' and not has_formatting:
                if len(node.args) >= 2:
                    break  # Parameterized query, skip
            
            label = self._sink_label(node)
            
            finding = TaintFinding(
                source_type='UNKNOWN (needs review)',
                source_line=node.lineno,
                sink_type=label,
                sink_line=node.lineno,
                variable='',
                propagation_path=[f'L{node.lineno}: {label}(...)'],
                severity=severity,
                category=category,
                description=f'{desc}{extra}',
                confidence=confidence
            )
            self.findings.append(finding)
            break  # One finding per call node
        
        self.generic_visit(node)


# ============================================================
# Cross-Function Taint Tracker (lightweight inter-procedural)
# ============================================================

class FunctionSignature:
    """Summarizes a function/method's taint behavior for cross-function analysis."""
    def __init__(self, name: str, filepath: str, class_name: str = ''):
        self.name = name
        self.filepath = filepath
        self.class_name = class_name          # '' for module-level functions
        self.full_name = f'{class_name}.{name}' if class_name else name
        self.params: list[str] = []           # parameter names (excluding self)
        self.kw_param_names: set[str] = set() # keyword arg names accepted
        self.has_sink: bool = False
        self.has_sanitizer_bypass: bool = False
        self.sink_details: list[dict] = []
        self.bypass_details: list[dict] = []  # [{line, call_desc, assigns_to}]
        self.returns_taint: bool = False
        # Track which params flow into sinks/bypasses inside the function
        self.tainted_param_to_sink: dict[str, str] = {}  # param_name → sink description


def extract_signatures(tree: ast.Module, filepath: str) -> dict[str, FunctionSignature]:
    """Extract taint signatures from ALL functions AND methods in a module.
    
    Returns dict keyed by both simple name ('save') and qualified name ('Post.save').
    """
    sigs = {}
    
    for node in ast.walk(tree):
        # Handle both module-level functions and class methods
        if isinstance(node, ast.ClassDef):
            class_name = node.name
            for item in node.body:
                if isinstance(item, ast.FunctionDef):
                    sig = _extract_one_signature(item, filepath, class_name)
                    sigs[sig.name] = sig           # 'save'
                    sigs[sig.full_name] = sig      # 'Post.save'
        elif isinstance(node, ast.FunctionDef):
            # Skip if inside a class (already handled above)
            # We detect this by checking if parent is ClassDef — but ast.walk
            # doesn't give parent info. Simple heuristic: skip methods that
            # have 'self' as first param when found at module level walk.
            sig = _extract_one_signature(node, filepath, '')
            if sig.name not in sigs:  # don't overwrite class method
                sigs[sig.name] = sig
    
    return sigs


def _extract_one_signature(func_node: ast.FunctionDef, filepath: str, 
                           class_name: str) -> FunctionSignature:
    """Extract signature from a single function/method AST node."""
    sig = FunctionSignature(func_node.name, filepath, class_name)
    
    # Get params (skip 'self'/'cls' for methods)
    all_params = [arg.arg if hasattr(arg, 'arg') else getattr(arg, 'id', '?')
                  for arg in func_node.args.args]
    if class_name and all_params and all_params[0] in ('self', 'cls'):
        sig.params = all_params[1:]
    else:
        sig.params = all_params
    
    sig.kw_param_names = set(sig.params)
    # Also collect keyword-only args
    for kw_arg in getattr(func_node.args, 'kwonlyargs', []):
        name = kw_arg.arg if hasattr(kw_arg, 'arg') else getattr(kw_arg, 'id', '?')
        sig.kw_param_names.add(name)
    
    # Run intra-procedural analysis
    tracker = TaintTracker(func_node.name, filepath)
    tracker.visit(func_node)
    
    if tracker.findings:
        sig.has_sink = True
        sig.sink_details = [asdict(f) for f in tracker.findings]
        # Map which params flow into sinks
        for f in tracker.findings:
            if f.variable and f.variable in sig.params:
                sig.tainted_param_to_sink[f.variable] = f.description
    
    # Check sanitizer bypass: record WHICH branch lacks sanitizer and WHAT it does
    for child in ast.walk(func_node):
        if isinstance(child, ast.If) and child.orelse:
            branches = TaintTracker._flatten_if_elif_else(child)
            for label, body in branches:
                wrapper = ast.Module(body=body, type_ignores=[])
                has_san = TaintTracker._subtree_has_sanitizer(wrapper)
                has_danger = TaintTracker._subtree_has_unsanitized_danger(wrapper)
                if has_danger and not has_san:
                    sig.has_sanitizer_bypass = True
                    # Record specific dangerous calls in this branch
                    for stmt in ast.walk(wrapper):
                        if isinstance(stmt, ast.Call) and isinstance(stmt.func, ast.Attribute):
                            if stmt.func.attr == 'convert':
                                # Find what the result is assigned to
                                assigns_to = ''
                                for assign in ast.walk(wrapper):
                                    if isinstance(assign, ast.Assign):
                                        for target in assign.targets:
                                            if isinstance(target, ast.Attribute):
                                                assigns_to = f'self.{target.attr}'
                                            elif isinstance(target, ast.Name):
                                                assigns_to = target.id
                                sig.bypass_details.append({
                                    'line': stmt.lineno,
                                    'call': f'.{stmt.func.attr}()',
                                    'assigns_to': assigns_to,
                                    'branch': label,
                                })
                    break
            if sig.has_sanitizer_bypass:
                break
    
    # Check return taint
    for child in ast.walk(func_node):
        if isinstance(child, ast.Return) and child.value:
            if isinstance(child.value, ast.Name) and child.value.id in tracker.tainted:
                sig.returns_taint = True
    
    return sig


def analyze_cross_function(tree: ast.Module, filepath: str,
                           sigs: dict[str, FunctionSignature]) -> list[TaintFinding]:
    """Find taint flows across function/method boundaries.
    
    Handles THREE patterns:
    
    1. Direct call: save_post(tainted_var)
       → matches callee by function name
    
    2. Method call: obj.save() where obj was constructed with tainted kwargs
       → Post(body=tainted) then post.save() triggers sink in save()
    
    3. Constructor kwargs: ClassName(param=tainted)
       → If the class's __init__ stores param as self.param and another
         method reads self.param into a sink, this is a cross-method flow
    
    All matching is done via AST structure, no string parsing.
    """
    findings = []
    
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        
        # Collect sources and constructor assignments in this function
        caller_sources = {}     # var_name → {info, line}
        obj_constructors = {}   # var_name → {class_name, kw_args: {param: tainted_var}}
        
        for child in ast.walk(node):
            if not isinstance(child, ast.Assign):
                continue
            
            # Pattern 1: x = request.POST.get(...)
            src = None
            for matcher, info in SOURCE_MATCHERS:
                try:
                    if matcher(child.value):
                        src = info
                        break
                except Exception:
                    pass
            if src and isinstance(child.targets[0], ast.Name):
                caller_sources[child.targets[0].id] = {'info': src, 'line': child.lineno}
            
            # Pattern 2: post = Post(body=tainted_var, markup='none')
            if isinstance(child.value, ast.Call) and isinstance(child.targets[0], ast.Name):
                call = child.value
                cls_name = None
                if isinstance(call.func, ast.Name):
                    cls_name = call.func.id
                
                if cls_name:
                    tainted_kwargs = {}
                    for kw in call.keywords:
                        if isinstance(kw.value, ast.Name) and kw.value.id in caller_sources:
                            tainted_kwargs[kw.arg] = kw.value.id
                    # Also check positional args against known constructors
                    for i, arg in enumerate(call.args):
                        if isinstance(arg, ast.Name) and arg.id in caller_sources:
                            tainted_kwargs[f'_pos_{i}'] = arg.id
                    
                    if tainted_kwargs:
                        obj_constructors[child.targets[0].id] = {
                            'class_name': cls_name,
                            'tainted_kwargs': tainted_kwargs,
                            'line': child.lineno
                        }
        
        if not caller_sources and not obj_constructors:
            continue
        
        # Scan for calls that connect to sinks
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            
            # --- Pattern A: Direct function call with tainted arg ---
            if isinstance(child.func, ast.Name):
                callee_name = child.func.id
                if callee_name in sigs and sigs[callee_name].has_sink:
                    callee_sig = sigs[callee_name]
                    for i, arg in enumerate(child.args):
                        if isinstance(arg, ast.Name) and arg.id in caller_sources:
                            src = caller_sources[arg.id]
                            param = callee_sig.params[i] if i < len(callee_sig.params) else f'arg{i}'
                            findings.append(TaintFinding(
                                source_type=src['info']['type'],
                                source_line=src['line'],
                                sink_type=f'{callee_name}() → sink',
                                sink_line=child.lineno,
                                variable=arg.id,
                                propagation_path=[
                                    f'L{src["line"]}: {arg.id} = <{src["info"]["type"]}>',
                                    f'L{child.lineno}: {callee_name}({param}={arg.id}) → has internal sink'
                                ],
                                severity='HIGH', category='CROSS_FUNCTION',
                                description=f'Tainted {src["info"]["type"]} passed to {callee_name}() which contains a dangerous sink',
                                confidence='MEDIUM'
                            ))
            
            # --- Pattern B: Method call on object constructed with tainted kwargs ---
            # e.g., post.save() where post = Post(body=tainted)
            if isinstance(child.func, ast.Attribute):
                method_name = child.func.attr
                # Get the object variable name
                obj_var = None
                if isinstance(child.func.value, ast.Name):
                    obj_var = child.func.value.id
                
                if obj_var and obj_var in obj_constructors:
                    ctor = obj_constructors[obj_var]
                    cls_name = ctor['class_name']
                    
                    # Look up method signature: try ClassName.method first, then just method
                    method_sig = sigs.get(f'{cls_name}.{method_name}') or sigs.get(method_name)
                    
                    if method_sig and (method_sig.has_sink or method_sig.has_sanitizer_bypass):
                        for kw_param, tainted_var in ctor['tainted_kwargs'].items():
                            src = caller_sources[tainted_var]
                            
                            # Build detailed propagation path with callee internals
                            path = [
                                f'L{src["line"]}: {tainted_var} = <{src["info"]["type"]}>',
                                f'L{ctor["line"]}: {obj_var} = {cls_name}({kw_param}={tainted_var})',
                                f'L{child.lineno}: {obj_var}.{method_name}()',
                            ]
                            
                            # Append callee's internal sink/bypass details
                            if method_sig.bypass_details:
                                for bd in method_sig.bypass_details:
                                    assign_info = f' → {bd["assigns_to"]}' if bd['assigns_to'] else ''
                                    callee_file = method_sig.filepath
                                    path.append(
                                        f'{callee_file}:L{bd["line"]}: {bd["branch"]} branch: '
                                        f'{bd["call"]} without sanitizer{assign_info}'
                                    )
                            elif method_sig.sink_details:
                                for sd in method_sig.sink_details[:2]:  # limit to 2
                                    path.append(
                                        f'{method_sig.filepath}:L{sd.get("sink_line","?")}: '
                                        f'{sd.get("description", "internal sink")}'
                                    )
                            
                            # Determine the final sink description
                            if method_sig.bypass_details:
                                bd = method_sig.bypass_details[0]
                                sink_desc = (
                                    f'{cls_name}.{method_name}() → {bd["branch"]} branch: '
                                    f'{bd["call"]} without sanitizer'
                                    + (f' → {bd["assigns_to"]}' if bd['assigns_to'] else '')
                                )
                            else:
                                sink_desc = f'{cls_name}.{method_name}() → internal sink'
                            
                            desc_parts = [
                                f'Tainted {src["info"]["type"]} flows: ',
                                f'{tainted_var} → {cls_name}({kw_param}=...) → {method_name}()',
                            ]
                            if method_sig.bypass_details:
                                bd = method_sig.bypass_details[0]
                                desc_parts.append(
                                    f' → {bd["branch"]} branch calls {bd["call"]} WITHOUT sanitizer'
                                    + (f', result stored in {bd["assigns_to"]}' if bd['assigns_to'] else '')
                                )
                            
                            findings.append(TaintFinding(
                                source_type=src['info']['type'],
                                source_line=src['line'],
                                sink_type=sink_desc,
                                sink_line=child.lineno,
                                variable=tainted_var,
                                propagation_path=path,
                                severity='HIGH',
                                category='CROSS_FUNCTION',
                                description=''.join(desc_parts),
                                confidence='HIGH'
                            ))
    
    return findings


# ============================================================
# Django Template |safe Detector
# ============================================================

def scan_templates_for_safe_filter(root: str) -> list[TaintFinding]:
    """Scan Django template files for |safe filter usage.
    
    Uses regex (appropriate here — templates are NOT Python and have no AST).
    Detects {{ variable|safe }} patterns that bypass auto-escaping.
    """
    import glob as glob_mod
    findings = []
    
    template_dirs = [
        os.path.join(root, 'templates'),
        root,  # some projects put templates at root
    ]
    
    template_files = []
    for tdir in template_dirs:
        if os.path.isdir(tdir):
            for ext in ['*.html', '*.htm', '*.txt']:
                template_files.extend(glob_mod.glob(os.path.join(tdir, '**', ext), recursive=True))
    
    safe_pattern = re.compile(r'\{\{\s*([\w.]+)\s*\|\s*safe\s*\}\}')
    
    for tf in template_files:
        try:
            content = Path(tf).read_text(encoding='utf-8', errors='replace')
            for i, line in enumerate(content.split('\n'), 1):
                for m in safe_pattern.finditer(line):
                    var_name = m.group(1)
                    rel = os.path.relpath(tf, root)
                    
                    finding = TaintFinding(
                        source_type='TEMPLATE_VARIABLE',
                        source_line=i,
                        sink_type=f'|safe ({var_name})',
                        sink_line=i,
                        variable=var_name,
                        propagation_path=[f'{rel}:{i}: {{{{ {var_name}|safe }}}}'],
                        severity='HIGH',
                        category='XSS',
                        description=f'Template renders {{{{ {var_name}|safe }}}} — bypasses HTML auto-escaping. If {var_name} contains user-controlled HTML, stored XSS is possible.',
                        confidence='MEDIUM'
                    )
                    findings.append(finding)
        except Exception:
            pass
    
    return findings


# ============================================================
# Auth/Audit Scanner — Structural permission checking (pure AST)
# ============================================================

class AuthAuditScanner(ast.NodeVisitor):
    """Check every view function for missing authentication/authorization.
    
    This is NOT taint analysis — it's structural existence checking:
    "Does this function that modifies data have any auth guard?"
    
    Auth guards detected (all via AST structure):
      - @login_required decorator
      - @permission_required(...) decorator  
      - request.user.is_authenticated() call in body
      - obj.user != request.user ownership check
      - catalog.has_access(request.user) object-level check
      - request.user.has_perm(...) permission check
    
    A view is flagged when it performs state-changing operations
    (DB write, file write, send_mail, redirect, delete) but has
    ZERO auth guards.
    """
    
    # Decorators that count as authentication
    AUTH_DECORATORS = {'login_required', 'permission_required', 'staff_member_required',
                       'user_passes_test', 'admin_required'}
    
    # Function body patterns that indicate auth checking
    AUTH_BODY_PATTERNS = {
        'is_authenticated',   # request.user.is_authenticated()
        'has_perm',           # request.user.has_perm(...)
        'has_access',         # catalog.has_access(request.user)
        'has_permission',     # generic permission check
    }
    
    # Operations that require auth (state-changing sinks)
    STATE_CHANGING_OPS = {
        # DB writes
        'save', 'delete', 'create', 'update', 'bulk_create', 'bulk_update',
        # File ops
        'write', 'unlink', 'remove', 'rmdir',
        # HTTP side effects
        'send_mail', 'EmailMessage',
        # Dangerous
        'system', 'popen',
    }
    
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.findings: list[TaintFinding] = []
    
    def _has_auth_decorator(self, func_node: ast.FunctionDef) -> bool:
        """Check if function has an auth-related decorator (AST-based)."""
        for dec in func_node.decorator_list:
            # @login_required → Name(id='login_required')
            if isinstance(dec, ast.Name) and dec.id in self.AUTH_DECORATORS:
                return True
            # @permission_required('x') → Call(func=Name(id='permission_required'))
            if isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name) and dec.func.id in self.AUTH_DECORATORS:
                    return True
                if isinstance(dec.func, ast.Attribute) and dec.func.attr in self.AUTH_DECORATORS:
                    return True
            # @module.login_required → Attribute(attr='login_required')
            if isinstance(dec, ast.Attribute) and dec.attr in self.AUTH_DECORATORS:
                return True
        return False
    
    def _has_auth_check_in_body(self, func_node: ast.FunctionDef) -> tuple[bool, list[str]]:
        """Check if function body contains auth checks. Returns (found, [details])."""
        checks_found = []
        
        for child in ast.walk(func_node):
            # request.user.is_authenticated() / has_perm() / has_access()
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
                if child.func.attr in self.AUTH_BODY_PATTERNS:
                    checks_found.append(f'{child.func.attr}() at L{child.lineno}')
            
            # obj.user != request.user (ownership check)
            if isinstance(child, ast.Compare):
                for op in child.ops:
                    if isinstance(op, (ast.NotEq, ast.Eq)):
                        # Check if comparing .user attributes
                        left_str = self._attr_chain_str(child.left)
                        right_str = self._attr_chain_str(child.comparators[0]) if child.comparators else ''
                        if '.user' in left_str or '.user' in right_str:
                            checks_found.append(f'ownership check at L{child.lineno}')
        
        return bool(checks_found), checks_found
    
    @staticmethod
    def _attr_chain_str(node: ast.expr) -> str:
        """Convert attribute chain to string for pattern matching."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = AuthAuditScanner._attr_chain_str(node.value)
            return f'{parent}.{node.attr}'
        return ''
    
    def _has_state_changing_op(self, func_node: ast.FunctionDef) -> tuple[bool, list[str]]:
        """Check if function performs state-changing operations."""
        ops_found = []
        
        for child in ast.walk(func_node):
            if isinstance(child, ast.Call):
                # Method calls: obj.save(), obj.delete()
                if isinstance(child.func, ast.Attribute):
                    if child.func.attr in self.STATE_CHANGING_OPS:
                        ops_found.append(f'.{child.func.attr}() at L{child.lineno}')
                
                # Direct calls: send_mail(...)
                if isinstance(child.func, ast.Name):
                    if child.func.id in self.STATE_CHANGING_OPS:
                        ops_found.append(f'{child.func.id}() at L{child.lineno}')
            
            # Also check for direct DB operations via cursor
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
                if child.func.attr == 'execute':
                    ops_found.append(f'cursor.execute() at L{child.lineno}')
        
        return bool(ops_found), ops_found
    
    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Audit each function for missing auth on state-changing operations.
        
        Only audits VIEW functions (in views.py files). Model/Form/Backend methods
        are internal APIs — their callers are responsible for auth checks.
        """
        # Only audit view functions, not model/form/backend internals
        fp_lower = self.filepath.lower()
        is_view_file = 'views.py' in fp_lower or 'xmlrpc.py' in fp_lower
        
        # Skip non-view files entirely
        if not is_view_file:
            self.generic_visit(node)
            return
        
        # Skip private/helper functions and class methods in view files
        if node.name.startswith('_'):
            self.generic_visit(node)
            return
        
        has_decorator = self._has_auth_decorator(node)
        has_body_check, body_details = self._has_auth_check_in_body(node)
        has_state_change, change_details = self._has_state_changing_op(node)
        
        # Only flag if: has state-changing ops BUT no auth at all
        if has_state_change and not has_decorator and not has_body_check:
            self.findings.append(TaintFinding(
                source_type='MISSING_AUTH',
                source_line=node.lineno,
                sink_type=f'No auth guard on state-changing function',
                sink_line=node.lineno,
                variable='',
                propagation_path=[
                    f'L{node.lineno}: def {node.name}() — NO @login_required, NO permission check',
                ] + [f'  State-changing: {op}' for op in change_details[:5]],
                severity='HIGH',
                category='AUTH',
                description=(
                    f'Function {node.name}() performs state-changing operations '
                    f'({", ".join(change_details[:3])}) but has NO authentication or '
                    f'authorization check (no @login_required, no @permission_required, '
                    f'no is_authenticated/has_perm/has_access/ownership check).'
                ),
                confidence='HIGH'
            ))
        
        self.generic_visit(node)


def analyze_file(filepath: str) -> list[TaintFinding]:
    """Analyze all functions in a Python file with full rule set."""
    tree = parse_py2_file(filepath)
    if tree is None:
        return []
    
    findings = []
    
    # 1. Intra-procedural taint tracking (source → sink within same function)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            func_findings = analyze_function(node, filepath)
            findings.extend(func_findings)
    
    # 2. Cross-function/method taint tracking
    sigs = extract_signatures(tree, filepath)
    cross_findings = analyze_cross_function(tree, filepath, sigs)
    findings.extend(cross_findings)
    
    # 3. Dangerous sink scanning
    scanner = DangerousSinkScanner(filepath)
    scanner.visit(tree)
    findings.extend(scanner.findings)
    
    # 4. Auth/permission audit (structural, not taint-based)
    auth_scanner = AuthAuditScanner(filepath)
    auth_scanner.visit(tree)
    findings.extend(auth_scanner.findings)
    
    return findings


def analyze_directory(root: str, include_patterns: list[str] = None) -> list[dict]:
    """Analyze all Python files with cross-file taint tracking.
    
    Two-pass approach:
      Pass 1: Parse ALL files, extract function/method signatures into global table
      Pass 2: Analyze each file with the GLOBAL signature table (cross-file aware)
    """
    if include_patterns is None:
        include_patterns = ['views.py', 'forms.py', 'middleware.py', 'backends.py', 
                           'util.py', 'utils.py', 'feeds.py', 'dispatcher.py',
                           'models.py', 'xmlrpc.py', 'decorators.py', 'tokens.py']
    
    # Collect all target files
    py_files = []
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if not fn.endswith('.py'):
                continue
            if include_patterns and not any(fn == p or fn.endswith(p) for p in include_patterns):
                continue
            py_files.append(os.path.join(dirpath, fn))
    
    # === PASS 1: Build global signature table ===
    global_sigs: dict[str, FunctionSignature] = {}
    file_trees: dict[str, ast.Module] = {}
    stats = {'files_scanned': len(py_files), 'files_parsed': 0, 'files_failed': 0}
    
    for fp in py_files:
        tree = parse_py2_file(fp)
        if tree is None:
            stats['files_failed'] += 1
            continue
        stats['files_parsed'] += 1
        file_trees[fp] = tree
        sigs = extract_signatures(tree, fp)
        global_sigs.update(sigs)
    
    print(f'[*] Global signature table: {len(global_sigs)} functions/methods')
    
    # === PASS 2: Analyze each file with global signatures ===
    all_findings = []
    
    for fp, tree in file_trees.items():
        rel_path = os.path.relpath(fp, root)
        
        # Intra-procedural
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                func_findings = analyze_function(node, fp)
                for f in func_findings:
                    d = asdict(f)
                    d['file_path'] = rel_path
                    all_findings.append(d)
        
        # Cross-function (with GLOBAL sigs — can see methods from other files!)
        cross_findings = analyze_cross_function(tree, fp, global_sigs)
        for f in cross_findings:
            d = asdict(f)
            d['file_path'] = rel_path
            all_findings.append(d)
        
        # Dangerous sink scan
        scanner = DangerousSinkScanner(fp)
        scanner.visit(tree)
        for f in scanner.findings:
            d = asdict(f)
            d['file_path'] = rel_path
            all_findings.append(d)
        
        # Sanitizer bypass is inside TaintTracker.visit_If() (step 1 above)
        
        # Auth/permission audit
        auth_scanner = AuthAuditScanner(fp)
        auth_scanner.visit(tree)
        for f in auth_scanner.findings:
            d = asdict(f)
            d['file_path'] = rel_path
            all_findings.append(d)
    
    # 5. Template |safe scanning (not Python, uses regex — appropriate for templates)
    template_findings = scan_templates_for_safe_filter(root)
    for f in template_findings:
        d = asdict(f)
        # Extract file path from propagation_path (format: "rel/path:line: ...")
        if f.propagation_path:
            first = f.propagation_path[0]
            path_part = first.split(':')[0] if ':' in first else ''
            d['file_path'] = path_part
        else:
            d['file_path'] = ''
        all_findings.append(d)
    
    stats['template_findings'] = len(template_findings)
    
    return {'findings': all_findings, 'stats': stats}


# ============================================================
# CLI Entry Point
# ============================================================

def main():
    import sys
    
    root = sys.argv[1] if len(sys.argv) > 1 else r'D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master'
    output = sys.argv[2] if len(sys.argv) > 2 else 'taint_results.json'
    
    print(f"[*] Taint analyzing: {root}")
    result = analyze_directory(root)
    
    print(f"[*] Python files scanned: {result['stats']['files_scanned']}")
    print(f"[*] Python files parsed:  {result['stats']['files_parsed']}")
    print(f"[*] Python files failed:  {result['stats']['files_failed']}")
    print(f"[*] Template |safe hits:  {result['stats'].get('template_findings', 0)}")
    print(f"[*] Total findings:       {len(result['findings'])}")
    
    # Print summary
    by_category = {}
    for f in result['findings']:
        cat = f['category']
        by_category[cat] = by_category.get(cat, 0) + 1
    
    print("\n[*] By category:")
    for cat, count in sorted(by_category.items(), key=lambda x: -x[1]):
        print(f"    {cat}: {count}")
    
    print("\n[*] Findings:")
    for i, f in enumerate(result['findings'], 1):
        print(f"  {i}. [{f['severity']}] {f['category']}: {f['description']}")
        print(f"     File: {f['file_path']} | Source L{f['source_line']} → Sink L{f['sink_line']}")
        print(f"     Path: {' → '.join(f['propagation_path'])}")
        print()
    
    # Save results
    with open(output, 'w', encoding='utf-8') as fp:
        json.dump(result, fp, indent=2, ensure_ascii=False)
    print(f"[*] Results saved to {output}")


if __name__ == '__main__':
    main()
