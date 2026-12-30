"""Generate a self-contained HTML vulnerability dashboard from findings.json.

Usage:
    python -m secagent.dashboard runs/ylinux_old/findings.json [--output dashboard.html]

Features:
- Severity/category distribution charts (pure CSS, no JS libs)
- Per-finding cards with PoC status badges and screenshot thumbnails
- Filter by severity, category, verification status
- Single-file output (screenshots embedded as data URIs when --embed flag used)
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import sys
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#6b7280",
}

STATUS_BADGES = {
    "verified": ("✅ Verified", "#16a34a"),
    "partially_verified": ("⚠️ Partial", "#ca8a04"),
    "not_executed": ("❌ Not Tested", "#dc2626"),
}


def load_findings(path: str) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        return data
    return data.get("findings", data.get("results", []))


def embed_image(img_path: str, base_dir: Path) -> str | None:
    """Try to load image and return data URI."""
    candidates = [
        Path(img_path),
        base_dir / img_path,
        base_dir.parent / img_path,
    ]
    for p in candidates:
        if p.exists():
            suffix = p.suffix.lower().lstrip(".")
            mime = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
                    "gif": "image/gif", "webp": "image/webp"}.get(suffix, "image/png")
            data = base64.b64encode(p.read_bytes()).decode()
            return f"data:{mime};base64,{data}"
    return None


def generate_dashboard(findings: List[Dict], output: str, embed: bool = False, 
                       findings_path: str = "") -> str:
    base_dir = Path(findings_path).parent if findings_path else Path(".")
    
    # HTML escape helper (avoid name collision with local variables)
    _esc = html.escape
    
    # Stats
    sev_counts = {}
    cat_counts = {}
    status_counts = {"verified": 0, "partially_verified": 0, "not_executed": 0, "unknown": 0}
    
    for f in findings:
        sev = f.get("severity", "info").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        cat = f.get("category", "other")
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        ver = f.get("verification", {})
        st = ver.get("status", "unknown") if isinstance(ver, dict) else "unknown"
        if st in status_counts:
            status_counts[st] += 1
        else:
            status_counts["unknown"] += 1
    
    total = len(findings)
    verified_pct = round(status_counts["verified"] / total * 100) if total else 0
    
    # Build finding cards
    cards_html = []
    for f in findings:
        fid = f.get("id", "?")
        title = f.get("title", "Untitled")
        sev = f.get("severity", "info").lower()
        cvss_score = f.get("cvss_score")
        cvss_vector = f.get("cvss_vector", "")
        cvss_explanations = f.get("cvss_explanations", {})
        cat = f.get("category", "other")
        conf = f.get("confidence", "?")
        summary = f.get("summary", f.get("description", ""))
        poc = f.get("poc", "")
        ver = f.get("verification", {}) if isinstance(f.get("verification"), dict) else {}
        ver_status = ver.get("status", "unknown")
        ver_method = ver.get("method", "")
        ver_observed = ver.get("observed", "")
        screenshot = ver.get("screenshot", "")
        screenshot_caption = ver.get("screenshot_caption", "")
        impact = f.get("impact", "")
        remediation = f.get("remediation", "")
        
        sev_color = SEVERITY_COLORS.get(sev, "#6b7280")
        badge_label, badge_color = STATUS_BADGES.get(ver_status, ("❓ Unknown", "#6b7280"))
        
        # Screenshot handling
        screenshot_html = ""
        if screenshot:
            if embed:
                data_uri = embed_image(screenshot, base_dir)
                if data_uri:
                    screenshot_html = f'<div class="screenshot"><img src="{data_uri}" alt="{screenshot_caption or fid}"><p>{screenshot_caption or "PoC Screenshot"}</p></div>'
            else:
                screenshot_html = f'<div class="screenshot"><img src="{screenshot}" alt="{screenshot_caption or fid}" onerror="this.parentElement.innerHTML=\'<p class=missing>📷 Screenshot not found: {screenshot}</p>\'"><p>{screenshot_caption or "PoC Screenshot"}</p></div>'
        
        # Escape all user-generated content to prevent XSS in dashboard
        card = f"""
        <div class="card" data-severity="{_esc(sev)}" data-category="{_esc(cat)}" data-status="{_esc(ver_status)}">
          <div class="card-header">
            <span class="fid">{_esc(fid)}</span>
            <span class="severity-badge" style="background:{sev_color}">{_esc(sev.upper())}{f' ({cvss_score})' if cvss_score is not None else ''}</span>
            <span class="status-badge" style="background:{badge_color}">{_esc(badge_label)}</span>
            <span class="category-tag">{_esc(cat)}</span>
          </div>
          <h3>{_esc(title)}</h3>
          <p class="summary">{_esc(summary)}</p>
          {f'''<div class="detail cvss-block"><strong>CVSS 3.1: {cvss_score}/10.0</strong> <code>{_esc(cvss_vector)}</code>
            <table class="cvss-table">{''.join(f"<tr><td><b>{_esc(k)}</b></td><td>{_esc(v)}</td></tr>" for k,v in cvss_explanations.items()) if cvss_explanations else ''}</table>
          </div>''' if cvss_vector else ''}
          {f'<div class="detail"><strong>Impact:</strong> {_esc(impact)}</div>' if impact else ''}
          {f'<div class="detail"><strong>PoC:</strong><pre>{_esc(poc)}</pre></div>' if poc else ''}
          {f'<div class="detail"><strong>Verification:</strong> [{_esc(ver_method)}] {_esc(ver_observed)}</div>' if ver_observed else ''}
          {screenshot_html}
          {f'<div class="detail remediation"><strong>Remediation:</strong> {_esc(remediation)}</div>' if remediation else ''}
        </div>"""
        cards_html.append(card)
    
    # Severity bar chart (pure CSS)
    max_sev = max(sev_counts.values()) if sev_counts else 1
    sev_bars = ""
    for sev_name in ["critical", "high", "medium", "low", "info"]:
        count = sev_counts.get(sev_name, 0)
        pct = round(count / max_sev * 100) if max_sev else 0
        color = SEVERITY_COLORS.get(sev_name, "#6b7280")
        sev_bars += f'<div class="bar-row"><span class="bar-label">{sev_name.upper()}</span><div class="bar" style="width:{pct}%;background:{color}">{count}</div></div>'
    
    # Status pie (simple)
    status_items = ""
    for st_name, st_count in status_counts.items():
        if st_count == 0:
            continue
        label, color = STATUS_BADGES.get(st_name, (st_name, "#6b7280"))
        pct = round(st_count / total * 100) if total else 0
        status_items += f'<div class="status-item"><span style="color:{color}">●</span> {label}: {st_count} ({pct}%)</div>'
    
    output_html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SecAgent Vulnerability Dashboard</title>
<style>
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0f172a; color:#e2e8f0; padding:20px; }}
.dashboard {{ max-width:1200px; margin:0 auto; }}
h1 {{ font-size:24px; margin-bottom:8px; color:#f1f5f9; }}
.subtitle {{ color:#94a3b8; margin-bottom:24px; font-size:14px; }}

/* Stats row */
.stats {{ display:flex; gap:16px; margin-bottom:24px; flex-wrap:wrap; }}
.stat-card {{ background:#1e293b; border-radius:8px; padding:16px 20px; flex:1; min-width:150px; }}
.stat-card .num {{ font-size:32px; font-weight:700; }}
.stat-card .label {{ color:#94a3b8; font-size:12px; text-transform:uppercase; margin-top:4px; }}

/* Charts */
.charts {{ display:flex; gap:24px; margin-bottom:24px; flex-wrap:wrap; }}
.chart-box {{ background:#1e293b; border-radius:8px; padding:16px; flex:1; min-width:280px; }}
.chart-box h2 {{ font-size:14px; color:#94a3b8; margin-bottom:12px; text-transform:uppercase; }}
.bar-row {{ display:flex; align-items:center; margin-bottom:6px; }}
.bar-label {{ width:70px; font-size:12px; color:#94a3b8; text-align:right; padding-right:8px; }}
.bar {{ height:22px; border-radius:4px; display:flex; align-items:center; justify-content:flex-end; padding-right:8px; font-size:12px; font-weight:600; color:#fff; min-width:24px; transition:width 0.3s; }}
.status-item {{ margin-bottom:6px; font-size:14px; }}

/* Filters */
.filters {{ margin-bottom:20px; display:flex; gap:8px; flex-wrap:wrap; }}
.filter-btn {{ background:#1e293b; border:1px solid #334155; color:#94a3b8; padding:6px 14px; border-radius:20px; cursor:pointer; font-size:13px; transition:all 0.2s; }}
.filter-btn:hover, .filter-btn.active {{ background:#3b82f6; color:#fff; border-color:#3b82f6; }}

/* Cards */
.card {{ background:#1e293b; border-radius:8px; padding:20px; margin-bottom:16px; border-left:4px solid #334155; }}
.card[data-severity="critical"] {{ border-left-color:#dc2626; }}
.card[data-severity="high"] {{ border-left-color:#ea580c; }}
.card[data-severity="medium"] {{ border-left-color:#ca8a04; }}
.card[data-severity="low"] {{ border-left-color:#2563eb; }}
.card-header {{ display:flex; gap:8px; align-items:center; margin-bottom:8px; flex-wrap:wrap; }}
.fid {{ font-family:monospace; color:#64748b; font-size:13px; }}
.severity-badge {{ padding:2px 10px; border-radius:12px; font-size:11px; font-weight:700; color:#fff; text-transform:uppercase; }}
.status-badge {{ padding:2px 10px; border-radius:12px; font-size:11px; font-weight:600; color:#fff; }}
.category-tag {{ background:#334155; padding:2px 10px; border-radius:12px; font-size:11px; color:#94a3b8; }}
.card h3 {{ font-size:16px; margin-bottom:8px; color:#f1f5f9; }}
.summary {{ color:#cbd5e1; font-size:14px; line-height:1.5; margin-bottom:12px; }}
.detail {{ font-size:13px; color:#94a3b8; margin-bottom:8px; line-height:1.5; }}
.detail strong {{ color:#cbd5e1; }}
.detail pre {{ background:#0f172a; padding:10px; border-radius:6px; overflow-x:auto; margin-top:4px; font-size:12px; color:#e2e8f0; white-space:pre-wrap; word-break:break-all; }}
.remediation {{ border-top:1px solid #334155; padding-top:8px; margin-top:12px; }}
.screenshot {{ margin:12px 0; }}
.screenshot img {{ max-width:100%; border-radius:6px; border:1px solid #334155; }}
.screenshot p {{ font-size:12px; color:#64748b; margin-top:4px; text-align:center; }}
.missing {{ color:#ef4444; font-style:italic; padding:20px; text-align:center; background:#1e293b; border-radius:6px; }}
.cvss-block {{ background:#0f172a; padding:12px; border-radius:6px; margin:8px 0; }}
.cvss-block code {{ display:block; margin-bottom:8px; color:#60a5fa; font-size:12px; word-break:break-all; }}
.cvss-table {{ width:100%; border-collapse:collapse; font-size:12px; }}
.cvss-table td {{ padding:4px 8px; border-bottom:1px solid #1e293b; vertical-align:top; }}
.cvss-table td:first-child {{ width:30px; color:#60a5fa; font-family:monospace; white-space:nowrap; }}
.cvss-table td:last-child {{ color:#cbd5e1; }}
.hidden {{ display:none; }}
</style>
</head>
<body>
<div class="dashboard">
  <h1>🛡️ SecAgent Vulnerability Dashboard</h1>
  <p class="subtitle">ylinux_old Security Assessment · {total} findings · {verified_pct}% verified with PoC evidence</p>
  
  <div class="stats">
    <div class="stat-card"><div class="num" style="color:#f1f5f9">{total}</div><div class="label">Total Findings</div></div>
    <div class="stat-card"><div class="num" style="color:#16a34a">{status_counts['verified']}</div><div class="label">Verified (PoC)</div></div>
    <div class="stat-card"><div class="num" style="color:#ca8a04">{status_counts['partially_verified']}</div><div class="label">Partial</div></div>
    <div class="stat-card"><div class="num" style="color:#dc2626">{status_counts['not_executed'] + status_counts['unknown']}</div><div class="label">Unverified</div></div>
  </div>
  
  <div class="charts">
    <div class="chart-box">
      <h2>By Severity</h2>
      {sev_bars}
    </div>
    <div class="chart-box">
      <h2>Verification Status</h2>
      {status_items}
    </div>
  </div>
  
  <div class="filters">
    <button class="filter-btn active" onclick="filterCards('all')">All ({total})</button>
    <button class="filter-btn" onclick="filterCards('critical')">Critical ({sev_counts.get('critical',0)})</button>
    <button class="filter-btn" onclick="filterCards('high')">High ({sev_counts.get('high',0)})</button>
    <button class="filter-btn" onclick="filterCards('medium')">Medium ({sev_counts.get('medium',0)})</button>
    <button class="filter-btn" onclick="filterCards('verified')">✅ Verified</button>
    <button class="filter-btn" onclick="filterCards('not_executed')">❌ Unverified</button>
  </div>
  
  <div id="cards">
    {''.join(cards_html)}
  </div>
</div>

<script>
function filterCards(filter) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('.card').forEach(card => {{
    if (filter === 'all') {{ card.classList.remove('hidden'); return; }}
    const sev = card.dataset.severity;
    const status = card.dataset.status;
    if (filter === 'verified') {{ card.classList.toggle('hidden', status !== 'verified'); }}
    else if (filter === 'not_executed') {{ card.classList.toggle('hidden', status !== 'not_executed' && status !== 'unknown'); }}
    else {{ card.classList.toggle('hidden', sev !== filter); }}
  }});
}}
</script>
</body>
</html>"""
    
    Path(output).write_text(output_html, encoding="utf-8")
    return output


def main():
    parser = argparse.ArgumentParser(description="Generate vulnerability dashboard")
    parser.add_argument("findings", help="Path to findings.json")
    parser.add_argument("--output", "-o", default="dashboard.html", help="Output HTML path")
    parser.add_argument("--embed", action="store_true", help="Embed screenshots as data URIs")
    args = parser.parse_args()
    
    findings = load_findings(args.findings)
    out = generate_dashboard(findings, args.output, args.embed, args.findings)
    print(f"Dashboard generated: {out} ({len(findings)} findings)")


if __name__ == "__main__":
    main()
