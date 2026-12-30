"""Verify each v4 finding against ground truth by checking actual code evidence."""
import json

v4 = json.load(open(r'D:\code\aiAgent_my_proj\AI4SEC\secagent\runs\biz_v4_cn\biz\findings.json', encoding='utf-8'))

# Ground truth: each entry has the exact file:line and what to look for
GROUND_TRUTH = [
    {
        "name": "Stored XSS (markup=none/|safe)",
        "file": "app/ydata/models.py",
        "line": 260,
        "evidence": "Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))",
        "desc": "Post.save() markup='none' branch calls Markdown.convert without safe_mode"
    },
    {
        "name": "Reflected XSS (key/email)",
        "file": "app/account/views.py",
        "line": 102,
        "evidence": "% key",
        "desc": "activation key reflected unescaped in HttpResponseForbidden"
    },
    {
        "name": "Command Injection (os.system)",
        "file": "app/admin/views.py",
        "line": 363,
        "evidence": "os.system('killall -u %s' % user)",
        "desc": "os.system with string formatting"
    },
    {
        "name": "Pickle Deserialization RCE",
        "file": "app/sessions/backends/base.py",
        "line": 98,
        "evidence": "pickle.loads",
        "desc": "pickle.loads with hardcoded SECRET_KEY"
    },
    {
        "name": "CSRF Missing",
        "file": "settings.py",
        "line": 98,
        "evidence": "MIDDLEWARE_CLASSES",
        "desc": "No CsrfViewMiddleware in MIDDLEWARE_CLASSES"
    },
    {
        "name": "Open Redirect",
        "file": "app/account/views.py",
        "line": 60,
        "evidence": "HttpResponseRedirect(previous_url",
        "desc": "logout redirects to unvalidated next parameter"
    },
    {
        "name": "DEBUG Info Disclosure",
        "file": "settings.py",
        "line": 18,
        "evidence": "DEBUG = True",
        "desc": "DEBUG=True exposes stack traces and settings"
    },
    {
        "name": "Hardcoded SECRET_KEY",
        "file": "settings.py",
        "line": 79,
        "evidence": "SECRET_KEY =",
        "desc": "SECRET_KEY hardcoded in source since first commit"
    },
    {
        "name": "Weak Password Hashing",
        "file": "app/account/models.py",
        "line": 232,
        "evidence": "random()",
        "desc": "SHA1 + 5-char salt from random.random(), MD5 fallback"
    },
    {
        "name": "Unauth Endpoints",
        "file": "app/ylab/views.py",
        "line": 37,
        "evidence": "def update_post_profile",
        "desc": "update_post_profile and download_attachment have no auth"
    },
    {
        "name": "XML-RPC Auth-only",
        "file": "lib/ylinux_xmlrpc.py",
        "line": 60,
        "evidence": "def delete_all_topic",
        "desc": "delete_all_topic only checks credentials, no authorization"
    },
    {
        "name": "IDOR / Ownership",
        "file": "app/wiki/views.py",
        "line": 449,
        "evidence": "def editPostAJAX",
        "desc": "editPostAJAX has @login_required but no ownership check"
    },
    {
        "name": "Path Traversal Upload",
        "file": "app/ydata/views.py",
        "line": 78,
        "evidence": "f.name",
        "desc": "Upload filename concatenated into path without basename"
    },
    {
        "name": "Session Cookie Flags",
        "file": "app/sessions/middleware.py",
        "line": 37,
        "evidence": "set_cookie",
        "desc": "Session cookie set without HttpOnly/Secure flags"
    },
    {
        "name": "Email Relay",
        "file": "app/home/views.py",
        "line": 46,
        "evidence": "send_mail",
        "desc": "Contact form sends email without rate limiting or auth"
    },
    {
        "name": "User Enumeration",
        "file": "app/account/views.py",
        "line": 72,
        "evidence": "Email",
        "desc": "Registration returns different messages for existing vs non-existing email"
    },
    {
        "name": "Upload Filename XSS",
        "file": "app/ydata/views.py",
        "line": 91,
        "evidence": "<script",
        "desc": "Uploaded filename interpolated into <script> tag without escaping"
    },
    {
        "name": "Topic.save_file XSS",
        "file": "app/ydata/models.py",
        "line": 190,
        "evidence": "def save_file",
        "desc": "Topic.save_file writes content that gets rendered via |safe"
    },
    {
        "name": "Password Reset Token",
        "file": "app/account/models.py",
        "line": 364,
        "evidence": "sha_constructor",
        "desc": "Activation key uses SHA1(random())[:5] as salt, predictable"
    },
    {
        "name": "Admin AddUser Plaintext PW",
        "file": "app/admin/forms.py",
        "line": 84,
        "evidence": "def save",
        "desc": "AddUserForm.save() never calls set_password()"
    },
]

print("=" * 100)
print("V4 FINDING VERIFICATION AGAINST GROUND TRUTH")
print("=" * 100)

verified = 0
partial = 0
missed = 0

for gt in GROUND_TRUTH:
    name = gt["name"]
    gt_file = gt["file"].replace("/", "\\")
    gt_line = gt["line"]
    
    # Find matching v4 finding
    best_match = None
    best_score = 0
    
    for f in v4:
        score = 0
        title = f.get("title", "").lower()
        desc = f.get("description", "").lower()
        summary = f.get("summary", "").lower()
        
        # Check evidence files
        ev_files = [e.get("path","").replace("/","\\") for e in f.get("evidence", [])]
        ev_lines = [e.get("line",0) for e in f.get("evidence", [])]
        
        # File match
        if gt_file in ev_files or any(gt_file.replace("\\","/") in ef for ef in ev_files):
            score += 3
        
        # Line proximity (within 10 lines)
        for el in ev_lines:
            if abs(el - gt_line) <= 10:
                score += 2
                break
        
        # Keyword match in title/desc
        gt_keywords = name.lower().split()
        kw_hits = sum(1 for kw in gt_keywords if kw in title or kw in desc or kw in summary)
        score += kw_hits
        
        if score > best_score:
            best_score = score
            best_match = f
    
    if best_match and best_score >= 4:
        status = "VERIFIED"
        verified += 1
        fid = best_match.get("id", "?")
        sev = best_match.get("severity", "?")
        cvss = best_match.get("cvss_score", "?")
        f_title = best_match.get("title", "")[:60]
        ev = best_match.get("evidence", [])
        ev_str = f"{ev[0].get('path','')}:{ev[0].get('line','')}" if ev else "no evidence"
        print(f"  [{status}] {name}")
        print(f"           -> {fid} [{sev}] CVSS:{cvss} {f_title}")
        print(f"           Evidence: {ev_str} (expected: {gt_file}:{gt_line})")
    elif best_match and best_score >= 2:
        status = "PARTIAL"
        partial += 1
        fid = best_match.get("id", "?")
        f_title = best_match.get("title", "")[:60]
        print(f"  [{status}] {name}")
        print(f"           -> {fid} {f_title}")
        print(f"           Matched loosely (score={best_score}), may be related but not exact")
    else:
        status = "MISSED"
        missed += 1
        print(f"  [{status}] {name}")
        if best_match:
            print(f"           Closest: {best_match.get('id')} {best_match.get('title','')[:50]} (score={best_score})")
        else:
            print(f"           No matching finding found")
    print()

print("=" * 100)
print(f"RESULTS: {verified} verified + {partial} partial + {missed} missed = {len(GROUND_TRUTH)} total")
print(f"Strict recall: {verified}/{len(GROUND_TRUTH)} = {verified/len(GROUND_TRUTH)*100:.0f}%")
print(f"Lenient recall: {verified+partial}/{len(GROUND_TRUTH)} = {(verified+partial)/len(GROUND_TRUTH)*100:.0f}%")
