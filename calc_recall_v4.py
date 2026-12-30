"""Calculate recall of biz_v4_cn against the 20-item ground truth baseline."""
import json

def load(path):
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    return data if isinstance(data, list) else data.get('findings', [])

v4 = load(r'D:\code\aiAgent_my_proj\AI4SEC\secagent\runs\biz_v4_cn\biz\findings.json')

# 20 ground truth vulnerabilities
concepts = [
    ("Stored XSS (markup=none/|safe)", ["stored", "xss", "safe_mode", "|safe", "markup", "body_html"]),
    ("Reflected XSS (key/email)", ["reflected", "xss", "activation", "key", "HttpResponseForbidden"]),
    ("Command Injection (os.system)", ["command", "injection", "os.system", "reboot", "killall"]),
    ("Pickle Deserialization RCE", ["pickle", "deserialization", "rce"]),
    ("CSRF Missing", ["csrf"]),
    ("Open Redirect", ["redirect", "open_redirect", "next"]),
    ("DEBUG Info Disclosure", ["debug", "misconfiguration", "show_indexes"]),
    ("Hardcoded SECRET_KEY", ["secret_key", "hardcoded", "凭证"]),
    ("Weak Password Hashing", ["password", "hash", "sha1", "md5", "crypto", "哈希"]),
    ("Unauth Endpoints", ["unauth", "update_post_profile", "download_attachment", "无鉴权", "未鉴权"]),
    ("XML-RPC Auth-only", ["xmlrpc", "xml-rpc", "delete_all"]),
    ("IDOR / Ownership", ["idor", "ownership", "editpostajax", "所有权"]),
    ("Path Traversal Upload", ["traversal", "path", "upload", "路径遍历", "越权"]),
    ("Session Cookie Flags", ["cookie", "httponly", "session", "HttpOnly"]),
    ("Email Relay", ["mail", "email", "contact", "relay", "邮件"]),
    ("User Enumeration", ["enumeration", "枚举", "差异化响应", "可预测"]),
    ("Upload Filename XSS", ["upload", "filename", "xss", "script", "文件名"]),
    ("Topic.save_file XSS", ["topic", "save_file"]),
    ("Password Reset Token", ["password", "reset", "token", "predict", "activation_key", "重用"]),
    ("Admin AddUser Plaintext PW", ["adduser", "plaintext", "set_password", "明文", "权限提升", "is_superuser"]),
]

print(f"v4 findings: {len(v4)}")
print()
print(f"{'Vulnerability':<40} {'Found?':>6}")
print("-" * 50)

matched = 0
for name, keywords in concepts:
    found = False
    for f in v4:
        text = ' '.join([
            f.get('title',''), f.get('category',''), f.get('description',''),
            f.get('summary',''), f.get('sink',''), f.get('source',''),
            f.get('impact',''), f.get('preconditions','')
        ]).lower()
        if any(kw.lower() in text for kw in keywords):
            found = True
            break
    status = "YES" if found else "NO"
    if found:
        matched += 1
    print(f"{name:<40} {status:>6}")

print("-" * 50)
print(f"Recall: {matched}/20 = {matched/20*100:.0f}%")
print()

# Show what was found but not in baseline
print("Extra findings (not in 20-item baseline):")
baseline_matched_ids = set()
for name, keywords in concepts:
    for f in v4:
        text = ' '.join([
            f.get('title',''), f.get('category',''), f.get('description',''),
            f.get('summary',''), f.get('sink',''), f.get('source',''),
            f.get('impact',''), f.get('preconditions','')
        ]).lower()
        if any(kw.lower() in text for kw in keywords):
            baseline_matched_ids.add(f.get('id'))

for f in v4:
    if f.get('id') not in baseline_matched_ids:
        print(f"  {f['id']} [{f.get('severity')}] {f.get('title','')[:70]}")
