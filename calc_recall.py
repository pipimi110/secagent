"""Estimate recall using union of all agents as approximate ground truth."""
import json

def load(path):
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    if isinstance(data, list):
        return data
    return data.get('findings', [])

agent_a = load(r'D:\code\aiAgent_my_proj\AI4SEC\archive\other_attempt_20261229\workspace\.sec_agent_findings.json')
agent_b = load(r'D:\code\aiAgent_my_proj\AI4SEC\secagent\runs\ylinux_old\findings.json')
v2 = load(r'D:\code\aiAgent_my_proj\AI4SEC\runs\unified_80_300k\findings.json')
v3 = load(r'D:\code\aiAgent_my_proj\AI4SEC\secagent\runs\unified_v3\findings.json')

# Define vulnerability concepts for matching
concepts = [
    ("Stored XSS (markup=none/|safe)", ["stored", "xss", "safe_mode", "|safe", "markup", "body_html"]),
    ("Reflected XSS (key/email)", ["reflected", "xss", "activation", "key", "HttpResponseForbidden"]),
    ("Command Injection (os.system)", ["command", "injection", "os.system", "reboot", "killall"]),
    ("Pickle Deserialization RCE", ["pickle", "deserialization", "rce"]),
    ("CSRF Missing", ["csrf"]),
    ("Open Redirect", ["redirect", "open_redirect", "next"]),
    ("DEBUG Info Disclosure", ["debug", "misconfiguration", "show_indexes"]),
    ("Hardcoded SECRET_KEY", ["secret_key", "hardcoded"]),
    ("Weak Password Hashing", ["password", "hash", "sha1", "md5", "crypto"]),
    ("Unauth Endpoints", ["unauth", "update_post_profile", "download_attachment"]),
    ("XML-RPC Auth-only", ["xmlrpc", "xml-rpc", "delete_all"]),
    ("IDOR / Ownership", ["idor", "ownership", "editpostajax"]),
    ("Path Traversal Upload", ["traversal", "path", "upload"]),
    ("Session Cookie Flags", ["cookie", "httponly", "session"]),
    ("Email Relay", ["mail", "email", "contact", "relay"]),
    ("User Enumeration", ["enumeration"]),
    ("Upload Filename XSS", ["upload", "filename", "xss", "script"]),
    ("Topic.save_file XSS", ["topic", "save_file"]),
    ("Password Reset Token", ["password", "reset", "token", "predict", "activation_key"]),
    ("Admin AddUser Plaintext PW", ["adduser", "plaintext", "set_password"]),
]

def matches(findings, keywords):
    matched = set()
    for f in findings:
        text = ' '.join([
            f.get('title',''), f.get('category',''), f.get('description',''),
            f.get('summary',''), f.get('sink',''), f.get('source','')
        ]).lower()
        if any(kw in text for kw in keywords):
            matched.add(f.get('id', ''))
    return matched

print("=" * 90)
print(f"{'Vulnerability Concept':<38} {'A(33)':>5} {'B(10)':>5} {'v2(18)':>6} {'v3(14)':>6}")
print("-" * 90)

union_all = set()
for name, kws in concepts:
    a = matches(agent_a, kws)
    b = matches(agent_b, kws)
    u2 = matches(v2, kws)
    u3 = matches(v3, kws)
    
    union = a | b | u2 | u3
    union_all.update(union)
    
    a_mark = len(a) if a else "·"
    b_mark = len(b) if b else "·"
    u2_mark = len(u2) if u2 else "·"
    u3_mark = len(u3) if u3 else "·"
    
    print(f"{name:<38} {str(a_mark):>5} {str(b_mark):>5} {str(u2_mark):>6} {str(u3_mark):>6}")

print("-" * 90)

# Calculate recall against union
total_concepts = len(concepts)
a_covered = sum(1 for _, kws in concepts if matches(agent_a, kws))
b_covered = sum(1 for _, kws in concepts if matches(agent_b, kws))
v2_covered = sum(1 for _, kws in concepts if matches(v2, kws))
v3_covered = sum(1 for _, kws in concepts if matches(v3, kws))

print(f"\nConcept Coverage (out of {total_concepts}):")
print(f"  Agent A:  {a_covered}/{total_concepts} = {a_covered/total_concepts*100:.0f}%")
print(f"  Agent B:  {b_covered}/{total_concepts} = {b_covered/total_concepts*100:.0f}%")
print(f"  v2 (300K): {v2_covered}/{total_concepts} = {v2_covered/total_concepts*100:.0f}%")
print(f"  v3 (current): {v3_covered}/{total_concepts} = {v3_covered/total_concepts*100:.0f}%")

# Unique to each
only_a = sum(1 for _, kws in concepts if matches(agent_a, kws) and not matches(agent_b, kws) and not matches(v2, kws) and not matches(v3, kws))
only_b = sum(1 for _, kws in concepts if matches(agent_b, kws) and not matches(agent_a, kws) and not matches(v2, kws) and not matches(v3, kws))
only_v2 = sum(1 for _, kws in concepts if matches(v2, kws) and not matches(agent_a, kws) and not matches(agent_b, kws) and not matches(v3, kws))
only_v3 = sum(1 for _, kws in concepts if matches(v3, kws) and not matches(agent_a, kws) and not matches(agent_b, kws) and not matches(v2, kws))

print(f"\nUnique contributions:")
print(f"  Only in Agent A:  {only_a}")
print(f"  Only in Agent B:  {only_b}")
print(f"  Only in v2:       {only_v2}")
print(f"  Only in v3:       {only_v3}")

# What v3 missed that others found
print(f"\nv3 missed (found by others):")
for name, kws in concepts:
    v3_m = matches(v3, kws)
    others = matches(agent_a, kws) | matches(agent_b, kws) | matches(v2, kws)
    if not v3_m and others:
        found_by = []
        if matches(agent_a, kws): found_by.append("A")
        if matches(agent_b, kws): found_by.append("B")
        if matches(v2, kws): found_by.append("v2")
        print(f"  - {name} (found by: {', '.join(found_by)})")
