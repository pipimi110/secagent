"""Verify each vulnerability concept against actual source code to establish ground truth."""
import os, sys

ROOT = r'D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master'
OK = "[OK]"
FAIL = "[FAIL]"

def read_file(path):
    full = os.path.join(ROOT, path)
    if os.path.exists(full):
        with open(full, encoding='utf-8', errors='replace') as f:
            return f.readlines()
    return []

def check(name, checks):
    print(f"\n{'='*80}")
    print(f"  {name}")
    print(f"{'='*80}")
    all_pass = True
    for filepath, line_num, desc, expected in checks:
        lines = read_file(filepath)
        if line_num <= len(lines):
            actual = lines[line_num - 1].strip()
            status = OK if expected.lower() in actual.lower() else FAIL
            if status == FAIL:
                all_pass = False
            print(f"  {status} {filepath}:{line_num} -- {desc}")
            print(f"     Expected: ...{expected}...")
            print(f"     Actual:   {actual[:120]}")
        else:
            print(f"  {FAIL} {filepath}:{line_num} -- LINE NOT FOUND ({len(lines)} lines total)")
            all_pass = False
    return all_pass

results = {}

results["Stored XSS"] = check("1. Stored XSS (markup=none + |safe)", [
    ("app/wiki/views.py", 432, "POST body extracted", 'request.POST.get("body"'),
    ("app/wiki/views.py", 435, "Post created with markup=none", "markup = 'none'"),
    ("app/ydata/models.py", 258, "none branch exists", "elif self.markup == 'none'"),
    ("app/ydata/models.py", 260, "Markdown without safe_mode", "Markdown(extensions="),
    ("templates/wiki/post.html", 12, "Template uses |safe", "|safe"),
])

results["Reflected XSS"] = check("2. Reflected XSS (activation key in response)", [
    ("app/account/views.py", 102, "Key reflected unescaped", "% key"),
    ("app/account/urls.py", 8, "URL captures any string", "(?P<key>.+)"),
])

results["Command Injection"] = check("3. Command Injection (os.system)", [
    ("app/admin/views.py", 362, "os.popen whoami", "os.popen"),
    ("app/admin/views.py", 363, "os.system with % formatting", "os.system"),
    ("app/admin/views.py", 358, "Protected by delete_catalog perm only", "permission_required"),
])

results["Pickle RCE"] = check("4. Pickle Deserialization RCE", [
    ("app/sessions/backends/base.py", 98, "pickle.loads in decode", "pickle.loads"),
    ("app/sessions/models.py", 67, "pickle.loads in get_decoded", "pickle.loads"),
    ("settings.py", 79, "Hardcoded SECRET_KEY", "SECRET_KEY"),
])

results["CSRF Missing"] = check("5. CSRF Missing", [
    ("settings.py", 98, "MIDDLEWARE_CLASSES defined", "MIDDLEWARE_CLASSES"),
])
lines = read_file("settings.py")
csrf_found = any("csrf" in l.lower() and "middleware" in l.lower() for l in lines[97:110])
print(f"  {FAIL if not csrf_found else OK} CSRF middleware absent from MIDDLEWARE_CLASSES: {not csrf_found}")
results["CSRF Missing"] = results["CSRF Missing"] and not csrf_found

results["Open Redirect"] = check("6. Open Redirect (next parameter)", [
    ("app/account/views.py", 58, "GET next used in redirect", "request.GET.get('next')"),
    ("app/account/views.py", 60, "HttpResponseRedirect with next", "HttpResponseRedirect"),
])

results["DEBUG Disclosure"] = check("7. DEBUG=True Info Disclosure", [
    ("settings.py", 18, "DEBUG = True", "DEBUG = True"),
    ("urls.py", 59, "static.serve with show_indexes", "show_indexes"),
])

results["SECRET_KEY"] = check("8. Hardcoded SECRET_KEY", [
    ("settings.py", 79, "SECRET_KEY hardcoded", "SECRET_KEY"),
])

results["Weak Hash"] = check("9. Weak Password Hashing (SHA1 + MD5)", [
    ("app/account/models.py", 228, "SHA1 hashing", "sha_constructor"),
    ("app/account/models.py", 231, "5-char salt from random.random", "random()"),
    ("app/account/models.py", 243, "MD5 fallback branch", "md5"),
])

results["Unauth Endpoints"] = check("10. Unauthenticated Endpoints", [
    ("app/ylab/views.py", 37, "update_post_profile no decorator", "def update_post_profile"),
    ("app/ydata/views.py", 117, "download_attachment", "def download_attachment"),
])
ylab_lines = read_file("app/ylab/views.py")
has_auth_37 = any("login_required" in l or "permission" in l for l in ylab_lines[34:37])
print(f"  {FAIL if not has_auth_37 else OK} update_post_profile lacks auth decorator: {not has_auth_37}")
results["Unauth Endpoints"] = results["Unauth Endpoints"] and not has_auth_37

results["XML-RPC"] = check("11. XML-RPC Auth-only No Authorization", [
    ("lib/ylinux_xmlrpc.py", 60, "delete_all_topic function", "def delete_all_topic"),
    ("lib/ylinux_xmlrpc.py", 39, "has_auth only checks credentials", "def has_auth"),
])

results["IDOR"] = check("12. IDOR / Missing Ownership Check", [
    ("app/wiki/views.py", 448, "editPostAJAX function", "def editPostAJAX"),
    ("app/wiki/views.py", 447, "Has @login_required", "@login_required"),
])
wiki_lines = read_file("app/wiki/views.py")
func_body = ''.join(wiki_lines[447:470])
has_ownership = "post.user" in func_body and "request.user" in func_body and "!=" in func_body
print(f"  {FAIL if not has_ownership else OK} editPostAJAX lacks ownership check: {not has_ownership}")
results["IDOR"] = results["IDOR"] and not has_ownership

results["Path Traversal"] = check("13. Path Traversal in File Upload", [
    ("app/ydata/views.py", 78, "f.name concatenated into path", "f.name"),
    ("app/ydata/views.py", 82, "File written with unsanitized path", "open("),
])

results["Cookie Flags"] = check("14. Session Cookie Missing Security Flags", [
    ("app/sessions/middleware.py", 37, "set_cookie call", "set_cookie"),
])
sess_lines = read_file("app/sessions/middleware.py")
cookie_section = ''.join(sess_lines[35:45])
has_httponly = "httponly" in cookie_section.lower()
print(f"  {FAIL if not has_httponly else OK} HttpOnly flag missing: {not has_httponly}")
results["Cookie Flags"] = results["Cookie Flags"] and not has_httponly

results["Email Relay"] = check("15. Contact Form Email Relay", [
    ("app/home/views.py", 34, "contact function", "def contact"),
    ("app/home/views.py", 46, "send_mail called", "send_mail"),
])

results["User Enum"] = check("16. User Enumeration", [
    ("app/account/views.py", 72, "Distinct message for existing email", "Email"),
    ("app/account/views.py", 175, "Distinct message for non-existing email", "Email"),
])

results["Upload XSS"] = check("17. Upload Filename XSS", [
    ("app/ydata/views.py", 91, "Filename in script tag", "<script"),
    ("app/ylab/views.py", 33, "Filename in JS response", "AfterSubmit"),
])

results["Topic XSS"] = check("18. Topic.save_file XSS Path", [
    ("app/ydata/models.py", 190, "save_file function", "def save_file"),
    ("app/ydata/models.py", 195, "File write", ".write("),
])

results["Reset Token"] = check("19. Password Reset Token Predictable", [
    ("app/account/models.py", 361, "Activation key generation", "sha_constructor"),
    ("app/account/models.py", 363, "Short salt from random.random", "random()"),
])

results["AddUser PW"] = check("20. Admin AddUserForm Stores Plaintext Password", [
    ("app/admin/forms.py", 84, "AddUserForm save method", "def save"),
])
admin_lines = read_file("app/admin/forms.py")
save_body = ''.join(admin_lines[83:97])
has_set_pw = "set_password" in save_body
print(f"  {FAIL if not has_set_pw else OK} set_password() missing in AddUserForm.save(): {not has_set_pw}")
results["AddUser PW"] = results["AddUser PW"] and not has_set_pw

# Summary
print(f"\n{'='*80}")
print(f"  GROUND TRUTH VERIFICATION SUMMARY")
print(f"{'='*80}")
confirmed = sum(1 for v in results.values() if v)
total = len(results)
for name, passed in results.items():
    mark = "CONFIRMED" if passed else "UNCONFIRMED"
    print(f"  [{mark:>11}] {name}")
print(f"\n  Total: {confirmed}/{total} confirmed as real vulnerabilities")
print(f"  This is the baseline for recall calculation.")
