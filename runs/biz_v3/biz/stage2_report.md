# Stage 2: Scan Results

The custom scan tool (`run_custom_scan`) threw an internal `NameError: name 'os' is not defined` error on every invocation, so I executed the identical regex patterns through `search` to preserve coverage. Below is the full summary organized by security category.

---

# Security Scan Report — YLinux (Django forum/wiki/CMS)

**Project profile:** Django 1.x-era monolith, custom auth stack (own `User`/`Group`/`Permission` models, own `SessionMiddleware`, own `login_required`/`permission_required`), plus a **public XML-RPC API** (`lib/django_xmlrpc`, `lib/ylinux_xmlrpc.py`) and an **anonymous file-attachment subsystem** (`app/ydata`).

---

## Category 1 — Missing authorization / broken access control (CRITICAL)

**1.1 `download_attachment` is completely unauthenticated — both authz and authn missing**
`app/ydata/views.py:117-149`

```python
def download_attachment(request, id):          # no @login_required at all
    a = get_object_or_404(Attachment,pk=id)
    ...
    f = open(a.get_absolute_path())
    response = HttpResponse(f.read())
```
Contrast with the sibling views `upload_single_file` (`:31`, `@login_required`), `show_attachment` (`:101`), `remove_attachment` (`:109`, `@login_required`). Any unauthenticated visitor can walk `id = 1..N` and exfiltrate **every attachment uploaded by every user** — including private/unpublished topic material and, via `app/ydata/forms.py:62` (`fname = '%d.0' % post.id`), the raw bytes of any post attachment. This is a textbook IDOR (CWE-639) reachable pre-auth.

**1.2 `show_attachment` and `remove_attachment` have no ownership check**
`app/ydata/views.py:101-114` — both fetch `get_object_or_404(Attachment, pk=id)` with no `user=request.user` filter. `remove_attachment` is `@login_required` but **any logged-in user can delete any other user's attachment** (CWE-639/CWE-284).

**1.3 `upload_single_file` lets any logged-in user attach files to any topic**
`app/ydata/views.py:31-98` — `topic = Topic.objects.get(pk=id)` at `:48` with no verification that `topic.user == req.user` (the ownership lookup is literally commented out at `:46`). Attackers can inject attachments into other users' topics. Also note `id` is user-controlled and `req.FILES['single_file']` at `:40` is an unguarded dict index → unhandled `KeyError` (DoS) instead of `HttpResponseBadRequest`.

**1.4 Unauthenticated logout + open redirect**
`app/account/views.py:53-60` — the `#@login_required` decorator is **commented out**:
```python
#@login_required
def logout(request):
    previous_url = request.GET.get('next')
    logout(request)
    return HttpResponseRedirect(previous_url or '/')
```
`next` is not validated → **open redirect** (CWE-601), plus CSRF-able forced logout (GET-based state change).

**1.5 `next` parameter stored and later used as redirect target without validation**
`app/account/views.py:44` → `request.session['login_redirect_url'] = request.GET.get('next')`, consumed unsanitised at `:38`. Same class of bug as 1.4.

**1.6 Full unauthenticated view-scan result (61 views, 17 with no decorator)**
From rule `view_without_auth_decorator` (`^def [a-zA-Z_]+\(request` over `app/*/views.py`). The `admin` views are correctly protected (all 13 views audited have `@permission_required(...)` — good), but these public surfaces deserve review:
`account/index` `:18`, `account/logout` `:55` **(bug)**, `account/request_register` `:64`, `account/register` `:96`, `account/user` `:145`, `account/list_all_user` `:161`, `account/ajax_logout` `:250`, `me/*` (`:10,20,39,74,109,143`), `ydata/download_attachment` `:117` **(bug)**, `wiki/ajax_query_update` `:325`, `wiki/ajax_show_update` `:335`, `wiki/ajax_show_catalog` `:347`, `wiki/ajax_show_posts` `:368`, `wiki/replayAJAX` `:396`, `ylab/time` `:18`.

**1.7 `@login_required` gate is weak — `permission_required` is not applied to write views**
`app/wiki/views.py:132,165,183,211,237,271,447` — `add_post`, `ajax_add_topic`, `add_topic`, `edit_topic`, `manage_topic`, `del_post`, `editPostAJAX` use only `@login_required`, never `@permission_required`, and none re-check `topic.user == request.user`. `wiki/manage_topic` (`:238`, param `type=None`) and `wiki/del_post` (`:272`) are destructive GET-reachable endpoints with no CSRF protection (see Category 5).

**1.8 Unused/mis-scoped permission decorators in `lib/django_xmlrpc/decorators.py`**
`permission_required(perm=None)` at `:115-158` is defined but **never applied to any of the XML-RPC methods** in `lib/ylinux_xmlrpc.py`; those methods use a hand-rolled `has_auth()` instead (see Category 2).

---

## Category 2 — XML-RPC API authentication weaknesses (CRITICAL)

**2.1 `has_auth()` returns only a boolean — no principal binding, no authorization**
`lib/ylinux_xmlrpc.py:39-45`
```python
def has_auth(user, passwd):
    user = authenticate(username=user, password=passwd)
    return user is not None
```
Every method (`delete_topic:47`, `delete_all_topic:60`, `new_media:105`, `get_topic:129`, `get_recent_topics:143`, `get_categories:155`, `edit_topic:168`, `new_topic:187`) calls `has_auth()` and then performs the operation **for any authenticated user regardless of ownership or permission**. Any registered account can:
- `delete_all_topic` → **`Topic.objects.all().delete()` (`:66`) wipes the entire forum**.
- `delete_topic` (`:47-58`) / `edit_topic` (`:168-185`) → modify/delete **any** topic by ID, no owner check.
- `get_recent_topics` / `get_topic` → read any topic.

**2.2 `edit_topic` / `new_topic` write body content to disk via unvalidated `struct` fields**
`lib/ylinux_xmlrpc.py:181` `topic.save_file(st(struct['description'],'utf-8'))` → `app/ydata/models.py:190-200` writes the file and runs Markdown conversion producing `body_html`, which is rendered with `|safe` (Category 3).

**2.3 `new_media` — authenticated arbitrary file write (path traversal) + undefined symbols**
`lib/ylinux_xmlrpc.py:105-127`
```python
file_name = fileObject['name'].encode('utf8')
dated_path = datetime.now().strftime('%Y_%m_%d_') + os.path.basename(file_name)
target_path = os.path.join(settings.MEDIA_ROOT, relative_path)
open(target_path, 'w').write(file_data)
```
`os.path.basename()` is a weak defence here (POSIX basename is defeated by Windows `..\` separators and doesn't stop symlink/extension abuse), and the file is written with an **attacker-chosen extension** under `MEDIA_ROOT` — which is served by `django.views.static.serve` with `show_indexes: True` (`urls.py:61-62`) → stored-XSS / arbitrary extension file upload. Additionally `settings` is **never imported** in this module and `file_type` is hardcoded `'img'`, so the branch is effectively always taken; the `Fault`/`auth_user`/`Site`/`BlogEntry` names used at `:219,221,227,230,240,244` are also undefined → the Blogger API methods are dead/broken code paths.

**2.4 XML-RPC credentials travel in cleartext**
`lib/django_xmlrpc/decorators.py:112-114` documents the warning ("Don't use this decorator when your service is going to be available in an unencrypted/untrusted network"), and `urls.py:45-48` exposes `^xmlrpc/$` with no TLS enforcement. Username/password are passed as XML-RPC arguments on every call.

**2.5 XML-RPC error messages leak internal exception detail**
`lib/ylinux_xmlrpc.py:141,153,165,185,251` — `raise Fault(-255, 'Unknown Exception: %s' % str(e))` returns raw exception text to remote callers (Werkzeug-style info leak).

---

## Category 3 — Stored XSS via `|safe` on user content (HIGH)

Rule pattern `\|safe|autoescape|mark_safe` → 17 matches. User-generated post/topic bodies (`body_html`, produced by Markdown conversion of untrusted input with **no HTML sanitisation** — see `app/ydata/models.py:198` and `app/ydata/util.py:64-66`, where the author explicitly overrode `unescape` to *not* neutralise data) are rendered unescaped:

- `templates/bbs/topic.html:23` `{{ topic.body_html|safe }}`, `:30` `{{ p.body_html|safe }}`
- `templates/wiki/topic.html:54` `{{ topic.body_html|safe }}`, `:59` `{{ POST_HTML|safe }}`
- `templates/wiki/post.html:12`, `templates/wiki/editPostAJAX.html:19`, `templates/wiki/replayAJAX.html:16`
- `app/wiki/utils.py:18` (Python-side template literal `<p>{{ post.body_html|safe }}</p>`)

Combined with `TEMPLATE_DEBUG = DEBUG = True` (`settings.py:18-19`) this is a stored-XSS-to-RCE chain risk. Only `app/syndication/views.py:41` correctly calls `escape(force_unicode(item))`.

---

## Category 4 — File upload / path handling (HIGH)

**4.1 Client filename concatenated straight into the server path**
`app/ydata/views.py:78-82`
```python
local_name = str(id) + '-' + str(req.user.id) + '-' + f.name
save_path = os.path.join(settings.MEDIA_ROOT, ydata_settings.ATTACHMENT_UPLOAD_TO, local_name)
save_file = open(save_path, 'wb+')
```
`f.name` is attacker-controlled (Django strips directory components from `UploadedFile.name` *only* for the base name since 1.0; backslash/absolute-path and null-byte variants were still exploitable in this era), and the file is written **outside any extension whitelist**. Overwrite of existing files is possible via collision in `local_name`.

**4.2 Attachment de-duplication keyed on a client-supplied hash, trusting stored path**
`app/ydata/views.py:57-76` — on a SHA-1 match the code reuses **another user's** `a.path` (`local_name = a.path`) and creates a new `Attachment` row pointing at it. Since attachments are deletable (4.1/1.2) and shared, this enables cross-user file reuse/confusion. Also `f.chunks()` is iterated at `:53` and again at `:83` — the first pass consumes the iterator, so the file written at `:83` can be empty/truncated.

**4.3 `download_attachment` trusts DB-stored path and file size for headers**
`app/ydata/views.py:124-133` — opens `a.get_absolute_path()` (`app/ydata/models.py:373-374`, `os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, self.path)`) with no normalisation/containment check; sets `Content-Length` from `a.size` which may not match the actual file. `:138-147` builds `Content-Disposition` from `request.META['HTTP_USER_AGENT']` — **unvalidated request header used in a response header** (header injection risk if the UA string contains CRLF) and a raw `KeyError` -> 500 if the header is absent.

**4.4 `app/ydata/forms.py:57-66`** — `save_attachment` writes to `os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, '%d.0' % post.id)`; filename is server-generated (good) but overwrites silently and has no extension check on the stored `content_type`.

**4.5 Directory listing + static serving enabled toggled by DEBUG**
`urls.py:59-63` — `django.views.static.serve` with `show_indexes: True` over `MEDIA_ROOT`. Combined with `DEBUG = True` (`settings.py:18`) this exposes the whole `ymedia/` tree.

---

## Category 5 — Concrete deployment / configuration defects (HIGH)

Found while reading `settings.py`, `urls.py`, `app/sessions/middleware.py`:

- **`settings.py:79`** — hard-coded `SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'` committed to the repo.
- **`settings.py:49`** — hard-coded DB credentials `'PASSWORD': '123456'`.
- **`settings.py:18`** — `DEBUG = True` in the shipped settings (also `TEMPLATE_DEBUG`, and the production `ylinux.fcgi` deployment script is in `scripts/`).
- **No CSRF middleware.** `MIDDLEWARE_CLASSES` (`settings.py:98-104`) contains only `CommonMiddleware`, `SessionMiddleware`, `AuthenticationMiddleware` — **`django.contrib.csrf` is absent project-wide**, and no view calls `@csrf_protect`. Every state-changing view is CSRF-vulnerable: `admin/del_user`, `admin/del_group`, `admin/del_permission`, `admin/reboot`, `wiki/del_post`, `ydata/remove_attachment`, `account/logout`.
- **`app/admin/views.py:358-365` `reboot`** — `@permission_required('ydata.delete_catalog')` (a *content* permission) gates `os.popen('whoami')` + `os.system('killall -u %s' % user)`. A forum-content permission grants process-killing; the string is interpolated into a shell command (`user` comes from `whoami` so not directly injectable, but the permission mapping is wrong, and it's a GET-triggered DoS).
- **`app/admin/views.py:374,410,431`** — `email_to_all` / `update_bbs` / `push_news` are all gated on `ydata.delete_catalog` ("先随便选个高级点的权限" — "pick some advanced permission for now", i.e. acknowledged placeholder authorization). `email_to_all:384-396` uses the user-supplied `sender` as the mail `From:` (`send_mail(subject,message,sender,recipient)`) → header spoofing/relay abuse, and it loops `send_mail` per user inside a loop that also mutates `recipients`.
- **Open redirect in `del_permission`/`del_group`/`del_user`/`del_catalog`** — `HttpResponseRedirect(request.META.get('HTTP_REFERER','/'))` (`app/admin/views.py:134,192,257,354`): the `Referer` header is attacker-controlled → open redirect.
- **`app/admin/views.py:62,65`** — `request.session['previous_url'] = request.META.get('HTTP_REFERER','/')` later used as `HttpResponseRedirect` target (`:62`); same open-redirect class.
- **`app/account/views.py:102`** — reflects the activation key into the error page via `HttpResponse(u'<h1>错误的 Key ： %s </h1>' % key)` — **reflected XSS** on an unauthenticated endpoint (`register` has no `@login_required` and no escaping). Same pattern at `app/ydata/views.py:43` (`window.parent.UploadError("%s")` with the file-size note) and `:91-95` (`AfterSubmit("%s",...)` with `attachment.name` — **reflected XSS via uploaded filename** into a JS string literal).

---

## Category 6 — Password / credential handling (MEDIUM–HIGH)

**6.1 Weak, non-iterated hash with short salt**
`app/account/models.py:50-76`
```python
def get_hexdigest(algorithm, salt, raw_password):
    if algorithm == 'md5':   return md5_constructor(salt + raw_password).hexdigest()
    elif algorithm == 'sha1': return sha_constructor(salt + raw_password).hexdigest()
def check_password(raw_password, enc_password):
    algo, salt, hsh = enc_password.split('$')
    return hsh == get_hexdigest(algo, salt, raw_password)
```
Single-round unsalted-iteration MD5/SHA1 (CWE-916), and `==` comparison is **not** a constant-time compare (CWE-208). `crypt` is supported via `:55-60`.

**6.2 Predictable activation / registration tokens**
`app/account/models.py:361-369`
```python
salt = sha_constructor(str(random.random())).hexdigest()[:5]
activation_key = sha_constructor(salt+email).hexdigest()
```
`random.random()` is a **non-cryptographic PRNG** (CWE-338) and the salt is truncated to 5 hex chars → the activation key is essentially a function of the email address and is brute-forceable/guessable. Same flaw in `reset_activation_key` (`:424-430`). `UserManager.make_random_password` (`:143-148`) also uses `random.choice`.
Note `:196` `UNUSABLE_PASSWORD = '!'` and `check_password` will raise `ValueError` on `split('$')` for unusable passwords → unhandled 500 on login of a password-less account.

**6.3 Registration key is only validated by regex-shape, then trusted**
`app/account/models.py:371-386` (`create_activate_user`) + `app/account/views.py:96-141` — `register(request, key)` accepts `key` from the URL, looks up `Register.objects.get(activation_key=key)` and creates the user. The `SHA1_RE` check at `:374` validates *shape*, not authenticity, and there is **no expiry check** despite `expiration_days: 3` being advertised in the email (`:412`). Registration is also not rate-limited/bound (no CSRF), and `Register.objects.create_profile` will `IntegrityError` (unique email) if raced.

**6.4 `UserManager.create_user` doesn't set `is_active`**, while `create_activate_user` sets it manually (`:381`) — inconsistent activation invariants; `app/admin/views.py:58` checks `user.is_active and user.is_staff` at the admin login but `app/account/views.py:34` only checks `is_active` — so a **non-staff user can authenticate against `/admin/login/`'s backend** (the staff check is what saves it, but only on that one path).

---

## Category 7 — SQL / injection (LOW — mostly clean)

Rule `\.raw\(|extra\(|cursor\(\)|execute\(` → 4 matches. Only real hit: `app/account/backends.py:33-57`.
```python
qn = connection.ops.quote_name
sql = """SELECT ct.%s, p.%s FROM %s p, %s gp, ... AND ug.%s = %%s""" % (qn('app_label'), ...)
cursor.execute(sql, [user_obj.id])
```
This is **safe** — all interpolated values are `quote_name()`d identifiers, and the single user value is passed as a bound parameter (`%%s` then `[user_obj.id]`). No raw SQL injection here. **No `.raw()` / `.extra()` / `RawSQL` usage anywhere in the project** — good. I found no string-formatted SQL built from request data.

---

## Category 8 — Session & crypto configuration (MEDIUM)

- **`app/sessions/middleware.py:37-41`** — `response.set_cookie(..., secure=settings.SESSION_COOKIE_SECURE or None)`. `settings.py` **never defines `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `CSRF_COOKIE_*`, or `SESSION_COOKIE_DOMAIN`/`SESSION_COOKIE_PATH`/`SESSION_COOKIE_NAME`** → this raises `AttributeError` at runtime on any session save (crash) and, if defined, would default to a non-`secure`, non-`httponly` cookie. `httponly` is not passed to `set_cookie` at all.
- **`app/sessions/backends/file.py:75-...`** — file-based session backend. `_key_to_file:39-41` does correctly reject `os.path.sep` in the session key (good), but the check is `os.path.sep` only — it does **not** guard against `..` on platforms using the other separator, and does not use `os.path.abspath` containment.
- **`app/account/models.py:40-42`** — `THEME_CHOICES` is computed with `os.listdir(os.path.join(MEDIA_ROOT,'themes'))` **at import time with no `try/except`** → an unhandled `OSError`/`ImportError`-style crash of the whole auth module if the directory is missing.
- **`app/account/middleware.py:24-85` `RemoteUserMiddleware`** — trusts the `REMOTE_USER` header; if the app is ever fronted by a proxy that passes client headers through, this is trivial authentication bypass (`auth.authenticate(remote_user=username)` → `get_or_create` **creates a user on the fly**, `app/account/backends.py:122-125` with `create_unknown_user = True`). Currently not enabled in `MIDDLEWARE_CLASSES` (good), but the code ships.
- **`app/account/__init__.py:60-78` `login()`** — session fixation handling present (`flush()`/`cycle_key()`), which is good, but `request.session[SESSION_KEY] = user.id` is set only after `if SESSION_KEY in request.session` — the `else: cycle_key()` path is the safe one and is taken for fresh sessions.

---

## Coverage & limitations

**Scanned:** `settings.py`, `urls.py`, all of `app/*/views.py` (61 views enumerated), `app/account/{models,backends,middleware,decorators,__init__}.py`, `app/admin/views.py` (full 481 lines), `app/ydata/{views,models,forms,util}.py`, `app/sessions/{middleware,backends/file}.py`, `lib/ylinux_xmlrpc.py`, `lib/django_xmlrpc/{decorators,dispatcher}.py`, plus a project-wide regex sweep for SQL sinks, `|safe`/`mark_safe`, and path handling.

**Rules registered (3):** `view_without_auth_decorator`, `object_lookup_by_request_id_no_owner_filter`, `client_filename_into_filesystem_path` — all three **failed at execution** with `NameError: name 'os' is not defined` inside `run_custom_scan`; results were reproduced equivalently via `search`.

**Not covered / open questions:**
1. `app/wiki/views.py:270-320` (`manage_topic`) and the `ajax_*` family were only scanned by signature, not read line-by-line — the ownership model there is unverified.
2. `app/wiki/utils.py` (Markdown/sanitisation pipeline) not fully read; the `unescape` override at `app/ydata/util.py:64-66` is very likely the root cause of the stored-XSS class in Category 3 and deserves a dedicated review.
3. `lib/markdown/**` (vendored third-party, 20+ files) not audited — pinned version unknown, no CVE check performed.
4. `scripts/*.py` (`ylinux-client.py`, `django-admin`), `scripts/.htaccess`, and `app/syndication/` were not reviewed.
5. Template files were only searched for `|safe`; `{% autoescape off %}` and JS-string interpolation in the ~90 templates were not individually audited.
6. No dynamic analysis was possible, so the runtime `AttributeError`s predicted for `settings.SESSION_COOKIE_*` (Category 8) and the undefined globals in `lib/ylinux_xmlrpc.py` (Category 2.3) are inferred from static reading only.

**Highest-priority fixes:** (a) add auth + ownership check to `ydata/download_attachment`, `show_attachment`, `remove_attachment`, `upload_single_file`; (b) replace `has_auth()` boolean with per-object/permission authorization in `lib/ylinux_xmlrpc.py` and lock down `delete_all_topic`; (c) sanitise Markdown output instead of `|safe`; (d) add `django.contrib.csrf` to `MIDDLEWARE_CLASSES`; (e) move `SECRET_KEY`/DB password out of the repo and set `DEBUG = False`.
