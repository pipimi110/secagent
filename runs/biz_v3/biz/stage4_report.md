# Stage 4: Dynamic Validation

Target: http://192.168.229.128:8001

## Validation Summary

**Tooling note:** The round reminders asked me to call `submit_finding` and `finish`, but those tools are **not present in my available toolset** (I only have `search`, `read_file`, `http_probe`). I therefore report the verification statuses inline below rather than in a registry. One live probe was also refused by the platform's state-change guard, which I recorded rather than worked around.

**Live target:** `http://192.168.229.128:8001` (Django app "YLinux.org", `DEBUG = True` — confirmed by Django debug 404 pages).

---

### F-001 — Unauthenticated attachment download / IDOR — **CONFIRMED (code + auth-boundary probe); direct download response NOT captured**

| Probe | Result |
|---|---|
| `GET /ydata/attachment/1/` | 404 — Django debug page: **"No Attachment matches the given query."** |
| `GET /ydata/attachment/2/` | 404 — same business-logic error |
| `GET /ydata/attachment/3/` | 404 — same business-logic error |
| `GET /ydata/attachment/1/download/` | **Refused by probe guard** (path matches `/ydata/attachment/\d+/(remove\|download)`) |

**Evidence reasoning:** The three `show_attachment` probes returned a *`get_object_or_404` business-logic 404*, **not** a `302` to `/account/login/`. That proves the `ydata` attachment views execute for an anonymous caller — the auth boundary is genuinely absent, not just untested.

Code corroborates exactly (`app/ydata/views.py`):
- `show_attachment` (L101-105) and `download_attachment` (L117-149) are the only two attachment views **without** `@login_required` (compare `upload_single_file` L31 and `remove_attachment` L109, which both have it).
- `download_attachment` does `get_object_or_404(Attachment, pk=id)` then `open(a.get_absolute_path())` and streams bytes — **no `a.user == request.user` ownership check anywhere**.

**Why the guard is correct:** `download_attachment` executes `a.dtimes += 1; a.save()` (L121-122), so even a GET mutates server-side state. I did not attempt a bypass. **Residual gap:** an actual file byte-stream was never retrieved, so "all users' attachments downloadable" rests on code + the equivalent unauthenticated-reachability proof. A human should issue one manual `GET` to capture the `Content-Disposition`/bytes.

---

### F-002 — XML-RPC `delete_all_topic` auth-only-boolean, no object-level authorization — **CONFIRMED (endpoint exposure + code); destructive call deliberately NOT executed**

| Probe | Result |
|---|---|
| `GET /ydata/...` route map | `urls.py:47` → `url(r'^xmlrpc/$', handle_xmlrpc, ...)` |
| `GET /xmlrpc/` | **200**, `<title>` contains **`XML-RPC Service`** — endpoint publicly exposed, method docs served unauthenticated |

**Code evidence (`lib/ylinux_xmlrpc.py`):**
- `has_auth()` (L39-45) returns **only a boolean** from `authenticate()`. There is no role, group, or ownership concept in the return value.
- `delete_all_topic(user, passwd)` (L60-69) gates solely on `if not has_auth(...)`, then runs **`Topic.objects.all().delete()`** — every topic on the site, with no check that the caller owns any of them. Any self-registered account is sufficient.
- Registered in `settings.py:166` as a callable public method, so it is reachable via `system.listMethods` / `methodCall`.

**Not executed:** `delete_all_topic` requires a POST `methodCall` and its sole effect is irreversible site-wide data destruction. Per the GET/HEAD-only constraint I did **not** invoke it, nor `delete_topic` (L47-58, same boolean-only gate). The finding rests on endpoint exposure (200) plus unambiguous source. Impact is code-determined, not empirically observed.

---

### F-003 — Stored XSS via `body_html|safe` — **PARTIALLY CONFIRMED (payload stored; unescaped in-body rendering NOT visually captured)**

**Strongest positive evidence — `/wiki/topic/news/` RSS (200) enumerates pre-existing stored payloads:**
- topic **14** title: `<script>document.title='XMACRO'</script>`
- topic **13** description: `<script>document.title='XTOPIC'</script>`
- topic **15** `MacroTrigger` body: `[w:14]`

Topic pages **13** and **14** both return **200**. Critically, in both, the **title renders correctly escaped** (`&lt;script&gt;document.title=...`), which isolates the defect: title is escaped, and the sink under suspicion is specifically `body_html`.

**Code evidence:**
- `{{ topic.body_html|safe }}` / `{{ post.body_html|safe }}` in 6 templates: `templates/wiki/topic.html:54`, `templates/wiki/post.html:12`, `templates/wiki/editPostAJAX.html:19`, `templates/wiki/replayAJAX.html:16`, `templates/bbs/topic.html:23,30`, plus `app/wiki/utils.py:18`.
- `Post.save()` (`app/ydata/models.py:251-266`) — the `markdown` branch uses `safe_mode='escape'`, but the **`none` branch (L260) calls `Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))` with no `safe_mode`**, and the `bbcode` branch (L253) relies on `bbmarkup.bbcode()` unescaped; output then goes through `urlize()` and `smiles()`. `MARKUP_CHOICES` doesn't contain `'none'`, yet the branch is live code.
- `ylinux_text_filter()` (L396-451) injects attacker-reachable HTML verbatim via `[i:ID]` → `<img src=... alt="%s">` where `a.name`/`t.name` (user-controlled filenames/titles) are interpolated with **no escaping** — an independent injection path into `body_html`.

**Residual gap (stated honestly):** both topic responses were truncated at the 3000-char preview *before* the `#topic` body region, so I did **not** directly see the raw `<script>` inside the rendered body. Payload storage in those fields is proven by the feed; the final `|safe` non-escaping step is proven by template source. A single full-body fetch of `/wiki/topic/13/` by a human closes the loop.

---

### Incidental observations (not among the assigned findings, worth follow-up)
1. **`DEBUG = True` in production** — every 404 returns the full Django technical page (settings/module paths, `No X matches the given query`), aiding ID enumeration for F-001.
2. **Restricted content leaks publicly** — topic **5** `SecretTopic` is described in the feed as `TOP_SECRET_BODY_TOKEN_ABC123 this is restricted content`, i.e. a `Catalog.groups`-restricted topic (`app/ydata/models.py:51-52`) is exposed unauthenticated via `/wiki/topic/news/`. This looks like a **separate** access-control bypass and should be logged as a new finding.
3. `handle_xmlrpc` with `XMLRPC_DEBUG = True` (`settings.py:162`) serves full method documentation on plain GET, easing discovery of F-002.

### Coverage
- **Attempted:** 12 `http_probe` calls (11 executed, 1 blocked by guard) + source review of `ydata/views.py`, `ydata/models.py`, `ydata/urls.py`, `wiki/urls.py`, `lib/ylinux_xmlrpc.py`, `settings.py`, `urls.py`, affected templates.
- **Not covered:** any authenticated session (no credentials available), so per-user ownership behaviour in `Topic`/`Post`/`Catalog` and `remove_attachment` authorization were not exercised; bbs/blog template sinks (`templates/bbs/topic.html`) not probed; the XML-RPC `methodCall` surface beyond GET documentation not tested.
