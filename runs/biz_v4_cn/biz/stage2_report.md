# 阶段二：规则扫描结果

我再次说明：我这边没有 `submit_finding` / `finish` / `finish_review` 这些工具，我的工具集只有 `list_files` / `search` / `read_file` / `compile_rule` / `run_custom_scan`。因此无法登记发现或结束流程；下面给出本次核实后的最终结构化结果摘要。

---

# 扫描结果最终摘要（第二轮补充核实后）

## 0. 覆盖范围

**本轮新完整阅读**：`app/admin/forms.py`(174行全文)、`app/home/urls.py`、`app/bbs/urls.py`、`app/blog/urls.py`、`app/wiki/urls.py`、`app/ydata/urls.py`、`app/ylab/urls.py`、`app/me/urls.py`、`app/admin/urls.py`、`urls.py`、`settings.py`(220行全)、`app/account/{views.py,models.py,forms.py,backends.py,decorators.py,tokens.py,middleware.py,context_processors.py}`、`app/wiki/views.py`(467行全)、`app/wiki/utils.py`、`app/ydata/{views.py,models.py,forms.py,util.py,settings.py}`、`app/ylab/views.py`、`app/me/views.py`、`app/bbs/views.py`、`app/blog/views.py`、`app/home/{views.py,views.forms.py}`、`app/sessions/{middleware.py,models.py,backends/base.py,backends/db.py,backends/cache.py,backends/cached_db.py,backends/file.py}`、`lib/ylinux_xmlrpc.py`(252行全)、`lib/django_xmlrpc/views.py`、`ymedia/js/ylinux.js`、`scripts/{ylinux.fcgi,.htaccess}`。

**仍未逐行读**：`lib/markdown/*`(仅依赖其 `safe_mode` 默认值结论)、`app/syndication/feeds.py`(确认本项目实际 import 的是 `syndication.views.Feed`，`feeds.py` 无引用 → 死代码)、`templates/` 剩余 60+ 模板(已用规则全量扫 `\|safe` 得 8 处)、`app/admin/forms.py:160-174`、`app/me/views.py:160-188`。

---

## A. 认证与口令（本轮深化）

| 项 | 位置 | 结论 |
|---|---|---|
| 口令散列 | `account/models.py:228-234` | `salt = get_hexdigest('sha1', str(random.random()), str(random.random()))[:5]` —— 仅 5 位十六进制盐(≈2^20) + `random.random()` 非密码学随机；`algo` 固定 `sha1` |
| 非常量时间比较 | `account/forms.py` 引用的 `check_password`（`account/models.py:250`） | 用 `==` 比较摘要 |
| 旧 md5 自动升级 | `account/models.py:243-249` | `'$' not in self.password` → 用无盐 md5 校验，成功后 `set_password+save`（写库副作用位于认证路径） |
| 后端不校验 is_active | `account/backends.py:19-25` | `ModelBackend.authenticate` 仅 `check_password`；`is_active` 判断分散在 `account/views.py:34`、`:238`、`admin/views.py:58`、`forms.py:87` —— 任何新调用点遗漏即未激活账号登录 |
| **NEW 提权链** | `admin/forms.py:79,103` `AddUserForm/EditUserForm` Meta `fields` 含 `is_staff`/`is_active`/`is_superuser`/`groups`/`user_permissions`；配合 `admin/views.py:233` `@permission_required('account.edit_user')` → `edit_user` | **任何拥有 `account.edit_user` 的非超级用户可把自己（或他人）改为 `is_superuser=True`，或直接挂任意权限/组** → 水平+垂直提权至 root。`EditUserForm.save()`（`:112-120`）无条件写这三个布尔字段 |
| **NEW 弱随机激活/重置 key** | `account/models.py:364,427` `sha_constructor(str(random.random())).hexdigest()[:5]` 作盐 | 与口令同源弱随机 |
| 激活 key 冲突/复用 | `account/models.py:394-396` | `email` 有 `unique=True`，但 **`activation_key` 无 unique/index**；`create_activate_user`( `:374-386`) 用 `SHA1_RE` 校验后 `self.get(activation_key=...)` 取第一条 → key 碰撞时命中他人记录 |
| **ACTIVATED 哨兵** | `account/models.py:383` `profile.activation_key = self.model.ACTIVATED`(= `"ALREADY_ACTIVATED"`, `:392`) | 激活后不删除 Register 行，改为写入固定哨兵串；`Register.objects.get(activation_key=key)`（`account/views.py:100`）理论上可被 `key="ALREADY_ACTIVATED"` 命中，从而**用已激活记录重新走注册流**（受 `sha1_re` 校验拦截，见 `create_activate_user:374`，故实际不可利用，属逻辑缺陷） |

---

## B. 密码重置（本轮确认，最高危之一）

- `account/views.py:182-187`：`Register.objects.get(email=email)` → `register.reset_activation_key()`（`models.py:424-430`，`sha1(5位弱盐 + email)`）→ 拼进 `account/views.py:191` 硬编码 `http://ylinux.org/account/password/reset/%s`。
- `account/views.py:205-219`：`Register.objects.get(activation_key=key)` 命中即取 `User.objects.get(email=register.email)` → `SetPasswordForm` → `form.save()` 改密。**无时间戳、无过期、无一次性标记**：重置后 `activation_key` 不变，链接**可无限次重放**。
- **关键补充确认**：`account/tokens.py:66` 的 `default_token_generator`（带 `PASSWORD_RESET_TIMEOUT_DAYS` 校验的一次性 token）**只被 `account/forms.py:120` 的 `PasswordResetForm.save()` 形参引用**，而 `PasswordResetForm`（`forms.py:106-143`）**在整个项目中从未被实例化或 import**（全库 search 确认仅定义处出现）→ tokens.py 整体为死代码。
- `tokens.py:37` 引用 `settings.PASSWORD_RESET_TIMEOUT_DAYS`，而 `settings.py` **未定义**该值 → 若该路径被启用会 AttributeError。
- 另：`account/views.py:213` 把 `register.email` 用 `%s` 直接拼进 `HttpResponseForbidden` → 反射型 XSS（`:208` 的 `% key` 同）。

---

## C. 会话与反序列化（本轮确认 RCE 链）

- `sessions/backends/base.py:86-102`：`encode` = `base64(pickle + md5(pickle+SECRET_KEY))`；`decode` 校验 md5 后 `pickle.loads`。`sessions/models.py:13-19,60-71` 同一实现（`Session.get_decoded`）。
- `settings.py:79` `SECRET_KEY` **硬编码**、`settings.py:18 DEBUG=True` → md5 校验可自助计算 → **构造任意 pickle 载荷 → `pickle.loads` RCE**。
- 会话 key 生成 `base.py:141-143` 亦为 `md5(randrange + pid + time.time() + SECRET_KEY)` → 知道 SECRET_KEY 后可推算/预测（`time`/`pid` 熵有限）。
- `sessions/middleware.py:37-41` `set_cookie(... `**无 `httponly`，`secure=settings.SESSION_COOKIE_SECURE or None`（settings 未定义该值）**。
- `sessions/middleware.py:10` `import_module(settings.SESSION_ENGINE)`，但 `settings.py` **无 `SESSION_ENGINE`** 且 `django.contrib.sessions` 在 `INSTALLED_APPS` 被注释（`:136`）→ 自研 SessionMiddleware 会尝试导入未安装的 `django.contrib.sessions.backends.db`。
- `sessions/backends/db.py:19-21` Load 路径 `except (Session.DoesNotExist, SuspiciousOperation): self.create(); return {}` → **篡改检测失败被静默吞掉并重建空会话**（不会报错，仅登出）。
- `sessions/backends/file.py:39-41` 有 `os.path.sep in session_key` 目录穿越防护（已确认）。
- **NEW 第二收发序列化/RCE 面**：`account/__init__.py:89-100` `get_user()` 取 `request.session[BACKEND_SESSION_KEY]` → `load_backend(backend_path)`（`:12-29`）执行 `import_module(module)` + `getattr(mod, attr)`。若 session 可控（见上），可指定任意模块路径 → 与 SECRET_KEY 硬编码串联。

---

## D. 授权 / 越权（本轮逐条确认）

| 位置 | 结论 |
|---|---|
| `wiki/views.py:447-467` `editPostAJAX` | **仅 `@login_required`，无 `post.user != request.user` 校验**（对比兄弟函数 `edit_topic:217`、`manage_topic:242`、`del_post:277` 均有）→ 任意登录用户可改任意 `Post.body`，且 `post.save()` 走原 markup 分支 |
| `wiki/views.py:396-444` `replayAJAX` | 无 `@login_required` 装饰器（`:394` 已注释），靠函数内 `:399` 手写 `if not request.user.is_authenticated()`；POST 分支 `:423` 有 `has_access` 校验 ✓；POST 时硬编码 `markup='none'`（`:435`）→ XSS |
| `ydata/views.py:109-114` `remove_attachment` | `@login_required` + `get_object_or_404` 但**无所有权校验，且函数体只 `return {'attachment': a}` 不删除**（功能缺失 + 越权读附件元数据） |
| `ydata/views.py:117-149` `download_attachment` | **完全无鉴权、无 `has_access`** → 任意人可按 id 下载任意附件；`:121-122` 每次下载 `a.dtimes += 1; a.save()`（写入副作用） |
| `ydata/views.py:101-105` `show_attachment` | 无鉴权、无 ACL |
| `bbs/views.py:31-88`（`catalog/topic/post/catalog_forum`） | 全部无鉴权、无 `Catalog.has_access()` → 受限目录内容经 `/bbs/...` 按 id 直读（**与 wiki 侧同源数据，但 wiki 有 ACL 的写操作在 bbs 侧完全不设防**） |
| `blog/views.py:16-28` `homepage`、`me/views.py:20-188` 全系列 | 无鉴权；`me` 读出 `Post.user_ip` / `Topic` 全量（含 `recycled/hidden`） |
| `wiki/views.py:23-43,51-128,324-388` | `index`/`catalog`/`topic`/`post`/`ajax_*` 均无 `has_access` → 受限目录的 `hidden`/`recycled` 过滤只在部分查询（`:67`、`:357`）出现，`topic`/`post`/`ajax_show_posts`（`:371`）**直接按 id 取，不排除 hidden/recycled** → 隐藏/回收站内容可读 |
| `wiki/views.py:67,357` | 排除 `hidden/recycled`；但 `ajax_show_posts:371` `Post.objects.filter(topic=topicID, parent=None)` 无过滤 → 隐藏主题的帖子仍可读 |
| `ylab/views.py:24-34` `upload_single_file` | **无鉴权**、`req.FILES.values()[0]` 无大小/类型限制，只把结果拼进 `<script>` 回显（不落盘）→ 无鉴权反射 XSS + 资源滥用 |
| `ylab/views.py:37-48` `update_post_profile` | **无鉴权**，`Post.objects.all()` 全表遍历 `p.save()` → 匿名者可触发全表重写（每个 `save()` 还会走 `Post.save()` 重算 body_html） |
| `ylab/views.py:18-21` `time` | 无鉴权；反引号 `` `current` `` 求值 |
| `admin/views.py:250` `del_user` | `@permission_required('just_admin_can_delete')` —— 注释（`:248-249`）自称"只有 superuser 可验证为 True"，但**它是普通权限字符串，可被任何组授予**（`allow admin/forms.py:53-54` 可任意挂权限到组） |
| `admin/views.py:358,374,410,431` | `reboot`/`email_to_all`/`update_bbs`/`push_news` 均以 `ydata.delete_catalog` 作为"高级权限" → **有目录删除权即拥有重启进程、全站群发邮件、全表重写权** |
| `admin/views.py:39-45` `index` | 仅 `@login_required`（任何登录用户可进 `/admin/` 首页） |
| `admin/views.py:80,202,265,284` | `if hasattr(request, 'user')` 守卫内赋值 `create_perm` 等局部变量，返回 dict 时无条件引用 → 若 `hasattr` 为假则 `UnboundLocalError`（4 处，已确认） |
| `account/decorators.py:77-82` | 授权失败返回 **302 → `LOGIN_URL?next=<urlquoted full_path>`**，不返回 403 → 未认证与无权限不可区分 |
| `account/decorators.py:6` | `from ylinux.app.account import REDIRECT_FIELD_NAME` —— 与视图侧 `from account.models import ...` 形成**双模块名**（`sys.path` 同时注入 `app/`，`settings.py:11-16`），`account.decorators` 与 `ylinux.app.account.decorators` 可能是两套类对象 |

---

## E. XSS / 内容渲染（本轮逐条定位）

- `ydata/models.py:251-266` `Post.save()` 三支：`bbcode` → `bbmarkup` **未导入**（NameError）；`markdown` → `Markdown(self.body, safe_mode='escape')`（唯一安全）；`none` → `Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))`（**无 safe_mode**）。随后 `urlize()`（`:264`）+ `smiles()`（`:266`，SMILES 配置见 `ydata/settings.py:82-95`）。
- **所有普通发帖路径都是 `none`**：`ydata/forms.py:46`（`AddPostForm.save`）、`wiki/views.py:435`（`replayAJAX`）。`editPostAJAX`（`:459`）只改 `body` 不设 markup，故沿用原 markup。
- `ydata/models.py:190-200` `Topic.save_file` 调 `Markdown(...).convertFile(..., myfilter=ylinux_text_filter)` —— **不传 safe_mode**（默认 `False`）→ Topic 正文允许原始 HTML。
- `ylinux_text_filter`（`ydata/models.py:396-452`）：`a.name`（`:408`）、`t.name`（`:426`）、`img.name`（`:444`）**直接 `%s` 拼进 `<a>`/`<img>`** → 上传文件名/主题名承载 XSS；`:445` 的 `except Topic.DoesNotExist` 捕错异常类型（应为 `Attachment.DoesNotExist`）→ 抛未捕获异常。
- 8 处 `|safe` 出口：`wiki/utils.py:18` + `templates/{wiki/topic.html:54,59, wiki/post.html:12, wiki/editPostAJAX.html:19, wiki/replayAJAX.html:16, bbs/topic.html:23,30}`。
- 手写模板：`wiki/utils.py:5-36` `Template(POST_MAIN)+Context` + 递归 `render_post`（`:23-36`）。
- 反射型：`account/views.py:102`（`% key`）、`:208`（`% key`）、`:213`（`% register.email`）；`ydata/views.py:43`（`% notes`）；`ylab/views.py:32-33`（`attachment.name/size` 进 `<script>`）；`ydata/views.py:91-95`（`attachment.name`、`notes` 进 `<script>`）。
- `ydata/views.py:23-28` 的 `string.Template` 常量 `attachment_response_innerHTML` 定义了但**从未被使用**（死代码）。
- 前端汇聚：`ymedia/js/ylinux.js:116,133` `$("#account").html(msg)`；`ajax_logout:124` `.load("/account/logout/ajax/")`（**用 GET 触发登出**）；`refresh_wiki_index:93` `.load("/wiki/query_update/"+time+"/ajax/")`；`ajax_new_post:140` 与 `ajax_replay:160` 均用 **`type:"GET"`** 命中 `replayAJAX`。
- 模板侧未发现 `{% autoescape off %}`；`templates/**` 中无 `request.GET/POST/META` 直出。

---

## F. CSRF / 状态变更语义（本轮逐条确认）

- `settings.py:98-104` 中间件仅 3 项（`CommonMiddleware` + 自研 `SessionMiddleware` + `AuthenticationMiddleware`）→ **无 `CsrfViewMiddleware`、无 `XFrameOptionsMiddleware`**。
- 全库 CSRF 相关：仅 `lib/django_xmlrpc/views.py:73` `@csrf_exempt`；`templates/wiki/ajax_add_topic.html:56` `{% csrf_token %}`（无中间件 → 无效 token）。
- **GET 触发状态变更**（配合无 CSRF → 一键 CSRF）：
  - `admin/urls.py:16` `permission/<id>/del`、`:24` `group/<id>/del`、`:33` `user/<id>/del`、`:41` `catalog/<id>/del/`；
  - `admin/urls.py:47` `push_news/`、`:50` `reboot/`、`:52` `update_bbs/`、`:35` `user/email2all/`；
  - `wiki/urls.py:34-38` `manage_topic` 五种 type、`:40` `post/<id>/delete/`；
  - `ydata/urls.py:8` `attachment/<id>/remove/`；
  - `ylab/urls.py:6,7,8` 三个无鉴权端点；
  - 前端 `.load("/account/logout/ajax/")`（`ylinux.js:124`）→ GET 登出。
- `admin/views.py:134,192,257,354` `HttpResponseRedirect(request.META.get('HTTP_REFERER','/'))` —— 4 处删除动作后跳回 Referer（可被外部 Referer 利用为开放重定向）。

---

## G. 开放重定向

- `account/views.py:44` `request.session['login_redirect_url'] = request.GET.get('next')`；`:38` `HttpResponseRedirect(session.get('login_redirect_url','/') or '/')` → **`next` 全程无同源校验**。
- `account/views.py:58-60` `logout`：`previous_url = request.GET.get('next')` → `HttpResponseRedirect(previous_url or '/')`，且 **`logout` 无 `@login_required`**（`:54` 已注释）→ 任意 URL 触发登出 + 跳转。
- `admin/views.py:65` `request.session['previous_url'] = request.META.get('HTTP_REFERER','/')`；`:62` 登录成功跳到该值 → 会话内篡改的 Referer 引导跳转。

---

## H. 路径穿越 / 任意文件写

- **`ydata/views.py:78`** `local_name = str(id) + '-' + str(req.user.id) + '-' + f.name` → `:79` `os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, local_name)` → `:82` `open(save_path, 'wb+')` 写盘：**`f.name` 直接来自上传，无 `os.path.basename`、无白名单、无扩展名检查** → `../../` 穿越可写出 `MEDIA_ROOT` 之外；`f.name` 还会存入 `Attachment.name`（`:86`）继而进 XSS 出口。仅 `@login_required`，**无 `has_access`**。
- `ydata/views.py:74-75,87-88` 分支：`attachment.topic = topic` 时 `topic` 来自 `:48 Topic.objects.get(pk=id)`，**未校验 `topic.catalog.has_access(req.user)`** → 可把附件挂到无权目录的主题。
- `ydata/models.py:373-375` `Attachment.get_absolute_path()` = `os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, self.path)`；`ydata/views.py:125` `open(a.get_absolute_path())` 读盘 → `self.path` 来自 DB（正常为 `local_name`，但无二次校验）。
- `ydata/forms.py:57-66` `AddPostForm.save_attachment`：`fname = '%d.0' % post.id`（安全），但 `Attachment(... content_type=..., post=post)` **引用了模型中不存在的字段** → 该分支若执行会 TypeError/FieldError（死代码）。`Attachment` 模型（`models.py:349-375`）确有 `topic` 而非 `post`。
- `lib/ylinux_xmlrpc.py:120-124` `new_media`：`os.path.basename(file_name)`（有净化）+ `os.path.join(MEDIA_ROOT, 'img/...')` + `open(target_path,'w').write(file_data)`；但 **`settings` 未在该文件 import**（`:9` 只有 `sys,os`）→ NameError；目标 `img/` 目录不自动创建 → IOError。即实际不可用，属危险模式。
- `sessions/backends/file.py:39-41`：有目录穿越防护 ✓（对照项）。

---

## I. 配置与信息泄露（本轮确认）

- `settings.py:18` `DEBUG=True`、`:19 TEMPLATE_DEBUG=DEBUG`。
- `settings.py:79` `SECRET_KEY` 硬编码；`:48-49` `USER='ylinux'` / `PASSWORD='123456'`；`:46` sqlite3 且 `NAME='ylinux'` 为相对路径。
- `settings.py:29-35` `DEFAULT_FROM_EMAIL`/`EMAIL_HOST`/`EMAIL_HOST_USER`/`EMAIL_HOST_PASSWORD`/`EMAIL_PORT` 全为 `''`，`EMAIL_USE_TLS=True`。
- `settings.py:20` `DOMAIN="127.0.0.1:8000"`，但邮件正文硬编码 `http://ylinux.org/...`（`account/models.py:419`、`account/views.py:191`、`admin/views.py:444`）→ 环境错配。
- `settings.py:87` `LOGIN_REDIRECT_URL = '/account/profile/'` —— **该路径不存在**（`account/urls.py` 无 `profile`）。
- `urls.py:59-63` `if settings.DEBUG:` + `django.views.static.serve` 且 **`show_indexes: True`** → `/ymedia/` 可列目录（结合 `DEBUG=True` 在生产同样生效）。
- `urls.py:35` `favicon.ico` → `redirect_to`（Django 1.3 起 `django.views.generic.simple` 已移除）。
- `settings.py:162` `XMLRPC_DEBUG=True` → `lib/django_xmlrpc/views.py:83` `print request.raw_post_data`（**含 XML-RPC 用户名/口令**）、`:89` `print response`；`DEBUG=True` 时 `:111-113` 有 `print`。
- `ydata/views.py:97` `print r`（输出含 attachment 名/URL 的 script 片段）、`:124` `print a.get_absolute_path()`（**泄露服务器绝对路径**）。
- `settings.py:132-151` `INSTALLED_APPS` **不含 `bbs`、`syndication`**，而 `urls.py:29` include `ylinux.app.bbs.urls`、`wiki/views.py:9`、`ydata/views.py:7`、`ylab/views.py:6` import `syndication.views` → 运行期 `bbs` 的 models 为空壳（无影响，但 `bbs` 应用未登记属配置不一致）；`django.contrib.contenttypes` 在册（`Permission.content_type` 依赖）✓。

---

## J. 其他确认（本轮）

- `ydata/models.py:169-180` `Topic.body_html` 属性：**每次访问 `self.view_count += 1; self.save()`** → 读操作触发写库（`wiki/views.py:96`/`render_post`、Feed `:320` 都会触发）。
- `ydata/util.py:164-175` `ylinux_get_ip`：**无条件信任 `HTTP_X_FORWARDED_FOR` 首值** → `Topic.user_ip`/`Post.user_ip` 可伪造。
- `ydata/util.py:29-76` `ExcludeTagsHTMLParser`：`unescape` 被覆写为 no-op（注释明写防 XSS）；`__html_attrs`（`:68-72`）用 `'%s="%s"'` 拼属性，**不做转义** → 属性值内含 `"` 可逃逸（`urlize`/`smiles` 后处理阶段）。
- `home/views.py:46` `send_mail(subject, message, sender, recipients)` 且 `:43 recipients.append(sender)` → 用户输入作 `from_email` 且进收件人 → 邮件头注入/中继。`home/forms.py:9` `ContactForm` 含 `cc_myself` 但未使用。
- `admin/views.py:390-396` `email_to_all`：`for u in users: recipient=[u.email]; send_mail(subject,message,sender,recipient)` —— `sender` 作 `from_email`，逐用户发信（N 次发送，无节流）；`:400` `HttpResponse("%s" % form.errors)`。
- `admin/views.py:467-479` `push_news`：`bccL.append(u.email)` 全站用户作 bcc，`subject/body` 硬编码，`:454` 把 `p`（Post `__unicode__`）拼进 HTML。
- `admin/forms.py:66-72` `EditGroupForm.save()` **只 `.add()` 不清除旧权限** → 权限回收无效（`:53-54` 同理）。
- `admin/forms.py:99-121` `EditUserForm.save()` 每次提交都 `user.set_password(cleaned_data['password'])` → **编辑用户即强制重置其口令**（若无新口令则设为 `''`，`SetPasswordForm` 无最低长度校验）。
- `account/forms.py:218-230`：`RequestRegisterForm`/`PasswordResetRequestForm` `email = EmailField(max_length=32)`（EmailField 上限过窄）；`RegisterForm` 三个字段 `max_length=32`，**无口令长度/复杂度下限**；`SetPasswordForm:150-164` 仅比对两次输入是否相同，**无任何强度校验**。
- `account/views.py:96-141` `register`：`Register.objects.get(activation_key=key)` 不校验 `ACTIVATED` 哨兵 → 见 A 节。
- `account/views.py:227-246` `ajax_login`：POST-only ✓，**无 `test_cookie` 检查**（区别于 `login:36` 与 `AuthenticationForm.clean:92-94`）；`ajax_logout:249-253` **无方法限制、无鉴权**（GET 即可登出任何访客）。
- `account/views.py:17-20` `index`：`User.objects.all().order_by('-date_joined')[0]` —— 无用户时 IndexError；`home/views.py:21-24`、`bbs/views.py:21-24` 有 `if all_user` 保护 ✓。
- `account/views.py:160-164` `list_all_user` —— 函数体只有 docstring 返回 `None`（死代码）。
- `account/__init__.py:55-77` `login()`：`flush()`/`cycle_key()` 会话固定防护**已实现** ✓；`:63-64` 先 `user.save()`（写库）。
- `lib/ylinux_xmlrpc.py`：8 个注册方法（`settings.py:164-175`）全部仅 `has_auth`（认证即全权）；`delete_all_topic:66` `Topic.objects.all().delete()`（无任何限度）；`edit_topic:174` 任意 `postid`；`new_topic:200-201` `Catalog.objects.get(name=ca)`（用户可控 name）→ 可向任意目录发帖；`blogger_getUsersBlogs:218-237` / `blogger_deletePost:239-252` 引用**未定义的 `auth_user`/`Site`/`BLOG_ID`/`BlogEntry`** → 死代码（未在 `XMLRPC_METHODS` 注册）✓。

---

## K. 规则库（本次共注册并执行）

有效规则 24 条：`unguarded_bulk_write_endpoint`、`view_def_no_decorator_line`、`manual_ownership_check_inventory`、`permission_decorator_usage`、`xmlrpc_authorization`、`request_user_class_attr_middleware`、`markdown_without_safe_mode2`、`raw_html_concat_in_response`、`content_name_into_html_unescaped`、`template_manual_rendering`、`pickle_deserialization2`、`upload_path_concat2`、`state_change_via_get_urlconf`、`open_redirect_sources`、`debug_and_secret_hardcoded`、`weak_password_hashing`、`password_reset_token_weak`、`command_execution_sinks`、`email_abuse_sinks`、`print_debug_output`、`csrf_token_usage`、`raw_sql_cursor_execute`、`js_dom_html_sink`、`template_autoescape_off`、`xff_ip_trust`、`session_cookie_flags`、`pk_lookup_without_acl`、`is_active_check`、`eval_exec_dynamic`、`reverse_url_name_usage`、`url_name_definitions`、`property_side_effect_db_write`、`direct_post_param_use`、`privileged_field_in_form`、`hasattr_guard_unbound_local`。

**阴性结论（同样重要）**：SQL 注入未成立（唯一 `cursor.execute` 为参数化 `account/backends.py:57`）；`os.system` 无用户输入拼接（`admin/views.py:363` 源自 `whoami`）；无 `{% autoescape off %}`；`sessions/backends/file.py` 有穿越防护；`login()` 已做 `cycle_key/flush`；`json`/`simplejson` 无危险用法（`ylab/views.py:7` import 后未用）。

---

## L. 本轮新增的 4 项（相对首轮摘要）

1. **`admin/forms.py:79,103` + `admin/views.py:233` → `account.edit_user` 持权者可写 `is_superuser`** —— 明确的垂直提权链（首轮未列）。
2. **`PasswordResetForm`（`account/forms.py:106-143`）全项目零引用** —— 确认 `tokens.py` 与其 `PASSWORD_RESET_TIMEOUT_DAYS` 依赖整体为死代码，反证线上重置路径完全不过期。
3. **`ydata/views.py:48,74,87` 附件可挂入无权目录的 Topic** —— `topic.catalog.has_access()` 未在附件上传路径校验（新增 ACL 缺口）。
4. **`EditGroupForm.save()`（`admin/forms.py:66-72`）只 `.add()` 不清旧权限** —— 组权限回收失效；以及 **`EditUserForm.save()`（`:115`）每次编辑强制 `set_password`**（口令被条件性清空）。

---

## M. 仍未决（受工具集限制无法完成）

- 无法调用 `submit_finding`/`finish`：**本次全部结论以本摘要文本形式交付**，请由具备这些工具的编排方代为登记与收尾。
- 未逐行读：`lib/markdown/` 的 `HtmlBlockPreprocessor`/`safeMode` 具体实现分支（仅确认 `safe_mode` 默认 `False`）；`templates/` 剩余 60+ 模板的逐个审计（已做 `\|safe` 与 `request.*` 全量规则扫）；`app/me/views.py:160-188`、`app/admin/forms.py:160-174`；`lib/markdown/extensions/*` 的 `meta`/`wikilinks`/`headerid`（在 `xff_ip_trust` 规则中命中 `self.md.Meta[...]`，属 Markdown 元数据解析，非 HTTP 头，已排除误报）。
- 运行期行为（如 `SESSION_ENGINE` 缺失导致的 middleware 崩溃、`bbmarkup` NameError、模板缺失导致的 500）**代码层已确认**，未做动态验证。
