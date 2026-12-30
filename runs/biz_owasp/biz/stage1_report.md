# 阶段一：项目画像

我已用尽可用工具能够核实的内容（工具集中不存在 `finish` / `finish_review` / `submit_finding` 这三个函数，因此无法调用它们；以下为最终交付物）。本轮补充核实结果：

- `/lab/*` 三个视图（`app/ylab/views.py:18/24/37`）确认**全部无认证**：`time` 返回调试 script、`upload_single_file` 读取 `req.FILES.values()[0]` 并把用户文件名原样拼入内联 `<script>` 回给父窗口、`update_post_profile` 遍历**全表** `Post` 回写 `touser/updated` —— 任意匿名 GET/POST 可触发。
- 模板层 `|safe` 精确清单（共 7 处）：`bbs/topic.html:23,30`、`wiki/editPostAJAX.html:19`、`wiki/post.html:12`、`wiki/replayAJAX.html:16`、`wiki/topic.html:54,59`。
- 全局表单一览：所有 POST 表单（`account/login`、`account/register`、`account/password_reset*`、`account/request_register`、`admin/add_*`、`admin/edit_*`、`home/contact`、`wiki/add_post`、`wiki/add_topic`、`wiki/edit`、`wiki/edit_topic`）中，**只有 `wiki/ajax_add_topic.html:38` 这 1 处含 `{% csrf_token %}`**。
- `SESSION_ENGINE` 在仓库内**未显式配置**（`session/middleware.py:10` 用 `import_module(settings.SESSION_ENGINE)`，依赖 Django 全局默认 `django.contrib.sessions.backends.db`；但 `django.contrib.sessions` 已从 `INSTALLED_APPS` 注释掉，且自研 `app/sessions/backends/db.py` 需以 `ylinux.app.sessions.backends.db` 路径配置才可用）——这是需要在生产 `ylinux.ysettings` 中确认的未决项。
- `templates/wiki/add_post.html:25` 把 `{{ p.user_ip }}` 输出到一个外链 `http://www.ip138.com/ips.asp?ip={{ p.user_ip }}` 中，与 `ylinux_get_ip()` 无条件信任 `HTTP_X_FORWARDED_FOR` 形成“可伪造 IP 写入 + 外带”的组合。

---

# YLinux.org 项目画像（最终版，安全分析基线）

## 1. 技术栈与框架

| 维度 | 结论 |
|---|---|
| 语言/运行时 | Python 2（`unicode`、`print` 语句、`cPickle`），`.fcgi` 部署 |
| Web 框架 | Django 1.x（`django.conf.urls.defaults.patterns`、`render_to_response`、`META.IPAddressField`、`verify_exists` 参数、`django.views.generic.simple.redirect_to`、`csrf_token` 模板标签 → 约 Django 1.2~1.3） |
| 项目布局 | `settings.py`/`urls.py`/`manage.py` 在根；`sys.path` 注入 `PROJECT_ROOT/lib` 与 `PROJECT_ROOT/app`；`ROOT_URLCONF='urls'`；app 以 `ylinux.app.*` 前缀导入（部署根目录名为 `ylinux/`） |
| 自研应用 | `account`（用户/权限/认证）、`sessions`（会话）、`admin`（自建后台）、`home`、`ydata`（内容域模型+附件）、`wiki`、`blog`、`bbs`、`me`、`ylab`（调试）、`syndication`（Feed 基类，copy 自 django.contrib.syndication） |
| 内置库 | `lib/markdown`（python-markdown 旧版）、`lib/django_xmlrpc`（第三方 + 自写）、`lib/ylinux_xmlrpc.py`（自研 XML-RPC 业务 API） |
| 被禁用的 contrib | `django.contrib.auth`、`sessions`、`admin`、`sites` 全部注释；**仅保留 `contenttypes`**（供自研 `Permission.content_type` 外键）→ 认证/会话/后台全部自研 |
| 数据库 | `django.db.backends.sqlite3`，`NAME='ylinux'`，`USER='ylinux'`，`PASSWORD='123456'`（均为硬编码占位值，生产值在未入库的 `ylinux.ysettings`） |
| 前端 | jQuery 1.6.2（本地）/ jQuery 1.5.1（`admin/base.html:13` 从 `http://code.jquery.com` 明文外链，无 SRI）、jquery-ui 1.8.15、SyntaxHighlighter、`ajaxupload.3.6.js`、内联 script 大量写在模板中 |
| 部署 | Apache `mod_rewrite` + FastCGI；`scripts/.htaccess` 把非文件请求重写到 `ylinux.fcgi/$1`；静态目录与**用户上传目录同源**（`MEDIA_ROOT = PROJECT_ROOT/ymedia/`，`MEDIA_URL='/ymedia/'`）；Apache `ErrorDocument` 指向 `/errorpages/*.html` |
| 测试/CI | 各 app 有 `tests.py`（含 Django doctest 风格），无 CI、无 requirements、无 `migrations/`、无 fixture |

## 2. 认证机制（全部自研，替换 contrib.auth）

**组件链**
1. `app/sessions/middleware.py:SessionMiddleware.process_request` → `import_module(settings.SESSION_ENGINE).SessionStore(cookie)`；`process_response` 按 `modified/SESSION_SAVE_EVERY_REQUEST` 写回并 `set_cookie(..., secure=SESSION_COOKIE_SECURE or None)`。
2. `app/account/middleware.py:AuthenticationMiddleware.process_request` → `request.__class__.user = LazyUser()`（把描述符挂到 `request` 类上，首次访问时调 `account.get_user(request)`）。
3. `app/account/__init__.py:get_user` → `session['_auth_user_id']` + `session['_auth_user_backend']` → `load_backend(...).get_user(id)`；**不校验 `is_active`、不校验用户是否仍存在**。
4. `app/account/backends.py:ModelBackend.authenticate(username, password)` → `User.objects.get(username=...)` + `user.check_password()`；**同样不检查 `is_active`**（激活校验只在 Web 登录视图 `account/views.py:34`、`:238` 与 `admin/views.py:58` 里做）→ 未激活账号可经 XML-RPC 通过认证。

**密码存储**（`app/account/models.py`）
- `set_password()`：算法固定 `sha1`，盐 = `get_hexdigest('sha1', str(random.random()), str(random.random()))[:5]`，格式 `sha1$<salt>$<hash>`，哈希 = `sha1(salt + raw_password)`。
- `check_password()`：`enc_password.split('$')` + 普通 `==` 字符串比较（非恒定时间）；`'$' not in self.password` 时回退 `md5('' + raw)` 并在命中后原地升级。
- `UNUSABLE_PASSWORD='!'`；无密码强度/长度策略（`RegisterForm.password_first/second` 仅 `max_length=32`）。

**会话编码**（`app/sessions/backends/base.py:86-102`、`app/sessions/models.py:60-71`）
- `encode`：`base64(pickle.dumps(dict) + md5(pickled + SECRET_KEY))`；`decode/get_decoded`：校验 MD5 → `pickle.loads(pickled)`。
- 完整性保护是 `md5(data+SECRET_KEY)`（非 HMAC），`SECRET_KEY` 硬编码在 `settings.py:79`；`decode()` 用 `except: return {}` 静默吞异常；`Session.session_key` 是主键字段（即 `session_data` 拼接前的键来源）。

**登录/注册/找回入口**
- `/account/login/`（`account.views.login`）：`AuthenticationForm` 校验 + cookie 测试（`set_test_cookie`/`test_cookie_worked`）；失败或未激活 → `HttpResponseForbidden`（含明文邮箱地址）；成功后跳 `request.session['login_redirect_url']`，该值来自 `request.GET['next']`（无白名单）。
- `/account/login/ajax/`、`/account/logout/ajax/`：返回 HTML 片段（`account/ajax_login.html`）。
- `/account/register/`（申请）→ 生成 `Register(email, activation_key=sha1(sha1(random())[:5]+email))` 并发信；`/account/register/<key>/` 凭 key 建 `User`（`RegisterManager.create_activate_user`，key 命中后置为常量 `"ALREADY_ACTIVATED"`，**key 无过期时间校验**）。
- `/account/password/reset/` + `/account/password/reset/<key>/`：复用同一 `activation_key` 完成密码重置（`SetPasswordForm.save()`），**重置成功后不失效 key、无过期校验**。
- `/admin/login/`（`admin.views.login`）：额外要求 `user.is_staff`；跳转目标取自 `request.session['previous_url']`，来源 `request.META['HTTP_REFERER']`。
- `/account/logout/`：`previous_url = request.GET.get('next')` → 直接 `HttpResponseRedirect(previous_url or '/')`。

**Cookie/Session 相关配置**：`SESSION_COOKIE_SECURE`、`SESSION_COOKIE_HTTPONLY`、`SESSION_ENGINE`、`SESSION_COOKIE_AGE` 在 `settings.py` 中**均未显式设置**（沿用 Django 1.2/1.3 全局默认）。

## 3. 授权机制

**模型**（`app/account/models.py`）
- `Permission(name, content_type→contenttypes.ContentType, codename)`，`unique_together=(content_type, codename)`。
- `Group(name unique, permissions M2M Permission)`；`User.groups` M2M `Group`；`User.user_permissions` M2M `Permission`。
- `User.has_perm(perm)`：`not is_active → False`；`is_superuser → True`（短路）；否则遍历 `get_backends()` 调 `backend.has_perm`。
- `ModelBackend.get_all_permissions` = 直接权限 ∪ `get_group_permissions`（后者用**拼串原生 SQL**，标识符走 `connection.ops.quote_name`，`user_id` 参数化，缓存到 `_group_perm_cache`/`_perm_cache`）；`has_perm` = `perm in set`，形式 `"app_label.codename"`。
- `AnonymousUser.has_perm/has_perms/has_module_perms` → 恒 `False`。

**裁决入口（四种并存）**
1. 装饰器 `account.decorators.login_required` / `permission_required(perm, login_url=None)`（自写 `_CheckLogin`，失败重定向 `LOGIN_URL?next=<urlquote(full_path)>`）。
2. 视图内 `request.user.has_perm('...')`（多用于把 `*_perm` 布尔值塞进模板控制按钮显示，属 UI 层）。
3. 手写对象归属比较：`if topic.user != request.user: return HttpResponseForbidden('<h1>您没有这个权限！</h1>')`（`wiki/views.py:217,242,277`）。
4. `ydata.models.Catalog.has_access(user)`（唯一组级访问控制）：目录绑定 `groups` 时要求用户属于其中之一；**仅在写路径被调用**（`wiki.add_post`、`add_topic`、`ajax_add_topic`、`replayAJAX`），**读路径（`wiki.topic/catalog/ajax_show_catalog/bbs.*`）完全不调用**。

**权限命名空间约定**
`account.view_perm|create_perm|edit_perm|delete_perm`、`account.view_group|create_group|edit_group|delete_group`、`account.view_user|create_user|edit_user|delete_user`、`ydata.view_catalog|create_catalog|edit_catalog|delete_catalog`、`ydata.edit_topic`。
特例：`admin.views.del_user` 使用 `@permission_required('just_admin_can_delete')`（无对应 Permission 记录，注释自认“冒险的技巧”——只有 `has_perm` 短路返回 True 的 superuser 能过）。

**后台上保护的视图**：`/admin/`（登录）、`permission/group/user/catalog` 读写全部有 `permission_required`；`/admin/` 下的 `reboot`、`update_bbs`、`email_to_all`、`push_news` 共用 `ydata.delete_catalog` 这一**内容域权限**（无独立高危权限）。
**后台上无保护的视图**：`/admin/login/`（无装饰器，内部自行处理）。

**XML-RPC 的授权**：`lib/ylinux_xmlrpc.py` 每个方法自带 `has_auth(user, passwd)` → 仅 `account.authenticate` 成功与否，**不做权限判定**；`delete_topic` / `delete_all_topic` 任意可登录用户均可调用。`lib/django_xmlrpc/decorators.py` 提供的 `permission_required`（带 `username,password` 双参数 + `Fault` 81/82）未被项目使用。

## 4. 数据模型与实体关系

```
User ─n:n─ Group ─n:n─ Permission ─n─1 ContentType(django_content_type)
User ─1:n─ Topic ─1:n─ Post ─1:n─ Post(parent 自引用)
Catalog ─1:n─ Topic ─1:n─ Post
Catalog ─self parent(related_name='child') ; Catalog ─n:n─ Group ; Catalog.last_post/last_topic
Topic ─n:n─ Tag ; Topic ─n:n─ User(subscribers)
Attachment ─n─1 User / Topic ; Reputation(→User,User,Topic) ; Report(→User,Post,User)
Register(email ↔ activation_key) ; Session(session_key PK) ; 无 Profile 表（User 自身承载扩展字段）
```

**`User`**（`account/models.py:151-289`）：`username(unique,32)`、`first_name/last_name/gender`、`email(blank, unique)`、`password(128)`、`is_staff`(可登后台)、`is_active`(默认 **False**)、`is_superuser`、`last_login(auto_now)`、`date_joined(auto_now_add)`、`groups` M2M、`user_permissions` M2M、`site/jabber/icq/qq/msn/aim/yahoo/location/signature/time_zone/language/theme/show_signatures/privacy_permission/markup/post_count`。`theme` 的 `THEME_CHOICES` 在**模块 import 期**由 `os.listdir(MEDIA_ROOT/themes)` 生成（导入期文件系统依赖）。`get_absolute_url()` 引用了**未导入的 `urllib`**（NameError 潜伏）。

**`Catalog`**（`ydata/models.py:46-101`）：`parent`(self)、`name(30)`、`summary(80)`、`groups` M2M（`verbose="只有在组中的用户可以访问此目录"`）、`position`、`description`、`created/updated`、`post_count`、`topic_count`、`last_post`、`last_topic`；`@property children`；`has_access(user)`。

**`Topic`**（`:106-224`）：`catalog`、`name(256)`、`created/updated`、`user`、`user_ip(IPAddress)`、`views`(弃用)/`view_count`、`sticky/distillate/closed/bloged/wikied/forumed/recycled/hidden`、`markup`、`subscribers` M2M、`tags` M2M、`post_count`、`last_post`。
**关键设计：正文不入库**——`body_path = MEDIA_ROOT/ydata/topics/<id>.src`、`body_html_path = .../<id>.html`；`body`/`body_html`/`body_desc`/`feed_desc` 是 `@property`（读盘）；`body_html` 属性带**副作用**（`view_count += 1; self.save()`）；`save_file(text)` 写 `.src` 后 `Markdown(extensions=['fenced_code']).convertFile(input=..., output=..., encoding="utf8", myfilter=ylinux_text_filter)`（**未传 `safe_mode`**）。

**`Post`**（`:227-311`）：`topic`、`parent`(self)、`user`、`touser`(由 parent/topic 自动推导)、`created/updated`、`markup`、`body`、`body_html`、`user_ip`。`save()` 按 `markup` 分支渲染：
- `bbcode` → `bbmarkup.bbcode(self.body)`（**`bbmarkup` 未导入 → NameError**）
- `markdown` → `Markdown(self.body, safe_mode='escape')`（**唯一带 safe_mode 的分支**）
- `none` → `Markdown(extensions=['fenced_code']).convert(...)`（**无 safe_mode → 原始 HTML 直通**），随后统一 `urlize()` + `smiles()`。
`delete()` 内维护 topic/catalog 的 `last_post`/计数。

**`Attachment`**（`:349-375`）：`user`、`topic`、`name`、`size`、`path(256)`、`hash(40, db_index)`、`description`、`qtimes`、`dtimes`、`created/updated`；`get_absolute_path() = MEDIA_ROOT/ydata/attachments/<path>`。字段定义中**没有 `content_type`、`post`**，但 `ydata/forms.py:59-60` 构造时传了这两个参数（缺陷）。
**`Tag`**（`:378-387`）、**`Reputation`**（`:315-328`）、**`Report`**（`:332-345`）。

**`ylinux_text_filter(text)`**（`:396-452`）：三条正则 `ATTACHMENT_QUOTE` / `WIKI_QUOTE` / `IMG_QUOTE`（支持中文别名 `附/附件`、`维科/知识库`、`图片`）把 `[a:ID]`/`[w:ID]`/`[i:ID]` 替换为 `<a href=...>%s</a>` / `<img src=... alt=.../>`，其中 **`a.name`/`t.name` 未转义直拼进 HTML**；`IMG_QUOTE` 分支的 `except` 捕获的是 `Topic.DoesNotExist`（应为 `Attachment.DoesNotExist`）。

**`Session`**（`sessions/models.py`）：`session_key(40, PK)`、`session_data`、`expire_date`，`db_table='ylinux_session'`，`SessionManager.encode/save` 与 `get_decoded()` 做 pickle+md5 往返。

## 5. API 端点与路由结构

**顶层 `urls.py`**（全部 `include(..., namespace=...)`）

| 前缀 | namespace | 端点摘要 |
|---|---|---|
| `''` | home | `/`、`/about/`、`/contact/`、`/coding/`、`/sitemap.txt/`、`/robots.txt/`（`home/urls.py` 另定义了被注释掉的 `orig_index`） |
| `^admin/` | admin | 自建后台（见下） |
| `^account/` | account | 见下 |
| `^wiki/` | wiki | 见下 |
| `^blog/` | blog | `^$`、`^(?P<id>\d+)/$` |
| `^bbs/` | bbs | `^$`、`^(?P<id>\d+)/$`、`^topic/(?P<id>\d+)/$`、`^post/(?P<id>\d+)/$`、`^catalog_forum/(?P<id>\d+)/$`、`^doesnotexist/...` |
| `^ydata/` | ydata | 附件 4 个端点 |
| `^lab/` | lab | `/lab/time`、`/lab/uploadsf`、`/lab/update_post_profile`（**调试残留，无认证**） |
| `^me/` | me | 用户中心 + 分页列表 |
| `^favicon\.ico$` | — | `redirect_to` MEDIA_URL |
| `^xmlrpc/$` | — | `django_xmlrpc.views.handle_xmlrpc`（**`@csrf_exempt`**；POST 分发，GET 渲染方法清单页） |
| `^ymedia/(?P<path>.*)$` | — | `django.views.static.serve`, `document_root=MEDIA_ROOT`, **`show_indexes=True`**（仅 `settings.DEBUG` 为真时注册） |

**`/account/`**：`^$`（index）、`^register/$`（request_register）、`^register/(?P<key>.+)/$`（register，key 为 `.+` 贪婪）、`^login/$`、`^logout/$`、`^(?P<id>\d+)/$`（show_user）、`^password/reset/$`、`^password/reset/(?P<key>.+)/$`、`^login/ajax/$`、`^logout/ajax/$`。`account/views.py:150` 引用了不存在的 `account:user_not_exist` 路由名（NoReverseMatch 潜伏）。

**`/wiki/`**（`wiki/urls.py`，全部 `\d+` 型 id）
- 读：`^$`、`catalog/`(catalogs)、`catalog/<id>/`、`catalog/<id>/<curpage>/`、`topic/<id>/`、`post/<id>/`；不存在兜底 `catalog_not_exist/<id>/`、`topic_not_exist/<id>/`、`post_not_exist/<id>/`。
- 写（**不限 HTTP 方法，GET 可触发**）：`topic/<id>/addpost/`、`catalog/<id>/addtopic/`、`topic/<id>/edit/`、`topic/<id>/delete/`、`topic/<id>/recycled/`、`topic/<id>/hidden/`、`topic/<id>/disable_recycled/`、`topic/<id>/disable_hidden/`、`post/<id>/delete/`。
- Feed：`topic/news/`（`LatestTopicFeed`，`item_description=item.feed_desc` 即正文前 4 行）、`post/news/`（`LatestPostFeed`，**`item_description=item.body_html` 未转义**）。
- AJAX（返回 HTML 片段或 `HttpResponse`）：`query_update/<time>/ajax/`、`show_update/ajax/`、`catalog/<id>/ajax/`、`topic/<topicID>/ajax_show_posts/`、`post/<postID>/ajax_show_posts/`、`catalog/<id>/addtopic/ajax/`、`topic/<id>/ajax/`、`post/<postID>/editAJAX/`、`topic/<topicID>/replayAJAX/`、`post/<postID>/replayAJAX/`。

**`/admin/`**：`^$`、`^login/$`；permission/group/user/catalog 各自 `列表`/`<id>/`/`<id>/edit`/`<id>/del`/`add/`（catalog 另有 `<parent_id>/add/`）；`user/email2all/`、`push_news/`、`reboot/`、`update_bbs/`。删除与运维端点**均不限制 HTTP 方法**。

**`/ydata/`**：`uploadsf/<id>/`（`@login_required`）、`attachment/<id>/`（show_attachment，**无认证**）、`attachment/<id>/remove/`（`@login_required`，**无归属校验**且仅渲染页面）、`attachment/<id>/download/`（**无认证**）。

**`/me/`**：`^$`、`^<id>/$`、`^<id>/topics/`（+`page_\d+`）、`^<id>/posts_by_other/`、`^<id>/posts_for_other/`、`^<id>/posts/(to|from)/`（+`page_\d+`）。

**XML-RPC（`/xmlrpc/`，`settings.XMLRPC_METHODS`）**：`delete_topic(id,user,passwd)`、`delete_all_topic(user,passwd)`、`metaWeblog.newPost`→`new_topic`、`metaWeblog.newMediaObject`→`new_media`、`metaWeblog.editPost`→`edit_topic`、`metaWeblog.getPost`→`get_topic`、`metaWeblog.getCategories`→`get_categories`、`metaWeblog.getRecentPosts`→`get_recent_topics`；框架层另注册 `system.listMethods/methodSignature/methodHelp` 与 `multicall`。`new_media` 写入 `os.path.join(settings.MEDIA_ROOT, ...)` 但该模块**未 `import settings`**（运行期 NameError）；`new_media` 的 `open(target_path,'w').write(file_data)` 用文本模式写二进制。

**受限目录/权限相关的数据依赖**：仓库**无 migrations/fixture**，`Permission`/`Group` 数据与 `Catalog.groups` 绑定靠运维手工维护。

## 6. 模板渲染方式

- **单模板根**：`TEMPLATE_DIRS=(PROJECT_ROOT+"/templates",)`，仅 filesystem loader；按 app 分子目录（77 个 HTML）。
- **统一入口**：`ydata.util.render_to(template)` 装饰器（`:16-26`）——函数返回 `dict` → `render_to_response(tmpl, dict, context_instance=RequestContext(request))`，`dict` 中的 `'TEMPLATE'` 键可覆盖模板名；**返回非 dict（`HttpResponse*`）时原样透传**，这是全站提前中止渲染的通用写法（配合 `HttpResponseForbidden`/`HttpResponseRedirect`）。
- **统一表单构造**：`ydata.util.build_form(Form, request, GET=False, ...)` 按请求方法选择 `request.POST`/`request.GET` + `request.FILES`。
- **上下文**：`TEMPLATE_CONTEXT_PROCESSORS` = 自研 `account.context_processors.auth`（提供 `user`、`perms` 用的 `PermWrapper`）+ `debug/i18n/media/request`。
- **继承**：每 app 一个 `base.html`（`wiki/admin/home/me/bbs/blog/ydata/account` + `me/home_base.html`），页面用 `{% extends %}` + `{% block content|header|extend_header %}`；`admin/base.html` 与 `wiki/base.html` 头部内嵌 Google 站内搜索表单与第三方统计/音乐脚本。
- **autoescape**：依赖 Django 默认（on）。显式 `|safe` **共 7 处**：`bbs/topic.html:23,30`（topic 与 post 正文）、`wiki/editPostAJAX.html:19`、`wiki/post.html:12`、`wiki/replayAJAX.html:16`、`wiki/topic.html:54,59`（后者为 `POST_HTML`）。
- **服务端拼 HTML**：`app/wiki/utils.py:render_post()` 用 `Template(POST_MAIN)` + `Context({'post','user'})` 渲染含 `{{ post.body_html|safe }}` 的片段，再被 `wiki.topic`（`POST_HTML`）与 `wiki.ajax_show_posts`（`HttpResponse(HTML)`）输出。
- **AJAX 约定**：`ymedia/js/ylinux.js` 集中定义 `ajax_login/ajax_logout/ajax_create_login/ajax_new_post/ajax_replay/ajax_edit_post/ajax_edit_post_submit/ajax_list_catalog`；端点回 **HTML 片段**，或回 `<script>window.parent.AfterSubmit(...)/UploadError(...)</script>` 的 iframe 上传回调（`ydata/views.py:43,91`、`ylab/views.py:19,33`）；`ymedia/js/upload.js:59-72` 用 `innerHTML` 拼接返回值。
- **CSRF 保护**：全局搜索 `{% csrf_token %}` **仅 1 处**（`templates/wiki/ajax_add_topic.html:56`）；且 `settings.MIDDLEWARE_CLASSES` 中**没有 CSRF 中间件** → 全站无 CSRF 防护。POST 表单共 21 个（`account/login|register|password_reset*|request_register`、`admin/add_*|edit_*`、`home/contact`、`wiki/add_post|add_topic|edit|edit_topic`），其余均无 token。

## 7. 自定义安全模式与约定（后续分析的判据）

1. **权限判定四件套并存**：`@login_required` / `@permission_required('app.codename')` / 视图内 `request.user.has_perm()`(UI 用) / 手写 `obj.user != request.user` 归属比较。
2. **对象级授权是“逐视图手写且可遗漏”**：已确认遗漏 `wiki.editPostAJAX`（仅 `@login_required`，任意登录用户可改任意 `Post`）、`ydata.remove_attachment`（无归属校验）、`ydata.show_attachment`/`download_attachment`（无认证）。
3. **`Catalog.has_access()` 是唯一组级控制点，且只覆盖写路径**；读路径（`wiki.topic`、`wiki.catalog`、`wiki.ajax_show_catalog`、`bbs.*`）不检查 → 受限目录内容可读。
4. **状态变更走 GET**：`/wiki/topic/<id>/{delete,recycled,hidden,disable_recycled,disable_hidden}/`、`/wiki/post/<id>/delete/`、`/admin/{permission,group,user,catalog}/<id>/del`、`/admin/reboot/`、`/admin/update_bbs/`、`/admin/push_news/`、`/admin/user/email2all/` 均不校验 `request.method`。
5. **重定向目标不校验**：`account.views.login`（`request.GET['next']` → `session['login_redirect_url']`）、`account.views.logout`（`request.GET['next']`）、`admin.views.login`（`HTTP_REFERER` → `session['previous_url']`）、多处 `HttpResponseRedirect(request.META.get('HTTP_REFERER','/'))`。
6. **请求 IP 信任代理头**：`ydata.util.ylinux_get_ip()` 无条件取 `HTTP_X_FORWARDED_FOR` 首段 → `Topic.user_ip` / `Post.user_ip` 可伪造；`templates/wiki/add_post.html:25` 又把该 IP 拼到外链 `http://www.ip138.com/ips.asp?ip={{ p.user_ip }}` 中。
7. **文件落盘约定**：主题正文 `ymedia/ydata/topics/<topicid>.src` + `.html`；附件 `ymedia/ydata/attachments/<topicid>-<userid>-<原始文件名>`（`ydata/views.py:78` 手工 `os.path.join`，未规范化文件名）；大小上限 `ATTACHMENT_SIZE_LIMIT = 512*1024`（前端 JS + 视图 `f.size` 双重判断）；**上传目录与静态资源目录同源同 URL 前缀**。
8. **Markdown/HTML 渲染模式分歧**（XSS 根因）：`markup='markdown'` → `safe_mode='escape'`；`markup='none'` → **无 safe_mode**（且 `wiki.replayAJAX:435`、`ydata.forms.AddPostForm.save:46` 都硬编码 `markup='none'`）；`Topic.save_file` → **无 safe_mode** + `ylinux_text_filter`（拼未转义名称）；`markup='bbcode'` → `bbmarkup` 未定义（NameError）。
9. **调试残留**：`settings.DEBUG=True`、`TEMPLATE_DEBUG=True`、`XMLRPC_DEBUG=True`（`handle_xmlrpc` 在 `@csrf_exempt` 下 `print request.raw_post_data` → 凭据入日志）；`/lab/*` 三个无认证视图（`update_post_profile` 全表改写 `Post`）；`ydata/views.py` 残留 `print`；`urls.py` 在 DEBUG 下开 `show_indexes=True`。
10. **危险运维接口集中在低门槛权限下**：`reboot`（`os.popen('whoami')` → `os.system('killall -u %s' % user)`）、`update_bbs`（全表刷新 `last_topic/last_post`）、`email_to_all`/`push_news`（给**全部用户**发信，`bcc` 全量邮箱）均以 `ydata.delete_catalog` 为门槛。
11. **XML-RPC 模式**：每调用一次认证（凭据随参数明文传，无 HTTPS 强制），**只判登录不判权限**，且 `ModelBackend.authenticate` 不检查 `is_active`；`multicall` 可批量。
12. **会话完整性 = `md5(pickle+SECRET_KEY)`**，`SECRET_KEY` 硬编码；`decode()` 静默吞异常；`SessionStore.load()` 在 `SuspiciousOperation` 时 `self.create()` 继续。
13. **一次性令牌无生命周期管理**：注册/重置共用 `Register.activation_key`，无过期校验；成功后密码重置不失效 key；`SHA1_RE` 仅校验形态。
14. **错误页与响应的信息量**：`account.views.register/password_reset` 把 URL 中的 `key` 直拼进 `HttpResponseForbidden('<h1>错误的 Key ： %s </h1>' % key)`（反射型 XSS 面）；`500.html` 提示把出错 URL 发邮件给管理员。
15. **第三方资源无完整性校验**：`admin/base.html:13` `http://code.jquery.com/jquery-1.5.1.min.js`（明文 HTTP、无 SRI）；51.la 统计、1g1g 播放器外链。
16. **代码质量缺陷（影响可利用性判定）**：`wiki.views.manage_topic` 用 `type is "delete"` / `type is not "delete"` 比较字符串字面量（`:247,264`）；`ydata.forms.AddPostForm.save_attachment` 传不存在字段 `content_type`/`post`；`lib/ylinux_xmlrpc.new_media` 缺 `settings` 导入；`account.models.User.get_absolute_url` 缺 `urllib` 导入；`account.views.user` 引用不存在的 URL 名 `account:user_not_exist`；`ydata.models.ylinux_text_filter` 的 `IMG_QUOTE` 分支 `except Topic.DoesNotExist`。

## 8. 高价值 sink 清单（供后续逐条验证）

| 类别 | 位置 |
|---|---|
| 存储型 XSS | `ydata/models.py:190-200`(`Topic.save_file` 无 safe_mode + filter)、`:251-273`(`Post.save` markup='none')、`:396-452`(filter 拼未转义 `name`)；模板 `|safe` 7 处（见 §6）；`app/wiki/utils.py:18` |
| 反射型 XSS | `account/views.py:102`、`:208`（key 入 HTML）；`ylab/views.py:32-33`（文件名入 `<script>`/innerHTML）；`ydata/views.py:43,91-95`（文件名入 JS 字符串）；`ymedia/js/upload.js:59-72`（innerHTML 拼接） |
| 越权/IDOR | `wiki/views.py:447-467`(`editPostAJAX` 无归属校验)、`ydata/views.py:101-105`(show_attachment 无认证)、`:117-149`(download_attachment 无认证)、`:109-114`(remove_attachment 无归属校验)、读路径未调 `has_access` |
| 未授权功能 | `ylab/views.py:18,24,37`（全部无认证；`update_post_profile` 全表写、`upload_single_file` 任意上传） |
| 命令执行 | `admin/views.py:359-365`（`os.popen('whoami')` → `os.system('killall -u %s' % user)`） |
| 文件/路径 | `ydata/views.py:78-84`（`local_name` 含用户文件名后 `open(save_path,'wb+')`）；`lib/ylinux_xmlrpc.py:113-125`（`open(target_path,'w').write(file_data)`） |
| 反序列化 | `sessions/backends/base.py:86-102`、`sessions/models.py:60-71`（`pickle.loads` + md5 MAC） |
| 认证/口令 | `account/models.py:70-76`（非恒定时间比较、`split('$')` 无防护）、`:228-234`（`random.random()` 做盐）；`account/backends.py:19-25`（不检查 `is_active`）；`account/forms.py:227-230`（无复杂度校验） |
| 令牌生命周期 | `account/models.py:371-386`、`:424-430` + `account/views.py:166-223`（无过期、重置后不失效） |
| 开放重定向 | `account/views.py:38,44,58-60`；`admin/views.py:62,65` |
| CSRF | `settings.py:98-104`（无 CSRF 中间件）+ 全部 GET 型删除/运维 URL（`wiki/urls.py:34-40`、`admin/urls.py:16,24,33,41,47,50-52`） |
| 信息泄露 | `settings.py:18,42-53,79,162`；`urls.py:59-63`（`show_indexes=True`）；`/xmlrpc/` GET 方法清单；`sessions/backends/base.py:95-96`（`SuspiciousOperation` 文案差异） |
| 逻辑缺陷 | `wiki/views.py:247,264`（`is` 比较字符串）；`ydata/models.py:170-172`（GET 触发 `save()`）；`ydata/models.py:253`（`bbmarkup` 未定义）；`ydata/models.py:445`（异常类型错） |
| 供应链 | `templates/admin/base.html:13`（明文 HTTP 外链 jQuery 无 SRI）；`ymedia/js/{jquery-1.6.2,jquery-ui 1.8.15,syntaxhighlighter}` 旧版本；`lib/markdown` 旧版 |

## 9. 覆盖范围与未决问题

**已通读**：`settings.py`、`urls.py`、`manage.py`、`README`、`doc/目录结构.txt`；`app/account/*`（models/backends/decorators/middleware/context_processors/forms/tokens/urls/views/`__init__`）；`app/admin/*`（views/urls/forms）；`app/wiki/*`（views/urls/utils）；`app/ydata/*`（models/views/forms/util/settings/urls）；`app/sessions/*`（middleware/models/backends/base、db）；`app/home/*`、`app/bbs/*`、`app/blog/*`、`app/me/*`、`app/ylab/*`、`app/syndication/views.py`；`lib/ylinux_xmlrpc.py`、`lib/django_xmlrpc/{decorators,views}`；`scripts/{ylinux.fcgi,.htaccess,back_web.sh}`；关键模板（`wiki/base|topic|index|replayAJAX|editPostAJAX|ajax_add_topic|add_post|ajax_query_update`、`bbs/topic`、`admin/base`、`xmlrpc_get`、`500`、`account/ajax_login`）；`ymedia/js/{ylinux.js,catalog.js,upload.js}`。

**未展开 / 需生产配置确认（未决）**
1. 生产设置模块 `ylinux.ysettings`（`scripts/ylinux.fcgi:21` 引用）**不在仓库内** → 生产 `DEBUG`、`SESSION_ENGINE`、`SESSION_COOKIE_*`、数据库与邮件凭据真实值未知。
2. `settings.py` **未显式设置 `SESSION_ENGINE`**，而 `django.contrib.sessions` 已从 `INSTALLED_APPS` 注释 → 会话存储后端实际指向（Django 默认 `django.contrib.sessions.backends.db` vs 自研 `ylinux.app.sessions.backends.db`）需确认；`app/sessions/backends/{file,cache,cached_db}.py` 未逐行审。
3. `app/syndication/feeds.py`、`lib/markdown/**`（含 `html4.py:186` 的 `open(f,'wb')`、`codehilite`/`html_tidy` 扩展）未逐行审 → “无 safe_mode”时可注入的标签/属性实际集合需按 Markdown 版本核定。
4. 剩余约 60 个模板（`admin/*`、`me/*`、`account/*`、`ydata/attachment.html`、`wiki/edit.html`、`wiki/edit_topic.html` 等）未逐个检查额外 `|safe`、JS 上下文插值、隐藏字段；`me/posts*.html`、`wiki/ajax_show_*.html` 里存在 `#post{{ p.id }}` 类插值但为整数型字段。
5. 上传文件名是否被 Django 1.2/1.3 的 multipart 解析器剥离路径（决定 `ydata/views.py:78` 是否真可穿越）、以及生产 Apache 对 `/ymedia/ydata/attachments/` 是否直出/是否允许执行（`.htaccess` 仅见 `^ylinux/media` 放行规则，`ymedia` 与 `/ymedia/` 的真实映射不明）。
6. 权限数据（哪些 `Permission` 记录存在、哪些 Group 持有 `ydata.delete_catalog`、哪些 `Catalog` 绑定了 groups）不在代码中，且**无 migrations/fixture** → 需数据库侧确认。
7. 邮件功能在本仓库配置下不可用（`DEFAULT_FROM_EMAIL=''`、`EMAIL_HOST=''`）→ 注册激活/密码重置/群发链路的实际可达性需生产配置确认。
8. `app/account/tokens.py`（`default_token_generator`，被 `forms.PasswordResetForm` 引用但视图未用该表单）、各 `tests.py`、`scripts/ylinux-client.py`（XML-RPC 客户端全貌）未详读。

**总体判断**：这是一个“自研认证 + 自研会话 + 自研后台 + 手写对象级授权 + 无 CSRF 中间件 + DEBUG 常开 + 用户内容直出 `|safe` + 上传目录与静态资源同源”的老式社区系统。最高优先级攻击面依次为：(1) 存储型 XSS 链（`markup='none'` 回复 / Topic 正文 `save_file` / 附件名 / `ylinux_text_filter`）；(2) `wiki.editPostAJAX` 无归属校验的越权改帖；(3) 无认证的 `/lab/*` 与 `/ydata/attachment/<id>/download/`；(4) XML-RPC 仅认证不授权 + `XMLRPC_DEBUG` 打印明文凭据 + 不校验 `is_active`；(5) 无 CSRF 的 GET 型删除/运维接口（含 `reboot` 命令执行）；(6) 会话 `pickle` + 硬编码 `SECRET_KEY`；(7) 一次性激活/重置 key 无过期与失效机制。

**关于收尾**：当前工具列表中没有 `finish`/`finish_review`/`submit_finding` 可用（仅有 `repo_overview`/`list_files`/`search`/`read_file`），故无法调用；上述即为完整画像与覆盖/未决说明。
