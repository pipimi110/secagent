# 阶段一：项目画像

我已完成对本仓库的核实。需要说明的是：我的可用工具集只有 `repo_overview` / `list_files` / `search` / `read_file`，**不存在 `submit_finding`、`finish` 等工具**，因此无法调用它们登记发现或结束流程。以下直接给出最终结构化项目画像（所有结论均已通过本轮重读源码逐条核实）。

---

# YLinux.org 项目画像（安全分析基线，已核实）

## 0. 覆盖范围与未决问题

**已完整阅读**：`settings.py`(177行)、`urls.py`(64行)、`manage.py`、`README`、`doc/目录结构.txt`、`scripts/{ylinux.fcgi,.htaccess,back_web.sh,ylinux-client.py}`、`app/account/{__init__.py,models.py,backends.py,middleware.py,decorators.py,tokens.py,forms.py,views.py,urls.py,context_processors.py}`、`app/sessions/{middleware.py,models.py,backends/base.py,backends/db.py,backends/file.py}`、`app/ydata/{models.py,views.py,forms.py,urls.py,util.py,settings.py}`、`app/wiki/{views.py,utils.py,urls.py}`、`app/admin/{views.py,urls.py}`、`app/me/{views.py,urls.py}`、`app/bbs/views.py`、`app/blog/views.py`、`app/home/views.py`、`app/ylab/{views.py,urls.py}`、`lib/ylinux_xmlrpc.py`(全文252行)、`lib/django_xmlrpc/{views.py,decorators.py,dispatcher.py}`、`lib/markdown/__init__.py`(关键段落)、`templates/{home/base.html,wiki/base.html,wiki/topic.html,wiki/replayAJAX.html,wiki/ajax_add_topic.html,bbs/topic.html,admin/base.html,account/login.html,account/ajax_login.html,ydata/attachment.html}`、`ymedia/js/ylinux.js`(搜索命中)。

**未读/未决**：`app/admin/forms.py` 仅读 79-174 行片段；`app/home/{urls.py}` 只读过一次（已被压缩，内容把握不完全）；`app/bbs/urls.py`/`app/blog/urls.py`/`app/syndication/*` 内容把握不完全；`app/sessions/{backends/cache.py,backends/cached_db.py,tests.py}`；`lib/markdown` 其余预处理器（`html_block`/`HtmlBlockPreprocessor`、`safeMode` 具体实现分支）未逐行读；`templates/` 其余 60+ 模板未逐个审（仅全局搜索 `|safe` 得 8 处）；`ymedia/js/ylinux.js` 未全文读。

---

## 1. 项目概况

- **定位**：YLinux.org 中文 GNU/Linux 社区站点（知识库 + 评论 + 论坛 + 博客 + 用户中心）。
- **规模**：345 文件；`.py` 105、`.html` 101、`.js` 43、`.css` 30、`.scss` 18。最大业务文件 `lib/markdown/__init__.py`(25KB)、`app/ydata/models.py`(17KB)、`app/account/models.py`(15KB)、`app/admin/views.py`(14.5KB)、`app/wiki/views.py`(13.9KB)。
- **语言/年代**：Python 2（`print` 语句、`except X, e:`、`cPickle`、`unicode`、`` `current` `` 反引号、`file()`），Django 1.2/1.3 API（`django.conf.urls.defaults`、`patterns()`、`render_to_response` + `RequestContext`、`execute_manager`、`django.views.generic.simple.redirect_to`）。
- **部署**：FastCGI（`scripts/ylinux.fcgi`：注入 `sys.path`，`DJANGO_SETTINGS_MODULE="ylinux.ysettings"`，`runfastcgi(method="threaded")`）+ Apache `.htaccess`（`RewriteRule ^(.*)$ ylinux.fcgi/$1 [QSA,L]`，静态由 Apache 提供）。
- **仓库历史**：提交为 `unknown`，无 git 历史可参考。

## 2. 技术栈

| 层 | 技术 | 证据 |
|---|---|---|
| 框架 | Django 1.2/1.3 | `settings.py:107` `ROOT_URLCONF='urls'`、`urls.py:11` |
| DB | sqlite3（默认），注释里给 mysql | `settings.py:42-53`，`NAME='ylinux'/USER='ylinux'/PASSWORD='123456'` |
| 会话 | **自研** `ylinux.app.sessions`（db/cache/cached_db/file 四后端） | `settings.py:141`；`sessions/middleware.py:10` `import_module(settings.SESSION_ENGINE)` |
| 认证/授权 | **自研** `ylinux.app.account`（User/Permission/Group） | `settings.py:84,143` |
| 渲染 | Django 模板 + 自研 `@render_to` 装饰器 | `ydata/util.py:16-26` |
| 富文本 | 内置 `lib/markdown`（`Markdown` 类，`safe_mode` 参数存在但多数调用未启用） | `ydata/models.py:14,198,256,260`；`lib/markdown/__init__.py:185-212` |
| XML-RPC | `lib/django_xmlrpc` + `lib/ylinux_xmlrpc.py`（MetaWeblog API） | `settings.py:162-175`，`urls.py:45-48` |
| 前端 | jQuery 1.5.1/1.6.2、jquery-ui 1.8.15、ajaxupload 3.6、SyntaxHighlighter | 模板头、`ymedia/js/` |
| 第三方状态 | `MARKDOWN_AVAILABLE` 未使用；`bbmarkup` 未导入（`ydata/models.py:253` 会 NameError） | 已核实源码无 `import bbmarkup` |

## 3. 关键配置（`settings.py`，逐行核实）

- `DEBUG = True`（`:18`）、`TEMPLATE_DEBUG = DEBUG`（`:19`）→ 生产态也按调试态运行。
- `SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'`（`:79`）**硬编码在仓库**。
- 数据库凭据 `USER='ylinux'` / `PASSWORD='123456'`（`:48-49`）硬编码。
- 邮件配置全空字符串（`:29-35`），`EMAIL_USE_TLS=True`，`EMAIL_PORT=''`。
- `DOMAIN="127.0.0.1:8000"`（`:20`）；`INTERNAL_IPS=('127.0.0.1',)`。
- `sys.path` 同时注入 `PROJECT_ROOT/lib` 与 `PROJECT_ROOT/app`（`:11-16`）→ 造成 `account.models` 与 `ylinux.app.account.models` **双模块名**，`app/account/backends.py:10` 用扁平导入、`:274` 用点分导入，可能产生两套类对象。
- `AUTHENTICATION_BACKENDS=('ylinux.app.account.backends.ModelBackend',)`（`:84`）。
- `LOGIN_URL='/account/login/'`、`LOGOUT_URL='/account/logout/'`、`LOGIN_REDIRECT_URL='/account/profile/'`（`:85-87`，后者**不存在的路径**）。
- `TEMPLATE_LOADERS` 仅 filesystem loader（`:91-96`）；`TEMPLATE_DIRS=PROJECT_ROOT+'/templates'`（`:111-116`）。
- `MIDDLEWARE_CLASSES` **仅 3 项**（`:98-104`）：`CommonMiddleware` + `ylinux.app.sessions.middleware.SessionMiddleware` + `ylinux.app.account.middleware.AuthenticationMiddleware` → **无 CsrfViewMiddleware、无 XFrameOptions、无 SessionMiddleware 标准版**。
- `INSTALLED_APPS`（`:132-151`）：仅 `django.contrib.contenttypes` + 10 个自有 app（`sessions/admin/account/home/ydata/wiki/blog/ylab/me`）+ `django_xmlrpc`。**`django.contrib.auth`、`sessions`、`sites`、`admin` 全部被注释掉**。
  - 注意：`bbs`、`syndication` **不在** INSTALLED_APPS，但 `urls.py:29` include 了 `bbs.urls`；`syndication` 被 `wiki/views.py:9`、`ydata/views.py:7`、`ylab/views.py:6` import。
- `XMLRPC_DEBUG=True`（`:162`）；`XMLRPC_METHODS`（`:164-175`）注册 8 个方法。
- `MEDIA_ROOT=PROJECT_ROOT+'/ymedia/'`、`MEDIA_URL='/ymedia/'`（`:74-75`）。
- **未设置**：`SESSION_ENGINE`、`SESSION_COOKIE_SECURE`、`SESSION_COOKIE_HTTPONLY`、`SESSION_SAVE_EVERY_REQUEST`、`PASSWORD_RESET_TIMEOUT_DAYS`（`account/tokens.py:37` 引用，缺失会 AttributeError）。

## 4. URL 路由结构（`urls.py` + 各 app）

根 `urls.py:18-48`：`home`(`''`)、`admin`(`^admin/`)、`account`(`^account/`)、`wiki`(`^wiki/`)、`blog`(`^blog/`)、`bbs`(`^bbs/`)、`ydata`(`^ydata/`)、`lab`(`^lab/`)、`me`(`^me/`) + `^xmlrpc/$` + `^favicon.ico$`（redirect_to）。
`urls.py:59-63`：`if settings.DEBUG:` 加 `django.views.static.serve` 且 **`show_indexes=True`** → `/ymedia/` 可列目录。

**account**（`account/urls.py`，全部核实）：`^$` index、`^register/$` request_register、`^register/(?P<key>.+)/$` register、`^login/$`、`^logout/$`、`^(?P<id>\d+)/$` show_user、`^password/reset/$`、`^password/reset/(?P<key>.+)/$`、`^login/ajax/$`、`^logout/ajax/$`。**注意：`account:user_not_exist` 名称被 reverse() 引用 7 处但未定义**（`account/views.py:150`、`blog/views.py:22`、`me/views.py:26,49,84,119,156`）→ 触发 `NoReverseMatch`。

**admin**（`admin/urls.py`，全部核实）：`^$`、`^login/$`、permission/group/user/catalog 四套 CRUD，其中 **删除一律走 GET**（`permission/<id>/del`、`group/<id>/del`、`user/<id>/del`、`catalog/<id>/del/`）；`^user/email2all/$`；`^push_news/$`；**`^reboot/$`（注释"危险！"）**；`^update_bbs/$`。

**wiki**（`wiki/urls.py`，全部核实）：只读 `catalog/`、`catalog/<id>/`、`catalog/<id>/<curpage>/`、`topic/<id>/`、`post/<id>/`、`{catalog,topic,post}_not_exist/<id>/`；写 `topic/<id>/addpost/`、`catalog/<id>/addtopic/`、`topic/<id>/edit/`、`topic/<id>/{delete,recycled,hidden,disable_recycled,disable_hidden}/`（**全 GET**，走 `manage_topic`）、`post/<id>/delete/`（GET）；Feed `topic/news/`、`post/news/`；AJAX 10 个（`query_update/<time>/ajax/`、`show_update/ajax/`、`catalog/<id>/ajax/`、`topic/<topicID>/ajax_show_posts/`、`post/<postID>/ajax_show_posts/`、`catalog/<id>/addtopic/ajax/`、`topic/<id>/ajax/`、`post/<postID>/editAJAX/`、`topic/<topicID>/replayAJAX/`、`post/<postID>/replayAJAX/`）。

**ydata**：`^uploadsf/(?P<id>\d+)/$`、`^attachment/<id>/$`、`^attachment/<id>/remove/$`、`^attachment/<id>/download/$`。
**ylab**（全部核实，**三个视图全部无任何鉴权装饰器**）：`^time$`、`^uploadsf$`、`^update_post_profile$`。
**me**：`^$`、`^(?P<id>\d+)/$`、`topics`(+`page_<n>`)、`posts_by_other`、`posts_for_other`、`posts/to|from`（+分页）。

## 5. 认证机制（自研，逐行核实）

**模型**（`account/models.py`）：
- `Permission(name, content_type→ContentType, codename)`，`unique_together=(content_type,codename)`（`:82-104`）。
- `Group(name unique, permissions M2M)`（`:108-120`）。
- `UserManager.create_user / create_superuser / make_random_password`（`:123-148`）。
- `User`（`:151-289`）：`is_staff` 默认 False、**`is_active` 默认 False**、`is_superuser` 默认 False；`last_login`(auto_now)、`date_joined`(auto_now_add)；`groups` M2M、`user_permissions` M2M；资料字段含 `site`(URLField `verify_exists=False`)、`signature`、`theme`(由 `os.listdir(MEDIA_ROOT/themes)` 动态生成 choices，`:40-42`)、`markup`、`post_count`。`get_absolute_url` 用未导入的 `urllib`（`:213`，会 NameError）。
- 口令（`:50-76,228-254`）：`set_password` 固定 `algo='sha1'`，盐 = `get_hexdigest('sha1', str(random.random()), str(random.random()))[:5]`（`random` 非密码级），格式 `sha1$salt$hash`；`check_password` 兼容无 `$` 的旧 md5 并自动升级；**比较用 `hsh == get_hexdigest(...)`，非常量时间**；`UNUSABLE_PASSWORD='!'`。
- `AnonymousUser`（`:293-356`）：`is_authenticated()=False`、`has_perm()=False`、`save/delete/set_password` 抛 NotImplementedError。

**后端**（`account/backends.py`）：
- `ModelBackend.authenticate`（`:19-25`）：`User.objects.get(username=...)` + `check_password`。**未检查 is_active**（由视图层另判）。
- `get_group_permissions`（`:27-59`）：手写原生 SQL（参数化 `cursor.execute(sql,[user_obj.id])`，`qn()` 引号化，未见拼接注入），表名硬编码 `account_permission / account_group_permissions / account_user_groups / django_content_type`。
- `get_all_permissions`/`has_perm`/`has_module_perms`（`:61-79`）+ 缓存 `_perm_cache`/`_group_perm_cache`。
- `RemoteUserBackend`（`:90-148`，`create_unknown_user=True` 自动建号）与 `account/middleware.py:24-85` 的 `RemoteUserMiddleware` **均未在 settings 启用**（死代码；若启用即为认证绕过）。

**胶水层**（`account/__init__.py`，全文核实）：`SESSION_KEY='_auth_user_id'`、`BACKEND_SESSION_KEY='_auth_user_backend'`、`REDIRECT_FIELD_NAME='next'`；`authenticate()` 遍历后端并给 `user.backend` 赋值；`login()`（`:55-77`）先 `user.save()` 更新 last_login，若 session 中已是**其他用户**则 `flush()`、否则 `cycle_key()`（会话固定防护到位）；`logout()` 做 `session.flush()`；`get_user()` 从 session 取 id+backend_path（KeyError → AnonymousUser）。

**中间件**（`account/middleware.py:15-21`）：`process_request` 把 `request.__class__.user = LazyUser()` —— **把 `user` 挂到 HttpRequest 类级别**（全局共享属性），是本项目特有危险写法；`LazyUser.__get__` 缓存到 `request._cached_user`。

**表单/视图**：
- `AuthenticationForm.clean`（`account/forms.py:79-96`）：认证 + 未激活报错 + `request.session.test_cookie_worked()` 校验。
- `login` 视图（`account/views.py:23-49`）：GET 时把 `request.GET.get('next')` 存入 `session['login_redirect_url']`，POST 成功后 `HttpResponseRedirect(session.get('login_redirect_url','/'))` —— **开放重定向面**；未激活 → 403。
- `logout`（`:55-60`）：`next` 直接来自 `request.GET` → `HttpResponseRedirect(previous_url or '/')`，**未校验同源** → 开放重定向。
- `ajax_login`（`:227-246`）：POST-only；**未做 test_cookie 检查**；直接 `authenticate` → `login`。
- 注册：`request_register`（`:63-93`）→ `Register.objects.create_profile(email)` + `send_activation_email()`；`register(request,key)`（`:96-141`）凭 `Register.objects.get(activation_key=key)` + `create_activate_user(...)`。
- 密码重置：`password_reset_request`（`:166-198`）**复用 `Register.activation_key`**（`reset_activation_key()` 重新生成 sha1(salt+email)）→ 邮件正文硬编码 `http://ylinux.org/account/password/reset/%s`；`password_reset(request,key)`（`:201-223`）仅凭 `activation_key` 查 Register → 找 User → `SetPasswordForm` 改密。**`tokens.py` 的 `PasswordResetTokenGenerator`（含时间戳/一次性校验）完全未被使用** → 重置链接**永不过期、可重复使用**。
- 后台登录 `admin/views.py:48-70`：额外要求 `user.is_staff`；`previous_url` 取自 `HTTP_REFERER`（`:65`）→ `HttpResponseRedirect`（`:62`）→ 另一次开放重定向。

## 6. 授权机制

- `User.has_perm(perm)`（`account/models.py:256-277`）：**`not is_active` → False；`is_superuser` → True**；否则遍历后端。
- 装饰器（`account/decorators.py`，全文核实）：`user_passes_test` / `login_required`（`u.is_authenticated()`）/ `permission_required(perm, login_url)`；`_CheckLogin.__call__`（`:77-82`）失败时 **302 跳转 `LOGIN_URL?next=<urlquoted full_path>`**（非 403）→ 授权失败与未登录不可区分，且 `next` 回灌进登录流程。
- 权限字符串：`<app_label>.<codename>`。后台实际使用 `account.{view,create,edit,delete}_{perm,group,user}`、`ydata.{view,create,edit,delete}_catalog`，外加魔法权限 **`just_admin_can_delete`**（`admin/views.py:248-257`，注释称"只有 superuser 为 True"，实际是普通权限名，任何组可被授予）。`/admin/reboot/`、`/admin/push_news/`、`/admin/update_bbs/`、`/admin/user/email2all/` 用 `ydata.delete_catalog` 当"高级权限"门禁（`:358,374,410,431`）。
- **对象级 ACL**：`Catalog.has_access(user)`（`ydata/models.py:91-101`，groups 为空则全员可见）。调用点仅 4 处：`wiki/views.py:141`(add_post)、`:172`(ajax_add_topic)、`:192`(add_topic)、`:423`(replayAJAX POST)。**未覆盖**：`wiki.catalog/topic/post/ajax_show_catalog/ajax_show_posts/ajax_topic/ajax_show_update/index`、`bbs.*`、`blog.*`、`ydata.show_attachment/download_attachment` → 受限目录内容可被按 id 直读。
- 所有权校验：`wiki/views.py:217`(edit_topic)、`:242`(manage_topic)、`:277`(del_post) 手写 `if x.user != request.user: 403`。**缺失**：`editPostAJAX`（`:447-467`，只有 `@login_required`）→ **任何登录用户可改任意帖子正文**；`ydata.remove_attachment`（`:109-114`）只有 `@login_required` 且函数体只渲染模板不删数据。
- `@permission_required` 使用点：`admin/views.py` 22 处（`:75,90,103,111,127,140,148,161,169,185,197,212,220,233,250,261,277,295,321,341,358,374,410,431`）。

## 7. 数据模型与实体关系

业务模型集中在 `account/models.py` 与 `ydata/models.py`（`wiki/bbs/blog/me/home/admin` 的 models.py 均为空壳，已核实）。

```
ContentType ─1:n→ Permission ─n:n→ Group ─n:n→ User
User ─n:n→ Permission(user_permissions)
Register(email unique, activation_key, updated)   ← 同时充当"注册验证"与"密码重置"凭证
sessions.Session(session_key PK, session_data, expire_date) db_table='ylinux_session'

Catalog(self-FK parent, name, summary, groups M2M, position, description,
        post_count, topic_count, last_post FK, last_topic FK)
  └─1:n→ Topic(catalog FK, name, user FK, user_ip, sticky/distillate/closed/
        bloged/wikied/forumed/recycled/hidden, markup,
        subscribers M2M User, tags M2M Tag, view_count, post_count, last_post FK)
        ├─1:n→ Post(topic FK, parent self-FK, user FK, touser FK, markup, body, body_html, user_ip)
        ├─1:n→ Attachment(user FK, topic FK, name, size, path, hash(db_index), description, qtimes, dtimes)
        └─1:n→ Reputation(from_user, to_user, topic, time, sign, reason)
Post ─1:n→ Report(reported_by, post, zapped, zapped_by, created, reason)
Tag(name, user FK, created, total_ref)
```

**关键非数据库存储约定**：
- **Topic 正文存文件**：`body_path = MEDIA_ROOT/ydata/topics/<id>.src`，`body_html_path = <id>.html`（`:147-180`）。`save_file(text)`（`:190-200`）写源文件后 `Markdown(extensions=['fenced_code']).convertFile(..., encoding="utf8", myfilter=ylinux_text_filter)` —— **未设 `safe_mode`**（默认 `False`，`lib/markdown/__init__.py:188`）→ 允许原始 HTML。
- **`Topic.body_html` 属性带副作用**（`:169-180`）：每次访问 `view_count += 1; self.save()`（写库）。
- **`Post.save()` 按 markup 分流**（`:251-273`）：`bbcode` → 引用未导入的 `bbmarkup`（NameError）；`markdown` → `Markdown(self.body, safe_mode='escape')`（唯一安全分支）；**`none` → `Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))`，允许原始 HTML**；随后统一 `urlize()`（`:264`）+ `smiles()`（`:265-266`，若 `SMILES_SUPPORT`）。
- **`AddPostForm.save()`（`ydata/forms.py:46`）与 `replayAJAX`（`wiki/views.py:435`）都硬编码 `markup='none'`** → **所有普通发帖/回复都走"不过滤 HTML"分支**。`EditPostForm` 未改 markup，`editPostAJAX` 改 body 后仍以 `none` 重存（若原帖 markup 非 none，此处仍是原 markup，需注意 `editPostAJAX` 不设 markup，走 `post.save()` 原 markup 分支）。
- 内容引用语法（`ydata/models.py:390-452`，已核实）：`[a:ID]`/`[附件:ID]` → `<a href=…>a.name</a>`；`[w:ID]`/`[wiki:ID]` → `<a>t.name</a>`；`[i:ID]` → `<img src=… alt="img.name"/>`。**`a.name` / `t.name` / `img.name` 直接拼接进 HTML，无转义**（`Attachment.name` 来自上传原始文件名，`Topic.name` 来自用户输入）。另：`IMG_QUOTE` 分支 `except Topic.DoesNotExist`（`:445`）捕获错类型，`Attachment.DoesNotExist` 会外泄。
- 附件存储：`MEDIA_ROOT/ydata/attachments/<id>-<user_id>-<f.name>`（`ydata/views.py:78`），`f.name` **未做 basename/净化**；`Attachment.get_absolute_path()` 用 `os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, self.path)`。
- `ydata/settings.py`（全文核实）：`TOPICS_DIR='ydata/topics'`、`ATTACHMENT_UPLOAD_TO='ydata/attachments'`、`ATTACHMENT_SIZE_LIMIT=512*1024`、`SMILES_SUPPORT=True`、`ATTACHMENT_SUPPORT=True`，另有大量 DjangoBB 遗留配置（`AVATARS_UPLOAD_TO`、`PM_SUPPORT`、`AUTHORITY_STEP_*` 等未使用）。

## 8. 模板渲染方式

- 集中 `templates/<app>/`，仅 filesystem loader → 模板名硬编码（如 `'wiki/topic.html'`）。
- **自研 `@render_to(template)` 约定**（`ydata/util.py:16-26`）：视图返回 dict → 用 `render_to_response(tmpl, output, context_instance=RequestContext(request))`；非 dict 原样返回；dict 中 `TEMPLATE` 键可覆盖模板名。几乎所有 view 都是 `@login_required`/`@permission_required` 在上、`@render_to` 在下的叠加。
- `build_form(Form, request, GET=False, ...)`（`ydata/util.py:110-121`）统一构造表单，`POST` 时传 `(request.POST, request.FILES)`。
- **自动转义默认开启**；全局 `|safe` 仅 8 处（已核实）：`app/wiki/utils.py:18`、`templates/wiki/topic.html:54,59`、`wiki/post.html:12`、`wiki/editPostAJAX.html:19`、`wiki/replayAJAX.html:16`、`bbs/topic.html:23,30` —— 全用于 `body_html`/`POST_HTML`。
- **字符串嵌模板**：`app/wiki/utils.py:5-36` `POST_MAIN` 用 `Template()`+`Context()` 手写拼接，`render_post()` 递归拼子帖（`:23-36`）；其中 `{{ post.body_html|safe }}`（`:18`）。
- **直接拼 HTML 响应**（XSS/反射面，均已核实）：`account/views.py:102`（`'<h1>错误的 Key ： %s </h1>' % key`）、`:208`（同）、`:213`（`register.email`）；`wiki/views.py:400,424`（静态串）；`ydata/views.py:43,91`（`%` 注入 `attachment.name`、`notes`）；`ylab/views.py:32-33`（`attachment.name`/`size` 注入 `<script>`）。
- **AJAX 片段 → DOM**：`ymedia/js/ylinux.js:116,133,200` 用 `.html(msg)` / `.html(retData)` 插入服务端片段（SSTI/存储 XSS 前端汇聚点）。
- CSRF：全仓库仅 `templates/wiki/ajax_add_topic.html:56` 一处 `{% csrf_token %}`，且**中间件未启用**，该 token 无效。
- 模板缺失（已核实视图/URL 引用了但文件不存在）：`admin/del_permission.html`、`admin/del_group.html`、`admin/del_user.html`。

## 9. 自定义安全模式与约定（汇总）

1. **完全自研 authn/authz 栈**（`account.*`），`django.contrib.auth` 未安装；`account/backends.py` 与 `ylinux.app.account.backends` 双路径导入 → 两套类对象。
2. **完全自研会话栈**（`app/sessions/*`）：`encode/decode` = `base64(pickle + md5(pickle+SECRET_KEY))`（`sessions/models.py:12-19,60-71`、`backends/base.py:86-102`）→ **MD5 校验 + `pickle.loads` 反序列化**；`backends/file.py:39-41` 有 `os.path.sep in session_key` 目录穿越防护；`middleware.py:37-41` `set_cookie(..., secure=settings.SESSION_COOKIE_SECURE or None)`，**未设 HttpOnly/Secure**（settings 也未设置）；`settings.SESSION_ENGINE` 未定义 → 自研 SessionMiddleware 会 `import_module` 到 `django.contrib.sessions.backends.db`（该 app 未安装，运行时风险）。
3. **全站无 CSRF**：无 CsrfViewMiddleware + 大量状态变更走 **GET**（admin 四类 del、wiki delete/recycled/hidden/disable_*、post delete、`/admin/reboot/`、`/admin/push_news/`、`/admin/user/email2all/`、`/lab/update_post_profile`）。
4. **`@render_to` + `build_form`** 是唯一渲染/表单约定。
5. **权限字符串 `<app>.<codename>` + 魔法权限 `just_admin_can_delete`**；`permission_required` 失败 = 302 重定向。
6. **目录级 ACL 唯一入口 `Catalog.has_access(user)`**，仅覆盖 4 个写视图，读视图与 bbs/blog 全覆盖。
7. **内容渲染安全约定**：`Post.markup='none'`、`Topic.save_file()` 均**不启用 `safe_mode`**；`ylinux_text_filter` 在渲染期二次拼 HTML（`[a:]/[w:]/[i:]`）；`urlize`/`smiles` 后处理（`ExcludeTagsHTMLParser` 跳过 `a`/`code`，其 `unescape` 被覆写为 no-op，注释明确为防 XSS）。
8. **IP 记录**：`ylinux_get_ip(request)`（`ydata/util.py:164-175`）**无条件信任 `HTTP_X_FORWARDED_FOR` 首值** → `Topic.user_ip`/`Post.user_ip` 可伪造。
9. **上传约定**：`ydata.upload_single_file` 按 sha1 去重（`Attachment.hash`），`ATTACHMENT_SIZE_LIMIT` 512KB 限制，原始 `f.name` 直接拼路径；`ylab.upload_single_file`（`:24-34`）**无鉴权、无大小/类型限制**，只读取 `req.FILES.values()[0]` 返回 script 片段。
10. **邮件约定**：注册/重置邮件正文硬编码 `http://ylinux.org/...`；`admin.email_to_all`（`:375-406`）把 `sender` 当 `from_email`、遍历全部用户逐个 `send_mail`；`admin.push_news`（`:432-481`）把全部 email 作 `bcc`；`home.contact`（`home/views.py:34-55`）把 `sender` 加入 recipients、以其为 from_email。
11. **危险/调试端点**：`/admin/reboot/`（`os.popen('whoami')` + `os.system('killall -u %s' % user)`，`admin/views.py:359-365`）、`/admin/update_bbs/`（全表写库）、`/lab/time`、`/lab/uploadsf`、`/lab/update_post_profile`（无鉴权全表写库，`:37-48`）、`/wiki/query_update/<time>/ajax/`（`float(time)` → `datetime.fromtimestamp`）。
12. **死代码**（避免误报）：`RemoteUserBackend`/`RemoteUserMiddleware`；`lib/django_xmlrpc/decorators.py:115-179` 的 `permission_required`（xmlrpc 实际用 `has_auth`）；`ylinux_xmlrpc.blogger_*`（引用未定义的 `auth_user/Site/BLOG_ID/BlogEntry`）；`syndication/feeds.py` 的 `Feed`；`account.views.list_all_user`（`:160-164` 返回 None）；`Post.save` 的 `bbcode` 分支；`ydata/forms.py:57-66` 的 `save_attachment`（用未在模型定义的 `content_type`/`post` 字段）；`account/models.py:207` 的 `update_read`（引用不存在的 `user.posttracking`）。
13. **`admin/views.py:80,202,265,284` 的 `if hasattr(request,'user')` + 未初始化局部变量**（`create_perm` 等）→ 边界条件下 `UnboundLocalError`。

## 10. 攻击面清单（已核实位置）

| 面 | 位置 | 依据 |
|---|---|---|
| 存储型 XSS | `Post.body_html`（markup='none'）+ 8 处 `\|safe`；`ylinux_text_filter` 拼 `a.name`/`t.name`/`img.name`；`Attachment.name` 注入 `<script>` | `ydata/models.py:258-266,396-452`；`ydata/views.py:91`；`wiki/utils.py:18` |
| 反射型 XSS | `account/views.py:102,208,213`；`ydata/views.py:43,91`；`ylab/views.py:32-33` | 直接 `%` 拼 `HttpResponse`/`HttpResponseForbidden` |
| CSRF | 全站（无中间件）+ GET 状态变更（admin del、wiki manage_topic、post del、`/admin/reboot/`） | `settings.py:98-104`；`admin/urls.py:16,24,33,41`；`wiki/urls.py:34-40` |
| 越权/IDOR | `wiki.editPostAJAX`（无所有权校验，任意登录用户改任意帖）；`ydata.download_attachment`（无鉴权）；`ydata.remove_attachment`（无所有权）；wiki/bbs/blog 读视图绕过 `has_access` | `wiki/views.py:447-467`；`ydata/views.py:117-149,109-114`；`wiki/views.py:51-128` |
| 路径穿越/任意文件写 | `ydata.upload_single_file` 用原始 `f.name` 拼路径（`ydata/views.py:78`）；`ylinux_xmlrpc.new_media` 用 `os.path.basename` 但目标目录未创建、`settings` 未 import（`:120-124`） | 已核实 |
| 命令执行 | `admin/views.py:362-363` `os.popen('whoami')` + `os.system('killall -u %s' % user)` | `user` 源自 `whoami`（间接），仍属危险模式 |
| 反序列化 | `sessions/models.py:67`、`sessions/backends/base.py:98` 的 `pickle.loads`（MD5(SECRET_KEY) 校验） | `SECRET_KEY` 硬编码 → 校验可伪造 |
| 弱口令散列 | sha1 + 5 位 `random.random()` 盐；非常量时间比较；无复杂度校验；`SetPasswordForm`/`RegisterForm` 无长度下限 | `account/models.py:70-76,232-234` |
| 密码重置失效 | 复用 `Register.activation_key`（sha1(salt+email)），**无过期、可重复使用、与 `tokens.py` 无关**；`Register.objects.get(activation_key=key)` 无唯一约束（`activation_key` 非 unique） | `account/views.py:183-191,206-219`；`account/models.py:389-430` |
| XML-RPC 授权缺失 | 8 个方法仅 `has_auth`（认证即全权）：`delete_topic`/`delete_all_topic`/`edit_topic`/`new_topic` 可操作任意对象；`XMLRPC_DEBUG=True` + `if DEBUG: print request.raw_post_data` | `lib/ylinux_xmlrpc.py:39-212`；`settings.py:162`；`django_xmlrpc/views.py:82-89` |
| 信息泄露 | `DEBUG=True`；`/ymedia/` `show_indexes=True`；`print` 调试输出（`ydata/views.py:97,124`）；DB/邮件凭据、SECRET_KEY 硬编码 | `settings.py:18,48-49,79`；`urls.py:59-63` |
| 开放重定向 | `account/views.py:60`（`next` 直用）、`:38`（session 中的 next）、`admin/views.py:62,65`（`HTTP_REFERER`） | 已核实 |
| 会话 | Cookie 无 Secure/HttpOnly；`SESSION_ENGINE` 未定义与安装后端不一致；`login()` 的 `flush`/`cycle_key` 已实现 | `sessions/middleware.py:37-41`；`settings.py` |
| 邮件滥用 | `home.contact`（sender 进收件人 + 作 from）；`admin.email_to_all`；`admin.push_news`（全站 bcc） | 已核实 |
| 无鉴权管理端点 | `/lab/time`、`/lab/uploadsf`、`/lab/update_post_profile`（全表写库） | `ylab/views.py:18-48`；`ylab/urls.py` |

## 11. 后续阶段建议入口顺序

1. `app/ydata/models.py`（`Post.save` / `Topic.save_file` / `ylinux_text_filter`）→ `templates/**` `|safe` 汇聚点：XSS 链路。
2. `app/wiki/views.py`（`editPostAJAX` / `replayAJAX` / `manage_topic` / 读视图 `has_access` 缺失）→ 越权 + XSS。
3. `app/account/*`（认证/会话/权限/密码重置）→ 认证与授权缺陷。
4. `app/admin/views.py` + `app/admin/urls.py` → 后台越权、GET 删除、`/admin/reboot/`、`/admin/push_news/`。
5. `app/ydata/views.py` + `app/ylab/views.py` → 上传/下载、路径拼接、无鉴权端点。
6. `lib/ylinux_xmlrpc.py` + `lib/django_xmlrpc/` → 远程接口授权。
7. `settings.py` + `urls.py` → 配置类问题（DEBUG、凭据、中间件缺失、`show_indexes`）。
