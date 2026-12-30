# 阶段一：项目画像

当前工具集中没有 `finish` 或 `finish_review` 函数，也没有登记发现项（finding）的函数（工具只有 `repo_overview`、`list_files`、`search`、`read_file`），因此我无法调用它们；以下直接输出最终的结构化项目画像。

---

# YLinux.org 项目画像（供后续所有分析阶段使用）

## 0. 结论摘要（先读这段）

- 这是一个 **Python 2 + Django 1.3/1.4 世代**的中文社区站点，包含 **自研的认证授权栈**（不使用 `django.contrib.auth/sessions/admin`）、**以文件系统作为正文存储**（Markdown 文件与 HTML 文件）和 **自研后台 CRUD**，此外还通过 **XML-RPC** 暴露内容写入接口。
- **全局没有 CSRF 中间件**；在 101 个模板中，只有 1 处使用 `{% csrf_token %}`。
- 权限模型是自建的 RBAC，权限串为 `<app_label>.<codename>`；`Catalog.has_access()` 是唯一的行级、目录级授权，且属于“按组白名单”模型。
- **内容渲染链路是主要的注入风险面**：`markdown` 库 2.0.3 默认 `safe_mode=False`；`Topic.save_file()` 未传 `safe_mode`；`Post.save()` 的 `markup='none'` 分支也不净化；共有 8 处用 `|safe` 输出 `body_html`；`ylinux_text_filter` 用未转义的字符串拼接生成 HTML。
- `DEBUG=True`、`XMLRPC_DEBUG=True`、`/ymedia/` 目录可列举内容（`show_indexes=True`）、`lab` 实验端点和 `/xmlrpc/` 上线后都可访问。

---

## 1. 技术栈与框架

| 维度 | 结论 | 证据 |
|---|---|---|
| 语言 | Python 2.x（`print` 语句、`unicode`、`except E, e`、`` `current` ``、`cPickle`、`has_key`） | `app/ydata/views.py:97`、`lib/ylinux_xmlrpc.py:140`、`app/ylab/views.py:21`、`app/sessions/models.py:4`、`app/sessions/backends/base.py:109` |
| 框架 | Django 1.x（`patterns()` + `include(namespace=)`、`render_to_response`、`@models.permalink`、`EmptyManager`、`django.utils.hashcompat`、`django.utils.importlib`） | `urls.py:11,24-32`、`app/account/models.py:12-14`、`app/account/__init__.py:5`、`app/sessions/backends/base.py:14` |
| 数据库 | 默认 sqlite3（`NAME='ylinux'`，并写有空的 USER、PASSWORD、HOST、PORT 配置）；生产脚本使用 MySQL | `settings.py:42-53`、`scripts/back_web.sh:27` |
| 模板引擎 | 仅使用 DTL，只启用了 filesystem loader，`TEMPLATE_DIRS = PROJECT_ROOT/templates` | `settings.py:91-96,111-116` |
| 认证 | 完全自研 `account`（`__init__.py` + `backends.py` + `decorators.py` + `context_processors.py` + `middleware.py`）；`django.contrib.auth` **在 `INSTALLED_APPS` 中被注释掉了** | `settings.py:98-104,132-151` |
| 会话 | 自研 `sessions`（fork 自 Django session 框架）：`Session(session_key PK, session_data, expire_date)`，`db_table='ylinux_session'`；备有 `db/cache/cached_db/file` 四种后端 | `app/sessions/models.py:47-56`、`app/sessions/backends/*` |
| Markdown | 仓库自带 **markdown 2.0.3**；**`safe_mode` 默认是 `False`**（这是关键） | `lib/markdown/__init__.py:44,188-212,580,615` |
| XML-RPC | `lib/django_xmlrpc` 0.1.1 + `lib/ylinux_xmlrpc.py`（MetaWeblog 子集），由 `settings.XMLRPC_METHODS` 注册 | `settings.py:161-177`、`lib/django_xmlrpc/views.py:122-149` |
| 前端 | jQuery 1.5.1/1.6.2、jQuery UI 1.8.15、SyntaxHighlighter、ajaxupload 3.6、`ymedia/js/ylinux.js`（AJAX 登录、回复、编辑） | `templates/wiki/base.html:9`、`templates/admin/base.html:13-31`、`ymedia/js/ylinux.js:106-205` |
| 部署 | FastCGI（`sh scripts/ylinux.fcgi`，其 `DJANGO_SETTINGS_MODULE="ylinux.ysettings"` 指向 **仓库中不存在的模块**）+ Apache `.htaccess` 重写 | `scripts/ylinux.fcgi:21`、`scripts/.htaccess:22-24` |
| 静态资源与上传文件 | `MEDIA_ROOT = PROJECT_ROOT/ymedia/`，`MEDIA_URL='/ymedia/'`；当 `DEBUG=True` 时挂载 `/ymedia/` 且 `show_indexes=True` | `settings.py:74-75`、`urls.py:59-63` |

### 关键配置现状（`settings.py`）
- 安全相关：`DEBUG=True`(:18)、`TEMPLATE_DEBUG=DEBUG`(:19)、`XMLRPC_DEBUG=True`(:162)、`INTERNAL_IPS=('127.0.0.1',)`(:22)、`SECRET_KEY` 以明文硬编码在代码中(:79)（`'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'`）。
- `MIDDLEWARE_CLASSES` **只有 3 项**（:98-104）：`CommonMiddleware`、`ylinux.app.sessions.middleware.SessionMiddleware`、`ylinux.app.account.middleware.AuthenticationMiddleware`。
  → 因此没有 `CsrfMiddleware`，也没有 `XFrameOptionsMiddleware`，`SESSION_COOKIE_SECURE` 等配置未设置。
- `AUTHENTICATION_BACKENDS=('ylinux.app.account.backends.ModelBackend',)`(:84)；`LOGIN_URL='/account/login/'`、`LOGOUT_URL='/account/logout/'`、`LOGIN_REDIRECT_URL='/account/profile/'`（**没有对应路由**）(:85-87)。
- `INSTALLED_APPS` 使用 **`ylinux.app.*` 长路径**(:141-150)，而业务代码内部一律使用 **短路径**（`account.models`、`ydata.models`…）；这种双路径并存依赖于把 `PROJECT_ROOT/app` 和 `PROJECT_ROOT/lib` 加入 `sys.path`（`settings.py:10-16`，`manage.py:7-9`）。
- 业务配置集中在 `app/ydata/settings.py`（所有项都通过 `getattr(settings, KEY, default)` 可被项目 settings 覆盖）：`TOPICS_DIR='ydata/topics'`(:61)、`ATTACHMENT_UPLOAD_TO='ydata/attachments'`(:65)、`ATTACHMENT_SIZE_LIMIT=512*1024`(:66)、`SMILES_SUPPORT=True`(:69)、`ATTACHMENT_SUPPORT=True`(:64)、表情正则表 `SMILES`(:82-95)。

---

## 2. 认证机制

### 2.1 认证管线（`app/account/__init__.py`，等价 `django.contrib.auth`）
- 常量：`SESSION_KEY='_auth_user_id'`、`BACKEND_SESSION_KEY='_auth_user_backend'`、`REDIRECT_FIELD_NAME='next'`(:7-9)。
- `load_backend(path)` → `import_module`(:12-29)；`get_backends()` 读取 `AUTHENTICATION_BACKENDS`(:31-38)。
- `authenticate(**credentials)`：遍历 backend，只要有一个返回非 None 就返回该用户，并把 `user.backend='module.Class'` 标到用户对象上(:40-53)。
- `login(request, user)`：把 `last_login` 更新后保存；如果 session 中已经存在 **其他** 用户的 id，就 `session.flush()`，否则调用 `cycle_key()`；然后写入两个 session key(:55-77)。
- `logout(request)`：先 `session.flush()`，并把 `request.user` 设为 `AnonymousUser()`(:79-87)。
- `get_user(request)`：按 session 中记录的 backend 路径取回用户；如果发生 `KeyError`，就返回 `AnonymousUser`(:89-100)。

### 2.2 认证后端（`app/account/backends.py`）
- `ModelBackend.authenticate(username, password)`：执行 `User.objects.get(username=...)` 和 `user.check_password()`(:19-25)，**不检查 `is_active`**（激活状态由调用方检查）。
- `get_group_permissions`：**手写 SQL 加 `connection.cursor()`**：用 `qn = connection.ops.quote_name` 拼表名和列名，值使用 `%s` 参数化（:42-57）；表名为 `account_permission`、`account_group_permissions`、`account_user_groups`、`django_content_type`；结果保存在 `_group_perm_cache`(58)。
- `get_all_permissions`：合并 `user_permissions.select_related()` 和组权限，并缓存到 `_perm_cache`(61-65)。
- `has_perm(user_obj, perm)`：判断 `perm in 权限集合`（纯字符串集合成员判断）(67-70)；`has_module_perms` 取 `perm[:perm.index('.')]` 进行比较(72-79)。
- `get_user(user_id)` → `User.objects.get(pk=...)`(83-87)。
- `RemoteUserBackend`(:90-148) 存在但**未启用**（其中 `authenticate(remote_user)` 会自动创建用户，属于危险的后门）。

### 2.3 中间件
- `app/account/middleware.py`：`LazyUser` 描述符把 `request.user` 变成惰性属性(:7-12)；`AuthenticationMiddleware.process_request` 先断言 session 存在，再挂载 `LazyUser`(:15-21)；`RemoteUserMiddleware`(:24-85) 未启用。
- `app/sessions/middleware.py`：按 `settings.SESSION_ENGINE` 动态 `import_module` 加载 `SessionStore`，用 Cookie 中的 session_key 构造(:9-12)；响应阶段在 `modified or SESSION_SAVE_EVERY_REQUEST` 时保存并写 Cookie（`secure=settings.SESSION_COOKIE_SECURE or None`）(:14-42)。

### 2.4 会话编码（**关键自研加密模式**）
- `SessionBase.encode`：`base64(pickle.dumps(dict, HIGHEST_PROTOCOL)) + md5(pickled + SECRET_KEY)`（**MD5 + 密钥后缀**，不是 HMAC）(`app/sessions/backends/base.py:86-90`)；`decode` 先比对 md5，不符则抛出 `SuspiciousOperation`，再执行 `pickle.loads`(92-102)。`app/sessions/models.py:13-19,60-71` 有同构副本。
- session key：`md5(randrange(0,2<<63), pid, time.time(), SECRET_KEY)`(:131-146)；如果存在 `SystemRandom`，就使用它(:17-20)。
- `flush()` = clear + delete + create；`cycle_key()` 保留数据但更换 key(:233-250)。
- **依赖 `django.contrib.sessions` 的可用性**：`Session` 模型定义在 `app/sessions/models.py`，但 `settings.INSTALLED_APPS` 中**没有 `sessions`**，`SESSION_ENGINE` 也未显式设置 → 实际生效后端与表名需要在运行时验证。

### 2.5 密码存储（`app/account/models.py`）
- `get_hexdigest(algorithm, salt, raw)` 支持 `md5`、`sha1`、`crypt`(:50-66)。
- `set_password(raw)`：固定 `algo='sha1'`；**salt = `sha1(random.random(), random.random())[:5]`（5 位十六进制，且 `random.random` 不是 CSPRNG）**；格式为 `algo$salt$hash`(:228-234)。
- `check_password(raw)`：如果 `password` 不含 `$`，就按 **遗留无盐 MD5** 比对，成功后**自动升级**为加盐 sha1 并 `save()`(:236-250)；最终调用模块级 `check_password(raw, encoded)`，内部用 `==` 比较（**不是恒定时间比较**）(:70-76)。
- `set_unusable_password()` → `password='!'`(:44,252-254)。

### 2.6 登录 / 注册 / 重置流程（`app/account/views.py` + `urls.py`）
- `login`(`/account/login/`)：`AuthenticationForm` → `authenticate` → 检查 `is_active` → `login()`；**GET 时**把 `?next=` 存入 `request.session['login_redirect_url']`，登录成功后**原样重定向到该 session 中记录的目标**(:24-49)；使用 `set_test_cookie` 和 `test_cookie_worked` 校验 Cookie。
- `logout`(`/account/logout/`)：**没有 `@login_required`**（`@login_required` 在第 54 行被注释掉了），直接把 `?next=` 作为重定向目标(:55-60)。
- `ajax_login`(`/account/login/ajax/`)：只接受 POST，从 `request.POST.get('username'/'password')` 取值，没有 CSRF 校验(:227-246)。
- `ajax_logout`(`/account/logout/ajax/`)：对**任意 HTTP 方法**生效，没有 CSRF 校验(:249-254)，并由 `GET $.load()` 调用(`ymedia/js/ylinux.js:123-125`)。
- 注册分两步：`request_register`(提交 email → 创建 `Register` 记录 → 发送含 key 的 URL)(:63-93) → `register(key)`(凭 key 创建用户)(:96-141)。
- 重置密码也分两步：`password_reset_request`(提交 email → 查找 `Register` 或新建 → 发送含 key 的 URL)(:166-198) → `password_reset(key)`(用 `SetPasswordForm` 改密)(:201-223)。
- 管理员登录 `app/admin/views.py:48-70`：额外要求 `is_active and is_staff`；GET 时把 `HTTP_REFERER` 存入 `request.session['previous_url']`，登录后按它重定向(:62-65)。
- 模板上下文：`app/account/context_processors.py:6-23` 向所有模板注入 `user` 与 `perms`（`PermWrapper`）。

---

## 3. 授权机制（RBAC）与自定义安全约定

### 3.1 数据模型层
- `Permission(name, content_type→django_content_type, codename)`，`unique_together(content_type, codename)`（`app/account/models.py:82-104`）。
- `Group(name, permissions M2M Permission)`(:108-120)。
- `User.groups M2M Group`、`User.user_permissions M2M Permission`(:177-180)；`is_staff`（能否进入 Admin）、`is_active`、`is_superuser`(root)(:168-172)。
- `UserManager`：`create_user/create_superuser/make_random_password`(:123-148)。

### 3.2 权限判定链
`User.has_perm(perm)`：`is_active` 为假 → False；`is_superuser` → True；否则遍历 `AUTHENTICATION_BACKENDS` 的 `has_perm`（`app/account/models.py:256-277`）。`AnonymousUser.has_perm/has_module_perms` 恒为 False(:340-348)。

### 3.3 装饰器（`app/account/decorators.py`）
`user_passes_test` / `login_required` / `permission_required(perm, login_url=None)` 统一走 `_CheckLogin.__call__`：测试不通过时，`redirect('%s?%s=%s' % (login_url, 'next', urlquote(request.get_full_path())))`(:77-82)。此约定说明装饰器依赖 `request.user`，而 `request.user` 由 `AuthenticationMiddleware` 提供的 `LazyUser` 解析而来。

### 3.4 权限串命名约定
格式为 `<app_label>.<codename>`：
- `account.view_perm | create_perm | edit_perm | delete_perm`（`app/admin/views.py:75,90,103,111,127`）
- `account.view_group | create_group | edit_group | delete_group`（:140-185）
- `account.view_user | create_user | edit_user | delete_user`（:197-233）
- `ydata.view_catalog | create_catalog | edit_catalog | delete_catalog`（:261-341）
- `ydata.edit_topic`（`app/wiki/views.py:70,91,114,359`）
- 特殊约定：`'just_admin_can_delete'` —— 源码注释明确说明这是“冒险的技巧”，只有 superuser 能通过（`app/admin/views.py:248-250`）。
- “高级权限门槛”复用约定：`reboot`、`email_to_all`、`update_bbs`、`push_news` 都复用 `ydata.delete_catalog` 做权限门（:358,374,410,431）。

### 3.5 行级和对象级授权（自行实现，口径不统一，**这是审计重点**）
- 目录级：`Catalog.has_access(user)`（`app/ydata/models.py:91-101`）：如果 `Catalog.groups` 非空，则匿名用户拒绝；登录用户通过 `self.groups.get(user__pk=user.id)` 判断成员；如果 `groups` 为空，则所有人可访问（fail-open）。调用点为：`wiki/add_post`(:141)、`wiki/add_topic`(:192)、`wiki/ajax_add_topic`(:172)、`wiki/replayAJAX`(:423)。
- 所有权检查：`topic.user != request.user` → `HttpResponseForbidden`（`wiki/edit_topic:217-218`、`wiki/manage_topic:242-243`、`wiki/del_post:277-278`）。
- **不一致之处（已核实）**：`wiki/editPostAJAX`(:447-467) 只有 `@login_required`，**没有所有者校验**；`ydata/remove_attachment`(:109-114) 只有 `@login_required`，**没有归属校验**；`ydata/download_attachment`(:117-149) **没有认证**。
- 模板层用 `{% ifequal user topic.user %}`、`{% if user.is_staff %}`、`{% if user.is_authenticated %}` 控制按钮是否显示（`templates/wiki/topic.html:42-48`、`templates/wiki/base.html:45-53,71-73`）——仅前端隐藏，后端仍需以视图为准。

### 3.6 与安全相关的自定义约定汇总
1. **完全自研的认证授权栈**：不引入 `django.contrib.auth/sessions/admin`，因此 Django 自带的安全加固（PBKDF2、恒定时间比较、`resolve_url` 白名单跳转、CSRF 中间件）全部失效。
2. **全局没有 CSRF**：`MIDDLEWARE_CLASSES` 没有 CSRF；全仓库仅 `templates/wiki/ajax_add_topic.html:56` 一处 `{% csrf_token %}`；仅 `lib/django_xmlrpc/views.py:73` 一处 `@csrf_exempt`。
3. **重定向目标不做白名单校验**：`account/login` 的 `next`（`app/account/views.py:38,44`）、`account/logout` 的 `next`(:58-60)、`admin/login` 的 `HTTP_REFERER`（`app/admin/views.py:62-65`）。
4. **以文件系统作为内容存储**：Topic 正文写入 `MEDIA_ROOT/ydata/topics/<id>.src`，再生成 `<id>.html`（`app/ydata/models.py:147-157,190-200`）；附件写入 `MEDIA_ROOT/ydata/attachments/`（`app/ydata/views.py:78-88`、`Attachment.get_absolute_path()` `app/ydata/models.py:373-375`）。
5. **直接拼接字符串生成 HTML**：`ylinux_text_filter`（`app/ydata/models.py:396-452`）会把 `Attachment.name`、`Topic.name` 未经转义地拼入 `<a>`、`<img>`；`ExcludeTagsHTMLParser.__html_attrs`（`app/ydata/util.py:68-72`）原样拼属性；`string.Template` 拼 `<script>` 内联回调（`app/ydata/views.py:23-28,43,91-95`）。
6. **错误页约定**：`*_not_exist/<id>/` 友好页加 `redirect`；但 `account:user_not_exist` 这个 URL name **并未在 `app/account/urls.py` 中定义**，因此 `app/account/views.py:150`、`app/me/views.py:26,49,84,119,156`、`app/blog/views.py:22` 的异常分支会触发 `NoReverseMatch`。
7. **视图返回 dict 的约定**：`@render_to`（`app/ydata/util.py:16-26`）——返回 dict 就渲染，返回 `HttpResponse` 或重定向就原样返回；dict 可含 `TEMPLATE` 键覆盖模板名。
8. **`build_form` 约定**：`app/ydata/util.py:110-121`，按 HTTP 方法自动绑定 POST 或 GET 到表单。
9. **开发与调试遗留**：`DEBUG=True`、`XMLRPC_DEBUG=True`、`print` 调试（`app/ydata/views.py:97,124`、`lib/django_xmlrpc/views.py:83,89`）、`show_indexes=True`、`/lab/` 实验端点、`scripts/ylinux.fcgi` 指向不存在的 settings。

---

## 4. 数据模型与实体关系

### 4.1 `app/account/models.py`
- `Permission` ←FK `django_content_type.ContentType`；`Group.permissions` M2M `Permission`；`User.groups` M2M `Group`；`User.user_permissions` M2M `Permission`。
- `User`：`username`(unique,32)、`first_name/last_name`、`gender`、`email`(unique)、`password`(128)、`is_staff/is_active/is_superuser`、`last_login(auto_now)`、`date_joined(auto_now_add)`；扩展资料 `site/jabber/icq/qq/msn/aim/yahoo/location/signature/time_zone/language/theme/show_signatures/privacy_permission/markup/post_count`（:151-207）。**自建 User，不设 Profile**（:184 注释）。`theme` 的 choices 是**导入期执行 `os.listdir(MEDIA_ROOT/themes)` 生成的**（:40-42）；`get_absolute_url()` 引用**未导入的 `urllib`**（:213）。
- `AnonymousUser`（:293-357）。
- `Register(email, activation_key, updated)`（:389-430）：存放注册/重置密码的 key；`RegisterManager.create_profile/create_activate_user`（:359-386）；`SHA1_RE` 用于校验 key 格式（:46,374）；`send_activation_email()` 内硬编码 `http://ylinux.org/account/register/%s`（:419）；`reset_activation_key()` 里 `email = ...` 的赋值**没有写回 `self.email`**（:424-430）。

### 4.2 `app/ydata/models.py`（全站内容的核心模型）
- **`Catalog`**（目录/版块，自引用树）：`parent→self`、`name`、`summary`、**`groups M2M Group`（访问控制字段）**、`position`、`description`、`created/updated`、`post_count`、`topic_count`、`last_post→Post`、`last_topic→Topic`；`children` 属性、`has_access(user)`（:46-101）。
- **`Topic`**（主题/知识点）：`catalog→Catalog`、`name`、`created/updated`、`user→User`、`user_ip`、`views`（已弃用）、`sticky`、`distillate`、`closed`、`bloged/wikied/forumed`、`recycled`、`hidden`、`markup`、`subscribers M2M User`、`tags M2M Tag`、`view_count`、`post_count`、`last_post→Post`（:106-143）。
  - 正文**不存入数据库**：`body`、`body_html` 是属性，读取 `MEDIA_ROOT/ydata/topics/<id>.src` 与 `.html`（:147-180）。
  - `body_html` 属性有副作用：`view_count += 1; save()`（:170-172）→ 渲染模板即写库。
  - `save_file(text)`：写 `.src`，再执行 `Markdown(extensions=['fenced_code']).convertFile(input=..., output=..., encoding="utf8", myfilter=ylinux_text_filter)` 生成 `.html`（:190-200）——**没有传 `safe_mode`**。
  - `update_read(user)` 依赖不存在的 `user.posttracking`（:206-224）。
- **`Post`**（回复）：`topic→Topic`、`parent→self`（楼中楼）、`user→User`、`touser→User`（被回复者）、`created/updated`、`markup`、`body`、`body_html`、`user_ip`（:227-249）。
  - `save()` 按 markup 分派：`bbcode` → 调用**未导入的 `bbmarkup`**（:253，NameError，该分支实际不可用）；`markdown` → `Markdown(body, safe_mode='escape')`（:256，**唯一带净化的分支**）；`none` → `Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(body))`（:260，**没有 `safe_mode`**）；随后统一执行 `urlize()` 和 `smiles()`（:264-266）；自动设置 `touser`（:271）。
  - `delete()` 会级联重算 `topic.last_post/post_count` 与 `catalog.last_post/post_count/topic_count`（:275-294）。
- `Reputation(from_user→User, to_user→User, topic→Topic, time, sign, reason)`（:315-328）。
- `Report(reported_by→User, post→Post, zapped, zapped_by→User, created, reason)`（:332-345）。
- `Attachment(user→User, topic→Topic, name, size, path, hash(sha1, db_index), description, qtimes, dtimes, created, updated)`；`get_absolute_path()` = `MEDIA_ROOT/ATTACHMENT_UPLOAD_TO/path`（:349-375）。**无 `content_type` 字段**（但 `app/ydata/forms.py:59` 传入了 `content_type=`）。
- `Tag(name, user→User, created, total_ref)`（:378-387）。
- 引用语法正则 `ATTACHMENT_QUOTE`（`[a:N]`/`[附件:N]`）、`WIKI_QUOTE`（`[w:N]`）、`IMG_QUOTE`（`[i:N]`）（:392-394）和 `ylinux_text_filter()`（:396-452）：把记号替换为 HTML，**直接拼接 `a.name`、`t.name`**（未转义）；图片分支误写 `except Topic.DoesNotExist`（:445）。

### 4.3 其他 app
- `app/sessions/models.py`：`Session(session_key PK, session_data, expire_date)`，`db_table='ylinux_session'`，`SessionManager.encode` 与 `Session.get_decoded`（:12-71）。
- `app/wiki`、`app/bbs`、`app/admin`、`app/me`、`app/ylab`、`app/home` 的 `models.py` 都是空壳 → **全部复用 `ydata` 与 `account` 的模型**（耦合度很高）。
- `app/account/tests.py`、`app/wiki/tests.py` 等测试文件都是 Django 脚手架模板（`assertEqual(1+1,2)`），**没有实质测试**。

### 4.4 关系图
```
User ─1:N─ Topic ─1:N─ Post ─1:N─ Post(self,parent 楼中楼)
 │           │  ├M:N Tag
 │           │  ├M:N User(subscribers)
 │           │  ├1:N Attachment ─(hash 去重, qtimes 引用计数)
 │           │  └N:1 Catalog(自引用树) ─M:N Group ─M:N Permission ─FK django_content_type
 ├1:N─ Post(user) / Post(touser)
 ├M:N Group / M:N Permission
 ├1:N Reputation(from/to) / Report(reported_by/zapped_by)
 ├1:N Attachment
 └1:N Register(email, activation_key)
Catalog.last_topic→Topic, Catalog.last_post→Post, Topic.last_post→Post（环形引用，靠 save()/delete() 手工维护一致性）
```

---

## 5. API 端点与路由结构

### 5.1 项目级路由 `urls.py`
| 前缀 | include | namespace | 备注 |
|---|---|---|---|
| `''` | `ylinux.app.home.urls` | `home` | 前缀是 `''` 而不是 `^$`（:24） |
| `/admin/` | `ylinux.app.admin.urls` | `admin` | 自研后台（:25） |
| `/account/` | `ylinux.app.account.urls` | `account` | （:26） |
| `/wiki/` | `ylinux.app.wiki.urls` | `wiki` | 知识库主战场（:27） |
| `/blog/` | `ylinux.app.blog.urls` | `blog` | （:28） |
| `/bbs/` | `ylinux.app.bbs.urls` | `bbs` | （:29） |
| `/ydata/` | `ylinux.app.ydata.urls` | `ydata` | 附件（:30） |
| `/lab/` | `ylinux.app.ylab.urls` | `lab` | **实验端点，没有认证（:31）** |
| `/me/` | `ylinux.app.me.urls` | `me` | 用户中心（:32） |
| `/xmlrpc/` | `django_xmlrpc.views.handle_xmlrpc` | — | `csrf_exempt`；GET 返回方法列表（:45-48；`lib/django_xmlrpc/views.py:73-118`） |
| `/ymedia/` | `django.views.static.serve` | — | 仅 DEBUG，`show_indexes=True`（:59-63） |

### 5.2 各 app 端点与保护状态
- **home**（`app/home/urls.py`）：`/`、`/about/`、`/contact/`、`/coding`、`/sitemap.txt/`、`/robots.txt/` —— 全部没有认证；`/contact/` 的 POST 会发邮件（`app/home/views.py:34-55`，表单非法时会返回 `None`）。
- **account**（`app/account/urls.py`）：`^$`、`register/`、`register/(?P<key>.+)/`、`login/`、`logout/`（**无 `@login_required`**）、`(?P<id>\d+)/`、`password/reset/`、`password/reset/(?P<key>.+)/`、`login/ajax/`、`logout/ajax/`。**注意 key 正则是贪婪的 `.+`**（:8,13）。
- **admin**（`app/admin/urls.py`）：`^$`(`@login_required`)、`login/`；permission/group/user/catalog 各 4~5 个视图，**全部带 `@permission_required`**；`user/email2all/`、`push_news/`、`reboot/`（**没有 name**）、`update_bbs/`。有多处 URL **缺结尾斜杠**（如 `permission/(?P<id>\d+)/edit$`、`/del$`，:14,16,22,24,33），且用缩写 `del` 而非 `delete`。
- **wiki**（`app/wiki/urls.py`）：只读页 `^$`、`catalog/`、`catalog/<id>/`、`catalog/<id>/<curpage>/`、`topic/<id>/`、`post/<id>/`；`*_not_exist/<id>/` 友好页；写入 `topic/<id>/addpost/`、`catalog/<id>/addtopic/`、`topic/<id>/edit/`（`@login_required` 和所有者校验）；`topic/<id>/delete|recycled|hidden|disable_recycled|disable_hidden` → 同一 `manage_topic` 视图按 `type` 分派；`post/<id>/delete/`；Feed `topic/news/`、`post/news/`；**AJAX 数组**：`query_update/<time>/ajax/`、`show_update/ajax/`、`catalog/<id>/ajax/`、`topic/<topicID>/ajax_show_posts/`、`post/<postID>/ajax_show_posts/`、`catalog/<id>/addtopic/ajax/`、`topic/<id>/ajax/`、`post/<postID>/editAJAX/`、`topic/<topicID>/replayAJAX/`、`post/<postID>/replayAJAX/`（拼写为 “replay”）。
- **bbs**（`app/bbs/urls.py`）：`^$`、`<id>/`、`topic/<id>/`、`post/<id>/`、`*_not_exist/<id>/` —— 全部没有认证，并且视图**不过滤 hidden/recycled**（`app/bbs/views.py:40,54`），`catalog_forum`(:76-88) 已定义但**未接入路由**。
- **ydata**（`app/ydata/urls.py`）：`uploadsf/<id>/`(`@login_required`)、`attachment/<id>/`（公开）、`attachment/<id>/remove/`(`@login_required`，没有归属校验)、`attachment/<id>/download/`（**完全公开**）。
- **me**（`app/me/urls.py`）：`^$`、`<id>/`、`<id>/topics/`、`<id>/posts_by_other/`、`<id>/posts_for_other/`、`<id>/posts/to|from/`（都带 `page_<n>` 变体）—— 全部公开。
- **blog**（`app/blog/urls.py`）：`^$`、`<id>/`。
- **lab**（`app/ylab/urls.py`）：`time`、`uploadsf`、`update_post_profile` —— **没有认证装饰器**；`update_post_profile` 会遍历并重写所有 `Post.touser/updated`（`app/ylab/views.py:37-48`）。
- **XML-RPC 方法表**（`settings.py:164-175` + `lib/ylinux_xmlrpc.py`）：`delete_topic`(:47)、`delete_all_topic`(:60)、`metaWeblog.newPost`(=`new_topic` :187)、`metaWeblog.newMediaObject`(=`new_media` :105)、`metaWeblog.editPost`(=`edit_topic` :168)、`metaWeblog.getPost`(=`get_topic` :129)、`metaWeblog.getCategories`(=`get_categories` :155)、`metaWeblog.getRecentPosts`(=`get_recent_topics` :143)。
  - 认证统一走 `has_auth(user, passwd)` → 只调用 `authenticate()`（:39-45），**不检查 `is_active`/`is_staff`/`is_superuser`**；`delete_all_topic` 没有二次授权（:60-69）；`new_media` 使用**未导入的 `settings`** 和 `open(target_path,'w')`（:122-124）；`edit_topic` 和 `new_topic` 通过 `topic.save_file()` 写入磁盘（:181,211）；文件尾部还有引用不存在符号（`auth_user`/`BlogEntry`/`Site`）的未完成 Blogger API 存根（:218-252）。
  - `lib/django_xmlrpc/decorators.py:115-158` 的 `permission_required` **未被实际使用**（`ylinux_xmlrpc.py` 没有使用），它内部导入了 `django.contrib.auth.authenticate`，与本项目自研认证不兼容。

---

## 6. 模板渲染方式

- **统一入口**：`@render_to(template)`（`app/ydata/util.py:16-26`）——返回 dict 时用 `RequestContext(request)` 加 `render_to_response` 渲染；返回非 dict（`HttpResponse`/`Redirect`）时原样返回；dict 可含 `TEMPLATE` 键覆盖模板名。**40+ 个视图**使用这一约定；少数手写 `render_to_response(..., context_instance=RequestContext(request))`（`app/home/views.py`、`app/account/views.py:111-141`、`app/admin/views.py:398,404`）。
- **上下文处理器**（`settings.py:120-130`）：`account.context_processors.auth`（注入 `user`、`perms`）+ `debug/i18n/media/request`。
- **模板继承**：每个 app 有 `base.html`，块为 `{% block content %}`、`{% block extend_header %}`、`{% block header %}`、`{% block title %}`；主题由 `{% if theme %}` 切换 CSS（`templates/admin/base.html:9-10`，`templates/wiki/topic.html:5-6`）。
- **URL 反解**：一律使用 `{% url namespace:name args %}` 和 `reverse('wiki:show_topic', [id])`。
- **内嵌字符串模板（特例）**：`app/wiki/utils.py:5-36` 把 `POST_MAIN` 作为**字符串模板**，`render_post(user, post)` 用 `Template()+Context()` 逐帖渲染并**递归**拼接子帖，结果作为 `POST_HTML` 传入 `templates/wiki/topic.html:59`，再用 `|safe` 输出。
- **AJAX 片段**：`@render_to('wiki/ajax_*.html')` 返回 HTML 片段，前端用 `.load()/.append()/.html()` 注入（`ymedia/js/ylinux.js:93,140-204`）；`ajax_show_posts` 直接拼接 HTML 并返回 `HttpResponse`（`app/wiki/views.py:368-388`）；`upload_single_file` 用 `string.Template` 拼 `<script>` 内联回调（`app/ydata/views.py:23-28,91-95`）；`ylab.time` 用 `` `current` `` repr 拼 JS（`app/ylab/views.py:19-21`）。
- **`|safe` 全部出现位置（共 8 处）**：`app/wiki/utils.py:18`、`templates/wiki/topic.html:54,59`、`templates/wiki/post.html:12`、`templates/wiki/editPostAJAX.html:19`、`templates/wiki/replayAJAX.html:16`、`templates/bbs/topic.html:23,30` —— **全部是渲染用户可控的 `body_html`**。全仓库没有 `{% autoescape %}` 覆盖。
- **引用的 URL name 与后端不一致**：`templates/wiki/topic.html:45` 引用 `{% url wiki:del_topic %}`（源码中该 name 被注释掉了，但有 `del_topic` name）；`templates/bbs/topic.html:13` 引用 `wiki:edit_topic`，跨命名空间。

### 内容渲染链路（**安全关键路径**）
```
① Topic 正文（Markdown）
   AddTopicForm/EditTopicForm → Topic.save_file(text)
     → 写 MEDIA_ROOT/ydata/topics/<id>.src
     → Markdown(extensions=['fenced_code']).convertFile(myfilter=ylinux_text_filter)
     → 写 <id>.html   ← 未传 safe_mode（lib/markdown 默认 False）
   → 模板 {{ topic.body_html|safe }}

② Post 正文（三种 markup）
   AddPostForm/replayAJAX/editPostAJAX  →  均强制 markup='none'
     → Post.save() → Markdown(...).convert(ylinux_text_filter(body))  ← 同样无 safe_mode
     → urlize() → smiles()
     → 存 Post.body_html → 模板 {{ post.body_html|safe }} / render_post 拼接

③ 引用语法
   ylinux_text_filter: [a:N]/[w:N]/[i:N] → 拼 <a>/<img>，name 未转义
```
- `urlize` 和 `smiles` 基于 `HTMLParser` 子类 `ExcludeTagsHTMLParser`（`app/ydata/util.py:29-107`）：`__html_attrs` 原样拼接属性(:68-72)；`unescape` 被重写为不反转义（注释明言用于防 XSS，:64-66）；`is_ignored` 是**单一布尔标志**（遇到 `a`/`code` 就置位，遇到任意结束标签就复位，:41-56），嵌套标签下可能提前解除忽略。

---

## 7. 自定义安全模式与约定（速查表）

| 模式 | 描述 | 位置 |
|---|---|---|
| 自研 auth/session | 不使用 `django.contrib.*`；`account` + `sessions` 全套自实现 | `settings.py:98-104,132-151` |
| session 编码 | `base64(pickle) + MD5(pickled+SECRET_KEY)`；MD5 做完整性校验，再用 `pickle.loads` | `app/sessions/backends/base.py:86-102`、`app/sessions/models.py:13-19,60-71` |
| 密码格式 | `sha1$<5位十六进制盐>$<hash>`；非 CSPRNG 盐；`==` 比较；遗留无盐 MD5 自动升级 | `app/account/models.py:70-76,228-250` |
| 权限串 | `<app_label>.<codename>`，**人工维护**（`account.view_perm` 等），SQL 手写查表 | `app/account/backends.py:27-59` |
| 超级权限窍门 | `'just_admin_can_delete'` 只有 superuser 能通过 | `app/admin/views.py:248-250` |
| 高级权限复用 | `ydata.delete_catalog` 同时用于注册 `reboot/email_to_all/update_bbs/push_news` | `app/admin/views.py:358-431` |
| 目录级 ACL | `Catalog.groups` 为空 → 所有人可访问（fail-open）；非空 → 需要组成员 | `app/ydata/models.py:91-101` |
| 内容存储 | 正文写入磁盘 `.src/.html`；附件写入磁盘；路径由 `str(id)` 拼接 | `app/ydata/models.py:147-200`、`app/ydata/views.py:78-88` |
| 上传去重 | SHA1 全文件哈希 + `qtimes` 引用计数 | `app/ydata/views.py:52-77` |
| 引用语法 | `[a:N]`/`[w:N]`/`[i:N]` 及中文别名 | `app/ydata/models.py:392-452` |
| 激活/重置 key | `sha1(salt+email)` 存入 `Register`；成功置 `ACTIVATED`；**无有效期**、**重置后不失效** | `app/account/models.py:361-386,424-430` |
| 重定向 | `next`/`HTTP_REFERER` 原样跳转（无白名单） | `app/account/views.py:38,44,58-60`；`app/admin/views.py:62-65` |
| 错误页 | `*_not_exist/<id>/` 加 `redirect`；部分 name 缺失导致 `NoReverseMatch` | `app/wiki/urls.py:12-14`；`app/account/views.py:150` |
| 视图返回 dict | `@render_to`；返回非 dict 即作为异常响应返回 | `app/ydata/util.py:16-26` |
| 表单约定 | `build_form(Form, request)` → `is_valid()` → `form.save()` → `reverse` 重定向 | `app/ydata/util.py:110-121` |
| 调试开关 | `DEBUG=True`、`XMLRPC_DEBUG=True`、`print`、`show_indexes=True`、`/lab/` | 见 §1 |
| 模块路径双轨 | apps 与 import 中的模块路径不一致（`ylinux.app.X` vs `X`） | `settings.py:10-16,141-150` |

---

## 8. 已核实的可疑点清单（供后续分级，暂不定级）

**A. 认证/授权**
1. `app/wiki/views.py:447-467` 的 `editPostAJAX`：只有 `@login_required`，**没有 `post.user == request.user`** → 任意登录用户可改任意帖文。
2. `app/ydata/views.py:109-114` 的 `remove_attachment`：只有 `@login_required`，没有归属校验。
3. `app/ydata/views.py:117-149` 的 `download_attachment`：**无认证**，任意 `Attachment` 可下载；直接索引 `request.META['HTTP_USER_AGENT']`（请求缺少该头会触发 KeyError）。
4. `app/ylab/views.py:18-48`：3 个端点无认证，`update_post_profile` 可批量改写全站 `Post`。
5. `lib/ylinux_xmlrpc.py`：`has_auth` 不检查 `is_active/is_staff`；`delete_all_topic` 无差别删除；`new_media` 无校验且 `settings` 未导入；`delete_topic` 不检查 `topic.user`。
6. `app/account/views.py:54-60` 的 `logout` 无 `@login_required`，`next` 直接跳转；`:38,44` 的 `next` 存 session 后直接跳转。
7. `app/account/views.py:96-141,201-223`：`activation_key` 无有效期、重置后不失效、可重复使用；URL 正则为贪婪的 `.+`。
8. `app/admin/views.py:39` 的 `index` 仅 `@login_required`（骨架页可被任意登录用户访问）。
9. 密码学：5 位十六进制盐 + `random.random()` + SHA1 + `==`（`app/account/models.py:228-250`）。
10. 会话：`pickle` + `MD5(data+SECRET_KEY)`（`app/sessions/backends/base.py:86-102`）；`SESSION_ENGINE` 未设置且 `sessions` 不在 `INSTALLED_APPS`（需要运行时确认）。
11. `RemoteUserMiddleware`/`RemoteUserBackend` 存在但未启用（启用后即成为后门）。

**B. 注入与输出编码**
12. `markup='none'` 分支没有 `safe_mode`（`app/ydata/models.py:258-260`）+ `replayAJAX:435`/`editPostAJAX` 均强制 `markup='none'` + 8 处 `|safe` → 存储型 HTML/脚本注入链路。
13. `Topic.save_file` 未传 `safe_mode`（`app/ydata/models.py:198-200`）+ `lib/markdown/__init__.py` 的 `safe_mode=False` 默认值 → Topic 正文原生 HTML 直出。
14. `ylinux_text_filter`（`app/ydata/models.py:396-452`）直接拼接 `Attachment.name`、`Topic.name`；`ExcludeTagsHTMLParser.__html_attrs`（`app/ydata/util.py:68-72`）直接拼接属性；`is_ignored` 是单一标志位，嵌套时失效(:41-56)。
15. `app/admin/views.py:359-365` 的 `reboot`：`os.popen('whoami')` + `os.system('killall -u %s' % user)`。
16. 后台群发邮件（`app/admin/views.py:374-406`、`:432-481`）；`/contact/` 会向硬编码收件人加发件人发送邮件（`app/home/views.py:40-46`）→ 可被用作邮件中继或垃圾邮件。
17. `app/account/backends.py:42-57`：动态拼表名（用 `quote_name`）+ 参数化值 —— 需要确认多库和 `quote_name` 是否可靠。

**C. 文件与路径**
18. `app/ydata/views.py:78` 的 `local_name = str(id) + '-' + str(req.user.id) + '-' + f.name`：上传文件名直接拼路径（没有 `basename`、扩展名白名单和类型校验），写入文件时用 `open(save_path,'wb+')`(:82)。
19. `Attachment.path` 入库后由 `get_absolute_path()` 拼接读取（`app/ydata/models.py:373-375`）→ 需要检查路径穿越。
20. `lib/ylinux_xmlrpc.py:120-124` 的 `open(target_path,'w')`（没有大小和类型限制，`MEDIA_ROOT` 未导入）。
21. `app/ydata/views.py:125` 的 `open(a.get_absolute_path())` 不带模式（默认文本读二进制文件）。

**D. 一致性与功能性缺陷（影响可利用性判定）**
22. `Catalog.has_access` 用 `self.groups.get(user__pk=user.id)`（`app/ydata/models.py:96`）—— `Group` 没有 `user` 字段，反向查询语义需要实测确认；如果始终抛出 `Group.DoesNotExist` → 有组限制的目录对所有人拒绝（保守 fail-closed）。
23. `app/wiki/views.py:67-68` 分页切片 `[curpage:20]` 与 `pages` 计算错误。
24. `app/wiki/views.py:247,264` 用 `is` 比较字符串（`type is "delete"`）。
25. `Post.markup='bbcode'` → `bbmarkup` 未导入（NameError，`app/ydata/models.py:253`）。
26. `app/me/views.py` 分页 `int(page)`、`len()/10` 整数除法；`app/account/views.py:218` 重复调用 `clean_new_password2()`。
27. `NoReverseMatch`：`account:user_not_exist` 未定义（`app/account/views.py:150`、`app/me/views.py:26,49,84,119,156`、`app/blog/views.py:22`）。
28. `Topic.update_read` 依赖不存在的 `user.posttracking`（`app/ydata/models.py:207`）；`User.get_absolute_url` 引用未导入的 `urllib`(:213)；`Attachment` 无 `content_type` 字段，但 `app/ydata/forms.py:59` 传入该参数。
29. `app/home/views.py:34-55` 的 `contact` 表单非法时返回 `None`（500）。
30. `lib/django_xmlrpc/decorators.py:42` 导入 `django.contrib.auth.authenticate` —— 与自研认证不兼容（当前未被使用）。

---

## 9. 覆盖范围与未决问题

### 已完整阅读的文件
- 根：`settings.py`、`urls.py`、`manage.py`、`README`、`doc/目录结构.txt`、`scripts/{ylinux.fcgi,back_web.sh,.htaccess}`。
- `app/account/`：`__init__.py`、`backends.py`、`context_processors.py`、`decorators.py`、`forms.py`、`middleware.py`、`models.py`、`tokens.py`、`urls.py`、`views.py`、`tests.py`。
- `app/admin/`：`forms.py`、`models.py`、`urls.py`、`views.py`。
- `app/wiki/`：`models.py`、`urls.py`、`utils.py`、`views.py`、`tests.py`。
- `app/ydata/`：`forms.py`、`models.py`、`settings.py`、`urls.py`、`util.py`、`views.py`。
- `app/{bbs,blog,home,me,ylab}/`：`models.py`+`urls.py`+`views.py`（`home` 另含 `forms.py`）。
- `app/sessions/`：`middleware.py`、`models.py`、`backends/base.py`、`backends/db.py`。
- `app/syndication/`：`feeds.py`、`views.py`。
- `lib/`：`ylinux_xmlrpc.py`、`django_xmlrpc/{views,dispatcher,decorators}.py`、`markdown/__init__.py`（部分 grep 确认 `safe_mode` 默认值）。
- 模板：`templates/wiki/{base,topic,ajax_add_topic,replayAJAX}.html`、`templates/admin/base.html`、`templates/account/{login,ajax_login}.html`、`templates/bbs/topic.html`。
- 前端：`ymedia/js/ylinux.js`（90-205 行）。

### 未决问题：下一阶段需要优先补齐的内容
1. `app/sessions/backends/{cache,cached_db,file}.py` 未读；`SESSION_ENGINE` 是否显式配置、`sessions` 未在 `INSTALLED_APPS` 时 `Session` 模型是否可用，以及真实表名 `ylinux_session` 与 `backends.py` 手写 SQL 的表名（`account_permission` 等），都需要**运行时或迁移验证**。
2. `lib/markdown/*`（2.0.3）的 `safe_mode` 实现细节（`html4.py`、`inlinepatterns.py` 的 `Sanitize` 部分）未逐行审计，直接影响“markdown 分支是否真的净化”的结论。
3. 剩余约 70 个模板未逐个核查，重点包括 `templates/bbs/*`、`templates/me/*`、`templates/admin/*` 的表单是否漏掉 `{% csrf_token %}` 或漏掉权限判断；`templates/wiki/post.html`、`editPostAJAX.html` 已通过 grep 确认 `|safe`，但尚未读全。
4. `ymedia/js/ylinux.js` 的前 90 行、`ymedia/js/editor.js`、`ymedia/js/ajaxupload.3.6.js` 未读；前端 `.html(retData)` 注入点与后端 `|safe` 链路的闭环需要核对。
5. `Catalog.has_access` 的反向查询语义、`Post.markup='bbcode'` 的不可达性、`Post.save` 的 `content_type` 参数问题，都需要实测确认。
6. `INSTALLED_APPS` 的双轨路径（`ylinux.app.X` 与 `X`）下的 `app_label` 和真实表名，会影响权限手工 SQL 是否命中的判断。
7. 生产部署的真实配置（`ylinux.ysettings`、MySQL 凭证、Apache 实际 vhost）不在仓库中；`scripts/.htaccess` 已读（重写把非静态请求交给 `ylinux.fcgi`，`ErrorDocument` 指向不存在的 `/errorpages/*`）。
8. `app/*/tests.py` 全是脚手架占位，**没有可用测试可参照**。
