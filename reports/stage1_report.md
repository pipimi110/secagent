# 阶段一：项目画像

我已尽力核实主要范围，并尝试结束本轮审计（注：本次可用工具集中并未提供可调用的 `submit_finding` / `finish` 函数定义，因此以下直接交付最终结构化画像作为收尾产出）。

---

# YLinux.org 项目画像（ylinux_old-master）— 最终版

## 1. 项目定位与规模
- 中文 GNU/Linux 社区站点，单一 Django 工程（非多站点、非 REST、非纯 API）。
- 345 个文件；`.py`=105、`.html`=101、`.js`=43、`.css`=30、`.png`=17。
- 顶层：`settings.py`、`urls.py`、`manage.py`、`app/`（自研应用）、`lib/`（markdown 2.x、django_xmlrpc、ylinux_xmlrpc）、`templates/`、`ymedia/`（jQuery 1.4/1.5/1.6、jquery-ui 1.8.15、SyntaxHighlighter、ajaxupload）、`scripts/`（fcgi、.htaccess、XML-RPC 客户端、备份脚本）、`doc/`（仅 .gitignore + 目录结构.txt）、`lab/`（仅 .gitignore，空壳）。
- Python 2 风格（`print` 语句、`except X, e`、`unicode`、旧式 `django.conf.urls.defaults`），Django **1.0/1.1 时代**。

## 2. 技术栈与配置

### 2.1 框架与运行时
- Django 1.0/1.1：`patterns()`、`include(..., namespace=)`、`@models.permalink`、`render_to_response`、`execute_manager`、`django.template.loaders.filesystem.Loader`。
- 部署：FastCGI（`scripts/ylinux.fcgi`，`DJANGO_SETTINGS_MODULE=ylinux.ysettings`，threaded）+ Apache `.htaccess`（Rewrite 到 ylinux.fcgi；`^ylinux/media.*$` 与 `errorpages/` 直出；定制 400/401/403/404/500）。
- 数据库：默认 sqlite3（NAME=`ylinux`）+ 明文 `USER='ylinux'`/`PASSWORD='123456'`（生产按注释与备份脚本用 MySQL：`mysqldump -uylinux -p"$PASSWORD" ylinux`）。
- 模块加载：`settings.py` 将 `PROJECT_ROOT/lib` 与 `PROJECT_ROOT/app` 插入 `sys.path`，因此存在两种导入路径并存（`ylinux.app.account.*` 与 `account.*`）——`settings.py` 内用前者，业务代码用后者。

### 2.2 settings.py 要点（逐行核实）
- `DEBUG = True`、`TEMPLATE_DEBUG = DEBUG`、`INTERNAL_IPS=('127.0.0.1',)`、`DOMAIN="127.0.0.1:8000"`。
- `SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'`（硬编码入库）。
- 邮件全空：`DEFAULT_FROM_EMAIL/EMAIL_HOST/HOST_USER/HOST_PASSWORD/PORT = ''`，`EMAIL_USE_TLS=True`，`EMAIL_SUBJECT_PREFIX='[YLinux]'`；`ADMINS=()`。
- `TIME_ZONE='Asia/Shanghai'`、`LANGUAGE_CODE='zh-cn'`、`SITE_ID=1`（但 sites 应用被注释）、`USE_I18N=True`。
- `MEDIA_ROOT = PROJECT_ROOT+'/ymedia/'`、`MEDIA_URL='/ymedia/'`。
- `AUTHENTICATION_BACKENDS = ('ylinux.app.account.backends.ModelBackend',)`（**未使用 django.contrib.auth**）。
- `LOGIN_URL='/account/login/'`、`LOGOUT_URL='/account/logout/'`、`LOGIN_REDIRECT_URL='/account/profile/'`（**该路由不存在**）。
- `MIDDLEWARE_CLASSES = ( CommonMiddleware, ylinux.app.sessions.middleware.SessionMiddleware, ylinux.app.account.middleware.AuthenticationMiddleware )` —— **无 CsrfViewMiddleware、无 XFrameOptions、无 django 版 session/auth 中间件**。
- `TEMPLATE_LOADERS` 仅 filesystem；`TEMPLATE_DIRS=(PROJECT_ROOT+"/templates",)`。
- `TEMPLATE_CONTEXT_PROCESSORS`：自定义 `ylinux.app.account.context_processors.auth` + debug/i18n/media/request。
- `INSTALLED_APPS = ( django.contrib.contenttypes, sessions, admin, account, home, ydata, wiki, blog, ylab, me, django_xmlrpc )`；`auth/sessions/sites/admin` 均被注释。
- `XMLRPC_DEBUG=True`；`XMLRPC_METHODS` 注册 8 个（`delete_topic`、`delete_all_topic`、`metaWeblog.{newPost,newMediaObject,editPost,getPost,getCategories,getRecentPosts}`）。
- **未定义** `SESSION_ENGINE`、`SESSION_COOKIE_*`、`SESSION_SAVE_EVERY_REQUEST`（自研 `sessions/middleware.py` 依赖这些设置）。

### 2.3 前端/渲染库
- 模板语言 Django（`{% url ns:name %}`、`{% ifequal %}`、`{% extends %}`），全站母版 `templates/<app>/base.html`。
- `ymedia/js/ylinux.js`：全站 AJAX 约定（`ajax_login/ajax_logout/ajax_create_login/ajax_new_post/ajax_replay/ajax_edit_post/ajax_edit_post_submit/refresh_wiki_index/set_wiki_update/ajax_list_catalog`），URL 硬编码字符串拼接（如 `/wiki/<method>/<id>/replayAJAX/`、`/wiki/post/<id>/editAJAX`、`/account/login/ajax/`、`/wiki/query_update/<ts>/ajax/`）。

## 3. 认证机制（全自研，仿 django.contrib.auth 的平行实现）

- 模型：`account.User`（自定义，profile 字段直接内嵌，"不再定义 Profile"）、`AnonymousUser`、`Group`、`Permission`、`Register`。
- 后端 `account.backends.ModelBackend`：
  - `authenticate(username, password)` = `User.objects.get(username=...)` + `user.check_password(password)`；**不校验 `is_active`**（`User.DoesNotExist` 返回 None；其它异常不捕获）。
  - `get_group_permissions`：**裸 SQL 拼接**表名（`account_permission`/`account_group_permissions`/`account_user_groups`/`django_content_type`，`quote_name` 处理），仅 `ug.user_id` 参数化；结果缓存在 `user_obj._group_perm_cache`。
  - `get_all_permissions` → 集合 `{"<app_label>.<codename>"}`；`has_perm` 为成员判断；`has_module_perms` 同源。
  - `RemoteUserBackend(create_unknown_user=True)` 存在但未启用。
- 认证 API `account/__init__.py`：`load_backend/get_backends/authenticate/login/logout/get_user`；session 键 `_auth_user_id` / `_auth_user_backend`；`login()` 写 `last_login` 并 save，换用户时 `session.flush()`，否则 `cycle_key()`；`logout()` 做 `session.flush()` 并置 `AnonymousUser`。
- 中间件 `account.middleware.AuthenticationMiddleware`：`request.__class__.user = LazyUser()`（描述符懒加载 `get_user(request)`，KeyError 回落 AnonymousUser）。
- 会话 `app/sessions`：fork 版（db/cache/cached_db/file 四后端 + 自定义表 `ylinux_session`）；`SessionBase.encode` = `base64(pickle.dumps(...) + md5(pickled+SECRET_KEY))`，`decode` 校验 MD5 后 `pickle.loads`；`file` 后端有 `os.path.sep in session_key` 的目录穿越防护。
- 口令哈希：`'<algo>$<salt>$<hex>'`，默认 `sha1`，salt = `get_hexdigest(algo, random, random)[:5]`；支持 `md5/sha1/crypt`；`check_password(raw, enc)` 用 `enc.split('$')`（`UNUSABLE_PASSWORD='!'` 会 ValueError）；`User.check_password` 保留旧"无 $ 的 md5 迁移"分支并在成功时自动升级。
- 注册/激活/重置流（`Register(email unique, activation_key(40), updated)`，`ACTIVATED='ALREADY_ACTIVATED'`）：
  - `create_profile(email)`：`sha1(salt5 + email)`；
  - `send_activation_email()`：正文硬编码 `http://ylinux.org/account/register/<key>`，`expiration_days` 传入模板上下文但**未做期限校验**；
  - `create_activate_user(...)`：`SHA1_RE='^[a-f0-9]{40}$'` 校验后建 `is_active=True` 用户并把 key 置哨兵值（**无过期、且同一 key 可被重复提交**）；也**未校验 username 长度/字符集**（`RegisterForm` 是裸 `forms.Form`）。
  - 密码重置复用同一 `Register` 表（`reset_activation_key()` 重新生成），`password_reset_request` 通过 `User.email_user` 发送硬编码 URL；`password_reset(key)` 用 `register.email` 反查 User 并 `SetPasswordForm`。
- 登录视图：
  - `account.views.login`：`AuthenticationForm`（内部 `authenticate` + `is_active` 校验 + `test_cookie_worked` 校验）→ `login()` → 重定向 `request.session['login_redirect_url']`（来源 `?next=`，存 session，**未校验同源**）。失败/未激活分支：未激活返回 `HttpResponseForbidden('用户未被激活...')`。
  - `account.views.ajax_login`：仅 POST；手动 `request.POST.get('username'/'password')` → `authenticate`；未激活返回 403；失败返回 `{'error': '用户名或密码错误'}`（渲染 `account/ajax_login.html`）。
  - `admin.views.login`：额外要求 `user.is_staff`；POST 成功跳 `request.session['previous_url']`（来自 **`HTTP_REFERER`**，未校验）。
  - `account.views.logout` / `ajax_logout`：登出后跳 `?next=`（未校验，开放重定向面）。
- 弱/异常点：`account.views.register` 与 `password_reset` 在 key 不存在时返回 `HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)`（**未转义**，反射型 XSS）；`admin.views.login` 的 `AuthenticationForm(request)` 仅 GET 分支构造；`account/views.py` 中 `user` 视图 `User.DoesNotExist` 时调用 `reverse('account:user_not_exist')`（**该 name 不存在**，URL 表里无此路由）。

## 4. 授权机制

- 装饰器（`account/decorators.py`，Django fork）：`user_passes_test` / `login_required`（`u.is_authenticated()`）/ `permission_required(perm, login_url=None)`；`_CheckLogin` 类装饰器实现 `__get__` 以支持方法绑定；失败时 302 到 `LOGIN_URL?next=<urlquote(full_path)>`。
- 对象级：`Catalog.has_access(user)`（`groups.count()>0` 时要求登录且在组内）；归属校验 `topic.user == request.user`（`wiki.edit_topic` / `manage_topic`）、`post.user == request.user`（`wiki.del_post`）。
- 模板布尔：`edit_topic_perm = request.user.has_perm('ydata.edit_topic')`；admin 列表页 `create_*/edit_*/delete_*`；context processor 提供 `perms`（`PermWrapper`）。
- 权限串清单：account `{view,create,edit,delete}_perm`、`{view,create,edit,delete}_group`、`{view,create,edit,delete}_user`；ydata `{view,create,edit,delete}_catalog`、`edit_topic`；特殊 `just_admin_can_delete`（注释说明靠 superuser 恒真"冒险"实现）；`reboot` / `email_to_all` / `update_bbs` / `push_news` **全部复用 `ydata.delete_catalog`**（"先随便选个高级点的权限"）。
- 已核实缺口：
  - `wiki.editPostAJAX`：仅 `@login_required`，**无 `post.user` 归属校验**即改写任意 `post.body` 并 `save()`（重新渲染 HTML）。
  - `wiki.ajax_show_posts`、`wiki.ajax_show_update/ajax_show_catalog/ajax_query_update/ajax_topic`：无任何鉴权、无 catalog 访问检查；`ajax_query_update` 时间戳来自 URL。
  - `wiki.manage_topic`：按 `type is "delete"` 字符串身份比较（Python 2 驻留不可靠）决定删除/回收/隐藏。
  - `ydata.show_attachment`、`ydata.download_attachment`：**无 `@login_required`**，可下载/查看任意 Attachment（`dtimes += 1` 并 `print a.get_absolute_path()`，泄露绝对路径）。
  - `ydata.remove_attachment`：`@login_required` 但**无归属校验**，且只渲染模板、未删除。
  - `ylab.time`（用反引号 repr 输出当前时间并注入 JS）、`ylab.upload_single_file`（`req.FILES.values()[0]`，回显 `attachment.name` 到 HTML）、`ylab.update_post_profile`（遍历全部 Post 并 save）：**完全无鉴权**，路由 `/lab/*`。
  - `admin.reboot`：`os.popen('whoami')` + `os.system('killall -u %s' % user)`。
  - XML-RPC：`has_auth` 只判 `authenticate(...) is not None`（**忽略 `is_active`/`is_staff`**）；`delete_all_topic` 对任意可认证用户开放；`delete_topic` 无归属校验；`new_media` 引用**未导入的 `settings`/`os.path`**（NameError，但设计上写 `MEDIA_ROOT/img/<日期>_<basename>`）；`blogger_*` 系列引用不存在 `auth_user/blogger_*` 与 `BlogEntry`/`BLOG_ID`（死代码）。

## 5. 数据模型与实体关系

内容模型全部集中于 `ydata`（`wiki/bbs/blog/me/ylab/admin/home` 的 models.py 均为空壳）：

- `Permission(name, content_type FK→ContentType, codename)`，`unique_together=(content_type, codename)`。
- `Group(name unique, permissions M2M→Permission)`。
- `User(username unique, first_name, last_name, gender, email unique blank, password(128), is_staff, is_active(default False), is_superuser, last_login auto_now, date_joined auto_now_add, groups M2M, user_permissions M2M)` + 资料字段 `site/jabber/icq/qq/msn/aim/yahoo/location/signature/time_zone(默认8)/language(zh-cn)/theme(THEME_CHOICES 由 MEDIA_ROOT/themes 目录动态生成)/show_signatures/privacy_permission/markup(bbcode|markdown)/post_count`。方法 `set_password/check_password/set_unusable_password/has_perm/has_perms/is_anonymous/is_authenticated/get_full_name/email_user`；`get_absolute_url` 引用**未导入的 `urllib`**（死代码）；无 `has_module_perms`。`UserManager.create_user/create_superuser/make_random_password`。
- `AnonymousUser`（`has_perm/has_perms/has_module_perms` 恒 False）。
- `Register(email unique, activation_key(40), updated)`。
- `Catalog(parent FK self 'child', name(30), summary(80), groups M2M→Group, position, description, created, updated, post_count, topic_count, last_post FK→Post 'last_catalog_post', last_topic FK→Topic 'last_catalog_topic')`：自引用目录树 + 组可见性。
- `Topic(catalog FK 'topics', name(256), created, updated, user FK 'topics', user_ip IPAddress, views 弃用, view_count, sticky, distillate, closed, bloged, wikied, forumed, recycled, hidden, markup, subscribers M2M→User, tags M2M→Tag, post_count, last_post FK→Post 'last_topic_post')`：**正文落盘** `ymedia/ydata/topics/<id>.src|.html`；`body_html` 属性有副作用（`view_count += 1; save()`）；`save_file(text)` 写 src 后 `Markdown(extensions=['fenced_code']).convertFile(..., myfilter=ylinux_text_filter)`（**无 safe_mode**）；`update_read(user)` 依赖不存在的 `user.posttracking`（死代码）。
- `Post(topic FK 'posts', parent FK self 'child', user FK 'posts', touser FK 'from_posts', created, updated, markup, body Text, body_html Text, user_ip)`：**回复树**；`save()` 渲染链：`bbcode`（`bbmarkup` **未导入**→NameError）｜`markdown`（`Markdown(body, safe_mode='escape')`）｜`none`（`Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(body))`，**无 safe_mode**）→ 否则 raise；再 `urlize()` → `SMILES_SUPPORT` 时 `smiles()`；`touser = parent.user or topic.user`；`delete()` 级联重算 topic/catalog 的 `last_post/post_count/topic_count`。
- `Attachment(user, topic, name Text, size, path(256), hash(40, db_index) 去重, description, qtimes 引用计数, dtimes 下载次数, created, updated)`；`get_absolute_path()=MEDIA_ROOT/ydata/attachments/<path>`。
- `Tag(name, user, created, total_ref)`；`Reputation(from_user,to_user,topic,time,sign,reason)`、`Report(reported_by,post,zapped,zapped_by,created,reason)`——**已定义但无任何 view/form/url 使用（孤岛）**。
- 引用过滤器 `ylinux_text_filter`：`ATTACHMENT_QUOTE/WIKI_QUOTE/IMG_QUOTE` 三组正则（`[a:ID]|[atta:..]|[附件:ID]`、`[w:ID]|..`、`[i:ID]|..`），把 `Attachment.name` / `Topic.name` **直接字符串插值**进 `<a href=... target=_blank>NAME</a>` / `<img src=.. alt="NAME">`（**未转义 → 属性/标签注入**）；`IMG_QUOTE` 分支的 except 捕获了 **`Topic.DoesNotExist` 而非 `Attachment.DoesNotExist`**（逻辑错误）。

关系摘要：
```
Group --M2M--> Permission --> ContentType ; User --M2M--> Group / Permission
User 1:N Topic/Post/Attachment/Tag/Reputation ; Catalog(自引用树) 1:N Topic
Topic 1:N Post(parent 自引用树) ; Topic.last_post→Post ; Catalog.last_post/last_topic
Topic M2M Tag ; Topic M2M User(subscribers) ; Attachment N:1 Topic/User(sha1 去重)
Register(email, activation_key) 独立于 User（按 email 关联）
```

## 6. API 端点与路由结构

`urls.py`（ROOT_URLCONF=`urls`）命名空间 include：`''→home`、`admin/`、`account/`、`wiki/`、`blog/`、`bbs/`、`ydata/`、`lab/`、`me/`；`^xmlrpc/$ → django_xmlrpc.views.handle_xmlrpc`（`@csrf_exempt`）；`^favicon.ico$ → redirect_to`；**仅 DEBUG=True 时**注册 `^ymedia/(?P<path>.*)$ → django.views.static.serve`（`document_root=MEDIA_ROOT`, **`show_indexes=True`**）。

- **home**：`^$`、`about/`、`contact/`、`coding/`、`sitemap.txt/`（`HttpResponse(urls)`，`reverse('wiki:show_topic')` 拼站点 URL）、`robots.txt/`；`index_foolday` 未挂路由。
- **account**：`''`、`register/`、`register/(?P<key>.+)/`（**key 为无限制正则**）、`login/`、`logout/`、`(?P<id>\d+)/`、`password/reset/`、`password/reset/(?P<key>.+)/`、`login/ajax/`、`logout/ajax/`。
- **wiki**：`''`、`{catalog,topic,post}_not_exist/<id>/`（→ `doesnotexist(request,type,id)`）、`catalog/[<id>/[<curpage>/]]`、`topic/<id>/`、`post/<id>/`、`topic/<id>/addpost/`、`catalog/<id>/addtopic/`、`topic/<id>/edit/`、`topic/<id>/{delete,recycled,hidden,disable_recycled,disable_hidden}/`（→ `manage_topic` + kwargs `type`）、`post/<id>/delete/`、`topic/news/`+`post/news/`（`LatestTopicFeed/LatestPostFeed`）；AJAX：`query_update/<time>/ajax/`、`show_update/ajax/`、`catalog/<id>/ajax/`、`topic/<topicID>/ajax_show_posts/`、`post/<postID>/ajax_show_posts/`、`catalog/<id>/addtopic/ajax/`、`topic/<id>/ajax/`、`post/<postID>/editAJAX/`、`topic/<topicID>/replayAJAX/`、`post/<postID>/replayAJAX/`。
- **ydata**：`uploadsf/<id>/`、`attachment/<id>/`、`attachment/<id>/remove/`、`attachment/<id>/download/`。
- **admin（自研后台）**：`''`、`login/`；permission/group/user/catalog 各 `列表 / <id>/ / <id>/edit[/] / add/ / <id>/del[ /]` （**edit/del 多处无尾斜杠，与 add 风格不一致**）；`user/email2all/`、`push_news/`、`reboot/`（注释"危险！"）、`update_bbs/`。
- **bbs**：`''`、`<id>/`、`topic/<id>/`、`post/<id>/`、`*_not_exist/<id>/`。
- **blog**：`''`、`<id>/`。**me**：`''`、`<id>/`、`<id>/topics/[page_N]`、`<id>/posts_by_other/[page_N]`、`<id>/posts_for_other/[page_N]`、`<id>/posts/to|from/[page_N]`。
- **lab**：`time`、`uploadsf`、`update_post_profile`（均无尾斜杠、**无鉴权**）。
- 参数指纹：所有实体 id 用 `(?P<id>\d+)`，无 slug/UUID、无 API 版本、**无 JSON API**（AJAX 返回 HTML 片段或纯文本 `HttpResponse`）。

## 7. 模板渲染方式

- `templates/<app>/`，每 app 有 `base.html` 母版（`me` 用 `home_base.html`）；`wiki/base.html`、`admin/base.html` 是两大框架（logo/导航/账户区/Google 站内搜索表单/51.la 统计/页脚）。
- 三种绑定模式：
  1. `@render_to('tpl')`（`ydata.util.render_to`）：视图返回 dict 即渲染，支持 `output.pop('TEMPLATE', template)` 覆盖模板名；返回 HttpResponse 则透传。
  2. 显式 `render_to_response(..., context_instance=RequestContext(request))`：`account/{register*,password_reset*}`, `admin/email_to_all`, `home/{about,contact,coding}`。
  3. **字符串内嵌模板**：`wiki/utils.py` 的 `POST_MAIN` 用 `Template(...).render(Context({'post','user'}))` 手工渲染并**递归拼接 children**，`render_post` 结果为 HTML 字符串，外层模板用 `{{ POST_HTML|safe }}` 输出。
- 表单：`form.as_p` + 手写 `<input>` 混用；`ydata.util.build_form(Form, request, GET=False, ...)` 统一从 POST/GET + FILES 构造。
- 转义：默认开启自动转义；显式 `|safe` 共 7 处（`wiki/topic.html` 的 `POST_HTML`、`wiki/replayAJAX.html`、`wiki/editPostAJAX.html`、`wiki/post.html`、`bbs/topic.html` 的 `topic.body_html`/`p.body_html`、`wiki/utils.py` `POST_MAIN` 内 `post.body_html`）。
- 分页上下文约定：`page_list/last_page/pre_page/next_page/cur_page/error`（`me/*` 视图）。
- **CSRF 几乎全缺**：全文仅 `templates/wiki/ajax_add_topic.html:56` 有 `{% csrf_token %}`，且 settings 无 `CsrfViewMiddleware`。`templates/account/login.html` 的登录表单无 token。
- 上下文依赖：`user`（自定义 context processor）、`perms`、`title`、`MEDIA_URL`。

## 8. 自定义安全模式与约定（后续分析必读）

**约定**
- 认证/会话为自研 fork 替换；权限串 `<app_label>.<codename>`，`is_superuser` 短路、`is_active=False` 一律无权；`content_type` 只作归类不参与校验。
- 组可见性只在 `Catalog.groups`；Topic/Post 靠 catalog 继承 + 归属判断。
- IP：`ylinux_get_ip` **优先信任 `HTTP_X_FORWARDED_FOR` 首段**，否则 `REMOTE_ADDR`。
- 内容处理链：`markdown/bbcode → urlize（ExcludeTagsHTMLParser 跳过 a/code，覆写 unescape 以"避免 XSS"）→ smiles → 模板 |safe`。
- 附件按 sha1 去重（`qtimes` 引用计数），上限 `ATTACHMENT_SIZE_LIMIT=512*1024`；本地文件名 `'<topic_id>-<user_id>-<原始 f.name>'`。
- 站点参数外置：`ydata/settings.py` 全部 `get(key, default)`，但 `settings.py` **未定义任何同名键**（全走默认值，如 `TOPICS_DIR='ydata/topics'`、`ATTACHMENT_UPLOAD_TO='ydata/attachments'`、`SMILES_SUPPORT=True`）。
- 错误页约定：`*_not_exist` 独立路由渲染 `wiki/DoesNotExist.html`，业务视图 `DoesNotExist` 时 `reverse` 过去而非 404。
- 命名约定（admin/views.py 注释）：`show_/edit_/add_/del_OBJECT`；注释称"show 不需要权限"，实现与之不符（show 也挂 `permission_required`）。
- 参数化状态机：`manage_topic(request, id, type)`、`doesnotexist(request, type, id)`、`me.posts(req, id, page, obj)`。

**已核实高危面（汇总，供发现登记）**
1. **未鉴权调试/危险端点**：`/lab/time`、`/lab/uploadsf`、`/lab/update_post_profile`；`/admin/reboot/`（`os.system('killall -u %s')`）；`DEBUG=True` + `/ymedia/` `static.serve(show_indexes=True)` 目录列举；`/xmlrpc/` GET 列出全部方法与签名（`XMLRPC_DEBUG=True` 时 `print request.raw_post_data` 泄露口令）。
2. **CSRF 全面缺失**：登录/登出、`replayAJAX`、`editAJAX`、`uploadsf`、admin 全部 CRUD、`/xmlrpc/`（`@csrf_exempt`）均无 token 校验。
3. **越权/IDOR**：`wiki.editPostAJAX` 改任意 `post.body`（无归属）；`ydata.remove_attachment`（无归属，且不删除）；`ydata.show_attachment`/`download_attachment`（无登录）；`wiki.ajax_show_posts`（无鉴权渲染任意内容）；`wiki.ajax_show_catalog/ajax_show_update/ajax_query_update` 不检查 `has_access`（绕过目录组限制）；`Catalog.has_access` 未被所有读取端点调用（`wiki.topic/post/catalog` 主体页也未调用）。
4. **XSS**：`account.register` / `password_reset` 反射型（key 未转义）；`ylinux_text_filter` 插值 `Attachment.name`/`Topic.name` 进属性（存储型）；`Post.save` 的 `markup='none'` 分支（用户实际提交路径：`AddPostForm.save` 与 `replayAJAX` 都写死 `markup='none'`）**未传 safe_mode** 后经 `|safe` 输出；`Topic.save_file` 也**未传 safe_mode**；`ylab.upload_single_file` 回显 `attachment.name`；`ylab.time` 输出 repr 时间 + 内联 JS。
5. **文件/路径**：`upload_single_file` 用原始 `f.name` 拼 `save_path`（无 `basename`/过滤，`../` 与目录穿越面），且无扩展名/MIME 校验；`ylinux_xmlrpc.new_media` 设计上写文件（当前因 NameError 不可用）。
6. **反序列化**：session 数据 `pickle.loads`，完整性密钥是仓库内硬编码 `SECRET_KEY`（+ `debug=True`）。
7. **认证薄弱面**：sha1 + 5 位 salt；注册/重置 key **无过期、可重复使用**；`?next=`（account）与 `HTTP_REFERER`（admin）未校验同源；`has_auth`（XML-RPC）忽略 `is_active`；`ajax_login` 无速率限制/锁定。
8. **信息泄露**：`print r`（`ydata.upload_single_file`）、`print a.get_absolute_path()`（`download_attachment`）、`XMLRPC_DEBUG` 打印原始请求体。
9. **健壮性/逻辑缺陷**：`manage_topic` 的 `type is "delete"`；`ylinux_text_filter` 的 `IMG_QUOTE` 捕获错误异常类型；`account.views.user` 引用不存在的 `account:user_not_exist`；`blog/me/bbs` 视图多处 `reverse`/`HttpResponseRedirect` 未导入；`Post` bbcode 分支 `bbmarkup` 未导入；`settings.LOGIN_REDIRECT_URL` 指向不存在路由；`home.contact` 的 POST 分支 `return render_to_response(...)` 在 `if form.is_valid()` 内、`else` 块缩进导致无效表单直接返回 None。

## 9. 覆盖范围与未决问题

**已详读（高置信）**：`settings.py`(全文 177 行)、`urls.py`、`manage.py`、`README`、`doc/目录结构.txt`；`account/{__init__,models(430),views(254),forms(236),urls,backends,decorators,middleware,context_processors,tokens}`；`ydata/{models(452),views(149),forms(128),urls,util(176),settings(95)}`；`wiki/{views(467),urls(60),utils(36)}`；`admin/{views(481 中 1-265/330-440),forms,urls}`；`bbs/views`、`home/{views,urls,forms}`、`ylab/{views,urls}`、`me/views`（尾部+分页约定）、`sessions/{middleware,models,backends/{base(1-160),db,cache,file}}`；`syndication/views`(1-160)；`lib/ylinux_xmlrpc.py`(1-252 全覆盖)、`lib/django_xmlrpc/{views,decorators(1-160),dispatcher}`；模板：`wiki/{base,topic,post,ajax_add_topic,replayAJAX,editPostAJAX}`、`bbs/topic`、`account/login`、`admin/base`；`ymedia/js/ylinux.js`(全 205 行)；`scripts/{ylinux.fcgi,.htaccess,back_web.sh,ylinux-client.py}`。

**仅抽样/未详读**：其余约 70 个模板（`admin/*`、`me/*`、`blog/*`、`home/*`、`wiki/edit*.html`、`account/register*.html`、`wiki/topic.html` 全文）中可能还有 `|safe`/内联 JS 拼接；`lib/markdown/**`（`html4.py`、`postprocessors.py`、`treeprocessors.py`、`inlinepatterns.py` 的 safe_mode 语义）；`sessions/backends/cached_db.py`；`syndication/feeds.py`；`app/{home,admin}/tests.py`；`ymedia/` 第三方 JS/CSS（仅关键词扫描，`eval(` 命中全为第三方库）；`wiki/topic.html` 未逐行重读。

**未决问题**
1. **实际 Django 版本**：代码混用 `.defaults` 旧路径、`namespace=`、`django.utils.importlib`、`{% url ns:name %}` —— 需确定目标运行时以判定模板标签语义与 CSRF 默认行为。
2. **`SESSION_ENGINE` 未设置**且 `django.contrib.sessions` 未安装，而 `app/sessions/middleware.py` 会 `import_module(settings.SESSION_ENGINE)` → 实际落到哪套 session 后端、`ylinux_session` 表是否真被使用（`cached_db.py` 未读）。
3. `django.contrib.sites` 未启用，但 `syndication/views.py` 与 `account/forms.py` 导入 `Site`（`Site._meta.installed` 分支）→ RSS/密码重置路径（`PasswordResetForm` 是否被使用）待确认。
4. `ydata/forms.py:AddPostForm.save_attachment` 使用 `Attachment(content_type=..., post=post)`——**这两个字段在 Attachment 模型中不存在**，且 `fields=['body']` 与 `name` 隐藏字段逻辑矛盾；该分支是否可达（`ATTACHMENT_SUPPORT=True` 默认）需确认。
5. 生产静态目录（`ymedia/ydata/attachments`、`topics`）在 Apache `.htaccess` 的 `^ylinux/media.*$-` 与 `^ymedia/(.*)$` 规则下是否可直接下载/列举（结合 `show_indexes=True`）。
6. `me/views.py`、`blog/views.py`、`bbs/views.py` 中未导入符号所导致的路径是否被路由屏蔽；`me.views.posts` 在 `page<0` 分支时 `owner` 未定义的行为。
7. `wiki.topic/catalog/post` 等公开读取视图是否应受 `Catalog.has_access` 约束（当前仅写操作校验）——需与业务意图对齐后再定级。
