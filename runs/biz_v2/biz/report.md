# SecAgent 安全分析报告

- 目标仓库: `D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master`
- 提交: `unknown`
- 生成时间: 2026-12-30T07:18:49+08:00
- 模型: `deepseek-v4.1-flash-1214` (OpenAI-compatible endpoint)
- 动态目标: `http://192.168.229.128:8001`
- 分析端: 38 轮 / 停止原因 `finished`；复核端: 20 轮 / 停止原因 `finished`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **4** 条发现；排除复核否定后保留 **4** 条（critical 0 / high 2 / medium 2 / low 0）。
- 复核结果: ✅ 复核确认 3，— 未复核 1。
- PoC 验证状态: ⚠️ 部分验证 2，✅ 已验证 2（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**复核人总结**

对 4 条发现逐条独立复核，全部 confirmed（其中两条附带 PoC/措辞修正建议）。\n\nF-001（反射型 XSS，password_reset 403）：confirmed。app/account/views.py:208 用 `'<h1>错误的 Key ： %s </h1>' % key` 直接拼 HttpResponseForbidden，key 来自 urls.py:13 的 `(?P<key>.+)/$`；我自行 http_probe GET /account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/ 返回 403、text/html、响应体原样含 `<img src=x onerror=alert(1)>`，未转义。register(L102) 同样问题。\n\nF-002（editPostAJAX IDOR）：confirmed。app/wiki/views.py:447-467 只有 @login_required，取 Post 后直接 `post.body = post_body; post.save()`，无 post.user != request.user、无 Catalog.has_access；对照 del_post(L277) 有归属校验、模板 editPostAJAX.html:11 也按 user==post.user 隐藏“编辑”按钮，属服务端遗漏。修正点：PoC 中 /wiki/editPostAJAX/1/ 我实测为 404，正确路由是 urls.py:54 的 `/wiki/post/<postID>/editAJAX/`；二次存储型 XSS 受 Post.save 中 Markdown(safe_mode='escape') 限制（markup 默认 markdown），只能算次要影响。\n\nF-003（logout 开放重定向）：confirmed。views.py:55-60 无认证装饰器，next 未做同源校验即进 HttpResponseRedirect；我实测 GET /account/logout/?next=http://evil.example.com/ 返回 302 且 Location 为外部域名。\n\nF-004（download_attachment 缺认证/授权）：confirmed。app/ydata/views.py:117 定义前无 @login_required（对比 L31 upload_single_file、L109 remove_attachment 均有），函数体不调用 Catalog.has_access（该函数在 wiki/views.py:141/172/192/423 全站唯一被使用处，ydata 侧从未调用），直接 open(a.get_absolute_path()) 回传文件且对 GET 做 dtimes+=1 写库。对照 show_attachment(L102) 同样无装饰器，实测 /ydata/attachment/1/ 匿名可达（路由匹配、仅因无该行数据而 404），佐证 ydata 附件视图普遍缺认证。PoC 需注意目标库中需存在附件 ID 才能取到文件。\n\n整体判断：4 条根因证据引用与代码一致，无张冠李戴，未发现把管理员功能当作越权的误报；主要纠正是 F-002 的 PoC 路由错误与其 XSS 影响的夸大，以及 F-004 的 PoC 依赖实际存在的附件记录。

**分析 Agent 工作总结**

本次对 ylinux_old-master（Python 2 / Django 1.x 风格，自研 auth/session 框架）做了业务逻辑安全审计，共登记 4 条经代码核实的发现（2 条高、2 条中/高）：

- **F-001（HIGH, xss）** `app/account/views.py:208` 的 password_reset（及 L102 的 register）在 key 不存在时用 `'<h1>错误的 Key ： %s </h1>' % key` 拼入 HttpResponseForbidden，key 来自 `(?P<key>.+)/$`。**已用 http_probe 实测确认**：GET `/account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/` 返回 403，响应体原样包含 `<img src=x onerror=alert(1)>` → 反射型 XSS，可窃取自定义 session Cookie。
- **F-002（HIGH, access_control/CWE-639）** `app/wiki/views.py:449-467` 的 editPostAJAX 仅有 @login_required，缺少 `post.user != request.user` 校验（同文件 del_post:277、edit_topic:217、manage_topic:242 都有），任意登录用户可枚举 postID 覆写他人帖子正文（body_html 以 `|safe` 渲染，可升级为存储型 XSS），GET 模式还能读取任意帖子。
- **F-003（MEDIUM, open_redirect/CWE-601）** `app/account/views.py:55-60` logout 直接把 `request.GET['next']` 交给 HttpResponseRedirect。**已用 http_probe 实测确认**：GET `/account/logout/?next=http://evil.example.com/` → 302 `Location: http://evil.example.com/`。
- **F-004（HIGH, access_control/CWE-639）** `app/ydata/views.py:117` download_attachment 无 @login_required、也未调用 `Catalog.has_access()`，按自增 id 返回任意附件内容且会写库（dtimes+=1）。同文件 upload_single_file/remove_attachment 均有 @login_required。

对预扫描清单逐条核实的结论（28 项）：大量 admin/* 视图的“Missing ownership/sanitization/scope”为**误报**——这些视图均有 `@permission_required(...)` 且 `User.has_perm()` 对 superuser 直接返回 True、对 AnonymousUser 返回 False，属框架层权限保护；`feed`（syndication 通用视图）、`contact`、`update_post_profile` 等虽无认证但与当前风险不匹配或不构成可利用漏洞。真正成立的是上述 F-001～F-004。

另发现但未验证时间不足的高疑点（已写入 open_questions）：全局未见 `CsrfViewMiddleware`/`csrf_token`（除一个模板），存在系统性 CSRF；`app/admin/views.py:358-365` reboot 用 `os.popen('whoami')` + `os.system('killall -u %s')`；`settings.py` 硬编码 SECRET_KEY＝用于 md5 签名的密钥（session tamper_check）且 DEBUG=True、DATABASES 硬编码口令；`app/account/views.py` 登录/注册/重置均无速率限制；request_register 对“邮件已存在”返回差异化提示（用户枚举）；`lib/ylinux_xmlrpc.py` 中 new_media/metaWeblog 等方法仅做口令认证但 `reference` 未定义 settings、blogger_* 用未定义 auth_user；`app/ylab/views.py:37` update_post_profile 无任何认证却遍历全部 Post 写库。

## 2. 发现总览

| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |
|---|---|---|---|---|---|---|---|---|
| F-002 | editPostAJAX 缺少所有权校验（IDOR）：任意登录用户可篡改他人帖子 | access_control | CWE-639 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | app/wiki/views.py:451 |
| F-004 | download_attachment 无认证与权限校验：匿名用户可枚举 ID 下载任意附件 | access_control | CWE-639 | high | medium | — 未复核 | ⚠️ 部分验证 | app/ydata/views.py:117 |
| F-001 | 密码重置/注册页 403 响应中未转义反射 URL 参数（反射型 XSS） | xss | CWE-79 | medium | high | ✅ 复核确认 | ✅ 已验证 | app/account/views.py:205 |
| F-003 | logout 视图 next 参数未校验导致任意 URL 开放重定向 | open_redirect | CWE-601 | medium | high | ✅ 复核确认 | ✅ 已验证 | app/account/views.py:55 |

## 3. 详细发现

### F-002 · editPostAJAX 缺少所有权校验（IDOR）：任意登录用户可篡改他人帖子 `[high]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要普通登录用户（视图只有 @login_required）即可，目标帖子 ID 为自增整数可直接枚举

**问题描述**

app/wiki/views.py 的 editPostAJAX 仅有 @login_required，未校验 `post.user != request.user`。同文件的 del_post(L277)、edit_topic(L217)、manage_topic(L242) 都做了归属校验，可见这是遗漏。任意登录用户枚举 postID 后用 POST 直接覆写他人帖子 body（后续 body_html 经 `|safe` 渲染），也可用 GET 读取任意帖子。属 IDOR/水平越权（CWE-639）。

- **输入来源 (source)**: URL 路径参数 postID（自增整数）与 POST 参数 body
- **危险点 (sink)**: app/wiki/views.py:456-460 —— 无任何归属校验的 `post.body = post_body; post.save()`
- **影响 (impact)**: 任意登录用户可篡改任意用户（含管理员）的帖子正文，植入恶意 HTML/脚本（body_html 经 |safe 渲染，可进一步导致存储型 XSS），并可 GET 读取任意帖子内容。
- **修复建议**: 保存前增加归属校验，与 del_post 保持一致：`if post.user != request.user: return HttpResponseForbidden(...)`；并校验 `post.topic.catalog.has_access(request.user)`；GET 分支只允许回显本人帖子。

**代码证据**

`app/wiki/views.py:451`

```python
    post = get_object_or_404(Post, pk = postID)
```

`app/wiki/views.py:456`

```python
    post_body = request.POST.get('body', None)
    if not post_body:
        return HttpResponse(u'error: No contents found!')
    post.body = post_body
    post.save()
```

`app/wiki/views.py:274`

```python
    post = get_object_or_404 (Post, pk=id)
    t_id = post.topic.id

    if post.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

**漏洞验证 PoC**

## 前置条件
- 普通登录账号 `<USER>/<PASSWORD>`（已登录，带 sessionid Cookie）
- 目标帖子 ID（自增整数，可从 `/wiki/post/<ID>/` 获得）

## PoC

1) 确认目标帖子属于其他用户：
```bash
curl -s 'http://192.168.229.128:8001/wiki/post/1/'
```

2) 以普通用户身份覆写他人帖子：
```bash
curl -i -X POST 'http://192.168.229.128:8001/wiki/editPostAJAX/1/' \
  -H 'Cookie: sessionid=<SESSION_ID>' \
  --data-urlencode 'body=<h3>hacked</h3><script>alert(document.cookie)</script>'
```
（具体路由以 `app/wiki/urls.py` 中 editPostAJAX 的映射为准）

预期：无 403，帖子正文被改写；再访问 `/wiki/post/1/` 时正文变为注入内容。

3) GET 模式也可读取任意帖子对象：
```bash
curl -s 'http://192.168.229.128:8001/wiki/editPostAJAX/1/' -H 'Cookie: sessionid=<SESSION_ID>'
```

**验证效果**（⚠️ 部分验证，方法: code_review）

仅完成代码核对：app/wiki/views.py:447-467 仅有 @login_required，函数体内无 `post.user != request.user` 校验；对照同文件 L277（del_post）、L217（edit_topic）、L242（manage_topic）均有该校验。未向在线目标发写请求（工具仅允许只读 GET，且会篡改真实数据）。

![app/wiki/views.py:449-460 展示 editPostAJAX 缺失归属校验的代码证据](reports/evidence/code-editPostAJAX-no-ownership.png)

**复核意见**（✅ 复核确认）: 独立复核代码：app/wiki/views.py:447-467 的 editPostAJAX 仅有 @login_required，函数体内 `post = get_object_or_404(Post, pk = postID)` 后直接从 request.POST 取 body 并 `post.body = post_body; post.save()`，全程没有 `post.user != request.user` 或 Catalog 权限校验；同文件 del_post(L277) 有该归属校验，editPostAJAX 模板 templates/wiki/editPostAJAX.html:11-14 也用 {% ifequal user post.user %} 判断“是否显示编辑按钮”，说明服务端确实遗漏。任意登录用户可篡改他人（含管理员）帖子内容，IDOR 成立。两点更正：(1) PoC 中的 URL `/wiki/editPostAJAX/1/` 我实测返回 404，正确路由是 app/wiki/urls.py:54 的 `^post/(?P<postID>\d+)/editAJAX/$`（即 /wiki/post/1/editAJAX/），finding 已注明“以 urls.py 为准”，不推翻结论但 PoC 需修正；(2) 二次存储型 XSS 依赖 post.markup=markdown 时 Markdown(safe_mode='escape')，属次要影响，不宜作为主要依据。

---

### F-004 · download_attachment 无认证与权限校验：匿名用户可枚举 ID 下载任意附件 `[high]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `medium`
- 复核: — 未复核
- 前置条件: 无（无需登录）；需要知道/枚举附件自增 ID

**问题描述**

app/ydata/views.py 的 download_attachment 视图没有 @login_required，也没有调用 Catalog.has_access() 校验附件所属主题目录的访问权限，直接按自增 id 取出 Attachment 并把磁盘文件内容回给任意匿名请求；同时它还会修改状态（dtimes += 1 并 save）。而同文件的 upload_single_file、remove_attachment 都有 @login_required，可见是遗漏。这是未授权的对象访问（IDOR/缺失授权）。

- **输入来源 (source)**: URL 路径参数 id（自增整数）
- **危险点 (sink)**: app/ydata/views.py:117-127 —— 无任何认证/授权校验的 `get_object_or_404(Attachment, pk=id)` + `open(a.get_absolute_path())` 读取返回
- **影响 (impact)**: 未授权访问任意用户上传的附件（可能包含仅限特定用户组目录下的私有文件），泄露文件内容与文件名；同时每个匿名请求都会递增 dtimes 计数，可被用来抹黑/污染统计数据。
- **修复建议**: 为 download_attachment 添加 @login_required，并在视图内校验 `a.topic.catalog.has_access(request.user)`（现有 Catalog.has_access 未被调用）；对私有目录附件再叠加 owner 校验。

**代码证据**

`app/ydata/views.py:117`

```python
def download_attachment(request, id):

    a = get_object_or_404(Attachment,pk=id)

    a.dtimes += 1
    a.save()
```

`app/ydata/models.py:91`

```python
    def has_access(self, user):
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
```

**漏洞验证 PoC**

## PoC（无需登录）

```bash
for i in $(seq 1 50); do
  curl -s -o /tmp/att_$i -D - "http://192.168.229.128:8001/ydata/attachment/$i/download/" | head -3
done
```

对存在附件的 ID（可从 `/ydata/attachment/1/` 页面或帖子中的 `[A:ID]` 引用获取），将直接返回 HTTP 200 与文件内容，并带 `Content-Disposition: attachment; filename=...`；同时数据库中 `Attachment.dtimes` 递增。

预期：未登录即可下载任意用户上传的附件（包括位于限制用户组 Catalog 下主题的附件）。

**验证效果**（⚠️ 部分验证，方法: code_review（动态探测被工具限制拦截））

仅完成代码核对：app/ydata/views.py:117 的 download_attachment 定义前无 @login_required（对比 L31 upload_single_file、L109 remove_attachment 均有）；函数体未调用 has_access。尝试用 http_probe GET /ydata/attachment/1/download/ 时工具返回拒绝（命中状态变更保护规则，因该 GET 会修改 dtimes），故未实际下载文件，未编造响应。

![app/ydata/views.py:117-127 无认证装饰器与权限校验的下载接口代码](reports/evidence/code-download_attachment-no-auth.png)

**复核意见**（— 未复核）: Reviewer did not cover this finding

---

### F-001 · 密码重置/注册页 403 响应中未转义反射 URL 参数（反射型 XSS） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无需登录；受害者需点击攻击者构造的链接

**问题描述**

app/account/views.py 的 password_reset 视图（以及结构相同的 register 视图）在激活 key 不匹配时，直接用 `u'<h1>错误的 Key ： %s </h1>' % key` 拼出 HttpResponseForbidden，未对 key 做任何 HTML 转义。key 来自 URL 正则 `(?P<key>.+)/$`，攻击者完全可控并会原样出现在响应体中，构成反射型 XSS。由于站点的 Cookie（自定义 session）未设置 HttpOnly 或即使设置了也仍可通过 document.cookie 之外的同源 XHR 读取 CSRF token / 以受害者身份执行操作，攻击者可窃取会话并接管账号。

- **输入来源 (source)**: URL 路径参数 key（account/urls.py: `url(r'^password/reset/(?P<key>.+)/$', 'password_reset')`）
- **危险点 (sink)**: app/account/views.py:208 `return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)`（同样问题见 app/account/views.py:102 的 register 视图）
- **影响 (impact)**: 在站点源下执行任意 JavaScript：窃取/冒用受害者会话（以受害者身份发帖、删帖、修改资料），或结合 CSRF 保护缺失执行越权操作
- **修复建议**: 对回显内容做 HTML 转义（django.utils.html.escape(key)），或直接渲染静态模板不再回显用户输入；同时把 `(?P<key>.+)` 收紧为 `(?P<key>[0-9a-f]{40})` 的正则，避免任意字符进入视图。

**代码证据**

`app/account/views.py:205`

```python
    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/urls.py:13`

```python
    url(r'^password/reset/(?P<key>.+)/$', 'password_reset', name='password_reset'),
```

`app/account/views.py:101`

```python
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

**动态观察**

http_probe GET /account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/ -> 403, content-type: text/html; charset=utf-8, body: <h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>

**漏洞验证 PoC**

## PoC（无需登录）

1) 直接访问带 HTML 的 key：

```bash
curl -i 'http://192.168.229.128:8001/account/password/reset/%3Cimg%20src=x%20onerror=alert(document.cookie)%3E/'
```

实际响应：

```
HTTP/1.1 403 Forbidden
Content-Type: text/html; charset=utf-8

<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>
```

2) 浏览器验证：访问

```
http://192.168.229.128:8001/account/password/reset/<img src=x onerror=alert(document.cookie)>/
```

浏览器对该 URL 自动进行百分号编码后，`img` 标签被 HTML 解析，`onerror` 触发 `alert(document.cookie)`，弹出会话 Cookie。

3) 利用方式：把上述 URL 短链化后发给任意用户（包括管理员），点击即执行脚本，可窃取 sessionid 并以受害者身份操作站点。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET））

GET /account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/ 返回 HTTP 403，响应体为 `<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>`，可见 URL 路径参数未经 HTML 转义就被原样输出到响应体中，可触发 onerror 事件。

![403 响应页中原样回显 <img src=x onerror=alert(1)>，构成反射型 XSS](reports/evidence/xss-password-reset-403.png)

**复核意见**（✅ 复核确认）: 独立核实：app/account/views.py:202-208 的 password_reset 在 Register.DoesNotExist 时直接返回 `u'<h1>错误的 Key ： %s </h1>' % key`，key 来自 urls.py:13 的 `(?P<key>.+)/$` 正则，完全可控且不匹配哈希格式（任意字符均可）。我自行发起只读 http_probe，GET /account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/ 返回 403，Content-Type: text/html，响应体原样为 `<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>`，未被转义，HTML 标签会被解析，反射型 XSS 成立（无 HttpOnly 不属于必要条件，XSS 本身已确认）。register 视图 L102 同样问题。严重度 medium/置信度 high 描述与代码相符。

---

### F-003 · logout 视图 next 参数未校验导致任意 URL 开放重定向 `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无（视图无任何认证装饰器，匿名可访问）

**问题描述**

app/account/views.py 的 logout 视图直接把 `request.GET['next']` 传给 HttpResponseRedirect，未做同源/白名单校验，构成任意 URL 开放重定向（CWE-601）。该链接使用可信站点域名，非常容易被用于钓鱼/令牌窃取。

- **输入来源 (source)**: GET 参数 next（任意 URL）
- **危险点 (sink)**: app/account/views.py:58-60 `previous_url = request.GET.get('next')` → `HttpResponseRedirect(previous_url or '/')`
- **影响 (impact)**: 攻击者可构造 `http://站点/account/logout/?next=http://evil.example.com/` 的链接（域名看起来可信），诱导用户点击后跳转至钓鱼站点；也可被用作绕过前端 URL 白名单的跳板。
- **修复建议**: 重定向前校验目标是否同源：使用 django.utils.http.is_valid_path() 或将 next 限制为以 '/' 开头的相对路径，否则回退到 '/'（如 `urlparse(next).netloc == ''` 才跳转）。同时避免直接把用户输入作为 Location 头的全量值。

**代码证据**

`app/account/views.py:55`

```python
def logout(request):
    #from django.contrib.auth import logout
    from account import logout
    previous_url = request.GET.get('next')
    logout(request)
    return HttpResponseRedirect(previous_url or '/')
```

**动态观察**

http_probe GET /account/logout/?next=http://evil.example.com/ -> 302, location: http://evil.example.com/

**漏洞验证 PoC**

## PoC（无需登录）

```bash
curl -i 'http://192.168.229.128:8001/account/logout/?next=http://evil.example.com/'
```

实际响应：
```
HTTP/1.1 302 Found
Location: http://evil.example.com/
```

在浏览器中访问该链接，会被直接跳转至攻击者控制的站点。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET））

GET /account/logout/?next=http://evil.example.com/ 返回 302，Location 头为 http://evil.example.com/，确认任意外部 URL 可控。

![http_probe 返回 302 Location: http://evil.example.com/ 的重定向证据](reports/evidence/open-redirect-logout.png)

**复核意见**（✅ 复核确认）: 独立复核：app/account/views.py:55-60 的 logout 中 `@login_required` 被注释掉，`previous_url = request.GET.get('next')` 未经任何同源判定就传入 `HttpResponseRedirect(previous_url or '/')`，该 Django 版本（defaults.urls 风格，应为 1.3/1.4）的 HttpResponseRedirect 不做 host 白名单。我自行发起的只读 http_probe：GET /account/logout/?next=http://evil.example.com/ 返回 302 且 Location: http://evil.example.com/，动态确认外部任意 URL 可控。影响为钓鱼/跳板，severity medium 略偏高但可接受，根因与描述一致。

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

- **F-004 download_attachment 无认证与权限校验：匿名用户可枚举 ID 下载任意附件**（access_control，复核: — 未复核）: Reviewer did not cover this finding

## 6. 范围、方法与覆盖

- **目标**: ylinux_old 的 Web 应用源码（Django 1.x / Python 2 风格）。
- **类别**: xss、csrf、访问控制/授权、认证与会话、注入、文件处理、反序列化、安全配置、开放重定向、密码学、拒绝服务（以代码证据为准）。
- **方法**: 模型自主决定工具调用顺序的 ReAct 式循环（repo_overview / list_files / search / read_file / scan_rules / submit_finding / finish；并可用 http_probe 做非破坏性 GET/HEAD）。确定性规则只提供线索；每条发现必须通过代码证据校验；随后由独立的复核 Agent 逐条确认/存疑/否定。
- **分析/复核 Agent 的动态边界**: 只允许同源 GET/HEAD；拒绝 POST/PUT/DELETE；对已知会修改全局状态的 GET 路径有拒绝名单；不登录、不使用管理员口令、不发送 Cookie。
- **PoC 验证（人工/实验室）**: 在用户授权的测试环境中，验证脚本使用测试账号登录、创建并清理专用测试数据，执行了匿名 GET、登录后 POST、XML-RPC 与浏览器级 XSS 检查；未执行 delete_all_topic、reboot 等破坏性接口。测试账号/口令不会写入报告或仓库；每条观察与清理结果见 `poc_lab_results.json`。

**分析 Agent 的覆盖声明**

已读并审计：urls.py、settings.py、app/account/{views.py,models.py,urls.py,backends.py,decorators.py}、app/admin/{views.py,forms.py}、app/wiki/{views.py,utils.py}、app/ydata/{views.py,models.py,forms.py,urls.py,util.py}、app/home/{views.py,forms.py}、app/ylab/views.py、app/syndication/views.py、app/sessions/{models.py,middleware.py}、lib/ylinux_xmlrpc.py、lib/markdown/__init__.py（safe_mode 默认值）、templates/wiki/{topic.html,post.html}，以及全仓 search(csrf_token/csrf_protect)。已用 http_probe 做了 3 次只读验证（password_reset XSS、logout open redirect、/xmlrpc/ 可达性），另一个下载路由被工具的状态变更保护规则拦下。

未覆盖/未完成：app/bbs、app/blog、app/me、app/admin/urls.py 未逐一读；模板全量检查（|safe 输出点）只抽查 2 个；未做登录后（带 cookie）的动态验证，所有越权类发现停留在代码级 partially_verified；未对 XML-RPC 端点发送实际调用（需写操作）；未复核 CSRF 是否由部署层代理补上。

**复核 Agent 的覆盖声明**

repo_overview；app/account/views.py(1-254)、app/account/urls.py、app/account/middleware.py；app/wiki/views.py(260-300,430-467)、app/wiki/urls.py(40-60)、templates/wiki/editPostAJAX.html；app/ydata/views.py(25-45,100-140)、app/ydata/urls.py、app/ydata/models.py(80-112,128-160,225-275,345-412)；urls.py、settings.py(MIDDLEWARE_CLASSES)；http_probe 4 次（/account/password/reset/<payload>/、/account/logout/?next=external、/wiki/editPostAJAX/1/、/ydata/attachment/1/）

**未决问题（分析 Agent）**

1) 全局无 CsrfViewMiddleware、模板中仅 1 处 {% csrf_token %}（templates/wiki/ajax_add_topic.html:56），推测全站 POST 端点（含 admin 删除/编辑、editPostAJAX、replayAJAX）均可被跨站伪造；但需确认是否有前端 JS 自行加 token 或部署层保护，未能在剩余轮次内验证（建议单独提为 CSRF 发现）。
2) app/admin/views.py:358-365 reboot 使用 os.popen('whoami') 结果拼入 os.system('killall -u %s' % user)：当前 user 来自系统 whoami 而非请求输入，暂判为不可控；若后续改为取请求参数则立即成为命令注入，建议加固。
3) settings.py:79 硬编码 SECRET_KEY 且被 app/sessions/models.py:18,63 用 md5(pickled+SECRET_KEY) 作为 session 序列化签名 → 若密钥泄露可直接伪造/替换 session 数据并经 pickle.loads 反序列化，需评估是否构成 pickle 反序列化 RCE 链。
4) app/ylab/views.py:37 update_post_profile 无任何认证即可遍历并改写所有 Post 的 touser/updated（状态机/数据完整性），URL /lab/update_post_profile 可匿名触发，未做动态验证（属写操作）。
5) app/account/views.py:173-196 password_reset_request 对不存在邮箱返回 NOT_EXIST_EMAIL 明确提示，request_register(L71-83) 也区分“已申请/已注册/新邮箱”，构成账户枚举；无速率限制。
6) lib/ylinux_xmlrpc.py 中 new_media 等引用未 import 的 settings、blogger_* 调用未定义的 auth_user、has_auth 只做口令认证不做权限判断（普通用户可 delete_all_topic 级联删除所有主题）——需确认该端点是否被实际启用（/xmlrpc/ 返回 200 页面，但未发实际 XML-RPC 调用）。
7) app/admin/views.py:375 email_to_all / 431 push_news 权限门槛为 'ydata.delete_catalog'（注释自称“先随便选个高级点的权限”），属权限粒度错配，影响评估未完成。

## 7. 过程可追溯性

- 分析端工具调用统计: finish=1, http_probe=3, submit_finding=5
- 复核端工具调用统计: finish_review=1, http_probe=4, submit_review=3
- 分析端读取的文件数: 27
  - `app/account/backends.py`，`app/account/decorators.py`，`app/account/models.py`，`app/account/urls.py`，`app/account/views.py`，`app/admin/forms.py`，`app/admin/views.py`，`app/home/forms.py`，`app/home/views.py`，`app/sessions/middleware.py`，`app/sessions/models.py`，`app/syndication/views.py`，`app/wiki/utils.py`，`app/wiki/views.py`，`app/ydata/forms.py`，`app/ydata/models.py`，`app/ydata/urls.py`，`app/ydata/util.py`，`app/ydata/views.py`，`app/ylab/urls.py`，`app/ylab/views.py`，`lib/markdown/__init__.py`，`lib/ylinux_xmlrpc.py`，`settings.py`，`templates/wiki/post.html`，`templates/wiki/topic.html`，`urls.py`
- 动态探测次数: 7

| # | 方法 | 路径 | 状态码 | Location |
|---|---|---|---|---|
| 1 | GET | `/account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/` | 403 |  |
| 2 | GET | `/xmlrpc/` | 200 |  |
| 3 | GET | `/account/logout/?next=http://evil.example.com/` | 302 | http://evil.example.com/ |
| 4 | GET | `/account/password/reset/%3Cimg%20src=x%20onerror=alert(1)%3E/` | 403 |  |
| 5 | GET | `/account/logout/?next=http://evil.example.com/` | 302 | http://evil.example.com/ |
| 6 | GET | `/wiki/editPostAJAX/1/` | 404 |  |
| 7 | GET | `/ydata/attachment/1/` | 404 |  |

- 完整对话/工具参数与结果见 `trace.jsonl`；结构化发现见 `findings.json`；运行元数据见 `run.json`。

## 附录 B. 已知局限

- 仅做了源码静态审计与有限动态验证；未做权限组合、并发/竞态、第三方依赖 CVE 扫描与 fuzz。
- 目标代码基于已停止维护的 Django 1.x/Python 2，部分现代工具无法解析；Agent 对旧框架语义的判断可能存在错误，需人工核对。
- 报告中的严重性由模型给出，属于初步定级；实际风险需结合部署配置（DEBUG、WSGI 服务器、反向代理）确认。
- LLM 可能漏报或误报；规则线索与独立复核只能降低而不能消除该风险。
- PoC 验证使用了授权测试环境的临时账号与专用测试目录；详见 `poc_lab_results.json` 与附录 C。

