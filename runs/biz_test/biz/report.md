# SecAgent 安全分析报告

- 目标仓库: `D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master`
- 提交: `unknown`
- 生成时间: 2026-12-30T07:00:09+08:00
- 模型: `deepseek-v4.1-flash-1214` (OpenAI-compatible endpoint)
- 动态目标: `http://192.168.229.128:8001`
- 分析端: 20 轮 / 停止原因 `finished`；复核端: 10 轮 / 停止原因 `finished`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **3** 条发现；排除复核否定后保留 **3** 条（critical 0 / high 0 / medium 3 / low 0）。
- 复核结果: ✅ 复核确认 3。
- PoC 验证状态: ⚠️ 部分验证 2，✅ 已验证 1（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**复核人总结**

三条发现全部复核为 confirmed，均经独立代码检查（未复述第一轮结论），其中两条还做了只读动态验证。F-001：app/wiki/views.py:447-467 editPostAJAX 只有 @login_required，get_object_or_404 后直接写 post.body/post.save()，确无 post.user == request.user 校验，而同文件 del_post(277) 等有归属校验，属明确遗漏；postID 连续可枚举、模板 editPostAJAX.html:19 用 |safe 渲染 body_html，IDOR + 存储型 XSS 链条成立；我自行探测 /wiki/post/1/editAJAX/ 得 302→登录页印证路由与鉴权层级。F-002：app/ylab/views.py:37-48 update_post_profile 无任何认证/授权/方法限制且全表 save()，urls.py:31 + app/ylab/urls.py:8 暴露为 /lab/update_post_profile；我自行探测 /lab/time 返回 200 且含 datetime+<script>，独立证明该模块匿名可达。F-003：app/account/views.py:55-60 把 GET next 原样传入 HttpResponseRedirect，我自行 http_probe 复现 302 Location: http://example.com/evil，开放重定向成立，login 分支(44/38)同根因但需 test_cookie 可达性略弱。整体无明显夸大，severity 均为 medium 合理；两条 verification 均为 partially_verified 且如实说明未执行写操作，未见把代码推断冒充已执行验证。补充观察：ylab/views.py:24 upload_single_file 同样无认证且直接取 req.FILES.values()[0]，可能是第一轮遗漏的候选点，建议另开条目评估。

**分析 Agent 工作总结**

本轮以业务逻辑/访问控制为主线审计 ylinux_old-master（Python2/Django1.x 风格）。

已提交 3 条经核实发现：
- F-001 [access_control/CWE-639, medium] app/wiki/views.py:447-460 editPostAJAX 仅 @login_required，缺 post.user == request.user 归属校验，任意登录用户可遍历 postID 覆写他人帖子正文（同文件 del_post/edit_topic/manage_topic 均有归属校验，属遗漏）。已用 http_probe 确认 /wiki/post/<id>/editAJAX/ 路由存在且仅由登录取舍（302→登录页）。
- F-002 [access_control/CWE-306, medium] app/ylab/views.py:37-48 update_post_profile 无任何认证/授权/方法限制，直接挂在顶层 ^lab/ 下（urls.py:31），匿名 GET 即触发全表 Post 重写（touser/updated + save()），可反复调用做写入放大。已实测 /lab/time 返回 200 证明路由挂载；对 update_post_profile 的探测被工具的状态变更保护拒绝。
- F-003 [open_redirect/CWE-601, medium] app/account/views.py:55-60 logout 把 request.GET['next'] 原样传入 HttpResponseRedirect，且无 @login_required；login 视图第 44/38 行同样把 next 存入 session 后直接跳转。已通过 http_probe 实测：GET /account/logout/?next=http://example.com/evil → 302 Location: http://example.com/evil。

另外通过 http_probe 观察到两处未单独提交但值得记录的环境问题：DEBUG 已在线上开启（404 页面显示出 Django DEBUG 诊断页并要求改 settings），且 urls.py:59-63 在 DEBUG 下用 django.views.static.serve + show_indexes=True 暴露 MEDIA_ROOT，GET /ymedia/ 返回 "Index of /" 目录列举（含 robots.txt、themes/、images/、js/、1g1gasset/、ydata/ 等目录）；MEDIA_ROOT 下的 ydata/ 上传附件目录因此可被枚举。同时 u'WebKit' in request.META['HTTP_USER_AGENT']（web:18001/ydata/views.py:138）缺 UA 头即 500 崩溃。

## 2. 发现总览

| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |
|---|---|---|---|---|---|---|---|---|
| F-001 | editPostAJAX 缺少归属校验，任意登录用户可篡改他人帖子（IDOR） | access_control | CWE-639 | medium | high | ✅ 复核确认 | ⚠️ 部分验证 | app/wiki/views.py:447 |
| F-002 | 未认证可触发的全表数据修改端点 /lab/update_post_profile（缺认证与授权） | access_control | CWE-306 | medium | high | ✅ 复核确认 | ⚠️ 部分验证 | app/ylab/views.py:37 |
| F-003 | 未校验 next 参数导致开放重定向（/account/logout 已实测跳转至任意外域） | open_redirect | CWE-601 | medium | high | ✅ 复核确认 | ✅ 已验证 | app/account/views.py:55 |

## 3. 详细发现

### F-001 · editPostAJAX 缺少归属校验，任意登录用户可篡改他人帖子（IDOR） `[medium]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要任意一个已注册并登录的普通账号（@login_required 即可通过）；需要目标 Post 的 ID（连续整数，可枚举）

**问题描述**

app/wiki/views.py 的 editPostAJAX 只用 @login_required 限制登录，随后 get_object_or_404(Post, pk=postID) 取对象，将 request.POST['body'] 直接写入 post.body 并 post.save()，全程没有校验 post.user == request.user。同一文件同类的写操作均做了归属校验（del_post 有 if post.user != request.user，edit_topic / manage_topic 有 if topic.user != request.user），可见此处是遗漏。postID 为 URL 中递增整数，任意低权限登录用户可遍历 postID 覆写站点上任何帖子（含他人/管理员帖子）的正文，并连带把该帖设为 topic.last_post / catalog.last_post。

- **输入来源 (source)**: URL 中的 postID（连续整数，可遍历）+ POST 参数 body（任意文本）
- **危险点 (sink)**: app/wiki/views.py:449-460 editPostAJAX：post = get_object_or_404(Post, pk=postID) 后直接 post.body = post_body; post.save()，缺少 post.user == request.user 校验
- **影响 (impact)**: 任意登录用户可修改站点上任何人的帖子内容（IDOR/越权写入），可篡改公告或管理员帖子。由于 body_html 在模板中经 |safe 渲染（templates/wiki/editPostAJAX.html:19、post.html:12），还可把存储型 XSS 载荷注入到他人/管理员浏览的页面。
- **修复建议**: 在 editPostAJAX 取到 post 后立即做对象级归属校验，与 del_post/edit_topic 保持一致：

    post = get_object_or_404(Post, pk=postID)
    if post.user != request.user and not request.user.has_perm('ydata.edit_topic'):
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')

建议把「对象归属校验」抽成统一装饰器，并全项目排查同类的 @login_required 但不校验对象 owner 的视图。

**代码证据**

`app/wiki/views.py:447`

```python
@login_required
@render_to('wiki/editPostAJAX.html')
def editPostAJAX(request, postID):
```

`app/wiki/views.py:456`

```python
    post_body = request.POST.get('body', None)
    if not post_body:
        return HttpResponse(u'error: No contents found!')
    post.body = post_body
    post.save()
```

`app/wiki/views.py:271`

```python
@login_required
def del_post (request, id):
```

`app/wiki/views.py:277`

```python
    if post.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

**漏洞验证 PoC**

前置条件：需要任意一个已注册的普通账号 <USER>/<PASSWORD>；需要目标帖子 ID（可递增枚举，已通过 /wiki/post/1/ 观察到不存在的 ID 会被重定向到 /wiki/post_not_exist/1/，说明 ID 为连续整数且枚举可区分存在性）。

路由（app/wiki/urls.py:54）：`/wiki/post/(?P<postID>\d+)/editAJAX/`

1）信息确认：未登录时访问会 302 到登录页（已实测）。
```bash
curl -i 'http://192.168.229.128:8001/wiki/post/1/editAJAX/'
# -> 302 Location: /account/login/?next=/wiki/post/1/editAJAX/
```

2）以普通用户 A 登录取得 sessionid，先 GET 目标帖子（他人或管理员）内容：
```bash
curl -s 'http://192.168.229.128:8001/wiki/post/<VICTIM_POST_ID>/editAJAX/' \
  -H 'Cookie: sessionid=<A_SESSION_ID>' | head -50
# 返回 editPostAJAX.html，其中 {{ post.body_html|safe }} 为受害者帖子正文
```

3）以 A 身份覆写受害者帖子（该视图无归属校验）：
```bash
curl -s -X POST 'http://192.168.229.128:8001/wiki/post/<VICTIM_POST_ID>/editAJAX/' \
  -H 'Cookie: sessionid=<A_SESSION_ID>' \
  --data-urlencode 'body=owned by attacker' -i
```

4）等待 postID+1 重复即可批量篡改全站帖子。
预期效果：返回 200，响应中 `method=POST` 与修改后的 body；数据库中该 Post 记录的 user 仍为受害者，但正文已变为攻击者内容。
（该 POST 为写操作，按审计规则本环境禁止执行，下方 verification 如实记录为部分验证。）

**验证效果**（⚠️ 部分验证，方法: code_review + http_probe（只读 GET，未执行写操作））

http_probe GET /wiki/post/1/editAJAX/ 返回 302 → Location: http://192.168.229.128:8001/account/login/?next=/wiki/post/1/editAJAX/，证明路由 /wiki/post/<postID>/editAJAX/ 存在且仅被 @login_required 拦截（跳登录页而非 403/权限错误）；http_probe GET /wiki/post/1/ 返回 302 → /wiki/post_not_exist/1/，说明 postID 为连续整数且不存在 ID 可区分。POST 写操作按审计规则（禁止写请求、禁止提交表单）未执行，因此以 partially_verified 提交；代码层已确认 editPostAJAX 内无任何 post.user == request.user 比较，而相邻的 del_post/edit_topic/manage_topic 均有该比较。

**复核意见**（✅ 复核确认）: 独立复核代码：app/wiki/views.py:447-467 的 editPostAJAX 仅有 @login_required，get_object_or_404(Post, pk=postID) 后直接 post.body = post_body; post.save()，全文确无 post.user == request.user 比较；同文件 del_post（271-278 行有 if post.user != request.user → 403）、edit_topic/manage_topic 均有归属校验，构成明确的遗漏而非有意设计。中间件 settings.py:98-104 只注入 request.user，不做对象级授权。postID 为 URL 连续整数可枚举，模板 templates/wiki/editPostAJAX.html:19 用 {{ post.body_html|safe }}，故篡改后的正文会以未转义 HTML 呈现给受害者/管理员浏览者（连带存储型 XSS 的可信度成立）。我自行 http_probe GET /wiki/post/1/editAJAX/ 得到 302 → /account/login/?next=...，确认路由存在且只被登录检查拦截。写操作未执行属谨慎处理，代码证据足以支撑。唯一需修正的小瑕疵：finding 称 456 行有 request.POST.get('body', None)，实际是 456；引用行号与原文一致，未张冠李戴；severity=medium 合理（需登录、可完整篡改他人内容）。

---

### F-002 · 未认证可触发的全表数据修改端点 /lab/update_post_profile（缺认证与授权） `[medium]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无（无需登录，无需任何参数，任何能到达站点的匿名攻击者可访问）

**问题描述**

app/ylab/views.py 的 update_post_profile 是一个全表批量写操作（遍历 Post.objects.all() 逐条改 touser/updated 并 p.save()），但它没有任何 @login_required / permission_required 装饰器，也没有检查 request.method，并被直接挂到顶层 URL /lab/update_post_profile（urls.py:31 + app/ylab/urls.py:8）。任何未认证访问者只需一个匿名 GET 请求即可触发全库 Post 记录的重写；且该视图用裸循环全表 save()，可被反复调用做写入放大。同文件的 upload_single_file（app/ylab/views.py:24）同样没有登录检查且直接引用 req.FILES.values()[0]。

- **输入来源 (source)**: 未认证的 HTTP 请求本身（无需任何用户输入，urls.py 将 /lab/update_post_profile 直接映射到该视图）
- **危险点 (sink)**: app/ylab/views.py:37-48 update_post_profile：Post.objects.all() 逐条覆写 touser/updated 并 p.save()，无任何认证/授权/方法限制
- **影响 (impact)**: 未认证的 Internet 访问者可任意触发全站数据维护任务：遍历并 save() 数据库中每一条 Post，将 touser 重写为 topic/parent 作者、把 updated 回退为 created。这会使全站“最新帖/热门帖”排序（依赖 -updated）被重置、依赖 touser 的回复引导/权限判定错乱，且可被反复触发做持续的写入放大（对無索引全表循环 save）。
- **修复建议**: 删除这个一次性数据迁移视图，或至少：
1) 加 @login_required 与 @permission_required('ydata.change_post')；
2) 仅允许 POST 并做 CSRF 校验；
3) 改用可重入的管理命令（manage.py fix_post_profile）而不是 HTTP 端点，避免将批量写操作暴露为 URL。

**代码证据**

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
```

`app/ylab/urls.py:5`

```python
urlpatterns = patterns('ylab.views',
    url(r'^time$', 'time', name='time'),
    url(r'^uploadsf$', 'upload_single_file', name='uploadsf'),
    url(r'^update_post_profile$', 'update_post_profile', name='update_post_profile'),
)
```

`urls.py:31`

```python
    (r'^lab/', include('ylinux.app.ylab.urls', namespace='lab')),
```

**漏洞验证 PoC**

前置条件：无需认证、无需任何参数。

路由（urls.py:31 + app/ylab/urls.py:8）：`/lab/update_post_profile`

1）确认 /lab/ 路由已挂载（已实测）：
```bash
curl -i 'http://192.168.229.128:8001/lab/time'
# -> 200，返回 datetime.datetime(...) 与一段 <script>
```

2）触发全表重写（无需 Cookie）：
```bash
curl -i 'http://192.168.229.128:8001/lab/update_post_profile'
```
预期效果：返回 200 且正文为「更新 posts 完成!」；数据库所有 Post 的 updated 均等于 created，touser 均被重写。该接口不做方法限制，因此 GET 即可触发（也因为这是写操作，本次审计未实际执行）。

**验证效果**（⚠️ 部分验证，方法: code_review + http_probe（只读 GET；写操作被探测工具的保护规则拒绝））

http_probe GET /lab/time 返回 200，正文为 `datetime.datetime(2026, 12, 30, 6, 59, 7, 28381)<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>`，证实 /lab/ 路由已挂载且该模块无需登录即可访问。对 /lab/update_post_profile 的 GET 探测被 http_probe 内置的“状态变更保护规则”拒绝（ERROR: 路径命中状态变更保护规则（/lab/update_post_profile(?:/|$)）：该 GET 可能修改服务端全局数据），因此未实际触发全表写入，以 partially_verified 提交；代码层已确认该视图无任何认证装饰器。未提供可用的浏览器截图工具，故未附截图。

**复核意见**（✅ 复核确认）: 代码核实：app/ylab/views.py:37-48 的 update_post_profile 无任何装饰器（同文件第 9 行已 import login_required/permission_required 却未用于此视图），也无 request.method 判断，直接遍历 Post.objects.all() 逐条改 touser/updated 后 p.save()；app/ylab/urls.py:8 将其映射为 /lab/update_post_profile，urls.py:31 挂在根 URLConf。我自行 http_probe GET /lab/time 返回 200 且响应体含 datetime 与 <script>，独立证明 /lab/ 模块无需登录即可达，与发现的前置条件一致。故匿名 GET 即可触发全表重写成立（未实际调用该端点，避免副作用，属合理）。小瑕疵：impact 中“依赖 -updated 排序被重置/写入放大”的部分表述偏推断，且把 upload_single_file 的无认证一并提及但未列为发现，不影响本条核心结论；severity=medium 恰当。

---

### F-003 · 未校验 next 参数导致开放重定向（/account/logout 已实测跳转至任意外域） `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无（匿名可达）

**问题描述**

app/account/views.py 的 logout 视图将 request.GET['next'] 原样传入 HttpResponseRedirect(previous_url or '/')，既没有白名单也没有同源校验，也没有 @login_required，因此任何匿名用户都能构造站内可信链接把受害者重定向到任意外域。同一文件 login 视图也将 request.GET['next'] 无条件存入 session['login_redirect_url'] 并在登录成功后 HttpResponseDirect 跳转，属同一根因（未校验的 next 跳转）。

- **输入来源 (source)**: GET 查询参数 next（app/account/views.py:58），以及 login 的 GET 参数 next 存入 session（app/account/views.py:44）
- **危险点 (sink)**: app/account/views.py:58-60 logout：previous_url = request.GET.get('next') 直接传入 HttpResponseRedirect(previous_url or '/')，无任何同源校验
- **影响 (impact)**: 攻击者可以构造形如 https://<站点域名>/account/logout/?next=https://evil.example/login 的链接，利用可信站点的域名和 TLS 证书把受害者送到任意外部站点（典型场景为高保真钓鱼登录页或恶意下载页）；同时该链接会真执行登出，受害者回到“已登出”状态后更容易相信随后出现的假登录表单。同类问题也存在于 login 的 post-auth 跳转（app/account/views.py:44 与 :38）。
- **修复建议**: 不要直接把 next 交给 HttpResponseRedirect。使用 django.utils.http.is_safe_url（Django 1.8+）或自行校验：只允许相对路径且解析后的主机与当前 Host 一致、不开放协议相对以 // 开头的 URL：

from django.utils.http import url_has_allowed_host_and_scheme
if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
    next_url = '/'
return HttpResponseRedirect(next_url)

同时把这个校验加到 login（session['login_redirect_url']）分支，并在写入 session 时就校验而不是出站时。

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

`app/account/views.py:44`

```python
        request.session['login_redirect_url'] = request.GET.get('next')
```

`app/account/views.py:38`

```python
                        return HttpResponseRedirect(request.session.get('login_redirect_url','/') or '/')
```

**漏洞验证 PoC**

前置条件：无（无需登录）。

路由：`/account/logout/?next=<TARGET_URL>`（注意 app/account/urls.py 中该路由带尾斜线）

```bash
curl -i 'http://192.168.229.128:8001/account/logout/?next=http://example.com/evil'
```

实测响应（本次已用 http_probe 观察到）：
```
HTTP/1.0 302 Found
Location: http://example.com/evil
```

未带尾斜线的 /account/logout?next=... 先得到 301 重定向到 /account/logout/?next=...（Django APPEND_SLASH），最终同样落在外域。

预期效果：任何外部 URL（包括 //evil.example、javascript: 等）均会被原样写入 Location 响应头，形成开放重定向；绕过方式不依赖用户登录。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET））

http_probe GET /account/logout/?next=http://example.com/evil 返回 302，location: http://example.com/evil（无尾斜线变体 /account/logout?next=... 返回 301 并补上尾斜线后同样跳转）。响应体为空，未登录也可触发。

**复核意见**（✅ 复核确认）: 独立复核：app/account/views.py:55-60 logout 取 request.GET.get('next') 后直接 return HttpResponseRedirect(previous_url or '/')，无 is_safe_url/url_has_allowed_host_and_scheme 之类的同源校验，该视图亦无 @login_required（第 54 行注释掉了）。我自行 http_probe GET /account/logout/?next=http://example.com/evil 实测返回 302，Location 为 http://example.com/evil，外部 URL 被原样写入响应头，匿名可触发，与 verification 描述一致（verified 非虚构）。同类根因确在 login：第 44 行 request.session['login_redirect_url'] = request.GET.get('next') 未校验，第 38 行登录成功后直接跳转（但该分支需通过 test_cookie，可达性略弱于 logout，finding 已如实标注）。无更简单的非安全解释。severity=medium 合理，CVSS 中 C:L/I:L 略偏保守夸张但属可接受区间，不影响成立结论。

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

无。

## 6. 范围、方法与覆盖

- **目标**: ylinux_old 的 Web 应用源码（Django 1.x / Python 2 风格）。
- **类别**: xss、csrf、访问控制/授权、认证与会话、注入、文件处理、反序列化、安全配置、开放重定向、密码学、拒绝服务（以代码证据为准）。
- **方法**: 模型自主决定工具调用顺序的 ReAct 式循环（repo_overview / list_files / search / read_file / scan_rules / submit_finding / finish；并可用 http_probe 做非破坏性 GET/HEAD）。确定性规则只提供线索；每条发现必须通过代码证据校验；随后由独立的复核 Agent 逐条确认/存疑/否定。
- **分析/复核 Agent 的动态边界**: 只允许同源 GET/HEAD；拒绝 POST/PUT/DELETE；对已知会修改全局状态的 GET 路径有拒绝名单；不登录、不使用管理员口令、不发送 Cookie。
- **PoC 验证（人工/实验室）**: 在用户授权的测试环境中，验证脚本使用测试账号登录、创建并清理专用测试数据，执行了匿名 GET、登录后 POST、XML-RPC 与浏览器级 XSS 检查；未执行 delete_all_topic、reboot 等破坏性接口。测试账号/口令不会写入报告或仓库；每条观察与清理结果见 `poc_lab_results.json`。

**分析 Agent 的覆盖声明**

已读/检查：urls.py（全局路由映射，确认 /lab/、/ydata/、/wiki/、/account/ 均挂载）、app/account/views.py（全文件 254 行，含 login/logout/register/register 流程/password_reset_request/password_reset/ajax_login/ajax_logout）、app/account/decorators.py（_CheckLogin 实现）、app/wiki/views.py（全文件 467 行，覆盖 add_post/add_topic/edit_topic/manage_topic/del_post/replayAJAX/editPostAJAX/ajax_* 全部写操作）、app/wiki/urls.py、app/ydata/views.py（upload_single_file/show_attachment/remove_attachment/download_attachment）、app/ydata/urls.py、app/ylab/views.py + urls.py。动态验证：GET /、/wiki/post/1/editAJAX/、/wiki/post/1/、/lab/time、/account/logout?next=…、/account/logout/?next=…、/account/login?next=…、/ydata/attachment/1/、/ymedia/。

未覆盖（受轮次预算限制）：app/admin/views.py（permission_required 管理的后台 CRUD、reboot 的 os.popen/os.system 命令注入）、lib/ylinux_xmlrpc.py（多个无认证写方法：delete_topic/delete_all_topic/new_media/edit_topic/new_topic/blogger_deletePost，以及 /xmlrpc/ 端点是否要求认证）、app/sessions/models.py:67 pickle.loads（反序列化）、app/bbs 与 app/me 视图、app/syndication/views.py、ydata/models.py 的 Catalog.has_access 实现是否完备、app/ydata/util.py:171-175 的 IP 头处理、templates 中 body_html|safe 的 Markdown 渲染链（wiki/utils.py render_post）是否做白名单过滤。这些已由 ast_scan 标记为 HIGH 线索但本轮未逐一 read_file 确认。

**复核 Agent 的覆盖声明**

app/wiki/views.py(260-300,430-467)、templates/wiki/editPostAJAX.html、app/ylab/views.py(全文)、app/ylab/urls.py、urls.py、app/account/views.py(1-80)、app/account/middleware.py、settings.py MIDDLEWARE_CLASSES；http_probe: /wiki/post/1/editAJAX/、/lab/time、/account/logout/?next=http://example.com/evil

**未决问题（分析 Agent）**

1) app/admin/views.py:359-365 reboot 视图（permission_required）中 os.popen/os.system 的参数是否含用户可控值，需确认是否构成命令注入；2) lib/ylinux_xmlrpc.py 多个无认证写方法是否真的注册到 django_xmlrpc 的 handle_xmlrpc 且不需要 XML-RPC 认证（若是则为匿名全站内容删改，severity 可能远高于本轮 3 条）；3) app/sessions/models.py:67 pickle.loads 的数据来源是否为 Cookie/数据库（Cookie 可控即为严重反序列化）；4) Catalog.has_access 的实现是否可能被绕过（决定 replayAJAX/add_post 的目录级授权是否有效）；5) ydata/views.py download_attachment 被 http_probe 状态变更规则拦截（因视图内在 a.dtimes+=1; a.save()），未实测其匿名可达性；6) 环境层面 DEBUG=True 与 /ymedia/ 目录列举是否属于部署配置而非仓库问题，建议单独出具 misconfiguration 报告。

## 7. 过程可追溯性

- 分析端工具调用统计: finish=1, http_probe=9, submit_finding=4
- 复核端工具调用统计: finish_review=1, http_probe=3, submit_review=3
- 分析端读取的文件数: 9
  - `app/account/decorators.py`，`app/account/views.py`，`app/wiki/urls.py`，`app/wiki/views.py`，`app/ydata/urls.py`，`app/ydata/views.py`，`app/ylab/urls.py`，`app/ylab/views.py`，`urls.py`
- 动态探测次数: 12

| # | 方法 | 路径 | 状态码 | Location |
|---|---|---|---|---|
| 1 | GET | `/` | 200 |  |
| 2 | GET | `/wiki/post/1/editAJAX/` | 302 | http://192.168.229.128:8001/account/login/?next=/wiki/post/1/editAJAX/ |
| 3 | GET | `/wiki/post/1/` | 302 | http://192.168.229.128:8001/wiki/post_not_exist/1/ |
| 4 | GET | `/lab/time` | 200 |  |
| 5 | GET | `/account/logout?next=http://example.com/evil` | 301 | http://192.168.229.128:8001/account/logout/?next=http://example.com/evil |
| 6 | GET | `/account/login?next=http://example.com/evil` | 301 | http://192.168.229.128:8001/account/login/?next=http://example.com/evil |
| 7 | GET | `/account/logout/?next=http://example.com/evil` | 302 | http://example.com/evil |
| 8 | GET | `/ydata/attachment/1/` | 404 |  |
| 9 | GET | `/ymedia/` | 200 |  |
| 10 | GET | `/account/logout/?next=http://example.com/evil` | 302 | http://example.com/evil |
| 11 | GET | `/wiki/post/1/editAJAX/` | 302 | http://192.168.229.128:8001/account/login/?next=/wiki/post/1/editAJAX/ |
| 12 | GET | `/lab/time` | 200 |  |

- 完整对话/工具参数与结果见 `trace.jsonl`；结构化发现见 `findings.json`；运行元数据见 `run.json`。

## 附录 B. 已知局限

- 仅做了源码静态审计与有限动态验证；未做权限组合、并发/竞态、第三方依赖 CVE 扫描与 fuzz。
- 目标代码基于已停止维护的 Django 1.x/Python 2，部分现代工具无法解析；Agent 对旧框架语义的判断可能存在错误，需人工核对。
- 报告中的严重性由模型给出，属于初步定级；实际风险需结合部署配置（DEBUG、WSGI 服务器、反向代理）确认。
- LLM 可能漏报或误报；规则线索与独立复核只能降低而不能消除该风险。
- PoC 验证使用了授权测试环境的临时账号与专用测试目录；详见 `poc_lab_results.json` 与附录 C。

