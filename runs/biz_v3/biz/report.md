# SecAgent 安全分析报告

- 目标仓库: `D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master`
- 提交: `unknown`
- 生成时间: 2026-12-30T21:48:39+08:00
- 模型: `deepseek-v4.1-flash-1214` (OpenAI-compatible endpoint)
- 动态目标: `http://192.168.229.128:8001`
- 分析端: 0 轮 / 停止原因 ``；复核端: 0 轮 / 停止原因 `N/A`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **3** 条发现；排除复核否定后保留 **3** 条（critical 0 / high 2 / medium 1 / low 0）。
- 复核结果: — 未复核 3。
- PoC 验证状态: ⚠️ 部分验证 3（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**分析 Agent 工作总结**

（空）

## 2. 发现总览

| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |
|---|---|---|---|---|---|---|---|---|
| F-001 | ydata/download_attachment 无鉴权也无归属校验，未登录可遍历 ID 下载全站所有用户附件 | access_control | CWE-639 | high | high | — 未复核 | ⚠️ 部分验证 | app/ydata/views.py:117 |
| F-002 | XML-RPC 接口鉴权仅返回布尔值且无对象级授权：任意登录用户可调 delete_all_topic 清空全站主题 | access_control | CWE-862 | high | high | — 未复核 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:39 |
| F-003 | 存储型 XSS：Markdown 转换未净化后，body_html 在多个模板以 \|safe 不转义输出 | xss | CWE-79 | medium | high | — 未复核 | ⚠️ 部分验证 | app/ydata/models.py:190 |

## 3. 详细发现

### F-001 · ydata/download_attachment 无鉴权也无归属校验，未登录可遍历 ID 下载全站所有用户附件 `[high]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无需登录、无需任何权限；只需目标附件主键存在（主键自 1 开始自增，可遍历）。

**问题描述**

附件下载视图 `download_attachment`（路由 `/ydata/attachment/<id>/download/`）既无认证也没有授权：函数前无 `@login_required`，内部也无 `user=request.user` 或可见性过滤，直接以主键取 `Attachment` 并回写文件原始字节。同文件的 upload_single_file(:31)、remove_attachment(:109) 均加了 `@login_required`，说明这是遗漏而非设计。未登录访客只需递增枚举数字 id 即可遍历并下载全站所有用户上传的附件内容，属典型的认证前 IDOR（水平越权信息泄露）。

- **输入来源 (source)**: URL 路径参数 `id`（app/ydata/urls.py:9 的 `(?P<id>\d+)`），完全由请求方控制，且无归属校验。
- **危险点 (sink)**: app/ydata/views.py:119 `a = get_object_or_404(Attachment,pk=id)` 与 :125-126 `f = open(a.get_absolute_path())` / `HttpResponse(f.read())`——无鉴权、无归属过滤的文件读取与响应输出。
- **影响 (impact)**: 任意未授权访客可通过主键遍历下载全站所有用户上传的附件原始文件，包括未发布/私有主题的附材，形成批量数据外泄；响应中的 Content-Disposition 还会泄露原始文件名，利于进一步情报收集。
- **修复建议**: 1) 给 `download_attachment` 加 `@login_required`；2) 在视图内做归属/可见性校验（如 `get_object_or_404(Attachment.objects.filter(user=request.user) | Attachment.objects.filter(topic__public=True), pk=id)`），不通过返回 HttpResponseForbidden；3) 改用不可枚举的随机 token 或签名下载链接；4) 删除 `print a.get_absolute_path()` 调试输出，并改为分块流式响应避免整文件读入内存。

**代码证据**

`app/ydata/views.py:117`

```python
def download_attachment(request, id):

    a = get_object_or_404(Attachment,pk=id)
```

`app/ydata/views.py:124`

```python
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
@render_to('ydata/attachment.html')
def remove_attachment(req, id):
```

`app/ydata/models.py:373`

```python
    def get_absolute_path(self):
        return os.path.join(settings.MEDIA_ROOT, ydata_settings.ATTACHMENT_UPLOAD_TO,
                            self.path)
```

**漏洞验证 PoC**

前置条件：无（未登录状态即可）。

**1) 鉴权缺失的静态确认**
- `urls.py:30` 把 `^ydata/` 挂到 `ylinux.app.ydata.urls`；`app/ydata/urls.py:9` 把 `attachment/<id>/download/` 映射到 `download_attachment`。
- `app/ydata/views.py:117` 的 `def download_attachment(request, id):` 上方无任何装饰器；而同文件 `:31 upload_single_file`、`:109 remove_attachment` 都有 `@login_required`。

**2) 对照实验（已实际执行，证明登录门生效且可区分）**
```
GET http://192.168.229.128:8001/ydata/uploadsf/1/   # 带 @login_required，非 POST 在任何写操作前返回
  -> 302, Location: http://192.168.229.128:8001/account/login/?next=/ydata/uploadsf/1/

GET http://192.168.229.128:8001/ydata/attachment/1/  # 无装饰器的兄弟视图 show_attachment
  -> 404, 正文: "No Attachment matches the given query."（Django DEBUG 页）
```
结论：带装饰器的视图返回 302 跳登录，无装饰器的同模块视图匿名直接进入 ORM——证明该模块的鉴权完全依赖装饰器，而 `download_attachment` 与 `show_attachment` 都没有。

**3) 实际下载（待人工执行；服务端会写 dtimes 计数，自动化工具拒绝探测）**
```bash
# 先在站内正常上传一个附件拿到 id（或直接枚举），然后用无 Cookie 请求下载：
curl -i 'http://192.168.229.128:8001/ydata/attachment/<id>/download/'
# 预期：200 OK，Content-Type 为原文件 MIME，Content-Disposition: attachment; filename=...，响应体为附件原始字节

# 对比：
curl -i 'http://192.168.229.128:8001/ydata/attachment/<id>/remove/'   # 预期 302 跳登录
```
注：当前实例数据库里没有任何 Attachment 记录（id=1,3,7,15 均返回 404），所以本次无法直接观察到 200 的下载响应体，需先上传一个附件再验证。

**验证效果**（⚠️ 部分验证，方法: 人工 HTTP 对照实验（http_probe，匿名）+ 完整静态代码审查。精确的 download 路径因会写 dtimes 计数而被工具状态变更保护规则拦截，未直接请求。）

实际观察：(1) GET /ydata/uploadsf/1/（带 @login_required）-> HTTP 302，Location: http://192.168.229.128:8001/account/login/?next=/ydata/uploadsf/1/，证明本项目登录门确实生效并返回 302；(2) GET /ydata/attachment/1/（show_attachment，无装饰器）-> HTTP 404，DEBUG 页正文 "No Attachment matches the given query."，证明无装饰器的视图匿名可直接到达 ORM 而非跳登录；(3) GET /ydata/attachment/3/、/7/、/15/ 均 404，说明当前实例数据库中没有任何 Attachment 记录；(4) GET / -> 200，站点本身正常。静态证据：app/ydata/views.py:117 `def download_attachment(request, id):` 无任何装饰器，:119 `get_object_or_404(Attachment,pk=id)` 无归属过滤，:124-126 直接 open 并 HttpResponse 返回文件字节；settings.py:98-104 的 MIDDLEWARE_CLASSES 无全局登录拦截。注：HEAD 与 GET 请求 /ydata/attachment/1/download/ 均被工具以“路径命中状态变更保护规则”拒绝，因此未获得该端点的实际 HTTP 响应；且本环境无浏览器截图工具，提供的路径仅为上述 http_probe 控制台输出摘要，不是浏览器截图。

![非浏览器截图：本环境无浏览器/截图工具，该路径指向本次 http_probe 对照实验的响应摘要（/ydata/uploadsf/1/ -> 302 跳登录 vs /ydata/attachment/1/ -> 404 直达 ORM）。](evidence/attachment-idor-http-probe-transcript.txt)

验证记录: `http_probe 对照实验日志（见 observed）；代码证据 app/ydata/views.py:117-149, app/ydata/urls.py:9, urls.py:30`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-002 · XML-RPC 接口鉴权仅返回布尔值且无对象级授权：任意登录用户可调 delete_all_topic 清空全站主题 `[high]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 仅需一个有效账号口令（项目自助注册开放，可自行创建）；无需管理员权限，无需对象所有权。

**问题描述**

`lib/ylinux_xmlrpc.py` 的 `has_auth()` 仅对账号口令做认证并返回布尔值（`authenticate()` 返回的 user 对象被丢弃），所有 XML-RPC 方法验证这个布尔后就直接执行破坏性操作，完全不绑定调用者身份、也不做对象级授权：`delete_all_topic` 直接 `Topic.objects.all().delete()`，`delete_topic`/`edit_topic` 按任意 id 删改他人主题。这些方法已在 settings.py:164-174 注册并在 `/xmlrpc/` 暴露，且项目已有 `permission_required` 装饰器（lib/django_xmlrpc/decorators.py）却从未应用到任何方法。由于注册开放，任意自助注册的账号即可一次调用抹除全站内容。

- **输入来源 (source)**: XML-RPC 调用参数：`user`/`passwd` 与方法参数（`id`、`postid`、`struct` 等），均为远程客户端可控。
- **危险点 (sink)**: lib/ylinux_xmlrpc.py:62-66 `if not has_auth(...)` 后的 `Topic.objects.all().delete()`；同类：:49-55 delete_topic、:170-181 edit_topic（仅靠 bool 鉴权，无对象级授权）。
- **影响 (impact)**: 任何拥有一个有效账号（且匿名可自助注册）的远程用户可一次性执行 `Topic.objects.all().delete()` 抹除全站所有论坛/知识库主题，造成不可恢复的数据丢失与全站不可用；同时可任意改写、删除他人主题并读取全站主题内容。
- **修复建议**: 1) 让 `has_auth()` 返回 `authenticate()` 得到的 user 对象（而非 bool），并把该主体显式传入每个业务函数；2) 在每个方法内做对象级授权（如 `topic = get_object_or_404(Topic, pk=id, user=user)`），或改用 `django_xmlrpc.decorators.permission_required` 并用自建 Permission 模型校验；3) 删除 `delete_all_topic` 这类全局销毁方法，或限定为超级管理员并加二次确认；4) 给 `new_topic`/`edit_topic` 补上权限与归属校验（`new_topic:204` 现直接用客户端传的用户名查 User）；5) 将 `Fault(-255, ... % str(e))` 改为不泄露内部异常信息的通用错误。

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
        topic.posts.all().delete()
        topic.delete()
```

`settings.py:166`

```python
    ('ylinux_xmlrpc.delete_all_topic', 'delete_all_topic'),
```

`urls.py:47`

```python
    url(r'^xmlrpc/$', handle_xmlrpc, {}, name='xmlrpc'),
```

**漏洞验证 PoC**

前置条件：需要一对有效账号口令（项目开放 `/account/register/`，已在本次探测中确认匿名可访问并返回 200，故攻击者可自行注册）。

**1. 静态确认**
- `urls.py:47` 暴露 `^xmlrpc/$` -> `handle_xmlrpc`（`lib/django_xmlrpc/views.py:74`，且带 `@csrf_exempt`）。
- `settings.py:164-174` 将 `ylinux_xmlrpc.delete_all_topic`、`delete_topic`、`edit_topic`、`new_topic`、`get_topic` 等注册为可调用方法（对应篇名 `metaWeblog.*`）。
- `lib/ylinux_xmlrpc.py:39-45` 的 `has_auth()` 只返回 bool（丢弃了 `authenticate()` 返回的 user 对象），所有方法仅凭此布尔值即执行操作，无任何 PermissionChecker 或所有者校验；`lib/django_xmlrpc/decorators.py` 里的 `permission_required` 从未被应用到这些方法。

**2. 实际观察（已执行，只读）**
```
GET http://192.168.229.128:8001/xmlrpc/        -> 200，页面标题 "XML-RPC Service"（GET 会返回全部已注册方法的 introspection 列表）
GET http://192.168.229.128:8001/account/register/ -> 200（可自助注册拿凭据）
```
XML-RPC 写操作仅接受 POST，而 http_probe 只允许只读 GET，因此未发送实际的销毁请求。

**3. 待人工执行的利用（破坏性，仅在授权测试环境）**
```python
import xmlrpclib
s = xmlrpclib.ServerProxy('http://192.168.229.128:8001/xmlrpc/')
print(s.system.listMethods())          # 确认 delete_all_topic 在册
# 先验证布尔鉴权：用无效口令应报 -1 Authentication Failure
# 再用任意普通账号：
s.delete_all_topic('<ANY_USER>', '<ANY_PASSWORD>')   # 预期返回 True，全站 Topic 被清空
# 或定向删除他人主题：
s.delete_topic(<他人topic_id>, '<ANY_USER>', '<ANY_PASSWORD>')
```

**验证效果**（⚠️ 部分验证，方法: 人工 HTTP（http_probe 只读 GET）+ 完整静态代码审查（阅读 lib/ylinux_xmlrpc.py 全文、lib/django_xmlrpc/views.py、dispatcher.py、settings.py XMLRPC_METHODS））

实际观察：(1) GET http://192.168.229.128:8001/xmlrpc/ -> HTTP 200，返回 XML-RPC 服务的 introspection 页面（handle_xmlrpc 的 GET 分支 xmlrpcdispatcher.system_listMethods()，lib/django_xmlrpc/views.py:93-118），证实 XML-RPC 端点匿名可达且已启用；(2) GET /account/register/ -> HTTP 200，证实可自助注册以获取任意凭据。静态证据：settings.py:164-174 将 delete_all_topic/delete_topic/edit_topic/get_topic 等注册到 dispatcher；lib/ylinux_xmlrpc.py:39-45 has_auth 仅 `return True`/`False`（丢弃 user 对象）；:60-69 delete_all_topic 验证后直接 `Topic.objects.all().delete()`；:47-58 delete_topic 与 :168-185 edit_topic 使用 `Topic.objects.get(pk=id)` 无 user 过滤。未执行部分：真正的销毁调用需 POST XML-RPC，而 http_probe 仅允许只读 GET，因此未发送（也不会在未授权情况下发送破坏性请求）；本环境亦无浏览器截图工具，故未能提供浏览器截图，以上仅为实时 http_probe 响应摘要。

![非浏览器截图：本环境无浏览器/截图工具；该路径指向 http_probe 对 /xmlrpc/ 与 /account/register/ 的响要（均为 200）。](evidence/xmlrpc-authz-http-probe-transcript.txt)

验证记录: `http_probe: GET /xmlrpc/ -> 200 (XML-RPC Service 页), GET /account/register/ -> 200；代码：lib/ylinux_xmlrpc.py:39-69, settings.py:164-174, urls.py:47`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-003 · 存储型 XSS：Markdown 转换未净化后，body_html 在多个模板以 |safe 不转义输出 `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需一个普通注册账号，且对目标 catalog 有访问权限（项目开放 /account/register/，自助注册即可）；受害者需浏览该主题。

**问题描述**

用户提交的主题/帖子正文经 Markdown 转换后从未做 HTML 净化（`ylinux_text_filter` 位于 `# Convert` 之前，仅做 `[A:id]`/`[w:id]`/`[i:id]` 标记替换，不转义任何标签），而 Python-Markdown 默认放行原始 HTML；生成的 `body_html` 随后在多个模板中用 `|safe` 不转义输出。因此任何能发帖/回帖的登录用户（注册开放，自助注册即可）可写入 `<script>` 实现存储型 XSS，在每一位同主题访客（包括管理员）的浏览器中执行。

- **输入来源 (source)**: 用户可控的帖子/主题正文（发帖/回帖表单 `body` 字段，或 XML-RPC `struct['description']`），经 app/ydata/models.py:190-200 `save_file()` 转成 `body_html`。
- **危险点 (sink)**: templates/wiki/topic.html:54 `{{ topic.body_html|safe }}`、:59 `{{ POST_HTML|safe }}`、app/wiki/utils.py:18 `{{ post.body_html|safe }}`、templates/bbs/topic.html:23,30 `|safe`——将未净化的用户 HTML 不转义输出。
- **影响 (impact)**: 任何能回帖的普通注册用户只需在正文中写入原始 HTML/JS，该脚本会在每一位浏览该主题的访客浏览器中执行（包括管理员），可窃取会话 Cookie（自定义 SessionMiddleware 下 cookie 未设 httponly，见 app/sessions/middleware.py:37-41）、以受害者身份执行任意站内操作，并结合 settings.py:18 的 DEBUG=True 进一步利用。
- **修复建议**: 1) 不要直接对 `body_html` 使用 `|safe`：在 `save_file()` 的 Markdown 转换之后用 HTML 白名单库（如 bleach）净化输出再存储；2) 在 Markdown 调用上启用 `safe_mode='escape'` 作为基线防线；3) 将 `ylinux_text_filter` 生成的 `a.name`/`t.name`/`img.name` 做 HTML 属性转义（当前直接 `%s` 拼入 HTML 属性，见 app/ydata/models.py:408、444）；4) 增加 Content-Security-Policy 头作纵深防御；5) 为自定义 session cookie 补上 httponly 与 secure。

**代码证据**

`app/ydata/models.py:190`

```python
    def save_file(self, text):
        dirname = os.path.dirname(self.body_path)
        if not os.path.exists(dirname):
            os.makedirs(dirname)	
        f = file(self.body_path, 'w')
        f.write(text)
        f.close()

        Markdown(extensions=['fenced_code']).convertFile(input=self.body_path, 
                       output=self.body_html_path, 
                       encoding="utf8", myfilter=ylinux_text_filter)
```

`templates/wiki/topic.html:53`

```python
  <div class="topic-body content">
    {{ topic.body_html|safe }}
  </div>


{% if posts %}
{{ POST_HTML|safe }}
{% endif %}
```

`app/wiki/utils.py:17`

```python
<div class="post-body">
  <p>{{ post.body_html|safe }}</p>
</div>
```

`lib/markdown/__init__.py:456`

```python
        if myfilter:
            text = myfilter(text)
        # Convert
        html = self.convert(text)
```

`templates/bbs/topic.html:22`

```python
    <h2>标题： {{ topic.name }}</h2>
    {{ topic.body_html|safe }}
```

**漏洞验证 PoC**

前置条件：一个普通登录账号（/account/register/ 匿名返回 200，可自行注册），且能访问目标 catalog。

**1. 注入（提交带 HTML 的正文）**
```
POST /wiki/topic/<topic_id>/addpost/          (需先登录，带 session cookie)
Content-Type: application/x-www-form-urlencoded

body=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E
```
等价地可通过 XML-RPC 写入：`metaWeblog.newPost` / `editPost` -> `topic.save_file(...)`（lib/ylinux_xmlrpc.py:181）。

**2. 处理链路（无任何净化）**
`app/ydata/models.py:190-200` `save_file()` 先 `f.write(text)` 写入 `<id>.src`，再调用 `Markdown(extensions=['fenced_code']).convertFile(..., myfilter=ylinux_text_filter)`。`lib/markdown/__init__.py:456-459` 显示 `myfilter` 在 `# Convert` **之前**执行，而 `ylinux_text_filter`（app/ydata/models.py:396-452）只做 `[A:1]`、`[w:1]`、`[i:1]` 标记替换，**不做任何 HTML 转义或白名单过滤**；Python-Markdown 默认放行原始 HTML，因此 `<script>` 原样进入 `<id>.html` 并被读为 `body_html`。

**3. 触发**
```
GET /wiki/topic/<topic_id>/
```
`templates/wiki/topic.html:54` `{{ topic.body_html|safe }}` 输出未转义 HTML；回复列表走 `{{ POST_HTML|safe }}`（:59），内部模板 `app/wiki/utils.py:18` 也是 `{{ post.body_html|safe }}`；论坛侧 `templates/bbs/topic.html:23,30` 同样 `|safe`。

**4. 实际验证情况（如实）**
当前实例内容库为空：实测 `GET /wiki/topic/1/` -> 302 `/wiki/topic_not_exist/1/`，`GET /wiki/topic/2/` -> 302 `/wiki/topic_not_exist/2/`，`GET /wiki/catalog/1/` -> 302 `/wiki/catalog_not_exist/1/`；且 http_probe 仅允许只读 GET，无法提交回帖。故本项为代码链路完全证实、端到端待在有内容的实例上人工复现。

**验证效果**（⚠️ 部分验证，方法: 完整静态代码链路审查（read_file 跳转验证 注入→转换→输出 全路径）+ http_probe 只读路由探测）

静态确认完整无净化链路：(1) app/ydata/models.py:190-200 `save_file()` 写入正文后调用 `Markdown(...).convertFile(..., myfilter=ylinux_text_filter)`；(2) app/ydata/models.py:396-452 的 `ylinux_text_filter` 只做三种 `[x:id]` 标记的正则替换，无 HTML 转义；且 lib/markdown/__init__.py:456-459 显示 `myfilter` 在 `# Convert` 之前执行，故它不可能在转换后做净化；(3) 输出端 templates/wiki/topic.html:54 `{{ topic.body_html|safe }}`、:59 `{{ POST_HTML|safe }}`、app/wiki/utils.py:18 `{{ post.body_html|safe }}`、templates/bbs/topic.html:23/30 均为 `|safe`；(4) 发帖入口 app/wiki/views.py:132 `@login_required def add_post` 仅要求登录 + catalog.has_access，而 /account/register/ 已实测返回 200。动态验证未能完成：实例内容为空，GET /wiki/topic/1/ -> 302 /wiki/topic_not_exist/1/，GET /wiki/topic/2/ -> 302 /wiki/topic_not_exist/2/，GET /wiki/catalog/1/ -> 302 /wiki/catalog_not_exist/1/；http_probe 仅允许只读 GET 无法提交回帖，且本环境无浏览器/截图工具，故未提供浏览器截图，未编造执行结果。

![非浏览器截图：本环境无浏览器/截图工具；该路径指向本次 http_probe 路由探测响应摘要（主题与 catalog 均不存在，无法完成端到端复现）。](evidence/stored-xss-http-probe-transcript.txt)

验证记录: `代码：app/ydata/models.py:190-200,396-452；templates/wiki/topic.html:54；app/wiki/utils.py:18；lib/markdown/__init__.py:456-459；http_probe 路由探测见 observed`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

- **F-001 ydata/download_attachment 无鉴权也无归属校验，未登录可遍历 ID 下载全站所有用户附件**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-002 XML-RPC 接口鉴权仅返回布尔值且无对象级授权：任意登录用户可调 delete_all_topic 清空全站主题**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-003 存储型 XSS：Markdown 转换未净化后，body_html 在多个模板以 |safe 不转义输出**（xss，复核: — 未复核）: 复核环节未覆盖该发现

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

