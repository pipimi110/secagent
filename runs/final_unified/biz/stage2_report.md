# 阶段二：规则扫描结果

已核实完毕。`submit_finding` / `finish` 仍不在我的可用工具中（本会话只有 `list_files`、`search`、`read_file`、`compile_rule`、`run_custom_scan`），因此无法调用；以下为本轮补充核实结果与全部扫描结果的最终汇总。

---

# 扫描规则执行结果汇总（第 2 轮增补后）

## 规则总览

共注册 **25 条**自定义规则，全部执行。**关键工具行为**：
1. `run_custom_scan` 在不带 `file_glob` 时**只扫描 Python 文件**——同一模式 `|safe` 在模板 glob 下多出 7 条命中，故模板类规则必须显式指定 glob。
2. `file_glob` **不支持花括号展开**（`app/{ylab,bbs}/*.py` 返回 0 命中），需按单目录 glob 拆分。

---

## A. 会话与认证配置（本轮新增确认）

| 规则 | 命中 | 位置 |
|---|---|---|
| `session_engine_unset`（新） | 21 | `app/sessions/middleware.py:10,11,27,37,39,40,41`；`app/sessions/backends/base.py:181,193,230`；`file.py:26`；`cached_db.py:21,29` |
| `pickle_or_insecure_deserialization` | 4 | `app/sessions/backends/base.py:88,98`；`app/sessions/models.py:17,67` |
| `weak_password_crypto` | 10 | `app/account/models.py:232,364,427`（5 位盐 + `random.random()`）、`:70,236,250`（`==` 比较） |
| `auth_backend_weak_check` | 22 | `app/account/backends.py:19`（不查 `is_active`）、`:90,105`；`app/account/middleware.py:24,41` |
| `activation_key_flow` | 22 | `app/account/models.py:367,374,383,392,424-430` |
| `token_no_invalidation`（新） | 14 | `ACTIVATED` 仅出现在 `models.py:383`；`views.py:219` 为 `form.save()` |

**确认结论**：
- **`settings.py` 从头到尾未定义任何 `SESSION_*` 配置**（`session_engine_unset` 21 条命中全部落在代码读取侧，无一条在 `settings.py`）。因此 `app/sessions/middleware.py:10` 的 `import_module(settings.SESSION_ENGINE)` 实际取到的是 **Django 默认的 `django.contrib.sessions.backends.db`**，而不是本项目自研后端；而 `django.contrib.sessions` 在 `INSTALLED_APPS` 中**被注释掉**（`settings.py:136`）→ 自研 sessions 与自研 Session 表（`ylinux_session`）**实际上未被启用**，依赖 `request.session` 的两处中间件（`sessions`、`account`）在真实运行期的一致性存疑，需运行期验证。**§7 画像中"自研会话编码 MD5+pickle 生效"这一条应下调为"未证实生效"。**
- **密码重置链接永久有效**：`token_no_invalidation` 证明 `ACTIVATED` 失效标记**只在注册流程**（`models.py:383`）被写入；`app/account/views.py:201-223` 的 `password_reset` 成功后**只 `form.save()`，不作废、不轮换 `Register.activation_key`**，`Register` 模型（`models.py:389-397`）也**没有过期字段**（`send_activation_email` 中 `expiration_days: 3` 只是传给废弃的模板上下文，从未被校验）→ 一封重置邮件对应的 URL 可被重复用于接管账号，且配合邮箱泄漏可长期利用。

---

## B. 输出编码与注入（结论链已闭环）

| 规则 | 命中 | 位置 |
|---|---|---|
| `html_output_marked_safe`（.py） | 1 | `app/wiki/utils.py:18` |
| `template_safe_filter`（templates） | 7 | `templates/wiki/topic.html:54,59`；`templates/wiki/post.html:12`；`templates/wiki/replayAJAX.html:16`；`templates/wiki/editPostAJAX.html:19`；`templates/bbs/topic.html:23,30` |
| `markdown_convert_without_safe_mode` | 30 | 业务 3 处：`app/ydata/models.py:198`（无 `safe_mode`）、`:256`（唯一 `safe_mode='escape'`）、`:260`（无） |
| `forced_markup_none` | 3 | `app/ydata/forms.py:46`、`app/wiki/views.py:435`、`app/ydata/models.py:258` |
| `unescaped_html_attr_concat` | 13 | `app/ydata/models.py:408,426`；`app/ydata/util.py:42,52,71` |
| `html_fragment_string_concat` | 13 | `app/ydata/views.py:23,43,91`；`app/ylab/views.py:19,32,33`；`app/wiki/views.py:96,387` |
| `response_string_interpolation`（新） | 5 | `app/account/views.py:102,208,213`；`app/admin/views.py:400,481` |

**确认结论**：
1. **`safe_mode` 数据流已闭环核实**：`lib/markdown/__init__.py:212` `self.safeMode = safe_mode`，而**唯一消费它的是 `lib/markdown/postprocessors.py:47-54`**（preprocessor 的 raw-HTML 处理并不读 `safeMode`）。因此 `Markdown(...)` 不传 `safe_mode` 时原始 HTML block 会被 stash 后**原样输出**。业务侧 `models.py:198`（`convertFile`）与 `:260`（`convert`）两处均未传 → 未净化。
2. **净化分支在业务上不可达**：两个 Post 创建点都**硬编码 `markup='none'`**（`ydata/forms.py:46`、`wiki/views.py:435`），因此 `models.py:256` 的 `safe_mode='escape'` 分支不会被执行。
3. **`ylinux_text_filter` 的输出绕过了 markdown 的 `safeMode`**：`models.py:198` 把它作为 `myfilter` 传给 `convertFile`。
4. **新增反射型 XSS**：`app/account/views.py:102` `HttpResponseForbidden(u'<h1>错误的 Key ： %s </h1>' % key)`，而 `app/account/urls.py:8,13` 的 `(?P<key>.+)/` 是**贪婪正则**、允许 HTML 字符 → 访问 `/account/register/<script>…/` 即反射 XSS；`:208` 同构。`:213` 反射 `register.email`（存储型，可由攻击者先通过 `request_register` 写入邮箱）。
5. **前端 DOM XSS 接收点**：`ymedia/js/ylinux.js:200` `$(obj).parent().parent().html(retData)`（`editPostAJAX` 返回体）、`:116` `$("#account").html(msg)`、`:133` `.html(loginHtml)` → 与后端 8 处 `|safe` 构成完整写入→读取→注入链路。

---

## C. 授权（IDOR / ACL）

| 规则 | 命中 | 位置 |
|---|---|---|
| `authenticated_only_views` | 12 | `app/wiki/views.py:132,165,183,211,237,271,447`；`app/ydata/views.py:31,109`；`app/admin/views.py:39`；两处**被注释掉**：`app/account/views.py:54`、`app/wiki/views.py:394` |
| `owner_check_present`（基线） | 8 | `app/wiki/views.py:141,172,192,217,242,277,423`；`app/ydata/models.py:91` |
| `catalog_acl_fail_open` | 7 | 定义 `app/ydata/models.py:91-101`；**调用点仅 4 处**：`wiki/views.py:141,172,192,423` |
| `object_lookup_without_scope` | 30（截断） | `wiki/views.py:57,85,108,123,140,171`；`bbs/views.py:34,48,62,80`；`ydata/views.py:104,113,119`；`me/views.py:24,47,82,117,154`；`blog/views.py:20` |
| `hidden_recycled_filter` | 12 | 仅 `wiki/views.py:67,68,357`、`bbs/views.py:87` |
| `shared_permission_reuse` | 7 | `app/admin/views.py:250,341,358,374,410,431` |
| `permission_string_literals` | 25 | 全部在 `app/admin/views.py` |
| `admin_view_decorator_map` | 30（截断） | `app/admin/views.py:39`（`index` 仅 `@login_required`）、`:49`（`login`） |
| `template_ui_only_permission` | 30（截断） | `wiki/editPostAJAX.html:11`、`wiki/post.html:7`、`wiki/replayAJAX.html:8`、`bbs/topic.html:13`、`me/home.html:8` |
| `state_changing_operations_in_views` | 30（截断） | 写操作全景（`admin/views.py` 15 处、`wiki/views.py` 多处、`account/views.py:85,127,185,219`） |
| `ylab_endpoints_no_auth`（新） | 3 | `app/ylab/views.py:18,24,37`（**均无任何装饰器**） |

**确认结论**：
- **ACL 只保护写、完全不保护读**：`has_access` 的全部 4 个调用点（`wiki/views.py:141,172,192,423`）都在写入/回复路径；而读取路径 `wiki/topic`（`:82-103`）、`wiki/catalog`（`:52-79`）、`wiki/post`（`:119-128`）、`wiki/ajax_topic`（`:105-117`）、`bbs/catalog`（`:31-42`）、`bbs/topic`（`:45-56`）、`bbs/post`（`:59-67`）**一次都不调用 `has_access`** → 设了 `Catalog.groups` 白名单的目录，其主题/回复仍可被**匿名用户**按自增 ID 遍历读取。
- **隐藏/回收站同样只过滤"列表页"**：`.exclude(hidden=1).exclude(recycled=1)` 仅出现在 `wiki/views.py:67,68,357`（列表）与 `bbs/views.py:87`（`catalog_forum`，**该视图未接入路由**）；而真正对外可达的 `bbs/catalog:40`、`bbs/topic:54`、`wiki/topic:85`、`wiki/post:123` 均**直接按 pk 取对象、无过滤** → 隐藏/回收内容可被匿名直接访问。
- **`editPostAJAX`**（`wiki/views.py:447-467`）：`@login_required` + 模板 `{% ifequal user post.user %}`（前端藏按钮），后端**无 `post.user` 比对**，`owner_check_present` 命中列表中没有它 → 任意登录用户可改任意帖文（含他人主题下的楼中楼）。
- **`remove_attachment`**（`ydata/views.py:109-114`）：`@login_required`，无归属校验。
- **`download_attachment`**（`ydata/views.py:117-149`）：**无任何装饰器**、无归属校验、每次下载 `dtimes += 1; save()`。
- **`/lab/` 三个端点完全无认证**：`update_post_profile`（`:37-48`）遍历全站 `Post` 并改写 `touser/updated` 后逐个 `save()` → 匿名者可触发全表重写（并连带触发 `Post.save()` 的 body_html 重算）。

---

## D. 文件与路径

| 规则 | 命中 | 位置 |
|---|---|---|
| `upload_filename_path_concat` | 14 | `ydata/views.py:78`（`str(id)+'-'+str(user.id)+'-'+f.name`）、`:73,:86`、`:40`；`ylab/views.py:31` |
| `file_write_with_user_path` | 3 | `ydata/views.py:82`、`lib/ylinux_xmlrpc.py:124`、`sessions/backends/file.py:88` |
| `file_builtin_write`（新） | 15 | `app/ydata/forms.py:64`（`file(path,'w').write(memfile.read())`）、`app/ydata/models.py:194-195`（`file(self.body_path,'w')`）、`ydata/views.py:84`、`lib/ylinux_xmlrpc.py:124` |
| `direct_request_meta_index` | 4 | `ydata/views.py:138,141`（`HTTP_USER_AGENT` 下标）、`ydata/util.py:169` |
| `model_constructor_kwargs`（新） | 30（截断） | `ydata/forms.py:59`（`Attachment(..., content_type=..., post=...)`） |

**确认结论**：
- `ydata/views.py:78-84`：上传文件名**直接拼接**（无 `basename`、无扩展名白名单、无类型校验）后 `open(save_path,'wb+')` 写入 → **路径穿越任意文件写入**；配合 `DEBUG=True` 下 `/ymedia/` 以 `show_indexes=True` 静态提供（`urls.py:62`），落盘即对外可取。
- `ydata/forms.py:57-66` `save_attachment`：目标路径 `MEDIA_ROOT/ydata/attachments/<post.id>.0`（文件名可控性低），但使用了 **`Attachment` 模型中不存在的 `content_type` 与 `post` 字段**（模型字段见 `ydata/models.py:349-360`）→ 该分支会抛 `TypeError`，即"带附件的回复"路径本身是坏的（影响可利用性判定）。
- `lib/ylinux_xmlrpc.py:122-124`：`open(target_path,'w')` 写 `MEDIA_ROOT/img/<日期>_<basename>`，**`settings` 未导入**（该文件仅 `import sys,os`，见 `:9-15`）→ 该函数必然 `NameError`，故 `newMediaObject` 实际不可用（此前已核查）。
- `ydata/models.py:147-200`：Topic 正文路径由 `str(self.id)` 拼接（不可控），`save_file` 会 `os.makedirs` 后写盘。

---

## E. 命令执行与邮件

| 规则 | 命中 | 位置 |
|---|---|---|
| `shell_command_execution` | 2 | `app/admin/views.py:362`（`os.popen('whoami')`）、`:363`（`os.system('killall -u %s' % user)`） |
| `outbound_mail_send` | 12 | `admin/views.py:396`（`email_to_all`，收件人含全站用户、`sender` 取自表单）、`:474`（`EmailMessage`+`bcc` 全站）、`home/views.py:46`（`/contact/` **无认证**）、`account/forms.py:142`、`account/models.py:289,422` |

**判断**：`reboot` 的 `%s` 来自 `whoami` 输出**不是用户输入** → **不构成命令注入**，但它是"拥有 `ydata.delete_catalog` 的管理员可一键 kill 整个 FastCGI 用户"的高危功能。`/contact/`（`home/views.py:34-55`）无认证、收件人硬编码、`sender` 由请求决定 → 可作邮件伪造/垃圾邮件跳板；`email_to_all` 的 `sender` 同样来自表单。另：`admin/views.py:400` `HttpResponse("%s" % form.errors)` 会把表单错误**不转义**输出。

---

## F. CSRF / 重定向 / 配置暴露

| 规则 | 命中 | 位置 |
|---|---|---|
| `csrf_exempt_or_missing` | 3 | `lib/django_xmlrpc/views.py:50,52,73` |
| `post_form_without_csrf` | 30（截断） | 约 25 个 POST 表单中仅 `templates/wiki/ajax_add_topic.html:56` 有 `{% csrf_token %}` |
| `installed_middleware_snapshot` | 5 | `settings.py:98`（仅 3 项中间件）；`sessions/middleware.py:41` |
| `debug_and_exposure_flags` | 5 | `settings.py:18,79,162`；`urls.py:62` |
| `unsafe_redirect_source` | 7 | `account/views.py:38,60`；`admin/views.py:62,134,192,257,354` |
| `spoofable_client_ip` | 12 | `ydata/util.py:164-171`；`wiki/views.py:147,175,195,221,430` |
| `xmlrpc_auth_weakness` | 15 | `lib/ylinux_xmlrpc.py:39,41,47,60,105,168,187` 等 |
| `response_string_interpolation` | 5 | 见 §B |

**确认结论**：
- `settings.MIDDLEWARE_CLASSES`（`settings.py:98-104`）**无 CSRF 中间件** → 全局无 CSRF 防护为既定事实。
- `logout`（`account/views.py:55-60`）**无 `@login_required`** 且 `next` 原样 `HttpResponseRedirect`（`:58,60`）；`login` 把 `?next` 存入 session 后原样跳转（`:38,44`）；`admin` 4 处用 `HTTP_REFERER` 原样跳转 → **开放重定向**。
- `ajax_logout`（`account/views.py:249-254`）对**任意 HTTP 方法**生效、无 CSRF，并由 `ylinux.js:124` 用 `$.load()`（GET）触发 → 跨站可强制登出。
- `ylinux_get_ip`（`ydata/util.py:164-171`）优先取 `HTTP_X_FORWARDED_FOR` 且**下标访问**：无该头即 500，且 `Topic.user_ip`/`Post.user_ip` 可任意伪造。
- XML-RPC：`has_auth`（`:39-45`）只调 `authenticate`，**不查 `is_active/is_staff/is_superuser`** → 未激活账号可调 `delete_topic`（`:47`，**不校验 `topic.user`**）与 `delete_all_topic`（`:60`，**无二次授权、删全站主题**）。
- `SECRET_KEY` 明文硬编码（`settings.py:79`）+ 会话完整性依赖 `MD5(pickled+SECRET_KEY)`（`sessions/backends/base.py:89,95`）→ 密钥泄漏即可离线伪造会话，而会话体走 `pickle.loads`（`:98`）。

---

## G. 一致性与可用性缺陷（影响可利用性判定）

- `manage_topic`（`wiki/views.py:247,252,255,258,261,264`）用 `type is "delete"` 等**字符串 identity 比较** → 分支可能永不命中。
- `ylinux_text_filter` 图片分支 `except Topic.DoesNotExist`（`ydata/models.py:445`）捕获错了异常类型。
- `Post.save()` 的 `markup='bbcode'` 分支调用未导入的 `bbmarkup`（`ydata/models.py:253`）→ `NameError`。
- `account:user_not_exist` 未在 `app/account/urls.py` 定义 → `account/views.py:150`、`me/views.py:26,49,...`、`blog/views.py:22` 触发 `NoReverseMatch`。
- `home/views.py:34-55` `contact` 表单非法时返回 `None`（500）；`me/views.py:59` 整数除法。
- `wiki/views.py:67` 切片 `[curpage:20]`、`:68` 分页计算错误。

---

## 覆盖范围

**已完整阅读/扫描**：`settings.py`、`urls.py`、`app/account/{__init__,backends,models,views,urls,forms,middleware,context_processors,decorators}.py`、`app/admin/{views,forms,urls}.py`、`app/wiki/{views,utils,urls}.py`、`app/ydata/{views,models,forms,util,urls}.py`、`app/bbs/views.py`、`app/home/views.py`、`app/me/views.py`、`app/ylab/views.py`、`app/sessions/{middleware,models,backends/base,backends/db,backends/file}.py`、`lib/ylinux_xmlrpc.py`（全文）、`lib/markdown/__init__.py`（关键段）、`lib/markdown/postprocessors.py`（`safeMode` 消费点）、全部 `templates/**/*.html`（用 glob 规则全量扫描）、`ymedia/js/ylinux.js`(100-205)。

**未决问题（需运行期/django 内部验证）**
1. `SESSION_ENGINE` 未定义 → 实际生效后端、`ylinux_session` 表是否被使用；`SESSION_COOKIE_SECURE` 在目标 Django 版本是否存在全局默认值（`sessions/middleware.py:41` 是否 AttributeError）。
2. `Catalog.has_access` 的 `self.groups.get(user__pk=user.id)`（`ydata/models.py:96`）在 `Group`（`account/models.py:108-120`，无 `user` 字段）下的真实查询语义 → fail-open 还是 fail-closed。
3. `Attachment(... content_type=/post=)` 抛 `TypeError` 是否使"带附件回复"完全不可用。
4. `templates/` 中带 `|safe` 的 7 处与 `templates/bbs/*`、`templates/me/*`、`templates/admin/*` 其余模板的逐行审阅（已全量规则扫描，未逐文件通读）。
5. 生产配置（`ylinux.ysettings`、Apache vhost、MySQL 凭证）不在仓库中。
6. `app/*/tests.py` 全为脚手架占位，无可用测试。
