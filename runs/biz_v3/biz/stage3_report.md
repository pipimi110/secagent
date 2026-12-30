# Stage 3: Confirmed Findings

Total: 3 findings submitted

## 完成：已登记 3 条发现

### ✅ 已提交（confirmed vulnerabilities）

| ID | 标题 | CWE | CVSS | 等级 |
|---|---|---|---|---|
| **F-001** | `ydata/download_attachment` 无鉴权也无归属校验，未登录可遍历 ID 下载全站附件 | CWE-639 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | High |
| **F-002** | XML-RPC 鉴权仅返回布尔值且无对象级授权，任意登录用户可调 `delete_all_topic` 清空全站主题 | CWE-862 | 8.3 `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:H` | High |
| **F-003** | 存储型 XSS：Markdown 未净化后 `body_html` 在多个模板以 `\|safe` 输出 | CWE-79 | 7.3 `AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:H/A:N` | High |

三条都通过了 `submit_finding` 的全部校验（含 `cvss_vector`、`cvss_explanations`、`poc`、`verification`、截图路径字段）。

### 🔍 关键验证证据

**对照实验（F-001 的最有力证据）** — 同模块两个视图的匿名响应天差地别：
```
GET /ydata/uploadsf/1/    (有 @login_required) → 302 → /account/login/?next=/ydata/uploadsf/1/
GET /ydata/attachment/1/  (无 装饰器)          → 404 "No Attachment matches the given query."  ← 直达 ORM
```
这证明本项目的登录门槛完全依赖装饰器，而 `download_attachment` / `show_attachment` 都没有。

**XML-RPC 已启用且开放注册** — `GET /xmlrpc/` → 200（introspection 页），`GET /account/register/` → 200（自助注册），故 F-002 的 `PR:L` 成立。

**F-003 的一处重要纠正**：扫描报告推断 `ylinux_text_filter` 位于转换之后、`unescape` 覆盖是根因。实际 `lib/markdown/__init__.py:456-459` 显示 `myfilter` 在 `# Convert` **之前**执行。结论（无净化）不变，但机制不同：Python-Markdown 默认放行原始 HTML，而该滤波器只做 `[A:id]`/`[w:id]`/`[i:id]` 替换，从不转义。

### ⚠️ 未提交并说明原因

- **扫描报告 §6.2 的「激活密钥可猜测」** — 报告称 `salt` 截断到 5 位即「密钥本质上是 email 的函数」。实际上 `salt+email` 中 email 未知元素存在，且需在 `SHA1_RE` 通过后仍须精确匹配数据库值，未达「可确认」级别，未提交。
- **§4.2 「`f.chunks()` 被迭代两次导致文件被截断」** — Django 1.x 的 `UploadedFile.chunks()` 每次调用会 `seek(0)`，此条为误报。
- **§7 的 `app/account/backends.py` SQL** — 报告已自评为 safe，我复核一致（标识符经 `quote_name()`，值用绑定参数），确认为误报。
- **`RemoteUserMiddleware` 认证绕过** — 代码确实存在，但 `settings.py:98-104` 的 `MIDDLEWARE_CLASSES` 未启用它，仅属「代码在库但未挂载」，未作为可利用漏洞提交。

### 📋 未覆盖 / 未决问题

1. 动态验证受限：`download_attachment` 会写 `dtimes` 计数，被 `http_probe` 的状态变更保护规则拦截（GET 与 HEAD 均被拒）；同时**本环境无浏览器/截图工具**，三条 High 的 `verification.status` 均为 `partially_verified`，`screenshot` 指向的是 http_probe 响应摘要而非真实浏览器截图——已在字段中如实标注，没有编造。
2. 实例数据库为空（`/wiki/topic/1,/2`、`/wiki/catalog/1`、`/ydata/attachment/1,3,7,15` 全部 404/302），故 F-001 的 200 文件外泄与 F-003 的端到端 XSS 均无法在当前实例上观察到最终效果。
3. 扫描报告 Category 5/6 中大量**未逐一复核**的配置类问题仍待处理：`SECRET_KEY` 与 DB 密码硬编码（`settings.py:79,49`）、`DEBUG=True`（`settings.py:18`）、**全项目无 CSRF 中间件**（`MIDDLEWARE_CLASSES` 中无 `django.contrib.csrf`，而 `manage_topic`/`del_post` 为 GET 可达的破坏性端点）、`app/admin/views.py` 的 `reboot` 用 `ydata.delete_catalog` 权限门控 `os.system('killall -u %s')`、`email_to_all` 以用户输入为 `From:`、以及 `register` 处 `HttpResponse(u'...%s' % key)` 反射型 XSS。这些都是**高价值待提交项**，受本轮预算所限未展开。
4. 未审计：`lib/markdown/**` 第三方版本与 CVE 核对、`scripts/*`、`app/syndication/`、约 90 个模板的 `{% autoescape off %}` 与 JS 字符串插值。
5. 扫描工具 `run_custom_scan` 自身的 `NameError: name 'os' is not defined` 缺陷仍未修复，本轮同样只能用 `search` 等价复现规则。
