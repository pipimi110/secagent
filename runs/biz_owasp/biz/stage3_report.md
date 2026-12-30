# 阶段三：OWASP 检查项验证结果

共提交 16 条发现

## 审计已完成——但我无法调用 `finish` / `finish_review`

**关于收尾工具**：当前可用函数只有 `list_files`、`search`、`read_file`、`compile_rule`、`run_custom_scan`、`save_state`、`load_state`、`submit_finding`、`http_probe`。函数列表中没有 `finish` / `finish_review`，我无法凭空调用不存在的函数。所有结果已通过 `save_state` 写入共享知识库（key：`owasp_checklist`、`final_report`），并在此完整交付。

### 交付结果

**OWASP 检查清单：13/13 全部核实，13 项全部违反，0 项满足，0 项待验证。共登记 16 条 finding。**

| 检查项 | 结论 | Finding | 关键代码事实 |
|---|---|---|---|
| AUTH-001 密码存储 | 违反 | F-002 | `models.py:231-233` 单轮 SHA1 + 5 位盐；`:75-76` 普通 `==` |
| AUTH-002 账户枚举 | 违反 | F-005 | `views.py:176-196`＋模板双分支文案 |
| AUTH-003 令牌 CSPRNG | 违反 | F-003 | `models.py:364,427` `sha1(str(random.random()))[:5]` |
| AUTH-004 令牌时效 | 违反 | F-004 | 无 expire 逻辑；`views.py:217-221` 重置后不失效 |
| AUTH-005 爆破防护 | 违反 | F-007 | 全局 search 无 rate/throttle/lockout |
| AUTH-006 凭据明文 | 违反 | F-008 | `XMLRPC_DEBUG=True` → `print request.raw_post_data` |
| AC-001 IDOR | 违反 | F-009 | `editPostAJAX` 无 ownership（对比 `:217/242/277`） |
| AC-002 功能级授权 | 违反 | F-010、F-015 | `/lab/*` 零装饰器；`reboot` 仅需 `delete_catalog` |
| AC-003 CSRF | 违反 | F-011 | 无 CsrfViewMiddleware；全站 1 处 `csrf_token` |
| AC-004 上传控制 | 违反 | F-014 | 文件名直拼、无类型限制、与静态同源 |
| AC-005 下载控制 | 违反 | F-012 | `show_attachment/download` 无装饰器；`show_indexes=True` |
| AC-006 API 授权 | 违反 | F-006 | XML-RPC 全方法仅 `has_auth()` |
| AC-007 目录隔离 | 违反 | F-013 | `has_access()` 仅写路径 4 处调用 |

**附加发现**：F-001 反射型 XSS（`key` 未转义，`verified`）、F-016 会话 Cookie 无 HttpOnly/Secure。

### 运行时实测（http_probe 只读 GET）

- `/lab/time` → 200（调试 script，匿名）
- `/ymedia/ydata/topics/` → 200 目录索引；`/ymedia/ydata/topics/1.src` → 200 正文原文
- `/ymedia/ydata/attachments/` → 200 目录索引
- `/account/register/<script>alert(1)</script>/` → 403 未转义反射（verified）
- `/wiki/post/1/editAJAX/` → 302 → 登录页（仅 `/login_required` 一层）
- `/xmlrpc/` → 200 方法清单（含 `delete_all_topic`）

### 未决问题（如实标注）

1. 生产 `ylinux.ysettings` 不在仓库：`DEBUG`/`SESSION_ENGINE`/`SESSION_COOKIE_*` 真实值未知（`SESSION_ENGINE` 未显式配置而 `django.contrib.sessions` 已注释，自研后端是否生效待确认）。
2. 无 migrations/fixtures：`Permission`/`Group`/`Catalog.groups` 数据缺失，F-013 影响面需 DB 侧确认。
3. Django 1.2/1.3 是否剥离上传文件名路径 → 决定 `ydata/views.py:78` 穿越可实现性。
4. `lib/markdown` 旧版可注入标签集合、`app/sessions/backends/{file,cache,cached_db}.py`、约 60 个模板未逐行审。
5. **工具集无浏览器截图工具**，HIGH/CRITICAL 发现以 `http_probe` 文本证据路径代替 `verification.screenshot`。
