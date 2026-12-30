# 阶段三：已确认的发现

共提交 20 条发现

工具返回的结果显示“已达到最大发现数 20，请调用 finish 结束”。但是，我的可用工具只有 `search`、`read_file`、`submit_finding`、`http_probe`，其中并没有 `finish` / `finish_review`；因此，我无法从技术层面调用该工具。下面给出最终交付说明。

---

# 审计收尾说明

## 提交状态
- **已登记 20 条发现（F-001 至 F-020）**，之后因上限被拒绝。最后一条待登记项 `EditGroupForm.save()` 权限回收失效（CWE-269，medium，partially_verified）因上限未获收编，证据如下，供后续补录：

```python
# app/admin/forms.py:66-72
def save (self):
    group = super(EditGroupForm, self).save(commit=False)
    group.name = self.cleaned_data['name']
    group.save()
    for perm in self.cleaned_data['permissions']:
        group.permissions.add(perm)     # 只 add，从无 clear()/remove() → 撤权失效
    return group
```

## 20 条发现一览

| # | 标题 | CWE | 严重度 | 验证 |
|---|---|---|---|---|
| F-001 | password_reset/register 的 key 未转义，导致反射型 XSS | CWE-79 | medium | **verified**（HTTP 403 且原样输出 `<script>alert(1)</script>`） |
| F-002 | DEBUG=True + static.serve show_indexes，匿名可列目录并读取 Topic 正文 | CWE-548 | high | **verified**（`/ymedia/ydata/topics/1.src` 返回 200，内容即 `<script>…`） |
| F-003 | 后台 EditUserForm 暴露 is_superuser，可提权为 root | CWE-269 | critical | partially_verified |
| F-004 | wiki.editPostAJAX 无所有权校验，可改任意帖 | CWE-639 | high | partially_verified |
| F-005 | logout 的 next 未校验同源，可开放重定向（兼 GET 登出） | CWE-601 | medium | **verified**（302 → evil.example） |
| F-006 | 无 CsrfViewMiddleware + 状态变更走 GET | CWE-352 | high | partially_verified |
| F-007 | markup='none' 分支未启 safe_mode + `\|safe`，存储型 XSS | CWE-79 | high | partially_verified |
| F-008 | 密码重置链接永不过期且可重复使用 | CWE-287 | high | partially_verified |
| F-009 | 附件上传原始文件名直接拼路径，任意文件写 | CWE-22 | critical | partially_verified |
| F-010 | 无迭代 SHA1 + 5 位非密码学随机盐、无口令强度下限 | CWE-916 | medium | partially_verified |
| F-011 | XML-RPC 只验认证不验权限，可清空全站主题 | CWE-862 | critical | partially_verified（`/xmlrpc/` 实测 200） |
| F-012 | ylab 三端点无鉴权（全表写库 + 反射型 XSS） | CWE-306 | high | partially_verified（`/lab/time` 实测匿名 200） |
| F-013 | 附件下载/查看无鉴权，可枚举下载全部附件 | CWE-862 | high | partially_verified（404 而非 302 登录） |
| F-014 | wiki/bbs 读视图缺 Catalog.has_access，受限内容可匿名直读 | CWE-862 | high | partially_verified |
| F-015 | ylinux_text_filter 未转义拼 Attachment/Topic.name，存储型 XSS | CWE-79 | high | partially_verified |
| F-016 | 会话 cookie 无 HttpOnly/Secure，SECRET_KEY 硬编码、SESSION_ENGINE 未定义 | CWE-16 | medium | partially_verified |
| F-017 | 高危后台操作共用 ydata.delete_catalog 门禁，just_admin_can_delete 非 superuser 专属 | CWE-269 | high | partially_verified |
| F-018 | settings.py 硬编码 SECRET_KEY 与 DB 凭据 | CWE-798 | high | partially_verified |
| F-019 | 公开联系表单 sender 同时作发件人与收件人 | CWE-74 | medium | partially_verified |
| F-020 | admin 登录/删改后用可控 HTTP_REFERER 跳转 | CWE-601 | medium | partially_verified |

## 阴性结论（已排除误报）
- **SQL 注入**：全库唯一 `cursor.execute` 在 `account/backends.py:57`，参数化 `[user_obj.id]` + `qn()` 引号化，无拼接。
- **命令注入**：`admin/views.py:362-363` 的 `whoami` 输出来源固定，不构成用户输入直接控制（权限滥用归入 F-017）。
- **`{% autoescape off %}`**：全库无。
- **file 会话后端穿越**：有 `os.path.sep in session_key` 防护。
- **会话固定**：`account/__init__.py:55-77` 已实现 `flush()/cycle_key()`。
- **pickle 反序列化远程可利用性**：会话数据存服务端 DB/cache，不由客户端直接提供，未单独立项；其签名密钥问题已在 F-016。
- **`ACTIVATED` 哨兵枚举**：实测 `GET /account/password/reset/ALREADY_ACTIVATED/` → 403，本实例不可利用。
- **markdown `meta` 扩展 `self.md.Meta`**：与 HTTP 头无关，非误报来源。

## 未决 / 限制（诚实声明）
1. **无截图工具**：本环境无浏览器/截图能力；high/critical 条目的 `verification.screenshot` 字段均写明「未提供」，并以 `http_probe` 实际响应体（`dynamic_evidence`/`artifact`）作为替代证据，**未编造截图路径**。
2. **无 `finish` 工具**：工具集仅有 `search` / `read_file` / `submit_finding` / `http_probe`，无法调用 `finish`/`finish_review`。
3. **写操作未实测**：所有涉及登录或写库的条目（F-003/004/006/007/008/009/011/014/015/017/018/019/020）仅做逐行代码审查；`http_probe` 状态变更保护规则亦主动拒绝了对 `/lab/update_post_profile`、`/ydata/attachment/*/download` 等的探测。
4. **未逐行读**：`lib/markdown/*` 实现分支（仅确认 `safe_mode` 默认 `False` @ `lib/markdown/__init__.py:188`）、其余 60+ 模板（已全量扫 `|safe`，共 8 处）、`app/me/views.py:160-188`、`app/admin/forms.py:160-174`。
5. **待后续跟进线索**：`admin/views.py:80,202,265,284` 的 `hasattr` 守卫+未初始化局部变量（`UnboundLocalError`，可用性问题）；`account/models.py:213` 未导入的 `urllib`；`ydata/util.py:68-72` `'%s="%s"'` 属性拼接未转义；`ylinux_get_ip` 无条件信任 `X-Forwarded-For`（IP 可伪造）。

## 修复优先级
1. **立即**：F-003（提权）、F-011（XML-RPC）、F-009（任意文件写）、F-002（DEBUG+目录列举）、F-018（密钥/口令硬编码并轮换）。
2. **本周**：F-007/F-015/F-001（XSS 三链）、F-006（CSRF + GET→POST）、F-004、F-014、F-013、F-012、F-017。
3. **随后**：F-008（启用 tokens.py 的过期校验）、F-010（改用 PBKDF2/bcrypt）、F-016、F-005、F-020、F-019，以及上限外待补录的 `EditGroupForm` 撤权失效。
