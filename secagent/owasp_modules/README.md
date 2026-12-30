# OWASP 安全模块

每个 YAML 文件定义一组安全检查项，基于 OWASP ASVS / Top 10 标准。

## 文件格式

```yaml
id: module_id              # 唯一标识
name: "模块中文名"          # 显示名称
owasp_refs: ["ASVS V2"]    # OWASP 参考标准
applicable_when:            # 适用条件（关键词匹配项目画像）
  - "项目有用户登录功能"

checks:
  - id: XX-001             # 检查项编号
    title: "检查项标题"
    owasp: "ASVS V2.4.1"   # 具体 ASVS 条目
    description: "描述要验证什么"
    severity_if_violated: HIGH  # 违反时的严重度
    verification_hints:         # 给 LLM 的验证提示
      - "搜索 xxx 函数"
      - "检查 yyy 配置"
```

## 添加新模块

1. 在本目录创建 `module_name.yaml`
2. 按上述格式填写
3. 无需修改任何代码——`owasp_loader.py` 自动发现 `.yaml` 文件

## 当前模块

| 文件 | 检查项数 | 覆盖范围 |
|------|:-------:|---------|
| authentication.yaml | 6 | 密码哈希、CSPRNG、令牌时效、暴力破解防护、凭据传输 |
| access_control.yaml | 7 | IDOR、功能授权、CSRF、文件上传/下载、API鉴权、数据隔离 |

## 计划中的模块

- input_validation.yaml (ASVS V5.1-5.3)
- output_encoding.yaml (ASVS V5.4-5.6)
- cryptography.yaml (ASVS V6)
- error_handling.yaml (ASVS V7)
- data_protection.yaml (ASVS V8-9)
- api_security.yaml (OWASP API Top 10)
