# 阶段二：OWASP 检查清单初始化

选中模块: authentication, access_control

## OWASP 安全检查清单 (13 项，待验证 13 项，主线已覆盖 0 项)


### 认证安全 (authentication)
- **AUTH-001** [ASVS V2.4.1] 密码存储使用强哈希算法 (违规严重度: HIGH)
  说明: 验证密码是否使用bcrypt/scrypt/argon2/PBKDF2等慢哈希算法，而非MD5/SHA1/plain。检查set_password/hash_password等函数的实现。
  验证提示: 搜索set_password、hash_password、password_hash等函数; 检查是否使用random/random.random生成盐值（不安全）
- **AUTH-002** [ASVS V2.5.3] 认证失败响应不泄露账户存在性 (违规严重度: MEDIUM)
  说明: 登录/注册/密码重置的失败响应不应区分'用户不存在'和'密码错误/已注册'。所有失败场景应返回相同的通用消息。
  验证提示: 对比登录成功和失败的响应内容; 检查注册流程对已存在邮箱的响应
- **AUTH-003** [ASVS V3.2.1] 会话令牌/激活密钥使用CSPRNG生成 (违规严重度: HIGH)
  说明: session token、activation key、reset token等安全敏感随机值必须使用密码学安全的随机数生成器（os.urandom/secrets/token_hex），不能使用r
  验证提示: 搜索random.random、randint、choice用于安全令牌的场景; 检查token/key生成的熵源
- **AUTH-004** [ASVS V2.3.1] 密码重置/激活令牌有时效性和一次性使用 (违规严重度: MEDIUM)
  说明: 密码重置链接和账户激活链接应有过期时间，且使用后应立即失效，不可重复使用。
  验证提示: 检查token是否有timestamp/expiry字段; 检查token使用后是否被删除或标记为已用
- **AUTH-005** [ASVS V2.1.7] 登录接口有暴力破解防护 (违规严重度: MEDIUM)
  说明: 登录/AJAX登录接口应有速率限制、账户锁定或CAPTCHA等防暴力破解措施。
  验证提示: 检查login/ajax_login视图是否有rate limit装饰器; 检查是否有failed login counter
- **AUTH-006** [ASVS V2.4.4] 凭据不以明文传输或存储 (违规严重度: HIGH)
  说明: 密码不在URL/GET参数中传输，不以明文存储在数据库/日志/响应中。API认证不使用明文密码作为参数。
  验证提示: 检查XML-RPC/API是否以明文传递密码参数; 检查日志/print语句是否输出密码

### 访问控制 (access_control)
- **AC-001** [ASVS V4.2.1] 对象级授权检查（防IDOR） (违规严重度: HIGH)
  说明: 修改/删除/查看对象的接口必须验证当前用户是该对象的所有者或具有管理权限。不能仅靠@login_required。
  验证提示: 对比同类函数：有的有ownership check，有的没有; 检查edit/update/delete视图是否比较obj.user和request.user
- **AC-002** [ASVS V4.1.1] 功能级授权检查 (违规严重度: HIGH)
  说明: 敏感操作（管理、删除、批量修改、重启服务）需要对应的细粒度权限检查，不能仅用通用登录或过于宽泛的权限。
  验证提示: 检查admin操作的permission_required粒度是否合理; 检查是否有未加任何auth装饰器的写操作视图
- **AC-003** [ASVS V4.3.1] CSRF防护 (违规严重度: HIGH)
  说明: 所有状态变更请求（POST/PUT/DELETE）必须有CSRF token验证。GET请求不应产生副作用。
  验证提示: 检查settings中是否启用CsrfViewMiddleware; 检查模板表单是否包含csrf_token标签
- **AC-004** [ASVS V4.4.1] 文件上传访问控制 (违规严重度: HIGH)
  说明: 文件上传接口需要认证+授权。上传目录不可被直接执行。上传文件名经过sanitize。文件大小/类型有限制。
  验证提示: 检查upload视图是否有auth装饰器; 检查文件名是否调用basename/sanitize
- **AC-005** [ASVS V4.4.2] 文件下载/资源访问控制 (违规严重度: MEDIUM)
  说明: 文件下载和资源访问接口需要验证用户对目标资源的访问权限，不能仅凭ID直接获取。
  验证提示: 检查download/attachment视图是否有auth+ownership检查; 检查静态/media文件目录是否开启了目录列表
- **AC-006** [ASVS V4.1.3] API接口认证与授权分离 (违规严重度: CRITICAL)
  说明: API接口（XML-RPC/REST/RPC）不仅验证身份（authentication），还要验证操作权限（authorization）。普通用户不应能执行管理级API操作。
  验证提示: 检查API方法是否只验证凭证不检查角色/权限; 检查delete_all/batch操作是否有额外的权限要求
- **AC-007** [ASVS V4.2.2] 目录/数据隔离 (违规严重度: HIGH)
  说明: 多租户/多目录系统中，用户只能访问自己所属目录/分组的数据。Catalog/group级别的访问控制需要在每个操作中检查。
  验证提示: 检查has_access/catalog权限是否在创建/编辑/删除时都验证; 检查是否有绕过目录权限的直接ID访问路径
