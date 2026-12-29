# PoC 验证证据目录

所有截图均为对 http://192.168.229.128:8001 的实际请求结果。

| 文件 | 漏洞 | PoC 方式 | 状态 |
|------|------|---------|------|
| 01_homepage.png | 基线：正常首页 | GET / | ✅ |
| 02_reflected_xss.png | 反射型 XSS | GET /account/register/\<b\>XSS_REFLECTED\</b\>/ | ✅ `<b>` 标签被渲染为 HTML |
| 03_open_redirect.png | 开放重定向 | GET /account/logout/?next=//evil.example.com | ✅ 跨域重定向生效 |
| 04_debug_404.png | DEBUG 404 页面 | GET /nonexistent_page_trigger_500/ | ✅ Django debug 404 |
| 05_debug_500.png | DEBUG 500 信息泄露 | GET /wiki/query_update/99999.../ajax/ | ✅ 堆栈+源码+配置泄露 |
| 06_unauth_update_posts.png | 未鉴权批量修改 | GET /lab/update_post_profile (匿名) | ✅ 返回"更新 posts 完成!" |
| 07_directory_listing.png | 目录索引泄露 | GET /ymedia/js/ | ✅ show_indexes=True |
| 08_xmlrpc_methods.png | XML-RPC 方法暴露 | GET /xmlrpc/ (匿名) | ✅ delete_all_topic 可见 |
