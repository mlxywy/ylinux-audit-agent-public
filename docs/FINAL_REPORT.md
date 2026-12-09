# 最终分析报告

数据来源为 [gwind/ylinux_old](https://github.com/gwind/ylinux_old)，固定源码版本 `8a7316deec88287d020eca21c38dad921b623ffc`。分析范围为认证与对象授权的有限静态审计。结果为两项确认、一项待验证；未声明全项目安全，也未进行动态利用验证。

[脱敏 Agent 结果](../outputs/analysis-results.json)保留实际候选与最终状态；[源码核验结果](../outputs/source-review.json)保留判定依据及引用。两份文件均不含具体运行日期、时间、原始日志、调用轨迹或执行环境信息。


## VULN-001：wiki.editPostAJAX 缺少对象归属校验：任意登录用户可编辑他人帖子

- Agent 分类：`confirmed`；严重度：`high`。
- 核验结论：**保留：服务端缺少对象归属校验，登录用户可改写任意帖子正文**（`retained`）。
- 上游源码：[app/wiki/urls.py:54](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/urls.py#L54)、[app/wiki/views.py:447](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L447)、[app/wiki/views.py:451](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L451)、[app/wiki/views.py:456](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L456)、[app/wiki/views.py:460](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L460)、[app/wiki/views.py:462](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L462)、[app/wiki/views.py:465](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L465)、[app/wiki/views.py:277](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L277)、[app/wiki/views.py:217](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L217)、[templates/wiki/editPostAJAX.html:11](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/templates/wiki/editPostAJAX.html#L11)、[app/account/decorators.py:21](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/account/decorators.py#L21)、[app/account/decorators.py:77](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/account/decorators.py#L77)。

app/wiki/urls.py 第54行把路径参数 postID 直接交给 editPostAJAX；app/wiki/views.py 447-451 仅有 @login_required 并按 pk 取回任意 Post，456-460 将 request.POST 的 body 直接写入 post.body 后保存，未见 post.user == request.user 或等价权限判断。同文件 277-278 的 del_post 和 217-218 的 edit_topic 都有 owner 校验，templates/wiki/editPostAJAX.html 11-14 也仅对作者显示编辑入口，支持“服务端应有对象级授权”的判断；app/account/decorators.py 21-31 与 77-79 表明 login_required 只验证 is_authenticated，不提供对象级权限。原主张的核心访问控制缺陷未超出源码证据；impact 中改写 topic/catalog 的 last_post 由 app/wiki/views.py 462-465 直接证实。

核验边界：静态可确认的是：仓库源码中该路由/视图对已登录用户没有对象级归属校验，任意数字 postID 对应的帖子正文可被覆盖，并会更新 topic/catalog 的 last_post；未做运行时验证，未验证未启动旧应用、部署层反向代理或账户注册流程是否另有额外限制，也未实际发送请求。这些未验证边界不影响源码层面可证明的缺陷。

建议：在 editPostAJAX 取到 post 后立即校验归属，例如 `if post.user != request.user and not request.user.has_perm('ydata.edit_post'): return HttpResponseForbidden(...)`；编辑入口应同时要求 POST 提交并校验 CSRF token，避免被跨站改写。


## VULN-002：ylab.update_post_profile 无任何鉴权即可批量重写全部 Post 记录

- Agent 分类：`confirmed`；严重度：`high`。
- 核验结论：**保留：无鉴权公开路由可触发对全部 Post 的字段重写。**（`retained`）。
- 上游源码：[app/ylab/views.py:37](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ylab/views.py#L37)、[app/ylab/views.py:39](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ylab/views.py#L39)、[app/ylab/views.py:42](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ylab/views.py#L42)、[app/ylab/views.py:44](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ylab/views.py#L44)、[app/ylab/views.py:45](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ylab/views.py#L45)、[app/ylab/views.py:46](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ylab/views.py#L46)、[app/ylab/urls.py:8](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ylab/urls.py#L8)、[urls.py:31](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/urls.py#L31)、[settings.py:102](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/settings.py#L102)、[settings.py:103](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/settings.py#L103)、[app/account/middleware.py:20](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/account/middleware.py#L20)。

源码直接支持核心主张：app/ylab/views.py 第37行起为普通视图函数，未见 @login_required/@permission_required 或 request.method 检查；第39行 Post.objects.all() 遍历全表，第42/44行改写 touser，第45行改写 updated，第46行逐条 save。app/ylab/urls.py 第8行将该函数挂为 update_post_profile，根 urls.py 第31行以 /lab/ 前缀包含；settings.py 仅配置会话与认证中间件，account/middleware.py 的 AuthenticationMiddleware 仅挂载 request.user 后返回，无全局登录拦截。因此匿名 GET 请求可触发全表写入这一点获支持。原主张中“运维/迁移脚本”的意图、绝对“不可逆”以及下游列表/通知/统计必然错乱，源码未直接证明，不应作为已确认的扩展影响；但其核心无鉴权全表覆盖成立。

核验边界：已静态确认：/lab/update_post_profile 路由存在且可达、视图无登录/权限装饰器、无 HTTP 方法限制、会对 Post 全表写 touser 与 updated。未验证：实际部署是否对外暴露、运行时数据库内容与备份、写入是否可恢复、下游列表/通知/统计的具体行为，以及所谓临时迁移脚本的用途。

建议：立即下线该调试视图（从 ylab/urls.py 移除路由并删除视图），或将迁移逻辑改为管理命令 manage.py；若确需保留，最少加上 @login_required + @permission_required('...is_superuser') 且仅允许 POST 并校验 CSRF。


## VULN-003：受限目录（Catalog.groups）读取路径缺少 has_access 校验，私密内容可被任意未授权用户访问

- Agent 分类：`needs_validation`；严重度：`medium`。
- 核验结论：**保留已核验静态事实，完整主张仍待验证**（`needs_validation`）。
- 上游源码：[app/wiki/views.py:57](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L57)、[app/wiki/views.py:67](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L67)、[app/wiki/views.py:85](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L85)、[app/wiki/views.py:93](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L93)、[app/wiki/views.py:141](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L141)、[app/wiki/views.py:192](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L192)、[app/wiki/views.py:423](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/views.py#L423)、[app/ydata/models.py:51](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ydata/models.py#L51)、[app/ydata/models.py:91](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/ydata/models.py#L91)、[app/wiki/urls.py:20](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/urls.py#L20)、[app/wiki/urls.py:22](https://github.com/gwind/ylinux_old/blob/8a7316deec88287d020eca21c38dad921b623ffc/app/wiki/urls.py#L22)。

交付侧 AI 的肯定意见支持核心静态缺口，同时在自身复核中明确指出部分扩展路径及进一步影响尚未获得充分源码支持。候选列出的部署或业务前提也不是已确认事实。按完整原主张判定，维持 Agent 的 needs_validation；已核验的核心代码事实单独保留，不把额外 AI 的肯定意见视为补充证据。

核验边界：未解决条件：检查生产/测试数据中是否存在 Catalog.groups 非空的记录（例如通过 admin 创建或 fixtures/初始数据）；若不存在，则该缺口不产生实际泄露，应降为设计/加固项。；确认站点是否将 Catalog.groups 用于私密知识库隔离的业务场景（而非仅为预留字段），以判定该访问控制在产品层面是否生效。；preconditions: 代码可达性已证实（urls.py L0020/L0022 直接映射无装饰器视图）。但漏洞实际成立还需要『生产数据中至少存在一个 groups 非空的 Catalog』。admin 表单支持设置 groups（app/admin/forms.py L0151-0173），说明该功能可用；静态代码无法确定实际部署是否创建了此类目录，也未发现初始化数据或迁移脚本证据。属于决定漏洞是否存在的部署数据事实，标为 unknown。。交付侧 AI 自报的其他核验边界：已核验：wiki 的 catalog/topic 读取视图无 has_access/login_required；has_access 及 groups 字段说明构成读取访问策略；写入路径实施该策略；URL 路由可达。未验证/边界：bbs.catalog、bbs.topic 的实际视图源码未提供（仅 urls.py），其缺检查未核验；是否确有部署实例设置了非空 groups 的 Catalog 属运行/部署未知；模板未提供，未见渲染层再过滤（但视图已返回未过滤的 posts/topics）；‘泄露 id 进一步定位其他越权对象’无源码依据。结论为同一模型的另一次静态复核，非人工真值或运行时验证。

建议：在 wiki.topic / wiki.catalog / wiki.ajax_topic / bbs.catalog / bbs.topic 等读取入口统一调用 `topic.catalog.has_access(request.user)`，失败时返回 403/404；建议把访问判定下沉到模型层或统一的视图装饰器，避免依赖各视图自觉校验。


## 结论边界

确认表示静态源码支持相应结论；待验证条件不计入确认漏洞。局部代码事实不自动证明扩大的影响，额外模型的肯定意见也不补足缺失事实。需要外部资料或运行时事实的部分继续保留为待验证。
