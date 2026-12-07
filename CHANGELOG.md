# Changelog

## v1.2.1

- WebUI 应用白名单按「第三方应用 / 系统应用」分组显示，两组分别显示已选数量
- 筛选菜单「用户应用」改为「第三方应用」，搜索、筛选和保存名单逻辑不变
- 版本号 v1.2.1（versionCode 121）

## v1.2.0

- 新增看门狗：引擎异常退出后自动重启，失败按 5/10/20…300 秒退避
- 看门狗与引擎同进程组，`--stop` 会先停看门狗，避免停止瞬间引擎被重新拉起
- 新增 IPv6 DNS 拦截：IPv6 DNS 命中规则时伪造 NXDOMAIN；优先 freebind UDP，失败回退 raw IPv6
- WebUI 首页显示看门狗状态，日志页新增「看门狗」日志
- `--diagnose` 输出 `watchdog` / `watchdog_pid`
- 版本号 v1.2.0（versionCode 120）

## v1.1.0

- WebUI 全新「液态玻璃」主题：动态极光背景、磨砂玻璃卡片、渐变描边、悬浮玻璃导航
- 深色 / 浅色一键切换，主题色同步系统状态栏
- 动效：页面与卡片入场、按钮点击水波、指标数字滚动、环境光缓慢漂移、状态点呼吸
- 支持 `prefers-reduced-motion`，系统开启减少动态效果时自动收敛动画
- 窄屏适配：大数字改为万位紧凑显示，320px 下规则强度按钮和标题不再截断
- 纯前端改动，NFQUEUE / 规则 / 更新逻辑不变

## v1.0.2

- **修正 NFQUEUE config_cmd 结构长度（1 字节 → 4 字节），这是部分内核上绑定返回 EINVAL 的直接原因**
- 按 libnetfilter_queue 的顺序拆分：PF_BIND → 队列 BIND → PARAMS/MAXLEN → FLAGS
- 默认 NFQUEUE 队列改为 10/11/12，避开 0/1 被 YH Hosts 等模块占用
- 绑定失败时关闭并重建 netlink socket，避免“参数失败但队列已部分绑定”导致 EBUSY
- 只在按应用模式请求 UID 属性；全局模式不请求 UID，减少内核兼容问题
- 支持无 flags 的最小绑定回退
- 启动日志输出具体绑定错误（EBUSY / Permission denied / Protocol not supported）
- `--diagnose` 增加队列编号、具体错误、YH Hosts 模块/进程/iptables 链检测

## v1.0.1

- 内置 Mozilla CA bundle（etc/cacert.pem），解决部分 Android 系统 CA 目录不可用导致 HTTPS 规则更新失败
- DNS 解析增加 net.dns1-4、公共 DNS 与系统 ping（bionic 解析）兜底
- 内置 HTTPS 失败时自动调用系统 curl / Magisk/KernelSU busybox wget 下载
- 规则源支持 `主地址|镜像`，主地址失败自动切换；默认加入 jsDelivr 镜像
- 规则源自身域名不会被拦截，避免更新时被自己的规则挡住
- WebUI 同步改为后台任务 + 轮询，避免 WebView 超时误报
- 更新失败状态会显示具体原因

## v1.0.0

- 首个正式版本
- NFQUEUE 0/1/2 三队列：DNS、TCP、QUIC
- DNS 命中伪造 NXDOMAIN，失败自动放行
- TLS SNI / HTTP Host 拦截
- Hosts + AdGuard 规则解析，支持自定义黑白名单
- 云端规则 HTTPS 下载、gzip、ETag 增量、原子替换、热重载
- 默认 anti-AD + AdGuard DNS filter 双规则源，12 小时自动更新
- 按应用分流（NFQUEUE UID 属性）
- QUIC 阻止
- KernelSU / APatch WebUI：首页、应用、规则、日志、设置
- `--diagnose` 自检、安全开关、日志轮转
