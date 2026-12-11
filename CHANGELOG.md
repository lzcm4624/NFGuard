# Changelog

## v1.3.0

- 修复应用分类：被系统更新过的预装应用在 `/data/app` 里也有副本，之前会被当成第三方，导致「第三方变多、系统应用变少」。现在只要在系统目录里出现过，就仍然算系统应用
- 首页「最近拦截」改成可滚动的多条记录（最近 120 条），带条数与「查看全部记录」入口，每 10 秒自动刷新
- 版本号 v1.3.0（versionCode 130）

## v1.2.9

- 底部导航的液态玻璃加强：倒角更厚、边缘带色散、首次出现有「凝出」动画，更接近 iOS 26 的玻璃质感
- 内容卡片改成磨砂玻璃：26px 大模糊 + 1.7 饱和，深色下玻璃有自己的颜色，不再是平涂
- 导航尺寸与圆角按 iOS 26 调整（27px 圆角、8px 内边距），长按滑动切换保持不变
- 版本号 v1.2.9（versionCode 129）

## v1.2.8

- 底部导航换成真折射液态玻璃：引入 MIT 开源的 [hyalite](https://github.com/VII-Cae/hyalite--liquid-glass)（单文件、无 WebGL），边缘会把背后的内容折弯，不支持的环境自动退回普通模糊
- 长按导航左右滑动即可切换页面：玻璃指示器跟着手指走，经过哪个 tab 就亮哪个，松手吸附并切换，带轻微震动反馈
- 普通点击仍然可用；指示器位置随窗口尺寸自动重算
- 版本号 v1.2.8（versionCode 128）

## v1.2.7

- 应用列表改为直接扫描 APK（`/data/app` 与系统应用目录）并用 aapt 读清单，不再依赖 pm。第三方/系统判定按「装在 data 分区」和「有桌面入口」，overlay 与资源包不会再混进第三方
- 首次打开应用页会扫描一次（几秒），结果缓存 12 小时；扫描失败时自动退回旧的 pm / packages.list 方式
- 全新「液态玻璃」主题：导航栏用内联 SVG 折射滤镜（带普通模糊回落）、卡片双色边框 + 顶部高光弧、按钮受光高光
- 动效更顺：按钮弹簧按压、页面切换与列表进场曲线优化，遵循系统「减少动态效果」设置
- 版本号 v1.2.7（versionCode 127）

## v1.2.6

- 新增作者入口：首页底部和「设置 → 作者」卡片，点一下直接用酷安打开作者主页
- 版本号 v1.2.6（versionCode 126）

## v1.2.5

- 修「第三方应用」列表混进系统应用：原来用 uid < 10000 判断系统应用，现在预装应用的 uid 也在 10000 以上，整片被算成第三方。改用 `pm list packages -3` 判断第三方，系统应用只保留有桌面入口的包
- 过滤 overlay / 资源包（`*.overlay.*`），不再出现在应用列表里
- 应用名识别更稳：管理器接口改成 30 个一批，整批失败会逐条重试（之前一个包名它不认识就整批丢弃，表现为大部分应用只剩包名）
- aapt 兜底会给出诊断：识别了多少、失败多少、错误原因；应用页底部显示「应用名：已识别 X / Y」和「重新识别」
- 版本号 v1.2.5（versionCode 125）

## v1.2.4

- 应用名识别重写：管理器 API 读不到名字时（系统应用最常见），改用模块自带的 `bin/aapt` 直接读 APK 清单里的 label，优先中文名；结果缓存到 `cache/labels.json`，之后秒开
- 修复旧逻辑把「包名当应用名」写进本地缓存，导致之后再也不重新识别的问题
- 应用页首次加载会在后台补全名字，不阻塞列表
- 模块包新增 `bin/aapt`（约 2.3 MB），安装时自动赋执行权限
- 版本号 v1.2.4（versionCode 124）

## v1.2.3

- 新增版本自检：`nfguard --check-update` 查询 GitHub 最新 Release 并与本地版本比较，6 小时内复用缓存；GitHub 不可达时退回 jsDelivr 镜像
- 首页发现新版本时显示提示卡，可一键打开发布页；设置页「关于」显示当前版本并提供「检查更新」
- `module.prop` 加入 `updateJson`：KernelSU / APatch / Magisk 的模块页会直接提示可更新，并可用管理器内更新
- 仓库新增 `update.json`（version / versionCode / zipUrl / changelog），每次发版同步更新
- 版本号 v1.2.3（versionCode 123）

## v1.2.2

- 引擎退出有据可查：看门狗记录引擎退出信号/退出码，写入 `run/last_exit.json`，首页显示「上次异常退出：SIGKILL（时间）· 运行时长」和可能原因
- 引擎崩溃不再无声：捕获 SIGSEGV / SIGBUS / SIGABRT / SIGILL / SIGFPE 与未捕获异常，写入 `log/crash.log`（信号、故障地址、时间）
- 启动失败给出真实退出码（5=iptables、6=NFQUEUE、7=内核不支持按应用），不再只有笼统的「启动失败」
- 看门狗：启动失败也会拉起并持续重试，退避上限 300 → 60 秒；引擎和看门狗设置 oom_score_adj，减少被系统内存回收
- 防火墙钩子自愈：每 30 秒检查 iptables 的 NFGUARD 链是否还在，被系统或其它模块清掉时自动重新下发
- WebUI 性能：去掉卡片大面积背景模糊，应用行启用 content-visibility，勾选只更新单行不重绘整表，搜索防抖，应用列表分批渲染（每组 80 个 + 「再显示」）
- 应用列表：第三方 / 系统分组可折叠，系统应用默认收起；应用名全量读取并本地缓存，修正第 240 个之后只显示包名的问题
- 应用页显示「已选 / 总数」，分组标题吸顶
- 顶栏主题按钮与状态胶囊统一 40px 高，太阳图标居中
- 日志页新增「崩溃」日志和「导出诊断到手机存储」（/sdcard/Download/DSH-Go/nfguard-diag-*.txt）
- 版本号 v1.2.2（versionCode 122）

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
