# NFGuard

基于 Linux 内核 `NFQUEUE` 的 Android 系统级去广告模块，支持 Magisk / KernelSU / APatch。

它不修改 hosts 文件，也不搭建 VPN，而是在 `iptables` 的 `OUTPUT` 链把 DNS、HTTP、HTTPS、DoT、QUIC 流量送入用户态队列，解析域名 / TLS SNI / HTTP Host 后按规则放行或丢弃。

<p align="center">
  <img src="screenshots/dark.png" width="360" alt="NFGuard 暗色液态玻璃主题">
  <img src="screenshots/light.png" width="360" alt="NFGuard 亮色液态玻璃主题">
</p>

**下载安装**：[最新 Release](https://github.com/lzcm4624/NFGuard/releases/latest) · [更新日志](CHANGELOG.md) · [真机验证](TESTING.md)

---

## 功能

- **DNS 拦截**：命中规则时伪造 NXDOMAIN 响应，快速失败；伪造失败自动放行，不会把 DNS 搞挂
- **HTTPS SNI / HTTP Host 拦截**：不装 CA、不解密流量，只读取 TLS ClientHello 里的 SNI
- **Hosts + AdGuard 规则**：`0.0.0.0 domain`、`||domain^`、`@@||domain^`、`@@domain`
- **云端规则实时更新**：HTTPS 下载、gzip 解压、ETag/Last-Modified 增量、原子替换、热重载，不重启引擎
- **IPv6 DNS 拦截**：IPv6 DNS 命中规则同样伪造 NXDOMAIN，优先 freebind，失败回退 raw IPv6
- **版本自检**：WebUI 首页与「关于」可检查更新；模块内 `updateJson` 让 KernelSU / APatch / Magisk 的模块页直接提示新版本
- **看门狗**：引擎异常退出后自动重启，指数退避（上限 60 秒）；记录上次退出信号并在首页说明原因；`--stop` 会先停看门狗
- **按应用分流**：用 NFQUEUE 的 UID 属性识别来源应用，不需要为每个应用写 iptables 规则；应用白名单按「第三方应用 / 系统应用」分组显示，系统组可折叠；应用名多级回退（管理器 API → 模块自带 aapt 读 APK），系统应用也能显示中文名
- **QUIC 阻止**：默认丢弃 UDP 443，让应用回落到 TCP/TLS，从而能被 SNI 规则覆盖
- **自定义黑 / 白名单**：白名单优先级最高
- **完整 WebUI**：首页、应用、规则、日志、设置五个页面
- **液态玻璃主题**：动态极光背景、磨砂玻璃卡片、渐变描边、点击水波、数字滚动，支持深浅色一键切换
- **安全回退**：`--queue-bypass` + DNS 伪造失败放行；引擎异常不会导致整机断网

---

## 默认规则源

首次安装后，引擎会在启动 15 秒后检查并同步（如果已到更新周期）：

| 规则源 | 说明 |
|---|---|
| `https://anti-ad.net/adguard.txt` \| `https://cdn.jsdelivr.net/gh/privacy-protection-tools/anti-AD@master/anti-ad-adguard.txt` | anti-AD，国内规则，约 10 万行，每日更新 |
| `https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt` \| `https://cdn.jsdelivr.net/gh/AdguardTeam/HostlistsRegistry@main/assets/filter_1.txt` | AdGuard DNS filter，全球规则，约 20 万行 |

合计约 22 万个有效域名（去重后），默认 **Hosts + AdGuard** 模式生效。

可以在 WebUI「设置 → 规则源」里增删，每行一个 HTTPS 地址，支持 `.txt` / `.gz` / hosts / AdGuard 语法；同一行可用 `|` 分隔主备地址，主地址失败会自动切换镜像。保存后点「同步规则」。

### 更新失败时

程序内置了多层兜底：

1. 优先用内置 OpenSSL + 随模块附带的 `etc/cacert.pem` 校验证书；
2. CA 不可用时再用 Android 系统 CA 目录；
3. DNS 依次尝试配置的服务器、`net.dns1-4`、223.5.5.5 / 119.29.29.29 / 180.76.76.76 / 1.1.1.1，最后用系统 `ping` 触发 bionic 解析；
4. 以上都失败时，调用系统 `curl` 或 Magisk/KernelSU/APatch 的 `busybox wget` 兜底下载；
5. 规则源支持主备地址，主地址失败自动切镜像；
6. WebUI 用后台任务同步，不会因为 WebView 等待过久而误报失败。

仍然失败就执行：

```sh
su -c '/data/adb/modules/nfguard/bin/nfguard --update'
su -c 'tail -n 80 /data/adb/nfguard/log/update.log'
```

### 更新机制

- 默认每 **12 小时** 自动检查一次；失败 30 分钟后重试
- 支持 `ETag` / `Last-Modified`，未变化时不会重复下载
- 下载后在内存中 gzip 解压、解析，写入 `rules/cloud_hosts.txt` 与 `rules/cloud_adguard.txt`
- 写文件使用临时文件 + rename，原子替换
- 引擎在后台直接替换规则快照，**不重启、不断网**
- WebUI 的「同步日志」页面可查看每次同步的详细输出

---

## 安装

1. 从 [Releases](https://github.com/lzcm4624/NFGuard/releases/latest) 下载 `NFGuard-v1.2.9.zip`（或按下方「构建」自行编译），安装到 KernelSU / Magisk / APatch；
2. 重启手机；
3. KernelSU / APatch 用户打开模块 WebUI；Magisk 用户可用终端。

首次安装建议先创建安全开关，确认无误后再删除：

```sh
su -c 'mkdir -p /data/adb/nfguard && touch /data/adb/nfguard/disable'
```

有 `disable` 文件时开机不会自动启动。验证完成后：

```sh
su -c 'rm -f /data/adb/nfguard/disable'
```

---

## 命令行

```sh
BIN=/data/adb/modules/nfguard/bin/nfguard

$BIN --status          # 状态 JSON
$BIN --start           # 启动
$BIN --stop            # 停止并清理 iptables
$BIN --restart
$BIN --reload          # 热重载本地规则
$BIN --update          # 同步云端规则
$BIN --mode 1|2        # 1=Hosts 2=Hosts+AdGuard
$BIN --scope global|apps
$BIN --quic on|off
$BIN --dev on|off
$BIN --apps-list installed|user|global|apps
$BIN --apps-apply global|apps <revision> <base64>
$BIN --rules-get black|white
$BIN --rules-set black|white <base64>
$BIN --config-get
$BIN --config-set <base64-json>
$BIN --check           # 只加载规则并输出数量
$BIN --match <domain>  # 测试某个域名会 block / allow / none
$BIN --diagnose        # 检查 iptables / NFQUEUE / UID 支持
$BIN --fetch <url>     # 测试 HTTPS 下载
$BIN --version
```

`--diagnose` 重点看：

```json
{
  "iptables_ok": true,
  "ip6tables_ok": true,
  "nfqueue0": true,
  "nfqueue1": true,
  "nfqueue_uid": true
}
```

`nfqueue_uid` 为 `false` 时，按应用模式不可用，请用全局模式。

---

## 规则格式

黑名单 `rules/custom_black.txt`：

```
# 注释
example.com
0.0.0.0 ads.example.com
@@safe.example.com        # 例外，优先于黑名单
```

白名单 `rules/custom_white.txt`：

```
safe.example.com
*.trusted.example.com
```

云端规则文件由同步自动生成，不要手动编辑。

---

## 目录

```
/data/adb/nfguard/
├── config.json
├── rules/
│   ├── hosts.txt
│   ├── adguard.txt
│   ├── custom_black.txt
│   ├── custom_white.txt
│   ├── cloud_hosts.txt      # 自动生成
│   └── cloud_adguard.txt    # 自动生成
├── cache/
│   ├── update.json          # 各规则源的 ETag / 时间
│   └── counts.json
├── log/
│   ├── nfguard.log
│   ├── blocked.log
│   ├── update.log
│   └── watchdog.log
└── run/
    ├── state.json
    ├── nfguard.pid
    ├── watchdog.pid
    ├── nfguard.lock
    └── xtables.lock
```

---

## 实现说明

- `iptables`/`ip6tables` 只加固定几条规则，不按应用展开
- 所有规则都带 `--queue-bypass`，引擎没起来或队列满时自动放行
- DNS 命中后伪造 NXDOMAIN；`sendto` 失败则放行，避免断网
- 443/8443 只处理连接前 6 个包，并用 `-m string` 匹配 TLS 记录头
- QUIC 走 `mangle` 表，前 3 个包进入队列
- 按应用模式依赖内核在 NFQUEUE 消息里返回 UID；不支持时启动会明确报错
- Android 的 `/system` 只读，iptables 锁文件通过 `XTABLES_LOCKFILE` 指到 `/data/adb/nfguard/run/xtables.lock`

---

## 构建

```sh
cmake -S . -B build
cmake --build build -j4
./scripts/package.sh
```

产物：`out/NFGuard-<版本>.zip`

依赖：aarch64 Linux g++、CMake、zlib、OpenSSL（静态链接）。

---

## 依赖与兼容

- arm64 设备
- Root：Magisk 20.4+ / KernelSU / APatch
- 内核：`NFQUEUE`、`xt_string`、`xt_connbytes`；按应用模式还需要 NFQUEUE UID 属性
- iptables 1.8+（legacy 或 nft）
- Android 10 及以上

## NFQUEUE 启动失败排查

先看具体错误：

```sh
su -c '/data/adb/modules/nfguard/bin/nfguard --diagnose'
su -c 'tail -n 40 /data/adb/nfguard/log/nfguard.log'
```

- `Invalid argument / EINVAL`：v1.0.2 已修正 config_cmd 结构长度（旧版可能是 1 字节导致内核拒绝），请升级后再试。
- `队列被占用（EBUSY）`：还有别的 NFQUEUE 模块（最常见是 YH Hosts）或旧进程占着队列。先停用/卸载它并重启。v1.0.2 默认用 10/11/12，尽量避开 0/1 冲突。
- `Permission denied`：Root 域被 SELinux 拦了 `netlink_netfilter_socket`，或没有 `CAP_NET_ADMIN`。
- `Protocol not supported` / `No such file or directory`：内核没有 `nfnetlink_queue` / `xt_NFQUEUE`，这个方案在你当前内核上不可用，需要支持 NFQUEUE 的内核或换方案。

## 已知限制

- TLS 1.3 + ECH / 加密 SNI 无法识别域名
- DoH（443 上的 DNS）只能按 SNI 处理，可能绕过域名规则
- 系统代查 DNS 的 UID 是 netd，按应用模式无法可靠区分来源应用
- ClientHello 跨多个 TCP 分段时可能漏掉 SNI
- 规则源为第三方列表，可能误杀；用白名单兜底

## 安全说明

- 不修改 `/system`，不安装 CA 证书，不解密 HTTPS
- 所有数据在 `/data/adb/nfguard`，卸载模块后可手动删除
- 模块内含 `cacert.pem`（Mozilla CA bundle）用于规则下载校验证书
- 规则源内容来自第三方，请自行评估
- 本项目仅供个人学习与自用

## 作者

- 酷安：[小陆要吃饭ya](https://www.coolapk.com/u/31292621)
- GitHub：[@lzcm4624](https://github.com/lzcm4624)

WebUI 的「设置 → 作者」和首页底部都可以一键打开作者主页。

## 第三方组件

- [hyalite](https://github.com/VII-Cae/hyalite--liquid-glass)（MIT）—— WebUI 底部导航的液态玻璃折射效果，许可文本见 `webroot/hyalite-LICENSE.txt`
