# NFGuard v1.2.2 真机验证说明

这是正式版的真机验证说明，重点确认：

1. 静态编译的二进制能否在你的 KernelSU / APatch 设备上执行；
2. 内核是否支持 `NFQUEUE`（`nfqueue0` / `nfqueue1` 能否绑定）；
3. iptables 规则能否正常挂载、启动和停止。

云端规则、按应用、规则编辑、日志和统计都已集成到 WebUI。

---

## 一、安装前（建议先做）

为了避免开机自动启动影响日常使用，先创建安全开关：

```sh
su -c 'mkdir -p /data/adb/nfguard && touch /data/adb/nfguard/disable'
```

有这个文件时，`service.sh` 开机不会自动启动；验证完成后删掉即可恢复自启。

建议同时备份 boot 分区（KernelSU 里可备份），以防万一。

---

## 二、安装

KernelSU → 模块 → 从本地安装 → 选择 `NFGuard-v1.2.2.zip` → 安装完成。

如果已经创建了 `disable`，重启不会自动启动；也可以先不重启，直接做下面的诊断。

---

## 三、诊断（最关键）

Termux 或任意 root 终端：

```sh
su -c '/data/adb/modules/nfguard/bin/nfguard --diagnose'
```

期望看到：

```json
{
  "iptables_ok": true,
  "ip6tables_ok": true,
  "nfqueue0": true,
  "nfqueue1": true
}
```

- `nfqueue0/1` 为 `false`：内核没有 `NFQUEUE`，或 SELinux 拦了 netlink；这个方案需要换实现。
- `iptables_ok` 为 `false`：看 `iptables_error`，常见是内核缺 `xt_NFQUEUE` / `xt_string`。
- 直接报 `Permission denied` / `exec format error`：静态二进制或 SELinux 问题，请记录完整输出。

也可以打开 KernelSU 的模块 WebUI，点「诊断」查看同样的 JSON。

---

## 四、手动启动与验证

```sh
su -c '/data/adb/modules/nfguard/bin/nfguard --start'
su -c '/data/adb/modules/nfguard/bin/nfguard --status'
```

`status` 里应为：

```json
{"running":true,"iptables_active":true,"runtime":"running","watchdog":true, ...}
```

看门狗验证：

```sh
su -c 'cat /data/adb/nfguard/run/watchdog.pid'
su -c 'cat /data/adb/nfguard/run/nfguard.pid'
su -c 'kill -9 $(cat /data/adb/nfguard/run/nfguard.pid)'
sleep 15
su -c '/data/adb/modules/nfguard/bin/nfguard --status'
su -c 'tail -n 20 /data/adb/nfguard/log/watchdog.log'
```

期望：`running` 重新变为 `true`，`watchdog.log` 出现“引擎未运行”和“引擎已重启”。之后 `--stop` 应同时停掉看门狗，`watchdog` 变为 `false`。

然后测试拦截（默认规则里有 `doubleclick.net`）：

```sh
nslookup doubleclick.net
curl -I --max-time 5 https://doubleclick.net
```

- `nslookup` 应返回 NXDOMAIN 或解析失败；
- `curl` 应超时/连接失败；
- 普通网站应正常打开。

停止：

```sh
su -c '/data/adb/modules/nfguard/bin/nfguard --stop'
```

停止后 `nslookup doubleclick.net` 应恢复正常。

### IPv6 DNS 验证

先确认当前网络是否使用 IPv6 DNS：

```sh
su -c 'getprop | grep -i "dns"'
```

如果 DNS 是 `2400:` / `2408:` / `2409:` 等 IPv6 地址，直接用该地址查询：

```sh
nslookup -type=AAAA doubleclick.net 2400:xxxx::1
```

期望同样返回 NXDOMAIN 或解析失败。IPv6 DNS 拦截依赖内核允许 raw IPv6 / freebind，若日志提示 IPv6 DNS 伪造不可用，多半是 SELinux 限制。

---

## 五、引擎自己停止运行？怎么定位

v1.2.2 起，任何一次引擎停止都会留下原因：

1. WebUI 首页在停止状态下多一行「上次异常退出：…」，例如
   `上次异常退出：SIGKILL（2026-12-08 07:41）· 运行 1 小时 30 分 · 被系统强杀：内存回收、后台限制或临时 Root 失效`；
2. 「日志 → 看门狗」会记录每次退出：`引擎异常退出：SIGKILL(9)`，或 `引擎退出：code=5`；
3. 「日志 → 崩溃」记录引擎自身崩溃（SIGSEGV 等）的信号和故障地址；
4. 「日志 → 导出诊断到手机存储」会写到 `/sdcard/Download/DSH-Go/nfguard-diag-*.txt`，
   包含版本、状态、上次退出、进程、iptables 和三个日志的末尾。

对照结论：

- `SIGKILL(9)`：被系统直接杀掉，常见于内存回收、后台限制，或临时 Root 掉线；引擎已调低 `oom_score_adj`，看门狗会尽快拉起。
- `SIGTERM(15)`：收到了停止信号，例如手动停止、模块升级、其它脚本调用 `--stop`。
- `SIGSEGV` / `SIGABRT` 等：引擎崩溃，看 `crash.log` 里的信号与地址。
- `code=5 / 6 / 7`：启动阶段就失败——5 是 iptables 规则装不上，6 是 NFQUEUE 绑定失败，7 是内核不返回 UID（按应用模式不支持）。

---

## 六、WebUI

KernelSU → 模块 → NFGuard → 打开 WebUI。

可以：启动 / 停止 / 重载规则 / 切换规则强度 / 切换全局或按应用 / 开关 QUIC / 查看日志 / 诊断。

当前版本 WebUI 已支持应用名单、规则编辑、日志、看门狗日志和诊断。

---

## 七、如果出问题

需要进一步排查时，记录下面三样：

1. `--diagnose` 的完整输出；
2. `--status` 的输出；
3. 日志最后 50 行：

```sh
su -c 'tail -n 50 /data/adb/nfguard/log/nfguard.log'
```

如果启动后网络异常，先执行：

```sh
su -c '/data/adb/modules/nfguard/bin/nfguard --stop'
```

仍然异常就重启手机（iptables 规则不会持久化）。

---

## 八、验证通过后

删除安全开关，恢复开机自启：

```sh
su -c 'rm -f /data/adb/nfguard/disable'
```

然后继续测试：云端规则同步、按应用名单、IPv6 DNS 拦截、看门狗重启和 WebUI 主题。
