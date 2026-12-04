#!/system/bin/sh

MODDIR=${0%/*}

# 安全开关：创建 /data/adb/nfguard/disable 后，开机不再自动启动
[ -f /data/adb/nfguard/disable ] && exit 0

# 等待 Android 框架启动完成，避免开机阶段改 iptables
until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 1
done

# 清理上次残留的进程与规则
"$MODDIR/bin/nfguard" --stop >/dev/null 2>&1

# 后台启动（程序内部会 setsid 脱离会话）
"$MODDIR/bin/nfguard" --start >/dev/null 2>&1
