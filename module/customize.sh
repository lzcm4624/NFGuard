#!/system/bin/sh
# NFGuard 安装脚本

MODDIR="${MODPATH:-${0%/*}}"

if ! command -v ui_print >/dev/null 2>&1; then
    ui_print() { echo "$1"; }
fi

ui_print "******************************"
ui_print "        NFGuard 安装"
ui_print "******************************"

chmod 755 "$MODDIR/bin/nfguard" "$MODDIR/bin/aapt" 2>/dev/null
DATA_DIR="${NFGUARD_HOME:-/data/adb/nfguard}"
mkdir -p "$DATA_DIR/log"
if [ -f "$MODDIR/etc/cacert.pem" ]; then
    cp -f "$MODDIR/etc/cacert.pem" "$DATA_DIR/cacert.pem"
fi

"$MODDIR/bin/nfguard" --install
RC=$?
if [ "$RC" -ne 0 ]; then
    ui_print "初始化失败，退出码: $RC"
    exit "$RC"
fi

ui_print "安装完成，重启手机后自动接管流量。"
ui_print "KernelSU 用户可在模块 WebUI 中控制。"
exit 0
