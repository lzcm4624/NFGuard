#!/system/bin/sh

MODDIR="${MODPATH:-${0%/*}}"
if [ -x "$MODDIR/bin/nfguard" ]; then
    "$MODDIR/bin/nfguard" --stop >/dev/null 2>&1
fi
exit 0
