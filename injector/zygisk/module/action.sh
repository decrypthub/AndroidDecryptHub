#!/system/bin/sh
# Magisk module action: open the standalone AndroidDecryptHub app bundled with this module.
MODDIR="${0%/*}"
PACKAGE="com.adh.manager"
ACTIVITY="com.adh.manager/.MainActivity"

if ! /system/bin/pm path --user 0 "$PACKAGE" >/dev/null 2>&1; then
  if [ ! -f "$MODDIR/manager.apk" ]; then
    echo "AndroidDecryptHub is not installed and manager.apk is not bundled"
    exit 1
  fi
  echo "Installing bundled AndroidDecryptHub..."
  /system/bin/pm install --user 0 -r "$MODDIR/manager.apk" || exit 1
fi

echo "Opening AndroidDecryptHub..."
exec /system/bin/am start --user 0 -n "$ACTIVITY"
