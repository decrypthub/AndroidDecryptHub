#!/system/bin/sh
# Magisk/KernelSU module action: install or upgrade the bundled AndroidDecryptHub app, then open it.
MODDIR="${0%/*}"
PACKAGE="com.adh.manager"
ACTIVITY="com.adh.manager/.MainActivity"

read_module_code() {
  sed -n 's/^versionCode=//p' "$MODDIR/module.prop" 2>/dev/null | head -n 1 | tr -cd '0-9'
}

read_installed_code() {
  /system/bin/dumpsys package "$PACKAGE" 2>/dev/null \
    | sed -n 's/.*versionCode=\([0-9][0-9]*\).*/\1/p' \
    | head -n 1
}

NEED_INSTALL=0
if ! /system/bin/pm path --user 0 "$PACKAGE" >/dev/null 2>&1; then
  NEED_INSTALL=1
else
  MOD_CODE="$(read_module_code)"
  APP_CODE="$(read_installed_code)"
  if [ -n "$MOD_CODE" ] && [ -n "$APP_CODE" ] && [ "$APP_CODE" -lt "$MOD_CODE" ]; then
    NEED_INSTALL=1
  fi
fi

if [ "$NEED_INSTALL" = 1 ]; then
  if [ ! -f "$MODDIR/manager.apk" ]; then
    echo "AndroidDecryptHub needs install/upgrade but manager.apk is not bundled"
    exit 1
  fi
  if [ -f "$MODDIR/manager.apk.sha256" ]; then
    if ! (cd "$MODDIR" && sha256sum -c -s manager.apk.sha256) \
       && ! (cd "$MODDIR" && sed 's/ \*/  /' manager.apk.sha256 | sha256sum -c -s); then
      echo "Bundled AndroidDecryptHub checksum verification failed"
      exit 1
    fi
  fi
  echo "Installing bundled AndroidDecryptHub..."
  if ! /system/bin/pm install --user 0 -r "$MODDIR/manager.apk"; then
    apk_size="$(wc -c < "$MODDIR/manager.apk" 2>/dev/null | tr -cd '0-9')"
    if [ -n "$apk_size" ] && [ "$apk_size" -gt 0 ]; then
      /system/bin/pm install --user 0 -r -S "$apk_size" < "$MODDIR/manager.apk" || exit 1
    else
      exit 1
    fi
  fi
fi

echo "Opening AndroidDecryptHub..."
exec /system/bin/am start --user 0 -n "$ACTIVITY"
