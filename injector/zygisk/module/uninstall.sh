#!/system/bin/sh
# Magisk / KernelSU / SukiSU module uninstall cleanup script.
# Runs when the user uninstalls the ADH module (typically during boot cleanup).
STATE_DIR="/data/adb/adh"
PACKAGE="com.adh.manager"
GETPROP="/system/bin/getprop"
[ -x "$GETPROP" ] || GETPROP="getprop"

# 1a. Stop any still-running service.sh supervisor first so it cannot respawn the daemon.
if [ -r "$STATE_DIR/device_daemon.supervisor/owner" ]; then
  read -r sup_pid _ <"$STATE_DIR/device_daemon.supervisor/owner" 2>/dev/null || sup_pid=""
  sup_pid="$(printf '%s' "$sup_pid" | tr -cd '0-9')"
  if [ -n "$sup_pid" ] && [ -r "/proc/$sup_pid/cmdline" ] &&
      tr '\000' '\n' <"/proc/$sup_pid/cmdline" 2>/dev/null | grep -q 'service\.sh'; then
    kill "$sup_pid" 2>/dev/null || true
  fi
fi

# 1b. Stop any lingering adh-device-daemon verified by PID + cmdline.
if [ -r "$STATE_DIR/device_daemon.pid" ]; then
  pid="$(cat "$STATE_DIR/device_daemon.pid" 2>/dev/null | tr -cd '0-9')"
  if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] &&
      tr '\000' '\n' <"/proc/$pid/cmdline" 2>/dev/null | grep -qx 'adh-device-daemon'; then
    kill "$pid" 2>/dev/null || true
  fi
fi

# 2. Remove ADH persistent state, logs, CA staging files, and runtime markers.
rm -rf "$STATE_DIR"
for stage in /data/local/tmp/adh-ca-apex /data/local/tmp/adh-ca-system; do
  if [ -d "$stage" ]; then
    umount "$stage" 2>/dev/null || true
    rmdir "$stage" 2>/dev/null || true
  fi
done

# 3. Uninstall bundled ADH Manager APK once PackageManager is ready.
# Guard against a user reinstalling the module before boot completes.
uninstall_manager() {
  if /system/bin/pm path "$PACKAGE" >/dev/null 2>&1 ||
      /system/bin/pm path --user 0 "$PACKAGE" >/dev/null 2>&1; then
    /system/bin/pm uninstall "$PACKAGE" >/dev/null 2>&1 ||
      /system/bin/pm uninstall --user 0 "$PACKAGE" >/dev/null 2>&1 || true
  fi
}

if [ "$("$GETPROP" sys.boot_completed 2>/dev/null)" = "1" ] && [ -x /system/bin/pm ]; then
  [ ! -d /data/adb/modules_update/adh ] && uninstall_manager
else
  # Detach completely so post-fs-data never blocks waiting for boot completion.
  run_deferred_uninstall() {
    trap '' HUP
    i=0
    while [ "$i" -lt 90 ]; do
      if [ "$("$GETPROP" sys.boot_completed 2>/dev/null)" = "1" ] && [ -x /system/bin/pm ]; then
        sleep 2
        if [ ! -d /data/adb/modules/adh ] && [ ! -d /data/adb/modules_update/adh ]; then
          uninstall_manager
        fi
        exit 0
      fi
      sleep 2
      i=$((i + 1))
    done
  }
  (
    ( run_deferred_uninstall ) </dev/null >/dev/null 2>&1 &
  ) </dev/null >/dev/null 2>&1
fi
