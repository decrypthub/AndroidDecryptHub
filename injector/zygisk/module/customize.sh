#!/system/bin/sh
# Magisk / KernelSU / SukiSU module install script.
SKIPUNZIP=1
ui_print "- Installing ADH Zygisk module"

# Verify arm64-v8a device (bundled Zygisk/agent/collector binaries are arm64-v8a only).
DEVICE_ABI="${ARCH:-}"
if [ -z "$DEVICE_ABI" ]; then
  if [ -x /system/bin/getprop ]; then
    DEVICE_ABI="$(/system/bin/getprop ro.product.cpu.abi 2>/dev/null)"
  else
    DEVICE_ABI="$(getprop ro.product.cpu.abi 2>/dev/null)"
  fi
fi
case "$DEVICE_ABI" in
  arm64|arm64-v8a|aarch64) ;;
  *) abort "! Unsupported device ABI ($DEVICE_ABI): ADH requires arm64-v8a" ;;
esac

install_manager_apk() {
  apk="$1"
  out="$(/system/bin/pm install --user 0 -r "$apk" 2>&1)" && return 0
  apk_size="$(wc -c < "$apk" 2>/dev/null | tr -cd '0-9')"
  if [ -n "$apk_size" ] && [ "$apk_size" -gt 0 ]; then
    out2="$(/system/bin/pm install --user 0 -r -S "$apk_size" < "$apk" 2>&1)" && return 0
    [ -n "$out2" ] && out="$out2"
  fi
  [ -n "$out" ] && ui_print "! pm install error: $out"
  return 1
}

unzip -o "$ZIPFILE" 'module.prop' -d "$MODPATH" >&2 || abort "! Cannot extract module.prop"
unzip -o "$ZIPFILE" 'zygisk/*' -d "$MODPATH" >&2 || abort "! Cannot extract Zygisk libraries"
unzip -o "$ZIPFILE" 'libadh_agent.so' -d "$MODPATH" >&2 || abort "! Cannot extract libadh_agent.so"
# Optional QBDI tracer payload. Absent from adh-zygisk.zip when tools/fetch_qbdi.sh has not run.
if unzip -l "$ZIPFILE" 'libQBDI.so' >/dev/null 2>&1; then
  unzip -o "$ZIPFILE" 'libQBDI.so' -d "$MODPATH" >&2 || abort "! Cannot extract bundled libQBDI.so"
  [ -s "$MODPATH/libQBDI.so" ] || abort "! Bundled libQBDI.so is missing or empty"
  set_perm "$MODPATH/libQBDI.so" 0 0 0644
fi
unzip -o "$ZIPFILE" 'daemon.apk' -d "$MODPATH" >&2 || abort "! Cannot extract daemon.apk"
unzip -o "$ZIPFILE" 'bin/adh-root-watch' -d "$MODPATH" >&2 || abort "! Missing fixed ADH root collector"
unzip -o "$ZIPFILE" 'LICENSE' 'NOTICE' 'third_party_licenses/*' -d "$MODPATH" >&2 || abort "! Cannot extract required license notices"
unzip -o "$ZIPFILE" 'device-daemon' -d "$MODPATH" >&2 || abort "! Cannot extract device-daemon"
unzip -o "$ZIPFILE" 'action.sh' -d "$MODPATH" >&2 || abort "! Cannot extract action.sh"
unzip -o "$ZIPFILE" 'post-fs-data.sh' -d "$MODPATH" >&2 || abort "! Cannot extract post-fs-data.sh"
unzip -o "$ZIPFILE" 'sepolicy.rule' -d "$MODPATH" >&2 || abort "! Cannot extract sepolicy.rule"
unzip -o "$ZIPFILE" 'service.sh' -d "$MODPATH" >&2 || abort "! Cannot extract service.sh"
unzip -o "$ZIPFILE" 'uninstall.sh' -d "$MODPATH" >&2 || abort "! Cannot extract uninstall.sh"
unzip -o "$ZIPFILE" 'init-scope.sh' -d "$MODPATH" >&2 || abort "! Missing ADH scope initializer"
unzip -o "$ZIPFILE" 'customize.sh' -d "$TMPDIR" >&2 || abort "! Cannot extract customize.sh"
for required in module.prop zygisk/arm64-v8a.so libadh_agent.so daemon.apk bin/adh-root-watch LICENSE NOTICE device-daemon action.sh post-fs-data.sh sepolicy.rule service.sh uninstall.sh init-scope.sh; do
  [ -s "$MODPATH/$required" ] || abort "! Essential payload missing or empty: $required"
done
[ -s "$TMPDIR/customize.sh" ] || abort "! Missing installer copy"
license_found=0
for license_file in "$MODPATH"/third_party_licenses/*; do
  if [ -s "$license_file" ]; then license_found=1; break; fi
done
[ "$license_found" = 1 ] || abort "! Missing third-party license notices"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/device-daemon" 0 0 0755
set_perm "$MODPATH/daemon.apk" 0 0 0644
set_perm "$MODPATH/bin/adh-root-watch" 0 0 0755

# The optional combined bundle carries the Manager APK at the ZIP root. A
# normal adh-zygisk.zip does not, so its installation behavior stays unchanged.
MANAGER_BUNDLED=0
if unzip -l "$ZIPFILE" 'manager.apk' >/dev/null 2>&1; then
  MANAGER_BUNDLED=1
  unzip -o "$ZIPFILE" 'manager.apk' 'manager.apk.sha256' -d "$MODPATH" >&2 || abort "! Cannot extract bundled Manager and checksum"
  [ -s "$MODPATH/manager.apk" ] && [ -s "$MODPATH/manager.apk.sha256" ] || abort "! Bundled Manager or checksum missing or empty"
  set_perm "$MODPATH/manager.apk" 0 0 0644
  set_perm "$MODPATH/manager.apk.sha256" 0 0 0644
  # Accept both "hash  manager.apk" and legacy GNU "hash *manager.apk" (busybox ok, toybox not).
  if ! (cd "$MODPATH" && sha256sum -c -s manager.apk.sha256); then
    if ! (cd "$MODPATH" && sed 's/ \*/  /' manager.apk.sha256 | sha256sum -c -s); then
      abort "! Bundled AndroidDecryptHub checksum verification failed"
    fi
  fi
  ui_print "- Verified AndroidDecryptHub APK"
  if [ "$BOOTMODE" = true ] && [ -x /system/bin/pm ]; then
    if install_manager_apk "$MODPATH/manager.apk"; then
      rm -f "$MODPATH/.manager_install_pending"
      ui_print "- AndroidDecryptHub installed"
    else
      : > "$MODPATH/.manager_install_pending"
      ui_print "! AndroidDecryptHub APK install failed (will retry on first boot)"
      ui_print "! If signature conflicts with an older build, uninstall old ADH Manager first or tap module Action"
    fi
  else
    : > "$MODPATH/.manager_install_pending"
    ui_print "! Manager auto-install deferred to first boot (non-BOOTMODE flash)"
    ui_print "! You can also tap the module Action button after boot"
  fi
fi

sh "$MODPATH/init-scope.sh" /data/adb/adh || abort "! Cannot initialize ADH scope"
if [ "$MANAGER_BUNDLED" = 1 ]; then
  ui_print "- Done. Open AndroidDecryptHub, pick apps, then reboot targets."
else
  ui_print "- Done. Install AndroidDecryptHub, pick apps, then reboot targets."
fi
