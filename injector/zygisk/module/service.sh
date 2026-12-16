#!/system/bin/sh
MODDIR="${0%/*}"
MARKER="/data/adb/adh/zygisk_loaded"
DAEMON_READY="/data/adb/adh/device_daemon_ready"
DAEMON_PID="/data/adb/adh/device_daemon.pid"
DAEMON_LOG="/data/adb/adh/device_daemon.log"

SUPERVISOR="/data/adb/adh/device_daemon.supervisor"
umask 077
mkdir -p /data/adb/adh || exit 1

# PID alone is not an identity: bind both supervisor and daemon to proc starttime.
generation() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ -r "/proc/$1/stat" ] || return 1
  sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'
}
same_process() {
  [ -n "$2" ] && [ "$(generation "$1")" = "$2" ] && kill -0 "$1" 2>/dev/null
}
daemon_process() {
  same_process "$1" "$2" &&
    tr '\000' '\n' <"/proc/$1/cmdline" 2>/dev/null | grep -qx 'adh-device-daemon'
}

# flock is not supplied by every Android shell. mkdir is the atomic singleton
# gate; only remove a stale, fully published owner (never an initializing lock).
if ! mkdir "$SUPERVISOR" 2>/dev/null; then
  # Serialize stale-owner reclamation too: without this gate two reapers
  # could read the old identity, then the second could rename the NEW lock.
  mkdir "$SUPERVISOR.reap" 2>/dev/null || exit 0
  if ! read -r old_pid old_gen <"$SUPERVISOR/owner" 2>/dev/null; then rmdir "$SUPERVISOR.reap"; exit 0; fi
  if same_process "$old_pid" "$old_gen"; then rmdir "$SUPERVISOR.reap"; exit 0; fi
  # Competing stale-lock removers cannot remove a newly published owner.
  stale="$SUPERVISOR.stale.$$"
  if ! mv "$SUPERVISOR" "$stale" 2>/dev/null; then rmdir "$SUPERVISOR.reap"; exit 0; fi
  rm -f "$stale/owner"
  rmdir "$stale" 2>/dev/null
  mkdir "$SUPERVISOR" 2>/dev/null
  locked=$?
  rmdir "$SUPERVISOR.reap"
  [ "$locked" = 0 ] || exit 0
fi
self_gen=$(generation "$$")
[ -n "$self_gen" ] || { rmdir "$SUPERVISOR"; exit 1; }
printf '%s %s\n' "$$" "$self_gen" >"$SUPERVISOR/owner"
cleanup() {
  read -r lock_pid lock_gen <"$SUPERVISOR/owner" 2>/dev/null || return
  if [ "$lock_pid" = "$$" ] && [ "$lock_gen" = "$self_gen" ]; then
    rm -f "$SUPERVISOR/owner"
    rmdir "$SUPERVISOR" 2>/dev/null
  fi
}
trap cleanup EXIT
trap 'exit 0' HUP INT TERM

launch_daemon() {
  # Start the daemon in a private mount namespace when the ROM offers a working unshare.
  # Neither toybox (no --propagation) nor every busybox build supports it, and a missing
  # utility must not leave the daemon down: on this ROM the plain launch works fine, so the
  # fallback chain is busybox -m -> plain launch.
  BUSYBOX=/data/adb/ksu/bin/busybox
  if [ -x "$BUSYBOX" ] && "$BUSYBOX" unshare -m true >/dev/null 2>&1; then
    "$BUSYBOX" unshare -m "$MODDIR/device-daemon" >>"$DAEMON_LOG" 2>&1 &
  elif unshare -m true >/dev/null 2>&1; then
    unshare -m "$MODDIR/device-daemon" >>"$DAEMON_LOG" 2>&1 &
  else
    "$MODDIR/device-daemon" >>"$DAEMON_LOG" 2>&1 &
  fi
  daemon_pid=$!
  daemon_gen=$(generation "$daemon_pid")
  [ -n "$daemon_gen" ] || ! kill -0 "$daemon_pid" 2>/dev/null
}

update_status() {
  if daemon_process "$daemon_pid" "$daemon_gen" && [ -s "$DAEMON_READY" ] &&
      [ "$(cat "$DAEMON_PID" 2>/dev/null)" = "$daemon_pid" ]; then
    if [ -f "$MARKER" ]; then status='状态：运行中'; else status='状态：守护进程就绪，等待 Zygisk'; fi
  elif same_process "$daemon_pid" "$daemon_gen"; then
    status='状态：守护进程启动中，尚未就绪'
  else
    status='状态：守护进程未运行，请检查日志'
  fi
  sed -i "s/^description=.*/description=$status/" "$MODDIR/module.prop"
}

daemon_pid=$(cat "$DAEMON_PID" 2>/dev/null)
daemon_gen=$(generation "$daemon_pid")
if ! daemon_process "$daemon_pid" "$daemon_gen"; then daemon_pid=; daemon_gen=; fi

# Bounded boot supervision: at most six starts, exponential backoff capped at
# 30 seconds, and at most 300 two-second health checks. Never restart a process
# that is still alive but has not yet published readiness (unknown is not dead).
attempts=0
checks=0
backoff=1
while [ "$checks" -lt 300 ]; do
  if ! same_process "$daemon_pid" "$daemon_gen"; then
    [ -z "$daemon_pid" ] || wait "$daemon_pid" 2>/dev/null
    # Re-read the authoritative daemon PID before each launch, in case a
    # concurrently installed/manual instance already holds the domain lock.
    existing=$(cat "$DAEMON_PID" 2>/dev/null)
    existing_gen=$(generation "$existing")
    if daemon_process "$existing" "$existing_gen"; then
      daemon_pid=$existing; daemon_gen=$existing_gen
    else
      if [ "$attempts" -ge 6 ] || [ ! -r "$MODDIR/daemon.apk" ] || [ ! -x "$MODDIR/device-daemon" ]; then
        echo "ADH Device Daemon unavailable or restart budget exhausted" >>"$DAEMON_LOG"
        update_status
        break
      fi
      rm -f "$DAEMON_READY" "$DAEMON_PID"
      sleep "$backoff"
      if ! launch_daemon; then
        echo "ADH Device Daemon PID generation unavailable; refusing duplicate launch" >>"$DAEMON_LOG"
        break
      fi
      attempts=$((attempts + 1))
      backoff=$((backoff * 2))
      [ "$backoff" -le 30 ] || backoff=30
    fi
  fi
  update_status
  sleep 2
  checks=$((checks + 1))
done
