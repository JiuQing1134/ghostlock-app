#!/system/bin/sh
# CVE-2026-98260 app entry, executed as shell (uid 2000) through Shizuku.
# KernelSU adaptation follows the MagicRoot YLP-W00 flow: extract ksud and the
# KMI kernelsu.ko from the installed manager, patch the module for this boot,
# load it with allow_shell=1 from the CAP_SYS_MODULE process, grant root, and
# install ksud.
set -u
D=$(cd "$(dirname "$0")" && pwd)
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$BOOT_ID" ] || BOOT_ID=unknown
PARKED="$D/PARKED"

# A parked launcher holds a stale timer zombie.  Reaping it panics the kernel,
# so a new run in the same boot must be refused.  After a real reboot the
# marker is stale and can be removed.
if [ -f "$PARKED" ]; then
    if [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
        echo "FAIL=parked_zombie (same boot has a held stale timer; reboot is required)"
        exit 1
    fi
    rm -f "$PARKED"
fi

SO="${1:-}"
if [ -f "$D/libmagicroot.so" ]; then
    SO="$D/libmagicroot.so"
fi
if [ -z "$SO" ] || [ ! -f "$SO" ]; then
    echo "FAIL=missing_native_lib"
    exit 1
fi
chmod 755 "$D/magicroot"
if [ ! -x "$D/magicroot" ]; then
    echo "FAIL=missing_launcher"
    exit 1
fi

export CVE_SO="$SO"
export CVE_ROOT_SCRIPT="$D/root_stage.sh"
echo "CVE-2026-98260 uid=$(id -u) selinux=$(getenforce) so=$SO"

# A module loaded by df.root/another path.  If its userspace is already
# installed, reuse it; if shell su is unavailable, try the GRANT_ROOT
# bootstrap once.  It must have been loaded with allow_shell=1 for uid 2000
# to pass the allowlist check.
if grep -q '^kernelsu ' /proc/modules; then
    echo "[ksu] module already live; probe existing userspace"
    if ! "$D/magicroot" --check; then
        echo "FAIL=precheck"
        exit 1
    fi
    OUT=$(su -c id 2>&1)
    rc=$?
    echo "$OUT"
    if [ "$rc" -eq 0 ] && echo "$OUT" | grep -q 'u:r:ksu:s0'; then
        echo DONE
        exit 0
    fi
    echo "[ksu] shell su unavailable; trying GRANT_ROOT bootstrap"
    if "$D/magicroot" ksugrant; then
        OUT=$(su -c id 2>&1)
        rc=$?
        echo "$OUT"
        if [ "$rc" -eq 0 ] && echo "$OUT" | grep -q 'u:r:ksu:s0'; then
            echo DONE
            exit 0
        fi
    fi
    echo "FAIL=su_unavailable (GRANT_ROOT bootstrap failed; module may lack"
    echo " allow_shell=1, or /data/adb/ksud is missing)"
    exit 1
fi

# Extract the KMI module and ksud from the installed KernelSU manager.  This
# only needs shell-level access to the manager's lib/arm64/libksud.so.
echo "[ksu] extracting ksud/kernelsu.ko from installed manager"
MGR=""
MANAGER_LIB=""
for p in me.weishu.kernelsu com.derq31.kernelsu com.king.kernelsu; do
    APK=$(pm path "$p" 2>&1 | sed -n 's/^package://p' | head -1)
    [ -n "$APK" ] || continue
    LIB=${APK%/*}/lib/arm64/libksud.so
    [ -r "$LIB" ] || LIB=${APK%/*}/lib/arm64-v8a/libksud.so
    [ -r "$LIB" ] || continue
    MGR=$p
    MANAGER_LIB=$LIB
    break
done
if [ -z "$MGR" ]; then
    echo "FAIL=no_su_manager"
    exit 1
fi
cp -f "$MANAGER_LIB" "$D/ksud" || { echo "FAIL=stage_ksud"; exit 1; }
chmod 755 "$D/ksud"
KREL=$(uname -r)
KMI_ANDROID=$(printf '%s' "$KREL" | sed -n 's/.*-android\([0-9][0-9]*\).*/\1/p')
KMI_MM=$(printf '%s' "$KREL" | cut -d. -f1-2)
if [ -z "$KMI_ANDROID" ]; then
    echo "FAIL=bad_kmi"
    exit 1
fi
KMI="android${KMI_ANDROID}-${KMI_MM}"
"$D/ksud" debug extract-binary "${KMI}_kernelsu.ko" "$D/kernelsu.ko" \
    >"$D/extract.log" 2>&1
if [ ! -s "$D/kernelsu.ko" ]; then
    echo "FAIL=extract_ko"
    tail -5 "$D/extract.log"
    exit 1
fi
echo "[ksu] manager=$MGR ko=$(ls -l "$D/kernelsu.ko" | awk '{print $5}')B kmi=$KMI"

case "$KREL" in
    6.12.38-*) SYMS="ko-syms-6.12.38.txt" ;;
    6.12.58-*) SYMS="ko-syms-6.12.58.txt" ;;
    *) echo "FAIL=unsupported_kernel"; exit 1 ;;
esac
if [ ! -r "$D/$SYMS" ]; then
    echo "FAIL=missing_ko_syms"
    exit 1
fi
echo "[ksu] syms=$SYMS"
export CVE_KSU_MODE=1
export CVE_KSU_KO="$D/kernelsu.ko"
export CVE_KSU_PATCHED="$D/ksu-patched.ko"
export CVE_KSU_SYMS="$D/$SYMS"
export CVE_KREL="$KREL"
export CVE_KSUD="$D/ksud"
export CVE_PARKED_FILE="$PARKED"

# Run the launcher in the background with stdout/stderr in a regular file.
# Do not use a pipeline: the shell would wait for the keeper even after the
# reader stops at KSU_CHAIN_OK, and a worker that parks on a held zombie would
# make the App job hang.  Poll the log instead; the launcher has its own
# session (lifecycle.h), so it survives run.sh exiting.
LOG="$D/run.log"
: > "$LOG"
"$D/magicroot" > "$LOG" 2>&1 &
launcher_pid=$!
ok=0
held=0
worker_pid=
seen=0
while :; do
    total=$(wc -l < "$LOG")
    [ -n "$total" ] || total=0
    if [ "$total" -gt "$seen" ]; then
        tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
        wp=$(sed -n 's/^\[life\] worker pid=\([0-9][0-9]*\) .*/\1/p' "$LOG" | tail -n 1)
        [ -n "$wp" ] && worker_pid=$wp
        seen=$total
    fi
    if grep -q '^KSU_CHAIN_HELD$' "$LOG"; then
        held=1
    fi
    if grep -q '^KSU_CHAIN_OK$' "$LOG"; then
        ok=1
        break
    fi
    if grep -q '^KSU_CHAIN_FAIL$' "$LOG"; then
        ok=2
        break
    fi
    if ! kill -0 "$launcher_pid" 2>/dev/null; then
        # One final read after the launcher disappeared, then classify.
        total=$(wc -l < "$LOG")
        [ -n "$total" ] || total=0
        if [ "$total" -gt "$seen" ]; then
            tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
            seen=$total
        fi
        break
    fi
    sleep 1
done

# The native worker already logs WORKER_PID/WORKER_STAT at the exact
# KSU_CHAIN_OK transition.  Only add a second dump when a held zombie is
# expected; with g_held==0 the worker exits immediately and a later read is
# legitimately "missing".
if [ -n "$worker_pid" ] && [ "$held" = 1 ]; then
    echo "WORKER_PID=$worker_pid"
    if [ -r "/proc/$worker_pid/stat" ]; then
        echo "WORKER_STAT=$(cat "/proc/$worker_pid/stat")"
    else
        echo "WORKER_STAT=missing"
    fi
fi

if [ "$held" = 1 ]; then
    printf '%s\n' "$BOOT_ID" > "$PARKED" || true
    echo "PARKED=1"
fi
# The keeper writes the same marker if the worker died before emitting a
# status line; surface it to the App even when the poll saw no HELD line.
if [ -f "$PARKED" ] && [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
    echo "PARKED=1"
fi
if [ "$ok" = 1 ]; then
    echo DONE
    exit 0
fi
if [ "$ok" = 2 ]; then
    echo "FAIL=ksu_chain"
    exit 1
fi
echo "FAIL=launcher_exited"
exit 1
