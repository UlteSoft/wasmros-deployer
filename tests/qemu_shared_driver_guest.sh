#!/bin/sh
# Disposable initramfs only, no host devices, storage or network.
set -eu
export PATH=/bin
failed() {
    trap - EXIT
    for log in /run/*.log; do
        if test -f "$log"; then echo "$log"; tail -n 45 "$log"; fi
    done
    echo "SHARED_SENSOR_FAILED $*"
    poweroff -f
    exit 1
}
trap 'failed command' EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /sys/fs/cgroup
mount -t devpts devpts /dev/pts
mount -t cgroup2 none /sys/fs/cgroup
g=/sys/fs/cgroup
mkdir "$g/manager" "$g/workloads"
echo $$ > "$g/manager/cgroup.procs"
echo '+cpu +memory +pids' > "$g/cgroup.subtree_control"
echo '+cpu +memory +pids' > "$g/workloads/cgroup.subtree_control"
echo 2147483648 > "$g/workloads/memory.max"
echo 0 > "$g/workloads/memory.swap.max"
echo 256 > "$g/workloads/pids.max"
mkdir -m 700 /run/scratch
for role in admission 24101 24102 24201 24202; do
    mkdir -m 700 "/run/$role"
    cosign wasm secure policy-init --output "/trust/$role.policy" --state-dir "/run/$role" \
        --trust-root /trust/root.pem --certificate /trust/certificate.pem \
        --module-id main --algorithms ES384 --capabilities 32
    chmod 644 "/trust/$role.policy"
    if test "$role" != admission; then chown -R "$role:$role" "/run/$role"; fi
done

run() {
    /bin/review-terminal /bin/wros-deployer run "/bundle/$1.xml" --policy-root /trust \
        --runtime /bin/uwvm2-ros --cosign /bin/cosign --scratch-directory /run/scratch \
        --elf-verifier /bin/uwvm2-ros --driver-root /sandboxes \
        --cgroup-parent "$g/workloads" --accept-recommendations-through-risk --risk-accept-threshold 10
}

expect() {
    n=0
    until grep -Fq "$2" "$1"; do
        n=$((n+1))
        test "$n" -lt 1000 || failed "missing $2"
        sleep .03
    done
}

deny() {
    if run "$1" > "/run/$1.log" 2>&1; then failed "unexpected grant $1"; fi
    expect "/run/$1.log" "$2"
    test ! -e "$g/workloads/wros-$1" || failed "stale rival cgroup $1"
    test "$(cat "$cell/driver-sensor/cgroup.procs")" = "$sensor"
    test "$(cat "$cell/vm-two/cgroup.procs")" = "$two"
    echo "REJECTED $1, provider $sensor and client $two retained"
}

cell="$g/workloads/wros-owner"
trial() {
    mode=$1
    current="/run/$mode.log"
    run owner > "$current" 2>&1 &
    manager=$!
    expect "$current" 'BOTH_READ_FIRST_SAMPLE'
    one=$(cat "$cell/vm-one/cgroup.procs")
    two=$(cat "$cell/vm-two/cgroup.procs")
    sensor=$(cat "$cell/driver-sensor/cgroup.procs")
    for pid in "$one" "$two" "$sensor"; do
        test -d "/proc/$pid" || failed "missing PID $pid"
    done
    test "$one" != "$two"
    expect "$current" 'WSEA policy and signature verified for VM "one"'
    expect "$current" 'WSEA policy and signature verified for VM "two"'
    expect "$current" 'Driver "sensor" passed launch signature policy Verified'
    expect "$current" "SAMPLE peer=$one seq=1 source=$sensor"
    expect "$current" "SAMPLE peer=$two seq=1 source=$sensor"
    test "$(grep -Fc 'Driver "sensor" passed launch signature policy' "$current")" -eq 1
    if test "$mode" = disconnect; then
        kill -KILL "$one"
        expect "$current" "DISCONNECTED peer=$one"
    else
        kill -USR1 "$sensor"
        expect "$current" "RELEASED peer=$one"
    fi
    expect "$current" 'Driver "sensor" detached VM "one", remaining clients 1'
    test ! -e "/proc/$one"
    test -z "$(cat "$cell/vm-one/cgroup.procs")"
    if test "$mode" = release; then
        deny denied 'requires separate reviewed driver permission'
        deny stale E_FENCING_STALE_GENERATION
        deny exclusive 'driver hardware owner conflict'
        echo 'CASE shared-driver-conflicts PASS'
    fi
    test "$(cat "$cell/driver-sensor/cgroup.procs")" = "$sensor"
    test "$(cat "$cell/vm-two/cgroup.procs")" = "$two"
    if test "$mode" = last-disconnect; then
        kill -KILL "$two"
    else
        kill -USR2 "$sensor"
    fi
    if test "$mode" = disconnect || test "$mode" = last-disconnect; then
        if wait "$manager"; then failed 'killed VM reported success'; fi
        expect "$current" 'deployment ended with failed VM instances'
    else
        wait "$manager"
    fi
    if test "$mode" = last-disconnect; then
        expect "$current" 'VM "two" generation 1 exit signal: 9'
    else
        expect "$current" "SAMPLE peer=$two seq=3 source=$sensor"
        expect "$current" "RELEASED peer=$two"
        expect "$current" 'SENSOR_CLOSED'
        expect "$current" 'VM "two" generation 1 exit exit status: 0'
    fi
    expect "$current" 'Driver "sensor" detached VM "two", remaining clients 0'
    test ! -e "$cell" && test ! -e "/proc/$sensor" && test ! -e "/proc/$two" || failed stale-process
    grep -F 'SAMPLE peer=' "$current"
    echo "CASE shared-driver-$mode PASS"
}
trial release
trial disconnect
trial last-disconnect
trial reacquire
echo SHARED_SENSOR_COMPLETE
trap - EXIT
poweroff -f
