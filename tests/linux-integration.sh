#!/usr/bin/env bash
# All fixture operations take place in a temporary new root inside two namespaces.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
if [[ $EUID -eq 0 ]]; then
    echo 'Uruchom test jako zwykły użytkownik bez sudo.' >&2
    exit 77
fi
case "$(pwd -P)/" in
    /tmp/*) echo 'Użyj np. własnego katalogu domowego poza /tmp.' >&2; exit 77 ;;
esac
export PYTHONDONTWRITEBYTECODE=1
export FIXACCESS_TEST_OUTER_MNT="$(readlink /proc/self/ns/mnt)"
export FIXACCESS_TEST_OUTER_USER="$(readlink /proc/self/ns/user)"
export FIXACCESS_TEST_PACKAGE="$(pwd -P)"
exec unshare --user --map-root-user --mount --fork -- /bin/bash -euc '
    [[ $EUID == 0 ]]
    [[ $(readlink /proc/self/ns/mnt) != "$FIXACCESS_TEST_OUTER_MNT" ]]
    [[ $(readlink /proc/self/ns/user) != "$FIXACCESS_TEST_OUTER_USER" ]]
    mount --make-rprivate /
    mount -t tmpfs -o mode=0755,size=8m,nosuid,nodev fixaccess-stage /tmp
    stage=/tmp/root
    mkdir -m 0755 "$stage"
    bind_readonly() {
        mkdir -p "$stage$2"
        mount --bind "$1" "$stage$2"
        if [[ $(findmnt -n -o VFS-OPTIONS -T "$stage$2") == ro,* ]]; then return; fi
        if [[ $1 == /proc ]]; then mount -o remount,bind,ro,nosuid,nodev,noexec "$stage$2"
        else mount -o remount,bind,ro,nosuid,nodev "$stage$2"; fi
    }
    for p in /usr /bin /sbin /lib /lib64 /proc; do
        if [[ -L $p ]]; then ln -s "$(readlink "$p")" "$stage$p"
        elif [[ -d $p ]]; then bind_readonly "$p" "$p"; fi
    done
    bind_readonly "$FIXACCESS_TEST_PACKAGE" /test
    for p in /tmp /etc /var /usr/lib/tmpfiles.d /run /dev/shm /mnt; do
        if [[ ! -d "$stage$p" ]]; then mkdir -p "$stage$p"; fi
        mount -t tmpfs -o mode=0755,size=4m,nosuid,nodev,noexec fixaccess-test "$stage$p"
    done
    unset PYTHONPATH
    py=/usr/bin/python3
    if [[ ${FIXACCESS_TEST_NATIVE:-} == 1 ]]; then
        bind_readonly "${FIXACCESS_TEST_NATIVE_DIR:?}" /upstream
        bind_readonly "${FIXACCESS_TEST_WHEEL_DIR:?}" /wheel
        export PYTHONPATH=/upstream:/wheel
        if [[ -n ${FIXACCESS_TEST_CLICK_DIR:-} ]]; then
            bind_readonly "$FIXACCESS_TEST_CLICK_DIR" /deps/click
            export PYTHONPATH="/deps:$PYTHONPATH"
        fi
    fi
    exec /usr/sbin/chroot "$stage" /bin/bash -euc "cd /test && exec \"\$1\" -B tests/linux_cases.py" test "$py"
'
