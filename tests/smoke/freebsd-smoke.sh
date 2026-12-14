#!/bin/sh
#
# tests/smoke/freebsd-smoke.sh — 1.1.115: `crate create` and `crate run`
# on a real FreeBSD host, as root and as an unprivileged user through
# crated's privops socket. Before it nothing in CI started a jail: the lite
# workflow compiles and runs the unit tests, the full one is manual.
#
# .github/workflows/freebsd-smoke.yml runs it on pull requests and before
# a release. By hand: on a DISPOSABLE FreeBSD host (it installs crate and
# crated into /usr/local, starts a crated with its own config and adds a
# user to the crate-operators group), from the top of a built tree
# (gmake crate crated):
#
#   sudo sh tests/smoke/freebsd-smoke.sh install         crate, crated -> /usr/local
#   sudo sh tests/smoke/freebsd-smoke.sh functional      tests/functional under kyua (needs atf-sh)
#   sudo sh tests/smoke/freebsd-smoke.sh create          crate create (downloads base.txz)
#   sudo sh tests/smoke/freebsd-smoke.sh root            crate run / logs / stop as root
#   sudo sh tests/smoke/freebsd-smoke.sh crated <user>   crated with the privops socket; <user> in its group
#   sh tests/smoke/freebsd-smoke.sh user                 the same as <user>, in a NEW login (the group);
#                                                        sudo -n for the host side of its exec_in_jail check
#   sudo sh tests/smoke/freebsd-smoke.sh clean           crate clean, crated stopped, nothing left
#   sudo sh tests/smoke/freebsd-smoke.sh report          the logs (after a failure)

set -eu

D=/var/tmp/crate-smoke              # the spec, the .crate, the logs
CONF=$D/crated.conf
GROUP=crate-operators
NAME=smoke                          # the container: smoke.crate

say()  { echo; echo "=== $*"; }
fail() { echo "::error::smoke: $*"; exit 1; }

# waitfor <seconds> <command...>: true once the command succeeds
waitfor() {
  _n=$1; shift
  while [ "$_n" -gt 0 ]; do
    "$@" && return 0
    sleep 1
    _n=$((_n - 1))
  done
  return 1
}

# findjail <path prefix>: J, P of the running jail whose path starts so.
# 1.1.129: a per-user jail runs from crated's view of its owner's root,
# /var/run/crate/.view/<uid>/...; P is its tree, /var/run/crate/<uid>/...
findjail() {
  _l=$(jls -q jid path | sed 's|^\([0-9]*\) /var/run/crate/\.view/|\1 /var/run/crate/|' |
       awk -v p="$1" 'index($2, p) == 1 { print $1, $2; exit }')
  [ -n "$_l" ] || return 1
  J=${_l%% *}
  P=${_l#* }
}
nojail()  { ! jls -j "$1" > /dev/null 2>&1; }
gone()    { ! kill -0 "$1" 2> /dev/null; }
logged()  { [ -f "$1" ] && grep -q "$2" "$1"; }

# parked <jid>: _ppid, a child of crated's waiting in that jail
parked() {
  _ppid=$(sudo -n ps -ax -o pid= -o jid= -o comm= |
          awk -v j="$1" '$2 == j && $3 == "crated" { print $1; exit }')
  [ -n "$_ppid" ]
}

# untraced <jid> <tree>: 1.1.132 — crated's exec_in_jail child cannot be
# traced in the jail before it runs the command. After jail_attach it
# reads the jail's login class: getcap(3) opens /etc/login.conf.db before
# /etc/login.conf (libutil skips a login.conf that is not a regular file
# of root's, not the .db). A FIFO there — the jail's root can make one —
# holds the child, and the host asks the kernel whether that process may
# be traced. Up to 1.1.131 it could be, by the jail's root, and PT_IO
# read crated's memory.
untraced() {
  _j=$1 _t=$2 _c=$2/etc/login.conf
  sudo -n true 2> /dev/null || fail "the exec_in_jail check needs sudo -n for the host side"
  say "exec_in_jail's child in jail $_j cannot be traced before execve"
  _mketc=0 _mkconf=0
  sudo -n test -d "$_t/etc" || _mketc=1
  sudo -n test -e "$_c" || _mkconf=1
  ! sudo -n test -e "$_c.db" || sudo -n mv "$_c.db" "$_c.db.smoke"
  sudo -n mkdir -p "$_t/etc"
  [ "$_mkconf" = 0 ] || { sudo -n touch "$_c"; sudo -n chmod 0644 "$_c"; }
  sudo -n mkfifo -m 0644 "$_c.db"
  echo "--- diag $(date +%T)"; sudo -n ls -la "$_t/etc"                                   # diag
  _v=$(jls -j "$_j" path); echo "view $_v"                                                # diag
  sudo -n jexec "$_j" /bin/sh -c 'test -p /etc/login.conf.db && echo jail-sees-fifo; test -f /etc/login.conf && echo jail-sees-conf' || true  # diag
  sudo -n timeout 3 sh -c "read x < '$_v/etc/login.conf.db'"; echo "read via view: rc=$?"  # diag
  crate console -u root "$_j" -- /bin/sh -c 'echo console-ok' < /dev/null > "$D/user/console.log" 2>&1 &
  _cpid=$!
  sleep 3; echo "--- diag $(date +%T) +3 s"                                              # diag
  sudo -n ps -ax -o pid,ppid,jid,stat,wchan,comm | awk -v j="$_j" -v c="$_cpid" 'NR == 1 || $3 == j || $1 == c || $2 == c || $6 == "crated"'  # diag
  _st=none
  if waitfor 60 parked "$_j"; then
    sudo -n ps -ax -o pid,ppid,jid,stat,wchan,command | awk -v j="$_j" 'NR == 1 || $3 == j'
    _st=$(sudo -n proccontrol -m trace -q -p "$_ppid" 2>&1) || true
    echo "pid $_ppid in jail $_j, trace: $_st"
  fi
  # let it go on: a writer opens the FIFO, the child reads no .db and
  # falls back to the (empty) login.conf
  sudo -n timeout 30 sh -c ": > '$_c.db'" || true
  echo "--- diag $(date +%T) released"                                                   # diag
  set +e; wait "$_cpid"; _crc=$?; set -e
  echo "--- diag $(date +%T) console done ($_crc)"                                      # diag
  sudo -n rm -f "$_c.db"
  ! sudo -n test -e "$_c.db.smoke" || sudo -n mv "$_c.db.smoke" "$_c.db"
  [ "$_mkconf" = 0 ] || sudo -n rm -f "$_c"
  [ "$_mketc" = 0 ] || sudo -n rmdir "$_t/etc"
  cat "$D/user/console.log"
  [ "$_st" != none ] || fail "no exec_in_jail child waited in jail $_j"
  [ "$_st" = disabled ] || fail "exec_in_jail's child is traceable in the jail before execve (trace: $_st)"
  [ "$_crc" = 0 ] && grep -q console-ok "$D/user/console.log" || fail "crate console $_j exited with $_crc"
}

# run_and_stop <jails dir> <console log> <run log>: one detached
# `crate run`, its jail, its console log, `crate logs`, `crate stop`, and
# nothing left behind
run_and_stop() {
  _dir=$1 _log=$2 _out=$3
  nohup crate run -f "$D/$NAME.crate" > "$_out" 2>&1 &
  _pid=$!
  waitfor 300 findjail "$_dir/jail-$NAME-" || { cat "$_out"; fail "no jail under $_dir after 300 s"; }
  echo "jid $J at $P (crate run pid $_pid)"
  waitfor 120 logged "$_log" smoke-ok || { cat "$_out"; fail "no smoke-ok in $_log"; }
  grep smoke-ok "$_log"
  if [ "$(id -u)" = 0 ]; then
    [ "$(jexec "$J" /bin/sh -c 'echo $((6 * 7))')" = 42 ] || fail "jexec into $J"
  fi
  crate logs "$NAME" -n 20 | grep -q smoke-ok || fail "crate logs $NAME has no smoke-ok"
  echo "crate logs $NAME: ok"
  [ "$(id -u)" = 0 ] || untraced "$J" "$P"

  say "crate stop $J"
  crate stop "$J"
  waitfor 120 nojail "$J" || fail "jail $J still there 120 s after crate stop"
  waitfor 120 gone "$_pid" || fail "crate run ($_pid) still running 120 s after the jail went"
  set +e; wait "$_pid"; _rc=$?; set -e
  echo "crate run exited with $_rc"
  tail -n 5 "$_out"
  waitfor 30 logged "$_log" "$NAME: exited with code" || fail "no end marker in $_log"
  [ ! -e "$P" ] || { ls -la "$P"; fail "$P is left behind"; }
  if mount -p | awk '{ print $2 }' | grep -q "/jail-$NAME-"; then
    mount -p | grep "/jail-$NAME-"; fail "mounts are left behind"
  fi
  if command -v zfs > /dev/null 2>&1 && zfs list -H -o name 2> /dev/null | grep -q "/jail-$NAME-"; then
    zfs list -H -o name | grep "/jail-$NAME-"; fail "datasets are left behind"
  fi
  echo "nothing left behind"
}

phase=${1:-}
case "$phase" in
install)
  [ "$(id -u)" = 0 ] || fail "install runs as root"
  [ -x ./crate ] && [ -x ./crated ] || fail "build crate and crated first (gmake crate crated)"
  install -m 0755 crate /usr/local/bin/crate
  install -m 0755 crated /usr/local/sbin/crated
  crate --version
  crated --version
  ;;

functional)
  # 1.1.120: tests/functional (the tree's ./crate) — until now run only by
  # the manual freebsd-build.yml, so two of its cases failed unnoticed.
  # Nothing may be skipped: a missing atf-sh or a non-root run would skip
  # every case and still pass.
  [ "$(id -u)" = 0 ] || fail "functional runs as root (crate_list_no_jails requires it)"
  command -v atf-sh > /dev/null 2>&1 || fail "atf-sh is missing (pkg install atf)"
  [ -x ./crate ] || fail "build crate first (gmake crate)"
  say "tests/functional with $(./crate --version)"
  chmod +x tests/functional/crate_info_test
  _rc=0
  _out=$(cd tests/functional && kyua test 2>&1) || _rc=$?
  echo "$_out"
  if [ "$_rc" -ne 0 ]; then
    (cd tests/functional && kyua report --verbose) || true
    fail "tests/functional failed"
  fi
  echo "$_out" | grep -q ' 0 skipped)$' || fail "tests/functional skipped cases"
  ;;

create)
  [ "$(id -u)" = 0 ] || fail "create runs as root"
  say "crate create on $(uname -r) ($(uname -m))"
  mkdir -p "$D"; chmod 0755 "$D"
  # a jail of a shell and sleep(1): no network, no packages
  cat > "$D/$NAME.yml" <<'EOF'
base:
    keep:
        - /bin/sh
        - /bin/sleep
run:
    command: "/bin/sh -c 'echo smoke-ok; exec /bin/sleep 900'"
EOF
  crate validate "$D/$NAME.yml"
  rm -f "$D/$NAME.crate"
  crate create -s "$D/$NAME.yml" -o "$D/$NAME.crate" 2>&1 | tee "$D/create.log" | tail -n 20
  [ -s "$D/$NAME.crate" ] || fail "crate create made no $D/$NAME.crate"
  chmod 0644 "$D/$NAME.crate"
  ls -la "$D/$NAME.crate"
  tar -tf "$D/$NAME.crate" > "$D/members.txt"
  grep -q 'CRATE.SPEC$' "$D/members.txt" || fail "no +CRATE.SPEC in the crate"
  grep -q 'bin/sh$' "$D/members.txt" || fail "no bin/sh in the crate"
  grep -q 'bin/sleep$' "$D/members.txt" || fail "no bin/sleep in the crate"
  echo "$(wc -l < "$D/members.txt" | tr -d ' ') members"
  ;;

root)
  [ "$(id -u)" = 0 ] || fail "root runs as root"
  say "crate run as root"
  run_and_stop /var/run/crate/0 "/var/log/crate/$NAME/console.log" "$D/root.run.log"
  ;;

crated)
  [ "$(id -u)" = 0 ] || fail "crated runs as root"
  U=${2:-}
  [ -n "$U" ] && id "$U" > /dev/null 2>&1 || fail "crated <user>: name an existing user"
  say "crated with the privops socket; $U in $GROUP"
  pw groupshow "$GROUP" > /dev/null 2>&1 || pw groupadd "$GROUP"
  pw groupmod "$GROUP" -m "$U"
  pw groupshow "$GROUP"
  mkdir -p "$D/user"; chown "$U" "$D/user"
  cat > "$CONF" <<EOF
listen:
    unix: /var/run/crate/crated.sock
    tcp_port: 9800
    tcp_bind: 127.0.0.1
log:
    file: $D/crated.log
    level: info
privops_socket: /var/run/crate/crated-privops.sock
privops_socket_group: $GROUP
privops_socket_mode: "0660"
rootless:
    per_user: true
    path_master_prefix: /var/run/crate
EOF
  crated -c "$CONF"
  waitfor 30 test -S /var/run/crate/crated-privops.sock || { cat "$D/crated.log" 2> /dev/null; fail "no privops socket"; }
  ls -la /var/run/crate/crated-privops.sock
  ;;

user)
  [ "$(id -u)" != 0 ] || fail "user runs as an unprivileged user"
  id -Gn | tr ' ' '\n' | grep -qx "$GROUP" || fail "$(id -un) is not in $GROUP in this login"
  say "crate run as $(id -un) (uid $(id -u)) through privops"
  run_and_stop "/var/run/crate/$(id -u)" "/var/run/crate/$(id -u)/logs/$NAME/console.log" "$D/user/run.log"
  ;;

clean)
  [ "$(id -u)" = 0 ] || fail "clean runs as root"
  say "crate clean"
  crate clean
  [ -f /var/run/crate/crated.pid ] && kill "$(cat /var/run/crate/crated.pid)" 2> /dev/null || true
  if jls -q path | grep -q "/jail-$NAME-"; then jls; fail "jails are left"; fi
  if ls -d /var/run/crate/*/jail-$NAME-* > /dev/null 2>&1; then
    ls -ld /var/run/crate/*/jail-$NAME-*; fail "jail directories are left"
  fi
  echo "clean"
  ;;

report)
  for f in "$D"/create.log "$D"/root.run.log "$D"/user/run.log "$D"/crated.log \
           /var/log/crate/$NAME/console.log /var/run/crate/*/logs/$NAME/console.log; do
    [ -f "$f" ] || continue
    echo "----- $f"; tail -n 60 "$f"
  done
  echo "----- jls"; jls || true
  echo "----- mounts under /var/run/crate"; mount -p | grep /var/run/crate || true
  echo "----- df"; df -h || true
  ;;

*)
  echo "usage: $0 install|functional|create|root|crated <user>|user|clean|report" >&2
  exit 2
  ;;
esac
