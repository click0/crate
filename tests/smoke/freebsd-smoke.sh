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
#                                                        sudo -n for the host side of its exec_in_jail and
#                                                        set_iface_mac checks; cc and libnv for privops-req
#   sudo sh tests/smoke/freebsd-smoke.sh clean           crate clean, crated stopped, nothing left
#   sudo sh tests/smoke/freebsd-smoke.sh report          the logs (after a failure)
#
# A commit with tests/smoke/repro reproduces bugs on the code before their
# fix instead (1.1.134; see REPRO below).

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

# 1.1.134: reproducing a bug on the code before its fix. The check of a
# fix is first run on the old code, to see that it catches the bug; up to
# 1.1.133 that was a red run, and every red run mails the owner. Now a
# commit with tests/smoke/repro (check names, one per line: untraced,
# macs) runs those checks the other way round: a check that sees the
# bug passes with "reproduced", one that sees the fix fails. A check
# that cannot tell (it broke) fails either way. The file goes with the
# fix; release.yml refuses a tree that has it.
REPRO=tests/smoke/repro
reproing() { [ -f "$REPRO" ] && sed 's/#.*//' "$REPRO" | awk '{ print $1 }' | grep -qx "$1"; }
# vulnerable <check> <what>: the check saw the bug
vulnerable() {
  reproing "$1" || fail "$2"
  echo "reproduced ($1): $2"
  echo "::notice::smoke: reproduced ($1): $2"
}
# fixed <check>: the check saw the fix
fixed() {
  ! reproing "$1" || fail "$1 is in $REPRO but sees the fix: nothing reproduced (the file goes with the fix)"
}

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
# of root's — in a tenant's tree the base is the tenant's — but not the
# .db). A root-owned login.conf and a FIFO for the .db — the jail's root
# can make both — hold the child, and the host asks the kernel whether
# that process may be traced. Up to 1.1.131 it could be, by the jail's
# root, and PT_IO read crated's memory.
untraced() {
  _j=$1 _t=$2 _c=$2/etc/login.conf
  sudo -n true 2> /dev/null || fail "the exec_in_jail check needs sudo -n for the host side"
  say "exec_in_jail's child in jail $_j cannot be traced before execve"
  _mketc=0
  sudo -n test -d "$_t/etc" || _mketc=1
  sudo -n mkdir -p "$_t/etc"
  for _f in "$_c" "$_c.db"; do
    ! sudo -n test -e "$_f" || sudo -n mv "$_f" "$_f.smoke"
  done
  sudo -n touch "$_c"; sudo -n chmod 0644 "$_c"
  sudo -n mkfifo -m 0644 "$_c.db"
  crate console -u root "$_j" -- /bin/sh -c 'echo console-ok' < /dev/null > "$D/user/console.log" 2>&1 &
  _cpid=$!
  _st=none
  if waitfor 60 parked "$_j"; then
    sudo -n ps -ax -o pid,ppid,jid,stat,wchan,command | awk -v j="$_j" 'NR == 1 || $3 == j'
    _st=$(sudo -n proccontrol -m trace -q -p "$_ppid" 2>&1) || true
    echo "pid $_ppid in jail $_j, trace: $_st"
  fi
  # let it go on: a writer opens the FIFO and holds it while the FIFO
  # goes (libutil looks the class up twice — `root', then `default' — and
  # would open it again), then closes it; the child reads no .db and
  # falls back to the (empty) login.conf
  sudo -n timeout 30 sh -c "exec 3> '$_c.db'; rm -f '$_c.db'; exec 3>&-" || true
  set +e; wait "$_cpid"; _crc=$?; set -e
  sudo -n rm -f "$_c" "$_c.db"
  for _f in "$_c" "$_c.db"; do
    ! sudo -n test -e "$_f.smoke" || sudo -n mv "$_f.smoke" "$_f"
  done
  [ "$_mketc" = 0 ] || sudo -n rmdir "$_t/etc"
  cat "$D/user/console.log"
  [ "$_st" != none ] || fail "no exec_in_jail child waited in jail $_j"
  [ "$_crc" = 0 ] && grep -q console-ok "$D/user/console.log" || fail "crate console $_j exited with $_crc"
  case "$_st" in
  disabled) fixed untraced ;;
  enabled*) vulnerable untraced "exec_in_jail's child is traceable in the jail before execve (trace: $_st)" ;;
  *)        fail "proccontrol on pid $_ppid answered '$_st'" ;;
  esac
}

# macs: 1.1.133 — the MAC a tenant puts on its host-side epair half.
# if_bridge takes a frame addressed to a member's own MAC for that member
# and drops one sent from such a MAC; up to 1.1.132 set_iface_mac took any
# unicast MAC from a tenant (the router's, another jail's), and its epair
# half on a shared bridge cut that station off. As the tenant, through
# privops-req: the uplink's MAC, a MAC a bridge has learned on another
# port and the b half are refused; a static-mac-shaped MAC no one has is
# taken, and then no other epair of the tenant's gets it.
macs() {
  sudo -n true 2> /dev/null || fail "the set_iface_mac check needs sudo -n for the host side"
  say "set_iface_mac from $(id -un): crate's static-mac shape, an epair a half, no one else's MAC"
  _q=$D/user/privops-req _s=/var/run/crate/crated-privops.sock
  cc -Wall -Werror -o "$_q" tests/smoke/privops-req.c -lnv || fail "cannot build privops-req"
  _pa=$("$_q" "$_s" verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  _pb=$("$_q" "$_s" verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  [ -n "$_pa" ] && [ -n "$_pb" ] || fail "create_epair from $(id -un) failed"
  # the uplink, and a station a bridge has learned: an ARP from a host
  # epair half, which then takes another MAC — only the bridge has it
  _up=$(route -n get default | awk '/interface:/ { print $2 }')
  _upmac=$(ifconfig "$_up" ether | awk '/ether/ { print $2; exit }')
  [ -n "$_upmac" ] || fail "no MAC of the uplink ($_up)"
  _ra=$(sudo -n ifconfig epair create)
  _rb=${_ra%a}b
  _br=$(sudo -n ifconfig bridge create)
  _st=58:9c:fc:5e:0e:0a
  sudo -n ifconfig "$_ra" up
  sudo -n ifconfig "$_br" addm "$_ra" up
  sudo -n ifconfig "$_rb" ether "$_st"
  sudo -n ifconfig "$_rb" inet 192.0.2.1/24 up
  sudo -n ping -c 2 -t 3 192.0.2.2 > /dev/null 2>&1 || true
  sudo -n ifconfig "$_rb" ether 58:9c:fc:5e:0e:1a
  echo "uplink $_up $_upmac; $_br has learned:"
  sudo -n ifconfig "$_br" addr
  _bad= _took=
  mac() {   # mac <status, or !200> <ifname> <mac>
    _r=$("$_q" "$_s" verb=set_iface_mac ifname="$2" mac="$3")
    echo "set_iface_mac $2 $3: $_r"
    _got=${_r%% *}
    case "$1" in
    '!200') [ "$_got" != 200 ] && return ;;
    *)      [ "$_got" = "$1" ] && return ;;
    esac
    # a refusal answered with 200 is the bug (1.1.132 and before);
    # any other answer, a broken check or crated
    if [ "$1" != 200 ] && [ "$_got" = 200 ]; then
      _took="$_took $2=$3"
    else
      _bad="$_bad $2=$3:$_got"
    fi
  }
  mac 400 "$_pa" "$_upmac"                   # the router's: not crate's shape
  mac 409 "$_pa" "$_st"                      # learned by $_br on $_ra
  mac '!200' "${_pa%a}b" 58:9c:fc:5e:0e:2b   # the jail-side half
  mac 200 "$_pa" 58:9c:fc:5e:0e:2a
  mac 409 "$_pb" 58:9c:fc:5e:0e:2a           # $_pa's now
  mac 200 "$_pa" 58:9c:fc:5e:0e:2a           # its own
  for _i in "$_pa" "$_pb"; do "$_q" "$_s" verb=teardown_iface ifname="$_i"; done
  sudo -n ifconfig "$_br" destroy
  sudo -n ifconfig "$_ra" destroy
  [ -z "$_bad" ] || fail "set_iface_mac answered otherwise for:$_bad"
  if [ -n "$_took" ]; then
    vulnerable macs "set_iface_mac took from $(id -un) what it must refuse:$_took"
  else
    fixed macs
  fi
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
  [ ! -f "$REPRO" ] || echo "::notice::smoke: $REPRO — reproducing on the code before the fix: $(sed 's/#.*//' "$REPRO" | awk '{ print $1 }' | tr '\n' ' ')"
  run_and_stop "/var/run/crate/$(id -u)" "/var/run/crate/$(id -u)/logs/$NAME/console.log" "$D/user/run.log"
  macs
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
