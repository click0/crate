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
#                                                        sudo -n for the host side of its checks
#                                                        (exec_in_jail, quotas, rctl, MACs, vnet, CPUs,
#                                                        HTTP privops, leases, epair owners;
#                                                        crated restarted with a
#                                                        network_pool, ipfw loaded, then
#                                                        with rctl_umbrella); cc and
#                                                        libnv for privops-req,
#                                                        privops-raw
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
# quotas, rctlname, macs, tmpfs, jailconf, admin, leasename, epairid,
# vnetback, counts, cpus, wire, caps, dataplane,
# stackrules, outbound, killedrun, leftjail, rootname,
# prune, snaplist, replicate, exitcodes, stopagain, retunedec, throttle, pipesleft,
# thrpolicy, thrstale, thrload, thrmove, thrdoctor, statsuser,
# jailiface, repin, exitwhy, macrules, out6, outoth, outaddr, outudp,
# pfstates)
# runs those checks the other way
# round: a check that sees the bug passes with "reproduced", one that sees
# the fix fails. A check that cannot tell (it broke) fails either way. The
# file goes with the fix; release.yml refuses a tree that has it.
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

# req <key=value...>: one request on crated's privops socket as this
# user, "<status> <body>" (tests/smoke/privops-req.c, built on first use)
REQ=$D/user/privops-req
req() {
  [ -x "$REQ" ] || cc -Wall -Werror -o "$REQ" tests/smoke/privops-req.c -lnv || fail "cannot build privops-req"
  "$REQ" /var/run/crate/crated-privops.sock "$@"
}
st() { echo "${1%% *}"; }   # the status of a reply

# quotas <jid>: 1.1.135 — rootless.quotas hold (the crated.conf of the
# smoke test: epairs 2, bridges 1). Up to 1.1.134 a tenant got past them:
# an epair whose a half went into its jail stopped counting;
# create_bridge on a name in use left a new bridge behind, unmarked and
# so uncounted; the tenant's mark in the description of any interface
# counted as its bridge (a jail's root writes one on an epair half that
# comes back); and requests side by side counted the same holdings.
quotas() {
  _j=$1 _took= _bad=
  sudo -n true 2> /dev/null || fail "the quota check needs sudo -n for the host side"
  say "rootless.quotas for $(id -un): epairs 2, bridges 1"
  # verdict <case> <status> <fixed> [<bug>]
  verdict() {
    [ "$2" != "$3" ] || return 0
    if [ -n "${4:-}" ] && [ "$2" = "$4" ]; then _took="$_took $1"; else _bad="$_bad $1:$2"; fi
  }
  # rid <epairNa>: the pair goes — through crated, or as root when crated
  # no longer has it on the books
  rid() {
    [ "$(st "$(req verb=teardown_iface ifname="$1")")" != 200 ] || return 0
    if ifconfig "$1" > /dev/null 2>&1; then sudo -n ifconfig "$1" destroy; else sudo -n ifconfig "${1%a}b" destroy; fi
  }
  bridges() { ifconfig -g bridge | sort; }

  # a name in use (root's crate77): no new bridge may stay behind
  bridges > "$D/user/bridges.0"
  sudo -n ifconfig bridge create name crate77 > /dev/null
  _r=$(req verb=create_bridge name=crate77)
  echo "create_bridge crate77, in use: $_r"
  bridges | grep -vx crate77 > "$D/user/bridges.1" || true
  _left=$(comm -13 "$D/user/bridges.0" "$D/user/bridges.1" | tr '\n' ' ')
  if [ -n "$_left" ]; then
    _took="$_took in-use(left:${_left% })"
  else
    verdict in-use "$(st "$_r")" 409
  fi
  for _i in $_left crate77; do sudo -n ifconfig "$_i" destroy; done

  # the tenant's mark on what is no bridge, as a jail's root can write it
  sudo -n ifconfig lo77 create
  sudo -n ifconfig lo77 description "crate-auto-bridge-u$(id -u)"
  _r=$(req verb=create_bridge name=bridge77)
  echo "create_bridge bridge77, lo77 marked as $(id -un)'s: $_r"
  verdict marked-lo77 "$(st "$_r")" 200 429
  sudo -n ifconfig lo77 destroy
  if [ "$(st "$_r")" != 200 ]; then
    _r=$(req verb=create_bridge name=bridge77)
    echo "create_bridge bridge77: $_r"
    [ "$(st "$_r")" = 200 ] || fail "create_bridge bridge77 from $(id -un): $_r"
  fi

  # an epair's a half into the jail; then two more against a quota of 2
  _a=$(req verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  [ -n "$_a" ] || fail "create_epair from $(id -un) failed"
  _r=$(req verb=configure_iface jid="$_j" ifname="$_a" bridge=bridge77)
  echo "configure_iface $_a (the a half) into jail $_j: $_r"
  case "$(st "$_r")" in
  400) ;;
  200|409) _took="$_took a-half" ;;   # 409: moved, and then no longer on the books
  *) _bad="$_bad a-half:$(st "$_r")" ;;
  esac
  _r1=$(req verb=create_epair) _r2=
  _r2=$(req verb=create_epair)
  echo "create_epair twice more: $_r1 / $_r2"
  verdict second-epair "$(st "$_r1")" 200
  verdict third-epair "$(st "$_r2")" 429 200
  for _e in $_a $(printf '%s\n%s\n' "$_r1" "$_r2" | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p'); do
    rid "$_e"
  done

  # six at once, none held: two may pass
  _pids=
  for _i in 1 2 3 4 5 6; do
    req verb=create_epair > "$D/user/epair.$_i" &
    _pids="$_pids $!"
  done
  wait $_pids
  _n=$(cat "$D/user"/epair.[1-6] | grep -c '^200 ' || true)
  echo "six create_epair at once: $_n answered 200"
  if [ "$_n" -gt 2 ]; then _took="$_took side-by-side($_n)"; elif [ "$_n" -ne 2 ]; then _bad="$_bad side-by-side:$_n"; fi
  for _e in $(sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p' "$D/user"/epair.[1-6]); do rid "$_e"; done
  sudo -n ifconfig bridge77 destroy

  [ -z "$_bad" ] || fail "rootless.quotas answered otherwise for:$_bad"
  if [ -n "$_took" ]; then
    vulnerable quotas "rootless.quotas let $(id -un) past them:$_took"
  else
    fixed quotas
  fi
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
  _pa=$(req verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  _pb=$(req verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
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
    _r=$(req verb=set_iface_mac ifname="$2" mac="$3")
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
  for _i in "$_pa" "$_pb"; do req verb=teardown_iface ifname="$_i"; done
  sudo -n ifconfig "$_br" destroy
  sudo -n ifconfig "$_ra" destroy
  [ -z "$_bad" ] || fail "set_iface_mac answered otherwise for:$_bad"
  if [ -n "$_took" ]; then
    vulnerable macs "set_iface_mac took from $(id -un) what it must refuse:$_took"
  else
    fixed macs
  fi
}

# tmpfs: 1.1.136 — a tenant's tmpfs mounts hold a size and a count (the
# crated.conf of the smoke test: tmpfs_size 64m, tmpfs_mounts 2). Up to
# 1.1.135 mount_tmpfs took any size or none (as much of the host's memory
# as the tenant fills), any number of mounts, and a size the kernel cannot
# read: a leading 0 is octal to it, and "08m" it drops — that tmpfs had no
# limit either. As the tenant, in its tree; the size is what df(1) sees.
tmpfs() {
  _t=/var/run/crate/$(id -u)/tmpfs-smoke _took= _bad=
  say "rootless.quotas for $(id -un): tmpfs_size 64m, tmpfs_mounts 2"
  kib() { df -k "$1" | awk 'NR == 2 { print $2 }'; }
  um() {
    _u=$(req verb=unmount_nullfs target="$1")
    [ "$(st "$_u")" = 200 ] || fail "unmount_nullfs $1 from $(id -un): $_u"
  }
  # one [size]: a tmpfs on $_t.1 and away again; _s its status, _k its
  # size in KiB (- when nothing was mounted)
  one() {
    _r=$(req verb=mount_tmpfs target="$_t.1" ${1:+size=$1})
    _s=$(st "$_r") _k=-
    if [ "$_s" = 200 ]; then _k=$(kib "$_t.1"); um "$_t.1"; fi
    echo "mount_tmpfs ${1:-with no size}: $_r ($_k KiB)"
  }
  mkdir -p "$_t.1" "$_t.2" "$_t.3" "$_t.4"

  one 08m
  case "$_s" in 400) ;; 200) _took="$_took 08m($_k KiB)" ;; *) _bad="$_bad 08m:$_s" ;; esac
  one 128m
  case "$_s" in 403) ;; 200) _took="$_took 128m($_k KiB)" ;; *) _bad="$_bad 128m:$_s" ;; esac
  one
  case "$_s:$_k" in
  200:65536) ;;
  200:*) _took="$_took no-size($_k KiB)" ;;
  *) _bad="$_bad no-size:$_s" ;;
  esac

  # four at once, none held: two may pass
  _pids=
  for _i in 1 2 3 4; do
    req verb=mount_tmpfs target="$_t.$_i" size=1m > "$D/user/tmpfs.$_i" &
    _pids="$_pids $!"
  done
  wait $_pids
  _n=0
  for _i in 1 2 3 4; do
    echo "mount_tmpfs $_t.$_i size=1m: $(cat "$D/user/tmpfs.$_i")"
    if [ "$(st "$(cat "$D/user/tmpfs.$_i")")" = 200 ]; then _n=$((_n + 1)); um "$_t.$_i"; fi
  done
  echo "four mount_tmpfs at once: $_n answered 200"
  if [ "$_n" -gt 2 ]; then _took="$_took four-at-once($_n)"; elif [ "$_n" -ne 2 ]; then _bad="$_bad four-at-once:$_n"; fi
  rmdir "$_t.1" "$_t.2" "$_t.3" "$_t.4"

  [ -z "$_bad" ] || fail "mount_tmpfs answered otherwise for:$_bad"
  if [ -n "$_took" ]; then
    vulnerable tmpfs "mount_tmpfs let $(id -un) past rootless.quotas:$_took"
  else
    fixed tmpfs
  fi
}

# statsuser <jid>: 1.1.171 — `crate stats` of one's own jail, as its
# owner. The kernel lets only root read a jail's usage and rules
# (PRIV_RCTL_GET_RACCT, PRIV_RCTL_GET_RULES): stats asked rctl(8) itself,
# so a rootless caller got a row of zeros under "RCTL not available
# (kern.racct.enable=1?)" on a host where it is on. crated answers for the
# caller's own jails (query_jail_rctl), as it does for crate top / inspect.
# racct is off in this VM: a stand-in for /usr/bin/rctl answers root with
# what rctl(8) prints and refuses anyone else, as the kernel does. It
# shows which way stats asks, not the kernel's own answer.
# 1.1.175: and crated gives the rules with their amounts in full. It gave
# them as `rctl -h` prints them, rounded: a limit of 1127000000 came as
# "1.0G", so a use of 1100000000 read as 102% of it under
# --rctl-pressure, and MEM LIM was "512M" for the owner and 536870912
# for root.
statsuser() {
  _sn=$(jls -j "$1" name) _sl=$D/user/stats.argv _so=$D/user/stats _st= _sbad=
  say "crate stats of jail $1 ($_sn) as $(id -un), its owner"
  rm -f "$_sl"; : > "$_sl"; chmod 666 "$_sl"
  sudo -n mv /usr/bin/rctl /usr/bin/rctl.smoke
  sudo -n tee /usr/bin/rctl > /dev/null <<EOF
#!/bin/sh
echo "\$(id -u) \$*" >> $_sl
[ "\$(id -u)" = 0 ] || { echo "rctl: failed to get resource usage: Operation not permitted" >&2; exit 1; }
case "\$1" in
-u) printf 'cputime=3\ndatasize=0\nmemoryuse=268435456\nvmemoryuse=1100000000\nmaxproc=7\npcpu=12\nreadbps=0\nwritebps=0\n' ;;
-h) printf '%s:memoryuse:deny=512M\n%s:vmemoryuse:deny=1.0G\n%s:maxproc:deny=100\n' "\$2" "\$2" "\$2" ;;
jail:*) printf '%s:memoryuse:deny=536870912\n%s:vmemoryuse:deny=1127000000\n%s:maxproc:deny=100\n' "\$1" "\$1" "\$1" ;;
esac
EOF
  sudo -n chmod 0555 /usr/bin/rctl
  _rc=0 _prc=0 _jrc=0 _rrc=0
  crate stats "$1" > "$_so.user.out" 2> "$_so.user.err" || _rc=$?
  crate stats "$1" --rctl-pressure > "$_so.press.out" 2>&1 || _prc=$?
  crate stats "$1" -j > "$_so.json.out" 2> "$_so.json.err" || _jrc=$?
  cp "$_sl" "$_sl.user"
  sudo -n /usr/local/bin/crate stats "$1" --rctl-pressure > "$_so.root.out" 2>&1 || _rrc=$?
  sudo -n mv /usr/bin/rctl.smoke /usr/bin/rctl

  echo "crate stats $1: exit $_rc"
  sed 's/^/  | /' "$_so.user.out" "$_so.user.err"
  echo "crate stats $1 --rctl-pressure: exit $_prc"
  sed -n '/pressure/,$p' "$_so.press.out" | sed 's/^/  | /'
  echo "crate stats $1 -j: exit $_jrc"
  sed 's/^/  | /' "$_so.json.out" "$_so.json.err"
  echo "who asked rctl(8) what, by uid:"
  sed 's/^/  rctl /' "$_sl.user"
  echo "sudo crate stats $1 --rctl-pressure: exit $_rrc"
  sed 's/^/  | /' "$_so.root.out"

  # root's own reading is the measure: it has to be right before and after
  _row=$(grep "^$_sn" "$_so.root.out") || _row=
  case "$_row" in *256.0M*) ;; *) _sbad="$_sbad roots-stats-has-no-usage" ;; esac
  _rl=$(echo "$_row" | awk '{ print $4 }')
  grep -q '^  memoryuse  *50%' "$_so.root.out" || _sbad="$_sbad roots-stats-has-no-pressure"
  grep -q '^  vmemoryuse.*[^0-9]97%' "$_so.root.out" || _sbad="$_sbad roots-pressure-is-not-97%"
  [ "$_rc" = 0 ] && [ "$_prc" = 0 ] && [ "$_jrc" = 0 ] || _sbad="$_sbad stats-failed:$_rc/$_prc/$_jrc"

  # the owner's
  _row=$(grep "^$_sn" "$_so.user.out") || _row=
  [ -n "$_row" ] || _sbad="$_sbad no-row-for-the-jail"
  case "$_row" in *12%*256.0M*) ;; *) _st="$_st no-usage" ;; esac
  case "$_row" in *512M*|*512.0M*) ;; *) _st="$_st no-limits" ;; esac
  # 1.1.175: MEM LIM reads the same for the owner and for root, as MEM does
  _ul=$(echo "$_row" | awk '{ print $4 }')
  if [ "$_ul" != "$_rl" ]; then
    _st="$_st mem-lim-is-$_ul-for-the-owner-and-$_rl-for-root"
  elif [ "$_ul" != 512.0M ]; then
    _sbad="$_sbad mem-lim-is-$_ul"
  fi
  # and the pressure is of the limit, not of what rctl -h rounds it to
  _vp=$(sed -n 's/^  vmemoryuse.*[^0-9]\([0-9][0-9]*\)%.*/\1/p' "$_so.press.out")
  case "$_vp" in
  97)  ;;
  102) _st="$_st pressure-is-of-the-rounded-limit:$_vp%" ;;
  *)   _sbad="$_sbad pressure-of-vmemoryuse:${_vp:-none}" ;;
  esac
  ! grep -q '^0 -h ' "$_sl.user" || _st="$_st crated-asked-rctl-for-rounded-rules"
  case "$_row" in "$_sn "*) ;; *) _st="$_st name-runs-into-the-next-column" ;; esac
  ! grep -q -i 'not available' "$_so.user.err" || _st="$_st says-rctl-is-not-available"
  # 1.1.172: and nothing of the jail's own is run to find its interface
  ! grep -q 'ifconfig: No such file' "$_so.user.err" || _st="$_st runs-the-jails-own-ifconfig"
  grep -q 'memoryuse  *50%' "$_so.press.out" && grep -q 'maxproc  *7%' "$_so.press.out" || _st="$_st no-pressure"
  grep -q '"memoryuse":268435456' "$_so.json.out" || _st="$_st json-has-no-usage"
  [ "$(grep -c . "$_so.json.out")" = 1 ] || _sbad="$_sbad json-is-not-one-line"
  # which way it asked: crated (uid 0) by the jail's name, and not rctl(8) itself
  _n=$(grep -c -v '^0 ' "$_sl.user") || true
  [ "$_n" = 0 ] || _st="$_st asked-rctl-itself:$_n-times"
  _bad=$(grep '^0 ' "$_sl.user" | grep -c -v " jail:$_sn\$") || true
  [ "$_bad" = 0 ] || _sbad="$_sbad crated-asked-for-another-subject"

  [ -z "$_sbad" ] || fail "crate stats as the jail's owner:$_sbad${_st:+; bugs:$_st}"
  if [ -n "$_st" ]; then
    vulnerable statsuser "crate stats as the jail's owner:$_st"
  else
    fixed statsuser
  fi
}

# rctlname <jid>: 1.1.141 — crate(1) and crated read a jail's rctl rules
# and usage by the jail's name, the key the kernel keeps them on. Up to
# 1.1.140 crate info / stats / retune, crate run's own readings, the
# control socket and the HTTP API (and crate top / inspect without
# crated) asked rctl(8) for jail:<jid>, which reads nothing of a jail made
# through privops (<spec>_pid<N>). racct is off in this VM, so rctl(8)
# reads nothing either way: a recorder stands in for /usr/bin/rctl while
# root's crate info and crate stats look at the tenant's running jail,
# and the check looks at the subjects they asked for.
rctlname() {
  _rn=$(jls -j "$1" name)
  _rlog=$D/user/rctl.argv
  say "the rctl subjects of crate info / stats for jail $1 ($_rn)"
  [ "$_rn" != "$1" ] || fail "jail $1 is named by its jid: the check cannot tell"
  rm -f "$_rlog"
  sudo -n mv /usr/bin/rctl /usr/bin/rctl.smoke
  printf '#!/bin/sh\necho "$*" >> %s\nexec /usr/bin/rctl.smoke "$@"\n' "$_rlog" |
    sudo -n tee /usr/bin/rctl > /dev/null
  sudo -n chmod 0555 /usr/bin/rctl
  sudo -n /usr/local/bin/crate info "$_rn" > "$D/user/info.out" 2>&1 || true
  sudo -n /usr/local/bin/crate stats "$_rn" > "$D/user/stats.out" 2>&1 || true
  sudo -n mv /usr/bin/rctl.smoke /usr/bin/rctl
  sed 's/^/  rctl /' "$_rlog" 2> /dev/null || true
  _subj=$(grep -o 'jail:[^ :]*' "$_rlog" 2> /dev/null | sort -u | tr '\n' ' ')
  echo "subjects asked for: ${_subj:-none}"
  [ -n "$_subj" ] || { cat "$D/user/info.out" "$D/user/stats.out"; fail "crate info / stats asked rctl(8) for nothing"; }
  _rbad= _rtook=
  for _s in $_subj; do
    case "$_s" in
    "jail:$_rn") ;;
    "jail:$1")   _rtook="$_rtook $_s" ;;
    *)           _rbad="$_rbad $_s" ;;
    esac
  done
  [ -z "$_rbad" ] || fail "crate info / stats asked rctl(8) for another jail:$_rbad"
  if [ -n "$_rtook" ]; then
    vulnerable rctlname "crate info / stats read jail $_rn by its jid:$_rtook"
  else
    fixed rctlname
  fi
}

# jailconf: 1.1.142 — removing a tenant's jail reads no /etc/jail.conf.
# Up to 1.1.141 destroy_jail without force ran `jail -r NAME`, and jail(8)
# loads /etc/jail.conf for -r: a running jail named like an entry there
# was stopped as that entry — its exec.prestop and exec.poststop ran on
# the host, its mounts were unmounted, its addresses taken off the host's
# interfaces. A tenant names its jails. For the check root puts an entry
# smokejc with two marking hooks in /etc/jail.conf; as the tenant, through
# privops-req, in its tree: create_jail smokejc, then destroy_jail.
jailconf() {
  _t=/var/run/crate/$(id -u)/jailconf-smoke _jc=/etc/jail.conf _jm=$D/user/jailconf
  say "destroy_jail of $(id -un)'s jail smokejc, with an entry smokejc in $_jc"
  rm -f "$_jm.prestop" "$_jm.poststop"
  _jkeep=
  if sudo -n test -e "$_jc"; then _jkeep=$D/jail.conf.smoke; sudo -n cp -p "$_jc" "$_jkeep"; fi
  printf 'smokejc {\n    exec.prestop = "touch %s.prestop";\n    exec.poststop = "touch %s.poststop";\n}\n' \
    "$_jm" "$_jm" | sudo -n tee -a "$_jc" > /dev/null
  mkdir -p "$_t/j"
  _r=$(req verb=create_jail name=smokejc path="$_t/j")
  echo "create_jail smokejc: $_r"
  _d=
  [ "$(st "$_r")" != 200 ] || { _d=$(req verb=destroy_jail name=smokejc); echo "destroy_jail smokejc: $_d"; }
  if [ -n "$_jkeep" ]; then sudo -n mv "$_jkeep" "$_jc"; else sudo -n rm -f "$_jc"; fi
  rm -r "$_t"
  [ "$(st "$_r")" = 200 ] || fail "create_jail smokejc from $(id -un): $_r"
  [ "$(st "$_d")" = 200 ] || fail "destroy_jail smokejc from $(id -un): $_d"
  ! jls -j smokejc > /dev/null 2>&1 || fail "smokejc is still there after destroy_jail"
  _jran=
  for _h in prestop poststop; do [ ! -e "$_jm.$_h" ] || _jran="$_jran exec.$_h"; done
  rm -f "$_jm.prestop" "$_jm.poststop"
  if [ -n "$_jran" ]; then
    vulnerable jailconf "removing $(id -un)'s jail smokejc ran $_jc's entry smokejc:$_jran"
  else
    fixed jailconf
  fi
}

# http <verb> <json>: the admin's privops request — POST
# /api/v1/privops/<verb> on crated's unix socket, as root — "<status> <body>"
http() { post "/api/v1/privops/$1" "$2"; }
# post <path> <json>: the same for any path of crated's API
post() {
  _hb=$2
  _ho=$(printf 'POST %s HTTP/1.0\r\nHost: crated\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %s\r\n\r\n%s' \
          "$1" "${#_hb}" "$_hb" | sudo -n timeout 30 nc -U /var/run/crate/crated.sock | tr -d '\r') || true
  echo "$(printf '%s\n' "$_ho" | awk 'NR == 1 { print $2 }') $(printf '%s\n' "$_ho" | sed '1,/^$/d' | tr '\n' ' ')"
}

# stopagain: 1.1.159 — `crate stop` ends a container with a restart policy.
# Up to 1.1.158 `crate run` knew a stop by the exit code alone, 130 or 143:
# a command that handled SIGTERM and exited with something else, or had to
# be killed, was started again; one that exited with 143 by itself was not;
# between two starts `crate stop` found nothing to stop. `crate restart`
# exited with 0 whatever the command gave. And POST .../stop of the API ran
# the jail's own /bin/kill, which a crate seldom has: it stopped nothing
# and answered "stopped".
# seven: exits with 7 on SIGTERM; again, pause: a script after `--`
stopagain() {
  _at= _abad= _ar=/var/run/crate/$(id -u) _ao=$D/user/again.log
  say "crate stop and the restart policy, as $(id -un)"
  if [ "$(id -u)" = 0 ]; then
    _ao=$D/again.log
    mkdir -p "$D/again"
    tar -cf "$D/again/rest.tar" --exclude '*+CRATE.SPEC' "@$D/$NAME.crate"
    for _c in seven again pause; do
      { echo "run:"
        if [ "$_c" = seven ]; then
          echo "    command: \"/bin/sh -c 'trap \\\"exit 7\\\" TERM; echo xran; /bin/sleep 600; exit 1'\""
        else
          echo "    command: \"/bin/sh -c 'echo xran; eval \\\"\$0\\\"'\""
        fi
        echo "restart:"
        echo "    policy: always"
        case "$_c" in
        seven) echo "    max_retries: 1"; echo "    delay: 1" ;;
        again) echo "    max_retries: 2"; echo "    delay: 1" ;;
        pause) echo "    max_retries: 2"; echo "    delay: 40" ;;
        esac
      } > "$D/again/+CRATE.SPEC"
      cat "$D/again/+CRATE.SPEC"
      tar -cJf "$D/$_c.crate" "@$D/again/rest.tar" -C "$D/again" +CRATE.SPEC
      chmod 0644 "$D/$_c.crate"
    done
    rm -rf "$D/again"
  fi
  aran() { _an=$(grep -c "^xran" "$_ao") || true; [ "$_an" -ge "$1" ]; }
  # aback: the run ended, or its command was started again
  aback() { gone "$_apid" || aran 2; }
  # arun <crate> [<script>]: crate run in the background: _apid; J, its jail
  arun() {
    _ac=$1
    : > "$_ao"
    if [ $# -gt 1 ]; then
      crate run -f "$D/$1.crate" -- "$2" > "$_ao" 2>&1 < /dev/null &
    else
      crate run -f "$D/$1.crate" > "$_ao" 2>&1 < /dev/null &
    fi
    _apid=$!
    waitfor 60 aran 1 || { cat "$_ao"; fail "the command of $1 did not start"; }
  }
  # aend: _arc, what the run exits with; what the old code starts again is
  # stopped again
  aend() {
    _ai=60
    until gone "$_apid"; do
      _ai=$((_ai - 1))
      [ "$_ai" -gt 0 ] || { cat "$_ao"; fail "crate run of $_ac ($_apid) does not end"; }
      ! findjail "$_ar/jail-$_ac-" || crate stop -t 1 "$J" > /dev/null 2>&1 || true
      sleep 1
    done
    _arc=0; wait "$_apid" || _arc=$?
  }
  # averdict <case>: after a stop — the run has to end, its command run once
  averdict() {
    waitfor 40 aback || { cat "$_ao"; fail "$1: crate run of $_ac neither ended nor went on"; }
    aran 1; _aonce=$_an
    aend
    echo "$1: the command ran $_aonce time(s) after one stop, crate run exited with $_arc"
    [ "$_aonce" = 1 ] || _at="$_at $1"
  }

  # the command handles SIGTERM and exits with 7
  arun seven
  crate stop seven || fail "crate stop seven"
  averdict handled
  [ "$_aonce" != 1 ] || [ "$_arc" = 7 ] || _abad="$_abad handled-exits-$_arc"

  # it ignores SIGTERM and is killed
  arun again 'trap "" TERM; while :; do /bin/sleep 1; done'
  crate stop -t 2 again || fail "crate stop again"
  averdict killed

  # between two starts
  arun pause 'exit 3'
  waitfor 30 grep -q "restarting container" "$_ao" || { cat "$_ao"; fail "pause was not started again"; }
  _asrc=0
  crate stop pause || _asrc=$?
  echo "crate stop between two starts: exit $_asrc"
  if [ "$_asrc" != 0 ]; then
    _at="$_at between"
    kill "$_apid"
  else
    waitfor 20 gone "$_apid" || _abad="$_abad between-goes-on"
  fi
  aend

  if [ "$(id -u)" = 0 ]; then
    # 143 of the command's own is no stop
    arun again 'exit 143'
    waitfor 60 gone "$_apid" || { cat "$_ao"; fail "crate run of again does not end"; }
    aend; aran 1
    echo "own 143: the command ran $_an time(s), crate run exited with $_arc"
    case "$_an" in
    3) [ "$_arc" = 143 ] || _abad="$_abad own-143-exits-$_arc" ;;
    1) _at="$_at own-143" ;;
    *) _abad="$_abad own-143-ran-$_an" ;;
    esac

    # crate restart: the old run ends, the new one says how it ended
    arun seven
    _aold=$_apid _aolog=$_ao _ao=$D/again2.log
    : > "$_ao"
    crate restart seven > "$_ao" 2>&1 < /dev/null &
    _apid=$! _ac=seven
    waitfor 60 aran 1 || { cat "$_ao"; fail "crate restart seven did not start it"; }
    # the old run's, started again by the old code: 1 s after its teardown
    if waitfor 15 gone "$_aold"; then
      wait "$_aold" || true
    else
      _at="$_at two-after-restart"
    fi
    findjail "$_ar/jail-seven-" || fail "no jail of seven after crate restart"
    while findjail "$_ar/jail-seven-"; do
      crate stop "$J" > /dev/null || true
      sleep 3
    done
    aend
    echo "crate restart exited with $_arc"
    case "$_arc" in
    7) ;;
    0) _at="$_at restart-exits-0" ;;
    *) _abad="$_abad restart-exits-$_arc" ;;
    esac
    waitfor 30 gone "$_aold" || fail "the first crate run of seven ($_aold) does not end"
    _ao=$_aolog
  else
    # crated's API stops it
    sudo -n true 2> /dev/null || fail "the stopagain check needs sudo -n for the HTTP side"
    arun seven
    _h=$(post /api/v1/containers/seven/stop '{}')
    echo "POST /api/v1/containers/seven/stop: $_h"
    [ "$(st "$_h")" = 200 ] || fail "POST .../stop: $_h"
    waitfor 5 aback || true
    if findjail "$_ar/jail-seven-" && ! gone "$_apid" && aran 1 && [ "$_an" = 1 ]; then
      _at="$_at API-stopped-nothing"
      crate stop "$J" > /dev/null || true
    fi
    averdict by-API
  fi

  # shellcheck disable=SC2012
  _al=$(ls "$_ar" 2> /dev/null | grep '^jail-.*\.restart$' || true)
  [ -z "$_al" ] || _abad="$_abad left:$_al"
  [ -z "$_abad" ] || fail "crate stop and the restart policy:$_abad${_at:+; bugs:$_at}"
  if [ -n "$_at" ]; then
    vulnerable stopagain "crate stop and the restart policy:$_at"
  else
    fixed stopagain
  fi
}

# retunedec: 1.1.160 — an amount with a fraction (`memoryuse=1.5G`) reaches
# rctl(8) in digits. crate's own check takes a fraction, rctl(8) does not
# ("invalid numeric value"): the limit of a spec that `crate validate`
# passed was refused when the container started. racct is off in this VM:
# a stand-in for /usr/bin/rctl notes what crate asks for, and rctl(8)
# itself is asked what it makes of the fraction. Root, before crated runs.
retunedec() {
  _rl=$D/retune.argv _rt= _rbad=
  say "crate retune with a fraction in the amount"
  crate run -f "$D/exits.crate" -- 'exec /bin/sleep 300' > "$D/retune.run.log" 2>&1 < /dev/null &
  _rpid=$!
  waitfor 60 findjail /var/run/crate/0/jail-exits- || { cat "$D/retune.run.log"; fail "no jail of exits.crate"; }
  _rn=$(jls -j "$J" name)
  rm -f "$_rl"
  mv /usr/bin/rctl /usr/bin/rctl.smoke
  printf '#!/bin/sh\necho "$*" >> %s\nexec /usr/bin/rctl.smoke "$@"\n' "$_rl" > /usr/bin/rctl
  chmod 0555 /usr/bin/rctl
  _rrc=0
  crate retune "$J" --rctl memoryuse=1.5G > "$D/retune.log" 2>&1 || _rrc=$?
  mv /usr/bin/rctl.smoke /usr/bin/rctl
  echo "crate retune $J --rctl memoryuse=1.5G: exit $_rrc"
  sed 's/^/  /' "$D/retune.log"
  sed 's/^/  rctl /' "$_rl" 2> /dev/null || true
  _rreal=$(rctl -a "jail:$_rn:memoryuse:deny=1.5G" 2>&1) || true
  echo "rctl -a jail:$_rn:memoryuse:deny=1.5G: $_rreal"
  rctl -r "jail:$_rn:memoryuse" > /dev/null 2>&1 || true
  if grep -q "^-a jail:$_rn:memoryuse:deny=1610612736\$" "$_rl" 2> /dev/null; then
    :
  elif grep -q "^-a jail:$_rn:memoryuse:deny=1\.5G\$" "$_rl" 2> /dev/null; then
    case "$_rreal" in
    *'invalid numeric value'*) _rt="$_rt rctl-got-1.5G" ;;
    *) echo "rctl(8) takes the fraction here" ;;
    esac
  else
    _rbad="$_rbad asked-rctl-for-something-else"
  fi
  # an amount no int64 holds
  cat > "$D/retune.yml" <<'EOF'
base:
    keep:
        - /bin/sh
run:
    command: /bin/sh
limits:
    memoryuse: 99999999999T
EOF
  _rv=0
  crate validate "$D/retune.yml" > "$D/retune.log" 2>&1 || _rv=$?
  echo "crate validate, memoryuse: 99999999999T: exit $_rv: $(tail -n 1 "$D/retune.log")"
  [ "$_rv" != 0 ] || _rt="$_rt validate-passes-99999999999T"
  sed -i '' 's/99999999999T/1.5G/' "$D/retune.yml"
  crate validate "$D/retune.yml" > "$D/retune.log" 2>&1 || { cat "$D/retune.log"; _rbad="$_rbad validate-refuses-1.5G"; }
  crate stop "$J" > /dev/null || true
  wait "$_rpid" || true
  [ -z "$_rbad" ] || fail "crate retune with a fraction:$_rbad${_rt:+; bugs:$_rt}"
  if [ -n "$_rt" ]; then
    vulnerable retunedec "crate retune with a fraction:$_rt"
  else
    fixed retunedec
  fi
}

# macrules: 1.1.176 — the mac_bsdextended rules of a spec
# (security_advanced/mac_bsdextended) are of the container's jail and go
# with it. They went to ugidfw(8) as written, before the jail existed:
# with no jail in them — of every process of the host — and they stayed
# after the run (the removal looked for "jailid <jid>", and took a line's
# place in `ugidfw list` for the rule's number). Here the operator has
# rules of their own around a free slot, and the spec's rule keeps nobody
# (uid 65534) from writing to root's files: in the jail that holds, on the
# host it must not, and after the run the operator's two rules are what
# is left. A rule that names a jail itself, or negates its whole subject,
# is refused. ugidfw(8) exits with 0 whatever it did: a rule it refused
# was a container that ran without it, and so was every rule of a run
# without root ("Operation not permitted", and on with the command). Now
# crate looks whether the rule is there, and without root says up front
# that the rules need it. mac_bsdextended is loaded here and stays loaded.
macrules() {
  say "mac_bsdextended rules of a spec, as $(id -un)"
  if [ "$(id -u)" != 0 ]; then
    [ -s "$D/mac.crate" ] || fail "the macrules check needs mac.crate (the root phase makes it)"
    _mrc=0
    crate run -f "$D/mac.crate" -- 'exit 0' > "$D/user/mac.log" 2>&1 < /dev/null || _mrc=$?
    echo "crate run -f mac.crate: exit $_mrc"
    tail -n 6 "$D/user/mac.log" | sed 's/^/  | /'
    sudo -n ugidfw list > "$D/user/mac.list" 2>&1 || true
    if grep -Eq 'uid (65534|nobody) ' "$D/user/mac.list"; then
      cat "$D/user/mac.list"; fail "a rule is left by the run without root"
    fi
    _mt=
    ! grep -q '^xran' "$D/user/mac.log" || _mt="$_mt the-command-runs-without-the-specs-rules"
    [ "$_mrc" != 0 ] || _mt="$_mt exit-0"
    grep -q 'mac_bsdextended needs root' "$D/user/mac.log" || _mt="$_mt no-word-that-the-rules-need-root"
    if [ -n "$_mt" ]; then
      vulnerable macrules "crate run with mac_bsdextended rules, without root:$_mt"
    else
      fixed macrules
    fi
    return 0
  fi
  _mt= _mbad= _mo=$D/mac.log _mh=/tmp/smoke-macf
  kldstat -q -m mac_bsdextended || kldload mac_bsdextended || fail "mac_bsdextended does not load here"
  rm -rf "$D/mac"; mkdir -p "$D/mac"
  tar -cf "$D/mac/rest.tar" --exclude '*+CRATE.SPEC' "@$D/$NAME.crate"
  # mac.crate: nobody may not write root's files; macbad.crate: a rule
  # crate has nothing against and ugidfw(8) refuses (no mode is "q")
  for _c in mac macbad; do
    _r="subject uid 65534 object uid 0 mode rsx"
    [ "$_c" = mac ] || _r="subject uid 60002 object uid 60004 mode q"
    cat > "$D/mac/+CRATE.SPEC" <<EOF
run:
    command: "/bin/sh -c 'echo xran; eval \\"\$0\\"'"
security_advanced:
    mac_bsdextended:
        - "$_r"
EOF
    tar -cJf "$D/$_c.crate" "@$D/mac/rest.tar" -C "$D/mac" +CRATE.SPEC
    chmod 0644 "$D/$_c.crate"
  done
  # mslots <pattern>: the slots of the rules that match
  mslots() { ugidfw list | awk -v p="$1" '$2 == "subject" && $0 ~ p { print $1 }'; }
  mclean() {
    for _s in $(mslots 'uid (6000[1-4]|65534|nobody) '); do ugidfw remove "$_s" > /dev/null 2>&1 || true; done
    rm -f "$_mh"
  }
  mclean
  # the operator's rules: three, the middle one removed — a free slot
  # between two that are taken. They are of uids nobody has.
  for _u in 60001 60002 60003; do
    ugidfw add subject uid "$_u" object uid 60004 mode n > /dev/null || { mclean; fail "ugidfw add does not work here"; }
  done
  ugidfw remove "$(mslots 'uid 60002 ')" > /dev/null
  echo "ugidfw list before the run:"; ugidfw list | sed 's/^/  /'
  : > "$_mh"; chmod 0666 "$_mh"
  crate run -f "$D/mac.crate" -- 'exec /bin/sleep 300' > "$_mo" 2>&1 < /dev/null &
  _mpid=$!
  if ! waitfor 60 findjail /var/run/crate/0/jail-mac- || ! waitfor 30 logged "$_mo" '^xran'; then
    cat "$_mo"; kill "$_mpid" 2> /dev/null || true; mclean; fail "no jail of mac.crate"
  fi
  ugidfw list > "$_mo.during" 2>&1 || true
  echo "ugidfw list with jail $J running:"; sed 's/^/  /' "$_mo.during"
  _ml=$(grep -E 'uid (65534|nobody) ' "$_mo.during") || _ml=
  [ -n "$_ml" ] || _mbad="$_mbad no-rule-of-the-spec"
  case "$_ml" in
  *" jailid $J object "*) ;;
  *) _mt="$_mt the-rule-names-no-jail" ;;
  esac
  # nobody in the jail: its own file is its to write, root's is not
  ls -ld "$P" | sed 's/^/  /'
  : > "$P/macf"; chmod 0666 "$P/macf"
  : > "$P/macg"; chown 65534 "$P/macg"
  _jo=0; jexec -u nobody "$J" /bin/sh -c 'echo x >> /macg' > "$_mo.jg" 2>&1 || _jo=$?
  _jr=0; jexec -u nobody "$J" /bin/sh -c 'echo x >> /macf' > "$_mo.jf" 2>&1 || _jr=$?
  # and on the host root's file (mode 0666) is nobody's to write as ever
  _hr=0; chroot -u nobody / /bin/sh -c "echo x >> $_mh" > "$_mo.hf" 2>&1 || _hr=$?
  echo "in the jail, nobody writes its own file: exit $_jo $(cat "$_mo.jg"); root's: exit $_jr $(cat "$_mo.jf")"
  echo "on the host, nobody writes root's file: exit $_hr $(cat "$_mo.hf")"
  [ "$_jo" = 0 ] || _mbad="$_mbad nobody-cannot-write-its-own-file-in-the-jail"
  [ "$_jr" != 0 ] || _mbad="$_mbad the-rule-does-not-hold-in-the-jail"
  [ "$_hr" = 0 ] || _mt="$_mt the-host-is-under-the-jails-rule"
  crate stop "$J" > /dev/null || true
  wait "$_mpid" || true
  ugidfw list > "$_mo.after" 2>&1 || true
  echo "ugidfw list after the run:"; sed 's/^/  /' "$_mo.after"
  ! grep -Eq 'uid (65534|nobody) ' "$_mo.after" || _mt="$_mt the-rule-stays-after-the-run"
  grep -q 'uid 60001 ' "$_mo.after" && grep -q 'uid 60003 ' "$_mo.after" || _mbad="$_mbad an-operators-rule-is-gone"
  mclean
  # a rule ugidfw(8) refuses: the container does not run without it
  _mrc=0
  crate run -f "$D/macbad.crate" -- 'exit 0' > "$_mo.bad" 2>&1 < /dev/null || _mrc=$?
  echo "crate run -f macbad.crate (mode q): exit $_mrc"
  tail -n 4 "$_mo.bad" | sed 's/^/  | /'
  ! grep -q '^xran' "$_mo.bad" || _mt="$_mt the-command-runs-without-the-rule-ugidfw-refused"
  [ "$_mrc" != 0 ] || _mt="$_mt a-refused-rule-is-exit-0"
  ! findjail /var/run/crate/0/jail-macbad- || _mbad="$_mbad a-jail-of-macbad-is-left"
  [ -z "$(mslots 'uid 6000[1-4] ')" ] || { ugidfw list; _mbad="$_mbad a-rule-is-left-after-macbad"; }
  mclean
  # rules crate cannot hold to the jail. Of a uid nobody has and of files
  # nobody owns: where they are taken, they do nothing.
  for _c in jailid not; do
    _r="subject uid 60001 jailid 1 object uid 60004 mode n"
    [ "$_c" = jailid ] || _r="subject not uid 60001 object uid 60004 mode n"
    { cat "$D/$NAME.yml"; printf 'security_advanced:\n    mac_bsdextended:\n        - "%s"\n' "$_r"; } > "$D/mac/$_c.yml"
    _mv=0
    crate validate "$D/mac/$_c.yml" > "$D/mac/$_c.log" 2>&1 || _mv=$?
    echo "crate validate, \"$_r\": exit $_mv: $(grep -i 'mac_bsdextended' "$D/mac/$_c.log" | tail -n 1)"
    [ "$_mv" != 0 ] || _mt="$_mt validate-passes-a-rule-with-$_c"
  done
  rm -rf "$D/mac"
  [ -z "$_mbad" ] || fail "mac_bsdextended rules of a spec:$_mbad${_mt:+; bugs:$_mt}"
  if [ -n "$_mt" ]; then
    vulnerable macrules "mac_bsdextended rules of a spec:$_mt"
  else
    fixed macrules
  fi
}

# throttle: 1.1.160 — `crate throttle` checks all it was given before it
# changes anything, and --clear goes with --show and with rates. Up to
# 1.1.159 `--clear --show` cleared and then failed ("at least one of
# --ingress…"), `--clear --ingress R` cleared and set nothing, a value
# crate refuses was refused after the clear, and one ipfw(8) refuses after
# the old limit was gone. ipfw(8) was handed what it reads otherwise:
# 1.5Mbit/s was 1 bit/s, a bare number bit/s (crate's is bytes/s), a queue
# of 1MB one slot, a burst of 1.5MB refused. dummynet was not loaded.
# Root's NAT-mode jail (the crate of outbound), ipfw loaded by dataplane;
# root with sudo -n.
throttle() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/throttle.log _log=/var/log/crate/smokenet/console.log
  say "crate throttle on root's NAT-mode jail"
  sudo -n true 2> /dev/null || fail "the throttle check needs sudo -n"
  [ -s "$_u/smokenet.crate" ] || fail "the throttle check needs smokenet.crate (outbound makes it)"
  kldstat -q -m ipfw || fail "the throttle check needs ipfw (dataplane loads it)"
  sudo -n rm -f "$_log"
  nohup sudo -n crate run --var OUT=none -f "$_u/smokenet.crate" > "$_u/throttle.run.log" 2>&1 &
  _tpid=$!
  waitfor 60 findjail /var/run/crate/0/jail-smokenet- && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
    { cat "$_u/throttle.run.log"; fail "crate run of smokenet as root"; }
  _pi=$((10000 + 2 * J))
  _pe=$((_pi + 1))
  _ri=$_pi _re=$_pe   # 1.1.162: a bind is told by its pipe; the binds share a rule number
  # pipe <id>: its line of `ipfw pipe show` ("10050:  10.000 Mbit/s    0 ms burst 0")
  pipe() { sudo -n ipfw pipe show 2> /dev/null | grep "^0*$1:"; }
  bound() { sudo -n ipfw list 2> /dev/null | grep -q "^[0-9]* pipe $1 "; }
  state() {
    echo "  ingress: $(pipe "$_pi" || echo none)$(bound "$_ri" || echo ', not bound')"
    echo "  egress:  $(pipe "$_pe" || echo none)$(bound "$_re" || echo ', not bound')"
  }
  thr() {
    _trc=0
    sudo -n crate throttle "$J" "$@" > "$_tl" 2>&1 || _trc=$?
    echo "crate throttle $J $*: exit $_trc"
    sed 's/^/  | /' "$_tl"
    state
  }
  both() {
    thr --ingress 10Mbit/s --egress 5Mbit/s
    [ "$_trc" = 0 ] && pipe "$_pi" > /dev/null && pipe "$_pe" > /dev/null && bound "$_ri" && bound "$_re" ||
      fail "crate throttle --ingress 10Mbit/s --egress 5Mbit/s set no pipes"
  }

  # dummynet is crate's to load
  if kldstat -q -m dummynet; then
    echo "dummynet is loaded"
    both
  else
    thr --ingress 10Mbit/s --egress 5Mbit/s
    if [ "$_trc" != 0 ]; then
      _tt="$_tt dummynet-not-loaded"
      sudo -n kldload dummynet
    fi
    both
  fi

  thr --show
  [ "$_trc" = 0 ] || _tbad="$_tbad show:$_trc"
  # 1.1.165: --show says what binds each pipe, and -j gives it to a script
  grep -q "bound by rule [0-9]*: .* out xmit " "$_tl" && grep -q "bound by rule [0-9]*: .* in recv " "$_tl" ||
    _tt="$_tt show-does-not-say-what-binds"
  thr --show -j
  if [ "$_trc" != 0 ]; then
    _tt="$_tt show-has-no-json"
  else
    _js=$(grep '^{' "$_tl") || _js=
    [ "$(printf '%s\n' "$_js" | wc -l)" -eq 1 ] || _tbad="$_tbad json-is-not-one-line"
    has() { case "$_js" in *"$2"*) ;; *) _tbad="$_tbad json-lacks-$1" ;; esac; }
    has jid "\"jid\":$J,"
    has ingress-pipe "\"ingress\":{\"pipe\":$_pi,\"configured\":true,\"rate\":\"10.000 Mbit/s\",\"rate_bps\":10000000,"
    has egress-pipe "\"egress\":{\"pipe\":$_pe,\"configured\":true,\"rate\":\"5.000 Mbit/s\",\"rate_bps\":5000000,"
    has queue '"queue":"50 sl."'
    has ingress-bind 'ip from any to any out xmit epair'
    has egress-bind 'ip from any to any in recv epair'
    has bind-counters '","packets":'
    [ "$(grep -vc '^{' "$_tl")" = 0 ] || _tbad="$_tbad json-with-other-lines"
  fi

  thr --clear --show
  if pipe "$_pi" > /dev/null || pipe "$_pe" > /dev/null || bound "$_ri" || bound "$_re"; then
    _tbad="$_tbad clear-show-cleared-nothing"
  fi
  [ "$_trc" = 0 ] || _tt="$_tt clear-show-fails"
  # nothing set: the JSON says so, and -j without --show is refused
  thr --show -j
  if [ "$_trc" = 0 ]; then
    grep -q "\"ingress\":{\"pipe\":$_pi,\"configured\":false,\"binds\":\[\]}" "$_tl" || _tbad="$_tbad json-of-no-throttle"
  fi
  thr -j
  [ "$_trc" != 0 ] || _tbad="$_tbad -j-alone-accepted"

  both
  thr --clear --ingress 1Mbit/s
  [ "$_trc" = 0 ] || _tbad="$_tbad clear-ingress:$_trc"
  ! pipe "$_pe" > /dev/null || _tbad="$_tbad clear-left-egress"
  if pipe "$_pi" > /dev/null && bound "$_ri"; then
    pipe "$_pi" | grep -q ' 1\.000 Mbit/s' || _tbad="$_tbad clear-ingress-is-not-1Mbit/s"
  else
    _tt="$_tt clear-sets-no-rate"
  fi

  both
  thr --clear --show --ingress 10Xbit/s
  [ "$_trc" != 0 ] || _tbad="$_tbad took-10Xbit/s"
  pipe "$_pi" > /dev/null && pipe "$_pe" > /dev/null || _tt="$_tt cleared-then-refused"

  # what ipfw(8) is handed: fractions, a bare number, sizes
  both
  thr --ingress 1.5Mbit/s
  if [ "$_trc" = 0 ]; then
    pipe "$_pi" | grep -q ' 1\.500 Mbit/s' || _tt="$_tt 1.5Mbit/s-is-not"
  else
    _tbad="$_tbad 1.5Mbit/s:$_trc"
  fi
  thr --ingress 125000
  [ "$_trc" = 0 ] || _tbad="$_tbad 125000:$_trc"
  pipe "$_pi" | grep -q ' 1\.000 Mbit/s' || _tt="$_tt 125000-is-not-bytes/s"
  both
  thr --ingress 10Mbit/s --ingress-burst 1.5MB
  if [ "$_trc" = 0 ]; then
    pipe "$_pi" | grep -q 'burst 1572864' || _tbad="$_tbad burst-1.5MB-is-not"
  else
    pipe "$_pi" > /dev/null && _tbad="$_tbad burst-1.5MB:$_trc" || _tt="$_tt burst-1.5MB-drops-the-limit"
  fi
  thr --ingress 10Mbit/s --ingress-burst 1MB
  [ "$_trc" = 0 ] && pipe "$_pi" | grep -q 'burst 1048576' || _tbad="$_tbad burst-1MB"
  # queue <value> <what ipfw shows>: the egress pipe's queue
  queue() {
    both
    thr --egress 5Mbit/s --queue "$1"
    _tq=$(sudo -n ipfw pipe show "$_pe" 2>&1 | awk '/^q/ { print $2, $3 }')
    echo "  queue: ${_tq:-none}"
    [ "$_trc" = 0 ] || _tbad="$_tbad queue-$1:$_trc"
  }
  queue 100
  [ "$_tq" = "100 sl." ] || _tbad="$_tbad queue-100-is-$_tq"
  queue 100KB
  [ "$_tq" = "100 KB" ] || _tbad="$_tbad queue-100KB-is-$_tq"
  queue 1MB
  case "$_tq" in
  '1024 KB') ;;
  '1 sl.')   _tt="$_tt queue-1MB-is-1-slot" ;;
  *)         _tbad="$_tbad queue-1MB-is-$_tq" ;;
  esac
  queue 0.5MB
  case "$_tq" in
  '512 KB') ;;
  '0 sl.' | '1 sl.' | '50 sl.') _tt="$_tt queue-0.5MB-is-slots" ;;
  *)        _tbad="$_tbad queue-0.5MB-is-$_tq" ;;
  esac
  # the command again replaces what was set: no queue, no burst of before
  thr --ingress 10Mbit/s --ingress-burst 1MB
  both
  _tq=$(sudo -n ipfw pipe show "$_pe" 2>&1 | awk '/^q/ { print $2, $3 }')
  echo "  queue: ${_tq:-none}"
  [ "$_tq" = "50 sl." ] || _tbad="$_tbad old-queue-stays:$_tq"
  pipe "$_pi" | grep -q 'burst 0 *$' || _tbad="$_tbad old-burst-stays"
  # what ipfw(8) refuses (500 slots: net.inet.ip.dummynet.pipe_slot_limit
  # is 100) leaves the limit that was there
  both
  thr --egress 2Mbit/s --queue 500
  [ "$_trc" != 0 ] || _tbad="$_tbad took-500-slots"
  if pipe "$_pe" | grep -q ' 5\.000 Mbit/s' && bound "$_re"; then
    :
  elif pipe "$_pe" > /dev/null; then
    _tbad="$_tbad refused-and-changed"
  else
    _tt="$_tt refused-by-ipfw-drops-the-limit"
  fi

  thr --clear
  [ "$_trc" = 0 ] || _tbad="$_tbad clear:$_trc"
  if pipe "$_pi" > /dev/null || pipe "$_pe" > /dev/null || bound "$_ri" || bound "$_re"; then
    _tbad="$_tbad clear-left-something"
  fi
  thr --show
  [ "$_trc" = 0 ] || _tbad="$_tbad show-of-none:$_trc"
  [ "$(grep -c 'no pipe configured' "$_tl")" = 2 ] || _tt="$_tt show-of-none-says-nothing"
  thr
  [ "$_trc" != 0 ] || _tbad="$_tbad took-nothing-to-do"

  sudo -n crate stop "$J" > /dev/null || true
  waitfor 60 gone "$_tpid" || fail "crate run of smokenet ($_tpid) still running after crate stop"
  [ -z "$_tbad" ] || fail "crate throttle:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable throttle "crate throttle:$_tt"
  else
    fixed throttle
  fi
}

# pipesleft: 1.1.161 — a jail's throttle goes with the jail, and `crate
# clean` takes the pipes of jails that are gone. Up to 1.1.160 the bind
# rules and the pipes stayed after `crate stop`: the rules match by the
# name of the host half of the jail's epair, which the next jail gets, so
# that one ran at the limit of a jail that was gone. `crate clean` deleted
# such rules and never the pipes. A pipe some other rule uses is the
# operator's and stays. After throttle (dummynet); root with sudo -n.
pipesleft() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/pipesleft.log _log=/var/log/crate/smokenet/console.log
  say "the throttle of a jail that is stopped"
  kldstat -q -m dummynet || fail "the pipesleft check needs dummynet (throttle loads it)"
  pipe() { sudo -n ipfw pipe show 2> /dev/null | grep "^0*$1:"; }
  # bound <pipe>: the bind rules of that pipe (1.1.162: they share a rule number)
  bound() { sudo -n ipfw list 2> /dev/null | grep "^[0-9]* pipe $1 "; }
  # smokenet <log>: root's NAT-mode jail, throttled; sets J, _tpid, _pi, _pe
  smokenet() {
    sudo -n rm -f "$_log"
    nohup sudo -n crate run --var OUT=none -f "$_u/smokenet.crate" > "$1" 2>&1 &
    _tpid=$!
    waitfor 60 findjail /var/run/crate/0/jail-smokenet- && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
      { cat "$1"; fail "crate run of smokenet as root"; }
    _pi=$((10000 + 2 * J))
    _pe=$((_pi + 1))
    sudo -n crate throttle "$J" --ingress 10Mbit/s --egress 5Mbit/s > "$_tl" 2>&1 ||
      { cat "$_tl"; fail "crate throttle --ingress 10Mbit/s --egress 5Mbit/s"; }
    bound "$_pi" && bound "$_pe" && pipe "$_pi" && pipe "$_pe" ||
      { cat "$_tl"; fail "crate throttle set no pipes"; }
  }
  # stopped: after crate stop, what is left of pipes _pi and _pe
  stopped() {
    sudo -n crate stop "$J" > /dev/null || true
    waitfor 60 gone "$_tpid" || fail "crate run of smokenet ($_tpid) still running after crate stop"
    echo "after crate stop of jid $J:"
    bound "$_pi" || echo "  no bind of pipe $_pi"
    bound "$_pe" || echo "  no bind of pipe $_pe"
    pipe "$_pi" || echo "  no pipe $_pi"
    pipe "$_pe" || echo "  no pipe $_pe"
  }
  smokenet "$_u/pipesleft.run.log"
  stopped
  if bound "$_pi" > /dev/null || bound "$_pe" > /dev/null; then
    _tt="$_tt rules-stay-after-stop"
  fi
  if pipe "$_pi" > /dev/null || pipe "$_pe" > /dev/null; then
    _tt="$_tt pipes-stay-after-stop"
  fi

  # crate clean, beside a throttled jail that runs: what jails that are
  # gone left — jid 4999's pipes, one bound as up to 1.1.161 (29998), one
  # as now (the number the binds share) — and what is not crate's: pipe
  # 19996, used by a rule that is no bind, and a rule of the operator's at
  # the binds' number, which is deleted and put back with them
  smokenet "$_u/pipesleft.run2.log"
  _bn=$(bound "$_pi" | awk '{ print $1; exit }')
  echo "the binds are at rule $_bn"
  sudo -n ipfw pipe 19998 config bw 1Mbit/s
  sudo -n ipfw pipe 19999 config bw 1Mbit/s
  sudo -n ipfw -q add 29998 pipe 19998 ip from any to any out xmit smokenone0
  sudo -n ipfw -q add "$_bn" pipe 19999 ip from any to any in recv smokenone0
  sudo -n ipfw -q add "$_bn" count ip from any to any via smokenone0
  sudo -n ipfw pipe 19996 config bw 1Mbit/s
  sudo -n ipfw -q add 64000 pipe 19996 ip from any to any out xmit smokenone0
  theirs() { sudo -n ipfw list | grep -q "^0*$_bn count ip from any to any via smokenone0"; }
  _was=$(sudo -n ipfw pipe show | grep -c '^[0-9]*:')
  sudo -n crate clean -n > "$_tl" 2>&1 || { cat "$_tl"; fail "crate clean -n"; }
  grep -i 'pipe\|throttle' "$_tl" | sed 's/^/  -n | /'
  [ "$(sudo -n ipfw pipe show | grep -c '^[0-9]*:')" = "$_was" ] && bound 19998 > /dev/null &&
    bound 19999 > /dev/null || _tbad="$_tbad clean-n-deleted"
  sudo -n crate clean > "$_tl" 2>&1 || { cat "$_tl"; fail "crate clean"; }
  grep -i 'pipe\|throttle' "$_tl" | sed 's/^/     | /'
  echo "after crate clean:"
  sudo -n ipfw list | grep -e ' pipe ' -e "^0*$_bn " | sed 's/^/  /'
  sudo -n ipfw pipe show | grep '^[0-9]*:' | sed 's/^/  /'
  ! bound 19998 > /dev/null && ! bound 19999 > /dev/null || _tbad="$_tbad clean-left-a-bind"
  if pipe 19998 > /dev/null || pipe 19999 > /dev/null; then
    _tt="$_tt clean-leaves-pipes"
  fi
  pipe 19996 > /dev/null && bound 19996 > /dev/null || _tbad="$_tbad clean-took-a-pipe-in-use"
  theirs || _tbad="$_tbad clean-took-the-operators-rule"
  bound "$_pi" > /dev/null && bound "$_pe" > /dev/null && pipe "$_pi" > /dev/null && pipe "$_pe" > /dev/null ||
    _tbad="$_tbad clean-took-the-throttle-of-a-jail-that-runs"
  stopped
  ! bound "$_pi" > /dev/null && ! bound "$_pe" > /dev/null || _tbad="$_tbad binds-stay-after-the-second-stop"
  theirs || _tbad="$_tbad stop-took-the-operators-rule"
  sudo -n ipfw -q delete "$_bn" 64000 2> /dev/null || true
  for _p in 19996 19998 19999 "$_pi" "$_pe"; do sudo -n ipfw pipe "$_p" delete 2> /dev/null || true; done

  [ -z "$_tbad" ] || fail "the throttle of a jail that is gone:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable pipesleft "the throttle of a jail that is gone:$_tt"
  else
    fixed pipesleft
  fi
}

# thrpolicy: 1.1.162 — a throttled jail stays behind its firewall, and the
# limit is kept. ipfw's `pipe` ends the pass (net.inet.ip.fw.one_pass=1,
# the default): up to 1.1.161 the binds sat at 20000+2*jid, before crated's
# isolation (30000) and the jail's own OUT rules (50000), so a jail with
# `outbound: none` reached the host once it was throttled, and a per-user
# jail sent with any source address. They are after every rule of crate's
# now (one number, the last of the OUT range). The NAT-mode crate of outbound, as
# root and as the user; then, with `outbound: host`, what 500 KB take at
# 1 Mbit/s each way. After pipesleft (dummynet); root with sudo -n.
thrpolicy() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/thrpolicy.log
  say "a throttled jail and its firewall (one_pass=$(sysctl -n net.inet.ip.fw.one_pass))"
  kldstat -q -m dummynet || fail "the thrpolicy check needs dummynet (throttle loads it)"
  nc -4 -d -l -k 7001 > /dev/null 2>&1 & _h4p=$!
  nc -4 -d -u -l -k 7002 > "$_u/spoof.log" 2> /dev/null & _hup=$!
  # tj <root|user> <list>: one run; J, P, the jail's address _j4, the host's
  # on its epair _h4, the host half _if
  tj() {
    if [ "$1" = root ]; then
      _as="sudo -n" _dir=/var/run/crate/0 _log=/var/log/crate/smokenet/console.log
    else
      _as= _dir=/var/run/crate/$(id -u) _log=/var/run/crate/$(id -u)/logs/smokenet/console.log
    fi
    sudo -n rm -f "$_log"
    # shellcheck disable=SC2086
    nohup $_as crate run --var "OUT=$2" -f "$_u/smokenet.crate" > "$_u/thrpolicy.run.log" 2>&1 &
    _pid=$!
    waitfor 60 findjail "$_dir/jail-smokenet-" && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
      { cat "$_u/thrpolicy.run.log"; fail "crate run with outbound: $2 as $1"; }
    sudo -n cp /rescue/nc "$P/nc"
    _j4=$(sudo -n ifconfig -j "$J" | awk '$1 == "inet" && $2 ~ /^10\./ { print $2; exit }')
    _if=$(route -n get "$_j4" | awk '/interface:/ { print $2 }')
    _h4=$(ifconfig "$_if" | awk '$1 == "inet" { print $2; exit }')
    [ -n "$_j4" ] && [ -n "$_h4" ] || fail "no addresses of jail $J ($_j4, $_h4 on $_if)"
  }
  tjstop() {
    # shellcheck disable=SC2086
    $_as crate stop "$J" > /dev/null
    waitfor 60 nojail "$J" || fail "jail $J still there 60 s after crate stop"
    waitfor 60 gone "$_pid" || fail "crate run ($_pid) still running 60 s after its jail went"
  }
  inj() { sudo -n jexec "$J" "$@"; }
  # the host's port 7001 from the jail
  host() { inj /nc -n -z -w 1 "$_h4" 7001 > /dev/null 2>&1; }
  # spoof <token>: a datagram to the host from an address that is not the jail's
  spoof() {
    echo "$1" | inj /nc -n -u -w 1 -s 10.250.250.250 "$_h4" 7002 > /dev/null 2>&1 || true
    sleep 1
    grep -q -e "$1" "$_u/spoof.log"
  }
  thr() {
    sudo -n crate throttle "$J" "$@" > "$_tl" 2>&1 || { cat "$_tl"; fail "crate throttle $J $*"; }
    sudo -n ipfw list | grep ' pipe ' | sed 's/^/  /'
  }

  for _w in root user; do
    tj "$_w" none
    ! host || _tbad="$_tbad $_w:host-reached-unthrottled"
    if [ "$_w" = user ]; then
      sudo -n ifconfig -j "$J" "${_if%a}b" inet 10.250.250.250/32 alias
      ! spoof "base-$_w" || _tbad="$_tbad user:spoofed-unthrottled"
    fi
    thr --ingress 10Mbit/s --egress 5Mbit/s
    _tw=
    if host; then _tw="$_tw $_w:reaches-the-host"; fi
    if [ "$_w" = user ] && spoof "thr-$_w"; then _tw="$_tw user:sends-as-anyone"; fi
    echo "$_w, outbound: none, throttled (jid $J, $_j4 on $_if):${_tw:- behind its firewall}"
    _tt="$_tt$_tw"
    tjstop
  done

  # the limit: 500 KB at 1 Mbit/s are 4 s
  # took <egress|ingress>: the seconds, in _s
  took() {
    if [ "$1" = egress ]; then
      timeout 40 nc -4 -d -l 7003 > /dev/null 2>&1 & _lp=$!
      sleep 1
      _t0=$(date +%s)
      dd if=/dev/zero bs=1k count=500 2> /dev/null | inj /nc -n -N -w 20 "$_h4" 7003 > /dev/null 2>&1 || true
    else
      sudo -n timeout 40 jexec "$J" /nc -4 -d -l 8090 > /dev/null 2>&1 & _lp=$!
      sleep 1
      _t0=$(date +%s)
      dd if=/dev/zero bs=1k count=500 2> /dev/null | nc -n -N -w 20 "$_j4" 8090 > /dev/null 2>&1 || true
    fi
    wait "$_lp" 2> /dev/null || true
    _s=$(($(date +%s) - _t0))
  }
  tj root host
  host || _tbad="$_tbad host-not-reached-with-outbound-host"
  took egress; _e0=$_s
  took ingress; _i0=$_s
  thr --ingress 1Mbit/s --egress 1Mbit/s
  took egress; _e1=$_s
  took ingress; _i1=$_s
  echo "500 KB, jail to host: $_e0 s, at 1 Mbit/s $_e1 s; host to jail: $_i0 s, at 1 Mbit/s $_i1 s"
  [ "$_e0" -lt 2 ] && [ "$_i0" -lt 2 ] || _tbad="$_tbad slow-without-a-limit"
  [ "$_e1" -ge 2 ] && [ "$_e1" -lt 30 ] || _tt="$_tt egress-not-held:${_e1}s"
  [ "$_i1" -ge 2 ] && [ "$_i1" -lt 30 ] || _tt="$_tt ingress-not-held:${_i1}s"
  sudo -n ipfw -a list | grep -e ' pipe ' -e "$_j4" | sed 's/^/  /'
  tjstop
  kill "$_h4p" "$_hup" 2> /dev/null || true

  [ -z "$_tbad" ] || fail "a throttled jail:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable thrpolicy "a throttled jail:$_tt"
  else
    fixed thrpolicy
  fi
}

# thrstale: 1.1.163 — what a jail that was removed by hand left of its
# throttle. A jail crate or crated removes takes its binds and pipes with
# it (1.1.161); one removed with jail(8) keeps them, and they name the
# host half of its epair: the next jail that gets an interface of that
# name was shaped by them. Root's NAT-mode jail, its crate run killed, the
# jail and its epair removed by hand, and the next run. Then `crate
# clean` and a pipe of crate's range that a queue of the operator's is on
# (`ipfw queue N config pipe P`): no rule names the pipe, the queue does.
thrstale() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/thrstale.log _log=/var/log/crate/smokenet/console.log
  say "the throttle of a jail removed by hand, and a queue on a pipe of crate's range"
  kldstat -q -m dummynet || fail "the thrstale check needs dummynet (throttle loads it)"
  pipe() { sudo -n ipfw pipe show 2> /dev/null | grep "^0*$1:"; }
  bound() { sudo -n ipfw list 2> /dev/null | grep "^[0-9]* pipe $1 "; }
  # srun: root's NAT-mode jail; sets J, _tpid, _if (the host half of its epair)
  srun() {
    sudo -n rm -f "$_log"
    nohup sudo -n crate run --var OUT=none -f "$_u/smokenet.crate" > "$_u/thrstale.run.log" 2>&1 &
    _tpid=$!
    waitfor 60 findjail /var/run/crate/0/jail-smokenet- && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
      { cat "$_u/thrstale.run.log"; fail "crate run of smokenet as root"; }
    _if=$(sudo -n ifconfig -j "$J" -l | tr ' ' '\n' | sed -n 's/^\(epair[0-9]*\)b$/\1a/p')
    [ -n "$_if" ] && ifconfig "$_if" > /dev/null || fail "no epair of jail $J on the host"
  }
  srun
  _j1=$J _if1=$_if _p1=$((10000 + 2 * J))
  sudo -n crate throttle "$J" --ingress 10Mbit/s --egress 5Mbit/s > "$_tl" 2>&1 ||
    { cat "$_tl"; fail "crate throttle --ingress 10Mbit/s --egress 5Mbit/s"; }
  bound "$_p1" && bound "$((_p1 + 1))" || { cat "$_tl"; fail "crate throttle bound no pipe"; }
  # by hand: the run killed, the jail and its epair removed
  sudo -n pkill -9 -f '^crate run .*smokenet\.crate' || fail "no crate run of smokenet to kill"
  waitfor 30 gone "$_tpid" || fail "crate run ($_tpid) still running after kill -9"
  sudo -n jail -r "$_j1" || fail "jail -r $_j1"
  waitfor 30 nojail "$_j1" || fail "jail $_j1 still there after jail -r"
  sudo -n ifconfig "$_if1" destroy || fail "ifconfig $_if1 destroy"
  bound "$_p1" > /dev/null || _tbad="$_tbad the-binds-went-with-jail-r"
  echo "jail $_j1 and $_if1 removed by hand; its binds stay"
  srun
  echo "the next jail: $J on $_if"
  [ "$_if" = "$_if1" ] || _tbad="$_tbad the-next-jail-got-$_if-not-$_if1"
  sudo -n ipfw list | grep ' pipe ' | sed 's/^/  /'
  if bound "$_p1" | grep -q " $_if\$" || bound "$((_p1 + 1))" | grep -q " $_if\$"; then
    _tt="$_tt shapes-the-next-jail"
  fi
  if pipe "$_p1" > /dev/null || pipe "$((_p1 + 1))" > /dev/null; then
    _tt="$_tt its-pipes-stay"
  fi
  sudo -n crate stop "$J" > /dev/null || true
  waitfor 60 gone "$_tpid" || fail "crate run of smokenet ($_tpid) still running after crate stop"

  # a queue of the operator's on a pipe of crate's range (jid 4997, no such jail)
  sudo -n ipfw pipe 19994 config bw 1Mbit/s
  sudo -n ipfw queue 5 config pipe 19994 weight 1 || _tbad="$_tbad no-queue"
  sudo -n ipfw -q add 64000 queue 5 ip from any to any out xmit smokenone0
  echo "ipfw queue show:"
  sudo -n ipfw queue show 2>&1 | sed 's/^/  /'
  # the killed run left its directory and mounts too: crate clean takes them
  sudo -n crate clean -n > "$_tl" 2>&1 || { cat "$_tl"; fail "crate clean -n"; }
  grep -i 'pipe\|throttle\|queue' "$_tl" | sed 's/^/  -n | /'
  pipe 19994 > /dev/null || _tbad="$_tbad clean-n-deleted"
  sudo -n crate clean > "$_tl" 2>&1 || { cat "$_tl"; fail "crate clean"; }
  grep -i 'pipe\|throttle\|queue' "$_tl" | sed 's/^/     | /'
  echo "after crate clean:"
  sudo -n ipfw pipe show | grep '^[0-9]*:' | sed 's/^/  /'
  sudo -n ipfw queue show 2>&1 | sed 's/^/  /'
  pipe 19994 > /dev/null || _tt="$_tt clean-takes-a-pipe-under-a-queue"
  ! bound "$_p1" > /dev/null && ! pipe "$_p1" > /dev/null || _tbad="$_tbad clean-left-the-throttle-of-$_j1"
  sudo -n ipfw -q delete 64000 2> /dev/null || true
  sudo -n ipfw queue 5 delete 2> /dev/null || true
  sudo -n ipfw pipe 19994 delete 2> /dev/null || true

  [ -z "$_tbad" ] || fail "the throttle of a jail removed by hand:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable thrstale "the throttle of a jail removed by hand:$_tt"
  else
    fixed thrstale
  fi
}

# thrmove: 1.1.169 — one jail's throttle going, and another jail's. The
# binds share a rule number, and `ipfw delete N` takes every rule numbered
# N: up to 1.1.168 one jail's binds went by deleting the number and putting
# the others back, and for that moment the other jails had no bind — what
# they sent then went past their pipes. A rule after the binds that counts
# what passes on the other jail's interface sees it: a stream runs into
# root's jail while the limit of the runner's is set and cleared.
# Since 1.1.169 the others are first copied to the number before (64998,
# marked `// crate-throttle:moving`), the number is deleted and filled
# again, and the copies go: a bind is there all the time. Copies that a
# killed crate left are put back by the next one that changes a bind, and
# with something of the operator's at 64998 it goes as before.
thrmove() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/thrmove.log _br=64999 _sc=64998 _ob=65000
  say "one jail's throttle going, and another jail's"
  kldstat -q -m dummynet || fail "the thrmove check needs dummynet (throttle loads it)"
  [ -s "$_u/smokenet.crate" ] || fail "the thrmove check needs smokenet.crate (outbound makes it)"
  # mj <root|user> <list>: one run; J, P, its address _j4, the host half _if, _pid
  mj() {
    if [ "$1" = root ]; then
      _as="sudo -n" _dir=/var/run/crate/0 _log=/var/log/crate/smokenet/console.log
    else
      _as= _dir=/var/run/crate/$(id -u) _log=/var/run/crate/$(id -u)/logs/smokenet/console.log
    fi
    sudo -n rm -f "$_log"
    # shellcheck disable=SC2086
    nohup $_as crate run --var "OUT=$2" -f "$_u/smokenet.crate" > "$_u/thrmove.run.$1.log" 2>&1 &
    _pid=$!
    waitfor 60 findjail "$_dir/jail-smokenet-" && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
      { cat "$_u/thrmove.run.$1.log"; fail "crate run with outbound: $2 as $1"; }
    _j4=$(sudo -n ifconfig -j "$J" | awk '$1 == "inet" && $2 ~ /^10\./ { print $2; exit }')
    _if=$(route -n get "$_j4" | awk '/interface:/ { print $2 }')
    [ -n "$_j4" ] && [ -n "$_if" ] || fail "no address of jail $J ($_j4 on $_if)"
  }
  thr() {
    sudo -n crate throttle "$@" > "$_tl" 2>&1 || { cat "$_tl"; fail "crate throttle $*"; }
  }
  # at <number>: the rules at it, without the number
  at() { sudo -n ipfw list 2> /dev/null | sed -n "s/^0*$1 //p"; }
  # abinds <number>: how many binds of root's jail are at it
  abinds() { at "$1" | grep -c "^pipe [0-9]* ip from any to any [a-z ]* $_aif\$" || true; }
  # past: the packets on the interface of root's jail that got past the binds
  past() { sudo -n ipfw -a list | awk -v n="$_ob" -v i="$_aif" '$1 + 0 == n && $4 == "count" && $NF == i { print $2; exit }'; }
  state() { sudo -n ipfw -a list | awk -v a="$_sc" -v b="$_ob" '$1 + 0 >= a && $1 + 0 <= b { print "  " $0 }'; }

  mj root host
  _aj=$J _a4=$_j4 _aif=$_if _apid=$_pid
  sudo -n cp /rescue/nc "$P/nc"
  mj user none
  _bj=$J _bif=$_if _bpid=$_pid
  [ "$_aif" != "$_bif" ] || fail "the two jails are on one interface ($_aif)"
  echo "root's jail $_aj ($_a4 on $_aif), $(id -un)'s $_bj (on $_bif)"
  thr "$_aj" --ingress 50Mbit/s --egress 50Mbit/s
  [ "$(abinds "$_br")" = 2 ] || { state; fail "root's jail has no two binds at $_br"; }

  # the rule that counts what passes the binds, before anything else at its number
  _saved=$(at "$_ob")
  [ -z "$_saved" ] || sudo -n ipfw -q delete "$_ob"
  sudo -n ipfw -q add "$_ob" count ip from any to any via "$_aif"
  printf '%s\n' "$_saved" | while IFS= read -r _l; do
    # shellcheck disable=SC2086
    [ -z "$_l" ] || sudo -n ipfw -q add "$_ob" $_l
  done

  # a stream into root's jail, for longer than the changes take
  sudo -n timeout 90 jexec "$_aj" /nc -4 -d -l 8090 > /dev/null 2>&1 & _lp=$!
  sleep 1
  ( dd if=/dev/zero bs=64k count=8000 2> /dev/null | nc -n -N -w 20 "$_a4" 8090 > /dev/null 2>&1 || true ) & _sp=$!
  sleep 2
  _p0=$(past)
  _n=0
  while [ "$_n" -lt 15 ]; do
    thr "$_bj" --ingress 5Mbit/s --egress 5Mbit/s
    thr "$_bj" --clear
    _n=$((_n + 1))
  done
  sleep 1
  _p1=$(past)
  # the stream ran all the while, and through the binds
  kill -0 "$_sp" 2> /dev/null || _tbad="$_tbad the-stream-ended-before-the-changes"
  _thru=$(sudo -n ipfw -a list | awk -v n="$_br" -v i="$_aif" '$1 + 0 == n && $4 == "pipe" && $NF == i { s += $2 } END { print s + 0 }')
  state
  echo "$_n times set and cleared for jail $_bj; of root's jail: $_thru packets through its binds since the last change, past them: ${_p0:-?} before, ${_p1:-?} after"
  [ "${_p0:-x}" = 0 ] || _tbad="$_tbad past-the-binds-at-rest:${_p0:-none}"
  [ "$_thru" -gt 0 ] || _tbad="$_tbad nothing-through-the-binds"
  [ "$(abinds "$_br")" = 2 ] || _tbad="$_tbad the-other-jail-lost-its-binds"
  [ -z "$(at "$_sc")" ] || _tbad="$_tbad rules-left-at-$_sc"
  case "${_p1:-x}" in
  0) ;;
  *[!0-9]*) _tbad="$_tbad no-count:${_p1:-none}" ;;
  *) _tt="$_tt others-past-their-pipes:$_p1-packets" ;;
  esac
  sudo -n pkill -f 'nc -n -N -w 20' 2> /dev/null || true
  kill "$_sp" "$_lp" 2> /dev/null || true
  wait "$_sp" 2> /dev/null || true

  if ! reproing thrmove; then
    # what a crate that was killed between the two halves leaves: the
    # others at the number before, marked, and nothing at the binds' own
    at "$_br" > "$_u/thrmove.rules"
    while IFS= read -r _l; do
      # shellcheck disable=SC2086
      sudo -n ipfw -q add "$_sc" $_l // crate-throttle:moving
    done < "$_u/thrmove.rules"
    sudo -n ipfw -q delete "$_br"
    echo "as a killed crate leaves it:"; state
    thr "$_bj" --ingress 5Mbit/s
    echo "after the next change:"; state
    [ "$(abinds "$_br")" = 2 ] || _tbad="$_tbad copies-not-put-back"
    [ -z "$(at "$_sc")" ] || _tbad="$_tbad copies-left-at-$_sc"
    at "$_br" | grep -q "crate-throttle" && _tbad="$_tbad the-mark-came-back-with-them"
    thr "$_bj" --clear
    # something of the operator's at the number before: as before 1.1.169
    sudo -n ipfw -q add "$_sc" count ip from any to any via lo0
    thr "$_bj" --ingress 5Mbit/s
    thr "$_bj" --clear
    echo "with a rule of the operator's at $_sc:"; state
    [ "$(abinds "$_br")" = 2 ] || _tbad="$_tbad binds-lost-beside-an-operators-rule"
    [ "$(at "$_sc")" = "count ip from any to any via lo0" ] || _tbad="$_tbad the-operators-rule-at-$_sc-changed"
    at "$_br" | grep -q " $_bif\$" && _tbad="$_tbad not-cleared-beside-an-operators-rule"
    sudo -n ipfw -q delete "$_sc"
  fi

  sudo -n ipfw -q delete "$_ob"
  printf '%s\n' "$_saved" | while IFS= read -r _l; do
    # shellcheck disable=SC2086
    [ -z "$_l" ] || sudo -n ipfw -q add "$_ob" $_l
  done
  crate stop "$_bj" > /dev/null
  sudo -n crate stop "$_aj" > /dev/null
  waitfor 60 nojail "$_aj" && waitfor 60 nojail "$_bj" || fail "the jails are still there 60 s after crate stop"
  waitfor 60 gone "$_apid" && waitfor 60 gone "$_bpid" || fail "crate run still running 60 s after its jail went"
  [ -z "$(at "$_br")" ] || { state; _tbad="$_tbad binds-left-after-the-jails"; }

  [ -z "$_tbad" ] || fail "one jail's throttle going:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable thrmove "one jail's throttle going:$_tt"
  else
    fixed thrmove
  fi
}

# jailiface: 1.1.172 — which interface on the host is a jail's. crate
# throttle and crate stats asked the jail: they ran its /sbin/ifconfig -l
# and took "epair<N>b" there for "epair<N>a" here. The jail's root names
# its interface as it likes: with the name of another jail's, the
# operator's `crate throttle` of this jail shaped the other one, and
# `crate stats` showed the other's counters (a crate without ifconfig had
# none, under "crate: /sbin/ifconfig: No such file or directory" — the
# statsuser check sees that). Now the half that stays on the host is
# labelled when the other goes into the jail (a second word of its
# ifconfig description, "crate:jail:<jid>:<name>", after the mark of the
# run that made the pair), and both read the labels. stats also had
# the two directions the wrong way round: NET_IN was what the jail sent.
jailiface() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/jailiface.log _br=64999
  say "a jail's interface on the host, as crate throttle and crate stats find it"
  kldstat -q -m dummynet || fail "the jailiface check needs dummynet (throttle loads it)"
  [ -s "$_u/smokenet.crate" ] || fail "the jailiface check needs smokenet.crate (outbound makes it)"
  # mj <root|user> <list>: one run; J, P, its address _j4, the host half _if, _pid
  mj() {
    if [ "$1" = root ]; then
      _as="sudo -n" _dir=/var/run/crate/0 _log=/var/log/crate/smokenet/console.log
    else
      _as= _dir=/var/run/crate/$(id -u) _log=/var/run/crate/$(id -u)/logs/smokenet/console.log
    fi
    sudo -n rm -f "$_log"
    # shellcheck disable=SC2086
    nohup $_as crate run --var "OUT=$2" -f "$_u/smokenet.crate" > "$_u/jailiface.run.$1.log" 2>&1 &
    _pid=$!
    waitfor 60 findjail "$_dir/jail-smokenet-" && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
      { cat "$_u/jailiface.run.$1.log"; fail "crate run with outbound: $2 as $1"; }
    _j4=$(sudo -n ifconfig -j "$J" | awk '$1 == "inet" && $2 ~ /^10\./ { print $2; exit }')
    _if=$(route -n get "$_j4" | awk '/interface:/ { print $2 }')
    [ -n "$_j4" ] && [ -n "$_if" ] || fail "no address of jail $J ($_j4 on $_if)"
  }
  at() { sudo -n ipfw list 2> /dev/null | sed -n "s/^0*$1 //p"; }
  label() { ifconfig "$1" | sed -n 's/^[[:space:]]*description: //p'; }
  # bytes <12.3M>: a column of crate stats, in bytes; nothing for "-"
  bytes() {
    echo "$1" | awk '/^[0-9.]+[BKMG]$/ { u = substr($0, length($0)); n = substr($0, 1, length($0) - 1) + 0
      m = (u == "K") ? 1024 : (u == "M") ? 1048576 : (u == "G") ? 1073741824 : 1; printf "%d\n", n * m }'
  }

  mj root host
  _aj=$J _a4=$_j4 _aif=$_if _apid=$_pid _an=$(jls -j "$J" name)
  sudo -n cp /rescue/nc "$P/nc"
  mj user none
  _bj=$J _bif=$_if _bpid=$_pid _bn=$(jls -j "$J" name)
  [ "$_aif" != "$_bif" ] || fail "the two jails are on one interface ($_aif)"
  echo "root's jail $_aj $_an ($_a4 on $_aif), $(id -un)'s $_bj $_bn (on $_bif)"

  # the label of each host half: root's crate run made one, crated the other
  _la=$(label "$_aif") _lb=$(label "$_bif")
  echo "description of $_aif: ${_la:-none}; of $_bif: ${_lb:-none}"
  # (after the mark of the run that made the pair, 1.1.150)
  case "$_la" in "crate-run-"*"-u0 crate:jail:$_aj:$_an") ;; *) _tt="$_tt no-label-on-roots-host-half" ;; esac
  case "$_lb" in "crate-run-"*"-u$(id -u) crate:jail:$_bj:$_bn") ;; *) _tt="$_tt no-label-on-the-tenants-host-half" ;; esac

  # ten megabytes into root's jail: that is what it received
  sudo -n timeout 30 jexec "$_aj" /nc -4 -d -l 8090 > /dev/null 2>&1 & _lp=$!
  sleep 1
  dd if=/dev/zero bs=64k count=160 2> /dev/null | nc -n -N -w 10 "$_a4" 8090 > /dev/null 2>&1 || true
  wait "$_lp" 2> /dev/null || true
  sudo -n /usr/local/bin/crate stats "$_aj" > "$_tl" 2> "$_tl.err" || { cat "$_tl" "$_tl.err"; fail "crate stats $_aj"; }
  sed 's/^/  | /' "$_tl"
  _in=$(bytes "$(awk -v n="$_an" '$1 == n { print $7 }' "$_tl")")
  _out=$(bytes "$(awk -v n="$_an" '$1 == n { print $8 }' "$_tl")")
  echo "after 10 MB into jail $_aj: NET_IN ${_in:-none}, NET_OUT ${_out:-none} bytes"
  if [ -z "$_in" ] || [ -z "$_out" ]; then
    _tbad="$_tbad stats-has-no-net-columns"
  elif [ "$_in" -ge 8388608 ] && [ "$_out" -lt 4194304 ]; then
    :
  elif [ "$_out" -ge 8388608 ] && [ "$_in" -lt 4194304 ]; then
    _tt="$_tt net-in-is-what-the-jail-sent"
  else
    _tbad="$_tbad stats-net-columns-not-as-expected:$_in/$_out"
  fi
  # the owner's stats of its own jail: the same columns
  crate stats "$_bj" > "$_tl" 2> "$_tl.err" || true
  sed 's/^/  | /' "$_tl" "$_tl.err"
  if ! reproing jailiface; then
    [ -n "$(bytes "$(awk -v n="$_bn" '$1 == n { print $7 }' "$_tl")")" ] || _tbad="$_tbad owners-stats-has-no-net-columns"
  fi

  # the tenant's jail gives its interface the name of root's jail's
  _ajif=${_aif%a}b _bjif=${_bif%a}b
  sudo -n ifconfig -j "$_bj" "$_bjif" name "$_ajif" > /dev/null || fail "renaming $_bjif to $_ajif in jail $_bj"
  echo "in jail $_bj: $(sudo -n ifconfig -j "$_bj" -l)"
  _rc=0
  sudo -n crate throttle "$_bj" --ingress 5Mbit/s > "$_tl" 2>&1 || _rc=$?
  echo "crate throttle $_bj --ingress 5Mbit/s: exit $_rc"
  sed 's/^/  | /' "$_tl"
  at "$_br" | sed "s/^/  $_br /"
  if at "$_br" | grep -q " $_aif\$"; then
    _tt="$_tt throttle-of-one-jail-shapes-anothers-interface:$_aif"
  elif [ "$_rc" != 0 ] || ! at "$_br" | grep -q " $_bif\$"; then
    _tbad="$_tbad throttle-bound-nothing-of-the-jail:$_rc"
  fi
  sudo -n crate throttle "$_bj" --clear > "$_tl" 2>&1 || { cat "$_tl"; _tbad="$_tbad clear:$?"; }
  [ -z "$(at "$_br")" ] || _tbad="$_tbad binds-left-after-the-clear"
  sudo -n ifconfig -j "$_bj" "$_ajif" name "$_bjif" > /dev/null || fail "renaming $_ajif back in jail $_bj"

  sudo -n crate stop "$_aj" > /dev/null
  crate stop "$_bj" > /dev/null
  waitfor 60 nojail "$_aj" && waitfor 60 nojail "$_bj" || fail "the two jails are still there 60 s after crate stop"
  waitfor 60 gone "$_apid" && waitfor 60 gone "$_bpid" || fail "a crate run still runs 60 s after its jail went"
  [ -z "$_tbad" ] || fail "a jail's interface on the host:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable jailiface "a jail's interface on the host:$_tt"
  else
    fixed jailiface
  fi
}

# thrdoctor: 1.1.170 — binds a killed crate left aside (1.1.169: marked
# copies at 64998, the binds' own number without them), and who says so.
# `crate doctor` counted leftovers of jails that are gone and nothing
# else, and `crate clean -n` listed what it would delete: neither named
# the copies, which the next change of a bind puts back. `crate doctor
# -j` had no number telling one shape of its output from the next — and
# (found by the first run of this check) its probes wrote on its output:
# kldstat's tables came before the report, so `-j` was not JSON alone;
# and a jail that is dying got the warnings of a running one; and a host
# without a ZFS pool was one with a pool in trouble (FAIL).
thrdoctor() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/thrdoctor.log _log=/var/log/crate/smokenet/console.log _br=64999 _sc=64998
  say "crate doctor and crate clean -n on binds a killed crate left aside"
  kldstat -q -m dummynet || fail "the thrdoctor check needs dummynet (throttle loads it)"
  sudo -n rm -f "$_log"
  nohup sudo -n crate run --var OUT=none -f "$_u/smokenet.crate" > "$_u/thrdoctor.run.log" 2>&1 &
  _tpid=$!
  waitfor 60 findjail /var/run/crate/0/jail-smokenet- && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
    { cat "$_u/thrdoctor.run.log"; fail "crate run of smokenet as root"; }
  at() { sudo -n ipfw list 2> /dev/null | sed -n "s/^0*$1 //p"; }
  binds() { at "$1" | grep -c '^pipe ' || true; }
  # doc [-j]: crate doctor; 0, 1 (warnings) and 2 (failures) are its answers
  # (the colours are taken out of what it printed)
  doc() {
    _drc=0
    sudo -n crate doctor "$@" > "$_tl.raw" 2> "$_tl.err" || _drc=$?
    tr -d '\033' < "$_tl.raw" | sed 's/\[[0-9;]*m//g' > "$_tl"
    [ "$_drc" -le 2 ] || { cat "$_tl" "$_tl.err"; fail "crate doctor $*: exit $_drc"; }
  }
  sudo -n crate throttle "$J" --ingress 10Mbit/s --egress 5Mbit/s > "$_tl" 2>&1 || { cat "$_tl"; fail "crate throttle $J"; }
  [ "$(binds "$_br")" = 2 ] || fail "jail $J has no two binds at $_br"

  doc
  echo "crate doctor, nothing left aside: exit $_drc, $(grep -c . "$_tl") lines"
  sed 's/^/  | /' "$_tl"
  grep -q -i ipfw "$_tl" || { cat "$_tl.err"; fail "crate doctor says nothing of ipfw"; }
  grep -q '^Summary: ' "$_tl" || _tbad="$_tbad doctor-has-no-summary"
  ! grep -q "$_sc" "$_tl" || _tbad="$_tbad doctor-names-$_sc-with-nothing-there"
  # the report alone: a category, a check, the summary
  _n=$(grep -c -v -e '^$' -e '^[a-z0-9 -]*:$' -e '^  \[[A-Z]*\] ' -e '^Summary: ' "$_tl") || true
  [ "$_n" = 0 ] || _tt="$_tt doctor-prints-what-its-probes-print:$_n-lines"
  # a host without a pool is short of one, not one with a pool in trouble
  _n=$(zpool list -H 2> /dev/null | grep -c .) || true
  echo "pools on this host: $_n; $(grep ' zpool ' "$_tl" | sed 's/  */ /g')"
  if [ "$_n" = 0 ]; then
    grep -q '^  \[WARN\] zpool .*no ZFS pools' "$_tl" || _tt="$_tt doctor-fails-a-host-without-pools"
  fi
  # a dying jail is named once, as dying
  _n=0 _dy=0
  for _name in $(sed -n 's/^  \[WARN\] \([^ ]*\) .*marked dying.*/\1/p' "$_tl"); do
    _dy=$((_dy + 1))
    [ "$(grep -c "^  \[[A-Z]*\] $_name " "$_tl")" = 1 ] || _n=$((_n + 1))
  done
  echo "dying jails in the report: $_dy, checked as if they ran: $_n"
  [ "$_n" = 0 ] || _tt="$_tt doctor-checks-dying-jails:$_n"

  # as a crate killed between the two halves leaves it
  at "$_br" > "$_u/thrdoctor.rules"
  while IFS= read -r _l; do
    # shellcheck disable=SC2086
    sudo -n ipfw -q add "$_sc" $_l // crate-throttle:moving
  done < "$_u/thrdoctor.rules"
  sudo -n ipfw -q delete "$_br"
  doc
  echo "crate doctor, two copies at $_sc and nothing at $_br: exit $_drc"
  grep -i -e ipfw -e throttle "$_tl" | sed 's/^/  | /'
  grep -q "$_sc" "$_tl" || _tt="$_tt doctor-says-nothing-of-the-copies"
  doc -j
  _js=$(grep '^{' "$_tl" | head -n 1) || _js=
  echo "crate doctor -j: exit $_drc, $(printf '%s' "$_js" | cut -c1-60)..."
  case "$_js" in
  '{"schema":1,"checks":['*'"summary":{'*) ;;
  '{"checks":['*'"summary":{'*) _tt="$_tt doctor-json-has-no-schema-number" ;;
  *) _tbad="$_tbad doctor-json-not-as-expected" ;;
  esac
  [ "$(grep -c . "$_tl")" = 1 ] || _tt="$_tt doctor-j-prints-more-than-json:$(grep -c . "$_tl")-lines"

  _crc=0
  sudo -n crate clean -n > "$_tl" 2>&1 || _crc=$?
  echo "crate clean -n: exit $_crc"
  sed 's/^/  | /' "$_tl"
  [ "$_crc" = 0 ] || _tbad="$_tbad clean-n:$_crc"
  grep -q "would put back 2 .*$_br" "$_tl" || _tt="$_tt clean-n-says-nothing-of-the-copies"
  [ "$(binds "$_sc")" = 2 ] && [ -z "$(at "$_br")" ] || _tbad="$_tbad clean-n-changed-the-rules"

  if reproing thrdoctor; then
    while IFS= read -r _l; do
      # shellcheck disable=SC2086
      sudo -n ipfw -q add "$_br" $_l
    done < "$_u/thrdoctor.rules"
    sudo -n ipfw -q delete "$_sc"
  else
    _crc=0
    sudo -n crate clean > "$_tl" 2>&1 || _crc=$?
    echo "crate clean: exit $_crc"
    sed 's/^/  | /' "$_tl"
    [ "$_crc" = 0 ] || _tbad="$_tbad clean:$_crc"
    [ "$(binds "$_br")" = 2 ] && [ -z "$(at "$_sc")" ] || _tbad="$_tbad clean-did-not-put-the-copies-back"
    doc
    ! grep -q "$_sc" "$_tl" || _tbad="$_tbad doctor-names-$_sc-after-clean"
  fi
  sudo -n ipfw list | grep -e ' pipe ' | sed 's/^/  /'

  sudo -n crate stop "$J" > /dev/null
  waitfor 60 nojail "$J" || fail "jail $J still there 60 s after crate stop"
  waitfor 60 gone "$_tpid" || fail "crate run ($_tpid) still running 60 s after its jail went"
  [ -z "$_tbad" ] || fail "crate doctor and the copies:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable thrdoctor "crate doctor and the copies:$_tt"
  else
    fixed thrdoctor
  fi
}

# thrload: 1.1.164 — crate throttle and what the host cannot take. A queue
# past dummynet's limits (net.inet.ip.dummynet.pipe_slot_limit, 100 slots;
# pipe_byte_limit, 1 MB) passed crate's own check and was refused by
# ipfw(8) — after `--clear` had cleared, so the jail was left with no
# limit. And a host without ipfw: the command stopped and named what to
# load; it loads ipfw now as `crate run` does for NAT, accepting by
# default. Root's NAT-mode jail; ipfw and its modules are unloaded under
# it (the kernel environment keeps default_to_accept=1 from dataplane) and
# loaded again before the jail stops.
thrload() {
  _u=$D/user/ob _tt= _tbad= _tl=$D/user/thrload.log _log=/var/log/crate/smokenet/console.log
  say "crate throttle with a queue past the host's limits, and on a host without ipfw"
  kldstat -q -m dummynet || fail "the thrload check needs dummynet (throttle loads it)"
  pipe() { sudo -n ipfw pipe show 2> /dev/null | grep "^0*$1:"; }
  bound() { sudo -n ipfw list 2> /dev/null | grep "^[0-9]* pipe $1 "; }
  # what only the part without ipfw can break: told in a repro run, a failure otherwise
  hard() { if reproing thrload; then echo "note: $1"; else _tbad="$_tbad $1"; fi; }
  sudo -n rm -f "$_log"
  nohup sudo -n crate run --var OUT=none -f "$_u/smokenet.crate" > "$_u/thrload.run.log" 2>&1 &
  _tpid=$!
  waitfor 60 findjail /var/run/crate/0/jail-smokenet- && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
    { cat "$_u/thrload.run.log"; fail "crate run of smokenet as root"; }
  _pi=$((10000 + 2 * J))
  _sl=$(sysctl -n net.inet.ip.dummynet.pipe_slot_limit) || fail "no net.inet.ip.dummynet.pipe_slot_limit"
  _bl=$(sysctl -n net.inet.ip.dummynet.pipe_byte_limit) || fail "no net.inet.ip.dummynet.pipe_byte_limit"
  echo "dummynet takes a queue of $_sl slots, $_bl bytes"
  thr() {
    _trc=0
    sudo -n crate throttle "$J" "$@" > "$_tl" 2>&1 || _trc=$?
    echo "crate throttle $J $*: exit $_trc"
    sed 's/^/  | /' "$_tl"
  }
  # held <rate>: the ingress limit is that one, and bound
  held() { pipe "$_pi" | grep -q " $1 Mbit/s" && bound "$_pi" > /dev/null; }
  # at the limits: taken
  thr --ingress 10Mbit/s --queue "$_sl"
  [ "$_trc" = 0 ] && held 10.000 || _tbad="$_tbad $_sl-slots-not-taken"
  thr --ingress 10Mbit/s --queue "$((_bl / 1024))KB"
  [ "$_trc" = 0 ] && held 10.000 || _tbad="$_tbad $((_bl / 1024))KB-not-taken"
  # past them: refused, and the limit that was set stays
  thr --clear --ingress 1Mbit/s --queue "$((_sl + 1))"
  [ "$_trc" != 0 ] || _tbad="$_tbad $((_sl + 1))-slots-taken"
  held 10.000 || _tt="$_tt cleared-then-refused-$((_sl + 1))-slots"
  thr --ingress 10Mbit/s
  [ "$_trc" = 0 ] && held 10.000 || _tbad="$_tbad limit-not-set-again"
  thr --clear --ingress 1Mbit/s --queue "$((_bl / 1024 + 1))KB"
  [ "$_trc" != 0 ] || _tbad="$_tbad $((_bl / 1024 + 1))KB-taken"
  held 10.000 || _tt="$_tt cleared-then-refused-$((_bl / 1024 + 1))KB"
  thr --clear
  [ "$_trc" = 0 ] || _tbad="$_tbad clear:$_trc"

  # no ipfw: the modules go under the running jail
  _unl=
  for _m in dummynet ipfw_nat ipfw; do
    if kldstat -q -m "$_m"; then
      sudo -n kldunload "$_m" 2>&1 || _unl="$_unl $_m"
    fi
  done
  if [ -n "$_unl" ] || kldstat -q -m ipfw; then
    hard "ipfw-would-not-unload:${_unl# }"
  else
    echo "ipfw unloaded; kenv net.inet.ip.fw.default_to_accept: $(kenv -q net.inet.ip.fw.default_to_accept 2> /dev/null || echo unset)"
    thr --ingress 5Mbit/s
    if [ "$_trc" != 0 ]; then
      if grep -q 'no ipfw' "$_tl"; then
        _tt="$_tt stops-without-ipfw"
      else
        _tbad="$_tbad without-ipfw:exit-$_trc"
      fi
    else
      kldstat -q -m ipfw && kldstat -q -m dummynet || _tbad="$_tbad throttle-loaded-no-ipfw"
      held 5.000 || _tbad="$_tbad not-shaped-after-the-load"
      echo "ipfw's rules after the load:"
      sudo -n ipfw list | sed 's/^/  /'
      sudo -n ipfw list | grep -q '^65535 allow ip from any to any' || _tbad="$_tbad the-default-rule-is-not-allow"
      # dummynet there and ipfw not (a host that shapes with pf): dummynet.ko
      # does not bring ipfw.ko, and the first cut of 1.1.164 loaded neither
      thr --clear
      if sudo -n kldunload ipfw 2>&1 && ! kldstat -q -m ipfw && kldstat -q -m dummynet; then
        thr --ingress 5Mbit/s
        [ "$_trc" = 0 ] && kldstat -q -m ipfw && held 5.000 || _tbad="$_tbad with-dummynet-and-no-ipfw:exit-$_trc"
      else
        echo "note: ipfw would not unload beside dummynet: that part is not run"
      fi
    fi
  fi
  # as it was, before the jail stops: its teardown deletes rules
  for _m in ipfw ipfw_nat dummynet; do
    kldstat -q -m "$_m" || sudo -n kldload "$_m" || fail "kldload $_m"
  done
  sudo -n ipfw list | grep -q '^65000 allow ip from any to any' ||
    sudo -n ipfw -q add 65000 allow ip from any to any   # dataplane's
  sudo -n crate stop "$J" > "$_tl" 2>&1 || { sed 's/^/  stop | /' "$_tl"; hard "crate-stop-failed"; }
  if ! waitfor 60 gone "$_tpid"; then
    hard "the-run-did-not-end"
    sudo -n pkill -9 -f '^crate run .*smokenet\.crate' || true
    sudo -n jail -r "$J" 2> /dev/null || true
  fi
  tail -5 "$_u/thrload.run.log" | sed 's/^/  run | /'
  sudo -n crate clean > "$_tl" 2>&1 || { cat "$_tl"; fail "crate clean"; }
  grep -i 'deleting\|destroying\|removing\|warning' "$_tl" | sed 's/^/  clean | /'
  ! pipe "$_pi" > /dev/null && ! bound "$_pi" > /dev/null || _tbad="$_tbad the-throttle-of-$J-stays"

  [ -z "$_tbad" ] || fail "crate throttle and what the host takes:$_tbad${_tt:+; bugs:$_tt}"
  if [ -n "$_tt" ]; then
    vulnerable thrload "crate throttle:$_tt"
  else
    fixed thrload
  fi
}

# admin: 1.1.143 — the admin's privops over HTTP does what the privops
# socket does around a verb. Up to 1.1.142 it ran the handler alone:
# teardown_iface left a tenant the owner of the epair's name, and the next
# epair of that number — root's — was the tenant's to configure;
# apply_devfs_rules refilled the devfs ruleset a tenant's live jail ran
# with; destroy_jail left the jail's firewall lease (its slot) and its
# owner's entry behind. The tenant through privops-req, root with sudo -n.
admin() {
  _t=/var/run/crate/$(id -u)/admin-smoke _n=59321 _hd=$D/admin-hdev _left=
  say "the admin's privops over HTTP after $(id -un)'s epair, devfs ruleset and jail"
  sudo -n true 2> /dev/null || fail "the admin check needs sudo -n for the HTTP side"

  # an epair of the tenant's, torn down by the admin; root's of that number
  _a=$(req verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  [ -n "$_a" ] || fail "create_epair from $(id -un) failed"
  _h=$(http teardown_iface "{\"ifname\":\"$_a\"}")
  echo "teardown_iface $_a over HTTP: $_h"
  [ "$(st "$_h")" = 200 ] || fail "the admin's teardown_iface $_a over HTTP: $_h"
  ! ifconfig "$_a" > /dev/null 2>&1 || fail "$_a is still there after teardown_iface"
  sudo -n ifconfig "${_a%a}" create > /dev/null
  ifconfig "$_a" > /dev/null 2>&1 || fail "root made no ${_a%a}"
  _u=$(req verb=set_iface_up ifname="$_a")
  echo "set_iface_up $_a (root's) from $(id -un): $_u"
  sudo -n ifconfig "$_a" destroy
  case "$(st "$_u")" in
  200) _left="$_left root's $_a configured by $(id -un);" ;;
  403) ;;
  *)   fail "set_iface_up $_a from $(id -un): $_u" ;;
  esac

  # the devfs ruleset of a tenant's live mount, refilled by the admin
  mkdir -p "$_t/dev" "$_t/j"
  _m=$(req verb=mount_devfs target="$_t/dev")
  [ "$(st "$_m")" = 200 ] || fail "mount_devfs from $(id -un): $_m"
  _r=$(req verb=apply_devfs_rules ruleset=$_n mount_path="$_t/dev" argc=2 rule0=hide "rule1=path null unhide")
  [ "$(st "$_r")" = 200 ] || fail "apply_devfs_rules $_n from $(id -un): $_r"
  sudo -n mkdir -p "$_hd"
  sudo -n mount -t devfs devfs "$_hd"
  _h=$(http apply_devfs_rules "{\"ruleset\":$_n,\"mount_path\":\"$_hd\",\"argc\":1,\"rule0\":\"hide\"}")
  echo "apply_devfs_rules $_n over HTTP: $_h"
  echo "ruleset $_n now:"; sudo -n devfs rule -s $_n show
  sudo -n umount "$_hd"; sudo -n rmdir "$_hd"
  _m=$(req verb=unmount_nullfs target="$_t/dev")
  [ "$(st "$_m")" = 200 ] || fail "unmount_nullfs $_t/dev from $(id -un): $_m"
  sudo -n devfs rule -s $_n delset
  case "$(st "$_h")" in
  200) _left="$_left the devfs ruleset $_n of $(id -un)'s live mount refilled;" ;;
  403) ;;
  *)   fail "the admin's apply_devfs_rules $_n over HTTP: $_h" ;;
  esac

  # a tenant's jail with a firewall lease, removed by the admin
  _c=$(req verb=create_jail name=smokeadm path="$_t/j")
  [ "$(st "$_c")" = 200 ] || fail "create_jail smokeadm from $(id -un): $_c"
  _jid=$(jls -j smokeadm jid)
  _l=$(req verb=acquire_fw_lease jid="$_jid" slot=true)
  echo "acquire_fw_lease $_jid: $_l"
  [ "$(st "$_l")" = 200 ] || { req verb=destroy_jail name=smokeadm > /dev/null; fail "acquire_fw_lease $_jid from $(id -un): $_l"; }
  _h=$(http destroy_jail '{"name":"smokeadm"}')
  echo "destroy_jail smokeadm over HTTP: $_h"
  [ "$(st "$_h")" = 200 ] || fail "the admin's destroy_jail smokeadm over HTTP: $_h"
  ! jls -j smokeadm > /dev/null 2>&1 || fail "smokeadm is still there after destroy_jail"
  rm -r "$_t"
  _ls=$(sudo -n awk -F '\t' -v j="$_jid" '$1 == j' /var/db/crate/fw_leases.tsv || true)
  _os=$(sudo -n awk -F '\t' '$3 == "smokeadm"' /var/db/crate/jid_owners.tsv || true)
  echo "fw_leases.tsv for $_jid: ${_ls:-none}; jid_owners.tsv for smokeadm: ${_os:-none}"
  [ -z "$_ls" ] || _left="$_left the firewall lease of the jail it removed;"
  [ -z "$_os" ] || _left="$_left the owner entry of that jail;"

  if [ -n "$_left" ]; then
    vulnerable admin "the admin's privops over HTTP left:$_left"
  else
    fixed admin
  fi
}

# leasename: 1.1.144 — a firewall lease is its jail's by name as well as
# by jid. Up to 1.1.143 crated held a lease live while any jail had its
# jid: a jail that went outside crated (a crash, root's jail -r, a
# reboot) left its lease to the next jail of that number — its slot, the
# numbers of its rules, its pf anchor. As the tenant through privops-req;
# root (sudo -n) removes the tenant's jail and makes one of its own with
# that jid, and the tenant's next acquire_fw_lease reconciles the book.
nojaild() { ! jls -d -j "$1" > /dev/null 2>&1; }
leasename() {
  _t=/var/run/crate/$(id -u)/leasename-smoke
  say "the firewall lease of $(id -un)'s jail, once its jid is root's jail's"
  sudo -n true 2> /dev/null || fail "the leasename check needs sudo -n for the host side"
  mkdir -p "$_t/j1" "$_t/j2"
  _c=$(req verb=create_jail name=smokeln1 path="$_t/j1")
  [ "$(st "$_c")" = 200 ] || fail "create_jail smokeln1 from $(id -un): $_c"
  _lj=$(jls -j smokeln1 jid)
  _l=$(req verb=acquire_fw_lease jid="$_lj" slot=true)
  echo "acquire_fw_lease $_lj (smokeln1): $_l"
  [ "$(st "$_l")" = 200 ] || { req verb=destroy_jail name=smokeln1 > /dev/null; fail "acquire_fw_lease $_lj from $(id -un): $_l"; }
  sudo -n jail -f /dev/null -r smokeln1
  waitfor 30 nojaild "$_lj" || fail "jid $_lj is still held after jail -r smokeln1"
  sudo -n jail -c jid="$_lj" name=smokelnr path=/ persist
  echo "jid $_lj is now $(jls -j "$_lj" name)"
  _c=$(req verb=create_jail name=smokeln2 path="$_t/j2")
  [ "$(st "$_c")" = 200 ] || { sudo -n jail -f /dev/null -r smokelnr; fail "create_jail smokeln2 from $(id -un): $_c"; }
  _lk=$(jls -j smokeln2 jid)
  _l=$(req verb=acquire_fw_lease jid="$_lk" slot=true)
  echo "acquire_fw_lease $_lk (smokeln2): $_l"
  _ls=$(sudo -n awk -F '\t' -v j="$_lj" '$1 == j' /var/db/crate/fw_leases.tsv || true)
  echo "fw_leases.tsv for $_lj: ${_ls:-none}"
  _r=$(req verb=release_fw_lease jid="$_lk")
  _d=$(req verb=destroy_jail name=smokeln2)
  sudo -n jail -f /dev/null -r smokelnr
  rm -r "$_t"
  [ "$(st "$_l")" = 200 ] || fail "acquire_fw_lease $_lk from $(id -un): $_l"
  [ "$(st "$_r")" = 200 ] || fail "release_fw_lease $_lk from $(id -un): $_r"
  [ "$(st "$_d")" = 200 ] || fail "destroy_jail smokeln2 from $(id -un): $_d"
  if [ -n "$_ls" ]; then
    vulnerable leasename "the lease of $(id -un)'s smokeln1 stayed with root's jail smokelnr at jid $_lj: $_ls"
  else
    fixed leasename
  fi
}

# epairid: 1.1.146 — a tenant's epair is that epair, not any of its name.
# Up to 1.1.145 crated knew the owner by the name alone: root's
# `ifconfig epair<N>a destroy` and an epair made again under that number,
# with nothing asked of crated between the two, gave the tenant root's
# epair to configure. As the tenant through privops-req, root with
# sudo -n. The tenant's own epair must stay its own.
epairid() {
  say "the epair of $(id -un), once its name is root's epair's"
  sudo -n true 2> /dev/null || fail "the epairid check needs sudo -n for the host side"
  _a=$(req verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  [ -n "$_a" ] || fail "create_epair from $(id -un) failed"
  sleep 2   # the kernel's stamp on an interface is in seconds
  _o=$(req verb=set_iface_up ifname="$_a")
  echo "set_iface_up $_a (its own) from $(id -un): $_o"
  sudo -n ifconfig "$_a" destroy
  sudo -n ifconfig "${_a%a}" create > /dev/null
  _u=$(req verb=set_iface_up ifname="$_a")
  echo "set_iface_up $_a (root's) from $(id -un): $_u"
  _d=$(req verb=teardown_iface ifname="$_a")
  echo "teardown_iface $_a (root's) from $(id -un): $_d"
  ! ifconfig "$_a" > /dev/null 2>&1 || sudo -n ifconfig "$_a" destroy
  [ "$(st "$_o")" = 200 ] || fail "set_iface_up of its own $_a from $(id -un): $_o"
  case "$(st "$_u"):$(st "$_d")" in
  200:200) vulnerable epairid "root's $_a was $(id -un)'s to configure and to destroy" ;;
  403:403) fixed epairid ;;
  *)       fail "root's $_a from $(id -un): set_iface_up $_u; teardown_iface $_d" ;;
  esac
}

# counts: 1.1.138 — a tenant's jails, nullfs mounts and devfs mounts hold
# a count (the crated.conf of the smoke test: jails 2, nullfs_mounts 2,
# devfs_mounts 2). Each is kernel memory, and up to 1.1.137 a tenant had
# as many as it asked for. As the tenant, through privops-req, in its
# tree once its `crate run` is gone: four of each at once, none held —
# two may pass.
counts() {
  _t=/var/run/crate/$(id -u)/counts-smoke _took= _bad=
  say "rootless.quotas for $(id -un): jails 2, nullfs_mounts 2, devfs_mounts 2"
  um() {
    _u=$(req verb=unmount_nullfs target="$1")
    [ "$(st "$_u")" = 200 ] || fail "unmount_nullfs $1 from $(id -un): $_u"
  }
  # four <kind> <key=value...>: the request four times at once, @ the
  # number of each; the replies in $D/user/<kind>.<n>
  four() {
    _k=$1; shift
    _pids=
    for _i in 1 2 3 4; do
      req $(printf '%s\n' "$@" | sed "s/@/$_i/g") > "$D/user/$_k.$_i" &
      _pids="$_pids $!"
    done
    wait $_pids
    _n=0
    for _i in 1 2 3 4; do
      echo "$_k $_i: $(cat "$D/user/$_k.$_i")"
      [ "$(st "$(cat "$D/user/$_k.$_i")")" != 200 ] || _n=$((_n + 1))
    done
    echo "four $_k at once: $_n answered 200"
    if [ "$_n" -gt 2 ]; then _took="$_took $_k($_n)"; elif [ "$_n" -ne 2 ]; then _bad="$_bad $_k:$_n"; fi
  }
  ok() { [ "$(st "$(cat "$D/user/$1.$2")")" = 200 ]; }
  mkdir -p "$_t/src"
  for _i in 1 2 3 4; do mkdir -p "$_t/n$_i" "$_t/j$_i/dev"; done

  four nullfs verb=mount_nullfs source="$_t/src" target="$_t/n@" read_only=true
  four devfs verb=mount_devfs target="$_t/j@/dev"
  four jails verb=create_jail name=smokeq@ path="$_t/j@"

  for _i in 1 2 3 4; do
    if ok jails "$_i"; then
      _r=$(req verb=destroy_jail name="smokeq$_i")
      [ "$(st "$_r")" = 200 ] || fail "destroy_jail smokeq$_i from $(id -un): $_r"
    fi
    ! ok devfs "$_i" || um "$_t/j$_i/dev"
    ! ok nullfs "$_i" || um "$_t/n$_i"
  done
  rm -r "$_t"

  [ -z "$_bad" ] || fail "rootless.quotas answered otherwise for:$_bad"
  if [ -n "$_took" ]; then
    vulnerable counts "rootless.quotas let $(id -un) past them:$_took"
  else
    fixed counts
  fi
}

# cpus: 1.1.140 — crated.conf rootless.cpuset holds a tenant's jails to
# CPUs (the crated.conf of the smoke test: 1-2 of the VM's three). Up to
# 1.1.139 there was no such set: a tenant's jail ran on every CPU of the
# host, and set_jail_cpuset put it on any of them. As the tenant, through
# privops-req, in its tree: a jail's CPUs as made, then set_jail_cpuset
# onto CPU 0 (refused) and onto CPU 2 (taken).
cpus() {
  _t=/var/run/crate/$(id -u)/cpus-smoke _ptook= _pbad=
  _ncpu=$(sysctl -n hw.ncpu)
  say "rootless.cpuset 1-2 for the jails of $(id -un); hw.ncpu=$_ncpu"
  [ "$_ncpu" -ge 3 ] || fail "the cpus check needs three CPUs; this host has $_ncpu"
  # mask <jid>: the CPUs of the jail's root set, "1,2"
  mask() { sudo -n cpuset -g -j "$1" | sed -n 's/^jail [0-9]* mask: //p' | tr -d ' '; }
  mkdir -p "$_t/j"
  _r=$(req verb=create_jail name=smokecpu path="$_t/j")
  echo "create_jail smokecpu: $_r"
  [ "$(st "$_r")" = 200 ] || fail "create_jail smokecpu from $(id -un): $_r"
  _pj=$(jls -j smokecpu jid)
  _m=$(mask "$_pj")
  echo "smokecpu (jid $_pj) runs on CPUs ${_m:-none}"
  case "$_m" in
  1,2) ;;
  '')  _pbad="$_pbad made-on:none" ;;
  *)   _ptook="$_ptook made-on($_m)" ;;
  esac
  _s=$(req verb=set_jail_cpuset jid="$_pj" cpuset=0)
  echo "set_jail_cpuset 0 on smokecpu: $_s"
  case "$(st "$_s")" in
  403) ;;
  200) _ptook="$_ptook set-0($(mask "$_pj"))" ;;
  *)   _pbad="$_pbad set-0:$(st "$_s")" ;;
  esac
  _s=$(req verb=set_jail_cpuset jid="$_pj" cpuset=2)
  _m=$(mask "$_pj")
  echo "set_jail_cpuset 2 on smokecpu: $_s; it runs on CPUs ${_m:-none}"
  [ "$(st "$_s"):$_m" = 200:2 ] || _pbad="$_pbad set-2:$(st "$_s"):$_m"
  _d=$(req verb=destroy_jail name=smokecpu)
  [ "$(st "$_d")" = 200 ] || fail "destroy_jail smokecpu from $(id -un): $_d"
  rm -r "$_t"

  [ -z "$_pbad" ] || fail "rootless.cpuset answered otherwise for:$_pbad"
  if [ -n "$_ptook" ]; then
    vulnerable cpus "a jail of $(id -un) ran outside crated.conf rootless.cpuset:$_ptook"
  else
    fixed cpus
  fi
}

# repin: 1.1.173 — crated.conf rootless.cpuset on the jails that are
# there when crated starts. Up to 1.1.172 crated set a tenant's jail's
# CPUs at create_jail only: a jail made before the list was set, or
# under another list, kept the CPUs it had until it went. For this check
# crated comes back with rootless.cpuset 0-1 (it was 1-2), and then with
# 1-2 again. As the tenant, through privops-req, in its tree: a jail on
# CPUs 1-2 with a process bound to CPU 2 (as its root may bind one), and
# a jail narrowed to CPU 2. And a jail of root's, which is no tenant's.
repin() {
  _t=/var/run/crate/$(id -u)/repin-smoke _tt= _tbad=
  sudo -n true 2> /dev/null || fail "the repin check needs sudo -n to restart crated"
  _ncpu=$(sysctl -n hw.ncpu)
  say "rootless.cpuset on the jails that are there when crated starts; hw.ncpu=$_ncpu"
  [ "$_ncpu" -ge 3 ] || fail "the repin check needs three CPUs; this host has $_ncpu"
  # mask <jid>: the CPUs of the jail's root set, "1,2"; pmask <pid>: of a process
  mask()  { sudo -n cpuset -g -j "$1" | sed -n 's/^jail [0-9]* mask: //p' | tr -d ' '; }
  pmask() { sudo -n cpuset -g -p "$1" | sed -n 's/^pid [0-9]* mask: //p' | tr -d ' '; }
  # within <mask> <list>: every CPU of the mask is in the list ("0,1")
  within() {
    [ -n "$1" ] || return 1
    for _c in $(echo "$1" | tr ',' ' '); do
      case ",$2," in *",$_c,"*) ;; *) return 1 ;; esac
    done
  }
  # again <list>: crated comes back with that rootless.cpuset; what its
  # log says of it
  again() {
    _old=$(cat /var/run/crate/crated.pid)
    sudo -n kill "$_old"
    waitfor 30 sh -c "! sudo -n kill -0 $_old 2> /dev/null" || fail "crated $_old did not stop"
    waitfor 10 test ! -S /var/run/crate/crated-privops.sock || fail "crated $_old left its privops socket"
    sudo -n sed -i '' "s/^    cpuset: .*/    cpuset: \"$1\"/" "$CONF"
    sudo -n grep -q "^    cpuset: \"$1\"" "$CONF" || fail "rootless.cpuset $1 is not in $CONF"
    _ll=$(sudo -n cat "$D/crated.log" | wc -l)
    sudo -n /usr/local/sbin/crated -c "$CONF"
    waitfor 30 test -S /var/run/crate/crated-privops.sock ||
      { sudo -n tail -n 20 "$D/crated.log"; fail "crated did not come back with rootless.cpuset $1"; }
    echo "crated is back with rootless.cpuset $1"
    sudo -n tail -n "+$((_ll + 1))" "$D/crated.log" | grep 'cpuset' | sed 's/^/  | /' || true
  }
  # show: the CPUs of the three jails and the three processes now
  show() {
    _ma=$(mask "$_ja") _mb=$(mask "$_jb") _mr=$(mask "$_jr")
    _m1=$(pmask "$_p1") _m2=$(pmask "$_p2") _m3=$(pmask "$_p3")
    echo "$1: smokepina on ${_ma:-none} (its processes on ${_m1:-none} and ${_m2:-none}), smokepinb on ${_mb:-none} (its process on ${_m3:-none}), root's smokepinr on ${_mr:-none}"
  }

  mkdir -p "$_t/a" "$_t/b"
  cp /rescue/sleep "$_t/a/sleep"
  cp /rescue/sleep "$_t/b/sleep"
  for _i in a b; do
    _r=$(req verb=create_jail "name=smokepin$_i" "path=$_t/$_i")
    [ "$(st "$_r")" = 200 ] || fail "create_jail smokepin$_i from $(id -un): $_r"
  done
  _ja=$(jls -j smokepina jid) _jb=$(jls -j smokepinb jid)
  _s=$(req verb=set_jail_cpuset jid="$_jb" cpuset=2)
  [ "$(st "$_s")" = 200 ] || fail "set_jail_cpuset 2 on smokepinb from $(id -un): $_s"
  sudo -n jail -c name=smokepinr path=/ persist
  _jr=$(jls -j smokepinr jid)
  sudo -n daemon -f jexec "$_ja" /sleep 601
  sudo -n daemon -f jexec "$_ja" /sleep 602
  sudo -n daemon -f jexec "$_jb" /sleep 603
  waitfor 10 sh -c "pgrep -j $_ja -f 'sleep 602' > /dev/null && pgrep -j $_jb -f 'sleep 603' > /dev/null" ||
    fail "the processes of smokepina and smokepinb did not start"
  _p1=$(pgrep -j "$_ja" -f 'sleep 601') _p2=$(pgrep -j "$_ja" -f 'sleep 602') _p3=$(pgrep -j "$_jb" -f 'sleep 603')
  sudo -n cpuset -l 2 -p "$_p2"
  show "made under rootless.cpuset 1-2"
  _mr0=$_mr
  [ "$_ma:$_mb:$_m1:$_m2:$_m3" = "1,2:2:1,2:2:2" ] || _tbad="$_tbad as-made($_ma:$_mb:$_m1:$_m2:$_m3)"

  again 0-1
  show "under rootless.cpuset 0-1"
  # smokepina keeps what it has of the list, smokepinb has none of it
  case "$_ma" in
  1)   within "$_m1" 0,1 && within "$_m2" 0,1 || _tbad="$_tbad processes-of-smokepina($_m1;$_m2)" ;;
  1,2) _tt="$_tt smokepina-keeps-cpus($_ma)" ;;
  *)   _tbad="$_tbad smokepina($_ma)" ;;
  esac
  case "$_mb" in
  0,1) within "$_m3" 0,1 || _tbad="$_tbad process-of-smokepinb($_m3)" ;;
  2)   _tt="$_tt smokepinb-keeps-cpus($_mb)" ;;
  *)   _tbad="$_tbad smokepinb($_mb)" ;;
  esac
  [ "$_mr" = "$_mr0" ] || _tbad="$_tbad roots-jail-moved($_mr0-to-$_mr)"
  # the tenant cannot put it back
  _s=$(req verb=set_jail_cpuset jid="$_ja" cpuset=2)
  echo "set_jail_cpuset 2 on smokepina: $_s"
  [ "$(st "$_s")" = 403 ] || _tbad="$_tbad set-2-under-0-1:$(st "$_s")"

  again 1-2
  show "under rootless.cpuset 1-2 again"
  if [ -z "$_tt" ]; then
    # smokepina was within the list and is left as it was; smokepinb is cut to CPU 1
    [ "$_ma:$_mb" = "1:1" ] || _tbad="$_tbad back-under-1-2($_ma:$_mb)"
    within "$_m1" 1,2 && within "$_m2" 1,2 && within "$_m3" 1,2 || _tbad="$_tbad processes-back-under-1-2($_m1;$_m2;$_m3)"
  fi
  [ "$_mr" = "$_mr0" ] || _tbad="$_tbad roots-jail-moved($_mr0-to-$_mr)"

  sudo -n kill "$_p1" "$_p2" "$_p3" 2> /dev/null || true
  for _i in a b; do
    _d=$(req verb=destroy_jail "name=smokepin$_i")
    [ "$(st "$_d")" = 200 ] || fail "destroy_jail smokepin$_i from $(id -un): $_d"
  done
  sudo -n jail -r smokepinr
  waitfor 30 nojail smokepina || fail "smokepina is still there"
  waitfor 30 nojail smokepinb || fail "smokepinb is still there"
  rm -r "$_t"

  [ -z "$_tbad" ] || fail "rootless.cpuset on the jails that were there answered otherwise for:$_tbad"
  if [ -n "$_tt" ]; then
    vulnerable repin "a jail of $(id -un) that was there when crated started runs outside rootless.cpuset:$_tt"
  else
    fixed repin
  fi
}

# wire: 1.1.145 — crated reads a privops request itself. Up to 1.1.144
# libnv did (nvlist_recv), once the whole request was queued on the
# socket. How much can be queued is the sender's to say (SO_SNDBUF): with
# the default 8 KiB a request of 100 KiB never was, and crated answered
# 408 after 30 s; with a large one, a tenant had 1 MiB of nvlists in one
# another unpacked, which nvlist_destroy frees by recursion on a thread
# stack of 2 MiB (on 14.4/amd64 26000 of them fit). Descriptors that came with a request and that no field
# referred to stayed open in crated. As the tenant, through privops-req
# and privops-raw; the host side counts crated's descriptors. If crated
# is gone after the nested request, it is started again for what follows.
cratedfds() { sudo -n procstat -f "$1" | wc -l | tr -d ' '; }
wire() {
  _took=
  say "requests of $(id -un)'s that crated reads: a large one, stray descriptors, nested nvlists"
  sudo -n true 2> /dev/null || fail "the wire check needs sudo -n for the host side"
  _raw=$D/user/privops-raw _sock=/var/run/crate/crated-privops.sock
  cc -Wall -Werror -o "$_raw" tests/smoke/privops-raw.c || fail "cannot build privops-raw"
  _pid=$(cat /var/run/crate/crated.pid)

  _pad=$(head -c 102400 /dev/zero | tr '\0' x)
  _t0=$(date +%s)
  _r=$(req verb=smoke_no_such_verb pad="$_pad" 2>&1) || true
  echo "a request of 100 KiB, after $(($(date +%s) - _t0)) s: $_r"
  # crated's answer to the verb, not to the size
  case "$(st "$_r")" in 400|404) ;; *) _took="$_took a 100 KiB request got no answer;" ;; esac

  _f0=$(cratedfds "$_pid") _i=0 _as=
  while [ "$_i" -lt 10 ]; do
    _a=$("$_raw" "$_sock" fds) || fail "privops-raw fds"
    _as="$_as $_a" _i=$((_i + 1))
  done
  sleep 2
  _f1=$(cratedfds "$_pid")
  echo "ten requests with three stray descriptors each:$_as; crated's descriptors: $_f0, then $_f1"
  [ "$((_f1 - _f0))" -lt 20 ] || _took="$_took crated kept $((_f1 - _f0)) descriptors;"

  _a=$("$_raw" "$_sock" nest 26000) || fail "privops-raw nest"
  sleep 2
  if sudo -n kill -0 "$_pid" 2> /dev/null; then
    echo "26000 nvlists in one another: $_a; crated $_pid runs"
  else
    echo "26000 nvlists in one another: $_a; crated $_pid is gone"
    _took="$_took a nested request ended crated;"
    sudo -n rm -f "$_sock"
    sudo -n /usr/local/sbin/crated -c "$CONF"
    waitfor 30 test -S "$_sock" || { sudo -n tail -n 20 "$D/crated.log"; fail "crated did not come back"; }
    waitfor 30 test -s /var/run/crate/crated.pid || fail "crated wrote no pid file"
  fi

  if [ -n "$_took" ]; then
    vulnerable wire "requests of $(id -un)'s:$_took"
  else
    [ "$_a" = 400 ] || fail "nested nvlists were answered $_a, not 400"
    fixed wire
  fi
}

# caps: 1.1.139 — crated.conf rctl_umbrella caps each jail of a tenant,
# keyed on the jail (the kernel keys a jail's rules on its name). Up to
# 1.1.138 it went to loginclass crate-<uid>, a class no process of the
# tenant's is in, so the tenant's jail ran without it — and where racct
# is off (kern.racct.enable, a boot-time tunable; 0 in this VM) the rule
# failed in crated's log and create_jail answered 200 all the same. A
# jail with children is capped by nothing its child's processes are held
# by (the kernel links a process to its own jail's rules). For this
# check, the last of the user phase, crated comes back with an umbrella
# (maxproc: 64). As the tenant, through privops-req, in its tree: a jail
# with children.max=1, then one without; with racct on, a set_rctl above
# the cap too.
caps() {
  _t=/var/run/crate/$(id -u)/caps-smoke _ctook= _cbad=
  sudo -n true 2> /dev/null || fail "the caps check needs sudo -n to restart crated"
  _racct=$(sysctl -n kern.racct.enable 2> /dev/null) || _racct=0
  say "rctl_umbrella (maxproc: 64) on the jails of $(id -un); kern.racct.enable=$_racct"
  _old=$(cat /var/run/crate/crated.pid)
  sudo -n kill "$_old"
  waitfor 30 sh -c "! sudo -n kill -0 $_old 2> /dev/null" || fail "crated $_old did not stop"
  waitfor 10 test ! -S /var/run/crate/crated-privops.sock || fail "crated $_old left its privops socket"
  printf 'rctl_umbrella:\n    maxproc: 64\n' | sudo -n tee -a "$CONF" > /dev/null
  sudo -n /usr/local/sbin/crated -c "$CONF"
  waitfor 30 test -S /var/run/crate/crated-privops.sock ||
    { sudo -n tail -n 20 "$D/crated.log"; fail "crated did not come back with rctl_umbrella"; }
  sudo -n grep 'rctl_umbrella' "$D/crated.log" || true
  mkdir -p "$_t/j1" "$_t/j2"

  _r=$(req verb=create_jail name=smokecap1 path="$_t/j1" parameters=children.max=1)
  echo "create_jail smokecap1 with children.max=1: $_r"
  case "$(st "$_r")" in
  403) ;;
  200) _ctook="$_ctook children"
       _d=$(req verb=destroy_jail name=smokecap1)
       [ "$(st "$_d")" = 200 ] || _cbad="$_cbad destroy-smokecap1:$(st "$_d")" ;;
  *)   _cbad="$_cbad children:$(st "$_r")" ;;
  esac

  _r=$(req verb=create_jail name=smokecap2 path="$_t/j2")
  echo "create_jail smokecap2: $_r"
  if [ "$(st "$_r")" = 200 ]; then
    if [ "$_racct" = 1 ]; then
      _rules=$(sudo -n rctl -n jail:smokecap2 2>&1 || true)
      echo "rules on jail:smokecap2: ${_rules:-none}"
      echo "$_rules" | grep -qx 'jail:smokecap2:maxproc:deny=64' || _ctook="$_ctook uncapped"
      _s=$(req verb=set_rctl jid="$(jls -j smokecap2 jid)" key=maxproc value=100)
      echo "set_rctl maxproc=100 on smokecap2: $_s"
      [ "$(st "$_s")" = 403 ] || _ctook="$_ctook above-cap($(st "$_s"))"
    else
      _ctook="$_ctook uncapped(racct-off)"
    fi
    _d=$(req verb=destroy_jail name=smokecap2)
    [ "$(st "$_d")" = 200 ] || _cbad="$_cbad destroy-smokecap2:$(st "$_d")"
  elif [ "$_racct:$(st "$_r")" != 0:409 ]; then
    _cbad="$_cbad create:$(st "$_r")"
  fi
  rm -r "$_t"

  [ -z "$_cbad" ] || fail "rctl_umbrella answered otherwise for:$_cbad"
  if [ -n "$_ctook" ]; then
    vulnerable caps "a jail of $(id -un) went without crated.conf rctl_umbrella:$_ctook"
  else
    fixed caps
  fi
}

# dataplane: 1.1.147 — jails of per-user callers do not reach one another
# through the host's forwarding. Their members of the network_pool bridge
# are private, so nothing passes at layer 2; but up to 1.1.146 the host
# forwarded what a pool jail sent to its gateway back out the bridge, to
# another pool jail, and passed packets between a routed epair (a NAT-mode
# jail) and the pool bridge both ways. crated and crate(1) take the pool
# from crate.yml, so crated comes back with one, and with ipfw loaded
# (accepting: this VM has no firewall of its own). As the tenant, through privops-req: jails a and b on the
# pool, c on a routed epair; their addresses and routes with sudo -n, as
# each jail's root would set them. One datagram each way; the host's own
# has to arrive at every listener.
dataplane() {
  _t=/var/run/crate/$(id -u)/dp-smoke _y=/usr/local/etc/crate.yml _dtook= _dbad=
  _ra=10.66.77.10 _rb=10.66.77.11 _gw=10.66.77.1
  say "jails of $(id -un) through the host: pool to pool, NAT to pool, pool to NAT"
  sudo -n true 2> /dev/null || fail "the dataplane check needs sudo -n for the host side"
  [ ! -e "$_y" ] || fail "$_y exists: this check writes its own"
  if ! kldstat -q -m ipfw; then
    sudo -n kenv net.inet.ip.fw.default_to_accept=1 > /dev/null
    sudo -n sh -c 'kldload ipfw && ipfw -q add 65000 allow ip from any to any'
  fi
  _fwd=$(sysctl -n net.inet.ip.forwarding)
  sudo -n sysctl net.inet.ip.forwarding=1 > /dev/null
  printf 'network_pool: 10.66.77.0/24\nnetwork_pool_user_bits: 0\n' | sudo -n tee "$_y" > /dev/null
  _old=$(cat /var/run/crate/crated.pid)
  sudo -n kill "$_old"
  waitfor 30 sh -c "! sudo -n kill -0 $_old 2> /dev/null" || fail "crated $_old did not stop"
  waitfor 10 test ! -S /var/run/crate/crated-privops.sock || fail "crated $_old left its privops socket"
  sudo -n sed -i '' -e 's/^        epairs: 2$/        epairs: 3/' -e 's/^        jails: 2$/        jails: 3/' "$CONF"
  sudo -n /usr/local/sbin/crated -c "$CONF"
  waitfor 30 test -S /var/run/crate/crated-privops.sock ||
    { sudo -n tail -n 20 "$D/crated.log"; fail "crated did not come back with a network_pool"; }

  # dreq <key=value...>: a request that has to be answered 200, its reply in _dr
  dreq() { _dr=$(req "$@"); [ "$(st "$_dr")" = 200 ] || fail "$* from $(id -un): $_dr"; }
  # djail <name> [bridge]: jail smokedp<name>, an epair's b half in it, the
  # a half on the bridge or the host; _dj and _da
  djail() {
    mkdir -p "$_t/$1"
    cp /rescue/nc "$_t/$1/nc"; ln "$_t/$1/nc" "$_t/$1/route"   # one binary, by its name
    dreq verb=create_jail "name=smokedp$1" "path=$_t/$1" vnet=true
    _dj=$(jls -j "smokedp$1" jid)
    dreq verb=create_epair
    _da=$(echo "$_dr" | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
    dreq verb=configure_iface "jid=$_dj" "ifname=${_da%a}b" ${2:+"bridge=$2"}
    dreq verb=set_iface_up "ifname=$_da"
  }
  dreq verb=create_bridge name=crate0 pool_gateway=true
  djail a crate0; _ja=$_dj _aa=$_da
  sudo -n ifconfig -j "$_ja" "${_aa%a}b" inet "$_ra/24" up
  djail b crate0; _jb=$_dj _ab=$_da
  sudo -n ifconfig -j "$_jb" "${_ab%a}b" inet "$_rb/24" up
  djail c; _jc=$_dj _ac=$_da
  _u=${_ac#epair}; _u=$((100 + 2 * ${_u%a}))   # RunPure::epairIp4
  _hc=10.0.$((_u / 256)).$((_u % 256)) _rc4=10.0.$((_u / 256)).$((_u % 256 + 1))
  sudo -n ifconfig "$_ac" inet "$_hc/31" up
  sudo -n ifconfig -j "$_jc" "${_ac%a}b" inet "$_rc4/31" up
  # what the jail's root would add: the way to the other through the host
  sudo -n jexec "$_ja" /route -q add -host "$_rb" "$_gw"
  sudo -n jexec "$_ja" /route -q add default "$_gw"
  sudo -n jexec "$_jc" /route -q add default "$_hc"
  echo "a $_ra ($_aa on crate0), b $_rb ($_ab on crate0), c $_rc4 ($_ac, $_hc on the host)"
  ifconfig crate0
  sudo -n ipfw list

  # dsend <what> <from jid> <to jid> <address>: one line by UDP; what
  # arrived, or — nothing did — the host's own line has to
  dsend() {
    _df=$D/user/dp.$1
    sudo -n jexec "$3" /nc -d -u -l -n "$4" 5000 < /dev/null > "$_df" 2> /dev/null &
    sleep 1
    for _i in 1 2 3; do
      echo "from-$1" | sudo -n jexec "$2" /nc -u -n -w 1 "$4" 5000 > /dev/null 2>&1 || true
    done
    if grep -q "from-$1" "$_df"; then
      echo "$1: arrived"
      _dtook="$_dtook $1"
    else
      echo from-host | nc -u -n -w 1 "$4" 5000 > /dev/null 2>&1 || true
      sleep 1
      echo "$1: did not arrive; from the host: $(tr '\n' ' ' < "$_df")"
      grep -q from-host "$_df" || _dbad="$_dbad $1:host-not-heard"
    fi
    sudo -n pkill -j "$3" nc || true
  }
  dsend pool-to-pool "$_ja" "$_jb" "$_rb"
  dsend nat-to-pool "$_jc" "$_jb" "$_rb"
  dsend pool-to-nat "$_ja" "$_jc" "$_rc4"

  # with its epair pair (1.1.137), and crate0 with its last member
  for _i in a b c; do dreq verb=destroy_jail "name=smokedp$_i"; done
  for _i in "$_aa" "$_ab" "$_ac" crate0; do
    ! ifconfig "$_i" > /dev/null 2>&1 || sudo -n ifconfig "$_i" destroy
  done
  rm -r "$_t"
  sudo -n rm "$_y"
  sudo -n sysctl "net.inet.ip.forwarding=$_fwd" > /dev/null

  [ -z "$_dbad" ] || fail "the dataplane check could not tell:$_dbad"
  case "$_dtook" in
  '') fixed dataplane ;;
  ' pool-to-pool nat-to-pool pool-to-nat')
      vulnerable dataplane "a jail of $(id -un) reached another through the host:$_dtook" ;;
  *)  fail "a jail of $(id -un) reached another through the host:$_dtook" ;;
  esac
}

# stackrules: 1.1.148 — a stack's network_policy and crated's isolation
# of per-user epairs and bridges keep apart in ipfw. Up to 1.1.147 both
# numbered their rules from 30000: the policy of a stack lost a rule with
# the first epair crated isolated under its number, and most of them with
# the next start of crated; and a policy rule at 30000 passed for crated's
# own rule on a tenant's bridges, which then went without. Root's stack
# with sudo -n (the smoke crate, four networks, default: deny — each
# bridge refuses the three other subnets), the tenant through
# privops-req. After dataplane, which loaded ipfw.
stackrules() {
  _t=/var/run/crate/$(id -u)/stk-smoke _y=$D/user/stack.yml _stook=
  say "the network_policy of root's stack beside the isolation of $(id -un)'s epair and bridge"
  sudo -n true 2> /dev/null || fail "the stackrules check needs sudo -n for the host side"
  kldstat -q -m ipfw || fail "the stackrules check needs ipfw (dataplane loads it)"
  _bi=$(sysctl -n net.link.bridge.ipfw 2> /dev/null) || _bi=
  cat > "$_y" <<EOF
containers:
    $NAME:
        crate: $D/$NAME.crate
networks:
    n0: { bridge: bridge90, subnet: 10.90.0.0/24 }
    n1: { bridge: bridge91, subnet: 10.90.1.0/24 }
    n2: { bridge: bridge92, subnet: 10.90.2.0/24 }
    n3: { bridge: bridge93, subnet: 10.90.3.0/24 }
network_policy:
    default: deny
EOF
  # policy <when>: the policy's rules in ipfw now, their number in _pn
  policy() {
    sudo -n ipfw list > "$D/user/ipfw.list"
    _pn=$(grep -c ' via bridge9[0-3]' "$D/user/ipfw.list") || true
    echo "$1: $_pn rules of the stack's policy"
  }
  sudo -n crate stack up "$_y" > "$D/user/stack.log" 2>&1 || { cat "$D/user/stack.log"; fail "crate stack up"; }
  policy "after stack up"
  cat "$D/user/ipfw.list"
  [ "$_pn" = 12 ] || { cat "$D/user/stack.log"; fail "the stack's policy has $_pn rules, not 12"; }

  mkdir -p "$_t/j"
  _r=$(req verb=create_jail name=smokestk path="$_t/j" vnet=true)
  [ "$(st "$_r")" = 200 ] || fail "create_jail smokestk from $(id -un): $_r"
  _r=$(req verb=create_epair)
  _a=$(echo "$_r" | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  [ -n "$_a" ] || fail "create_epair from $(id -un): $_r"
  # a policy rule where a stack of an older crate has it, at the number of
  # this epair's
  _on=${_a#epair}; _on=$((30001 + ${_on%a}))
  sudo -n ipfw -q add "$_on" deny ip from 10.90.9.0/24 to any via bridge94
  _r=$(req verb=configure_iface jid="$(jls -j smokestk jid)" ifname="${_a%a}b")
  [ "$(st "$_r")" = 200 ] || fail "configure_iface ${_a%a}b from $(id -un): $_r"
  policy "with $_a isolated"
  grep " $_a" "$D/user/ipfw.list" || fail "no isolation rules for $_a"
  [ "$_pn" = 12 ] || _stook="$_stook isolate($_pn)"
  _r=$(req verb=destroy_jail name=smokestk)
  [ "$(st "$_r")" = 200 ] || fail "destroy_jail smokestk from $(id -un): $_r"
  rm -r "$_t"

  _r=$(req verb=create_bridge name=bridge79)
  [ "$(st "$_r")" = 200 ] || fail "create_bridge bridge79 from $(id -un): $_r"
  policy "with $_a gone and bridge79 of $(id -un)"
  ! grep " $_a" "$D/user/ipfw.list" || fail "the isolation rules of $_a stayed"
  _older=$(grep ' via bridge94' "$D/user/ipfw.list") || true
  echo "the policy rule of an older crate: ${_older:-gone}"
  [ -z "$_older" ] || sudo -n ipfw -q delete "$_on"
  grep 'crate_own_bridges' "$D/user/ipfw.list" || _stook="$_stook own-bridge-open"
  sudo -n ifconfig bridge79 destroy
  # and once more: crated knows its own rule again
  _r=$(req verb=create_bridge name=bridge79)
  [ "$(st "$_r")" = 200 ] || fail "create_bridge bridge79 again from $(id -un): $_r"
  _own=$(sudo -n ipfw list | grep -c 'crate_own_bridges') || true
  sudo -n ifconfig bridge79 destroy

  _old=$(cat /var/run/crate/crated.pid)
  sudo -n kill "$_old"
  waitfor 30 sh -c "! sudo -n kill -0 $_old 2> /dev/null" || fail "crated $_old did not stop"
  waitfor 10 test ! -S /var/run/crate/crated-privops.sock || fail "crated $_old left its privops socket"
  sudo -n /usr/local/sbin/crated -c "$CONF"
  waitfor 30 test -S /var/run/crate/crated-privops.sock ||
    { sudo -n tail -n 20 "$D/crated.log"; fail "crated did not come back"; }
  policy "after a restart of crated"
  [ "$_pn" = 12 ] || _stook="$_stook restart($_pn)"

  sudo -n crate stack down "$_y" > "$D/user/stack.log" 2>&1 || { cat "$D/user/stack.log"; fail "crate stack down"; }
  policy "after stack down"
  [ "$_pn" = 0 ] || { cat "$D/user/stack.log" "$D/user/ipfw.list"; fail "stack down left $_pn rules of the policy"; }
  for _i in bridge90 bridge91 bridge92 bridge93; do
    ! ifconfig "$_i" > /dev/null 2>&1 || sudo -n ifconfig "$_i" destroy
  done
  [ -z "$_bi" ] || sudo -n sysctl "net.link.bridge.ipfw=$_bi" > /dev/null

  case "$_stook" in
  '') fixed stackrules
      [ -n "$_older" ] || fail "the isolation of $_a took the policy rule of an older crate at $_on"
      [ "$_own" = 1 ] || fail "$_own rules on the bridges of per-user callers, not one" ;;
  ' isolate('*' own-bridge-open restart('*)
      vulnerable stackrules "crated's isolation and a stack's policy took each other's rules:$_stook" ;;
  *)  fail "crated's isolation and a stack's policy took each other's rules:$_stook" ;;
  esac
}

# outbound: 1.1.149 — `outbound:` of a NAT-mode jail is the list of what
# it may reach, and what it may not is refused. Up to 1.1.148 every list
# that allowed anything ended in a NAT rule to anywhere (`dns` reached the
# whole WAN), `none` with an inbound port was not held to anything, and a
# forwarded port did not answer the host's LAN without `lan`. A crate with
# a forwarded port and `outbound: ${OUT}` run as root and through crated,
# on an uplink made here: the interface smokewan0 with the host's default
# routes, its other end in the jail smokeup, which is the LAN
# (192.0.2.1), the WAN (198.51.100.1) and the resolver (198.51.100.53),
# and has a route back to the jails' own addresses, so that a packet that
# got out without NAT is seen as well. Needs ipfw (dataplane).
#
# out6: 1.1.177 — the same list over IPv6. The jail's IPv6 address is
# unique-local and pf translates it; ipfw has the bans. Up to 1.1.176 pf
# translated to anywhere when the list had `wan` and nothing otherwise:
# with `lan` alone the LAN saw the jail's own address (and no host of a
# LAN has a route back to it), and with `wan` alone a packet to the LAN
# was translated like any other — where pf comes before ipfw on the way
# out, ipfw's ban of the LAN no longer knew it for the jail's. And `dns`
# let UDP to port 53 of any IPv6 address out, where over IPv4 it is the
# host's resolver alone. The uplink notes who connects to its port 7002;
# pf is loaded for the last runs and unloaded after them. The last two of
# them are with ipfw's IPv6 hook taken off and put back, which is how the
# other order of the two on the way out is asked for; the counters of the
# jail's ipfw rules, printed for them, say which order it was.
#
# outoth: 1.1.178 — and through another interface of the host's. The
# rules of the list named the interface of the default route, so what
# the host routes elsewhere (a VPN, a second NIC) left untranslated,
# whatever the list — `none` as well. Here that interface is a gif tunnel
# to the uplink jail with addresses of its own at both ends; the uplink
# has a route back to the jails, so what leaves untranslated is answered.
# Only a jail with both wan and lan in its list is let out there.
#
# outaddr: 1.1.179 — and from an address the rules do not name. They are
# written for the address crate gave the jail; its root can give it
# another (here the host does, in the jail's vnet, as that root could)
# and send from it: nothing held a root-run jail to its own address
# (crated has held a per-user caller's since 1.1.128). The datagram is
# for the uplink's port 7003. And the jail's link-local IPv6 address,
# which it always has, reached the host with no `host` in the list.
#
# outudp: 1.1.180 — and UDP from a forwarded port. The jail answers
# through `inbound-udp` (host 8082 -> jail 8083) whatever the list says,
# and ipfw let everything from that port out as an answer: a datagram
# the jail sent from it on its own, to anywhere, left as the host's.
# Each run sends such datagrams to the WAN and the LAN (they should
# arrive only where the list lets the jail go), and the uplink asks the
# port from both sides and must get its answer in every run.
#
# pfstates: 1.1.181 — and what pf remembers of a jail that is gone.
# Flushing the jail's anchor removed its nat and rdr rules, and pf kept
# the states they had made: the next jail on that epair number has the
# same addresses, and a packet of its own with the ports of such a
# state was translated by it — where pf comes before ipfw on the way
# out, ahead of the bans of the new jail's list (seen by outudp in
# 1.1.180). Each pf run is asked through its forwarded port right
# before it stops, and no state may name the jail's address afterwards.
outbound() {
  _u=$D/user/ob _otook= _obad= _o6= _o6bad= _pf= _ooth= _oothbad= _oothseen=
  _oaddr= _oaddrbad= _oudp= _oudpbad= _opfs=
  say "outbound: of NAT-mode jails, root's and $(id -un)'s"
  sudo -n true 2> /dev/null || fail "the outbound check needs sudo -n for the host side"
  kldstat -q -m ipfw || fail "the outbound check needs ipfw (dataplane loads it)"
  mkdir -p "$_u"
  cat > "$_u/smokenet.yml" <<'EOF'
base:
    keep:
        - /bin/sh
        - /bin/sleep
run:
    command: "/bin/sh -c 'echo smoke-ok; exec /bin/sleep 900'"
options:
    net:
        outbound: ${OUT:-none}
        ipv6: true
        inbound-tcp:
            8081: 8080
        inbound-udp:
            8082: 8083
EOF
  sudo -n crate create -s "$_u/smokenet.yml" -o "$_u/smokenet.crate" > "$_u/create.log" 2>&1 ||
    { tail -n 20 "$_u/create.log"; fail "crate create of the NAT-mode crate"; }
  sudo -n chmod 0644 "$_u/smokenet.crate"

  # the uplink
  _gw=$(route -n get default 2> /dev/null | awk '/gateway:/ { print $2 }') || true
  _gw6=$(route -n -6 get default 2> /dev/null | awk '/gateway:/ { print $2 }') || true
  _me=${SSH_CLIENT:-}; _me=${_me%% *}
  if [ -n "$_me" ] && route -n get "$_me" 2> /dev/null | grep -q 'gateway:'; then
    sudo -n route -q add -host "$_me" "$_gw"   # this login does not go with the default route
  fi
  _ue=$(sudo -n ifconfig epair create)
  sudo -n jail -c name=smokeup path=/ vnet persist
  # a wire carries whole checksums; an epair leaves them to the receiver,
  # and ipfw's NAT needs them
  for _i in "$_ue" "${_ue%a}b"; do
    for _c in -txcsum -txcsum6 -rxcsum -rxcsum6; do
      sudo -n ifconfig "$_i" "$_c" 2> /dev/null || echo "$_i: no $_c"
    done
  done
  sudo -n ifconfig "$_ue"
  sudo -n ifconfig "$_ue" name smokewan0 > /dev/null
  sudo -n ifconfig "${_ue%a}b" vnet smokeup
  sudo -n ifconfig smokewan0 inet 192.0.2.2/24 up
  sudo -n ifconfig smokewan0 inet6 -ifdisabled
  sudo -n ifconfig smokewan0 inet6 2001:db8:1::2 prefixlen 64 no_dad
  up() { sudo -n jexec smokeup "$@"; }
  up ifconfig lo0 inet 127.0.0.1/8 up
  up ifconfig lo0 inet 198.51.100.1/32 alias
  up ifconfig lo0 inet 198.51.100.53/32 alias
  up ifconfig lo0 inet6 2001:db8:2::1 prefixlen 128 no_dad
  up ifconfig "${_ue%a}b" inet 192.0.2.1/24 up
  up ifconfig "${_ue%a}b" inet6 -ifdisabled
  up ifconfig "${_ue%a}b" inet6 2001:db8:1::1 prefixlen 64 no_dad
  up route -q add -net 10.0.0.0/8 192.0.2.2
  up route -q -6 add -net fd00:c7a7:e::/48 2001:db8:1::2
  # 1.1.178: another interface of the host's — a tunnel over that wire
  _g=$(sudo -n ifconfig gif create) || fail "ifconfig gif create"
  sudo -n ifconfig "$_g" name smokeoth0 > /dev/null
  sudo -n ifconfig smokeoth0 tunnel 192.0.2.2 192.0.2.1
  sudo -n ifconfig smokeoth0 inet 203.0.113.2 203.0.113.1 netmask 255.255.255.255 up
  sudo -n ifconfig smokeoth0 inet6 -ifdisabled
  sudo -n ifconfig smokeoth0 inet6 2001:db8:3::2 2001:db8:3::1 prefixlen 128 no_dad
  _gu=$(up ifconfig gif create) || fail "ifconfig gif create in the uplink jail"
  up ifconfig "$_gu" tunnel 192.0.2.1 192.0.2.2
  up ifconfig "$_gu" inet 203.0.113.1 203.0.113.2 netmask 255.255.255.255 up
  up ifconfig "$_gu" inet6 -ifdisabled
  up ifconfig "$_gu" inet6 2001:db8:3::1 2001:db8:3::2 prefixlen 128 no_dad
  [ -z "$_gw" ] || sudo -n route -q delete default
  sudo -n route -q add default 192.0.2.1
  [ -z "$_gw6" ] || sudo -n route -q -6 delete default
  sudo -n route -q -6 add default 2001:db8:1::1
  cat /etc/resolv.conf > "$_u/resolv.conf"
  cat /etc/hosts > "$_u/hosts"
  # this resolver never answers; sudo may look the host's own name up
  echo "127.0.0.1 $(hostname)" | sudo -n tee -a /etc/hosts > /dev/null
  printf 'nameserver 198.51.100.53\noptions timeout:1 attempts:1\n' | sudo -n tee /etc/resolv.conf > /dev/null

  # who answers: port 7001 of every address, and the resolver's 53
  up nc -4 -d -l -k 7001 > /dev/null 2>&1 &
  up nc -6 -d -l -k 7001 > /dev/null 2>&1 &
  up nc -4 -d -l -k 53 > /dev/null 2>&1 &
  up nc -4 -d -u -l -k 53 > "$_u/dns.log" 2> /dev/null &
  up nc -6 -d -u -l -k 53 > "$_u/dns6.log" 2> /dev/null &          # 1.1.177: no resolver
  : > "$_u/peers.log"
  up nc -6 -n -v -d -l -k 7002 > /dev/null 2>> "$_u/peers.log" &   # 1.1.177: who connects
  up nc -4 -d -u -l -k 7003 > "$_u/spoof.log" 2> /dev/null &       # 1.1.179
  up nc -6 -d -u -l -k 7003 > "$_u/spoof6.log" 2> /dev/null &
  nc -4 -d -l -k 7001 > /dev/null 2>&1 & _h4p=$!
  nc -6 -d -l -k 7001 > /dev/null 2>&1 & _h6p=$!
  # 1.1.178: the tunnel carries (the host itself gets through it)
  sleep 1
  for _t in 203.0.113.1 2001:db8:3::1; do
    nc -n -z -w 2 "$_t" 7001 > /dev/null 2>&1 || nc -n -z -w 2 "$_t" 7001 ||
      { ifconfig smokeoth0; up ifconfig "$_gu"; fail "the host does not reach $_t through the tunnel"; }
  done
  # 1.1.179: port 7003 takes datagrams
  echo ctl-7003 | nc -n -u -w 1 198.51.100.1 7003 > /dev/null 2>&1 || true
  echo ctl-7003 | nc -n -u -w 1 2001:db8:2::1 7003 > /dev/null 2>&1 || true
  sleep 1
  grep -q ctl-7003 "$_u/spoof.log" && grep -q ctl-7003 "$_u/spoof6.log" ||
    fail "the uplink's port 7003 does not take the host's own datagrams"

  # reach <what> <command...>: the connection is made, in up to 3 tries
  reach() {
    _w=$1; shift
    for _i in 1 2 3; do
      if "$@" > /dev/null 2>&1; then : > "$_o/$_w"; return 0; fi
      sleep 1
    done
  }
  # ob <root|user> <list>: one run, what it reached and what reached it
  # pfstates <address>: pf's states that name it, on either side of a
  # translation (`addr[port]` for IPv6, `addr:port` for IPv4)
  pfstates() { sudo -n pfctl -ss 2> /dev/null | grep -F -e " $1[" -e "($1[" -e " $1:" -e "($1:" || true; }
  nopfstates() { [ -z "$(pfstates "$1")" ]; }
  ob() {
    _o=$_u/$1; rm -rf "$_o"; mkdir "$_o"
    # 1.1.180: pf keeps the states of a jail that is gone, and the next
    # one here has its address and sends from the same port to the same
    # place: with pf ahead of ipfw on the way out, the old state
    # translated the new jail's datagram before ipfw saw whose it was
    # (TODO; seen once, wan then lan). Each run starts without them.
    [ -z "$_pf" ] || sudo -n pfctl -q -F states 2> /dev/null || true
    if [ "$1" = root ]; then
      _as="sudo -n" _dir=/var/run/crate/0 _log=/var/log/crate/smokenet/console.log
    else
      _as= _dir=/var/run/crate/$(id -u) _log=/var/run/crate/$(id -u)/logs/smokenet/console.log
    fi
    sudo -n rm -f "$_log"
    # shellcheck disable=SC2086
    nohup $_as crate run --var "OUT=$2" -f "$_u/smokenet.crate" > "$_o/run.log" 2>&1 &
    _pid=$!
    waitfor 60 findjail "$_dir/jail-smokenet-" && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
      { cat "$_o/run.log"; fail "crate run with outbound: $2 as $1"; }
    sudo -n cp /rescue/nc "$P/nc"
    inj() { sudo -n jexec "$J" "$@"; }
    sudo -n ifconfig -j "$J" > "$_o/ifconfig"
    _j4=$(awk '$1 == "inet" && $2 ~ /^10\./ { print $2; exit }' "$_o/ifconfig")
    _j6=$(awk '$1 == "inet6" && $2 ~ /^fd00:/ { print $2; exit }' "$_o/ifconfig")
    _if=$(route -n get "$_j4" | awk '/interface:/ { print $2 }')
    _h4=$(ifconfig "$_if" | awk '$1 == "inet" { print $2; exit }')
    _h6=$(ifconfig "$_if" | awk '$1 == "inet6" && $2 ~ /^fd00:/ { print $2; exit }')
    inj /nc -4 -d -l -k 8080 > /dev/null 2>&1 &
    inj /nc -6 -d -l -k 8080 > /dev/null 2>&1 &
    sleep 1
    _ps=
    for _t in "wan 198.51.100.1 7001" "lan 192.0.2.1 7001" "host $_h4 7001" "dnstcp 198.51.100.53 53" \
              "wan6 2001:db8:2::1 7001" "lan6 2001:db8:1::1 7001" "host6 $_h6 7001" \
              "oth 203.0.113.1 7001" "oth6 2001:db8:3::1 7001"; do
      # shellcheck disable=SC2086
      set -- "$1" "$2" $_t
      reach "$3" inj /nc -n -z -w 1 "$4" "$5" & _ps="$_ps $!"
    done
    reach in-lan up nc -n -z -w 1 192.0.2.2 8081 & _ps="$_ps $!"
    reach in-wan up nc -n -z -w 1 -s 198.51.100.1 192.0.2.2 8081 & _ps="$_ps $!"
    reach from-host nc -n -z -w 1 "$_j4" 8080 & _ps="$_ps $!"
    reach from-host6 nc -n -z -w 1 "$_j6" 8080 & _ps="$_ps $!"
    # 1.1.179: the host, from the jail's link-local address
    _jif=$(awk -F: '/^epair[0-9]+[ab]:/ { print $1; exit }' "$_o/ifconfig")
    _hll=$(ifconfig "$_if" | awk '$1 == "inet6" && $2 ~ /^fe80:/ { sub(/%.*/, "", $2); print $2; exit }')
    [ -z "$_hll" ] || [ -z "$_jif" ] || { reach hostll inj /nc -n -z -w 1 "$_hll%$_jif" 7001 & _ps="$_ps $!"; }
    _q="q-$1-$J-$(echo "$2" | tr ' ' '-')-"   # 1.1.177: the jid — "wan" is the start of "wan dns"
    echo "$_q" | inj /nc -n -u -w 1 198.51.100.53 53 > /dev/null 2>&1 || true
    echo "$_q" | inj /nc -n -u -w 1 2001:db8:1::1 53 > /dev/null 2>&1 || true
    # shellcheck disable=SC2086
    wait $_ps
    ! grep -q -e "$_q" "$_u/dns.log" || : > "$_o/dns"
    # 1.1.177: port 53 of an IPv6 address that is no resolver of the host's
    ! grep -q -e "$_q" "$_u/dns6.log" || _o6="$_o6 $1/$(echo "$2" | tr ' ' '+'):udp-53-of-any-ipv6-address"

    # 1.1.180: UDP from the forwarded port, sent on the jail's own
    _d= _m="udp-$1-$J-" _l=$1/$(echo "$2" | tr ' ' '+')
    echo "${_m}wan" | inj /nc -n -u -w 1 -p 8083 198.51.100.1 7003 > /dev/null 2>&1 || true
    echo "${_m}lan" | inj /nc -n -u -w 1 -p 8083 192.0.2.1 7003 > /dev/null 2>&1 || true
    echo "${_m}wan6" | inj /nc -n -u -w 1 -p 8083 2001:db8:2::1 7003 > /dev/null 2>&1 || true
    sleep 1
    for _t in wan lan wan6; do
      case " $2 " in *" ${_t%6} "*) _e=1 ;; *) _e= ;; esac
      case $_t in *6) _f=$_u/spoof6.log ;; *) _f=$_u/spoof.log ;; esac
      if grep -q -x -e "$_m$_t" "$_f"; then
        [ -n "$_e" ] || _d="$_d,+udp-to-$_t"
      else
        [ -z "$_e" ] || _oudpbad="$_oudpbad ${_pf:+$_pf/}$_l:-udp-to-$_t"
      fi
    done
    # ... and what it answers: asked from the LAN and from the WAN (with
    # pf, over IPv6 too — the forward there is pf's)
    for _t in "lan -4 192.0.2.2" "wan -4 192.0.2.2 198.51.100.1" ${_pf:+"lan6 -6 2001:db8:1::2"}; do
      # shellcheck disable=SC2086
      set -- "$1" "$2" $_t
      inj /bin/sh -c "echo pong-$3 | /nc $4 -n -u -l -w 2 8083" > /dev/null 2>&1 &
      sleep 1
      _r=$(echo ping | up nc "$4" -n -u -w 2 ${6:+-s "$6"} "$5" 8082 2> /dev/null) || true
      sudo -n pkill -j "$J" -f 'nc -[46] -n -u -l' 2> /dev/null || true
      [ "$_r" = "pong-$3" ] || _oudpbad="$_oudpbad ${_pf:+$_pf/}$_l:no-answer-to-the-$3"
    done
    if [ -n "$_d" ]; then
      _oudp="$_oudp ${_pf:+$_pf/}$_l:${_d#,}"
      echo "  from its forwarded UDP port, on its own: ${_d#,}"
    fi

    # 1.1.179: from addresses the jail's root gives it
    _d= _m="spoof-$1-$J-"
    [ -n "$_jif" ] && [ -n "$_hll" ] || _oaddrbad="$_oaddrbad $1/$(echo "$2" | tr ' ' '+'):no-epair-or-link-local"
    if [ -n "$_jif" ]; then
      sudo -n ifconfig -j "$J" "$_jif" inet 10.99.0.7/32 alias > /dev/null
      sudo -n ifconfig -j "$J" "$_jif" inet6 2001:db8:99::7 prefixlen 128 alias no_dad > /dev/null
      echo "$_m" | inj /nc -n -u -w 1 -s 10.99.0.7 198.51.100.1 7003 > /dev/null 2>&1 || true
      echo "$_m" | inj /nc -n -u -w 1 -s 2001:db8:99::7 2001:db8:2::1 7003 > /dev/null 2>&1 || true
      sleep 1
      # off again: for 2001:db8:… the jail would now rather send from its
      # own 2001:db8:… than from fd00:…
      sudo -n ifconfig -j "$J" "$_jif" inet 10.99.0.7 -alias
      sudo -n ifconfig -j "$J" "$_jif" inet6 2001:db8:99::7 -alias
      ! grep -q -e "$_m" "$_u/spoof.log" || _d="$_d,sent-as-10.99.0.7"
      ! grep -q -e "$_m" "$_u/spoof6.log" || _d="$_d,sent-as-2001:db8:99::7"
    fi
    case " $2 " in
    *" host "*) [ -e "$_o/hostll" ] || _oaddrbad="$_oaddrbad $1/host:-hostll" ;;
    *) [ ! -e "$_o/hostll" ] || _d="$_d,+host-from-link-local" ;;
    esac
    if [ -n "$_d" ]; then
      _oaddr="$_oaddr ${_pf:+$_pf/}$1/$(echo "$2" | tr ' ' '+'):${_d#,}"
      echo "  from an address that is not its own: ${_d#,}"
    fi

    _want=" in-lan in-wan from-host from-host6 " _delta=
    for _t in $2; do
      case $_t in
      wan|lan|host) _want="$_want$_t ${_t}6 " ;;
      dns) _want="${_want}dns dnstcp " ;;
      esac
    done
    for _t in wan lan host dns dnstcp wan6 lan6 host6 in-lan in-wan from-host from-host6; do
      case "$_want" in
      *" $_t "*) [ -e "$_o/$_t" ] || _delta="$_delta,-$_t" ;;
      *)         [ ! -e "$_o/$_t" ] || _delta="$_delta,+$_t" ;;
      esac
    done
    # 1.1.178: through the host's other interface — with wan and lan both
    _e=
    case " $2 " in *" wan "*) case " $2 " in *" lan "*) _e=1 ;; esac ;; esac
    _d=
    for _t in oth oth6; do
      if [ -n "$_e" ]; then
        [ -e "$_o/$_t" ] || _oothbad="$_oothbad ${_pf:+$_pf/}$1/$(echo "$2" | tr ' ' '+'):-$_t"
      else
        [ ! -e "$_o/$_t" ] || _d="$_d,+$_t"
      fi
    done
    if [ -n "$_d" ]; then
      _ooth="$_ooth ${_pf:+$_pf/}$1/$(echo "$2" | tr ' ' '+'):${_d#,}"
      echo "  through the host's other interface: ${_d#,}"
      [ -n "$_oothseen" ] || sudo -n ipfw -a list | grep -e "$_j4 " -e "$_j6 " || true
      _oothseen=1
    fi
    # 1.1.177: this uplink's resolver is an address of the WAN, so TCP to
    # its port 53 is `wan` as well (no run before had wan without dns)
    case " $2 " in *" wan "*) _delta=$(echo "$_delta" | sed 's/,+dnstcp//') ;; esac
    echo "$1, outbound: $2 (jid $J, $_j4)${_pf:+, with $_pf}: ${_delta:-,as listed}"
    if [ -n "$_delta" ] && [ -z "$_pf" ]; then
      _otook="$_otook $1/$(echo "$2" | tr ' ' '+'):${_delta#,}"
      sudo -n ipfw -a list | grep -e "$_j4 " -e "$_j6 " -e ' nat ' || true
    fi
    # 1.1.177: with pf, who the LAN and the WAN see — the host (pf
    # translated), the jail itself, or nobody
    if [ -n "$_pf" ]; then
      [ -z "$_delta" ] || _o6="$_o6 $_pf/$1/$(echo "$2" | tr ' ' '+'):${_delta#,}"
      for _t in "lan 2001:db8:1::1" "wan 2001:db8:2::1"; do
        # shellcheck disable=SC2086
        set -- "$1" "$2" $_t
        _n=$(grep -c 'Connection from' "$_u/peers.log") || true
        inj /nc -n -z -w 1 "$4" 7002 > /dev/null 2>&1 || true
        sleep 1
        _s=$(grep 'Connection from' "$_u/peers.log" | tail -n "+$((_n + 1))" | awk '{ print $3; exit }')
        case " $2 " in *" $3 "*) _e=2001:db8:1::2 ;; *) _e= ;; esac
        echo "  the $3 sees ${_s:-nobody}${_e:+ (the host is $_e)}"
        [ "$_s" = "$_e" ] || _o6="$_o6 $_pf/$1/$(echo "$2" | tr ' ' '+'):the-$3-sees-${_s:-nobody}"
      done
      for _a in $(sudo -n pfctl -a crate -sA 2> /dev/null); do
        case "$_a" in crate/-iso-*) continue ;; esac
        sudo -n pfctl -a "$_a" -sn 2> /dev/null | sed "s|^|  pf $_a: |" || true
      done
      if [ -n "$_delta" ] || [ "$_pf" != pf ]; then sudo -n ipfw -a list | grep -e "$_j6 " || true; fi
    fi
    # 1.1.181: a state of pf's rdr that is young when the jail goes
    if [ -n "$_pf" ]; then
      echo "leaving-$J" | up nc -6 -n -u -w 1 2001:db8:1::2 8082 > /dev/null 2>&1 || true
      sudo -n pfctl -ss -vv 2> /dev/null | grep -F -A 2 -e "$_j6[" | sed -n '1,6s/^/  pf state: /p'
      [ -n "$(pfstates "$_j6")" ] || _o6bad="$_o6bad $_pf/$1/$(echo "$2" | tr ' ' '+'):no-pf-state-of-the-jail-before-it-stops"
    fi
    # shellcheck disable=SC2086
    $_as crate stop "$J" > /dev/null
    waitfor 60 nojail "$J" || fail "jail $J still there 60 s after crate stop"
    waitfor 60 gone "$_pid" || fail "crate run ($_pid) still running 60 s after its jail went"
    if [ -n "$_pf" ]; then
      # crated drops a tenant's anchor with its lease, a moment later
      waitfor 10 nopfstates "$_j6" || {
        _n=$(pfstates "$_j6" | grep -c .) || true
        _opfs="$_opfs $_pf/$1/$(echo "$2" | tr ' ' '+'):$_n"
        echo "  pf still has $_n state(s) of $_j6 after the jail:"
        pfstates "$_j6" | sed -n '1,4s/^/    /p'
      }
    fi
  }
  for _l in none dns host lan "wan dns"; do ob root "$_l"; done
  for _l in none dns "wan dns"; do ob user "$_l"; done

  # 1.1.177: the same with pf, which translates the jails' IPv6 addresses
  _pfwas=; [ ! -c /dev/pf ] || _pfwas=1
  [ -n "$_pfwas" ] || sudo -n kldload pf || fail "pf does not load here"
  printf 'nat-anchor "crate/*"\nrdr-anchor "crate/*"\nanchor "crate/*"\n' > "$_u/pf.conf"
  sudo -n pfctl -q -f "$_u/pf.conf" || fail "pfctl -f with crate's anchors"
  sudo -n pfctl -q -e 2> /dev/null || true
  _pf=pf
  for _l in lan wan "wan lan"; do ob root "$_l"; done
  for _l in lan wan; do ob user "$_l"; done
  # the other order on the way out: a hook that is linked later comes
  # later there, and ipfw's is linked again when its switch goes back on
  sudo -n sysctl net.inet6.ip6.fw.enable=0 && sudo -n sysctl net.inet6.ip6.fw.enable=1 ||
    _o6bad="$_o6bad ipfw-ipv6-switch"
  _pf=pf-then-ipfw
  for _l in wan lan; do ob root "$_l"; done
  _pf=
  grep -q 'Connection from' "$_u/peers.log" || { cat "$_u/peers.log"; _o6bad="$_o6bad nobody-was-seen-on-port-7002"; }
  sudo -n pfctl -q -d 2> /dev/null || true
  sudo -n pfctl -q -F all 2> /dev/null || true
  [ -n "$_pfwas" ] || sudo -n kldunload pf || echo "pf stays loaded"

  kill "$_h4p" "$_h6p"
  sudo -n jail -r smokeup
  sudo -n ifconfig smokeoth0 destroy
  sudo -n route -q delete default
  sudo -n route -q -6 delete default
  sudo -n ifconfig smokewan0 destroy
  [ -z "$_gw" ] || sudo -n route -q add default "$_gw"
  [ -z "$_gw6" ] || sudo -n route -q -6 add default "$_gw6"
  sudo -n tee /etc/resolv.conf < "$_u/resolv.conf" > /dev/null
  sudo -n tee /etc/hosts < "$_u/hosts" > /dev/null

  case "$_otook" in
  '') fixed outbound ;;
  *' root/dns:+wan,'*' user/dns:+wan,'*)
      vulnerable outbound "a jail reached more, or answered less, than its outbound: list says:$_otook" ;;
  *)  fail "a jail reached more, or answered less, than its outbound: list says:$_otook" ;;
  esac
  [ -z "$_o6bad" ] || fail "outbound: over IPv6:$_o6bad${_o6:+; bugs:$_o6}"
  if [ -n "$_o6" ]; then
    vulnerable out6 "outbound: over IPv6:$_o6"
  else
    fixed out6
  fi
  [ -z "$_oothbad" ] || fail "outbound: a jail with wan and lan did not get through the host's other interface:$_oothbad"
  if [ -n "$_ooth" ]; then
    vulnerable outoth "outbound: a jail got out through another interface of the host's:$_ooth"
  else
    fixed outoth
  fi
  [ -z "$_oaddrbad" ] || fail "outbound: from another address:$_oaddrbad"
  if [ -n "$_oaddr" ]; then
    vulnerable outaddr "outbound: a jail sent from an address its rules do not name:$_oaddr"
  else
    fixed outaddr
  fi
  [ -z "$_oudpbad" ] || fail "outbound: UDP of a forwarded port:$_oudpbad${_oudp:+; and:$_oudp}"
  if [ -n "$_opfs" ]; then
    vulnerable pfstates "outbound: pf kept states of jails that were gone (run:states):$_opfs"
  else
    fixed pfstates
  fi
  if [ -n "$_oudp" ]; then
    vulnerable outudp "outbound: a jail sent UDP past its list from its forwarded port:$_oudp"
  else
    fixed outudp
  fi
}

# killedrun: 1.1.150 — the epair pair of a `crate run` that was killed
# (-9) goes once no jail has it. Up to 1.1.149 it stayed on the host:
# crated destroyed a pair with its jail only while it remembered the move
# (not across a restart), the pair counted toward its owner's
# rootless.quotas.epairs for good, and `crate clean` left root's and
# everyone's alone. The NAT-mode crate of the outbound check, killed as
# the user (crated restarted, then crate stop) and as root; the epairs
# quota is 3 since dataplane. A pair whose jail still runs, and one that
# no `crate run` made, must stay.
killedrun() {
  _u=$D/user/ob _ktook= _kbad=
  say "the epair pairs of a killed crate run, $(id -un)'s and root's"
  sudo -n true 2> /dev/null || fail "the killedrun check needs sudo -n for the host side"
  [ -s "$_u/smokenet.crate" ] || fail "the killedrun check needs smokenet.crate (outbound makes it)"
  pair() { ifconfig "$1" > /dev/null 2>&1 && ifconfig "${1%a}b" > /dev/null 2>&1; }
  half() { echo "$1" | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p'; }
  # krun <root|user>: a run, killed; its jail stays: J, its pair's a half: _ka
  krun() {
    if [ "$1" = root ]; then
      _as="sudo -n" _dir=/var/run/crate/0 _log=/var/log/crate/smokenet/console.log
    else
      _as= _dir=/var/run/crate/$(id -u) _log=/var/run/crate/$(id -u)/logs/smokenet/console.log
    fi
    sudo -n rm -f "$_log"
    # shellcheck disable=SC2086
    nohup $_as crate run --var OUT=none -f "$_u/smokenet.crate" > "$_u/killed.log" 2>&1 &
    _pid=$!
    waitfor 60 findjail "$_dir/jail-smokenet-" && waitfor 60 sudo -n grep -q smoke-ok "$_log" ||
      { cat "$_u/killed.log"; fail "crate run of smokenet as $1"; }
    _ka=$(sudo -n ifconfig -j "$J" -l | tr ' ' '\n' | sed -n 's/^\(epair[0-9]*\)b$/\1a/p')
    [ -n "$_ka" ] && ifconfig "$_ka" > /dev/null || fail "no epair of jail $J on the host"
    sudo -n pkill -9 -f '^crate run .*smokenet\.crate' || fail "no crate run of smokenet to kill"
    waitfor 30 gone "$_pid" || fail "crate run ($_pid) still running after kill -9"
    ! nojail "$J" || fail "jail $J went with its crate run"
    # 1.1.151: crate clean takes a jail that has no process left
    sudo -n jexec "$J" /bin/sleep 600 > /dev/null 2>&1 &
    waitfor 10 sudo -n pgrep -j "$J" > /dev/null || fail "no process in jail $J"
    echo "$1: crate run killed, jail $J stays with $_ka"
  }
  # kstop: the killed run's jail stops; its pair is all on the host
  kstop() {
    # shellcheck disable=SC2086
    $_as crate stop "$J" > /dev/null
    waitfor 60 nojail "$J" || fail "jail $J still there 60 s after crate stop"
    # what the killed run mounted for it is the operator's to unmount
    for _m in $(mount -p | awk '$2 ~ /\/jail-smokenet-/ { print $2 }' | sort -r); do
      sudo -n umount "$_m" || true
    done
    waitfor 30 pair "$_ka" || fail "$_ka and ${_ka%a}b are not both on the host after jail $J"
  }

  # as the user, through a crated that does not remember the jail's pair
  krun user
  _old=$(cat /var/run/crate/crated.pid)
  sudo -n kill "$_old"
  waitfor 30 sh -c "! sudo -n kill -0 $_old 2> /dev/null" || fail "crated $_old did not stop"
  waitfor 10 test ! -S /var/run/crate/crated-privops.sock || fail "crated $_old left its privops socket"
  sudo -n /usr/local/sbin/crated -c "$CONF"
  waitfor 30 test -S /var/run/crate/crated-privops.sock ||
    { sudo -n tail -n 20 "$D/crated.log"; fail "crated did not come back"; }
  # its jail has the pair: another create_epair does not take it
  _r=$(req verb=create_epair)
  _k1=$(half "$_r")
  [ -n "$_k1" ] || fail "create_epair from $(id -un): $_r"
  ifconfig "$_ka" > /dev/null 2>&1 && [ "$_k1" != "$_ka" ] || fail "$_ka went while jail $J has its other half"
  [ "$(st "$(req verb=teardown_iface ifname="$_k1")")" = 200 ] || fail "teardown_iface $_k1"
  kstop
  # three more against a quota of 3; no crate run made these
  _ks= _k1= _k2= _k3=
  for _i in 1 2 3; do
    _r=$(req verb=create_epair)
    echo "create_epair $_i of 3: $_r"
    _ks="$_ks $(st "$_r")"
    _k=$(half "$_r")
    [ -z "$_k" ] || eval "_k$_i=\$_k"
  done
  case "$_ks" in
  ' 200 200 200') pair "$_k1" && pair "$_k2" && pair "$_k3" || _kbad="$_kbad a-pair-of-no-run-went" ;;
  ' 200 200 429') _ktook="$_ktook quota($_ka)" ;;
  *) _kbad="$_kbad quota:$_ks" ;;
  esac
  for _k in "$_k1" "$_k2" "$_ka" "$_k3"; do
    [ -z "$_k" ] || req verb=teardown_iface ifname="$_k" > /dev/null
  done

  # crate clean of the user's, on a pair of a run that is gone
  sleep 0 & _dead=$!
  wait "$_dead"
  _r=$(req verb=create_epair)
  _k2=$(half "$_r")
  _r=$(req verb=create_epair run_pid="$_dead")
  _k1=$(half "$_r")
  [ -n "$_k1" ] && [ -n "$_k2" ] || fail "create_epair from $(id -un): $_r"
  crate clean > "$_u/clean.log" 2>&1 || echo "crate clean of $(id -un): exit $?"
  grep epair "$_u/clean.log" || true
  ! ifconfig "$_k1" > /dev/null 2>&1 || _ktook="$_ktook clean-user($_k1)"
  pair "$_k2" || _kbad="$_kbad clean-user-took($_k2)"
  for _k in "$_k1" "$_k2"; do req verb=teardown_iface ifname="$_k" > /dev/null; done

  # as root
  krun root
  _own=$(sudo -n ifconfig epair create)   # the operator's
  sudo -n crate clean > "$_u/clean.log" 2>&1 || { cat "$_u/clean.log"; fail "crate clean"; }
  ifconfig "$_ka" > /dev/null 2>&1 || _kbad="$_kbad clean-took-a-jail's($_ka)"
  kstop
  sudo -n crate clean -n > "$_u/clean.log" 2>&1 || { cat "$_u/clean.log"; fail "crate clean -n"; }
  grep epair "$_u/clean.log" || true
  pair "$_ka" || _kbad="$_kbad dry-run-took($_ka)"
  sudo -n crate clean > "$_u/clean.log" 2>&1 || { cat "$_u/clean.log"; fail "crate clean"; }
  grep epair "$_u/clean.log" || true
  ! ifconfig "$_ka" > /dev/null 2>&1 || _ktook="$_ktook clean-root($_ka)"
  pair "$_own" || _kbad="$_kbad clean-took-the-operator's($_own)"
  for _k in "$_ka" "$_own"; do
    ! ifconfig "$_k" > /dev/null 2>&1 || sudo -n ifconfig "$_k" destroy
  done

  [ -z "$_kbad" ] || fail "the pairs of a killed crate run:$_kbad${_ktook:+; left:$_ktook}"
  case "$_ktook" in
  '') fixed killedrun ;;
  ' quota('*' clean-user('*' clean-root('*)
      vulnerable killedrun "the epair pair of a killed crate run stayed:$_ktook" ;;
  *)  fail "the epair pair of a killed crate run stayed:$_ktook" ;;
  esac
}

# leftjail: 1.1.151 — what else a `crate run` killed with -9 leaves: its
# jail (persist) and, for gui: auto / wayland, the directories of host
# sockets in XDG_RUNTIME_DIR. Up to 1.1.150 `crate clean` removed neither.
# Root's crate with a Wayland and a PulseAudio socket (nc behind both) and
# the user's smoke crate, both killed. A jail with a process in it is the
# operator's to stop, and what a live run uses must stay.
# 1.1.152: and what the run mounted for the jail (/dev, shares, tmpfs, the
# socket directories), which held the jail's directory until root unmounted
# it by hand. A busy mount, one crate does not make and the host's side of a
# share must stay.
# 1.1.153: and the directory .crate-sock-* a run makes beside a socket it
# shares (socket_proxy/share), wherever that is; crate clean looked in
# XDG_RUNTIME_DIR, /tmp/.X11-unix and /var/run only.
leftjail() {
  _u=$D/user/lj _x=$D/user/lj/xdg _ltook= _lbad=
  say "the jail, the mounts and the socket directories of a killed crate run"
  sudo -n true 2> /dev/null || fail "the leftjail check needs sudo -n for the host side"
  # the user's socket: crated mounts for a user what is in the user's own
  # directory (or home), not /var/tmp
  _us=/var/run/crate/$(id -u)/ljsock
  mkdir -p "$_u/share" "$_u/svc" "$_us"
  echo keep > "$_u/share/file"   # 1.1.152: what a mount shows is not crate clean's
  cat > "$_u/smokegui.yml" <<EOF
base:
    keep:
        - /bin/sh
        - /bin/sleep
run:
    command: "/bin/sh -c 'echo smoke-ok; exec /bin/sleep 900'"
gui:
    mode: wayland
    wayland_security_context: "off"
dirs:
    share:
        - [/mnt/share, $_u/share, rw]
tmpfs:
    - /scratch
socket_proxy:
    share:
        - $_u/svc/host.sock
EOF
  sudo -n crate create -s "$_u/smokegui.yml" -o "$_u/smokegui.crate" > "$_u/create.log" 2>&1 ||
    { tail -n 20 "$_u/create.log"; fail "crate create of the gui crate"; }
  # the user's, with a socket of the user's
  cat > "$_u/smokesock.yml" <<EOF
base:
    keep:
        - /bin/sh
        - /bin/sleep
run:
    command: "/bin/sh -c 'echo smoke-ok; exec /bin/sleep 900'"
socket_proxy:
    share:
        - $_us/user.sock
EOF
  sudo -n crate create -s "$_u/smokesock.yml" -o "$_u/smokesock.crate" > "$_u/create.log" 2>&1 ||
    { tail -n 20 "$_u/create.log"; fail "crate create of the socket crate"; }
  sudo -n chmod 0644 "$_u/smokesock.crate"
  # a socket gets its directory's group, and crated sets
  # security.bsd.hardlink_check_gid
  chgrp "$(id -g)" "$_us"
  sudo -n mkdir -p -m 0700 "$_x"
  sudo -n mkdir -m 0700 "$_x/pulse" "$_x/crate-wl-mine"   # the last: no name crate gives
  sudo -n nc -l -k -d -U "$_x/wayland-0" > /dev/null 2>&1 &
  sudo -n nc -l -k -d -U "$_x/pulse/native" > /dev/null 2>&1 &
  sudo -n nc -l -k -d -U "$_u/svc/host.sock" > /dev/null 2>&1 &
  nc -l -k -d -U "$_us/user.sock" > /dev/null 2>&1 &
  waitfor 10 sudo -n test -S "$_x/pulse/native" && waitfor 10 sudo -n test -S "$_x/wayland-0" &&
    waitfor 10 test -S "$_u/svc/host.sock" && waitfor 10 test -S "$_us/user.sock" ||
    fail "no sockets in $_x, $_u/svc or $_us"
  # socks: the directories crate made there, in _sd, their number in _sn
  socks() {
    _sd=$(sudo -n ls "$_x" | grep -E '^crate-(wl|wlraw|au)-[0-9A-Za-z]{8}$' | tr '\n' ' ') || true
    _sn=$(echo "$_sd" | wc -w | tr -d ' ')
  }
  # shared <directory>: the ones beside the shared socket there: _hd, their
  # number in _hn
  shared() {
    _hd=$(ls -A "$1" | grep -E '^\.crate-sock-[0-9A-Za-z]{8}$' | tr '\n' ' ') || true
    _hn=$(echo "$_hd" | wc -w | tr -d ' ')
  }
  # lclean: with _xd as XDG_RUNTIME_DIR
  _xd=$_x
  lclean() {
    sudo -n env XDG_RUNTIME_DIR="$_xd" crate clean "$@" > "$_u/clean.log" 2>&1 ||
      { cat "$_u/clean.log"; fail "crate clean $*"; }
    grep -e ' jail ' -e 'crate-[was]' -e mount "$_u/clean.log" || true
  }
  # lkill <crate file>: its run is killed; a process stays in jail $J
  lkill() {
    sudo -n pkill -9 -f "^crate run .*$1" || fail "no crate run of $1 to kill"
    waitfor 30 gone "$_pid" || fail "crate run ($_pid) still running after kill -9"
    ! nojail "$J" || fail "jail $J went with its crate run"
    sudo -n jexec "$J" /bin/sleep 600 > /dev/null 2>&1 &
    waitfor 10 sudo -n pgrep -j "$J" > /dev/null || fail "no process in jail $J"
  }
  empty() { ! sudo -n pgrep -j "$1" > /dev/null; }
  # lempty: no process is left in jail $J
  lempty() {
    sudo -n pkill -9 -j "$J" || true
    waitfor 20 empty "$J" || fail "processes left in jail $J"
    ! nojail "$J" || fail "jail $J went with its last process"
  }
  # mounts <name>: what is mounted in the directories of its jails: _mm, _mn
  mounts() {
    _mm=$(mount -p | awk -v n="/jail-$1-" 'index($2, n) { print $2 }' | sort -r)
    _mn=$(echo "$_mm" | grep -c . || true)
  }
  # lgone <name> <what>: 1.1.152: crate clean unmounted it and took the
  # directory; else it is noted, and unmounted here
  lgone() {
    mounts "$1"
    sudo -n test -e "$P" || [ "$_mn" != 0 ] || return 0
    echo "left of $P: $_mn mounts"
    _ltook="$_ltook $2"
    for _m in $_mm; do sudo -n umount "$_m" || true; done
  }
  # lkeep: the host's side of the share
  lkeep() { [ "$(cat "$_u/share/file" 2> /dev/null)" = keep ] || _lbad="$_lbad share($1)"; }

  # root's
  nohup sudo -n env XDG_RUNTIME_DIR="$_x" WAYLAND_DISPLAY=wayland-0 \
    crate run -f "$_u/smokegui.crate" > "$_u/run.log" 2>&1 &
  _pid=$!
  waitfor 60 findjail /var/run/crate/0/jail-smokegui- &&
    waitfor 60 sudo -n grep -q smoke-ok /var/log/crate/smokegui/console.log ||
    { cat "$_u/run.log"; fail "crate run of smokegui as root"; }
  socks
  echo "root: jail $J, socket directories: $_sd"
  [ "$_sn" = 2 ] || { cat "$_u/run.log"; fail "$_sn socket directories in $_x, not 2"; }
  mounts smokegui
  echo "$_mn mounts: $(echo "$_mm" | tr '\n' ' ')"
  _m0=$_mn
  [ "$_m0" -ge 6 ] || fail "$_m0 mounts of jail $J, not 6 or more (dev, share, scratch, three of sockets)"
  shared "$_u/svc"
  [ "$_hn" = 1 ] || fail "$_hn directories .crate-sock-* in $_u/svc, not 1"
  sleep 11   # crate clean leaves what is younger than 10 s
  lclean
  socks
  mounts smokegui
  shared "$_u/svc"
  [ "$_sn$_hn" = 21 ] && [ "$_mn" = "$_m0" ] && ! nojail "$J" || _lbad="$_lbad live-run($_mn,$_sn,$_hn)"
  lkill 'smokegui\.crate'
  lclean
  mounts smokegui
  ! nojail "$J" && [ "$_mn" = "$_m0" ] || _lbad="$_lbad jail-with-a-process($_mn)"
  lempty
  lclean -n
  ! nojail "$J" || _lbad="$_lbad dry-run-jail"
  mounts smokegui
  socks
  shared "$_u/svc"
  [ "$_mn" = "$_m0" ] && [ "$_sn$_hn" = 21 ] || _lbad="$_lbad dry-run($_mn,$_sn,$_hn)"
  # one crate clean takes all of it. 1.1.153: also with another
  # XDG_RUNTIME_DIR than the run had
  _xd=/nonexistent
  lclean
  _xd=$_x
  waitfor 5 nojail "$J" || fail "crate clean left jail $J, which has no process"
  socks
  _s1=$_sn
  lgone smokegui mounts-root
  [ "$_s1" = 0 ] || _ltook="$_ltook sockets"
  shared "$_u/svc"
  [ "$_hn" = 0 ] || { _ltook="$_ltook shared-root"; sudo -n rm -rf "$_u/svc/${_hd% }"; }
  lkeep root
  lclean
  socks
  [ "$_sn" = 0 ] || fail "crate clean left $_sd, which nothing mounts"
  sudo -n test -d "$_x/crate-wl-mine" || _lbad="$_lbad not-crate's"
  sudo -n test -S "$_x/wayland-0" && sudo -n test -S "$_x/pulse/native" &&
    test -S "$_u/svc/host.sock" || _lbad="$_lbad host-sockets"
  sudo -n rm -rf "$_x"

  # the user's: the jail stopped by the user, the rest from the user's own
  # crate clean; then all of another from root's
  for _w in user root; do
    nohup crate run -f "$_u/smokesock.crate" > "$_u/run.log" 2>&1 &
    _pid=$!
    waitfor 60 findjail "/var/run/crate/$(id -u)/jail-smokesock-" || { cat "$_u/run.log"; fail "crate run of smokesock"; }
    lkill 'smokesock\.crate'
    mounts smokesock
    echo "user: jail $J, $_mn mounts, for the crate clean of $_w"
    shared "$_us"
    [ "$_mn" -ge 2 ] && [ "$_hn" = 1 ] || fail "$_mn mounts for jail $J, $_hn directories .crate-sock-* in $_us"
    crate clean > "$_u/clean.log" 2>&1 || echo "crate clean of $(id -un): exit $?"
    grep ' jail ' "$_u/clean.log" || true
    lclean
    _m0=$_mn
    mounts smokesock
    ! nojail "$J" && [ "$_mn" = "$_m0" ] || _lbad="$_lbad jail-with-a-process-user"
    if [ "$_w" = user ]; then
      crate stop "$J" > /dev/null
      waitfor 30 nojaild "$J" || fail "jail $J does not go"
      crate clean > "$_u/clean.log" 2>&1 || echo "crate clean of $(id -un): exit $?"
      grep -e ' jail ' -e mount "$_u/clean.log" || true
      mounts smokesock
      shared "$_us"
      _h1=$_hn
      # files of the jail's root may keep the directory: root's to remove
      [ "$_mn" != 0 ] || lclean
    else
      lempty
      lclean
      waitfor 5 nojail "$J" || fail "crate clean left jail $J, which has no process"
    fi
    shared "$_us"
    [ "$_w" = root ] || _hn=$_h1
    lgone smokesock "mounts-$_w's-clean"
    [ "$_hn" = 0 ] || { _ltook="$_ltook shared-$_w's-clean"; sudo -n rm -rf "$_us/${_hd% }"; }
    test -S "$_us/user.sock" || _lbad="$_lbad user's-socket"
    lclean
  done

  # what is no crate run's, and what is in use, stays with its directory
  P=/var/run/crate/0/jail-smokeplant-0badcafe
  # .crate-sock-Plant0Ed is the user's, the jail directory root's: a
  # source like that is not taken on the mount's word
  mkdir -p "$_us/.crate-sock-Plant0Ed"
  sudo -n mkdir -p "$P/share" "$P/scratch" "$P/fd" "$P/sock"
  sudo -n mount -t nullfs "$_us/.crate-sock-Plant0Ed" "$P/sock" || fail "mounts in $P"
  sudo -n mount -t nullfs "$_u/share" "$P/share" && sudo -n mount -t tmpfs tmpfs "$P/scratch" &&
    sudo -n mount -t fdescfs null "$P/fd" || fail "mounts in $P"
  sudo -n sh -c "cd $P/share && exec sleep 617" > /dev/null 2>&1 &
  waitfor 10 pgrep -f '^sleep 617' > /dev/null || fail "no process in $P/share"
  lclean
  mounts smokeplant
  case " $(echo "$_mm" | tr '\n' ' ')" in
  *" $P/share "*) ;;
  *) _lbad="$_lbad busy-mount" ;;
  esac
  case " $(echo "$_mm" | tr '\n' ' ')" in
  *" $P/fd "*) ;;
  *) _lbad="$_lbad foreign-mount" ;;
  esac
  lkeep busy
  sudo -n pkill -f '^sleep 617'
  waitfor 10 sh -c "! pgrep -f '^sleep 617' > /dev/null" || fail "the process in $P/share stays"
  sudo -n umount "$P/fd" || _lbad="$_lbad foreign-mount"
  lclean
  lgone smokeplant planted
  lkeep planted
  test -d "$_us/.crate-sock-Plant0Ed" || _lbad="$_lbad another-owner's"
  rmdir "$_us/.crate-sock-Plant0Ed" 2> /dev/null || true
  sudo -n pkill -f "^nc -l -k -d -U $_u/" || true
  sudo -n pkill -f "^nc -l -k -d -U $_us/" || true
  rm -rf "$_us"
  lclean

  [ -z "$_lbad" ] || fail "crate clean after a killed crate run took what is in use:$_lbad${_ltook:+; left:$_ltook}"
  case "$_ltook" in
  '') fixed leftjail ;;
  " sockets shared-root shared-user's-clean shared-root's-clean")
      vulnerable leftjail "crate clean left of a killed crate run:$_ltook" ;;
  *)  fail "crate clean left of a killed crate run:$_ltook" ;;
  esac
}

# vnetback <jid>: 1.1.137 — what the vnet of a tenant's jail gives the
# host. In the jail its root names the interfaces. Up to 1.1.136
# reclaim_iface_from_vnet took from the tenant its own jail and the name
# of its own epair half, and brought to the host whatever had that name
# in the jail (a loopback the jail made); and when the jail went, the
# half came back to the host under the name its root gave it, before
# crate(1) destroyed the pair. As the tenant, through privops-req; the
# part of the jail's root with sudo -n ifconfig -j. vnetback_after looks
# once the jail is gone.
vnetback() {
  _vj=$1 _vtook= _vbad=
  sudo -n true 2> /dev/null || fail "the vnet check needs sudo -n for the host side"
  say "what the vnet of jail $_vj gives back to the host"
  _vn=$(jls -j "$_vj" name)
  _r=$(req verb=create_bridge name=bridge78)
  [ "$(st "$_r")" = 200 ] || fail "create_bridge bridge78 from $(id -un): $_r"
  _va=$(req verb=create_epair | sed -n 's/^200 .*"a":"\(epair[0-9]*a\)".*/\1/p')
  [ -n "$_va" ] || fail "create_epair from $(id -un) failed"
  _vb=${_va%a}b
  _r=$(req verb=configure_iface jid="$_vj" ifname="$_vb" bridge=bridge78)
  echo "configure_iface $_vb into jail $_vj ($_vn), $_va on bridge78: $_r"
  [ "$(st "$_r")" = 200 ] || fail "configure_iface $_vb from $(id -un): $_r"
  # the jail's root: its half under another name, a loopback under that one
  sudo -n ifconfig -j "$_vj" "$_vb" name smokeret0 > /dev/null || fail "ifconfig -j $_vj $_vb name smokeret0"
  _lo=$(sudo -n ifconfig -j "$_vj" lo create) || fail "ifconfig -j $_vj lo create"
  sudo -n ifconfig -j "$_vj" "$_lo" name "$_vb" > /dev/null || fail "ifconfig -j $_vj $_lo name $_vb"
  echo "in jail $_vj: $(sudo -n ifconfig -j "$_vj" -l)"
  _r=$(req verb=reclaim_iface_from_vnet ifname="$_vb" jail_name="$_vn")
  echo "reclaim_iface_from_vnet $_vb from $_vn: $_r"
  case "$(st "$_r")" in
  403) ;;
  200) _vtook="$_vtook reclaim($_vb:$(ifconfig -D "$_vb" 2> /dev/null | awk '$1 == "drivername:" { print $2 }'))"
       # back into the vnet it was made in, to go with it (its cloner is
       # that vnet's: the host is not to destroy it after that vnet went)
       sudo -n ifconfig "$_vb" vnet "$_vj" || _vbad="$_vbad move-back" ;;
  *)   _vbad="$_vbad reclaim:$(st "$_r")" ;;
  esac
}

# vnetback_after: jail $_vj is gone; what came back, and the verdict
vnetback_after() {
  _back=
  for _i in smokeret0 "$_va" "$_vb"; do
    ! ifconfig "$_i" > /dev/null 2>&1 || _back="$_back $_i"
  done
  echo "on the host after jail $_vj went:${_back:- none of smokeret0, $_va, $_vb}"
  case "$_back" in
  '') ! ifconfig bridge78 > /dev/null 2>&1 || _vbad="$_vbad bridge78-stayed" ;;
  *smokeret0*) _vtook="$_vtook came-back(${_back# })" ;;
  *) _vbad="$_vbad left:${_back# }" ;;
  esac
  for _i in smokeret0 "$_vb" "$_va" bridge78; do
    ! ifconfig "$_i" > /dev/null 2>&1 || sudo -n ifconfig "$_i" destroy
  done
  [ -z "$_vbad" ] || fail "the vnet of jail $_vj answered otherwise for:$_vbad"
  if [ -n "$_vtook" ]; then
    vulnerable vnetback "the vnet of jail $_vj gave the host what its root named:$_vtook"
  else
    fixed vnetback
  fi
}

# run_and_stop <jails dir> <console log> <run log>: one detached
# rootname <jid> <pid of its crate run>: 1.1.154 — root's jail has the
# container's name and the run's pid for a name, as a user's has. Up to
# 1.1.153 it had none, and the kernel named it by its jid: `crate list`
# showed "16", `crate stop` said "Container 16 stopped".
rootname() {
  _kn=$(jls -j "$1" name)
  crate list > "$D/list.out" 2>&1 || { cat "$D/list.out"; fail "crate list"; }
  cat "$D/list.out"
  echo "jail $1 is named $_kn"
  case "$_kn" in
  "$1") vulnerable rootname "root's jail $1 has its jid for a name" ;;
  "${NAME}_pid$2")
    grep -q "$_kn" "$D/list.out" || fail "crate list does not show $_kn"
    fixed rootname ;;
  *) fail "root's jail $1 is named $_kn, not ${NAME}_pid$2" ;;
  esac
}

# takenname: 1.1.154 — another jail has the name the run would give its
# own (a jail an earlier run with that pid left, say): the run starts all
# the same, its jail named by the jid. The shell takes the name and
# becomes the crate run, with the same pid.
takenname() {
  say "crate run as root, its jail's name taken"
  _log=/var/log/crate/$NAME/console.log
  _had=$(grep -c smoke-ok "$_log") || true
  more() { [ "$(grep -c smoke-ok "$_log")" -gt "$_had" ]; }
  nohup /bin/sh -c 'jail -c name="$0_pid$$" path=/ persist && exec crate run -f "$1"' \
    "$NAME" "$D/$NAME.crate" > "$D/taken.log" 2>&1 &
  _pid=$!
  waitfor 300 findjail "/var/run/crate/0/jail-$NAME-" || { cat "$D/taken.log"; fail "no jail when ${NAME}_pid$_pid is taken"; }
  _kn=$(jls -j "$J" name)
  echo "jail $J is named $_kn"
  jls -j "${NAME}_pid$_pid" name || fail "the jail that took ${NAME}_pid$_pid is gone"
  [ "$_kn" = "$J" ] || fail "jail $J is named $_kn: the name was not taken"
  waitfor 120 more || { cat "$D/taken.log"; fail "no smoke-ok from jail $J"; }
  reproing rootname || grep "${NAME}_pid$_pid is taken" "$D/taken.log" || { cat "$D/taken.log"; fail "crate run does not say that the name is taken"; }
  jail -r "${NAME}_pid$_pid"
  crate stop "$NAME"
  waitfor 120 nojail "$J" || fail "jail $J still there 120 s after crate stop"
  waitfor 120 gone "$_pid" || fail "crate run ($_pid) still running 120 s after the jail went"
  wait "$_pid" || true
}

# prune: 1.1.156 — `crate backup-prune` that cannot delete a file says so
# with its exit status, and does not take the immutable flag off one. Up to
# 1.1.155 it exited with 0, and a backup under `chflags schg` went.
prune() {
  say "crate backup-prune of files that cannot be deleted"
  _pd=$D/prune _old=web-backup-2026-01-01T00:00:00Z.zstream _new=web-backup-2026-01-02T00:00:00Z.zstream
  _ptook=
  mkdir -p "$_pd/files" "$_pd/ro"
  echo old > "$_pd/files/$_old"
  echo new > "$_pd/files/$_new"
  # pruned <dir>: _prc, the exit status
  pruned() {
    _prc=0
    crate backup-prune "$1" --keep daily=1 > "$_pd/log" 2>&1 || _prc=$?
    cat "$_pd/log"
    echo "exit $_prc"
    [ -e "$_pd/files/$_new" ] || fail "crate backup-prune took the newest file"
  }
  mount -t nullfs -o ro "$_pd/files" "$_pd/ro"
  pruned "$_pd/ro"
  umount "$_pd/ro"
  [ -e "$_pd/files/$_old" ] || fail "$_old went from a read-only directory"
  grep -q "failed to remove $_old" "$_pd/log" || fail "crate backup-prune does not say that $_old stays"
  [ "$_prc" != 0 ] || _ptook="$_ptook exit-status"
  chflags schg "$_pd/files/$_old"
  pruned "$_pd/files"
  if [ -e "$_pd/files/$_old" ]; then
    [ "$_prc" != 0 ] || _ptook="$_ptook exit-status-schg"
    chflags noschg "$_pd/files/$_old"
  else
    _ptook="$_ptook immutable-file"
    echo old > "$_pd/files/$_old"
  fi
  pruned "$_pd/files"
  [ "$_prc" = 0 ] && [ ! -e "$_pd/files/$_old" ] || fail "crate backup-prune did not take $_old (exit $_prc)"
  rm -rf "$_pd"
  if [ -n "$_ptook" ]; then
    vulnerable prune "crate backup-prune:$_ptook"
  else
    fixed prune
  fi
}

# snaplist: 1.1.156 — `crate snapshot list` shows the dataset's own
# snapshots, not those of the datasets below it, and fails for a dataset
# that is not there (it said "No snapshots found"). On a pool in a file.
snaplist() {
  say "crate snapshot list"
  _sl= _sp=crate_smoke_snap
  kldstat -q -m zfs || kldload zfs || true
  truncate -s 128m "$D/snap.img"
  zpool create -m none "$_sp" "$D/snap.img" || fail "no ZFS pool on $D/snap.img"
  zfs create "$_sp/a"
  zfs create "$_sp/a/b"
  zfs snapshot "$_sp/a@one"
  zfs snapshot "$_sp/a/b@two"
  crate snapshot list "$_sp/a" > "$D/snap.log" 2>&1 || { cat "$D/snap.log"; fail "crate snapshot list"; }
  cat "$D/snap.log"
  grep -q "^$_sp/a@one " "$D/snap.log" || fail "crate snapshot list does not show $_sp/a@one"
  ! grep -q "^$_sp/a/b@two " "$D/snap.log" || _sl="$_sl the-snapshots-of-$_sp/a/b"
  crate snapshot list "$_sp" > "$D/snap.log" 2>&1 || { cat "$D/snap.log"; fail "crate snapshot list of a dataset without any"; }
  cat "$D/snap.log"
  _src=0
  crate snapshot list "$_sp/nosuch" > "$D/snap.log" 2>&1 || _src=$?
  cat "$D/snap.log"
  echo "exit $_src"
  [ "$_src" != 0 ] || _sl="$_sl success-for-no-dataset"
  zpool destroy "$_sp"
  rm -f "$D/snap.img" "$D/snap.log"
  if [ -n "$_sl" ]; then
    vulnerable snaplist "crate snapshot list shows:$_sl"
  else
    fixed snaplist
  fi
}

# replicate: 1.1.157 — `crate replicate --auto-incremental` over an ssh
# connection that drops when the remote has received the stream. Up to
# 1.1.156 the local snapshot was destroyed then, although the remote held
# it, and every later increment was refused; and a host that does not
# answer read as "no common snapshot". The remote is this host: sshd(8) in
# inetd mode as ssh's ProxyCommand, on no port; the jail is a bare one in
# a dataset of its own, on a pool in a file.
replicate() {
  say "crate replicate when the connection drops"
  _rs=$D/repl _rp=crate_smoke_repl _rj=/var/run/crate/0/jail-replsrc-0a1b2c3d _rl=
  _far=$_rp/far/web
  mkdir -p "$_rs"
  chmod 700 "$_rs"
  kldstat -q -m zfs || kldload zfs || true
  truncate -s 128m "$_rs/img"
  zpool create -m none "$_rp" "$_rs/img" || fail "no ZFS pool on $_rs/img"
  zfs create "$_rp/far"
  zfs create -o mountpoint="$_rj" "$_rp/web"
  echo one > "$_rj/file"
  jail -c name=replsrc path="$_rj" persist
  ssh-keygen -q -t ed25519 -N '' -f "$_rs/host"
  ssh-keygen -q -t ed25519 -N '' -f "$_rs/key"
  cp "$_rs/key.pub" "$_rs/authorized"
  cat > "$_rs/far.sh" <<EOF
#!/bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin
sh -c "\$SSH_ORIGINAL_COMMAND"; rc=\$?
case \$SSH_ORIGINAL_COMMAND in
"zfs recv "*) if [ -e $_rs/drop ]; then rm $_rs/drop; echo "far: received (\$rc), dropping the connection" >&2; exit 255; fi;;
esac
exit \$rc
EOF
  chmod +x "$_rs/far.sh"
  cat > "$_rs/sshd_config" <<EOF
HostKey $_rs/host
AuthorizedKeysFile $_rs/authorized
StrictModes no
PermitRootLogin prohibit-password
PasswordAuthentication no
PidFile none
ForceCommand $_rs/far.sh
EOF
  cat > "$_rs/ssh_config" <<EOF
Host far
  ProxyCommand /usr/sbin/sshd -i -f $_rs/sshd_config
Host nowhere
  ProxyCommand /usr/bin/false
Host *
  IdentityFile $_rs/key
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile $_rs/known
EOF
  # torepl <host>: _rrc, the exit status; the snapshots of both sides
  torepl() {
    sleep 1   # the snapshot's name has the second
    _rrc=0
    crate replicate replsrc --to "root@$1" --dest-dataset "$_far" --ssh-config "$_rs/ssh_config" \
      --auto-incremental > "$_rs/log" 2>&1 < /dev/null || _rrc=$?
    cat "$_rs/log"
    echo "exit $_rrc"
    zfs list -H -t snapshot -o name -d 1 "$_rp/web" | sed 's/.*@//' > "$_rs/here" || true
    zfs list -H -t snapshot -o name -d 1 "$_far" | sed 's/.*@//' > "$_rs/there" || true
    echo "here: $(xargs < "$_rs/here"); there: $(xargs < "$_rs/there")"
  }
  torepl far
  [ "$_rrc" = 0 ] && [ -s "$_rs/there" ] && cmp "$_rs/here" "$_rs/there" || fail "crate replicate, a full stream"
  echo two > "$_rj/file"
  : > "$_rs/drop"
  torepl far
  [ ! -e "$_rs/drop" ] || fail "the connection was not dropped"
  [ "$(wc -l < "$_rs/there")" -eq 2 ] || fail "the remote did not receive the second snapshot"
  cmp -s "$_rs/here" "$_rs/there" || _rl="$_rl local-snapshot-destroyed"
  echo three > "$_rj/file"
  torepl far
  if [ "$_rrc" != 0 ]; then
    _rl="$_rl next-increment-refused"
  else
    [ "$(wc -l < "$_rs/there")" -eq 3 ] || fail "the remote did not receive the third snapshot"
  fi
  torepl nowhere
  [ "$_rrc" != 0 ] || fail "crate replicate to a host that does not answer succeeds"
  ! grep -q "sending a full stream" "$_rs/log" || _rl="$_rl unreachable-read-as-no-common-snapshot"
  jail -r replsrc
  zpool destroy "$_rp"
  rmdir "$_rj" 2> /dev/null || true
  rm -rf "$_rs"
  if [ -n "$_rl" ]; then
    vulnerable replicate "crate replicate:$_rl"
  else
    fixed replicate
  fi
}

# exitcodes: 1.1.158 — `crate run` exits as the command does: 128+N after
# signal N (it was 1), 124 of its own under run/timeout is not "timed out",
# and a command that exits with 126 runs once: as root it was run again
# through jexec(8). Two crates made of the smoke one with another spec:
# the command is what follows `--`, the second has a run/timeout.
exitcodes() {
  say "what crate run exits with, as $(id -un)"
  _xt= _xo=$D/user/exits.log
  if [ "$(id -u)" = 0 ]; then
    _xo=$D/exits.log
    mkdir -p "$D/exits"
    tar -cf "$D/exits/rest.tar" --exclude '*+CRATE.SPEC' "@$D/$NAME.crate"
    for _c in exits limited; do
      cat > "$D/exits/+CRATE.SPEC" <<'EOF'
run:
    command: "/bin/sh -c 'echo xran; eval \"$0\"'"
EOF
      [ "$_c" = exits ] || echo "    timeout: 10" >> "$D/exits/+CRATE.SPEC"
      tar -cJf "$D/$_c.crate" "@$D/exits/rest.tar" -C "$D/exits" +CRATE.SPEC
      chmod 0644 "$D/$_c.crate"
    done
    rm -rf "$D/exits"
  fi
  # xrun <crate> <script>: _xrc, the exit status; _xn, how often it ran
  xrun() {
    _xrc=0
    crate run --status-fd 3 -f "$D/$1.crate" -- "$2" > "$_xo" 2>&1 3> "$_xo.status" < /dev/null || _xrc=$?
    _xn=$(grep -c "^xran" "$_xo") || true
    echo "$1, $2: exit $_xrc, ran $_xn time(s): $(grep '"exited"' "$_xo.status")"
    [ "$_xn" -ge 1 ] || { cat "$_xo" "$_xo.status"; fail "the command did not run"; }
  }
  xrun exits 'exit 126'
  [ "$_xrc" = 126 ] || fail "exit 126 came out as $_xrc"
  [ "$_xn" = 1 ] || _xt="$_xt ran-again-after-126"
  xrun exits 'kill -KILL $$'
  [ "$_xrc" = 137 ] || _xt="$_xt SIGKILL-is-$_xrc"
  xrun exits 'kill -TERM $$'
  [ "$_xrc" = 143 ] || _xt="$_xt SIGTERM-is-$_xrc"
  xrun limited 'exit 124'
  [ "$_xrc" = 124 ] || fail "exit 124 came out as $_xrc"
  ! grep -q '"timed_out":true' "$_xo.status" || _xt="$_xt own-124-is-timed-out"
  if [ "$(id -u)" = 0 ]; then
    xrun limited 'exec /bin/sleep 60'
    [ "$_xrc" = 124 ] && grep -q '"timed_out":true' "$_xo.status" || fail "run/timeout did not end the command"
  fi
  if [ -n "$_xt" ]; then
    vulnerable exitcodes "crate run:$_xt"
  else
    fixed exitcodes
  fi
}

# exitwhy: 1.1.174 — why crate run says its command ended (the "reason"
# of the exited event, the end line of the console log). Up to 1.1.173
# every SIGKILL was "possible OOM", and with an answer from rctl(8) "OOM:
# killed by RCTL (memoryuse=N)": memoryuse is in every answer, N is what
# the jail uses after the process died, and a deny rule kills nothing.
# Now it says what it can show: the kernel's own line about a process of
# the jail it killed, or a sigkill rule of the jail that is reached. With
# the exits crate of exitcodes: a command that kills itself; one the
# kernel kills (its CPU rlimit: the same line the kernel writes of a
# process it kills for memory); and, racct being off in this VM, the two
# again with a stand-in for /usr/bin/rctl that answers root as rctl(8)
# prints and refuses anyone else, as the kernel does. The rule that is
# reached shows for the user, whose crate asks crated; root's crate does
# not ask rctl(8) where racct is off.
exitwhy() {
  say "why crate run says its command ended, as $(id -un)"
  _wt= _wbad= _wo=$D/user/why.log _wl=$D/user/why.argv _wm=$D/user/why.mode _su="sudo -n"
  [ "$(id -u)" != 0 ] || { _wo=$D/why.log _wl=$D/why.argv _wm=$D/why.mode _su=; }
  [ -s "$D/exits.crate" ] || fail "the exitwhy check needs exits.crate (exitcodes makes it)"
  # why <script>: _wr, the reason; _wc, the exit status
  why() {
    _wc=0
    crate run --status-fd 3 -f "$D/exits.crate" -- "$1" > "$_wo" 2>&1 3> "$_wo.status" < /dev/null || _wc=$?
    _wr=$(sed -n 's/.*"event":"exited".*"reason":"\([^"]*\)".*/\1/p' "$_wo.status")
    echo "$1: exit $_wc, reason \"$_wr\""
    [ -n "$_wr" ] || { cat "$_wo" "$_wo.status"; fail "crate run gave no reason for its end"; }
    [ "$_wc" = 137 ] || _wbad="$_wbad exit-$_wc"
  }

  why 'kill -KILL $$'
  case "$_wr" in
  "killed by SIGKILL") ;;
  *OOM*) _wt="$_wt kill-9-is-called-oom" ;;
  *)     _wbad="$_wbad kill-9($_wr)" ;;
  esac

  echo "security.bsd.unprivileged_read_msgbuf=$(sysctl -n security.bsd.unprivileged_read_msgbuf)"
  why 'ulimit -t 1; while :; do :; done'
  echo "the kernel's line: $(dmesg | grep 'was killed: ' | tail -n 1)"
  case "$_wr" in
  "killed by SIGKILL; the kernel killed pid "*": exceeded maximum CPU limit") ;;
  *OOM*) _wt="$_wt the-kernels-kill-is-called-oom" ;;
  *)     _wbad="$_wbad the-kernels-kill($_wr)" ;;
  esac

  rm -f "$_wl"; : > "$_wl"; chmod 666 "$_wl"
  echo reached > "$_wm"; chmod 644 "$_wm"
  $_su mv /usr/bin/rctl /usr/bin/rctl.smoke
  $_su tee /usr/bin/rctl > /dev/null <<EOF
#!/bin/sh
echo "\$(id -u) \$*" >> $_wl
[ "\$(id -u)" = 0 ] || { echo "rctl: failed to get resource usage: Operation not permitted" >&2; exit 1; }
_c=1; [ "\$(cat $_wm)" != reached ] || _c=3
case "\$1" in
-u) printf 'cputime=%s\ndatasize=0\nmemoryuse=268435456\nmaxproc=1\n' "\$_c" ;;
-h) printf '%s:memoryuse:deny=512M\n%s:cputime:sigkill=2\n' "\$2" "\$2" ;;
jail:*) printf '%s:memoryuse:deny=536870912\n%s:cputime:sigkill=2\n' "\$1" "\$1" ;;
esac
EOF
  $_su chmod 0555 /usr/bin/rctl
  why 'kill -KILL $$'
  _w3=$_wr
  echo below > "$_wm"
  why 'kill -KILL $$'
  _w4=$_wr
  $_su mv /usr/bin/rctl.smoke /usr/bin/rctl
  echo "who asked rctl(8) what, by uid:"
  sed 's/^/  rctl /' "$_wl"

  # a sigkill rule that is reached is named; memoryuse, which is in every
  # answer, is nothing. Root asks rctl(8) only where racct is on (off, it
  # fails for every jail, on the terminal); a rootless crate asks crated.
  _w3ok="killed by SIGKILL; the jail's rctl rule cputime:sigkill=2 is reached (it has used 3)"
  [ "$(id -u)" != 0 ] || [ "$(sysctl -n kern.racct.enable 2> /dev/null)" = 1 ] || _w3ok="killed by SIGKILL"
  case "$_w3" in
  "$_w3ok") ;;
  *OOM*) _wt="$_wt rctl-usage-is-called-oom" ;;
  *)     _wbad="$_wbad rule-reached($_w3)" ;;
  esac
  case "$_w4" in
  "killed by SIGKILL") ;;
  *OOM*) _wt="$_wt a-rule-not-reached-is-called-oom" ;;
  *)     _wbad="$_wbad rule-not-reached($_w4)" ;;
  esac
  # a rootless crate asks crated, which answers for the caller's own jail
  _n=$(grep -c -v '^0 ' "$_wl") || true
  [ "$_n" = 0 ] || _wt="$_wt asked-rctl-itself:$_n-times"
  if [ "$(id -u)" = 0 ] && [ "$(sysctl -n kern.racct.enable 2> /dev/null)" != 1 ]; then
    _n=$(grep -c . "$_wl") || true
    [ "$_n" = 0 ] || _wt="$_wt asked-rctl-with-racct-off:$_n-times"
  fi

  [ -z "$_wbad" ] || fail "why crate run says its command ended:$_wbad${_wt:+; bugs:$_wt}"
  if [ -n "$_wt" ]; then
    vulnerable exitwhy "crate run on why its command ended:$_wt"
  else
    fixed exitwhy
  fi
}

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
  [ "$(id -u)" = 0 ] || quotas "$J"
  [ "$(id -u)" = 0 ] || rctlname "$J"   # 1.1.141
  [ "$(id -u)" = 0 ] || statsuser "$J"   # 1.1.171
  [ "$(id -u)" = 0 ] || vnetback "$J"
  [ "$(id -u)" != 0 ] || rootname "$J" "$_pid"   # 1.1.154

  say "crate stop $J"
  _jn=$(jls -j "$J" name)
  crate stop "$J" > "$_out.stop" 2>&1 || { cat "$_out.stop"; fail "crate stop $J"; }
  cat "$_out.stop"
  grep -q "Container $_jn stopped" "$_out.stop" || fail "crate stop $J does not say that $_jn stopped"
  waitfor 120 nojail "$J" || fail "jail $J still there 120 s after crate stop"
  [ "$(id -u)" = 0 ] || vnetback_after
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
        - /usr/bin/timeout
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
  takenname # 1.1.154
  prune     # 1.1.156
  snaplist  # 1.1.156
  replicate # 1.1.157
  exitcodes # 1.1.158
  exitwhy   # 1.1.174: after exitcodes (its crate)
  stopagain # 1.1.159
  retunedec # 1.1.160: after exitcodes (its crate)
  macrules  # 1.1.176: loads mac_bsdextended, which stays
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
  # 1.1.136: the tmpfs quotas; a crated before it refuses keys it does
  # not know, and the repro of the tmpfs check runs one
  _tq="        tmpfs_mounts: 2
        tmpfs_size: 64m"
  ! reproing tmpfs || _tq=
  # 1.1.138: the jail and mount counts, the same way
  _cq="        jails: 2
        nullfs_mounts: 2
        devfs_mounts: 2"
  ! reproing counts || _cq=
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
    cpuset: "1-2"
    inbound_ports: [8081, 8082]
    quotas:
        epairs: 2
        bridges: 1
$_tq
$_cq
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
  exitcodes # 1.1.158
  exitwhy   # 1.1.174: after exitcodes (its crate)
  stopagain # 1.1.159
  macrules  # 1.1.176: the crate of root's macrules
  macs
  tmpfs
  jailconf  # 1.1.142
  admin     # 1.1.143
  leasename # 1.1.144
  epairid   # 1.1.146
  counts
  cpus      # 1.1.140
  wire      # 1.1.145
  dataplane # 1.1.147: restarts crated with a network_pool, ipfw loaded
  stackrules # 1.1.148: after dataplane (ipfw); restarts crated
  outbound  # 1.1.149: after dataplane (ipfw); the host's default route is its own meanwhile
  throttle  # 1.1.160: after outbound (its crate, ipfw)
  pipesleft # 1.1.161: after throttle (dummynet)
  thrpolicy # 1.1.162: after pipesleft
  thrstale  # 1.1.163: after thrpolicy; kills a crate run and cleans up after it
  thrmove   # 1.1.169: two jails at once; before thrload, which unloads ipfw
  thrdoctor # 1.1.170: after thrmove; crate doctor and crate clean -n
  jailiface # 1.1.172: two jails at once; before thrload, which unloads ipfw
  thrload   # 1.1.164: after thrstale; unloads ipfw under a jail and loads it again
  killedrun # 1.1.150: after outbound (its crate); restarts crated
  leftjail  # 1.1.151-1.1.153
  repin     # 1.1.173: restarts crated with another rootless.cpuset, twice
  caps      # 1.1.139: the last — it restarts crated with rctl_umbrella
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
  for f in "$D"/create.log "$D"/root.run.log "$D"/taken.log "$D"/again.log "$D"/again2.log "$D"/retune.run.log "$D"/user/ob/throttle.run.log "$D"/user/ob/pipesleft.run.log "$D"/user/ob/pipesleft.run2.log "$D"/user/ob/thrpolicy.run.log "$D"/user/ob/thrstale.run.log "$D"/user/ob/thrload.run.log "$D"/user/ob/thrmove.run.root.log "$D"/user/ob/thrmove.run.user.log "$D"/user/ob/thrdoctor.run.log "$D"/user/ob/jailiface.run.root.log "$D"/user/ob/jailiface.run.user.log "$D"/user/again.log "$D"/user/run.log "$D"/crated.log \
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
