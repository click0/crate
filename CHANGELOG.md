# Changelog

All notable changes to **crate** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [1.1.181] — 2027-01-01

**The pf states of a jail go with its anchor (TODO, found by the smoke
of 1.1.180).**

- Flushing a jail's pf anchor removed its nat and rdr rules; pf kept
  the states they had made (`pfctl -a <anchor> -F all` flushes states
  only for the main ruleset). The next jail on that epair number has
  the same addresses, and a packet of its own with the ports of such a
  state was translated by it — where pf comes before ipfw on the way
  out, ahead of the bans of the new jail's `outbound:` list; and what
  a peer of the old jail sent to a forwarded port was delivered to the
  new one.
- `PfctlOps::flushRules` reads the anchor's translation rules first
  and takes the single addresses its `nat` rules translate and its
  `rdr` rules forward to; once the rules are gone it kills the states
  of each: those the address starts, those that reach it, those
  translated from it (`pfctl -k <a>`, `-k <any> -k <a>`, `-k nat -k
  <a>`), and — pfctl(8) has no -k for a translated destination — the
  states of an rdr by id, from `pfctl -ss -vv`. Every path that
  flushes an anchor gets it: the run's teardown, crated with the
  jail's firewall lease, `flush_pf_anchor`, `crate clean`.
- An address that another crate anchor names by then is a running
  jail's again (a stale anchor, swept late): its states are left.
- crate.5; unit tests for the three parsers (only addresses ever reach
  `pfctl -k`, whose argument is also a host name or a keyword).
- Smoke: `pfstates`, inside `outbound` — each run with pf is asked
  through its forwarded port right before it stops, and afterwards no
  pf state may name the jail's address. The smoke no longer flushes
  pf's states between its runs (1.1.180 had to).
- Checked in CI (FreeBSD 14.5). On 1.1.180 the check reproduced: after
  each of the seven runs with pf (root's and through crated, both hook
  orders) four to seven states named the jail's address — the NAT66
  ones of its TCP and UDP, and the rdr ones of its forwarded port.
  With the change none is left after any of them, and without the
  smoke's own flush no datagram of `outudp` gets past a list.
- Not told apart: which of the kills removed which state (the by-id
  pass would have taken what `-k` left). Not run: `crate clean` of a
  stale anchor, with and without a running jail on its address; an
  IPv4 pool address (`mode: auto` with pf); a large state table.

## [1.1.180] — 2026-12-31

**What a NAT-mode jail sends from a forwarded UDP port is an answer or
goes where `outbound:` lets the jail go (TODO §3 LOW from 1.1.149).**

- A jail answers through `inbound-udp` whatever its list says. The
  ipfw rule for those answers was `nat ... udp from <jail> <port> to
  any out xmit <iface>` — UDP has no `established` — so a datagram the
  jail sent from that port on its own left as the host's, to anywhere:
  the WAN and the LAN of a jail with `outbound: none`.
- Now the datagram that reaches the jail's port leaves an ipfw state
  on its way out through the jail's epair (`keep-state
  :crate-inbound`), and what the jail sends back to that peer is taken
  to the NAT rule. The rest of what it sends from the port goes there
  only where the list lets the jail go (`wan`: not the LAN; `lan`: the
  LAN), and falls to the list's own bans otherwise. The IN rules of a
  slot take three numbers now (10001, 10002, 10003 for slot 0).
- Over IPv6 (pf forwards, ipfw has the bans) the rule `allow udp from
  <jail6> <port> to any` is the same state: it let the port's
  datagrams to the host and to port 53 of anywhere as well.
- A state lives `net.inet.ip.fw.dyn_udp_lifetime` seconds (10) past
  the last datagram either way. **Behaviour change**: a service in a
  jail without `wan` / `lan` that speaks first to a peer silent for
  longer is not heard; list where it speaks to, or raise the sysctl.
- A jail with `wan` and `lan` both has nowhere it may not send and
  keeps its IPv4 rule.
- crate.5 (`inbound-udp`); unit tests for the rules of every list.
- Smoke: `outudp`, inside `outbound` — the crate forwards UDP 8082 to
  the jail's 8083; every run sends from that port to the WAN and the
  LAN on the jail's own, and the uplink asks the port from both sides
  (over IPv6 too, with pf) and waits for its answer.
- Checked in CI (FreeBSD 14.5). On 1.1.179 the check reproduced: in
  all 15 runs (root's and through crated; with and without pf, both
  hook orders) the datagrams arrived wherever the list did not let the
  jail go — WAN, LAN and the WAN over IPv6 with `none`, `dns`, `host`.
  With the change none arrives, those the list allows still do, and
  the port answered a LAN and a WAN client in every run (over IPv6 in
  the six pf runs).
- Found on the way, not fixed (TODO): pf keeps the states of a jail
  that is gone; the next jail with its address, sending with the same
  ports, was translated by the old state ahead of ipfw's bans (once:
  `lan` right after `wan`, pf before ipfw on the way out). The smoke
  flushes pf's states between its runs.
- Not run: a state that has expired (a peer silent for more than the
  lifetime), a host with `net.inet.ip.fw.one_pass=0`, port ranges.

## [1.1.179] — 2026-12-31

**A NAT-mode jail is held to the address its `outbound:` rules name:
a root-run jail that takes another address, and every jail's
link-local IPv6 address (TODO §3 LOW from 1.1.149).**

- The ipfw rules of `outbound:` are written for the address crate
  gave the jail. A jail's root can configure another one, and what a
  root-run jail sent from it matched no rule: it left through the
  host, untranslated, whatever the list — `none` as well. crated has
  held a per-user caller's jail to its address since 1.1.128; nothing
  held root's.
- Root's run, and a run through crated for any caller that is not a
  per-user one, now gets the same two rules on the host's half of the
  jail's epair (`deny ip4 from not <jail> ... in recv <epair>`, and
  the IPv6 one that lets link-local and `::` through), at that
  epair's isolation number — ahead of every jail's own rules, so that
  taking another jail's address does not borrow that one's.
- Every jail has a link-local IPv6 address as well, and the bans of
  the host named the other one: without `host` in the list the jail
  still reached every service of the host's that listens on IPv6 (a
  per-user caller's jail too). Now neighbour discovery and the
  answers to what the host opens pass from `fe80::/10`, and nothing
  else, unless the list has `host`.
- **Behaviour change**: a NAT-mode jail run by root that sends from
  an address other than its own (it routes for jails of its own, say)
  no longer gets through the host.
- Root's run without crated removes what a killed run left at its
  slot's and its epair's rule numbers before it adds its own: those
  rules stayed in front of the new ones.
- crate.5 (`outbound`); unit tests for the rules.
- Smoke: `outaddr`, inside `outbound` — every run gives the jail a
  second IPv4 and IPv6 address and sends a datagram from each to the
  uplink, and connects to the host from the link-local address.

Checked in CI (FreeBSD 14.5, ipfw, with and without pf; root's runs
there go through crated). On 1.1.178 the datagrams from `10.99.0.7`
and `2001:db8:99::7` arrived at the uplink in all ten of root's runs,
`none` among them, and in none of the five through crated as a
per-user caller; the host's port was reached from the link-local
address in all fourteen runs without `host`. On 1.1.179 no datagram
arrives and the port is reached in the run with `host` alone. Not run:
root's run without crated (the rules are the same; the removal of a
killed run's rules was compiled, not run), a jail without `ipv6:`, a
caller of an unsplit socket that is not root.

## [1.1.178] — 2026-12-30

**`outbound:` holds on every interface of the host's, not on the
default route's alone (TODO §3 LOW from 1.1.149).**

- The last ban of a NAT-mode jail's ipfw rules named the interface of
  the host's default route (`deny ip from <jail> to any out xmit
  <iface>`), and a list with `wan` ended in the NAT rule of that
  interface with no ban after it. What the host routes through another
  interface — a VPN, a second NIC, another jail's epair — left there
  with the jail's own address, whatever the list: `none` as well.
- The ban names no interface now (`... to any out`), for IPv4 and
  IPv6, and a list with `wan` and without `lan` gets it after its NAT
  rule. Root's runs and the ones through crated compose the same rules.
- A jail with `wan` and `lan` both is not held on the other
  interfaces, as before; it is still not translated there.
- **Behaviour change**: a jail with less than `wan` and `lan` that
  reached another jail, a VM on a bridge of the host's or a VPN's
  network through the host no longer does. List both, or `all`.
- crate.5 (`outbound`); unit tests for every combination of the list.
- Smoke: `outoth`, inside `outbound` — a gif tunnel to the uplink jail
  is the host's other interface; every run tries an IPv4 and an IPv6
  address behind it.

Checked in CI (FreeBSD 14.5, ipfw, with and without pf, a gif tunnel
as the other interface). On 1.1.177 all fourteen runs that should not
— root's and the ones through crated, `none`, `dns`, `host`, `lan`,
`wan`, `wan dns` — connected to both addresses behind the tunnel. On
1.1.178 none of them does, and root's `wan lan` run connects to both.
Not run: a second NIC or a real VPN, another jail's epair as the way
out, a run through crated with `wan lan`.

## [1.1.177] — 2026-12-30

**`outbound:` over IPv6: pf translates the jail's address for the
targets the list has, and `dns` is the host's resolver alone (TODO §3
LOW from 1.1.149).**

- A NAT-mode jail with `ipv6: true` has a unique-local address; pf
  translates it to the host's (NAT66), ipfw holds the bans of
  `outbound:`. The nat line was `to any` when the list had `wan`, and
  there was none otherwise.
- `outbound: [lan]`: no line, so the host's IPv6 LAN saw the jail's
  own address and had no route to answer it. Now `nat ... to <the
  host's IPv6 network>`.
- `outbound: [wan]`: the line translated what went to the LAN as well,
  and ipfw's ban of the LAN is on the way out. Where pf comes before
  ipfw there (pf loaded after ipfw), the packet was the host's by then
  and went through. Now `nat ... to ! <the network>`: what is not
  listed is not translated, and stays the jail's for ipfw.
- `dns` let UDP to port 53 of any IPv6 address out, ahead of the other
  bans; over IPv4 it is the host's resolver alone. That resolver is an
  IPv4 address, so the IPv6 line is gone.
- `set_jail_pf` takes `nat66_to` (`lan` or `wan`) beside `nat66_out`;
  crated finds the network itself. Without the field the line is to
  anywhere, as a crate before 1.1.177 asks. A crated before 1.1.177
  ignores the field.
- crate.5 (`outbound`, `ipv6`), crated.8; unit tests for the lines, the
  field on both transports and the rules.
- Smoke: `out6`, inside `outbound` — the uplink notes who connects to
  it, pf is loaded for seven more runs (root's and through crated), the
  last two with ipfw's IPv6 hook linked after pf's, and every run sends
  UDP to port 53 of an IPv6 address that is no resolver.

Checked in CI (FreeBSD 14.5, pf and ipfw, an uplink jail as LAN and
WAN). On 1.1.176: with `lan` the LAN saw `fd00:c7a7:e::106` (root's
run; a run through crated reached nothing — crated's isolation anchor
drops that address on an epair, which the smoke's uplink is); with
`wan` and ipfw's hook after pf's the LAN was reached, as the host's
`2001:db8:1::2`, and the jail's ipfw rules counted no packet; with
`dns` the UDP datagram arrived at port 53 of `2001:db8:1::1`. On
1.1.177: `nat ... to 2001:db8:1::/64` with `lan` and `to !
2001:db8:1::/64` with `wan`, root's and through crated; the LAN sees
the host with `lan` and nobody with `wan` in both orders of the two
firewalls, the WAN the other way round; nothing arrives at port 53.
Not run: a host with two IPv6 prefixes on its uplink, a crate of
1.1.177 with an older crated, firewall_backend ipfw.

## [1.1.176] — 2026-12-30

**The mac_bsdextended rules of a spec are of its jail and go with it:
they were of every process of the host, and they stayed after the run
(TODO §7 LOW, "removeUgidfwRules deletes by list-line index").**

- A rule of `security_advanced/mac_bsdextended` went to ugidfw(8) as
  the spec has it, before the jail existed. With no jail in it, it was
  of the whole host: a rule that keeps a uid of the container from
  root's files kept that uid of the host from them.
- Nothing removed it. The removal at teardown looks for the rules that
  name the jail's id, and the spec's rules named none. For a rule that
  did, it took the line's place in `ugidfw list` for the rule's number:
  the list starts with a line of counts and the slots have gaps, so
  `ugidfw remove` would have taken another rule — and "jailid 1" was
  found in "jailid 12".
- Now crate writes `jailid <jid>` into the subject of each rule and
  adds it once the jail is there, before anything runs in it
  (`MacPure::ugidfwRuleForJail`). At teardown the rules whose subject is
  that jail are removed by the slots ugidfw(8) names
  (`MacPure::ugidfwSlotsOfJail`); a failure to remove one is said. A
  rule an earlier jail with the same id left behind is removed before
  the new jail's are added.
- A rule crate cannot hold to the jail is refused when the spec is
  read, by `crate validate` and `crate create` too: one that names a
  jail itself, one with `subject not` (it would negate the jail), one
  that is not `subject ... object ... mode ...`.
- ugidfw(8) exits with 0 whatever it did. A rule it would not read
  was a line on stderr and a container that ran without it. Now crate
  looks whether the rule is there after the add, and whether it is gone
  after the remove.
- A rootless run with these rules is refused up front, with the
  reason. It ran: ugidfw(8) said "Operation not permitted", exited with
  0, and the command started without any of the spec's rules.
- The scaffolding of a native path over `/dev/ugidfw` is gone
  (`useNativeUgidfw`, two functions that returned false, a rule builder
  nothing called): there is no such device.
  docs/phase-coverage-review.md said it was done.
- crate.5 describes the key; unit tests for the rule, the list and the
  parser.
- Smoke: `macrules`, with mac_bsdextended loaded in the VM — the
  operator's rules around a free slot, nobody's write to root's file in
  the jail and on the host, what is left after the run, a rule
  ugidfw(8) refuses, and a run without root.
- Checked in CI on FreeBSD 14.5, mac_bsdextended loaded. Before:
  `reproduced (macrules): the-rule-names-no-jail
  the-host-is-under-the-jails-rule the-rule-stays-after-the-run
  the-command-runs-without-the-rule-ugidfw-refused
  validate-passes-a-rule-with-jailid validate-passes-a-rule-with-not`,
  and without root `the-command-runs-without-the-specs-rules exit-0` —
  the rule was `3 subject uid nobody object uid root mode rsx`, nobody
  on the host got "cannot create /tmp/smoke-macf: Permission denied",
  and the rule was there after the run. With it: `3 subject uid nobody
  jailid 23 object uid root mode rsx`; nobody in the jail writes its
  own file and is refused root's, nobody on the host writes root's;
  after the run the operator's two rules (slots 0 and 2) are what is
  left; the rule with mode `q` ends the run with exit 1, no jail and no
  rule left; a run without root is refused with the reason. The first
  run of the change left the jail of the refused rule: the add was
  ahead of the handler that removes the jail, and moved behind it. Not
  run on FreeBSD: a rule left by a killed run meeting a new jail with
  its id, a rule that will not be removed, `filesys`, `type` and gid
  conditions, a superuser's process under a rule.

## [1.1.175] — 2026-12-29

**`crate stats` of one's own jail reads its limits in full, not as
`rctl -h` rounds them: the percentages were of the rounded limit, and
MEM LIM read differently for root and for the owner (TODO §1 LOW from
1.1.171).**

- A rootless `crate stats` gets the jail's rules from crated
  (`query_jail_rctl` with `limits`), which gave them as `rctl -h`
  prints them: "977K" for 1000000, "1.0G" for 1127000000. Under
  `--rctl-pressure` a use of 1100000000 of that limit read as 102%.
- `query_jail_rctl` takes `exact` beside `limits`: the rules with their
  amounts in full (`rctl jail:<name>`). `crate stats` and the reason a
  run ended ask with it; `crate info`, which prints the rules for a
  person, asks as before. The owner check of the verb is the same, and
  so is what it tells: the same rules, not rounded. A crated before
  1.1.175 does not know the field and answers rounded; the readers
  take both.
- MEM LIM is written as MEM beside it: `512.0M`. It was the amount as
  it came — 536870912 for root, `512M` for a rootless caller — and a
  limit of 16 GB in bytes ran into the next column.
- `LifecyclePure::limitBytes`; unit tests for the field on both
  transports, the request, and the percentage of a limit that `rctl -h`
  rounds.
- Smoke: `statsuser` has a vmemoryuse limit of 1127000000 in its
  stand-in for rctl(8) ("1.0G" with -h) and a use of 1100000000.
- Checked in CI on FreeBSD 14.5. Before: `reproduced (statsuser):
  mem-lim-is-512M-for-the-owner-and-536870912-for-root
  pressure-is-of-the-rounded-limit:102%
  crated-asked-rctl-for-rounded-rules`. With it the owner and root both
  read MEM LIM `512.0M` and vmemoryuse at 97%, crated asking `rctl
  jail:smoke_pid2926` where it asked `rctl -h`; the reason of a run
  killed under a reached sigkill rule is as in 1.1.174, read from the
  rules in full. Not run on FreeBSD: a real rctl rule (racct is off in
  the VM, the stand-in answers for rctl(8)), a crate of 1.1.175 with an
  older crated.

## [1.1.174] — 2026-12-29

**`crate run` says why its command ended only as far as it can show:
every SIGKILL was "possible OOM", or "OOM: killed by RCTL" with a
number that meant nothing (TODO §1 LOW from 1.1.171).**

- The reason of a run (the `exited` status event, the end line of the
  console log) after any SIGKILL was "killed by signal SIGKILL (possible
  OOM)" — for a command that killed itself, too. With an answer from
  rctl(8) it was "OOM: killed by RCTL (memoryuse=N)": it looked for
  `memoryuse=` in `rctl -u`, which is in every answer; N was what the
  jail used after the process had died; and a `deny` rule kills
  nothing. A rootless crate ran rctl(8) itself, which the kernel
  refuses it.
- Now (`RunPure::exitReasonOf`): after a SIGKILL, or an exit with 137,
  the kernel's own line about a process of the jail that it killed —
  `killed by SIGKILL; the kernel killed pid 1234 (stress): failed to
  reclaim memory` (kern.msgbuf: out of memory or swap, the CPU rlimit).
  Only lines later than the command's start count. Else a `sigkill`
  rule of the jail that is reached — `killed by SIGKILL; the jail's
  rctl rule cputime:sigkill=2 is reached (it has used 3)`; crate's
  cputime and wallclock limits are such rules. With neither: `killed by
  SIGKILL`.
- Other signals have their names: `killed by SIGTERM` (was `killed by
  signal 15`).
- A rootless crate asks crated for the jail's rules and usage
  (`query_jail_rctl`, as `crate stats` does since 1.1.171; the reader
  moved to `lib/host_read.cpp`). Root's crate asks rctl(8) only where
  racct is on: off, rctl(8) failed for every jail, on the terminal.
- `RunJail::isOomKill` and `wasKilledByRctl`, which nothing called and
  which said the same of every SIGKILL, are gone.
- crate.5 describes `reason`. Unit tests: the kernel's lines as
  kern.msgbuf has them (a priority or a time before them; a process
  name that imitates the line), rules and usage as rctl(8) and crated
  give them.
- Smoke: the new `exitwhy` check, as root and as a user — a command
  that kills itself, one the kernel kills for its CPU rlimit, and the
  first again with a stand-in for rctl(8) whose sigkill rule is reached
  and is not.
- Checked in CI on FreeBSD 14.5, as root and as a user. Before:
  `reproduced (exitwhy): kill-9-is-called-oom
  the-kernels-kill-is-called-oom rctl-usage-is-called-oom
  a-rule-not-reached-is-called-oom` — "killed by signal SIGKILL
  (possible OOM)" for `kill -KILL $$` and for a command the kernel
  killed, "OOM: killed by RCTL (memoryuse=268435456)" from root's crate
  with the stand-in, and a rootless crate asking rctl(8) itself. With
  it: `killed by SIGKILL`; `killed by SIGKILL; the kernel killed pid
  3711 (sh): exceeded maximum CPU limit` (the kernel's line was `pid
  3711 (sh), jid 29, uid 1001, was killed: exceeded maximum CPU
  limit`); for the user `killed by SIGKILL; the jail's rctl rule
  cputime:sigkill=2 is reached (it has used 3)` with the rule reached
  and `killed by SIGKILL` with it not, crated asking rctl(8) as uid 0;
  root's crate asked rctl(8) nothing, racct being off. Not run on
  FreeBSD: a process killed for memory or swap (the same line of the
  kernel's, another reason), a real rctl rule (racct is off in the VM),
  root's crate with racct on.

## [1.1.173] — 2026-12-29

**crated.conf `rootless.cpuset` holds the jails that are there when
crated starts: a jail made before the list was set, or under another
list, kept its CPUs until it went (TODO §1 LOW from 1.1.140).**

- crated set a per-user caller's jail's CPUs at `create_jail` only. An
  operator who set `rootless.cpuset`, or changed it, and restarted
  crated had the new jails on the list and every running one where it
  was.
- crated now goes over the jails its jid registry records for per-user
  callers when it starts (`Crated::repinJails`, before the listener). A
  jail within the list is left as it is — what its owner narrowed it to
  with `security/cpuset` stays. One that is not goes to the CPUs it has
  of the list, or to the whole list when it has none.
- The kernel refuses a root set that leaves a thread bound to none of
  its CPUs (EDEADLK), and a jail's root may bind its processes within
  the jail's CPUs. So on that refusal crated binds each process of the
  jail that is bound outside the new CPUs to them, and sets the root
  set again (`PrivOpsPure::repinJail`; three times, for a process forked
  meanwhile). When the jail has none of the new CPUs its root set takes
  them beside its own first: a process is bound only within its jail's.
- crated's log names each jail that moved (`rootless.cpuset: jail <name>
  (jid N, uid U) was on CPUs 1-2 and is on 1 now`), and warns of one
  that would not: a cpuset of the jail's own making or a child jail
  bound to the CPUs that go. That jail keeps its CPUs until it is
  started again.
- Root's jails and jails crated did not make are not touched. Taking
  `rootless.cpuset` out of crated.conf moves no jail.
- `PrivOpsPure::repinTarget`, `repinJail`, `repinNote`,
  `JidOwnerRegistry::entries`, `JailQuery::pidsOf`; unit tests run the
  move against a model of the kernel's rule.
- Smoke: the new `repin` check — a tenant's jail on CPUs 1-2 with a
  process bound to CPU 2, one narrowed to CPU 2, and a jail of root's;
  crated comes back with `rootless.cpuset` 0-1 and then 1-2 again.
- Checked in CI on FreeBSD 14.5. Before: `reproduced (repin):
  smokepina-keeps-cpus(1,2) smokepinb-keeps-cpus(2)` — under
  `rootless.cpuset` 0-1 both jails ran where they were made. With it:
  `jail smokepina (jid 68, uid 1001) was on CPUs 1-2 and is on 1 now
  (rootless.cpuset 0-1); 1 process bound to other CPUs went with it`
  (the kernel's refusal and the rebinding, as it happened), `jail
  smokepinb (jid 69, uid 1001) was on CPUs 2 and is on 0-1 now`, their
  processes on the same CPUs, root's jail on 0-2 throughout; back under
  1-2 smokepina stays on 1 and smokepinb is cut to 1. Not run on
  FreeBSD: a jail that will not move (a cpuset of its own making, a
  child jail), a process forked during the move, a process with
  threads bound apart, a CPU the host lacks — the unit tests run those
  against a model of the kernel's rule.

## [1.1.172] — 2026-12-28

**`crate throttle` and `crate stats` find a jail's interface on the
host, not by asking the jail: a jail's root could point the operator's
throttle at another jail (TODO §7 LOW from 1.1.105, §1 LOW from
1.1.171).**

- Both learned the interface by running the jail's own
  `/sbin/ifconfig -l`: "epair<N>b" there meant "epair<N>a" here. A
  jail's root names its interface as it likes. With the name of another
  jail's, `crate throttle` of this jail put its pipes on the other
  jail's interface, and `crate stats` showed the other jail's counters.
  A crate without ifconfig printed `crate: /sbin/ifconfig: No such file
  or directory` and had no NET columns.
- Now the half of an epair that stays on the host is labelled when the
  other half goes into a jail: `crate:jail:<jid>:<name>`, the second
  word of its interface description, after the mark of the run that
  made the pair (`crate-run-<pid>-u<uid>`, 1.1.150 — the pair of a
  killed run is freed by it as before). Root's `crate run` or crated
  sets it (`IfconfigOps::moveToVnet`, the one place an interface is
  moved). The jail cannot reach it. `crate throttle` and `crate stats`
  take the interfaces that carry the jail's label
  (`JailQuery::hostIfacesOf`); nothing of the jail's is run for it.
- A jail that an earlier crate started has no label. `crate throttle`
  still asks such a jail, and says so; `crate stats` shows `-`.
- `crate stats` had NET_IN and NET_OUT the wrong way round: NET_IN was
  what the host half received, which is what the jail sent. They are
  the jail's now, summed over its epairs.
- The table of `netstat -I <iface> -b -n` (read where libxo is not
  there) is read by its header: the reader counted the columns itself
  and had no Idrop among them, so Ibytes came from Idrop's place.
- `EpairRunPure::jailLabel`, `withJail`, `parseDescription`,
  `descriptionOf`, `ifacesOfJail`,
  `LifecyclePure::parseNetstatIfaceBytesTable`, with unit tests.
- Smoke: the new `jailiface` check — two jails, the label of each host
  half, ten megabytes into one jail and the two columns, and `crate
  throttle` of a jail whose interface was given the other's name;
  `statsuser` also looks for the ifconfig message.
- Checked in CI on FreeBSD 14.5. Before: `reproduced (jailiface):
  no-label-on-the-host-half net-in-is-what-the-jail-sent
  throttle-of-one-jail-shapes-anothers-interface:epair0a` — with the
  tenant's jail's interface renamed to `epair0b`, `crate throttle` of
  that jail bound its pipe to `out xmit epair0a`, the interface of
  root's jail; after 10 MB into root's jail stats said NET_IN 238.3K,
  NET_OUT 10.5M; and `reproduced (statsuser):
  runs-the-jails-own-ifconfig`. With it: the descriptions are
  `crate-run-13291-u0 crate:jail:60:smokenet_pid13291` and
  `crate-run-13513-u1001 crate:jail:61:smokenet_pid13513` (root's run
  and crated), the same throttle binds `out xmit epair1a`, stats says
  NET_IN 10.5M, NET_OUT 234.7K, and the pair of a killed run is still
  freed (the `killedrun` check). Not run on FreeBSD: a jail started by
  an earlier crate (the fallback; the local stand-in ran it), a jail
  with two epairs, netstat without libxo, stats of a jail whose
  interface was renamed.

## [1.1.171] — 2026-12-28

**`crate stats` of a rootless jail shows its usage and limits: it asks
crated, where it ran rctl(8) itself and was refused (TODO §1 LOW, what
1.1.141 left open).**

- The kernel lets only root read a jail's rctl usage and rules
  (PRIV_RCTL_GET_RACCT, PRIV_RCTL_GET_RULES). `crate stats` ran rctl(8)
  whoever the caller was: the owner of a rootless jail got a row of
  zeros, no limits, nothing from `--rctl-pressure`, a `-j` without the
  counters, and the warning `RCTL not available (kern.racct.enable=1?)`
  on a host where it is on.
- A caller that is not root now asks crated (`query_jail_rctl`, usage
  and `limits=true`), which answers for the caller's own jails — as
  `crate top` and `crate inspect` do. Root asks rctl(8) as before. When
  neither works the warning says why (`crated refused …`, or that only
  root reads it and the privops socket is not there).
- crated's rules come as `rctl -h` prints them (`512M`):
  `--rctl-pressure` took a limit in digits only and skipped the rest.
  `LifecyclePure::rctlAmount` reads both, `rctlPercent` works on them;
  `rctlUsageOf` and `rctlLimitsOf` replace the readers written into
  stats (a `/per` after the amount is cut, a `deny` rule is the limit
  when a resource has several rules).
- The NAME column is as wide as the name: a jail is `<spec>_pid<N>`,
  and one of 14 characters or more ran into the CPU column.
- crate.5 has `--rctl-pressure`, which it did not name.
- Smoke: the new `statsuser` check, with a stand-in for rctl(8) that
  answers root and refuses anyone else (racct is off in the VM).
- Checked in CI on FreeBSD 14.5 with that stand-in. Before:
  `reproduced (statsuser): no-usage no-limits
  says-rctl-is-not-available no-pressure json-has-no-usage
  asked-rctl-itself:6-times` — the owner's row was `0% 0B - 0 -` while
  root's was `12% 256.0M 536870912 7 100`. With it the owner's row is
  `12% 256.0M 512M 7 100`, `--rctl-pressure` says memoryuse 50% and
  maxproc 7%, `-j` has the counters, and rctl(8) was asked six times,
  each by uid 0 (crated) for `jail:<name>`. Not run: a host with racct
  on (the kernel's own refusal and answer), another user's jail (crated
  refuses it by the owner check `query_jail_rctl` has had since
  1.1.13; the unit tests of privops_authz_pure cover it), a jail whose
  name is 14 characters or longer.

## [1.1.170] — 2026-12-28

**`crate doctor` and `crate clean -n` name the throttle binds a killed
crate left aside; `crate doctor -j` prints JSON alone and has a schema
number; a dying jail is no longer checked as a running one, and a host
without a ZFS pool is a warning, not a failure (TODO §6, and what
1.1.169 left open).**

- 1.1.169 moves the binds that stay over copies at ipfw rule 64998,
  marked `crate-throttle:moving`. A crate killed in between leaves the
  copies there; they limit as the binds do and the next change of a
  bind puts them back, but nothing said they were there: `crate doctor`
  counted what jails that are gone left, `crate clean -n` listed what
  it would delete.
- `crate doctor` now warns (`network` / `throttle`) how many copies are
  at 64998 and how many of them are missing at 64999; `crate clean -n`
  prints `would put back N throttle binds at ipfw rule 64999 and delete
  M copies at 64998`.
- `crate doctor -j` starts with `"schema":1`. It goes up when a key is
  renamed or removed or the meaning of a value changes; added keys
  leave it. Before, nothing told one shape of the output from the next.
- Found by the first run of `crate doctor` in CI: its probes
  (`kldstat -n <module>` for each module, `ipfw nat N show`) wrote on
  doctor's own output, so the tables of kldstat(8) came before the
  report and `crate doctor -j` could not be parsed as it was printed.
  They are quiet now (`Util::execCommandQuietStatus`).
- A jail that is dying (the list has them) got, besides `marked dying`,
  the warnings of a running jail: `no rctl rules — jail can OOM the
  host` and `no shared ipfw NAT instance` / `no pf anchor`. Those two
  checks leave dying jails out now.
- A host with no ZFS pool was reported as `[FAIL] zpool — see \`zpool
  status\` for details`: OpenZFS prints "no pools available" on stderr,
  and the empty stdout was read as a pool in trouble. It is the warning
  `no ZFS pools imported` now (`DoctorPure::zpoolCheck`).
- doctor.cpp takes zpool, ipfw, pfctl and kldstat (the new
  `CRATE_PATH_KLDSTAT`) from `lib/pathnames.h` where it had the paths
  written out.
- TODO §6: the item on the pf anchor probe is removed — 1.1.154 made it
  list `pfctl -a crate -s Anchors` and match the jail's name, which is
  what the item asked for.
- `ThrottlePure::leftAsideNote`, `wouldSettleNote`, `Settle::copies`,
  `DoctorPure::kJsonSchema`, with unit tests; crate.5 says what
  `doctor` exits with and what `-j` prints.
- Smoke: the new `thrdoctor` check — the first run of `crate doctor`
  in CI.
- Checked in CI on FreeBSD 14.5. Before: `reproduced (thrdoctor):
  doctor-prints-what-its-probes-print:6-lines
  doctor-checks-dying-jails:2 doctor-says-nothing-of-the-copies
  doctor-json-has-no-schema-number doctor-j-prints-more-than-json:
  7-lines clean-n-says-nothing-of-the-copies`, and `[FAIL] zpool` on
  that host without a pool. With it: the report alone (50 lines, 30
  PASS, 8 WARN, 0 FAIL), `-j` one line that starts with `"schema":1`,
  two dying jails named once each, `[WARN] zpool no ZFS pools
  imported`; with two marked copies at 64998 the `throttle` warning and
  the `would put back 2 throttle binds` line of `crate clean -n`, which
  changes nothing; `crate clean` puts them back and the warning is
  gone. Not run on FreeBSD: a pool that is degraded, the pf branch of
  the auto-fw check, copies that are at 64999 as well.

## [1.1.169] — 2026-12-28

**When one jail's throttle goes, the other jails stay limited all the
while (TODO §3 LOW, what 1.1.162 left open).**

- The jails' bind rules share one number (64999), and ipfw(8) deletes
  by number: one jail's binds went — `crate throttle --clear`, the jail
  stopping, `crate clean`, a new epair taking a name that had binds —
  by deleting the number and adding the others again. For that moment
  no jail had a bind, and what the others sent went past their pipes;
  an `ipfw add` that failed left a jail without its limit.
- Now what stays is first copied to the number before (64998, which no
  firewall slot uses), each copy with the comment
  `crate-throttle:moving`; then 64999 is deleted and filled again, and
  the copies are deleted. A bind is in force at every step.
- Copies found at 64998 are of a crate that was killed in between. The
  next thing that changes a bind (`crate throttle`, a jail stopping,
  crated creating an epair, `crate clean`) puts back at 64999 what is
  missing there and deletes them.
- With a rule that is not crate's at 64998, or a copy ipfw(8) refuses
  (a comment over 80 characters with the mark), no copies are made and
  it goes as before. The other jails' rules are still new ones after
  the change: their counters start again (TODO §3).
- `ThrottlePure::scratchRuleFor`, `linesAt`, `withMark` / `withoutMark`,
  `settleOf`, with a unit test.
- Smoke: the new `thrmove` check runs a stream into root's jail while
  the limit of the runner's jail is set and cleared 15 times, and a
  `count` rule after the binds counts what passed them.
- Checked in CI on FreeBSD 14.5. Before: `reproduced (thrmove):
  others-past-their-pipes:1399-packets` — 1399 packets of root's jail
  went past its binds while the other jail's limit changed 15 times.
  With it: 0 packets past, about 2700 through the binds after the last
  change; marked copies left at 64998 with nothing at 64999 are put
  back by the next `crate throttle` and 64998 is empty; with a `count`
  rule of the operator's at 64998 the clear still works, the other
  jail keeps its two binds and that rule is untouched. Not run on
  FreeBSD: a crate really killed between the steps (the state was made
  by hand), a copy ipfw(8) refuses, a slot size of 3.

## [1.1.168] — 2026-12-28

**The smoke job runs on FreeBSD 14.5: 14.4, where it ran, is supported
until 2026-12-31.**

- `freebsd-smoke.yml`: FreeBSD 14.5 in the place of 14.4, booted by
  cross-platform-actions 1.9.0 (14.5 is there since 1.6.0; the build
  workflows went to 1.9.0 in 1.1.166). `crate create` in the job
  fetches the base.txz of the host's release, and a release past its
  end of life leaves download.freebsd.org.
- No change to crate itself, nor to the smoke checks.
- Checked in CI, first as a trial with the job `continue-on-error`:
  every phase passes on 14.5-RELEASE — the functional tests, `crate
  create` (base.txz of 14.5-RELEASE from download.freebsd.org), the
  runs as root and through crated's privops socket, `crate clean`.
- Seen once and not explained: in the first run the `replicate` check
  took 7 minutes, not 5 seconds, and passed; in the next run it took 6
  seconds (TODO §11).

## [1.1.167] — 2026-12-28

**The release builds on FreeBSD 14.2 and 15.2: 15.0, past its end of
life since 2026-09-30, is out of the builds.**

- `release.yml`: the build matrix is 14.2 and 15.2 — four files in a
  release, `crate-X.Y.Z-freebsd-15.2-amd64.tar.xz` in the place of the
  15.0 one. The Downloads table of the release notes follows.
- `freebsd-build.yml` (manual): the same two. `freebsd-build-lite.yml`
  already ran on 14.2 and 15.2.
- No change to crate itself.
- For who runs 15.0 or 15.1: there is no binary built there any more;
  one built on 15.2 need not run on an earlier 15.x. Build from the
  source or the port (TODO §11).

## [1.1.166] — 2026-12-27

**FreeBSD 15.2 in CI and in the release builds: the release now has
binaries built on 15.2 beside those built on 14.2 and 15.0.**

- `release.yml`: the build matrix is 14.2, 15.0, 15.2 — six files in a
  release (`crate-X.Y.Z-freebsd-15.2-amd64.tar.xz` and its `.sha256`
  are new), and the Downloads table of the release notes lists them.
- `freebsd-build-lite.yml` (every push): compiles and links the four
  programs and runs the unit tests on 14.2 and on 15.2, as two jobs.
  `freebsd-build.yml` (manual) has 15.2 in its matrix too.
- These three workflows boot the VM with cross-platform-actions 1.9.0
  (was 1.2.0): 15.2 is there since 1.9.0. `freebsd-smoke.yml` is
  unchanged (14.4, action 1.2.0).
- No change to crate itself: 15.2-RELEASE (clang 21.1.8) builds the
  tree as it is, with the warnings 14.2 (clang 18.1.6) gives.
- 14.2 and 15.0 are past their end of life and stay for now; what that
  leaves open is in TODO §11.
- Checked in CI: on 15.2-RELEASE and on 14.2-RELEASE, booted by the
  1.9.0 action, the four programs link, `crate --version` and `crate
  validate` on the examples pass, and the unit tests are 1861 of 1861.
  The first run was a trial with the lite job `continue-on-error`, so a
  failure on the new release would not have been a red run. Not run:
  the release build job itself on 15.2, and on 14.2 and 15.0 with the
  1.9.0 action — a dry run does not build, so its first run is the
  next release.

## [1.1.165] — 2026-12-27

**`crate throttle --show` says what binds each pipe and how much went
through, and `-j` gives it as JSON (TODO §3 LOW, what 1.1.164 left
open).**

- `--show` printed ipfw(8)'s lines of the two pipes and nothing about
  the rules: a pipe nothing is bound to looked the same as one that
  shapes. Each direction now lists the rules that hand packets to its
  pipe with their counters (`bound by rule 64999: ip from any to any
  out xmit epair0a (536 packets, 539888 bytes)`), or says that no rule
  does.
- `--show -j` (`--json`): one line of JSON — the jail, its jid, and for
  `ingress` and `egress` the pipe, whether it is configured, the rate
  as printed and in bits per second, delay, burst, queue, the flows in
  the pipe now (packets, bytes, queued, drops) and the binds with their
  counters. With `-j` only the JSON is on the standard output; what was
  changed in the same command is reported on the standard error. `-j`
  without `--show` is refused.
- `ThrottlePure::parsePipeShow`, `bindsWithCounters`, `showJson`, with
  unit tests on what FreeBSD 14.4 printed.
- Smoke: the `throttle` check reads the bind lines and the JSON of a
  throttled jail and of one with no limit.
- Checked in CI on FreeBSD 14.4. Before: `reproduced (throttle):
  show-does-not-say-what-binds show-has-no-json` (`-j` was "unsupported
  short option"). With it: `--show` lists `bound by rule 64999: ip from
  any to any out xmit epair0a` and the `in recv` one; `--show -j` is one
  line with both pipes, 10000000 and 5000000 bit/s, queue `50 sl.` and
  the binds; after `--clear` both directions are `"configured":false`
  with no binds; `-j` alone is refused. Not seen on FreeBSD: counters
  above 0 (no traffic went through that jail) and active flows — those
  are read in the unit test, from what 14.4 printed in earlier runs.

## [1.1.164] — 2026-12-27

**`crate throttle` checks the queue against what the host takes before
it changes anything, and loads ipfw itself on a host that has none
(TODO §3 LOW, what 1.1.160 left open).**

- **A queue past the host's limits cleared the jail's throttle.**
  crate's own check allows 1..1000 slots and any size in KB / MB;
  ipfw(8) refuses what is past `net.inet.ip.dummynet.pipe_slot_limit`
  (100) and `pipe_byte_limit` (1 MB). With `--clear` that refusal came
  after the clear: `crate throttle J --clear --ingress 1Mbit/s --queue
  500` ended with an error and a jail with no limit. The queue is now
  checked against the host's two limits before anything is cleared or
  changed (`ThrottlePure::queueWithinLimits`), and the message names
  the limit and its value.
- **A host without ipfw.** Up to 1.1.163 `crate throttle` stopped and
  named the commands to run. It loads ipfw and dummynet now the way
  `crate run` loads ipfw_nat for NAT: `net.inet.ip.fw.default_to_accept=1`
  goes into the kernel environment first, unless the operator has set
  it, so the host's own traffic stays as it was, and a warning says so.
  One helper does both (`Util::ensureIpfwModuleIsLoaded`;
  `ensureIpfwNatIsLoaded` calls it).
- **dummynet.ko does not bring ipfw.ko with it** (pf shapes with
  dummynet too). 1.1.160 took it that it did — its reason not to load
  dummynet on a host without ipfw — and the first cut of this helper
  loaded dummynet alone: the pipe was configured and the rule refused
  ("Protocol not available"). The helper asks for ipfw and for the
  module, and loads ipfw by name; a host that has dummynet and no ipfw
  gets ipfw the same way.
- Smoke: `thrload` (a queue at and past the two limits with `--clear`;
  ipfw and its modules unloaded under a running jail, then `crate
  throttle`).
- Checked in CI on FreeBSD 14.4. Before the fix: `reproduced (thrload):
  cleared-then-refused-101-slots cleared-then-refused-1025KB
  stops-without-ipfw`. With it: 100 slots and 1024KB are taken, 101
  slots and 1025KB are refused with the limit named and the 10 Mbit/s
  limit stays; with ipfw, ipfw_nat and dummynet unloaded `crate
  throttle` loads ipfw and dummynet (default rule `allow`) and shapes,
  and again with dummynet there and ipfw unloaded. Not run: a kernel
  environment without `default_to_accept` (the smoke's is set by an
  earlier check, so crate setting it itself, and its warning, were not
  seen), and a non-root caller.

## [1.1.163] — 2026-12-26

**The throttle of a jail removed by hand does not shape the next jail;
`crate clean` does not take "the jails cannot be listed" for "no jail
runs" (TODO §3 LOW, what 1.1.161 left open).**

- **A jail removed by hand left its throttle to the next one.** A jail
  crate or crated removes takes its bind rules and pipes with it
  (1.1.161); one removed with `jail -r` keeps them, and the rules name
  the host half of its epair. Once that epair was destroyed, the next
  jail got an interface of the same name and ran at the dead jail's
  limits. Where an epair is created — `crate run` as root, crated's
  `create_epair` — the binds that name the new interface go now, with
  their pipes when no other rule uses them (`Throttle::forgetIface`,
  `ThrottlePure::leftoversOfIface`): an interface that was just created
  is nobody's yet.
- **`crate clean` with jails that cannot be listed.**
  `JailQuery::getAllJails` returned an empty list, without an error,
  when the kernel refused the query and jls(8) failed too, and every
  step of `crate clean` read that as "no jail runs": the directories,
  mounts, firewall rules, NAT instances and pipes of every running jail
  were left-overs. `getAllJails` says now whether the list is complete
  (the walk ending on anything but ENOENT, as jls(8) reads it, is not);
  `crate clean` stops before it deletes anything, and `crate doctor`'s
  ipfw check says that it cannot tell.
- **A queue of the operator's on a pipe of crate's range**
  (`ipfw queue N config pipe P`, P in 10000..19999): no rule names the
  pipe, so `crate clean` and a jail's teardown deleted it under the
  queue. `ipfw queue show` is read too, and such a pipe is kept and
  named.
- A pipe is also kept when a bind that stays still uses it (a jail with
  two epairs, one of them replaced).
- Smoke: `thrstale` (a throttled jail's run killed, the jail and its
  epair removed by hand, the next run; `crate clean` with a queue on
  pipe 19994).
- Checked in CI on FreeBSD 14.4. Before the fix: `reproduced
  (thrstale): shapes-the-next-jail its-pipes-stay
  clean-takes-a-pipe-under-a-queue`. With it: the next jail on epair0a
  has no bind and no pipe of the jail before, and `crate clean` names
  pipe 19994 and leaves it under queue 5. The path there is crated's
  `create_epair`. Not run on FreeBSD: `crate run` creating the epair
  itself (a host without crated), and a jail list that cannot be read —
  the smoke shows only that `crate clean` still works when it can.

## [1.1.162] — 2026-12-26

**A throttled jail stays behind its firewall: the rules of `crate
throttle` come after every ipfw rule of crate's (TODO §3 LOW, and what
the check found behind it).**

- **`crate throttle` took a jail out of its firewall.** A `pipe` rule
  ends ipfw's pass (`net.inet.ip.fw.one_pass=1`, the default), and the
  throttle's rules sat at 20000+2*jid — before crated's isolation of the
  jail (30000), a stack's `network_policy` (40000) and the jail's own
  `outbound:` rules (50000). Once throttled, a jail with `outbound: none`
  reached the host's ports, and a tenant's jail sent with any source
  address; what was sent to such a jail skipped the rules between jails.
  The rules are now at one number after all of those — the last of the
  OUT range, 64999 (`ThrottlePure::bindRuleFor`). The pipe takes what no
  rule of crate's decided.
- **Those numbers were also the IN rules of firewall slots 1000 and up**,
  and `ipfw delete N` takes every rule numbered N. The throttle has no
  number in that range any more.
- The binds of every jail share the number: one jail's go by deleting it
  and putting the others — and anything else there — back,
  under a lock that `crate throttle`, a
  jail's teardown, crated and `crate clean` hold from before they list
  the rules (`/var/run/crate/throttle.lock`). A bind that is there as
  wanted is left alone when a limit changes.
- Binds of the layout before (`20000+2*jid pipe 10000+2*jid`) are still
  told, and go with their jail, with `--clear`, with a new limit and
  with `crate clean`.
- What an earlier rule accepts does not reach the pipe and is not
  limited: the jail's DNS to the host's resolver, the answers of its
  forwarded ports over IPv6, what the operator's own rules accept before
  64999. crate.5 and the usage text say so.
- Smoke: `thrpolicy` (a throttled jail with `outbound: none`, root's and
  a user's: the host's port and a spoofed source; with `outbound: host`,
  what 500 KB take at 1 Mbit/s each way). `pipesleft` now runs `crate
  clean` beside a throttled jail that runs, with a rule of the
  operator's at the binds' number.
- Checked in CI on FreeBSD 14.4. Before the fix: `reproduced
  (thrpolicy): root:reaches-the-host user:reaches-the-host
  user:sends-as-anyone`. With it: both jails "behind its firewall";
  500 KB at 1 Mbit/s take 5 s out of the jail and 4 s into it (0 s
  without a limit); `crate clean` beside a running throttled jail took
  the leftover binds (29998, and one at 64999) and their pipes, and left
  the running jail's binds, the operator's `count` rule at 64999 and
  pipe 19996. Not run: a stack's `network_policy` with a throttled
  jail, two throttles changed at the same moment (the lock), a layout
  moved with `CRATE_IPFW_RULE_BASE_OUT`.

## [1.1.161] — 2026-12-25

**A jail's throttle goes with the jail, and `crate clean` takes the
dummynet pipes of jails that are gone (TODO §7 LOW).**

- **The limits of `crate throttle` outlived the jail.** Its two bind
  rules and two pipes stayed after `crate stop`, until a `crate clean`.
  The rules match by the name of the host half of the jail's epair
  (`out xmit epair0a`), and the next jail gets that name: it ran at the
  limit of a jail that was gone. They are deleted where the jail is
  removed now (`Throttle::forgetJail`): by `crate run`'s teardown and
  `crate stop` when crate removes the jail itself, and by crated after a
  `destroy_jail` — for root's jails as for a user's.
- **`crate clean` deleted such rules and never the pipes** (10000 to
  19999). It deletes both now. A pipe of that range that a rule of the
  operator's hands packets to stays, and is named. `crate doctor` counts
  the pipes with the rules.
- A bind is told by what it does: the rule numbered for the jail whose
  action is `pipe <number - 10000>` (`ThrottlePure::leftoversOfJail`,
  `leftoversBut`, `hasBind`). `crate throttle` deleted the number
  whatever was there — the IN rule of firewall slot 1000 and up has the
  same numbers — and `crate clean` any `pipe` rule at it.
  `AutoFwPure::pickOrphanIpfwThrottleRulesByJid` is replaced by these.
- `crate clean` leaves the ipfw rules alone when the jails cannot be
  listed: every rule looked like one of a jail that is gone.
- Smoke: `pipesleft` (root's NAT-mode jail throttled and stopped; pipes
  and a bind of a jid that does not run, and a pipe in use by another
  rule, before `crate clean -n` and `crate clean`).
- Verified in CI on FreeBSD 14.4. Before the fix (4e13abf): after `crate
  stop` of jid 50 both rules and both pipes were there, the next jail
  (jid 51) was on epair0a, which the rules of jid 50 matched, and `crate
  clean` deleted bind 29998 and left pipes 19998 and 19999. With it
  (bfa6984): no rule and no pipe after `crate stop`; `crate clean -n`
  names the bind and both pipes and deletes nothing; `crate clean`
  deletes them and leaves pipe 19996, which rule 64000 uses. That run
  goes through crated (`destroy_jail`). Not run on FreeBSD: the same on
  a host without crated (crate's own teardown and stop), which a Linux
  harness ran against a stand-in for ipfw(8), and a user's jail.

## [1.1.160] — 2026-12-25

**`crate throttle` checks all it was given before it changes anything,
`--clear` goes with `--show` and with rates, and ipfw(8) and rctl(8) get
the numbers crate was given (TODO §7 LOW).**

- **`crate throttle --clear --show` cleared the limits and then failed**
  with "at least one of --ingress, --egress, --clear, or --show is
  required". `--clear --ingress R` cleared and set nothing, with exit 0.
  A value crate refuses (`--clear --ingress 10Xbit/s`) was refused after
  the clear. Now the request is checked as a whole first
  (`ThrottlePure::planFor`), then: clear, set, show. `--clear --ingress R`
  leaves that one limit.
- **A value ipfw(8) refused left the jail with no limit.** The rule and
  the pipe were deleted before the new pipe was configured. The pipe is
  now configured where it is, and the rule replaced after that.
- **ipfw(8) read the values otherwise than crate.** It takes a number up
  to the first character it does not know, so `--ingress 1.5Mbit/s` set
  1 bit/s; a bare number is bit/s to it and bytes/s in crate's usage
  text; `--ingress-burst 1.5MB` was "burst: invalid argument"; `--queue
  1MB` made a queue of one slot (its sizes are K and bytes). crate hands
  it whole numbers now: 1500000bit/s, `12000B/s` for a bare 12000, a
  burst in bytes, a queue as `1048576B`. A fraction that is no whole
  number of bit/s or bytes is refused.
- **dummynet is loaded by `crate throttle`** when it is not there: ipfw(8)
  does not do it ("setsockopt(IP_DUMMYNET3): Protocol not available").
  Not on a host without ipfw — dummynet.ko pulls ipfw in, whose default
  rule is deny-all; there the command says what to load.
- `--clear` on a jail past jid 4999 is refused like a rate was: it
  deleted the rules numbered 20000+2*jid, which are not the throttle's
  there. `--show` of a jail with no limits says "(no pipe configured)"
  for each direction, and ipfw's "rule N not found" of the first use is
  not printed any more. The usage text named `--burst`, which is no
  option.
- **An rctl amount with a fraction reaches rctl(8) in bytes.** `limits:
  {memoryuse: 1.5G}` passed `crate validate`, and rctl(8) refused it when
  the container started ("invalid numeric value"); so did `crate retune
  --rctl memoryuse=1.5G`, the control socket's PATCH and crated's
  per-user limits. `RetunePure::rctlRule` gives such an amount in digits
  (`rctlValue`). An amount past what the kernel's int64 holds
  (`99999999999T`) is refused by `crate validate` and the others, not by
  rctl(8) at start.
- `RetunePure::parseHumanSize`, unused and overflowing, is gone. The
  TODO item also named `crate retune --clear KEY` alone being refused and
  `cpuset` among the rctl resources: both were fixed in 1.1.102.
- Smoke: `throttle` (root's NAT-mode jail: every case above, against the
  host's `ipfw pipe show`) and `retunedec` (what rctl(8) is handed for
  `memoryuse=1.5G`).
- Verified in CI on FreeBSD 14.4. Before the fix (f58d46b) the two
  checks saw: `--clear --show` exit 1 with both limits gone, `--clear
  --ingress 1Mbit/s` leaving none, `--ingress 1.5Mbit/s` shown by ipfw as
  "1.000 bit/s", a burst of 1.5MB leaving no ingress limit, the first
  throttle failing for want of dummynet, and rctl(8) answering "invalid
  numeric value '1.5G'". With it (81135a3): `--clear --show` exit 0,
  `--clear --ingress 1Mbit/s` leaving 1.000 Mbit/s and no egress pipe,
  1.5Mbit/s as "1.500 Mbit/s", a bare 125000 as "1.000 Mbit/s", bursts of
  1572864 and 1048576, queues of 100 sl., 100 KB, 1024 KB and 512 KB, a
  queue of 500 slots refused by ipfw(8) with the 5 Mbit/s limit still
  there, and `rctl -a jail:<name>:memoryuse:deny=1610612736`. Not run on
  FreeBSD: a host without ipfw, a jail past jid 4999, and a limit taking
  effect on traffic (the checks read `ipfw pipe show`; racct is off in
  the CI VM, so rctl(8) itself set nothing there).

## [1.1.159] — 2026-12-25

**`crate stop` ends a container with a `restart:` policy, and crated's
`POST /containers/:name/stop` stops one that has no `/bin/kill` (TODO §7
MED, found by 1.1.158).**

- **`crate stop` did not always stop a container with `restart: always`,
  `unless-stopped` or `on-failure`.** It signals the jail's processes, and
  `crate run` knew a stop only by the exit status 130 or 143. A command
  that handled SIGTERM and exited with something else, or had to be
  killed, was started again. A run with a policy now keeps a file beside
  its jail directory, `jail-<name>-<hex>.restart`, which `crate stop`
  removes first of all; without it the run starts nothing more.
- Between two starts there was no jail, and `crate stop` answered "not
  found". Now it ends the run, by the container's name and for its own
  user. So it does while the next jail is still being made.
- **`POST /api/v1/containers/:name/stop` answered `"stopped":true` and
  stopped nothing** unless the jail had a `/bin/kill`, which a crate
  seldom has. It now stops a container as `crate stop` does, and answers
  500 when the container is still there. `forced` is gone from the answer.
  `crate migrate` stops the old container this way.
- `crate restart` exits with the status of the container it starts, and
  keeps its restart policy. It exited with 0 and started it only once,
  while the old `crate run` could start the container a second time.
- A command that exits with 130 or 143 by itself is no longer taken for
  stopped. A `crate run` that got SIGHUP is, as with SIGINT and SIGTERM.
- A signal between two starts ends `crate run` with 128+N; it was killed
  by it.
- `crate clean` removes the file a killed run left.
- Checked on FreeBSD 14.4 in CI (the smoke check `stopagain`), first on
  1.1.158, where each of these was seen: a command that exits with 7 on
  SIGTERM, one that has to be killed, a stop between two starts, as root
  and as a user; a command's own 143 and `crate restart` as root; the API
  for a user's container. On Linux with the real restart code and a stand-in
  for the run: signals between two starts, a stop while the jail is being
  made, the file of a killed run. Not run on FreeBSD: those three, `crate
  clean` of such a file, and the policy of a `crate restart`ed container.

## [1.1.158] — 2026-12-24

**A command that exits with 126 in the jail runs once, and `crate run`
exits with 128+N after signal N (TODO §7 LOW, bug hunt 1.1.70).**

- **As root, crate ran a command that exited with 126 a second time.** The
  child that enters the jail used 126 for "could not enter", and crate
  then ran the command through jexec(8). A shell gives 126 for a file that
  is not executable, and any script can: whatever it did was done twice,
  the second time past the console log. This was so for the container's
  command, hooks, `crate stack exec` and all else root runs in a jail. The
  child now reports over a pipe, closed before anything in the jail runs.
  Runs through crated were not affected.
- `crate run` exits with 128+N when signal N killed the command (137 for
  SIGKILL, an out-of-memory kill among them), as a shell and timeout(1)
  give it. It was 1.
- A command killed by SIGTERM or SIGINT therefore counts as stopped for
  the restart policy, and is not restarted. Its exit code was 1, so
  `restart: always` started a container again after `crate stop`. For a
  command that handles SIGTERM and exits with 0 that is still so (TODO).
- A command that ends with 124 by itself under `run/timeout` is no longer
  "timed out": the time it ran decides.
- A command that could not be started as its user in the jail exits with
  126; it was 124, the code for "timed out".
- The smoke check `exitcodes` covers this, as root and as a user through
  crated. Verified in CI (FreeBSD 14.4): on 1.1.157 root's `exit 126` ran
  twice, SIGKILL and SIGTERM gave 1 and an own 124 read as timed out; with
  the fix it runs once and gives 137, 143 and "exited with code 124". Not
  run there: a failed switch to the jail user, the jexec(8) fallback and
  the restart policy.

## [1.1.157] — 2026-12-24

**`crate replicate` survives a connection that drops after the remote
received the stream (TODO §7 LOW, bug hunt 1.1.70).**

- After any failure `replicate` destroyed the snapshot it had taken, also
  when the remote had received it. The remote then had a snapshot that was
  no longer here, and refused every later increment. Now it asks the
  remote:
  - the remote holds the snapshot: the stream arrived whole. A warning
    says so, and the exit status is 0. The same goes for a `zfs recv` that
    received the stream and then failed to mount;
  - it does not: the local snapshot is destroyed, as before;
  - no answer, or the connection was lost: the local snapshot stays, and
    a warning says so. It does no harm: `--auto-incremental` takes only a
    base that both sides have.
- **A host that does not answer is an error at once**, before a snapshot
  is taken. With `--auto-incremental` it read as "no snapshot is present
  on both sides", and a full stream was tried.
- **A stream the remote would refuse is not started**, and the message
  says what to do: a full stream into a dataset that exists there, or an
  increment while the remote has a newer `repl-*` or `backup-*` snapshot.
  A pair broken by an older version is the second case: the message gives
  the `zfs rollback` to run on the remote.
- `replicate` therefore makes one more ssh connection without
  `--auto-incremental` too, for `zfs list` on the remote. An account that
  may only run `zfs recv` there still works without `--auto-incremental`.
- The smoke check `replicate` covers this over sshd(8) in inetd mode on
  one host. Verified in CI (FreeBSD 14.4): on 1.1.156 the snapshot the
  remote had received was destroyed here and the next increment was
  refused; with the fix both sides keep it and the next one goes. The
  other failures above ran on Linux with a real ssh and a stand-in for
  zfs(8), not against a second host.

## [1.1.156] — 2026-12-23

**`crate backup-prune` fails when a file stays, and `crate snapshot list`
shows only the dataset's own snapshots (TODO §7 LOW, bug hunt 1.1.71).**

- `crate backup-prune` exits with 1 when it could not delete a file, so
  cron or a script sees it. It printed the error and exited with 0. The
  other files are still deleted.
- **It leaves a backup under `chflags schg` alone.** It took the flag off
  and deleted the file. Such a file is now one that could not be deleted:
  while the retention rule wants it gone, each prune exits with 1.
- `crate snapshot list DATASET` showed the snapshots of every dataset
  below it as well. The same went for `GET
  /api/v1/containers/:name/snapshots`.
- For a dataset that does not exist, or when zfs(8) fails, `snapshot list`
  said "No snapshots found" and exited with 0; it fails now, and the API
  answers 500.
- The third part of that TODO item, a jail left when its run fails right
  after creating it, was fixed by 1.1.124.
- The smoke checks `prune` and `snaplist` cover this; the second makes a
  ZFS pool in a file. Verified in CI (FreeBSD 14.4): on 1.1.155 the exit
  status was 0 with a file left in a read-only directory, the immutable
  file went, and `a@one` came with `a/b@two`; with the fix none of it. Not
  run there: the API's list.

## [1.1.155] — 2026-12-23

**The `crate-hub` dashboard no longer goes empty because of one node or
one name (TODO §8 LOW, bug hunt 1.1.71).** The page needs four answers
from the hub, and one that is not valid JSON left it empty.

- **A node's answer is checked before the hub passes it on.** Only its
  brackets were counted, so `[{"jid":1]}` or `[foo]` from one node broke
  `/api/v1/containers` for all of them. Such an answer is a failed poll
  now: the node keeps its last list, marked stale, and shows the error. A
  `null` in a valid list stopped the page too.
- **A datacenter name is any text.** With a quote in it
  `/api/v1/datacenters` broke. A crafted name in the hub's config could
  also run a script in the dashboard; its numbers are escaped as well now.
- `port:` applies to a node whose `host:` is an IPv6 address; it was
  ignored, and the node was polled on 9800.
- The hub warns when any user can read its config, which holds the nodes'
  tokens.
- `POST /api/v1/admin/prune` refuses a request with a header that a
  browser or a reverse proxy adds: such requests come from loopback too.
  A proxy that adds none cannot be told apart, so do not let it pass
  `/api/v1/admin/` on. A request body is limited to 64 KB.
- crate-hub.8: `schedule` moves the jail with `crate migrate` unless
  `--dry-run` is given (it was said to print a recommendation), and `-b`
  is in the synopsis.

Checked with the hub built on Linux and the dashboard in Chromium, old
code against new: a quoted and a crafted name, three broken answers, the
prune headers, a large body, the config warning. The IPv6 port is covered
by unit tests only. The hub was not run on FreeBSD; CI compiles it there.

## [1.1.154] — 2026-12-23

**The jail of root's `crate run` is named after its container,
`<name>_pid<N>`, as a user's is (TODO §7 LOW, found by 1.1.80).** It was created without a name, and the kernel then names a
jail by its jid: `crate list` showed "16", `crate stop` said "Container
16 stopped".

- `crate stop`, `info`, `logs` and the rest take the container name, the
  jail's name or the jid, as before. A jail that an older crate started
  and that still runs keeps its number and is found the same ways.
- When another jail already has the name, the run says so and goes on,
  and its jail is named by the jid.
- **A control socket with `pools` now sees these jails.** A pool is read
  from the jail's name, and a number has none. A container that a pool's
  user started through such a socket was therefore missing from its list
  and refused by it. This goes for every jail root runs under a name in
  that pool (`dev-web` in `dev`), whoever started it: check the names of
  root's containers if you give out such sockets.
- A container name with a `.` (`--warm-base … --name my.app`) gives a jail
  `my_app_pid<N>`: in a jail's name a dot means a jail inside another, so
  through crated such a run failed. The container is still `my.app`.
- `crate doctor` finds the jail's pf anchor. It looked for a name no
  anchor has and always reported the outbound rules as missing.
- `crate inter-dns` enters such a jail under its container's name; it had
  been entered under its jid.
- The smoke check `rootname` covers the name in `jls`, `crate list` and
  `crate stop`, and a run whose name is taken. Verified in CI (FreeBSD
  14.4): on 1.1.153 root's jail 1 was named "1"; with the fix it is
  `smoke_pid1815` in all three, and with the name taken the run starts and
  its jail has its jid. Not run on FreeBSD: a name with a `.` (it needs
  ZFS), a socket with `pools`, the `crate doctor` and `inter-dns` changes,
  and FreeBSD 15, where the jail is made with a descriptor.

## [1.1.153] — 2026-12-23

**`crate clean` takes the socket directories a killed `crate run` made,
wherever they are (TODO §7 LOW, left open by 1.1.151).** For a socket in
`socket_proxy/share` a run makes a directory `.crate-sock-*` beside it.
Killed with -9 it left that directory, and `crate clean` looked only in
`XDG_RUNTIME_DIR`, `/tmp/.X11-unix` and `/var/run`.

- What the run left mounted says where its socket directories are.
  `crate clean` reads that as it unmounts, and then takes them. The ones
  for Wayland and sound go this way too, so it no longer has to be run
  with the `XDG_RUNTIME_DIR` of the killed run.
- **Root takes one only when it belongs to the user whose jail it was**,
  and only on a path with no symlink in it: a user chooses what a mount
  of theirs shows. The other conditions of 1.1.151 hold: not locked, not
  mounted, nothing but sockets in it. The shared socket itself stays.
- When the mounts are gone as well, as after a crash of the host, only
  the three directories above are looked through (TODO §7).
- The smoke check `leftjail` covers it. Verified in CI (FreeBSD 14.4): on
  1.1.152 the directories beside root's and the user's shared socket
  stayed, and root's for Wayland and sound with another
  `XDG_RUNTIME_DIR`; with the fix they go, the user's with the user's own
  `crate clean` too. A live run's, one of another owner and the shared
  sockets stay. Not run there: `-n` for such a directory, and a path with
  a symlink in it.

## [1.1.152] — 2026-12-23

**`crate clean` unmounts what a killed `crate run` left mounted (TODO §7
LOW, left open by 1.1.151).** A run killed with -9 left its jail's `/dev`,
shares, tmpfs and socket directories mounted. They held the jail
directory and the socket directories until root unmounted each by hand,
and a user's counted toward `rootless.quotas`.

- **Unmounted, in a jail directory with no jail, that no run or create
  holds:** devfs, nullfs and tmpfs, and the overlay of a unionfs `cow`.
  One `crate clean` by root now takes the empty jail, its mounts, its
  directory and its socket directories.
- **Never by force.** A mount in use stays with a warning, and so does
  one crate does not make there (a dataset, an nfs, …); the directory
  then stays too. What a share shows on the host is not touched.
- Root unmounts by file system id, not by path: a user who puts a symlink
  in the place of their jail directory does not lead it to another
  jail's mounts. A user's own are unmounted by crated.
- **A user's `crate clean` now reaches the user's own directory**
  `/var/run/crate/<uid>`. It looked for it in a listing of
  `/var/run/crate`, which a user cannot read. Files a jail's root left
  there may still need root's `crate clean`.
- `-n` prints what it would unmount and what that frees.
- The smoke check `leftjail` covers it. Verified in CI (FreeBSD 14.4): on
  1.1.151 root's five mounts and the user's stayed; with the fix one
  `crate clean` takes them, the user's from the user's own too. A live
  run's mounts, a busy one and an fdescfs stay, and the host's side of a
  share is intact. Not run there: a unionfs `cow`, what a killed `crate
  create` left, a user's shares, `-n` with such mounts, and a jail
  directory replaced by a symlink.

## [1.1.151] — 2026-12-22

**`crate clean` takes the jail and the socket directories of a killed
`crate run` (TODO §7 LOW, left open by 1.1.80).** A run killed with -9
leaves its jail, and for `gui: auto` / `wayland` the directories it made
in `XDG_RUNTIME_DIR` for the Wayland and sound sockets. `crate clean`
removed neither, and did not say that the jail was there.

- **A jail with nothing in it is removed**: no process, no jail of its
  own, and its run is gone. By root only, since a user may not see every
  process of the jail.
- **A jail that still works is left alone and named.** A killed run does
  not stop its command: `crate clean` prints the jail and the
  `crate stop` that ends it. It does not end a service whose supervisor
  the kernel killed for memory.
- A run is gone when nobody holds its lock on the jail directory, and no
  process has the pid in the jail's name.
- **Socket directories** (`crate-wl-*`, `crate-wlraw-*`, `crate-au-*` in
  `XDG_RUNTIME_DIR`, `.crate-*` in `/tmp/.X11-unix`, `.crate-sock-*` in
  `/var/run`): a run now locks the ones it makes until it ends. `crate
  clean` removes one that nobody has locked, that no mount shows and that
  holds only sockets, 10 seconds after it was made or later. The host's
  own sockets stay.
- `-n` prints both. What the killed run mounted is still root's to
  unmount: until then its jail directory and socket directories stay.
- The smoke check is `leftjail`. Verified in CI (FreeBSD 14.4): on 1.1.150
  `crate clean` left root's and the user's jail and the socket
  directories; with the fix they go. While the run lives everything
  stays, and a jail with a process in it stays. Not run there: the
  directories in `/tmp/.X11-unix` and `/var/run`, `crate-wl-*`, a jail
  with a jail in it, and a run with `cow`.

## [1.1.150] — 2026-12-22

**The epair pair of a killed `crate run` goes (TODO §1 LOW, left open by
1.1.124).** A run destroys its pair when it ends. Killed with -9 it did
not: once its jail was stopped, both halves were back on the host for
good. A user's pair went on counting toward `rootless.quotas.epairs`
until the user could start nothing more, and `crate clean` removed
neither root's pairs nor a user's.

- **A pair says whose it is.** The half that stays on the host carries
  the run's pid and uid in its interface description
  (`crate-run-<pid>-u<uid>`, `ifconfig epair<N>a`). A pair is free when
  that process is gone and both halves are on the host. While a jail has
  the other half, the pair stays, whatever became of the run.
- **crated frees a user's pairs** when it starts, and before a
  `create_epair` counts what the user holds; each is logged.
- **`crate clean` frees the rest**: as root every pair a run left, as a
  user the user's own through crated. `-n` lists them. A bridge crate
  made goes with its last member.
- A pair without the mark is never touched: an operator's, one of a
  client that sends no `run_pid` with `create_epair`, and one made by an
  earlier crate, which `ifconfig epair<N>a destroy` removes.
- The smoke check `killedrun` kills a run as a user and one as root.
  Verified in CI (FreeBSD 14.4): on 1.1.149 the user's pair took a place
  in a quota of 3 and `crate clean` left the user's and root's pairs;
  with the fix three more `create_epair` pass and both go. A pair whose
  jail still runs, an operator's and an unmarked one stay. Not run there:
  the pairs crated frees at startup, and one on a bridge.

## [1.1.149] — 2026-12-22

**`outbound:` is the list of what a NAT-mode jail reaches (TODO §3 MED,
found writing 1.1.121).** crate.5 calls it the list of allowed targets,
but every list that allowed anything ended in a NAT rule to anywhere:
`outbound: dns`, as in the shipped `nginx` and `postgres` profiles, or
`host` reached the whole WAN. `outbound: none` with a forwarded port had
no rule at all, and the jail reached the host and could send to the LAN
and beyond, without NAT.

- **What the list does not name is refused**, through the interface of
  the host's default route and to the host, over IPv4 and IPv6. `lan`
  gets NAT to the LAN only.
- **What the jail answers is not outbound** (TODO §3 LOW): a forwarded
  port did not answer a client on the host's LAN unless the list had
  `lan`, and the host could not connect to the jail's address unless it
  had `host`. Both work with any list now. From a forwarded TCP port the
  jail can answer, not open connections of its own past the list.
- `dns` includes TCP port 53 of the resolver. On a resolver in the LAN it
  was refused without `lan`.
- With `ipv6: true` and no `host` in the list the jail did not answer the
  host's neighbour solicitations to its address; it does.
- **Before upgrading**: a crate that relied on the old behaviour has to
  list `wan`, for example one that fetches something at start with
  `outbound: dns`.
- privops: `set_jail_fw` takes `no_wan`. Between a crate and a crated of
  different versions the jail gets the old rules, as before.
- Unit test `outbound_is_the_list`. Smoke check `outbound`.
- **Verified in CI (FreeBSD 14.4 VM)**, a crate run as root and through
  crated on an uplink of its own with a LAN, a WAN and a resolver behind
  it. 1.1.148: `dns`, `host` and `lan` reached the WAN, `none` reached
  the WAN, the LAN, the host and the resolver, and the forwarded port was
  silent to the LAN with `dns`, `host` and `wan dns`. With the fix every
  list reaches what it names over IPv4 and IPv6 and nothing else, and the
  forwarded port answers the LAN and the WAN.

## [1.1.148] — 2026-12-22

**A stack's `network_policy` and crated's isolation keep their own ipfw
rules (TODO §4 MED, found by 1.1.147).** `crate stack up` numbered the
rules of a policy from 30000, and since 1.1.128 crated numbers there the
rules that isolate the epairs of per-user callers, and deletes them by
number. On a host with both, the policy of a running stack lost a rule,
a `deny` as well as an `allow`, with the first epair crated isolated
under its number, and nearly all of them when crated started again.
Nothing said so. And a policy rule at 30000 passed for crated's own rule
on the bridges of per-user callers, which then stayed open to the host's
IP stack.

- **A range of its own**: a policy takes a free block in 40000..49999. A
  policy of more than 100 rules takes a block that holds it; it ran into
  the next one.
- **crated goes by what a rule says, not by its number**: it deletes and
  counts as there only the rules it made (`IpfwJailPure::ruleLines`).
  What else has the number is put back. `crate stack down` does the same.
- `crate clean` and `crate doctor` look in 40000..49999 for what crate
  0.8.2 to 1.1.82 left behind: only `nat` rules to one of its instances
  now, not any rule there. `crate doctor` uses the test `crate clean`
  does; it had looked for the numbers of the layout before 1.1.38.
- **After the upgrade**: the rules a stack has lost do not come back by
  themselves. Run `crate stack down` and `up` for a stack with a
  `network_policy` on a host whose crated has `rootless.per_user`.
- Unit test `whose_rule`. Smoke check `stackrules`.
- **Verified in CI (FreeBSD 14.4 VM).** 1.1.147: of the 12 rules of a
  stack of four networks 11 were left with an epair isolated and one
  after a restart of crated, and a caller's bridge went without its rule.
  With the fix all 12 stay, the bridge has its rule, a policy rule put at
  the number of the epair's own outlives it, and `crate stack down`
  leaves none.

## [1.1.147] — 2026-12-21

**No way from one tenant's jail to another's through the host (TODO §1
LOW, left open by 1.1.125).** The jails of per-user callers are private
members of the `network_pool` bridge, so nothing passes between them at
layer 2, and a routed epair (a NAT-mode jail) did not reach another
epair. But the host forwards: what a jail on the pool sent to its
gateway went back out the bridge, to another tenant's jail there, and
packets passed between a NAT-mode jail and the pool bridge, both ways.

- **Pool to pool**: before a per-user caller's epair joins the
  `network_pool` bridge, crated has the host drop what came in through
  that bridge and would go out through it to an address of the pool
  (`network_pool`, `network_pool6`). ipfw rule 39999, and pf anchor
  `crate/-iso-<bridge>`; whichever firewall is loaded
  (`IpfwJailPure::poolIsolation`, `AutoFwPure::composePoolIsolation`).
  When crated starts and the bridge is there, it does the same.
- **NAT to pool and back**: the rules crated puts on every routed epair
  of such a caller (1.1.128) also drop what passes between it and the
  pool bridge. Not when the host's own default route leaves through that
  bridge: everything the jail sends goes that way. A NAT-mode jail
  started before the upgrade gets these with its next `crate run`.
- **Where nothing is dropped**: a pool jail still starts on a host with
  neither ipfw nor pf, and on one with pf alone whose main ruleset has no
  `anchor "crate/*"` or that has `net.link.bridge.pfil_bridge` on (the
  default up to FreeBSD 13: pf cannot tell there what the host forwards
  from what the bridge carries). crated's log says so once.
- A tenant's own two jails on the pool do not reach each other this way
  either; at layer 2 they have not since 1.1.125.
- Unit tests `pool_isolation`, `pool_isolation_anchors`. Smoke check
  `dataplane` (ipfw).
- **Verified in CI (FreeBSD 14.4 smoke, ipfw).**
  - On the code of 1.1.146, with `tests/smoke/repro` naming `dataplane`,
    the run was green and reproduced it: a datagram from one jail reached
    another pool to pool, NAT to pool and pool to NAT.
  - On the fix none of the three arrived, while the host's own datagram
    reached each of the jails.
  - Not run: the pf rules.

## [1.1.146] — 2026-12-21

**A tenant's epair is that epair, not any of its name (TODO §1 LOW, left
open by 1.1.143).** crated's interface owner registry went by the name
and took an entry for live while the host had an interface of that name.
When root destroyed a tenant's epair with `ifconfig` and an epair was
made again under that number, with no request in between, the new one was
the tenant's: to configure, and to destroy with `teardown_iface`.

- **An entry keeps a stamp of its pair** (`IfaceOwnerRegistryPure::
  Entry`, `IfconfigOps::attachStamp`): the kernel's boot id and the
  uptime at which it attached the pair's host half. A name whose
  interface has another stamp has no owner, and a per-user caller gets
  403 on it. The interface index would not do; the kernel gives a freed
  one out again. The uptime is in whole seconds, so a pair destroyed and
  made again within the second it was first made in is not told apart.
- **What goes by the registry follows**: the epair quota, and
  `destroy_jail`, which removes the pairs that went into the jail while
  they are the caller's.
- `iface_owners.tsv` has the stamp as a third column. Entries from
  before 1.1.146 take the stamp of the interface found at crated's
  start. A `crated` older than 1.1.146 does not read a file with stamps
  and refuses to start; cut the third column (or remove the file, with
  no rootless jails running) before going back to one.
- Unit tests `stamp_tells_epairs_apart`, `registry_forgets_a_reused_name`.
  Smoke check `epairid`.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - On the code of 1.1.145, with `tests/smoke/repro` naming `epairid`,
    the run was green and reproduced it. A tenant made `epair0`, root
    destroyed it and made `epair0` again, and the tenant's
    `set_iface_up` and `teardown_iface` on root's pair both got 200.
  - On the fix, the tenant got 200 on its own pair and 403 on root's,
    for both verbs.

## [1.1.145] — 2026-12-21

**crated reads a privops request itself, not through libnv (TODO §1 LOW,
from the privops audit of 1.1.126).** The audit's item was libnv's
recursion on nvlists nested deep in a request. Looking at how the
request is read turned up two faults that do bite: a large request from
an ordinary client was never read, and a client could leave descriptors
open in crated until it had none left.

- **A flat parser in place of `nvlist_recv`**
  (`PrivOpsNvPure::parseNvlistRequest`). A request is strings, numbers,
  bools and up to three descriptors, each name once. Nested nvlists,
  arrays, binary and null are refused (400); libnv took them and crated
  ignored them. libnv still packs the replies.
- **A large request is read** (`readRequest` in
  daemon/privops_listener.cpp). Since 1.1.74 the listener waited until
  the whole request was queued on the socket. How much is queued is up
  to the sender's buffer (8 KiB by default on 14.x), so a request much
  above that, such as an `exec_in_jail` with long arguments, got 408
  after 30 s. crated now reads it as it comes, by the same 30 s
  deadline.
- **Descriptors do not stay behind.** Each descriptor a request
  announces must be one field's. One no field referred to stayed open in
  crated for good.
- **Descriptors are not closed twice.** libnv closed one two fields
  referred to twice, and so all of a request that failed to unpack; by
  the second time the number may be another connection's. Seen in
  libnv's source, not reproduced.
- **The recursion itself did not end crated**: 26000 nvlists in one
  another, about all that 1 MiB holds, were freed on FreeBSD
  14.4/amd64. That was by the size of the compiler's stack frames only;
  such a request is now refused at its first field.
- A header with a bad magic, version or flags is answered 400, not 413.
- With `HAVE_CAPSICUM` (off by default) the rights of a connection
  lacked `CAP_EVENT`, and `FIONREAD` needed one it never had; the
  privops listener could not wait for a request. It has `CAP_EVENT` now.
  Not run: CI has no such build.
- Unit tests `nvlist_request_parse`, `nvlist_request_rejects`. Smoke
  check `wire`, with `tests/smoke/privops-raw.c` for the requests
  `nvlist_send` does not make.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - On the code of 1.1.144, with `tests/smoke/repro` naming `wire`, the
    run was green and reproduced two faults. A tenant's 100 KiB request
    got no answer to its verb in 30 s, and ten requests with three stray
    descriptors each took crated's open descriptors from 14 to 44. The
    26000 nested nvlists were freed, and crated ran on.
  - On the fix, the 100 KiB request was answered at once (404, no such
    verb), crated's descriptors stayed at 14, and the nested request got
    400. `crate console` (descriptors over the same socket) still works.

## [1.1.144] — 2026-12-21

**A firewall lease is its jail's by name as well as by jid (TODO §1
LOW, from the privops audit of 1.1.126).** crated's live probe for a
lease asked only whether a jail ran at the lease's jid. The kernel gives
a jid out again — after a reboot, or to a jail made with `jid=N` — and
the next jail of that number took over a lease that had been another
jail's: its ipfw slot, the numbers of its rules, and its pf anchor,
which that jail's release or `set_jail_pf` then flushed.

- **A lease keeps the jail's name** (`FwLeasePure::Entry::jail`).
  `acquire_fw_lease` records the name of the jail at the jid, and
  `fw_leases.tsv` keeps it on a `jail\t<jid>\t<name>` line.
- **The live probe sees it** (`FwLeasePure::LiveProbe`, `sameJail`).
  crated's probe holds a lease live only while the jail at its jid has
  the name it recorded. A lease that recorded none (one written before
  1.1.144) is the jid's, as before; root's book (`ctx-forwarding`)
  records no names.
- **The reconcile runs before a jail uses a lease.** `set_jail_fw` and
  `set_jail_pf` reconcile first, as `acquire_fw_lease` has since
  1.1.87. A lease left by an earlier jail at that jid goes, with its
  rules and its anchor, and the call finds no lease of its own (409).
- A `crated` older than 1.1.144 does not read a `fw_leases.tsv` with
  `jail` lines and refuses to start; remove those lines (or the file,
  with no jails running) before going back to one.
- Unit test `lease_is_its_jails_by_name`. Smoke check `leasename`: a
  tenant's lease for a jail, the jail removed by root and a jail of
  another name made with the same jid, then another `acquire_fw_lease`
  must drop the old lease.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - On the code of 1.1.143, with `tests/smoke/repro` naming
    `leasename`, the run was green and reproduced it. The lease of the
    tenant's `smokeln1` at jid 5 (slot 750) stayed with root's
    `smokelnr` at that jid, and the tenant's next jail got slot 751.
  - On the fix, that acquire dropped jid 5's lease, and the next jail
    got slot 750 back.

## [1.1.143] — 2026-12-21

**The admin's HTTP privops does what the privops socket does around a
verb (TODO §1 LOW, from the privops audit of 1.1.126).**
`POST /api/v1/privops/<verb>` ran the verb's handler alone. The steps
the libnv transport takes before and after it were skipped there: the
devfs ruleset claim, the owner registries and the firewall lease.

- **One set of steps for both transports** (`AroundVerb` in
  daemon/privops_handlers.cpp: `readDevfsTarget`, `reserveUngated`,
  `destroyJidOf`, `afterVerb`).
  - Over HTTP, `apply_devfs_rules` now claims its ruleset as root's
    does on the socket, and a ruleset another uid's live jail runs with
    is refused (403). Before, the admin could delete and refill the
    ruleset of a tenant's running jail, and the set it filled was
    claimed by no one.
  - Over HTTP, `destroy_jail` gives back the jail's firewall lease (its
    slot and its ipfw rules) and drops the jail's owner entry. Before,
    the lease stayed until the next `acquire_fw_lease` found the jail
    dead.
  - `PrivOpsWirePure::fieldsAroundVerb` reads the fields those steps
    use (name, path, ifname, mount_path, ruleset) out of the JSON body
    in the libnv transport's form.
- **The owner registries forget a removed jail or epair whoever removed
  it.** Root's `destroy_jail` and `teardown_iface` (over HTTP, or as
  uid 0 on the socket) left the tenant's entry. The interface registry
  holds an entry live while an interface of that name exists, so an
  epair made again under that number, root's, was the tenant's to
  configure. Creating still records an owner only for a caller with a
  uid.
- **Smoke test: `admin`.** Through privops-req, the tenant makes an
  epair, a devfs mount with a ruleset of its own, and a jail with a
  firewall lease. Root, over HTTP on crated's unix socket (nc(1)),
  tears the epair down and makes one of that number, refills the
  ruleset, and removes the jail. The verdict logic ran locally under
  `dash` against stand-ins for the old and the new crated.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - On the code of 1.1.142, with `tests/smoke/repro` naming `admin`,
    the run was green and reproduced all four. After the admin's
    `teardown_iface epair0a`, the tenant's `set_iface_up` of root's new
    `epair0a` answered 200. The admin's `apply_devfs_rules 59321`
    answered 200 and refilled the ruleset of the tenant's live mount.
    jid 4's lease (slot 750) and the owner entry of `smokeadm` stayed.
  - On the fix, `set_iface_up` answered 403 ("an epair half created by
    a different operator"). The admin's `apply_devfs_rules` answered
    403, and the tenant's ruleset kept both its rules. The lease and
    the owner entry were gone. The other checks passed as before.
- TODO: a new LOW item. An epair destroyed outside crated keeps its
  owner entry until a lookup finds the name gone. An epair made again
  under that number before then is the old owner's.

## [1.1.142] — 2026-12-21

**Removing a jail reads no /etc/jail.conf, and an interface name may not
start with '-' (TODO §1 LOW, from the privops audit of 1.1.126).**
`destroy_jail` without force ran `jail -r NAME`, and jail(8) loads
/etc/jail.conf for `-r`. A running jail named like an entry there was
stopped as that entry, and a tenant names its jails.

- **`destroy_jail`, `crate stop` and the HTTP API's forced stop run
  `jail -f /dev/null -r`** (or `-R`), so jail(8) reads no config.
  - Before, jail(8) took the running jail for the entry of its name
    (usr.sbin/jail/state.c `start_state`, `find_jail`) and ran the
    entry's stop sequence. Its `exec.prestop` and `exec.poststop` ran
    on the host as root. Its mounts were unmounted, and its `ip4.addr`
    / `ip6.addr` were taken off the host's interfaces.
  - A tenant could so have the host run an operator's teardown at a
    time of its choosing. crate keeps nothing in jail.conf.
  - `RunPure::jailRemoveArgv` builds the argv for all three callers.
- **`validateIfaceName` refuses a name that starts with '-'.** The
  name is the first argument of ifconfig(8), which reads it as an
  option (`-a`, `-j`). A per-user caller could not get here already,
  since authz takes only epair names from it. For root and the admin
  token it is hygiene, as `validateJailName` has had since 1.1.72.
- **Smoke test: `jailconf`.** Root puts an entry `smokejc` with two
  marking hooks (`exec.prestop`, `exec.poststop`) in /etc/jail.conf,
  and puts the file back after the check. Through privops-req, in its
  tree, the tenant creates a jail `smokejc` and destroys it. The
  verdict logic ran locally under `dash` against stand-ins for the old
  and the new crated.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - On the code of 1.1.141, with `tests/smoke/repro` naming `jailconf`,
    the run was green and reproduced the bug. `destroy_jail smokejc`
    answered 200, and both hooks of the jail.conf entry ran on the host.
  - On this release `destroy_jail` answered 200, the jail was gone,
    and no hook ran. `crate stop` as root and as the tenant stopped
    their jails as before. Every other check passed.

## [1.1.141] — 2026-12-20

**crate(1) and crated read a jail's rctl rules and usage by the jail's
name (TODO §1 LOW, left open by 1.1.139).** The kernel keys a jail's
rules and usage on its name. A jail made through privops has one
(`<spec>_pid<N>`, or a tenant's own), and up to 1.1.140 several readers
asked rctl(8) for `jail:<jid>`. That reads a jail only when its name is
its jid, as crate(1)'s own jail_setv path leaves it, so for those jails
they read nothing.

- **Asking by the name now:**
  - `crate info` (root's direct read of the rules);
  - `crate stats` (usage and rules);
  - `crate retune` (its log lines, `--clear` and `--rctl` without
    crated, and `--show`);
  - `crate top` and `crate inspect` without crated;
  - crate run's own readings (applying limits without crated, the exit
    diagnosis, the usage percentage);
  - crated's control socket (`stats`) and its HTTP API
    (`/api/v1/containers/:name/stats` and its stream).

  The new pure helper `RetunePure::jailSubjectOf` gives `jail:<name>`,
  or `jail:<jid>` when the name cannot be put in a filter or is not
  known. `JailQuery::rctlSubjectOfJid` looks the name up by jid.
  `RetunePure::buildShowArgv` also takes a subject now, and its jid
  forms use `CRATE_PATH_RCTL`.
- **`crate retune --show` goes through crated** (`query_jail_rctl`)
  when the privops socket is there, as `crate inspect` and `crate top`
  do. `rctl -u` needs PRIV_RCTL_GET_RACCT, so as a non-root caller it
  read nothing.
- **Smoke test: `rctlname`.** racct is off in the CI VM, so rctl(8)
  reads nothing either way. A recorder stands in for `/usr/bin/rctl`
  while root's `crate info` and `crate stats` look at the tenant's
  running jail, and the check reads the subjects they asked for. The
  verdict logic ran locally under `dash` against stand-ins for the old
  and the new crate(1).
- **Verified in CI (FreeBSD 14.4 smoke).**
  - On the code of 1.1.140, with `tests/smoke/repro` naming `rctlname`,
    the run was green and reproduced the bug. For the tenant's jail
    `smoke_pid1954` (jid 2), `crate info` and `crate stats` asked for
    `rctl -h jail:2`, `rctl -u jail:2` and `rctl jail:2`.
  - On this release the same three asked for `jail:smoke_pid1942`, the
    jail's name. Every other check passed.

## [1.1.140] — 2026-12-20

**A tenant's jails can be held to a set of CPUs: crated.conf
`rootless.cpuset` (TODO §1 MED, from the privops audit of 1.1.126; the
last of its MED findings).** Up to 1.1.139 a per-user caller's jail ran
on every CPU of the host, and its `set_jail_cpuset` put the jail on any
of them. crated.conf had no CPU set to hold a tenant's jails to.

- **New crated.conf key `rootless.cpuset`**, a cpuset(1) list such as
  `2-7`. It is also read at the top level, like the other rootless
  keys, and checked at load. Unset, the default, changes nothing.
- **crated pins each new jail of a per-user caller to that set**
  before the caller owns it (the jid registry records the jail after
  that). It sets the jail's root set with `cpuset -l <list> -j <jid>`.
  - Every process that enters the jail is held to that set, and so is
    the root set of every child jail.
  - A jail's root cannot widen its own jail's root set: kern_cpuset.c
    `cpuset_modify` refuses a jailed process that set.
  - If the pin fails, the jail is removed and the caller gets 500
    `cpuset_failed`.
- **A per-user `set_jail_cpuset` with a CPU outside the set gets 403.**
  Within the set, crated reads the list itself and gives cpuset(1) the
  CPUs it read. cpuset(1) takes lists this check does not: to it an
  empty entry is nothing, and a range that runs down sets no CPU.
- **At startup crated warns if the list names a CPU the host's jails
  cannot take.** That is a CPU that is absent, or outside cpuset 1, the
  set a top-level jail's root set is made from. A per-user
  `create_jail` then fails until the list is changed.
- The pure part is in `PrivOpsPure`: `parseCpuList`, which is stricter
  than cpuset(1) (each entry is N or N-M with N <= M, every id below
  1024), `formatCpuList` and `cpusetRefusal`.
- **Smoke test: `cpus`.** The smoke test's crated.conf sets
  `rootless.cpuset` to `1-2`, out of the VM's three CPUs. Through
  privops-req, in its tree, the tenant:
  - creates a jail, and the check reads its root set with
    `cpuset -g -j`;
  - asks `set_jail_cpuset` for CPU 0, which must be refused;
  - asks it for CPU 2, which must be taken.

  The verdict logic ran locally under `dash` against stand-ins for the
  old and the new crated.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - On the code of 1.1.139, with `tests/smoke/repro` naming `cpus`, the
    run was green and reproduced the bug. The tenant's new jail ran on
    CPUs 0,1,2, and `set_jail_cpuset` onto CPU 0 answered 200.
  - On this release the jail ran on CPUs 1,2 as made. The request for
    CPU 0 got 403, and the request for CPU 2 was taken. Every other
    check passed, the user's `crate run` among them with its jail
    pinned.

## [1.1.139] — 2026-12-20

**A tenant's rctl limits hold: crated keys them on the jail's name, and
crated.conf `rctl_umbrella` caps each jail of a per-user caller (TODO §1
MED, from the privops audit of 1.1.126).** The kernel keys a jail's rules
and usage on its name. Up to 1.1.138 `set_rctl`, `clear_rctl` and
`query_jail_rctl` named a jail `jail:<jid>`, and the umbrella went to
loginclass `crate-<uid>`. Neither held a jail made through privops.

- **`set_rctl`, `clear_rctl` and `query_jail_rctl` name a jail by its
  name** (`jail:<name>`), for every caller. `jail:<jid>` is the jail's
  name only when crate(1)'s own jail_setv path left it named by its jid.
  A jail made through privops has a name (`<spec>_pid<N>`, or a
  tenant's own), so its spec `limits` and `crate retune` held nothing,
  and its usage read nothing. That includes root's own runs through
  privops.
- **`rctl_umbrella` is a cap on each jail of a per-user caller.** It
  was a rule on loginclass `crate-<uid>`, and no process of a tenant's
  was in that class: exec_in_jail's child keeps crated's, and a jail's
  root may setloginclass(2) out of any class.
  - crated puts the caps on a per-user caller's new jail before the
    caller owns it (the jid registry records the jail after that). Each
    is `jail:<name>:<key>:<action>=<amount>`, the amount in digits. If a
    cap does not go on, the jail is removed and the caller gets 500.
  - A per-user `set_rctl` above a cap gets 403. Within the cap the
    amount goes to rctl(8) in digits, as it was checked. The kernel
    replaces a deny rule of another amount, so a deny rule of the
    caller's replaces the cap; a throttle or sigkill rule stands beside
    it.
  - A per-user `clear_rctl` on a capped resource puts the cap back.
    The cap goes on first, then each other rule on that resource goes
    by its amount, so there is no moment without the cap.
  - While caps are set, a per-user `create_jail` with `children.max`
    above 0 gets 403. A process that enters a child jail is held by the
    child's rules only (kern_rctl.c `rctl_proc_ucred_changed`).
  - While caps are set and `kern.racct.enable` is 0, a per-user
    `create_jail` gets 409: no rule would hold. That is a boot-time
    tunable, 0 on a stock FreeBSD 14. crated says so in its log at
    startup.
  - The cap is per jail, so a tenant's total is `rootless.quotas.jails`
    times the cap. Loginclass rules an older crated left stay in the
    kernel; `rctl -r loginclass:crate-<uid>` removes them.
- **A per-user jail's name loses its old rules.** crated removes the
  rules on the name when such a jail is created and when it is
  destroyed. The kernel keeps a name's rules after its jail is gone and
  gives them to the next jail of that name, another tenant's among
  them.
- **crated.conf: each `rctl_umbrella` value must fit rctl(8)** (an
  int64, checked without wrap-around), and each key may appear once.
  The pure part is in `RetunePure`: `jailSubject`, `rctlAmount`
  (overflow-checked, where `parseHumanSize` wraps around),
  `composeCaps`, `capRefusal`, `capRule` and `rulesBesideCap`. It also
  includes `PrivOpsPure::childrenMaxOf`.
- **Smoke test: `caps`.** The last check of the user phase restarts
  crated with `rctl_umbrella` set to `maxproc: 64`. Through
  privops-req, in its tree, the tenant asks for a jail with
  `children.max=1` and for one without. The CI VM has racct off. With
  racct on, the check also looks for the cap's rule and tries a
  `set_rctl` above it. The verdict logic ran locally under `dash`
  against stand-ins for the old and the new crated, with racct on and
  off.
- **Verified in CI (FreeBSD 14.4 smoke).** On the code of 1.1.138,
  with `tests/smoke/repro` naming `caps`, the run was green and
  reproduced it. With `kern.racct.enable=0`, `create_jail` answered 200
  both with `children.max=1` and without, so the tenant's jail ran
  without its cap.

  With the fix, the normal run gave 403 for `children.max=1` (`a process
  in a child jail is held by none of its parent's rctl rules`) and 409
  for the jail without children (`kern.racct.enable is 0`). crated
  logged a warning about racct at startup. The tenant's own `crate run`
  ran as before, with no umbrella set.
- **What stays open.** In TODO §1:
  - MED: `set_jail_cpuset` pins a tenant's jail to any CPUs.
    crated.conf has no CPU set to hold tenants to.
  - LOW (new): `crate info`, `inspect`, `top` and `lifecycle`, and
    the usage of `crate run`, the control socket and the HTTP API, still
    ask for `jail:<jid>`.
  - LOW (new): the cap is per jail, not a tenant's total.
- **Docs.** crated.8, crate.5, crated.conf.sample, trust-model.md /
  .uk.md, rootless-migration.md, TODO.

## [1.1.138] — 2026-12-20

**A per-user caller's jails, nullfs mounts and devfs mounts hold a count
(TODO §1 MED, from the privops audit of 1.1.126).** Each is kernel
memory, and a vnet jail is a whole network stack. Up to 1.1.137 a tenant
had as many as it asked for.

- **`rootless.quotas` gains `jails` (64), `nullfs_mounts` (1024) and
  `devfs_mounts` (64).** 0 lifts a limit. One past a limit gets 429.
  - `jails` counts the caller's live jails by their path, in its view
    or its tree. Children of its jails count too. A dying jail does not.
  - `nullfs_mounts` counts the caller's nullfs mounts in its tree. A
    crate thin jail takes 13, and each share one. The view holds
    crated's mirror of each nullfs and tmpfs the caller mounts in the
    tree (1.1.129), so the view does not count for nullfs.
  - `devfs_mounts` counts the devfs mounts in its view and its tree:
    one for each jail's /dev.
  - The nosuid mounts crated keeps on the tree and on the view are
    crated's and do not count.
  - The count and the jail or mount happen under the quota lock of
    1.1.135, so requests side by side cannot pass a quota together.
  - The pure part is `RuntimePathsPure::perUserMountsHeld` and
    `perUserJailsHeld`. The tmpfs count of 1.1.136 goes through it too.
- **A per-user nullfs or devfs mount goes strictly under the caller's
  tree.** Otherwise it gets 403. On the tree itself a mount would sit on
  crated's nosuid mount there, where no one's mounts are counted.
- **Smoke test: `counts`.** The crated.conf of the smoke test sets
  `jails`, `nullfs_mounts` and `devfs_mounts` to 2. Once its `crate run`
  is gone, the tenant asks through privops-req, in its tree, for four of
  each at once. Two may pass. The verdict logic ran locally under `dash`
  against stand-ins for the old and the new crated.
- **Verified in CI (FreeBSD 14.4 smoke).** On the code of 1.1.137,
  with `tests/smoke/repro` naming `counts` (and the crated.conf without
  the new keys), the run was green and reproduced it: four of four
  `mount_nullfs`, four of four `mount_devfs` and four of four
  `create_jail` answered 200.

  With the fix, the normal run gave two 200s and two 429s for each
  (`uid 1001 holds 2 jails (crated.conf rootless.quotas.jails: 2)`),
  and the tenant's own `crate run` ran within the quotas of 2.
- **What stays open.** In TODO §1:
  - The loginclass umbrella caps none of a jail's processes. Nothing
    puts them in `crate-<uid>`, and a jail's root may setloginclass(2)
    out of any class.
  - `clear_rctl` and `set_jail_cpuset` lift a jail's limits.
  - A new LOW item: a dying jail no longer counts against `jails`, and
    its sockets can keep it for a minute or so.
- **Docs.** crated.8, crate.5, crated.conf.sample, trust-model.md /
  .uk.md, TODO.

## [1.1.137] — 2026-12-20

**A per-user caller's jail gives the host back nothing its root named
(TODO §1 MED, from the privops audit of 1.1.126).** In a vnet jail the
jail's root names the interfaces, and the kernel does not check a name
that comes back to the host against the host's (`if_vmove`).

- **`reclaim_iface_from_vnet` is refused to a per-user caller
  (`DenyVnetReclaim`, 403).**
  - It took the caller's own jail and the name of the caller's own
    epair half, and brought out whatever had that name in the jail.
  - The jail's root renamed its half and gave the name to a loopback, a
    gif or a bridge made in the jail. That came to the host, as many
    times as the jail liked.
  - crate(1) sends the verb for root's passthrough NICs only, so a
    tenant loses nothing by it.
- **`destroy_jail` from a per-user caller first destroys the epairs it
  moved into that jail.**
  - When a jail went, its vnet gave the epair half back to the host
    under the name its root gave it. crate(1) destroyed the pair only
    after that.
  - crated now remembers each pair a per-user caller moves into a jail
    with `configure_iface`, by the half left on the host. `destroy_jail`
    destroys those pairs before the jail goes: still that jail by its
    name, still the caller's pair, the half still on the host.
    Destroying that half takes the other with it, wherever it is and
    whatever it is named.
  - A bridge the caller made goes with it when the pair was its last
    member, as on `bridge_del_member`.
  - A numeric name in `destroy_jail` is read as the jid for this, as
    the gate reads it (1.1.72). crate(1)'s own teardown sends the jid,
    and a lookup by name found no jail by it.
  - The table is in memory. After a crated restart such a pair comes
    back as before (a new LOW item in TODO §1).
- **crate(1) skips an epair that is gone.** `teardownIface` and
  `destroyBridgeEpair` return when the host half is no longer there:
  crated destroyed it with the jail, or a jail's root destroyed its own
  half. Otherwise `teardown_iface` would answer 403 (no such pair of the
  caller's) on every rootless stop now. This also closes the LOW item of
  1.1.128: on a host with neither ipfw nor pf, `bridge_del_member`
  destroyed such a pair, and the stop warned.
- **Smoke test: `vnetback`.** As the tenant, through privops-req:
  - a bridge and an epair; the b half goes into its jail
    (`configure_iface`, with the bridge);
  - as the jail's root (`sudo -n ifconfig -j`), the half is renamed
    `smokeret0`, and a loopback made in the jail takes its old name;
  - `reclaim_iface_from_vnet` with that name and the jail's name;
  - `crate stop`, and what came back to the host.

  The verdict logic ran locally under `dash` against stand-ins for the
  old and the new crated.
- **Verified in CI (FreeBSD 14.4 smoke).** On the code of 1.1.136,
  with `tests/smoke/repro` naming `vnetback`, the run was green and
  reproduced both:
  - `reclaim_iface_from_vnet epair0b` from the tenant's jail
    `smoke_pid1938`: 200, and a loopback (`lo1`, named `epair0b`) was
    on the host;
  - after `crate stop`: `smokeret0` (the jail's half, as its root named
    it) and `epair0a` on the host.

  With the fix, the normal run gave:
  - `reclaim_iface_from_vnet`: 403 (`DenyVnetReclaim`);
  - after `crate stop`: none of `smokeret0`, `epair0a`, `epair0b` on the
    host, and `bridge78` went with its last member.
- **TODO.**
  - The `mount_nullfs` item moves from MED to LOW. A component swapped
    between the check and the mount mounts another directory in the
    tenant's tree on the host, nosuid, under that directory's own
    permissions. The jail runs from the view (1.1.129), which mirrors a
    mount only after the check, so the jail never sees it.
  - Left in the MED list: the limits that do not hold (the loginclass
    umbrella, `clear_rctl` / `set_jail_cpuset`, the count of nullfs and
    devfs mounts).
- **Docs.** crated.8, trust-model.md / .uk.md, TODO.

## [1.1.136] — 2026-12-20

**A per-user caller's tmpfs mounts hold a size and a count (TODO §1 MED,
from the privops audit of 1.1.126).** A tmpfs takes host memory and swap
as it fills. Up to 1.1.135 `mount_tmpfs` took from a tenant any number of
them, each of any size or of none.

- **`rootless.quotas` gains `tmpfs_mounts` (16) and `tmpfs_size` (1g).**
  - `tmpfs_size` is a size such as `1g` or `512m`, and 0 lifts it.
    A per-user `mount_tmpfs` asked for with no size gets this one
    (`MountsPure::perUserTmpfsSize`). A larger one gets 403
    `quota_exceeded`.
  - `tmpfs_mounts` counts the caller's live tmpfs mounts, in its tree
    and its view. One past it gets 429.
  - The count and the mount run under the quota lock of 1.1.135, so
    requests side by side cannot pass it together.
  - The most a tenant's tmpfs mounts can take is the two multiplied,
    16g by default.
- **A per-user tmpfs goes under the caller's own tree,
  `/var/run/crate/<uid>`, not on its root.** Otherwise the request gets
  403. That is where crate(1) puts them, and crated mirrors each into
  the view (1.1.129). Without a `path_master_prefix` a tmpfs could go
  anywhere, uncounted.
- **A tmpfs size may not start with 0, for any caller.**
  - The kernel reads the size with `strtoq(…, 0)` (`vfs_getopt_size`):
    `010m` is octal, 8m.
  - It cannot read `08m` at all. tmpfs then drops the size and mounts
    with no limit.
  - `validateTmpfsSize` used to take both. It now refuses them, and sizes
    over 4 EiB as well. The kernel would hold to no limit there either.
  - This covers a spec's `tmpfs:` and the privops verb.
- **crated: no `getmntinfo(3)` in `ensurePerUserRootNosuid`.** Its
  buffer is static, and the privops listener serves connections side by
  side. It now uses `getfsstat(2)` into a buffer of its own:
  `Util::Fs::mountsUnder`, which also takes a file system type now.
- **Smoke test: `tmpfs`.** The crated.conf of the smoke test sets
  `tmpfs_mounts: 2, tmpfs_size: 64m`. The tenant then asks, through
  privops-req, in its tree, for:
  - a tmpfs of `08m`;
  - a tmpfs of `128m`;
  - a tmpfs with no size;
  - four tmpfs of `1m` at once.

  The check reads each size with df(1). The verdict logic ran locally
  under `dash` against stand-ins for the old and the new crated.
- **Verified in CI (FreeBSD 14.4 smoke).** On the code of 1.1.135,
  with `tests/smoke/repro` naming `tmpfs`, the run was green and
  reproduced all four:
  - `08m`: 200, a tmpfs of 5784740 KiB (all of the VM's free memory:
    the kernel dropped the size);
  - `128m`: 200;
  - no size: 200, again 5784744 KiB;
  - four at once: 4 passed.

  With the fix, the normal run gave:
  - `08m`: 400;
  - `128m`: 403;
  - no size: 200, a tmpfs of 65536 KiB;
  - four at once: 2 passed, and 429 for the other two.
- **What stays open.** In TODO §1:
  - The loginclass umbrella caps none of a jail's processes. Nothing
    puts them in `crate-<uid>`, and a jail's root may setloginclass(2)
    out of any class.
  - `clear_rctl` and `set_jail_cpuset` lift a jail's limits.
  - `mount_nullfs` and `mount_devfs` have no count limit.
- **Docs.** crated.8, crate.5, crated.conf.sample, trust-model.md /
  .uk.md, TODO.

## [1.1.135] — 2026-12-19

**The epair and bridge quotas of a per-user caller hold (TODO §1 MED,
from the privops audit of 1.1.126).** Since 1.1.124 `rootless.quotas`
caps the live epair pairs and the bridges a tenant holds. Four ways
past them are closed:

- **An epair whose a half went into a jail stopped counting.** The
  owner registry counts a pair by its a half on the host. A tenant's
  `configure_iface` could move the a half into its jail. The pair then
  looked gone, and the tenant could make another.
  - Now a per-user caller moves only the b half of its epair
    (`validateConfigureIface(r, perUser)`, 400 otherwise). crate itself
    never moved an a half.
  - Root and the HTTP path are unchanged. A tenant can no longer put
    both halves of one pair into jails.
- **`create_bridge` on a name in use left a bridge behind.**
  `ifconfig bridge create name X` made `bridgeN`, then failed at the
  rename and exited before printing `bridgeN`. That unmarked bridge
  stayed on the host, outside the quota.
  - `create_bridge` now answers 409 `exists` for a name in use, for
    every caller.
  - `IfconfigOps::createNamedInterface` makes such a bridge in two
    steps. A failed rename destroys the new bridge.
- **A mark on any interface counted as a bridge.** The tenant's mark
  in an interface description (`crate-auto-bridge-u<uid>`) counted
  against its bridge quota, whatever the interface was. A jail's root
  can write one on an epair half that comes back to the host, so one
  tenant could use up another's quota.
  - Only the host's bridges count now:
    `BridgePure::bridgesMarkedFor(…, kernelBridges)`, one per
    interface block.
  - A bridge is known by the kernel's interface type: `ifi_type
    IFT_BRIDGE` from getifaddrs(3). The link address says `IFT_ETHER`.
- **Requests side by side passed a quota together.** Each counted the
  same holdings before any of them was recorded. The count and what it
  counts now run under one lock: for `create_epair` up to the pair's
  entry in the owner registry, and for `create_bridge` up to its mark.
- **What stays open.**
  - The resource limits stay a MED item in TODO §1: the loginclass
    umbrella for `exec_in_jail`'s children, `clear_rctl` /
    `set_jail_cpuset`, and `mount_tmpfs` sizes.
  - A bridge made in a jail's vnet comes back through
    `reclaim_iface_from_vnet` / `destroy_jail` with any mark its root
    wrote, and it is a real bridge. That is the reclaim item of the same
    list.
- **Smoke test: `quotas`.** The crated.conf of the smoke test sets
  `quotas: {epairs: 2, bridges: 1}`. The tenant then asks, through
  privops-req:
  - for a bridge under root's name in use (`crate77`);
  - for a bridge while `lo77` carries its mark;
  - to move its epair's a half into its jail, then for two more pairs;
  - for six pairs at once.
  The privops-req build moved into a shared `req` helper. The verdict
  logic ran locally under `dash` against stand-ins for the old and the
  new crated, as CLAUDE.md now asks.
- **Verified in CI (FreeBSD 14.4 smoke).** On the code of 1.1.134,
  with `tests/smoke/repro` naming `quotas`, the run was green and
  reproduced all five:
  - `crate77`: 500, and `bridge1` stayed on the host;
  - `lo77` with the mark: 429 at 0 bridges;
  - the a half: 409, after it had moved into the jail;
  - the third pair against a quota of 2: 200;
  - six at once: 3 passed.

  With the fix, the normal run gave:
  - 409 `exists`, and no bridge left behind;
  - 200 for `bridge77`;
  - 400 for the a half;
  - 429 for the third pair;
  - 2 of 6 at once.
- **Docs.** crated.8, trust-model.md / .uk.md; TODO (the quota half of
  the item is gone, the limits stay).

## [1.1.134] — 2026-12-18

**The FreeBSD smoke test reproduces a bug on the code before its fix with
a green run, not a red one.** Seven smoke runs failed in a week, and each
failed run mails the owner. None was on `main` or in a release: all came
from the work on 1.1.132 and 1.1.133, on their pull requests.
- Two were deliberate. A fix's new check ran first on the code before
  the fix, to show that it catches the bug, and so the run went red.
- Five were the 1.1.132 check being debugged in CI. There is no other
  FreeBSD to run it on:
  - `ps -J` did not filter by jail;
  - the FIFO did not hold the child, because libutil skips a
    `login.conf` that is not root's;
  - a temporary diagnostic's `timeout` exited 124.

What changes:
- **`tests/smoke/repro`.** A commit with this file runs the checks it
  names (`untraced`, `macs`) the other way round:
  - a check that sees the bug passes, with a "reproduced" notice;
  - a check that sees the fix fails, so the file cannot stay behind by
    mistake;
  - a check that cannot tell, because it broke, fails either way.

  Each check now tells these three outcomes apart. `untraced`: trace
  `disabled`, `enabled…`, or anything else. `macs`: a refusal answered
  with 200 is the bug; any other wrong answer is a broken check.
- **`release.yml`** refuses to release a tree that has
  `tests/smoke/repro`.
- **CLAUDE.md** says to reproduce this way, and to try a new check
  locally (its logic under `dash`) before CI.
- **Verified.**
  - Locally, the verdict logic ran under `dash` against canned answers:
    15 cases, on fixed and on old code, with and without the file, and
    with broken answers.
  - In CI (FreeBSD 14.4 smoke), one commit named both checks and turned
    both fixes off. The run was green with two notices:
    - `untraced`: "reproduced … (trace: enabled, no debugger)";
    - `macs`: "reproduced … set_iface_mac took … what it must refuse"
      (four MACs).

    The next commit took the file and the switches out.

## [1.1.133] — 2026-12-15

**`set_iface_mac` from a per-user caller takes only crate's static-mac
shape, only on the caller's epair host half, and never a MAC that
another interface of the host has or that a bridge has learned on
another port (TODO §1 MED, from the privops audit of 1.1.126).**
if_bridge delivers a frame addressed to any member's own MAC to that
member instead of forwarding it. It drops a frame sent from such a MAC
("we sent it"). Up to 1.1.132 a tenant could put any unicast MAC on its
host-side epair half. On a shared bridge, the router's MAC cut the
router off for every jail there, and another jail's MAC cut that jail
off.

- **Shape.** `validateSetIfaceMac(r, perUser)`: a per-user caller sets
  the MAC of `epair<N>a` only, and only a `58:9c:fc:xx:xx:xa` MAC. That
  is what `static-mac` gives the host half
  (`RunNet::generateStaticMac`), and the only MAC `crate run` ever asks
  for. Otherwise 400.
  - The jail-side half is not crated's to guard. A vnet jail's root
    may set its MAC (`PRIV_NET_SETLLADDR`).
- **No one else's MAC.** `handleSetIfaceMac` then refuses (409
  `mac_in_use`):
  - a MAC another interface of the host has (getifaddrs(3));
  - a station any bridge has learned on another member (`ifconfig -g
    bridge`, then `ifconfig <bridge> addr`).

  Its own current MAC and a station on its own port pass. Per-user
  changes are serialized, so two requests cannot both find the same MAC
  free.
- **Admin paths unchanged.** The HTTP `/api/v1/privops` path and root
  take any unicast MAC on any interface as before.
- **What stays open (TODO §1 LOW).**
  - The check sees the host at the time of the call. A station that
    has not sent anything yet, or whose bridge entry aged out, can
    still be claimed.
  - The static-mac shape is predictable. A tenant that takes another
    tenant's MAC first makes that `crate run` fail with 409.
- **Smoke test.** The tenant asks crated for each case through a small
  libnv client, `tests/smoke/privops-req.c`:
  - the uplink's MAC;
  - a MAC the bridge has learned on another port;
  - the b half;
  - another of its epairs' MAC.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - **On 1.1.132's code.** crated answered 200 to all four. `epair0a`
    took the uplink's MAC (`vtnet0`) and a MAC `bridge0` had learned on
    `epair2a`. `epair0b` took a MAC, and `epair1a` took `epair0a`'s.
  - **With the fix.** 400 for the uplink's MAC and for `epair0b`. 409
    for the learned MAC ("a station bridge0 has learned on epair2a") and
    for `epair0a`'s ("the MAC of epair0a on this host"). 200 for a free
    static-mac MAC, and again for `epair0a`'s own.
- **Docs.** crated.8, trust-model.md / .uk.md; TODO (the item is gone,
  the LOW one is new).

## [1.1.132] — 2026-12-12

**crated's `exec_in_jail` child can no longer be traced by the jail's
root before it runs the command (TODO §1 MED, from the privops audit of
1.1.126).** crated forks a child, which enters the tenant's jail with
`jail_attach(2)`, reads the jail's `/etc/login.conf` and then `execve`s
the command. Until the `execve` the child is a copy of crated: other
tenants' requests, the TLS key, the registries. `jail_attach` marks it
set-id-changed, and a jail's root holds `PRIV_DEBUG_SUGID`, so the
jail's root could `ptrace(2)` the child. With `/etc/login.conf` made
root's (`chown`) and a FIFO at `/etc/login.conf.db`, it held the child
there for as long as it liked, and `PT_IO` read crated's memory.
getcap(3) opens the `.db` before `login.conf` and does not check what
kind of file it is; libutil checks only `login.conf` (a regular file of
root's).

- **Untraceable before the jail.** `JailExec::attachUntraceable` turns
  tracing off for the child before `jail_attach`, while it is still
  outside the jail (`procctl(PROC_TRACE_CTL_DISABLE)`). A jail's root
  lacks `PRIV_DEBUG_DENIED`, which a traced-off process needs. Core
  dumps are off with it. The kernel turns tracing back on at `execve`,
  so the command itself is the jail's to debug as before.
- **Fail closed.** `procctl` answers `EBUSY` while crated itself is
  traced or ktraced. `exec_in_jail` then refuses with `crate: cannot
  enter jail N: tracing could not be turned off …` on the caller's
  stderr. Root's in-process path takes its jexec(8) fallback instead:
  jexec enters the jail as a program of its own.
- **Every child that enters a jail without exec'ing first** uses it.
  Besides `exec_in_jail` these are crated's `signal_jail`
  (`JailExec::signalAll`), crated's address read for `GET
  /api/v1/containers` (`JailQuery::jailAddresses`), crate-snmpd's byte
  counters (`jailNetBytes`) and root's in-process `JailExec` paths.
  - Before, the first three carried every descriptor their parent had
    open into the jail. Now `signal_jail`'s child takes none, and the
    two readers take only their pipe.
- **`login.conf` is still read inside the jail.** Parsed outside it,
  the jail's file would meet a process that is root on the host.
- **Smoke test.** `tests/smoke/freebsd-smoke.sh` gives the user jail
  a root-owned `/etc/login.conf` and makes `/etc/login.conf.db` a FIFO.
  It then asks the kernel about the `exec_in_jail` child waiting on it
  (`proccontrol -m trace -q`), which must answer `disabled`.
- **Verified in CI (FreeBSD 14.4 smoke).**
  - **On 1.1.131's code.** crated's child waited in jail 2 on the
    FIFO (`fifoor`), and the kernel answered `enabled, no debugger`: the
    jail's root could attach to it.
  - **With the fix.** The same child, in the same wait, answered
    `disabled`. Once let go, the console command ran (`console-ok`).
- **Docs.** trust-model.md / .uk.md; TODO (the item is gone).

## [1.1.131] — 2026-12-10

**An `admin` token scoped to pools no longer reaches privops or imports
(TODO §1 MED, from the privops audit of 1.1.126).** On 1.1.130 in the
FreeBSD 14.5 VM a tenant's admin token with `pools: ["alice"]`:
- ran a privops verb over HTTP as uid 0. `POST /api/v1/privops/create_epair`
  answered 200; this path has no peer uid, so the per-user gate never
  runs.
- uploaded a `.crate` of its own with `POST /api/v1/imports/alice-evil`.
  `POST /api/v1/containers/alice-evil/start` then ran it as root: crated
  starts `/var/run/crate/0/<name>.crate`. Its hook wrote
  `uid=0(root) gid=0(wheel)` into the host directory it shared. With `/`
  or `/etc` shared that is root on the host. The same upload replaced
  root's saved `.crate` of any container in the tenant's pool.

This is worse than the audit's note had it, which named privops only: a
pool-scoped admin token is the one an operator gives a tenant for its
own console.

- **Host-wide routes.** `POST /api/v1/privops/:verb` and `POST
  /api/v1/imports/:name` take a token not scoped to pools (none listed,
  or `*`) or a unix-socket peer (`AuthPure::hostWideRefusal`); other
  tokens get 403 with the reason.
- **What a pool-scoped admin token keeps.** It still starts, stops,
  snapshots, exports and opens a console in its pools' jails. Those jails
  run root's saved specs.
- **Verified in the VM on 1.1.131.**
  - **Alice's token.** Both requests get 403, `start` finds nothing (404)
    and nothing is written on the host.
  - **A token without pools.** It still does both, as an operator's
    should.
- **Docs.** trust-model.md / .uk.md (Plane 1's HTTP transport, Plane 2's
  token caveat), crated.8 (the two routes).

## [1.1.130] — 2026-12-10

**Bridge races closed (TODO §1 HIGH, the last two findings of the privops
audit of 1.1.126).** On 1.1.129 in the FreeBSD 14.5 VM:
- **configure_iface.** Alice's `configure_iface` put an epair half into
  her jail and onto her own bridge, but joined the bridge's "derived"
  host half only after running the jail's own `/sbin/ifconfig` through
  jexec. She had replaced that file from the host with a 40-second sleep.
  While crated waited she tore the pair down, and root made a new epair
  of the same unit. That epair, which would have been a root jail's,
  became a non-private member of her bridge.
- **create_bridge.** Alice created `crate0`, the network_pool bridge's
  name, as a bridge of her own. Root's next `mode: auto` jail joined it
  as an ordinary member.

**The privops group is still not a boundary against a hostile tenant**
(TODO §1, the MED list).

- **configure_iface, in order.** The half is moved into the jail, then
  joined to the bridge (or isolated, 1.1.128) at once. Only then is the
  jail's address set.
  - For a per-user caller the pair is checked again right before the
    join: the moved half is off the host, the other half is on it, and
    the iface registry still has it as the caller's. Otherwise 409.
  - The jail's addresses, MAC and up are set by the host's `ifconfig -j
    <jid>`, not by the jail's own `/sbin/ifconfig` through jexec. That
    was a binary the jail's root wrote, run by crated, and it could hold
    a privops slot as long as it liked.
- **create_bridge.** A per-user caller's own bridge (no `pool_gateway`)
  may not take the network_pool bridge's name (crate.yml
  `default_bridge`, `crate0`) or a name in crated.conf `rootless.bridges`
  (403).
- **Root's run.** Root's `crate run` refuses to put its jail on an
  existing bridge that crated made for a tenant (its uid mark), whatever
  its name.
- **Verified in the VM on 1.1.130.**
  - **The race.** The same `configure_iface` returns at once: the
    jail's sleeping `/sbin/ifconfig` is not run. Alice's own half joins
    the bridge before her teardown, and root's new epair of that unit
    stays off it.
  - **The address.** `ifconfig -j` sets the jail's address and up.
  - **The squat.** Alice's `create_bridge crate0` gets 403, so root's
    mode-auto jail makes and joins its own, shared `crate0`. A `crate0`
    marked for uid 1002 makes root's run stop with the reason.
- **TODO.** §1 has no HIGH item left. Two LOW items are new: crated's
  HTTP stop runs the jail's own `/bin/kill`, and a tenant can still take
  a bridge name root will auto-create later (root now refuses to join
  it).

## [1.1.129] — 2026-12-10

**A per-user caller's jails run from a root-only view of its tree (TODO §1
HIGH, from the privops audit of 1.1.126).** The tenant owns its tree at
/var/run/crate/<uid> and reaches it from the host. Its jails' devfs was
mounted in that tree. On 1.1.128 in the FreeBSD 14.5 VM, the jail's root
made /dev/bpf readable to everyone (`chmod 666` in its own devfs). The
tenant, uid 1002, then opened `<tree>/dev/bpf` from the host, bound it to
`vtnet0` and read the host's frames: bpf in the host's vnet, which can
also inject frames on its NICs. A ZFS dataset the jail mounted itself
(`allow.mount.zfs`) sat in the same tree with its own setuid property,
past the nosuid of 1.1.126.

**The privops group is still not a boundary against a hostile tenant**
(TODO §1 lists what remains).

- **The view.** crated mounts `/var/run/crate/<uid>` again, nosuid and
  through nullfs, at `/var/run/crate/.view/<uid>`. Only root may enter
  `/var/run/crate/.view` (0700). A per-user `create_jail` makes the
  jail there; the caller still names the path in its tree.
- **devfs only in the view.** `mount_devfs` and the devfs rule verbs
  (`apply_devfs_rules`, `apply_devfs_ruleset`, `add_devfs_unhide_rule`)
  act on the view, and the devfs ruleset claim records the view's mount.
  The tree's `dev` stays an empty directory.
- **tmpfs and shares in both.** `mount_tmpfs` and `mount_nullfs` still
  mount in the tree, where crate(1) goes on writing through them (the
  X11 socket directory in a `tmpfs: [/tmp]`). crated shows each in the
  view through a nosuid nullfs of it at the same place.
  `unmount_nullfs` takes the view's mount first, then the tree's. A jail
  started by an earlier crated has its mounts in the tree only, and
  unmounts as before.
- **The jail's own mounts.** What a jail mounts itself (an attached ZFS
  dataset, a tmpfs) is in the view only.
- **Paths.**
  - JailQuery's `path` is the owner's tree (RuntimePathsPure::treePathOf);
    the kernel's is `kernelPath`, which `crate audit` and `inspect` use
    for the mounts.
  - The crate-jail helpers (container names, owner uid, `crate clean`'s
    running set) know both forms.
  - `crate clean` leaves a dead tree whose view still holds mounts, and
    says so.
  - A tenant's 5xx text keeps its view's paths.
  - The FreeBSD smoke test finds a rootless jail by its tree.
- **Verified in the VM on 1.1.129.**
  - The tree's /dev is an empty directory. The kernel's path to the view
    gives the tenant EACCES. Inside the jail, /dev/bpf is there for its
    dhclient.
  - A jail with `tmpfs: [/tmp]` and a share: the jail sees both, and a
    file crate(1) writes through the tree shows in the jail's /tmp. DNS
    works.
  - `crate list` shows the jail to its owner. `crate clean -n` leaves the
    live tree alone. The stop leaves nothing mounted.
  - A jail started by 1.1.128 unmounts cleanly under 1.1.129.
  - Not exercised: an attached ZFS dataset, and the GUI sockets through
    two nullfs layers.

## [1.1.128] — 2026-12-09

**crated isolates every per-user epair itself (TODO §1 HIGH, the data
plane).** 1.1.125 wrote the anti-spoof and no-jail-to-jail rules only for
the epair a `set_jail_fw` request named. On 1.1.127 in the FreeBSD 14.5 VM
a tenant moved a second epair into its own NAT jail with three privops
requests. Through it, its jail opened a TCP connection to root's NAT jail
across the host. With the same verbs (`set_iface_inet_addr` took any /31)
it put the host's resolver address on that epair, and the host's route
to its own gateway pointed into the tenant's epair. `crate clean` on that
host deleted the outbound rules of every running NAT jail.

**The privops group is still not a boundary against a hostile tenant**
(TODO §1 lists what remains).

- **Every routed epair.** A per-user caller's epair half that stays on
  the host while the other half is in a jail, and is on no bridge, gets
  the isolation from crated at `configure_iface`. It comes off when the
  half joins a bridge or is torn down, and goes back on at
  `bridge_del_member`. A new pair's unit starts clean.
  - **ipfw:** one rule number per epair unit, 30000 + 1 + unit (30001 to
    39999), with:
    - `deny ip4 from not <jail ip>`;
    - `deny ip6 from not <jail ip6>,fe80::/10,::/128`;
    - `deny ip ... out recv <half> xmit epair*`.

    These sit past every slot's IN rules and before every OUT rule, clear
    of the throttle binds and of `crate clean`'s legacy range.
  - **pf:** an anchor `crate/-iso-<half>` that sorts before every jail's
    anchor. IPv6 neighbour discovery passes through `match … tag`; a table
    would keep the flushed anchor listed, and FreeBSD's pf has no
    `received-on`.

  Both are used when both are loaded. With neither, `configure_iface` of
  such a half is refused (503); with pf alone and no `anchor "crate/*"`
  in its main ruleset the isolation fails (500). A half already on a
  bridge (crate's bridge path) is the bridge's, and `bridge_del_member`
  destroys a pair it cannot isolate. `set_jail_fw` no longer writes isolation of its own.
  crated drops what is left of gone interfaces at its start.
- **A tenant's own bridge.** A bridge a per-user caller creates for
  itself (not the pool's) reaches nothing of the host's IP stack. It goes
  into an ipfw table of type iface, `crate_own_bridges`, matched by rule
  30000, and gets a pf anchor `crate/-iso-<bridge>`. A jail on it could
  reach the host past the epair rules by sending to the bridge's MAC.
- **`set_iface_inet_addr`.** A per-user caller sets only the address
  crate numbers its epair half with (RunPure::epairIp4 / epairIp6), and
  only on an epair half.
- **`crate clean`.**
  - The legacy auto-fw sweep covered rules 40000 to 59999. Since 1.1.83,
    50000 and up is the slot layout's OUT range, so it deleted the shared
    NAT rule and every live NAT jail's outbound rules. It now stops at
    49999.
  - The throttle sweep takes only `pipe` rules: 20001 and up is also the
    IN rule of slot 1000 and up.
  - `ipfw nat show` (an error on 14.x) is now `ipfw nat show config`.
  - Isolation anchors stay while their interface exists.
- **Verified in the VM.**
  - **On 1.1.127:** the second epair reached the other jail (CONNECTED);
    `route get 10.0.2.2` showed the tenant's epair; `crate clean -n`
    listed 50000 / 50001 of a running jail.
  - **On 1.1.128:** the second epair is refused, with ipfw alone and with
    pf alone (flushing the anchor by hand lets it through again). The /31
    is a 400. clean lists nothing of the slots. A tenant's NAT jail with
    IPv6 resolves and does neighbour discovery.

## [1.1.127] — 2026-12-09

**Root's jails and crated keep one firewall book (TODO §1 HIGH, from the
privops audit of 1.1.126).** Root's `crate run` never goes through crated
(it has no privops socket at euid 0), and each side kept its own ipfw
slots, its own users of the shared NAT 50000 and of the forwarding
sysctls, and its own pf anchor names. On 1.1.126 in the FreeBSD 14.5 VM a
tenant took a root jail off the network with nothing but its own `crate
run`, and flushed a root run's pf anchor with two privops requests:
- **Slots.** Both books counted from slot 0. A tenant's NAT jail drew
  slot 0 while a root NAT jail held it, and crated's `set_jail_fw`
  deleted the rule numbers it was about to use — rule 50001, root's
  jail's outbound rule — and put the tenant's there.
- **The shared NAT.** crated tore `nat 50000` down and set it up again
  for its first user, and took it down with its last, whatever root's
  jails still had in it. Root's last jail did the same to crated's
  tenants.
- **Forwarding.** A tenant's last jail restored `net.inet.ip.forwarding`
  to 0 under root's running jails (and root's last jail under the
  tenants').
- **pf anchors.** A root run's anchor is `crate/<spec>_pid<pid>`, while
  the kernel names root's jail by its jid. A tenant named its own jail
  `<spec>_pid<pid>` and `flush_pf_anchor` emptied root's anchor;
  `set_jail_pf` for that jail would have replaced it.

On 1.1.127 the same steps leave the root jail's rules, `nat 50000` and
forwarding alone (its DNS queries kept working in both orders), the
tenant's jail takes slot 750 (rules 17501 / 57501), and the flush is a 403.

**The privops group is still not a boundary against a hostile tenant**
(TODO §1 lists what remains).

- **Slots.** Root's jails take ipfw slots 0..749 (`Ctx::FwSlots`), crated
  750..1499 (`FwLeasePure::kCratedFirstSlot`). Root's allocation also
  skips any slot crated's book holds for a live jail, so a tenant lease
  from before the upgrade keeps its slot.
- **The shared NAT.** crated brings `nat 50000` up only when root's jails
  do not have it up, and takes it down with its last user only when root's
  jails do not use it (`Ctx::FwUsers`, read under its lock). Root's `crate
  run` reads crated's book (`/var/db/crate/fw_leases.tsv`, leases of live
  jails) under the same lock, so it neither re-creates the instance under
  the tenants nor removes it while they use it.
- **Forwarding and the bridge pfil sysctls.** A side's last user restores
  a sysctl only when the other side has no user of it (root's
  `/var/run/crate/ctx-forwarding`, crated's book). When the other side
  does, the original value is forgotten and the sysctl stays on (TODO §1
  LOW). crated switches them on and off under root's locks.
- **pf anchors.** A per-user caller's anchor is `crate/<jail>_u<uid>`
  (`FwLeasePure::jailAnchor`). `set_jail_pf` loads that one, and
  `flush_pf_anchor` from a per-user caller takes only anchors of that
  form for its own uid and its own jail. Root's anchors end in
  `_pid<digits>` and never parse as a tenant's. A rootless `crate run`
  takes the anchor's name from crated's reply and leaves the flush to the
  lease's release. `crate clean` keeps a tenant's anchor while its jail
  runs.

## [1.1.126] — 2026-12-09

**The privops audit found two routes from the privops group to host
root, and this release closes them (TODO §1). Both ran on 1.1.125 in the
FreeBSD 14.5 VM with nothing but crate's own commands:**
- **A setuid file from the jail tree.** A per-user operator's jail trees
  live in /var/run/crate/<uid>, which it owns and reaches from the host,
  on a file system that honours setuid. Its jail's root (`crate console
  -u root`) made a copy of sh setuid-root there, and the operator ran it
  from the host: `euid=0`, /etc/master.passwd read.
- **A pre-claimed jid.** `create_jail name=<digits>` makes the kernel use
  that number as the jid. After `destroy_jail` the jid-owner registry's
  grace list kept answering "the operator's" for it — also once root's
  next jail had taken that jid. `exec_in_jail` into root's jail ran as
  root there, on the host's files.

**The privops group is still not a boundary against a hostile tenant:**
the audit's other findings are in TODO §1, worst first.

- **The per-user root is a nosuid mount.** crated mounts
  /var/run/crate/<uid> over itself with nosuid (nullfs) at
  `ensure_user_root` and before a per-user `create_jail`. A setuid file
  under it no longer runs as its owner, from the host or in a jail. A
  hard link of a host file into it is EXDEV. It is refused while mounts
  from an older crated are under it (stop that user's jails once).
  `unmount_nullfs` of the per-user root itself is refused.
- **Hard links.** Under `rootless.per_user` crated sets
  `security.bsd.hardlink_check_uid` and `hardlink_check_gid` to 1: a
  tenant links only its own files.
- **Jail names.** A per-user caller's jail name may not be all digits (a
  jid) or contain a dot (a child of another jail).
- **The registry's grace list** answers only for a jid or name no jail
  holds now, and not at all without crated's probes.
- **Read-write shares.** A per-user caller's read-write share must come
  from a nosuid file system (its own tree is one). A home on the root
  file system is shared read-only, or the run is refused with the
  reason: the jail's root could leave a setuid-root binary there. The
  GUI's shares were read-only already.
- **Jail parameters.** A per-user caller no longer gets:
  - `allow.sysvipc` (every SysV IPC object of the host);
  - `allow.quotas` (quotas on shared file systems);
  - `allow.mlock` (host memory);
  - `children.max` above 16.
- **devfs.**
  - `mount_devfs` mounts with the `ruleset=4` option, and refuses when
    ruleset 4 is not loaded. Before, the new /dev was every device of
    the host until devfs(8) restricted it a moment later.
  - A per-user caller applies or includes only rulesets listed in the
    new crated.conf `rootless.devfs_rulesets` (4 by default). Any number
    was taken, an operator's set that unhides disks among them.
- **ZFS.** `attach_zfs` / `detach_zfs` fail closed under a per-user
  split without `zfs_master_prefix`. Every dataset counted as the
  caller's.
- **exec_in_jail** stdio is a terminal, pipe, socket or regular file.
  (A directory was refused by FreeBSD 14's jail_attach already.)
- **The per-user audit file** goes to the operator only when crated
  created it.
- **Docs.**
  - trust-model.md (and `.uk.md`): the audit and what is open;
  - crated.8 CAVEATS;
  - crate.5 (shares under per-user);
  - the sample config.
- **TODO.** §1 HIGH / MED / LOW: the audit's open findings.

## [1.1.125] — 2026-12-09

**One tenant's jails no longer reach another tenant's, and no longer
send as someone else (TODO §1 HIGH, the data plane). On 1.1.124 one of
alice's NAT-mode jails opened a TCP connection to another through the
host's forwarding. A packet it sent from a spoofed source address
reached the host although `outbound` without `host` refused the same
packet from its own address. Two jails on the shared `network_pool`
bridge talked to each other at layer 2. Now crated isolates a per-user
caller's jails on both paths.**

- **NAT mode (ipfw, set_jail_fw).** The IN group of a per-user caller's
  slot starts with three rules on the jail's own epair half:
  - `deny ip4 from not <jail ip>`: the jail sends as itself;
  - `deny ip6 from not <jail ip6>,fe80::/10,::/128`: the same for IPv6,
    with neighbour discovery left alone;
  - `deny ip ... out recv <epair> xmit epair*`: nothing the jail sends
    is forwarded into another jail's epair.

  They sit in the IN group so they come before every slot's OUT rules
  (a spoofed packet used to match the other jail's `allow`). Root's
  jails get the rules as before.
- **Shared bridges.** A per-user caller's epair joins the `network_pool`
  bridge, and any bridge listed in `rootless.bridges`, as a `private`
  member: it reaches the bridge's own address (the jail's gateway) and
  the members that are not private (an uplink NIC), not another
  tenant's jail. It also no longer reaches the same tenant's other jails
  on that bridge. On a bridge the caller created for itself its members
  stay as they were. A member that cannot be made private is taken off
  the bridge again.
- **Docs.** trust-model.md (and `.uk.md`): Plane 1's item 3 is closed
  for a per-user split; crated.8 CAVEATS; crate.5 (`mode: auto`).
- **TODO.** §1 HIGH is done; what is left of the data plane is LOW (a
  jail on the pool bridge routing to another through its gateway; NAT
  jail to pool-bridge jail through the host; the LOW spoofing item is
  closed for tenants).

## [1.1.124] — 2026-12-09

**One tenant in the privops group can no longer exhaust the host's
interfaces or firewall slots (TODO §1 HIGH, the quota part). A per-user
caller could create epair pairs and bridges without end and take every
one of the 1500 firewall slots with its jails, leaving none for root or
another tenant. Now crated holds each per-user caller to
`rootless.quotas` in crated.conf: live epair pairs it created (64 by
default), bridges it created for itself (8), and firewall slots its
jails hold (64). A request past one gets 429 naming the key.**

- **Epairs.** Counted from the interface-owner registry, reconciled
  against the host first, so a pair that is gone does not count.
- **Bridges.** Counted by crate's per-owner mark
  (`crate-auto-bridge-u<uid>`, 1.1.123); the shared `network_pool`
  bridge counts for nobody.
- **Firewall slots.** `acquire_fw_lease` counts the slots of the leases
  whose jid the jid-owner registry gives to the caller, after dropping
  the leases of dead jails; a lease that has its slot already keeps it.
- **crated.conf.** `rootless.quotas: {epairs, bridges, fw_slots}`; 0
  lifts a limit. Root and a deployment without `rootless.per_user` are
  not limited.
- **crate(1).** A run whose `acquire_fw_lease` is refused (429 past the
  quota, or 409 with every slot taken) no longer leaves its jail: the
  lease was asked for before the jail's removal was armed. And the flag
  that tells the lease's release whether crated owns the rules
  (`fwByDaemon`, 1.1.121) now outlives that release when a run unwinds.
- **Docs.** trust-model.md (and `.uk.md`): Plane 1's item 3 keeps the
  data plane only; crated.8 CAVEATS; the sample config.
- **TODO.** §1 keeps data-plane isolation. New (LOW): the epair pairs of
  a killed `crate run` count toward the quota until torn down.

## [1.1.123] — 2026-12-09

**A tenant in the privops group can no longer put its jail on any of
the host's bridges (TODO §1 HIGH, the bridge part). `bridge_add_member`
and `configure_iface` took any bridge name: on 1.1.122 a per-user
caller added its own epair half to the host's LAN bridge (`bridge0`
with the uplink NIC on it) and was on that LAN at layer 2 — as it would
be on a VM bridge or another tenant's. Now a per-user caller's epair
joins only a bridge listed in crated.conf `rootless.bridges` or one
crate made: the `network_pool` bridge, which every tenant shares, or one
the same caller created.**

- **`rootless.bridges` (crated.conf).** The host bridges a per-user
  caller may join — the LAN bridge of a `mode: bridge` spec, an `extra:`
  bridge, a `default_bridge` crate did not make. None by default; the
  refusal names the key. Root and a deployment without
  `rootless.per_user` are not limited.
- **Bridges crate makes carry their owner.** crated's `create_bridge`
  marks a per-user caller's bridge `crate-auto-bridge-u<uid>`; only that
  caller may join it. The `network_pool` bridge and the bridges root's
  crate makes keep the plain mark and are shared; a bridge an older
  crate made counts as shared. Either mark makes the bridge crate's to
  remove with its last member, as before.
- **`pool_gateway` on the pool's bridge only.** A per-user caller asking
  `create_bridge` for the pool gateway gets it only on crated's own
  `default_bridge` (or `crate0`); before, any `bridge<N>` / `crate<N>`
  got the pool's gateway address — a second one on the host — and the
  shared mark.
- **crate(1).** A bridge jail whose epair could not join its bridge (a
  refusal, or any later step of `RunNet::createBridgeEpair`) no longer
  leaves the epair pair on the host: the caller armed its teardown only
  once the function returned.
- **Docs.** trust-model.md (and `.uk.md`): Plane 1's item 3 keeps quotas
  and the data plane; crated.8 CAVEATS; crate.5 (`mode: bridge`); the
  sample config.
- **TODO.** §1 keeps quotas and data-plane isolation (the shared
  `network_pool` bridge and a listed one are still one L2 for every
  tenant on them).

## [1.1.122] — 2026-12-08

**A tenant in the privops group can no longer write the host's pf
ruleset (TODO §1 HIGH, the pf part). `add_pf_rule` took free-form text
for the tenant's own anchor `crate/<jail>`, and pf runs that anchor for
the whole host: on 1.1.121 a per-user caller loaded `rdr pass on vtnet0
... port 9999 -> <host> port 22` and the host's sshd answered on 9999
from outside, and `block drop quick on vtnet0 ...` filtered the host's
own traffic. Now crated composes a jail's anchor itself from values,
keeps it with the jail's firewall lease and flushes it with the lease;
a per-user caller gets 403 for `add_pf_rule` / `remove_pf_rule`.**

- **`set_jail_pf` (new privops verb).** The request carries values
  only: the bridge jail's pool address (SNAT), the NAT-mode epair with
  the NAT66 flag and the IPv6 forwards, and the `firewall:` policy (the
  jail's host-side epair halves, block-ip addresses, allowed ports,
  `default`, DHCP). crated adds the rest: the anchor is
  `crate/<kernel name of the jid>`, the external interface comes from
  its own `crate.yml` or the default route, the jail's IPv6 is its
  epair peer's ULA, the host's IPv6 address is its own look at the host.
  - The text is `AutoFwPure::composeJailAnchor` — the same formatters
    `crate run` used through 1.1.121, in the same order (translation,
    then the policy); root's socket-less `crate run` still loads them
    itself.
  - Gate: the jail must be the caller's (strictly) and so must every
    epair half named; a pool address must lie in `network_pool` (and in
    the caller's block of it with `network_pool_user_bits`); block-ip
    entries are addresses or CIDRs, never hostnames, so nothing makes
    pfctl resolve a name while it holds the pf lock.
- **The anchor belongs to the lease.** `release_fw_lease`,
  `destroy_jail` and the reconcile of a dead jail flush it; until now a
  jail killed without a teardown left its anchor (SNAT, rdr6, policy)
  loaded until `crate clean`. The lease file records it (`pf` lines; a
  crated older than 1.1.122 cannot read such a file).
- **IPv6 forwards.** An rdr6 host port goes through
  `rootless.inbound_ports` like an ipfw forward, and is refused (409)
  when another jail forwards it already.
- **Free-form pf verbs closed.** `add_pf_rule` and `remove_pf_rule` are
  refused to a per-user caller (`DenyHostFirewall`); `flush_pf_anchor`
  of the caller's own anchor stays. Root keeps all three.
- **crate(1).** Asks `set_jail_pf` whenever crated runs, with the
  values of every piece loaded so far (a load replaces the anchor);
  a crated without the verb gets the text through `add_pf_rule` as
  before. A crate(1) older than 1.1.122 under `rootless.per_user` gets
  403 for its pf rules: upgrade both together. Through crated it no
  longer lists the other anchors' rdr rules before an IPv6 forward
  (crated refuses a taken port with 409; unprivileged, the listing only
  printed `pfctl: /dev/pf: Permission denied`).
- **Docs.** trust-model.md (and `.uk.md`): Plane 1's item 3 keeps the
  interface verbs only; crated.8 CAVEATS; crate.5 (the firewall policy,
  `inbound-tcp`).
- **TODO.** §1 keeps bridges, quotas and data-plane isolation. New
  (LOW): a policy's allowed ports pass `quick` past the host's later pf
  rules; `set_jail_pf` needs a lease.

## [1.1.121] — 2026-12-08

**A tenant in the privops group can no longer write the host's ipfw
ruleset (TODO §1 HIGH, the ipfw part). Until now `crate run` sent crated
`add_ipfw_rule` / `configure_ipfw_nat` with free-form text, any rule
number and any NAT instance: a per-user caller could `ipfw add 1 deny
ip from any to any` and cut the host off, `redirect_port` the host's
port 22 to its own jail, or delete another jail's rules and the shared
NAT. Now crated composes a jail's ipfw rules itself, from a structured
request, keeps them with the jail's firewall lease and removes them
with it; a per-user caller gets 403 for the free-form verbs.**

- **`set_jail_fw` (new privops verb).** The request says what the run
  needs: NAT mode (its epair, forwarded ports, the `outbound` flags,
  IPv6) or a bridge jail on the network pool (its address). crated
  takes the rest itself: the rule numbers from the slot of the jail's
  lease, the jail's address from its epair (never the request's), the
  host's default-route interface, address, LAN and the jail's resolver
  from its own look at the host.
  - The rules are `lib/ipfw_jail_pure` — the same ones
    `RunNet::setupFirewallRules` added through 1.1.120 (a unit test
    holds them to that); root's socket-less `crate run` executes the
    same plan.
  - Gate: the jail must be the caller's (strictly, no bootstrap
    concession) and so must the epair.
- **The rules belong to the lease.** `release_fw_lease`, `destroy_jail`
  and the reconcile of a dead jail (at `acquire_fw_lease` and at
  crated's start) remove them before the slot is free again — before,
  the client removed them after its lease was gone, and a client that
  died left them for the next jail drawing the slot. crated brings the
  shared outbound NAT (50000) up with its first user and down with its
  last; before, whichever client the lease called "first" created it.
  The lease file (`/var/db/crate/fw_leases.tsv`) records the rules, so
  a restarted crated still removes them. A crated older than 1.1.121
  cannot read a lease file with such lines.
- **Forwarded host ports.** A per-user caller may forward only host
  ports crated.conf lists in `rootless.inbound_ports` (ports or lo-hi
  ranges; none by default) — a forwarded port takes what arrives for
  the host on it — and none that another jail forwards already (409).
  Root and a deployment without `rootless.per_user` are not limited.
- **Free-form ipfw verbs closed.** `add_ipfw_rule`, `remove_ipfw_rule`,
  `configure_ipfw_nat` and `delete_ipfw_nat` are refused to a per-user
  caller (`DenyHostFirewall`); they stay root's.
- **crated.conf.** `rootless.inbound_ports`; `share_source_prefixes`
  and `inbound_ports` are read in the top-level form too — the sample
  has shown `share_source_prefixes` at the top level since 1.1.86, and
  crated ignored it there.
- **crate(1).** Asks `set_jail_fw` whenever crated runs (and falls back
  to the old verbs for a crated that does not know it). The jail's
  resolver comes from `RunNet::jailNameserver`, which crated uses for
  the DNS rule too.
- **Docs.** trust-model.md (and `.uk.md`): the ipfw part of Plane 1's
  item 3 is closed; crated.8 CAVEATS; crate.5 `inbound-tcp`; the sample
  config.
- **TODO.** §1 keeps the pf anchor text, bridges, quotas and
  data-plane isolation. New: (MED) `outbound:` without `wan` still
  reaches the WAN in NAT mode; (LOW) a jail can send from a spoofed
  address on its epair; (LOW) the host's address is read once per
  jail.

## [1.1.120] — 2026-12-08

**The functional tests (tests/functional) pass again, test the crate
just built, and run on every pull request. Two of their four cases had
never passed — `crate list` and `crate validate` of a missing file
print a line, and atf_check without `-o` / `-e` wants the stream empty
— which nobody saw: the suite ran only in the manual freebsd-build.yml.
The port's `make test` (1.1.117) runs it and found them.**

- **The binary under test.** The tree's own `./crate` when it is built
  (`make test`, the port's `make test`), the installed one otherwise;
  `kyua -v test_suites.crate.crate=/path/to/crate test` names another.
  Before, every case ran `/usr/local/bin/crate`, whatever was
  installed.
- **New cases.** `crate validate` of a minimal spec, of one with an
  unknown top-level key (refused, the key named), and of every
  container spec in `examples/` — the profiles `crate run <name>` runs
  (53 today; stack files are left out). `--version` must print
  `crate X.Y.Z`; a missing spec file must say so.
- **CI.** The FreeBSD smoke job (`freebsd-smoke.yml`, on pull requests
  and before releases) installs atf and runs the suite as root through
  a new `functional` phase of `tests/smoke/freebsd-smoke.sh`; a skipped
  case fails it, so a missing atf-sh cannot pass silently.
- **README pair.** The testing section says what the functional tests
  cover and how to run them without building the unit tests.
- **TODO.** A new LOW item: 52 of the 53 example specs fail `crate
  validate --strict` (no limits, x11 without an explicit mode).

## [1.1.119] — 2026-12-08

**A tenant can no longer win the race between crated's path check and
the mount (TODO §2 MED). crated checked each path argument with
realpath() and then handed the same string to nmount(2), jail(8) or
devfs(8), which looked it up again and followed whatever symlink the
caller had swapped in meanwhile. In a FreeBSD 14.5 VM, a tenant racing
400 `mount_nullfs` requests got 16 mounts over a host directory, and
150 `create_jail` requests made a host directory the root of 14 jails —
a jail the caller enters as root. With 1.1.119: none. crate(1)'s own
mounts, which the jail's processes could race the same way, go the same
way.**

#### Fixed

- `lib/mount_at` (new) holds the mount point open and works through the
  descriptor:
  - the path is walked without following a symlink (FsBeneath; under a
    crate jail root, crate(1) takes the root itself as it resolves);
  - nmount(2) runs in a child that fchdir()s to the mount point and
    passes `fspath` "." — the kernel mounts on that vnode and records its
    global path. A child, because the working directory is the
    process's and crated serves privops on several threads;
  - the nullfs source is opened the same way; after the mount the child
    compares the inode and generation it sees through the mount point
    with the source's and unmounts again (by fsid) on a mismatch;
  - a file mount point is its parent plus the leaf, lstat()ed before
    and after the mount (undone if it became a symlink);
  - unmount opens the mount point the same way, checks with fstatfs()
    that a file system is mounted exactly there, and unmounts it by
    fsid (`MNT_BYFSID`).
- crated: `mount_nullfs`, `unmount_nullfs`, `mount_tmpfs`,
  `mount_devfs`, `apply_devfs_ruleset`, `add_devfs_unhide_rule`,
  `apply_devfs_rules` and `create_jail` use it — devfs(8) as `devfs -m .`
  and jail(8) as `jail -c path=.`, both run standing in the held
  directory. A `ruleset 4` swapped onto another devfs (the host's
  `/dev`) and a jail rooted in a host directory are gone with it.
- crate(1): `Mount::mount` / `unmount` (shares, tmpfs, devfs, the X11 /
  Wayland / audio socket directories, the create-time chroot) use it
  too. Its check since 1.1.77 caught a symlink that was there; one
  swapped in after the check is now harmless too.

#### Changed

- docs/trust-model.md (and `.uk.md`): the residual of the 1.1.35
  canonicalisation is closed; what still names a path is listed.

## [1.1.118] — 2026-12-08

**The spec parser has unit tests of its own (TODO §13 MED), and they
found that `options: gl` never detected a GPU. `spec_parse_test` links
lib/spec.cpp with yaml-cpp — the other tests reach SpecPure only — and
goes through `parseSpec()` as `crate create` does. The `gl` option ran
`pciconf` without a path; execv(2) does not search PATH, so the call
always failed and every `gl` image got its fallback, nvidia-driver,
whatever the GPU. And the detection looked for a vendor anywhere in
`pciconf -l`: an Intel network card counted as an Intel GPU.**

#### Fixed

- `options: gl` runs `/usr/sbin/pciconf` (`CRATE_PATH_PCICONF`) and
  picks the driver packages from the display controllers only (PCI class
  0x03): `SpecPure::gpuDriverPackages` — NVIDIA -> nvidia-driver, AMD and
  Intel -> drm-kmod, both for a hybrid laptop. An Intel NIC next to a
  server's BMC display no longer asks for drm-kmod; no known GPU leaves
  mesa-dri (software rendering) alone. A failing pciconf keeps the old
  default.
- lib/spec.cpp: the `x11: true` branch that could not be reached since
  1.1.46 (a scalar `x11:` is refused before it) is gone; `<rang.hpp>`,
  which the file did not use, is no longer included.

#### Added

- `tests/unit/spec_parse_test` (10 cases): `security` (children_max,
  cpuset), `limits` and `disk_quota`, `x11` (a map; a scalar is
  refused), the map form of `options` (an unknown option is named),
  `healthcheck` and `restart` (scalar and map forms, defaults, refusals),
  an unknown top-level key, `mergeSpecs` (an overlay's set values win,
  the base's stay, limits merge per key, lists append, the result is a
  copy), `options: gl` with a stand-in pciconf, and
  `SpecPure::gpuDriverPackages`.
- `tests/unit/_test_exec_stub.cpp`: the stand-in for
  `Util::execCommandGetOutput`, the one symbol lib/spec.cpp needs from
  lib/util.cpp. The Makefile links lib/spec.cpp, the stub and
  `pkg-config --libs yaml-cpp` into that test only.

#### Changed

- Linux CI installs libyaml-cpp-dev and pkg-config; CLAUDE.md's first
  steps too.

## [1.1.117] — 2026-12-08

**The FreeBSD port in `port/` builds (TODO §11 MED). It never could:
make(1) refused its Makefile before anything ran ("Variable PORT_OPTIONS
is undefined"), the project's Makefile is GNU make's while the port used
make(1), the compiler flags it passed on the command line replaced the
Makefile's own (`-std=c++17`, `-Ilib`, yaml-cpp's), it fetched a tag
`1.1.116` where the repository has `v1.1.116`, and three of its default
options (ZFS, IFCONFIG, PFCTL) cannot compile against any installed
FreeBSD. Now `make stage check-plist stage-qa` and `make test` pass on
FreeBSD 14.5. And the
Makefile's feature flags honour `=0`: README's own example,
`WITH_LIBVNCSERVER=0`, linked libvncserver.**

#### Fixed

- `port/Makefile`:
  - `USES=gmake`;
  - `CXX`, `CXXFLAGS` and `LDFLAGS` reach the build through `MAKE_ENV`, as
    the ports framework passes them, so the Makefile's `CXXFLAGS +=`
    adds to them;
  - `USE_GITHUB` with `DISTVERSIONPREFIX=v` (the tags are `vX.Y.Z`);
  - the programs and their install targets through the options
    framework (`DAEMON_ALL_TARGET`, `DAEMON_INSTALL_TARGET`, …) instead of
    `do-build` / `do-install` targets that tested `${PORT_OPTIONS}`
    without `bsd.port.options.mk`;
  - `TEST_TARGET=test` with `TEST_DEPENDS` on devel/atf (the base
    system's ATF libraries are private; kyua is in the base system);
  - `LIBVIRT` is off by default: nothing calls the libvirt code yet, and
    it pulled devel/libvirt into every build;
  - no `ZFS`, `IFCONFIG` and `PFCTL` options. They were on by default and
    none of them can build against an installed system: libifconfig and
    libpfctl are internal libraries of the base system (14.x, 15.x, main:
    no header, no library installed), and `/usr/include/libzfs.h`
    includes `libshare.h`, which is not installed either. crate drives
    zfs(8), ifconfig(8) and pfctl(8), as every CI and release build does.
- `WITH_X11` together with `WITH_LIBVNCSERVER` (the port's X11, on by
  default, with VNCSERVER) did not compile: lib/vnc_server.cpp calls
  `XDestroyImage`, a macro of `<X11/Xutil.h>`, which it did not include.
  No CI or release build sets either flag.
- `WITH_LIBSEAT` (the port's LIBSEAT, on by default) did not link:
  `<libseat.h>` has no `extern "C"` guards, so lib/drm_session.cpp called
  the libseat functions by their C++ names. The include is wrapped now.
- Man pages install under `${PREFIX}/share/man` (`MANDIR`), where the
  ports tree puts them now; `pkg-plist` and the release tarball follow.
- `HAVE_LIBZFS`, `HAVE_LIBIFCONFIG`, `HAVE_LIBPFCTL`, `HAVE_CAPSICUM`,
  `WITH_LIBVIRT`, `WITH_LIBVNCSERVER`, `WITH_X11` and `WITH_LIBSEAT` are
  on when set to anything but `0`. They were tested with `ifdef`, so `=0`
  turned a flag on, which is the opposite of what README says.

#### Changed

- README (both languages): how to use the port from `port/` (`make
  makesum` once per release), the `HUB` option, `LIBVIRT` off by
  default, the options that are gone, what `=0` means for the build
  flags (and an example that no longer asks for the three that cannot
  build).

## [1.1.116] — 2026-12-08

**`crate create` works behind a proxy and with a private CA. crate(1)
clears its environment at start and kept only a display and locale list,
so fetch(1) and pkg(8) never saw `HTTP_PROXY`, `NO_PROXY` or
`SSL_CA_CERT_FILE`: on such a host `crate create` could neither download
base.txz nor install a package, although `fetch` by hand worked (TODO §7
MED, found by 1.1.115). The proxy and TLS variables of fetch(3) now reach
the commands of `crate create` that download — and nothing else: they
stay out of crate's own environment, so a jail, a hook and `crate run`
never see them.**

#### Fixed

- `crate create` behind a proxy or with a private CA. cli/main.cpp keeps
  the variables fetch(3) reads to reach a server (`HTTP_PROXY`,
  `http_proxy`, `HTTP_PROXY_AUTH`, `NO_PROXY`, `no_proxy`, `SOCKS5_PROXY`,
  `FETCH_BIND_ADDRESS`, `SSL_CA_CERT_FILE`, `SSL_CA_CERT_PATH`,
  `SSL_CLIENT_CERT_FILE`, `SSL_CLIENT_KEY_FILE`, `SSL_CRL_FILE`,
  `SSL_NO_TLS1*`, `SSL_NO_VERIFY_HOSTNAME`, `SSL_NO_VERIFY_PEER`) aside
  before it clears the environment (`NetEnvPure`, `NetEnv`). They go to:
  - fetch(1) of base.txz, and of a spec or template given as a URL;
  - the host's pkg(8) of `--use-pkgbase`;
  - pkg(8) in the create-time chroot. A file or directory such a variable
    names (the CA bundle) is a host path the chroot cannot see: it is
    copied into a 0700 directory of the chroot's `/tmp` for the pkg(8)
    commands and removed before the image is packed. A path that cannot
    be copied is left out with a warning; a copy that cannot be removed
    stops the create.

  They are passed in execve's environment, not as `env NAME=value`
  arguments, where `ps` would show a proxy password. `crate create` says
  which of them fetch(1) and pkg(8) get (names only).
- fetch(3) takes the proxy of an https URL from `HTTP_PROXY`;
  `HTTPS_PROXY`, which neither fetch(1) nor pkg(8) reads, is not passed.
  crate.5 has an ENVIRONMENT section that says so, and which variables
  crate keeps at all.

#### Changed

- `Util::execCommand`, `execCommandGetStatus`, `execCommandLogged` and
  `fetchUrl` take an optional list of variables added to the child's
  environment (execve instead of execv when it is not empty).
- `docs/security-command-paths.md` (and `.uk.md`): the list of the
  variables crate keeps was out of date (no `NO_COLOR`, `XDG_*`, `HOME`);
  it now also describes the proxy and TLS variables.

## [1.1.115] — 2026-12-08

**CI starts jails at last: a FreeBSD smoke job runs `crate create` and
`crate run` / `logs` / `stop` / `clean` as root and as an unprivileged
user through crated's privops socket, on every pull request into main
and before every release — `release.yml` publishes nothing when it
fails (TODO §7). It found at once that `crate create` could not download
base.txz on a patched kernel (14.4-RELEASE-p3: no such archive), an RC
or BETA (looked for under snapshots/), or a release past its end of
life (14.2 and 14.3 left download.freebsd.org). And the crate-hub
dashboard is read-only (TODO §8): its start / stop / restart / destroy
buttons sent the request from the browser straight to every node's
crated with one admin token kept in localStorage, and crated sends no
CORS headers, so the browser refused every one of them.**

#### Added

- `.github/workflows/freebsd-smoke.yml` and `tests/smoke/freebsd-smoke.sh`:
  a FreeBSD 14.4 VM builds crate and crated, creates a jail of /bin/sh
  and /bin/sleep, runs it as root (its console log, `crate logs`,
  `jexec`), stops it and checks that nothing is left (directory, mounts,
  datasets); then starts crated with the privops socket, puts the runner
  user in crate-operators and does the same as that user; then
  `crate clean`. Runs on pull requests into main (not docs-only ones) and
  from `release.yml`; not on push. The script runs by hand on a
  disposable FreeBSD host, phase by phase.
- `release.yml` has four stages: `notes` (checks and the notes; changes
  nothing), `smoke` (the workflow above on the commit being released),
  `publish` (sets the tag when new, creates or updates the Release) and
  `build`. A dry run stops after `notes`, as before.

#### Fixed

- `crate create` downloads base.txz from the release without the kernel's
  patch level, under releases/ for a RELEASE, an RC or a BETA (snapshots/
  for the rest), and when download.freebsd.org does not have it, from
  archive.freebsd.org/old-releases (`BaseArchivePure::urls`). The cache
  is `/var/cache/crate/<release>/base.txz` without the patch level too,
  and the download goes to a `.part` file renamed when complete — an
  interrupted one left a partial base.txz in the cache that every later
  `create` took as the archive.

#### Changed

- The crate-hub dashboard is read-only: no action buttons, no token, no
  localStorage; the Containers table shows the kernel jail name where
  the buttons were. Lifecycle stays with `crate` on the node or the
  node's crated API. crate-hub.8 says so, and its example config gives
  each node a viewer token — the hub only reads.

## [1.1.114] — 2026-12-08

**crate-hub: one slow node no longer freezes the others, its store
stays bounded and is read, and its dashboard shows the containers'
names and addresses (TODO §8). A node that sent a byte every few
seconds held the single poller thread forever — the other nodes were
never polled again, a dead primary stayed "reachable" for the HA
orders, and the hub could not be stopped. Every poll stored the node's
full container JSON and nothing pruned it. And crated's GET
/api/v1/containers passed `jls --libxo json` on: no name (the dashboard
showed the host's hostname as every container's name), no address of a
vnet jail — and a pool-scoped token, filtered by that missing name, saw
no container at all.**

#### Fixed

- The hub polls each node in its own loop on its own schedule; every
  request has a 5 s connect and 10 s read timeout, a 20 s deadline for
  the whole request (cpp-httplib's max timeout) and an 8 MB body cap.
  A node whose /api/v1/host fails is not asked for its containers in
  that round (a second timeout for nothing).
- The store: a row per poll with reachable and the container count, the
  container JSON only when it changed (`HistoryPure::storeContainers`);
  pruned past `retention_hours` (new, default 48) at start and every
  hour; every sqlite3_step checked and reported; one mutex and a busy
  timeout around the connection the poller and HTTP threads share; a
  store of an earlier release gains the two columns.
- crated's GET /api/v1/containers lists the crate jails itself, in the
  same libxo shape, with `name` (the kernel's jail name), `container`
  (the container name), `hostname`, `path`, `ipv4` / `ipv6` and
  `ipv4_addrs` / `ipv6_addrs` — a vnet jail's read inside its network
  stack (`JailQuery::jailAddresses`: a child attached to the jail runs
  getifaddrs(3)). A pool-scoped token is filtered by the container name
  (`RoutesPure::filterRowsByPool`); it saw nothing. Dying and foreign
  jails are not listed.
- The dashboard shows the container name and `ipv4`, acts on the
  kernel name (unique), and its Nodes table shows each node's container
  count (it showed "—"; /api/v1/nodes carries `containers`).

#### Added

- GET /api/v1/history[?node=][&hours=] — the store's samples, oldest
  first, at most 10000; POST /api/v1/admin/prune keeps
  `retention_hours` (it was a fixed 48 h) and says how many rows went.

## [1.1.113] — 2026-12-07

**crate-snmpd serves what CRATE-MIB.txt describes — the scalars, a row
per crate jail and start / stop notifications — and serves at all: its
Register PDU carried a context field the default context does not have,
net-snmp could not parse it ("agentx: Incomplete Object ID") and never
answered, and the agent waited for that answer forever before its main
loop. The MIB file and the agent disagreed on every number. The counts
— here and in crated's /metrics — took every jail of the host and never
a dying one, so "running" always equalled the total (TODO §9).**

#### Fixed

- The Register PDU (RFC 2741 §6.2.3) has no context in the default
  context (`MibView::registerPayload`); a master that does not answer
  an Open or Register within 5 s drops the connection, and the main
  loop reconnects and registers again — the result was ignored.
- `CRATE-MIB.txt` and the agent agree: enterprises 59999 (still a
  placeholder PEN), crateSystem .1 (count, running, version,
  hostname), crateContainerTable .2.1, crateNotifications .3.0. The
  file said 60117, with the scalars in another order and the table
  under .1.10; `CRATE-MIB::crateContainerRunning.0` named an OID nothing
  served. It gains conformance groups; `crateContainerMemKB` is a
  Gauge32; `crateContainerOOM` is gone (nothing detected it).
- The counts are of crate jails (the kernel's list, dying ones
  included): `crateContainerCount` and `crate_containers_total` all of
  them, `crateContainerRunning` and `crate_containers_running` those
  not dying. A foreign jail no longer counts; a dying one shows.
- crated's per-container series carry a `container` label (the
  container name) beside `name` (the kernel's jail name), for crate
  jails only; rctl and jls by their `CRATE_PATH_*` paths.

#### Added

- crateContainerTable: a row per crate jail, indexed by its jid — the
  container name, jid, state (running, dying), CPU % x 100 (it was the
  raw percent), memory in KB, the bytes a vnet jail's interfaces
  received and sent (read inside its network stack by a child attached
  to the jail: getifaddrs(3), no program in the jail needed), the time
  since its oldest process started, VNC / noVNC ports, GUI mode. Get,
  GetNext and GetBulk walk it (`MibView::build`: one sorted view).
- crateContainerStarted / crateContainerStopped as AgentX Notify PDUs
  (sysUpTime.0, snmpTrapOID.0, the name and jid); the master forwards
  them to its trap sinks. They were only logged. A jail that turns dying
  is stopped; the first collection after the agent starts sends none
  (a restart announced every running container).
- crate-snmpd(8): net-snmp as the master (base bsnmpd has no AgentX
  master; the `snmp_agentx.so` of the old example does not exist), the
  tree, a trap sink example.

## [1.1.112] — 2026-12-07

**`crate create` of a thin jail (`base/mode: host-ro`) works on FreeBSD
14.5. It extracted only `./etc ./var ./root ./tmp` from base.txz, and
14.5's `/root/.profile` and `/root/.cshrc` are hard links to `/.profile`
and `/.cshrc`, outside those: tar refused the links ("Hard-link target
'./.profile' does not exist") and every thin create — `examples/fetch-thin.yml`
among them — stopped at "unpack the writable layer into the jail
directory".**

#### Fixed

- The writable layer is extracted by leaving the host's userland out
  (`--exclude` of `./bin ./boot ./lib ./lib32 ./libexec ./rescue ./sbin
  ./usr ./sys`, `ThinJailPure::writableLayerTarArgv`) instead of naming
  the directories to take: the targets of such links come along (the
  root's dot files, COPYRIGHT, the empty mount points), and a directory
  some release's archive lacks cannot fail tar — one named but missing
  does, one excluded but missing does not.

## [1.1.111] — 2026-12-07

**Console logs (TODO §7): `/var/log/crate/<container>/console.log` per
container and `/var/log/crate/console.log` for crated, rotated by
newsyslog(8) or logrotate without a restart. `crate logs` and crated's
GET /logs looked for the container file, which nothing wrote: a detached
run (crated, `crate stack`, autostart) sent its command's output to
/dev/null. And SIGHUP — what newsyslog sends to a pid file — killed
crated started the rc.d way, leaving its pid file and sockets behind.**

#### Added

- `crate run` copies the command's stdout and stderr into
  `<logs>/<container>/console.log` (crate.yml `logs`, default
  /var/log/crate; directory 0750, file 0640) on their way to the
  terminal, between a start line (time, `.crate` or template, jid, pid)
  and an exit line (code, and why: a signal, a limit, run/timeout). A
  rootless run writes `/var/run/crate/<uid>/logs/<container>/console.log`
  in its per-user root. A restart appends. On a terminal the command
  gets a pseudo-terminal of its own (`ConsoleLog::Capture`: raw input
  relayed, the window size followed, ^C its own SIGINT) and still
  behaves as on one; otherwise two pipes keep stdout and stderr apart
  (`JailExec::execInJailStdio`; the privops path passes them to crated
  as they are).
- The writer follows a rotation by itself: before each write the path
  is compared with the open file (`ConsoleLogPure::rotated`); a file
  renamed away is replaced by a new one at the path (newsyslog,
  logrotate `create`), one truncated in place goes on at its new end
  (logrotate `copytruncate`). When a new file cannot be made the output
  goes on into the old one.
- `/usr/local/etc/newsyslog.conf.d/crate.conf` (from the `@sample`):
  crated's log with its pid file and SIGHUP, the containers' with `GN`
  (no signal needed); `/usr/local/share/crate/logrotate.crate` for
  logrotate instead.

#### Changed

- crated's default `log.file` is `/var/log/crate/console.log` (was
  /var/log/crated.log; an explicit setting is kept). Its directory is
  made at start; a log that is not a regular file is refused.
- crated reopens the log on SIGHUP (`service crated reload`; rc.d now
  has `reload`) and within a second of it being rotated away.

#### Fixed

- SIGHUP killed a daemonized crated (the default action): a newsyslog
  entry with its pid file, or `kill -HUP`, stopped the daemon.
- crated's GET /api/v1/containers/:name/logs built the path from the
  kernel's jail name (`web_pid4242`, or the jid for a root-path jail),
  which never named a log; it uses the container name, and a rootless
  jail's log in its owner's root.
- `crate logs <jid or kernel name>` finds the container's log;
  `crate logs -f` follows the log across a rotation (and a truncation)
  instead of reading the renamed file forever. The never-written
  stdout.log fallback is gone.

## [1.1.110] — 2026-12-07

**`cow:` and `base_container:` work (TODO §7). Both were parsed,
documented and did nothing: `cow` snapshotted the dataset the jail
directory lay in — the host's root, `zroot/ROOT/default@cow-*`, one per
run — and cloned it to `/cow-<hex>` on the host, where nothing used it;
`persistent` kept nothing; the unionfs overlay was a `jail-*` directory
beside the jail that `crate clean` swept while it ran; `base_container`
made a clone of the other jail that the new one never saw.**

#### Added

- `cow: {backend: zfs}` — the archive is extracted once into an image,
  `<pool>/crate/cow/<name>/img-<sha256:16>` (the pool of the jails
  directory; `canmount=noauto`, never mounted at boot), snapshotted
  `@img`. An ephemeral run is a ZFS clone of it, nothing is extracted
  (a second start took 8 s instead of 20 in the test VM), destroyed at
  the end. A new archive gets a new image; the previous one goes once
  nothing is cloned from it. Concurrent first runs wait for one image.
- `cow: {mode: persistent}` with zfs — `<pool>/crate/cow/<name>/state`,
  a clone of the image made on the first run, mounted on the jail
  directory for each run and kept: the container's changes are there on
  its next run. One run of it at a time (a second is refused). Once the
  state exists, a new archive gives the run its spec but not its tree —
  a warning names the `zfs destroy -r` that starts over. An existing
  encrypted `<pool>/crate` keeps images and states encrypted.
- `cow: {backend: unionfs}` — the extracted tree is the lower layer; the
  jail's writes go to `<jail directory>.cow` (ephemeral, removed at the
  end, flock'ed so that `crate clean` leaves it while the run lives) or
  `/var/db/crate/cow/<name>` (persistent, kept; its changes apply over
  every new archive's tree). Mounted with `copymode=transparent` right
  after the extraction, before the thin-jail directories, devfs and
  shares, which it used to cover; the upper layer's root takes the
  tree's owner and mode (a 0700 one locked the jail's user out of `/`).
- `base_container: {name: <jail>}` — the jail's root is a ZFS clone of a
  running jail's own dataset (by container name, kernel name or jid),
  snapshotted when the run starts; only the archive's spec is used. The
  clone and the snapshot are destroyed at the end; when the other jail
  ends first, its teardown promotes the clone, which outlives it. Same
  pool as the jails directory; not with `cow:` or `--warm-base`
  (`Spec::validate`, `crate run`).
- `crate clean` unmounts the persistent state a killed run left mounted,
  and keeps it; it leaves an ephemeral unionfs upper layer while the
  overlay of a killed run is still mounted, and reports an overlay on a
  run's dataset as something mounted on it.

#### Changed

- The cold path reads `+CRATE.SPEC` — and, for a thin jail, `+CRATE.THIN`
  — from the archive before it makes the root file system
  (`tar -xqf <file.crate> ./+CRATE.SPEC`, into a private directory
  removed right after), not from the extracted tree. A persistent state
  or another jail's clone is a tree that jail's root wrote: a rewritten
  manifest there would have mounted host directories of its choosing.
  The thin-jail manifest is read only when the spec says `host-ro`.
- `crate validate`'s `cow:` warnings say what cow does now; it warns that
  `base_container` uses only the archive's spec.
- Cow and base_container runs refuse a rootless run, `zfs_enable: false`
  and a jails directory off ZFS up front (`CowPure::whyNoZfsRootfs`), as
  unionfs already refused a rootless run — now before anything is
  mounted.

## [1.1.109] — 2026-12-07

**A plain `crate run` gets a ZFS dataset of its own (TODO §7). Its
jail was a directory, so `crate backup`, `replicate`, `snapshot` and
`template warm` refused it (since 1.1.72; before, they took the dataset
the directory lay in — the host's root), and the first warm template
needed a jail that already ran from one. Two features still worked on
the host's root: `limits/disk_quota` set a refquota on it that stayed
after the run, and crated's snapshot endpoints snapshotted it and
destroyed its snapshots.**

#### Changed

- Root's `crate run -f` creates `<dataset of the jails
  directory>/jail-<name>-<hex>` — the name a `--warm-base` run gives its
  clone — mounted on the jail directory, with crate.yml's
  `zfs_options` (`-o compress=lz4 -o atime=off` by default), and
  extracts the crate into it. At the end the dataset goes with its
  snapshots (`WarmRun::destroyClone`, the warm clone's teardown of
  1.1.106): a template warmed from the running jail without `--promote`
  is promoted first, so that it outlives it. A rootless run, a jails
  directory that is not on ZFS and a failed `zfs create` (a warning)
  keep the plain directory.
- crate.yml's `zfs_enable` — parsed, documented as "Enable ZFS
  integration" and used by nothing — now says whether a run gets the
  dataset; the default is true. `zfs_options` is used for it, and is
  checked (`RunDatasetPure::parseZfsOptions`): only `-o
  <property>=<value>` pairs, not `mountpoint` / `canmount`; anything
  else stops the run before it creates anything.

#### Fixed

- `limits/disk_quota` set the refquota on the dataset the jail
  directory lay in — `zroot/ROOT/default`, the host's root, on a default
  install — and it stayed there after the run (`RunJail::applyDiskQuota`
  used `getZfsDataset`). It goes on the jail's own dataset; a jail
  without one gets a warning and no quota.
- crated's `GET/POST /api/v1/containers/:name/snapshots` and `DELETE
  …/snapshots/:snap` took the same containing dataset: a POST for a
  plain jail snapshotted the host's root, a DELETE destroyed the host
  root's snapshot of that name. They take the jail's own dataset, and
  answer 404 for a jail without one.
- `crate clean` destroys the dataset a killed plain run left, as it does
  a killed warm run's clone (1.1.106). Both are recognised by name and
  by mountpoint — the jail directory — no longer by a `@warmrun-*`
  origin: a `jail-*` directory a rootless user makes in their own root
  named, by name alone, the dataset of root's run with that name
  (`WarmPure::isRunDataset`). A run's `@warmrun-*` origin snapshot is
  destroyed with it, any other origin is not
  (`WarmPure::runOriginSnapshot`).
- The teardown no longer promotes a clone that lies under the jail's
  own dataset (a `cow:` clone): `zfs destroy -r` takes it along
  (`WarmPure::runCloneHeir`).
- A networked jail's dataset stayed mounted after the run: the jail,
  removed, stays dying while its TCP connections linger in TIME_WAIT
  (2*MSL, a minute by default) and keeps its root vnode, so the unmount
  of `zfs destroy` was EBUSY — for a `--warm-base` clone since 1.1.73.
  The unmount is now forced (`zfs destroy -r -f`) when, and only when, a
  dying jail rooted at the dataset is what holds it: no live jail is
  rooted there and nothing is mounted inside
  (`WarmPure::heldOnlyByDyingJail`).
- A `--warm-base` run left its jail directory, the clone's mount point,
  behind (empty; `crate clean` removed it later). It is removed with the
  clone.

#### Notes

- `cow:` and `base_container:` still do nothing (TODO §7), but their
  clone is now a child of the jail's dataset and goes with it, where it
  was a child of the host's root, with a snapshot of it, on every run.
- A rootless run's jail stays a directory (TODO §7, LOW).

## [1.1.108] — 2026-12-07

**`dns_filter` works (TODO §7). It wrote an unbound.conf and pointed the
jail's resolv.conf at 127.0.0.1, but nothing installed or started
unbound: a container with `dns_filter` — `examples/chromium-privacy.yml`
among them — had no DNS at all. And `dns_filter/allow` was parsed and
never used.**

#### Fixed

- `crate create` installs the `unbound` package for a spec with
  `dns_filter` and `options/net` (`Spec::preprocess`), unless
  `pkg/install` or `pkg/add` already has it
  (`DnsFilterPure::specInstallsUnbound` — an offline build adds the
  package file itself).
- `crate run` starts unbound in the jail before the services, and only
  then points resolv.conf at 127.0.0.1. It is started directly, not
  through its rc script, which first runs `unbound-anchor` as `su -m
  unbound` — a DNSSEC trust anchor fetched over the DNS the jail does
  not have yet, and su, PAM and ps in a trimmed jail; forwarding needs
  none of it. A crate made before 1.1.108 has no unbound: `crate run`
  says so and stops instead of leaving the jail without DNS.
- unbound forwards to the resolver the network set-up gave the jail
  (its resolv.conf at that point: the host's, the local_unbound
  forwarder of 1.1.83, or DHCP's), never to a loopback address. It
  forwarded to the host's first nameserver, which on a host with
  local_unbound is 127.0.0.1 — unbound itself, inside the jail.
- `dns_filter/allow` names are `transparent` zones, so they resolve
  under a blocked domain; an allow of the very domain a block names
  wins (unbound refuses a duplicate zone). `redirect_blocked` with an
  IPv6 address answers AAAA.
- Patterns are validated (`DnsFilterPure::validatePattern`: a domain or
  `*.domain`, nothing that could leave the quotes of unbound.conf), and
  so is `redirect_blocked`.
- crate.5 (DNS filtering).

## [1.1.107] — 2026-12-07

**`crate gui focus` works (TODO §7), and `tile` / `resize` with it.
They looked the Xephyr window up with `xdotool search --pid`, and
Xephyr sets no `_NET_WM_PID`: every nested session failed with "find
Xephyr window failed", whatever the target. And a jid — what the usage
text offers as a target — was taken for a display number or the pid of
the owning `crate run`, so it found nothing or another session.**

#### Fixed

- `gui focus`, `tile` and `resize` find a nested session's window by
  its name, "Xephyr on :N.0" (`RunGuiPure::xephyrWindowNamePattern`,
  anchored so :1 is not :14), when the pid finds nothing. `focus` raises
  the window and gives it the input focus where no window manager
  supports `_NET_ACTIVE_WINDOW` (xdotool's `windowactivate` refuses
  then).
- One target lookup for every `crate gui` subcommand
  (`RunGuiPure::findGuiTarget`): the jail's name, the container name, a
  jid, `:N` for display N, then — for a number no jail has as its jid —
  the display number and the owning `crate run`'s pid. A container name
  that two sessions share is refused with both jail names instead of
  the first one the registry held (crated's `GET
  /api/v1/containers/{name}/gui` answers 409 then); the "jail-<name>"
  pass, dead since 1.1.70, is gone.
- The GUI registry keeps the jail's directory (an optional 9th field;
  the 8th is "-" when there is no X authority file), which is how a jid
  finds the session of a root-path jail the kernel names by its jid.
- crate.5 (`gui` targets and the window lookup), `crate gui --help`.

## [1.1.106] — 2026-12-06

**A `--warm-base` run no longer leaves its ZFS clone behind, and the
healthcheck runs as one user with one retry count (TODO §7) — and
works at all in a trimmed crate. The run's clone went with a plain
`zfs destroy`, which ZFS refuses while the clone has snapshots — and a
`crate backup`, `replicate`, `snapshot create` or `template warm` of
the running jail makes one: the clone
stayed mounted on the jail directory, the template's @warmrun-*
snapshot stayed pinned, and `crate clean` could only report the mount
point. The healthcheck at start-up ran as the operator (root for a
root operator), the background monitor as the run user (`crate`), so a
check that needed root passed at start and failed afterwards; the
start-up also made `retries` + 1 attempts where the monitor gave up
after `retries`. And the probe runs behind timeout(1), which `crate
create` never kept: on FreeBSD 14.5 every check of a trimmed crate
failed, whoever ran it.**

#### Fixed

- The run's teardown (`WarmRun::destroyClone`, shared with `crate
  clean`) promotes a dataset cloned from one of the clone's snapshots —
  a template warmed from the running jail without `--promote` — so that
  it outlives the run (`WarmPure::runCloneHeir`: a clone of the newest
  snapshot that has one; promoting it moves the older snapshots too),
  then destroys the clone with `zfs destroy -r`, listing the snapshots
  that go with it. The template's @warmrun-* snapshot is destroyed as
  before, or kept when a promoted dataset is now cloned from it.
- `crate clean` destroys the clone of a `--warm-base` run that was
  killed before its teardown, and the emptied directory: the dataset `<dataset of the jails
  directory>/jail-<name>-<hex>` of an orphaned directory, mounted there
  or not, cloned from a `@warmrun-*` snapshot (`WarmPure::isRunClone`;
  one `zfs list -d 1` per jails directory, `parseNameOrigin`). One with
  file systems still mounted inside (the killed run's devfs, shares) is
  reported and left, as `rmdirHier` does; any other dataset mounted on
  a jail directory is still only reported.
- The healthcheck at start-up runs as the run user, like the background
  monitor; `run/user: root` is the way to a check that needs root.
  Both mark the container unhealthy after `retries` consecutive
  failures (`RunPure::healthcheckFailureLimit`, 0 counts as 1). The
  monitor continues from the start-up verdict instead of waiting
  `start_period` a second time and repeating the verdict on the status
  channel.
- A healthcheck probe runs behind `timeout -k 10` (`RunPure::
  healthcheckArgv`, the `run/timeout` prefix): without -k a probe that
  ignored SIGTERM held the check — and the start-up — forever.
- `crate create` keeps timeout(1) when the spec has a healthcheck with a
  timeout (the default is 5 s) or a `run/timeout`: it was never kept, so
  in a trimmed crate every healthcheck probe failed ("jexec: execvp:
  /usr/bin/timeout: No such file or directory") and a `run/timeout`
  command could not start. A crate made before 1.1.106 has to be made
  again.
- `base/keep` of a symbolic link keeps its target too
  (`Util::Fs::linkTargetInTree`, up to 8 hops, never above the tree's
  root): on FreeBSD 14 /usr/bin/timeout is a link to ../../bin/timeout,
  and only the dangling link was kept.
- crate.5: `clean`, `template warm` (what happens to a run's clone and
  a template warmed from it), `healthcheck` ("runs as root" was not
  true under rootless nor for the monitor), `healthcheck/timeout`,
  `healthcheck/retries`.
- TODO: the run snapshot's name, which has one-second resolution (two
  runs of one template in the same second collide), as LOW.

## [1.1.105] — 2026-12-06

**`crate throttle` works on crate's jails, and `crate run` cleans up
after a hang-up or a `kill` (TODO §7). Throttle bound its dummynet pipes
to the jail's IPv4 address from jls, which is empty for a vnet jail —
every networked crate jail — so it refused them all ("has no usable
IPv4 address"). It now binds on the host half of the jail's epair.
`crate run` had no SIGHUP handler: a dropped ssh session killed it
outright, with no teardown, and the jail, its epair, rules and leases
stayed. And on the root path a SIGTERM to `crate run` was not passed to
the command in the jail: `kill <pid>` waited until the command ended by
itself.**

#### Fixed

- `crate throttle` on a vnet jail: the host halves of its epairs
  (`ThrottlePure::hostEpairsFromJailIfaces` from `ifconfig -l` in the
  jail, each checked on the host: `epair<N>a` present, `epair<N>b` not)
  get `in recv` (egress) / `out xmit` (ingress) bind rules
  (`buildBindIfaceArgv`); a jail with an address in jls keeps the
  address rules. A bridge-mode jail's epair is a bridge member, which
  ipfw sees with `net.link.bridge.ipfw=1`.
- `crate run` handles SIGHUP like SIGINT / SIGTERM — the teardown runs —
  unless SIGHUP came in ignored (`nohup crate run` still outlives the
  terminal).
- The root path's in-jail command gets the SIGTERM `crate run` received
  (a terminal's SIGINT / SIGHUP reach it as part of the process group),
  and the wait after a signal is bounded as on the rootless path: a
  command that ignores it is reported as killed after 5 s and the
  teardown removes the jail with it.
- TODO: what throttle leaves (the interface names come from inside the
  jail; pipe / rule ids end at jid 4999) as LOW; a LOW line about
  `crate console` joining its words, fixed in 1.1.101, is gone.
- Checked on FreeBSD 14.5 (NAT jail): 1.1.104 refused `crate throttle`;
  1.1.105 binds `out xmit epair0a` / `in recv epair0a`, 30 pings go
  through both pipes, 2 MiB sent from the jail take 9 s at `--egress
  2Mbit/s` and under 1 s without, `--show` and `--clear` work. A SIGTERM
  or SIGHUP to a root `crate run` left it waiting / the jail and its
  epair behind; now the jail and the epair are gone within the 15 s
  checked, and SIGHUP under nohup is still ignored.

---

## [1.1.104] — 2026-12-06

**`crate stack` pool addresses are leases (TODO §4). The stack picked
its members' addresses in memory, so two stacks on one subnet — or a
stack and `crate run`'s `network: auto` — handed out the same address.
Every address a member holds, from the pool or its own static one, is
now a lease in the file `network: auto` uses
(/var/run/crate/network-leases.txt, `stack.<id>.<member>`), taken under
its lock: a second stack draws the next free address, `network: auto`
skips the stack's, and a static address another lease holds stops
`stack up`. A member keeps its address when the stack is brought up
again; `stack down` gives the stack's addresses back.**

#### Fixed

- `IpAllocPure::allocateInRange` / `reserveExact` / `releasePrefix`
  (pure, unit-tested) and NetworkLease's wrappers that run them under
  the lease file's flock; `allocateIpPool` draws from the pool range
  through them (the gateway skipped), `stack up` reserves the static
  addresses first, `stack down` releases `stack.<id>.*`. `<id>` is 8
  hex digits of the SHA-256 of the stack file's absolute path
  (`StackPure::leaseName` / `leaseMember`).
- `crate clean` keeps a stack member's lease while a container of that
  name runs (its jail directory `jail-<member>-<hex>`); it released
  every lease not keyed by a live jail directory.
- The IPv4 lease name limit (`NameLimits::kLeaseName`) is the stack
  key's now, one character longer than a run's; the IPv6 file, which
  holds runs' keys only, keeps the run's (`kRunLeaseName`).
- crate.5: the stack pool's leases.
- Checked on FreeBSD 14.5 with two stacks on 10.78.0.0/24, one pool
  member each: 1.1.103 gave both 10.78.0.2, 1.1.104 gives 10.78.0.2 and
  10.78.0.3, records `stack.<id>.a1` / `stack.<id>.b1`, `crate clean`
  keeps them while the members run and releases a stack lease whose
  member does not, `stack down a.yml` releases a's lease only, and a
  member whose static address another lease holds stops `stack up`
  before anything starts.

---

## [1.1.103] — 2026-12-06

**`crate stack` (TODO §4). A member's variables — the secrets read
from `vars/<K>/from_file` among them — went into the argv of its
`crate run`, a process that lives as long as the container: every local
user saw them in ps(1). They come on a descriptor now (`crate run
--vars-fd`). A member without variables kept `${WEB_IP:-10.77.0.6}`
literal in the stack's view of its network, so `stack up` failed after
the bridge and the DNS were up ("address contains an invalid
character"). And members were found by the kernel name
"<name>_pid<N>" only: a jail the kernel named by its jid showed as
stopped and was neither stopped nor reached by `stack exec`, while
another user's jail of that name matched.**

#### Fixed

- `crate run --vars-fd N` reads `KEY=VALUE` pairs, each NUL-terminated
  (StatusPure::encodeVars / decodeVars: a value may span lines, a key
  is an identifier, at most 1 MiB), from an inherited descriptor; a
  `--var` on the command line wins. `crate stack up` writes the
  member's variables to a temporary file that is mode 0600 and unlinked
  before anything is written, and hands it over as fd 4
  (StatusFd::spawnCrateRun: the status pipe and this descriptor are
  moved to fds >= 10 first, so neither dup2 overwrites the other).
- `StackSpec::netInfo` substitutes the member's variables always, as
  `crate run`'s parser does: with none given, `${KEY:-default}` takes
  its default (it was skipped with an empty map).
- `crate stack status / down / exec` find a member with
  `RunPure::jailIsContainer`: a crate jail of the caller whose container
  name — the kernel name, or the jail directory for a jail named by its
  jid — is the member's. Another user's jail of that name is no longer
  a member.
- `crate stack exec <file> <name> -- <cmd>`, the form the usage text
  shows, was refused ("unsupported long option '--'"): after the member
  name every word is the command's now, options with a dash included,
  and a `--` before it is skipped.
- root's in-jail exec (JailExec, the path of `crate stack exec` and
  others without crated) says why it could not run a command —
  `crate: <path>: <reason>` from execve(2), `crate: cannot switch to
  user <name> in the jail` — as crated's exec_in_jail does since 1.1.101;
  it exited 127 / 124 with nothing printed.
- crate.5: `--vars-fd`, and how a stack passes its variables.
- Checked on FreeBSD 14.5 with a two-member stack (a `from_file` secret
  on one, `ip: "${WEB_IP:-10.77.0.6}/24"` and no variables on the
  other), each failing on 1.1.102: `stack up` succeeds and both members
  have `10.77.0.5 db` / `10.77.0.6 web` in /etc/hosts (1.1.102: "address
  contains an invalid character"); the member's `crate run` shows
  `--vars-fd 4` and no secret in ps, and the secret reaches the jail
  (its command runs `sleep 901`); with the jails named by their jids
  `stack status` shows both running, `stack exec … -- /bin/cat -u
  /etc/hosts` and the form without `--` run, and `stack down` stops
  both.

---

## [1.1.102] — 2026-12-06

**`crate create` and RCTL limits, checked on FreeBSD 14.5 (TODO §5).
`crate create` of a spec with packages failed since 1.1.69: the image
keeps pkg by default since then, and the build ran ldd(1) on every ELF
under /usr/local — pkg's own statically linked pkg-static included,
which ldd refuses. `pkg/keep-pkg: false` could not get around it: the
hand-written Spec copy dropped the key. And a limit only worked for
some resources: crate wrote every rctl rule with action `deny`, which
the kernel refuses for the I/O rates and for cputime / wallclock, the
spec accepted 25 resources and set_rctl 15, and `pcpu` stopped at 100
(one core) — so `limits: {writebps: …}`, `crate retune --rctl
writebps=2M` (the example in its own usage text) and the control
socket's PATCH readbps / writebps never set anything. Also `crate
validate` / `create` checked the spec before crate.yml's named networks
and default_bridge were filled in, so crate.5's own named-network
example was refused.**

#### Fixed

- Static ELF files get no ldd: `Util::Fs::elfLinkage` reads the program
  headers (no PT_DYNAMIC = statically linked, no dependencies) and
  `crate create` skips ldd for those — pkg-static, Go programs and
  other static binaries in a package no longer fail the build.
- `pkg/keep-pkg: false` is honoured: Spec's copy constructor is
  `= default` now, the optional sections are `ClonePtr` (a unique_ptr
  that copies what it points to). The hand-written one listed every
  member and missed this one; `preprocess()` returns a copy, so
  createCrate never saw the key.
- One RCTL key list and value format (`RetunePure`) for the spec's
  `limits`, set_rctl / clear_rctl, `crate retune`, the control socket's
  PATCH and crated.conf's `rctl_umbrella`: all 25 rctl(8) resources —
  cputime, wallclock, coredumpsize, pseudoterminals, msgqqueued,
  msgqsize, nmsgq, nsem, nsemop and nshm were missing from the privops
  list, so they passed `crate validate` and failed the run with a 400.
  `crate validate` checks the values too now (it checked the names
  only). The list's "cpuset" is gone: no rctl resource.
- The rctl action per resource (`RetunePure::rctlAction`): `throttle`
  for readbps / writebps / readiops / writeiops, `sigkill` for cputime /
  wallclock (rctl(8) refuses `deny` for those six: "Operation not
  supported"), `deny` for the rest — in `crate run`, `crate retune`
  (set and `--clear`), set_rctl / clear_rctl, the loginclass umbrella
  rules and the control socket's PATCH.
- `pcpu` takes up to 102400 — percent of ONE core, so 200 is two
  (rctl took 1000 on a 4-CPU 14.5); 0..100 refused anything past one
  core.
- `crate create`, profile builds, `crate stack up` and `crate validate`
  check the spec after `preprocess()`, which fills in crate.yml's
  named networks and default_bridge: crate.5's `network: external` +
  `ip:` example ("ip with static address is not valid with mode=nat")
  and a `mode: bridge` that relies on default_bridge ("requires
  'bridge' field") are accepted. A spec with `inbound-tcp` on a named
  network that is a bridge is refused now — bridge mode ignored it.
- `rctl -l jail:<jid>` is `rctl jail:<jid>` now (run_jail.cpp,
  lifecycle.cpp, doctor.cpp): `-l` takes process subjects only, and for
  a jail FreeBSD answers "Operation not supported" — so the check after
  a root run's limits always warned "cannot verify RCTL rules", and
  wasKilledByRctl, the usage percentage, lifecycle's limits and
  `crate doctor`'s rule count never saw a rule.
- `crate retune <target> --clear KEY` alone is accepted (the usage
  text's own example was refused: "at least one --rctl KEY=VALUE pair is
  required").
- Usage text of `crate retune`, crate.5's Resource limits (value
  formats and the action per resource).
- Checked on FreeBSD 14.5 (with `kern.racct.enable=1`), each failing
  before: `crate create` with a package (a local pkg-2.9.2.pkg) — with
  the default keep-pkg the image has pkg-static and the package
  database, with `keep-pkg: false` neither; a spec with writebps,
  readiops, cputime, wallclock, nsem, `pcpu: 200` and memoryuse gets
  all seven rules with their actions, run as root with crated, as a
  rootless user and as root without crated; `crate retune` sets
  writebps (throttle) and `pcpu=300`, and `--clear writebps` alone
  removes it; `crate validate` accepts crate.5's named-network example
  and a bridge spec relying on default_bridge.

---

## [1.1.101] — 2026-12-06

**`crate console NAME command arg ...` ran nothing: the parser joined the
command and its arguments with spaces into one string, and jexec(8) on
root's path and crated's exec_in_jail under rootless both execute that
string as ONE program path — `crate console web /bin/ls /etc` looked for
a file called "/bin/ls /etc". Each word is its own argument now. And
under rootless a command that could not be executed failed silently
(exit status 1, nothing on the terminal); crated now writes the reason
to the caller's stderr, as jexec does for root.**

#### Fixed

- `crate console`: `Args::consoleCmd` is a word list
  (`cli/args.cpp`), and `RunPure::consoleArgv` builds what runs in the
  jail: the command's words, then the ones after `--` verbatim (they
  may start with a dash, which the option parser would take for its own:
  `crate console web -- /sbin/sysctl -n kern.securelevel`); with
  neither, `/usr/bin/login -f <user>` as before. A command given only
  after `--` is now the command — it used to be appended to
  `login -f <user>`. Usage text, `crate.5` and the README pair show the
  argument forms.
- crated's exec_in_jail child said nothing when it could not go on: it
  now writes `crate: <path>: <reason>` when execve(2) fails
  (`PrivOpsPure::execFailureText` — one string literal per errno, so the
  child of the multi-threaded daemon needs no allocation or locale),
  `crate: cannot enter jail <jid>` and `crate: cannot switch to user
  <name> in the jail` before the exit codes it already had (127, 126,
  124). The messages are built before the fork; the child only
  write(2)s them.
- Checked on FreeBSD 14.5: as root, `crate console <jid> /bin/ls /etc`
  and `-- /bin/ls -d /etc` run (1.1.100: "jexec: execvp: /bin/ls /etc:
  No such file or directory"); as a rootless user, `/bin/ls /` and
  `-- /bin/ls -d /etc /bin` run, `/bin/nosuch arg` prints
  "crate: /bin/nosuch: No such file or directory" and `/etc` "crate:
  /etc: Permission denied" (both exit 1 with nothing printed before).

---

## [1.1.100] — 2026-12-06

**Two fixes for jails created through crated's privops socket. FreeBSD
numbers jails up to 999999 and does not reuse a number until a reboot,
but the privops validators and the jid owner registry stopped at 65535:
on a host that had created that many jails since boot, every jid verb of
a rootless run was refused, and the registry row crated had written for
such a jail kept crated from starting again — after a reboot too, the
file is in /var/db/crate. And crate.yml's `securelevel` / `children_max`
defaults (1.1.46) never reached a jail created through privops: rootless
runs, and root runs on a host with crated, got the kernel's defaults.**

#### Fixed

- jids up to JAIL_MAX: `PrivOpsPure::kMaxJid` (999999) and
  `PrivOpsPure::validateJid` for the six jid verbs that said "jid: out of
  range (1..65535)" — query_jail_rctl, signal_jail, set_jail_cpuset,
  exec_in_jail, acquire_fw_lease, release_fw_lease.
  `JidOwnerRegistryPure::parse` takes the same range, so this crated
  starts on a `jid_owners.tsv` an older one wrote. Seen on FreeBSD 14.5
  with 1.1.99: a row for jid 70000 and crated exits with
  "jid_owner_registry: …: line 1: jid must be 1..65535".
  (`fw_leases.tsv` had the same bound, fixed in 1.1.83.)
- crate.yml `securelevel` / `children_max` on the privops path:
  `run.cpp` resolves the effective values before the jail is created
  (`RunPure::effectiveJailLimit`: the spec's, else crate.yml's, else the
  kernel's) and hands them to `RunJail::createJail` (`JailLimits`), whose
  create_jail `parameters` carried spec.* only; the direct path's
  post-create `jail -m` uses the same list (`RunPure::jailLimitParams`).
  Seen on 14.5 with 1.1.99: `securelevel: 2` and `children_max: 3` in
  crate.yml, a rootless jail with securelevel -1 and children.max 0.
- Checked on 14.5 after the fix, with the kernel's jid counter moved
  past 65600 first: a rootless run got jid 65601 with securelevel 2 and
  children.max 3 (acquire_fw_lease, `crate console` through exec_in_jail,
  release_fw_lease and destroy_jail all passed), crated restarted on the
  registry row and kept it, and root runs with and without crated got
  the same two values.
- TODO §1 still listed "rootless NAT counts bridge jails as users of the
  shared NAT rule": 1.1.83 fixed that (the lease replies carry
  `nat_users`, the leases that hold a slot); the item is gone.

---

## [1.1.99] — 2026-12-06

**The WebSocket console can serve TLS (TODO §2). Its handshake carries
an admin token that opens a root shell in a container, and it had only
cleartext — the docs since 1.1.92 said to keep it on loopback and tunnel
in. `console_ws.tls: true` now serves `wss://` with the HTTP listener's
`tls.cert` / `tls.key` (TLS 1.2 or later), and with `tls.ca` requires a
client certificate signed by it, as the HTTP listener does. It is off by
default, so existing `ws://` clients keep working; a cleartext console
on a non-loopback address still gets the start-up warning.**

#### Added

- `console_ws.tls` (`daemon/config.{h,cpp}`; `console_ws.tls: true`
  without `tls.cert` / `tls.key` is a start-up error —
  `WsPure::checkConsoleTls`). A certificate or key that does not load
  keeps the console from starting, with the OpenSSL reason in the log.
- `daemon/ws_console.cpp`: a connection is a `Conn` (the socket, or the
  socket in TLS). Until the client has authenticated the socket is
  non-blocking and every wait — the TLS handshake (`tlsAccept`) and the
  header — is a `poll()` bounded by the same 15 s deadline, so a TLS
  record trickled in byte by byte cannot hold `SSL_read()` / the
  handshake past it; the session then runs on a blocking socket as
  before, reading bytes TLS has already decrypted (`SSL_pending`) that
  `select()` cannot see. Refusals before the handshake (too many
  sessions / pending handshakes) close the connection instead of writing
  cleartext to a TLS client.
- `crated.8`, the README pair, `docs/trust-model{,.uk}.md`,
  `crated.conf.sample` (which had no `console_ws` block).

---

## [1.1.98] — 2026-12-06

**A tenant's private devfs ruleset is deleted once its jail has ended,
and crated keeps its record of whose sets are whose across a restart
(TODO §2, LOW). A tenant has no verb to delete its set, so every tenant
set stayed — holding rules, so counted as taken — until reboot; and the
claims lived in crated's memory only, so after a restart every earlier
set read as root's until reboot too.**

#### Fixed

- crated deletes the sets of jails that have ended: on every successful
  `apply_devfs_rules` (so every `crate run` sweeps the ones before it),
  when a lookup finds a claim whose mount is gone, and at start-up
  (`DevfsClaimsPure::sweepDead`). Only sets crated itself filled are in
  that table.
- The claims are kept in `/var/db/crate/devfs_claims.tsv` (written
  atomically after each change, best-effort like the other registries)
  and loaded at start-up, so a live jail keeps its number across a crated
  restart (`DevfsClaimsPure::serialize` / `parse`).

#### Notes

- TODO's "the jid/path registry is written after `jail -c` returns, so
  the new jail is unowned meanwhile (bootstrap Allow)" is dropped: since
  1.1.86 an unknown jid or name is denied in per-user mode and an unknown
  path is held to the caller's own slice, so another tenant cannot act on
  the new jail in that window; single-trust mode allows it by design.

---

## [1.1.97] — 2026-12-05

**Three small fixes from TODO §2 (LOW): the root path no longer empties
another live root run's devfs ruleset and deletes its own at teardown;
one client can no longer hold every HTTP stream slot; the ws-console
listener stops without relying on `shutdown()` waking `accept()`.**

#### Fixed

- **Root-path devfs ruleset:** a `crate run` as root without crated took
  `10000 + pid % 50000` unchecked and `delset` it before filling — two
  live root runs whose pids differ by 50000 shared a set, and the second
  emptied the first's (kern.pid_max is 99999). It now takes the first
  *empty* set from that number (`DevicesPure::pickEmptyRuleset`, at most
  32; a probe that fails counts as in use) and deletes it at teardown,
  after the jail is gone — before, nobody deleted it, so sets piled up
  until reboot.
- **HTTP streams:** the cap of 8 log-follow + stats-SSE streams was per
  daemon, so one viewer token could hold all of them. A client — its
  bearer token, the unix socket, or its address — now holds at most 4
  (`RoutesPure::StreamSlots`); the daemon cap stays 8.
- **ws-console stop:** the listener thread waits in `poll()` with a 1 s
  timeout instead of in `accept()`, on a non-blocking socket, so
  `WsConsole::stop` is seen even where `shutdown(2)` does not wake a
  blocked `accept()`; a connection reset between `poll()` and `accept()`
  no longer blocks it either. Client sockets stay blocking (`accept4()`
  without `SOCK_NONBLOCK`).
- **privops and control-socket accept loops:** `ECONNABORTED` — what
  FreeBSD's `accept(2)` returns when a client resets a connection still
  in the queue — fell through to `break` and ended the loop for good:
  every privops verb (or that control socket) then failed until crated
  was restarted. It is retried now, and the wake-up of `stop()`'s
  `shutdown(2)` no longer logs "accept failed" on every stop (noise that
  became visible once 1.1.96 sent crated's stderr to `log.file`).

---

## [1.1.96] — 2026-12-05

**crated's main API on the unix socket accepts connections again — it
never did with the cpp-httplib this port builds against — and a
daemonized crated writes its diagnostics to `log.file` instead of
`/dev/null`, which is what had hidden that. Plus small privops / daemon
hardening from TODO §2 (LOW) and two `jls` parsing bugs in the metrics
exporters.**

#### Fixed

- **Main-API unix socket:** crated bound `listen.unix` with port 0;
  cpp-httplib's `bind_internal` then asks `getsockname()` for the port,
  finds neither AF_INET nor AF_INET6, logs "UnsupportedAddressFamily"
  and returns -1 — after `bind(2)` had created the socket file. So the
  socket existed (0700, from the umask; the configured owner/group/mode
  were never applied) and nothing accepted on it; the same check failed
  `listen(path, 0)` before 1.1.55. A non-zero port (ignored for
  AF_UNIX) fixes it: on FreeBSD 14.5 the socket now gets its configured
  mode and `GET /api/v1/host` over it answers 200.
- **`crate_containers_running` and per-container metrics:** the
  exporter compared `jls -q … dying` with `"0"`, but FreeBSD 14 prints
  boolean parameters as `false` / `true` — no jail counted as running,
  and the per-container RCTL series were never emitted
  (`MetricsPure::jlsFlagIsFalse`). `crate-snmpd` had the same test
  (every jail reported as state 3) and hard-coded `/usr/sbin/jls` and
  `/usr/bin/rctl`; it uses `CRATE_PATH_JLS` / `CRATE_PATH_RCTL` now.

- **crated's own log:** `log.file` (default `/var/log/crated.log`) was
  parsed and used nowhere, and `daemonize()` pointed stdout/stderr at
  `/dev/null` — so crated started by rc.d dropped every warning it
  printed (an over-loose socket mode, a registry that failed to load,
  the full text of a failed privops verb). They are appended to
  `log.file` now (0640; `/dev/null` remains the fallback when it cannot
  be opened). Found while checking the privops socket-mode warning
  below on FreeBSD 14.5.

- **Owner registry, stale rows:** `JidOwnerRegistry::lookupByPath`
  answered from rows of jails that were gone (byJid / byName already
  dropped those), and `lookupByName` gave up at a stale first row —
  "unknown" instead of the live jail of the same name further on. Both
  now drop stale matches and look again. An owner's own teardown inside
  its slice still passes: an unknown path falls back to the caller's
  prefix in `checkOwnedPath`.
- **Host paths in privops errors:** a handler's 5xx text is the failed
  command's argv and stderr, and can name host paths. For a per-user
  tenant crated now replaces every absolute path outside the caller's
  slice, home and the system command directories with `<path>`
  (`PrivOpsWirePure::redactForeignPaths`) and logs the full text itself.
- **privops socket mode:** `privops_socket_mode` / `privops.mode` are
  parsed like `listen.unix_mode` (`"660"`, `"0660"`, `"0o660"`, at most
  07777 — `std::stoul` took trailing junk and any size), and crated warns
  at start-up when the mode is looser than 0660, as it does for the main
  socket.
- **SpecRegistry path cache:** `effectivePath()` cached the path in a
  plain static string plus a flag, which crated's first concurrent
  start / restart handlers could race on; it is a function-local static
  with an initializer now (initialized once, thread-safely).
- **`tls.require_client_cert`** was parsed and used nowhere, while
  cpp-httplib requires a client certificate whenever `tls.ca` is set.
  `require_client_cert: true` without `tls.ca` (read as mTLS, but no
  client was verified) is now a start-up error, and a `tls.ca` without
  the flag gets a note that certificates are mandatory. `auth.h` no
  longer claims an mTLS CN check — the certificate is a transport gate
  only (`crated.8`, `crated.conf.sample`).

---

## [1.1.95] — 2026-12-05

**A privops request that announces descriptors and never sends them no
longer holds a listener slot forever (TODO §2). Since 1.1.74 crated
waits, with a 30 s deadline, until the request's header and data are
queued before handing the socket to `nvlist_recv`, which itself waits
without one. libnv sends the descriptors after the data as an
`SCM_RIGHTS` message that carries one dummy data byte, and that byte was
not counted: a request whose header announced a descriptor passed the
wait and then hung in `nvlist_recv` → `fd_recv` (`select()` with no
timeout). The per-uid cap kept one uid to 16 of the 64 slots; a few uids
of one tenant could take them all. The wait now includes the carrier
byte, so such a request gets 408 at the deadline.**

#### Fixed

- `PrivOpsNvPure::requestStreamBytes` counts the descriptor message's
  carrier byte when the header announces descriptors (one libnv fd
  package holds far more than the 3 a request may carry; a
  `static_assert` guards that).
- A plain byte sent in place of the `SCM_RIGHTS` message reaches
  `nvlist_recv`, which rejects it at once (400) rather than waiting.

---

## [1.1.94] — 2026-12-05

**Restart checks the pool of the container it actually runs (TODO §2).
`POST …/restart` on a control socket and on the HTTP API gated the pool
by the jail's *kernel* name, but chose the `.crate` to run by the
*container* name, which `RunPure::containerNameOfJail` takes from the
jail directory when the kernel name does not carry it. A privops tenant
could create a jail `name=alice-x path=/var/run/crate/<uid>/jail-bob-db-deadbeef`;
alice's pool socket then restarted `alice-x`, and bob's `.crate` ran as
root, recorded for alice. Both names must now be in the caller's pools.**

#### Fixed

- `daemon/control_socket.cpp` `handleRestart` refuses (403) a container
  name outside the socket's pools (`ControlSocketPure::restartTargetVisible`,
  unit-tested with the scenario above through the real
  `containerNameOfJail`).
- `daemon/routes.cpp` restart checks the token against the container
  name as well (`isAuthorizedForContainer`).
- `docs/trust-model{,.uk}.md`.

---

## [1.1.93] — 2026-12-05

**A tenant can no longer exhaust the private devfs rulesets, and `crate
run` no longer starts a jail on an unfiltered `/dev` (TODO §2). A claim
on a ruleset number was recorded before the request was validated and
held while the claimed *mount* lived — not while that mount still used
the set — so one live jail could claim 10000..59999 (an empty `rules`
was answered 400 but claimed). Every other tenant's `crate run` then got
32 × 403, and `crate run` only warned and went on: its jail kept the
devfs it had, the host's whole `/dev` on the root path. A root call also
overwrote a live tenant claim and deleted that tenant's set.**

#### Fixed

- The claim table moves to the pure `DevfsClaimsPure`
  (`lib/devfs_claims_pure.{h,cpp}`, unit-tested). crated reserves the
  number under the lock right after the authz gate (two tenants racing
  for one number still cannot both get it), **rolls it back when the
  handler fails**, and on success keeps **one claim per mount** — the
  mount's earlier sets are released and deleted (`devfs rule -s N
  delset`) under the same lock, so a dropped set does not linger as
  root's.
- A per-user uid holds at most 256 live claims (one per running jail).
- Root (not judged by the per-user gate) is no longer allowed to
  overwrite another uid's live claim: it gets 403 and `crate run` steps
  to the next number, as a tenant does.
- `crate run` treats a failure to apply the jail's private ruleset as
  fatal (`lib/run.cpp`) instead of warning and starting the jail with an
  unfiltered `/dev`; `devices: all` still runs without a private set.
- `docs/trust-model{,.uk}.md`, `docs/on-hardware-validation.md`.

---

## [1.1.92] — 2026-12-04

**The ws-console handshake has a total deadline and a per-address cap
(TODO §2). The handshake timeout was `SO_RCVTIMEO`, which applies to
each `recv(2)`, and the header is read one byte at a time — so a client
sending a byte every 14 s held a session slot forever, and 64 such
connections locked the console out before anyone authenticated. The
15 s now covers the whole header (`poll(2)` with the time left before
each read), and one peer address may have at most 4 handshakes in
progress, so it cannot take the 64 slots by reconnecting as fast as the
deadline frees them. The console also has no TLS while `crated.8`'s
example bound it to `"::"`: the docs now bind it to loopback (the
default) and `crated` warns at start-up when the bind address is not
loopback.**

#### Fixed

- `readHttpHeaders` (`daemon/ws_console.cpp`) enforces a total
  handshake deadline (`WsPure::handshakeRemainingMs`); still reads byte
  by byte so nothing past the header terminator is consumed.
- `acceptLoop` caps unauthenticated handshakes per peer address
  (`WsPure::PeerSlots`, 4); the slot is given back once the client
  authenticates or the connection ends. A send timeout bounds the
  rejection path too and is cleared with the receive timeout when the
  session starts.
- `crated.8`, the README pair and `docs/trust-model{,.uk}.md`: bind the
  console to loopback and tunnel in; `crated` warns on a non-loopback
  `console_ws.bind` (`WsPure::isLoopbackBind`).

---

## [1.1.91] — 2026-12-04

**`GET /metrics` is cached and can require a token (TODO §2). Every
scrape used to run `jls` twice plus one `rctl` per jail, with no token,
at up to the read rate limit per client IP, and the exposition lists
every jail name and the VNC / WS ports 1.1.36 hid elsewhere. crated now
serves the last collection for `metrics.cache_seconds` (default 5 s,
0..300, 0 = off); the collection runs under a mutex, so concurrent
scrapes during a refresh wait for one pass instead of each spawning
`jls` / `rctl`. The new `metrics.require_token: true` demands a viewer
token — one that is not pool-scoped, since the data is host-wide (the
cross-tenant leak 1.1.88 closed for `/api/v1/containers`) — or a
unix-socket peer. The default stays open so existing Prometheus scrape
configs keep working.**

#### Added

- `crated.conf` `metrics.cache_seconds` and `metrics.require_token`
  (`daemon/config.{h,cpp}`, `crated.8`, `crated.conf.sample`, README
  pair).
- `MetricsPure::cacheFresh` and `MetricsPure::decideAccess` (unit
  tested: cache window, ttl 0, clock going backwards; open default,
  missing token, unrestricted / `*` / pool-scoped tokens);
  `Crated::collectPrometheusMetricsCached`.

---

## [1.1.90] — 2026-12-04

**The per-user control socket now admits a peer who belongs to the
socket's group through a *supplementary* group, not only by effective
gid (TODO §2). `getpeereid(2)` yields only the peer's effective gid, so
a user added to the operator group the usual way (`pw groupmod crate -m
alice`, which makes it a supplementary group) connected through the
kernel's group permissions but was then denied 403 by the layer-2
re-check. `handleConnection` now resolves the peer's full group set
with `getgrouplist(2)` and `authorize` matches the socket's gid against
any of them (effective or supplementary). A peer in none of them is
still denied, and a socket with no resolved gid is denied regardless.**

#### Fixed

- `ControlSocketPure::AuthorizeInput` gains `peerGids` (the full group
  set); `authorize` checks group membership over it rather than the
  effective gid alone. `daemon/control_socket.cpp` fills it via a new
  `peerSupplementaryGids(uid)` helper (`getpwuid_r` + `getgrouplist`).
  The effective-gid fast path is unchanged when `peerGids` is empty.

---

## [1.1.89] — 2026-12-04

**The control socket's `PATCH /resources` now validates the RCTL values
it is given before building the `rctl(8)` rule (TODO §2). The privops
retune path has validated values since 1.1.37 (`RetunePure::
validateRctlValue`), but the per-user control socket only checked the
keys: a value such as `pcpu=999`, `writebps=10X` or one carrying rctl's
`:` field separator (`1M:nthr=1`) was spliced verbatim into
`jail:<name>:<key>:deny=<value>`. The socket now rejects a malformed
value with 400 before any `rctl -a` runs, applying the same rules as
the retune verb (pcpu an integer 0..100, the byte keys a number with an
optional K/M/G/T suffix, length-capped).**

#### Fixed

- `daemon/control_socket.cpp` `handlePatch` calls the new pure
  `ControlSocketPure::validateResourcesPatch`, which delegates to
  `RetunePure::validateRctlValue` for each present field. `parse`
  still gates the keys; validation is a separate step so a bad value
  is a clean 400 rather than a rejected or mis-parsed `rctl` rule.

---

## [1.1.88] — 2026-12-04

**`GET /api/v1/containers` is now filtered by the token's pool (TODO
§2). A viewer bearer token scoped to pool `alice` listed every jail on
the host — name, path, IP and hostname — while the control socket's
list already filtered by pool. The HTTP list now drops the jails whose
pool the token does not allow. An unrestricted token (admin, a `*`
grant, or a unix-socket peer) still gets the output unchanged, byte for
byte as `jls` produced it.**

#### Fixed

- The REST container list applies the same pool ACL the per-container
  routes and the control socket use (`PoolPure::inferPool` +
  `tokenAllowsContainer`). The filter preserves the exact `jls --libxo
  json` shape — it removes only the disallowed jail objects, with full
  JSON string/escape awareness so a jail's path or hostname cannot throw
  off the object boundaries — and falls open to the prior output if the
  body is not jls json (the route still passed the viewer-role gate).

#### Tests

- `routes_pure_test`: `filter_containers_unrestricted_is_unchanged`
  (empty pools and `*`), `filter_containers_keeps_only_own_pool` (a path
  with a comma and a brace exercises the string-aware split; no-pool
  jails are visible to unrestricted tokens only), and
  `filter_containers_empty_array_and_non_jls`.

## [1.1.87] — 2026-12-04

**Fixes a regression 1.1.86 shipped: on a host with a per-user split
(`path_master_prefix`), a rootless `crate stop` left the jail's pf
anchor and its forwarding / NAT-slot reference behind — `crate run`'s
teardown sends `destroy_jail` first, and the `flush_pf_anchor` and
`release_fw_lease` that follow were then denied on the now-forgotten
jail by 1.1.86's fail-closed gate (the pf rules of a gone jail lingered
and `net.inet.ip.forwarding` stayed on). The owner registry now keeps a
short grace so a jail's OWN owner can finish tearing it down right after
it is destroyed. As a second layer, an fw lease also reclaims itself on
the next acquire, not only at a crated restart.**

#### Fixed

- **Rootless teardown in per-user mode.** `JidOwnerRegistry` remembers a
  jail it just forgot (`forgetByJid` / `forgetByName`) in a small,
  bounded, in-memory grace list, and `lookupByJid` / `lookupByName` fall
  back to it. So the per-user caller's trailing `release_fw_lease` (by
  jid) and `flush_pf_anchor` (by `crate/<name>`) still authorize for the
  jail it just destroyed — and only that caller, only until a reused
  jid/name is recorded live (`recordCreate` drops the tombstone). A
  single-trust deployment never hit this (unknown stays allowed there).
  This was found running `crate stop` on FreeBSD 14.5; 1.1.86 was
  verified only on the start path.
- **A killed jail no longer pins forwarding until a crated restart.**
  `FwLeaseRegistry::acquire` runs the dead-jail reconcile (against the
  live-jail probe) before it records the new lease, so a jail that died
  without a clean stop (no `release_fw_lease`) has its forwarding / pfil
  reference released and its slot freed as soon as the next jail starts,
  not only when crated restarts.

#### Still open (TODO §1)

- No per-uid cap on leases/slots. The pf/ipfw rule-text allow-list and
  daemon-owned shared firewall state remain the substantial next step
  for the privops boundary.

#### Tests

- `jid_owner_registry_pure_test: grace_lets_owner_clean_up_just_destroyed_jail`
  — after `forgetByJid`, the owner still resolves by jid and name; an
  unrelated jid/name does not; a reused jid recorded live wins and drops
  the tombstone.
- `fw_lease_pure_test: acquire_reconciles_dead_first` — a jid holds a
  slot and forwarding, dies (the probe drops it), and the next acquire
  reclaims the slot and restores forwarding.

## [1.1.86] — 2026-12-03

**A pass at TODO §1 — privops as a boundary towards the host. With a
per-user split configured (`path_master_prefix` in `crated.conf`), a
hostile member of the privops group no longer has the routes to host
root and to other tenants' jails that an audit of every filesystem,
devfs, jail and network verb turned up. The bootstrap concession (an
unknown jid/name/interface → allow) is gone in per-user mode, mounts
are nosuid/nodev, a fresh devfs is born restricted, `apply_devfs_rules`
only unhides the device classes crate itself uses, a mount source must
be the caller's own, and `set_iface_inet_addr` can only set the
point-to-point prefix. None of this changes a single-trust-domain
(no per-user split) deployment, where privops members are trusted
operators by design (`docs/trust-model.md`, Plane 1).**

#### Changed behaviour — read before upgrading (per-user deployments only)

- **An unknown jid, jail name or epair is now denied, not allowed**, for
  a per-user caller (`path_master_prefix` set). Root and host jails are
  never in the owner registry, so the old concession let a tenant
  `signal_jail` / `destroy_jail` / `set_rctl` / `set_jail_cpuset` /
  `query_jail_rctl` / `configure_iface` / `teardown_iface` /
  `set_iface_mac` / `flush_pf_anchor` / `acquire_fw_lease` against the
  host's own containers. A tenant still reaches its own jails (always
  registered). A single-trust deployment is unchanged.
- **`mount_nullfs` / `mount_tmpfs` / `mount_devfs` mount nosuid** (and
  nodev for nullfs/tmpfs). A setuid-root file or device node planted by
  jail root on one of these — all under the caller-owned
  `/var/run/crate/<uid>` tree — is no longer usable from the host.
- **A per-user `mount_nullfs` source must be the caller's own**: under
  its jail slice, its home, or a prefix in
  `rootless.share_source_prefixes` (default: the X11 socket dirs).
  Binding the host's `/etc` read-write into a jail and editing it as
  root is refused. Operators who share other host paths into rootless
  jails must list the prefixes.
- **`mount_devfs` applies `devfsrules_jail` (ruleset 4) at mount time**,
  so a jail's `/dev` is never momentarily the host's whole device tree.
  One consequence, whenever a privops socket is in use (every rootless
  run, and a root run that found the socket): `devices: all` *without* a
  `terminal/devfs_ruleset:` now yields the stock jail device set, not
  the host's entire `/dev` (handing a privops caller that is host root).
  An operator who needs more names a permissive host ruleset with
  `terminal/devfs_ruleset: N`, or runs the jail without the socket.
- **`apply_devfs_rules` only unhides crate's device-class globs** (the
  base nodes, `bpf*`, and the `devices:` classes). `path kmem unhide`,
  `path * unhide`, a raw disk — refused.
- **`create_jail` per-user rejects `enforce_statfs=0`** (it shows the
  whole host mount table — every other tenant's jail paths). crate never
  sends 0; it stays available to a root `crate run`. (`allow.mount*` is
  left alone: crate sends it on every create_jail, so blocking it would
  break the common path and rootless ZFS jails; its setuid angle is
  covered by nosuid, and an in-jail ZFS mount is a TODO residual.)
- **`set_iface_inet_addr` per-user accepts only a /31 (or /126 for
  inet6)** — the prefix crate puts on an epair host end. A broad prefix
  hijacked the host's routing.
- A control character in a `create_jail` path is refused (it corrupted
  the owner registry's TSV and stopped crated starting next time); a
  per-user environment that fails to compose is a 403, not an open gate.

#### Still open (recorded in TODO §1/§2)

- The pf/ipfw rule *text* a per-user caller sends is still free-form:
  `add_pf_rule` can cut the host off or `rdr` a host port, the shared
  NAT instance is created by the client, a freed slot's rules outlive
  it, `bridge_add_member` is not gated on the bridge, and there is no
  per-uid quota on epairs/bridges/leases. A rule-shape allow-list and
  daemon-owned firewall state are the next step. privops is not yet a
  full boundary; the trust model says so.

#### Tests

- `privops_authz_pure_test`: unknown jid/name/iface denied under a
  per-user split and allowed in single-trust; loginclass rctl denied;
  the mount-source allow-list.
- `privops_pure_test`: the devfs glob vocabulary, the per-user
  create_jail parameter narrowing.
- `devices_pure_test`: `allowedUnhideGlobs` covers everything
  `buildRules` emits and nothing else.

## [1.1.85] — 2026-12-03

**crate can switch on the two bridge sysctls a `firewall:` policy needs
by itself: `firewall_bridge_pfil: true` in `crate.yml` (TODO §3 LOW,
left open by 1.1.84). Since 1.1.84 a bridge jail with `firewall:` runs
only with `net.link.bridge.pfil_member=1` and
`net.link.bridge.pfil_local_phys=1`, and crate only refused without
them. With the switch it sets them while such a jail runs and puts them
back when the last one stops. Off by default: both sysctls are
host-wide. Run on FreeBSD 14.5, as root and rootless.**

#### Added

- **`firewall_bridge_pfil`** (`crate.yml`, boolean, default `false`).
  When a jail with a `firewall:` section has a bridge interface
  (`mode: bridge`, `mode: auto`, or a bridge under `extra:`), crate
  sets `net.link.bridge.pfil_member` and
  `net.link.bridge.pfil_local_phys` to 1 for the time the jail runs.
  The reference is counted like the forwarding one: the first such jail
  switches them on, the last one restores them — and only the ones
  crate changed, so a value the operator had set to 1 stays 1. A run
  that was killed is reconciled by the next one. While they are on, pf
  filters every bridge member of the host (bhyve taps included); that
  is why the switch is the operator's to turn.
- Rootless: the reference travels in the `acquire_fw_lease` request
  (`bridge_pfil`), and crated decides from **its own** `crate.yml` —
  a caller cannot have a host-wide sysctl flipped on a host whose
  operator did not ask for it. Without the switch the jail is refused
  as in 1.1.84; the message now names the switch as the third way out.
- `crate run` loads `if_bridge` before the lease when only an `extra:`
  interface is a bridge (the sysctls do not exist without the module).

#### File format

- `/var/db/crate/fw_leases.tsv` and `/var/run/crate/ctx-forwarding`
  carry `origpfm` / `origpfl` on the first line and a fifth field per
  lease **only while a pfil reference is held**; without one the files
  are byte-for-byte what 1.1.84 wrote, and files without the fields are
  read as before.

#### Checked on FreeBSD 14.5

- Root, switch on: `0 0` → `1 1` at the first jail; http allowed, the
  gateway's ping and tcp 22 dropped; a second jail (LAN bridge, DHCP)
  shares the reference; stopping the first leaves `1 1` and the second
  filtered; stopping the last gives `0 0` and the book in its old form.
- Rootless through crated, switch on: the same.
- `pfil_member=1` set by the operator beforehand: stays 1 after the
  last jail, `pfil_local_phys` returns to 0.
- Switch off (root's `crate.yml`, and crated's for a rootless run):
  refused with the message above, sysctls untouched, nothing left
  behind.

#### Tests

- `fw_lease_pure_test: bridge_pfil_references` — counting, both file
  forms, rejected lines, the sysctl flips of the file book and of the
  registry, an operator-set value, a killed run, an unreadable sysctl.
- `privops_pure_test`, `privops_nv_pure_test`, `privops_wire_pure_test`,
  `privops_client_pure_test` — `bridge_pfil` in the lease request,
  including a request that asks for nothing else.

---

## [1.1.84] — 2026-12-03

**The `firewall:` policy is scoped on the host's end of the jail's
interfaces, not on the jail's address (TODO §3 MED, left open by
1.1.83). Root in a vnet jail runs ifconfig on its own interface: with
another address of the subnet a jail on a bridge was past every rule of
its policy. Run on FreeBSD 14.5 — a jail under `default: block` on a
`network_pool` took a second pool address and pinged its gateway and
its neighbour; with the rules on `epair<N>a` it does not.**

#### Changed behaviour — read before upgrading

- **A bridge jail with `firewall:` needs two sysctls on the host**:
  `net.link.bridge.pfil_member=1` and
  `net.link.bridge.pfil_local_phys=1` (`sysctl.conf`; both are 0 on
  FreeBSD 14, and pf then filters every bridge member of the host).
  That includes `mode: auto` on a `network_pool`, which 1.1.83 started
  with a warning: without both, pf does not see the jail's packets on
  the jail's own bridge member, and `crate run` refuses the jail. NAT
  mode needs nothing.
- The rules of an anchor read `… in quick on epair<N>a …` instead of
  `… from <jail ip> …`; anything that parsed them has to follow.
- `default: block` now covers ALL the jail sends, IPv6 included. Before,
  the block was written for the addresses crate knew: a bridge jail with
  `ip6: slaac` had no IPv6 rule at all. Three ICMPv6 neighbour-discovery
  types stay open, and udp 68 → 67 for a jail addressed by DHCP.
- A policy that cannot be loaded stops a bridge jail as it stops a
  NAT-mode one (it used to go on with a yellow line).
- `firewall:` with a passthrough or netgraph interface under
  `options/net/extra` is refused by `crate validate`.

#### Fixed

- **The policy could be left behind by changing the jail's address**
  (`lib/auto_fw_pure.cpp`, `lib/pfctl_ops.cpp`, `lib/run.cpp`).
  `composeFirewallPolicyRules` wrote `block drop quick from <ip> to
  any` and `pass quick … from <ip> …`; a packet from any other source
  address matched none of them. The rules are `block drop in quick on
  <ifA> …` / `pass in quick on <ifA> …` for the host-side half of each
  epair: what arrives there is the jail's, whatever it claims to be.
- **An `extra:` interface was a way around the policy** (`lib/run.cpp`,
  `lib/spec_pure.cpp`). The rules covered the main interface's address
  only. The policy is loaded once, after every interface of the jail
  exists and before anything of the spec runs in it, on all of their
  host-side halves.
- **`default: block` and IPv6** — see "Changed behaviour". Under the
  new block a jail still resolves its neighbours (seen: a NAT jail with
  `ipv6: true` reaches an allowed port of the host over IPv6, and not
  sshd's).
- **A jail on a `network_pool` was filtered on its way out only**
  (`lib/run.cpp`). What it sent to the bridge's own address and to the
  other jails on the bridge reached pf, if at all, on the bridge
  interface, where nothing tells one jail from another but the source
  address. `pfil_member` alone is not enough for the first: seen on
  14.5, a `block in on epair0a` stopped a pool jail's ping to its
  gateway only with `pfil_local_phys` on as well. Both are required
  (`AutoFwPure::bridgePolicyMissingSysctls`); unreadable counts as off.
- `PfctlOps::loadContainerPolicy`, the root-only entry point nothing
  called since 1.1.0, is removed.

#### Checked on FreeBSD 14.5 (the QEMU guest; pf; root and through crated)

Spec for all: `firewall: {default: block, allow_tcp: [80], allow_udp: [53]}`.

- NAT mode: HTTP out passes; ping and tcp 22 to the host are dropped;
  after `ifconfig epair0b inet <other address>` in the jail the ping is
  still dropped and the anchor's block rule counts it.
- `mode: auto` on a pool: refused with the sysctls at 0, and with
  `pfil_member` alone (the message names what is missing); with both —
  HTTP passes, the gateway, the host's sshd and a neighbour jail on
  `crate0` are not reachable. The jail takes another pool address:
  still nothing. The same anchor reloaded with 1.1.83's two rules
  (`from 10.66.0.2`): gateway and neighbour answer.
- A jail bridged to a LAN with an `extra:` interface on a second
  bridge: both `epair0a` and `epair1a` carry the rules; nothing gets
  out through the extra one.
- A DHCP bridge jail: the lease, then the policy with the renewal rule.
- NAT with `ipv6: true`: the allowed port of the host answers over
  IPv6, sshd does not; IPv4 as above.
- Rootless (`mode: auto`): the same through `add_pf_rule`, the anchor
  flushed at stop.

#### Left open

- crate does not set the two bridge sysctls itself: they change what pf
  sees on every bridge of the host. TODO §3.
- Under `default: block` multicast listener reports are dropped with
  the rest (a switch that snoops MLD may stop forwarding IPv6 multicast
  to the jail); ARP is not pf's to filter.

#### Tests

- `auto_fw_pure_test: firewall_policy_scoped_to_jail` rewritten for the
  interface scope (the exact rule text, two interfaces, the DHCP rule,
  bad ports and interface names, `bridgePolicyMissingSysctls`);
  `spec_validate_test: firewall_needs_a_mode_the_host_filters` (the
  extras).

---

## [1.1.83] — 2026-12-02

**The second pass over the network on FreeBSD 14.5: what 1.1.82 left
open in TODO §3, and what running it found. NAT `ipv6: true` could not
give a jail an address (the prefix was not hexadecimal) and, once it
could, took the host's own IPv6 default route away. With ipfw as the
backend a bridge/auto jail had no way out. The host stayed a router
after the jails were gone. And a `firewall:` policy on a jail bridged to
a LAN was loaded and never applied.**

#### Changed behaviour — read before upgrading

- **A `firewall:` section the host cannot enforce is an error.**
  `mode: passthrough` / `mode: netgraph` with `firewall:` is refused by
  `crate validate`; a jail bridged to a LAN (static address or DHCP)
  with `firewall:` does not start while
  `net.link.bridge.pfil_member` is 0 (the FreeBSD 14 default) — set it
  to 1 in `sysctl.conf`, or use `mode: auto` with a `network_pool`. Such
  jails ran before, unfiltered.
- The NAT-mode IPv6 prefix is `fd00:c7a7:e::/48` (it was
  `fd00:cra7:e::/48`, which no ifconfig accepts). Beyond the host the
  address is translated by pf; `/etc/pf.conf` needs the `nat-anchor`
  and `rdr-anchor` lines of 1.1.82.
- `net.inet.ip.forwarding` is switched on only for jails the host
  routes for — NAT mode, and a bridge jail on a `network_pool` — and is
  put back by the last of them. A host whose jails are bridged to a
  LAN, passed through or on netgraph is no longer made a router; if you
  relied on that side effect, set the sysctl yourself.
- With ipfw as the backend, a bridge/auto jail's outbound rule is in a
  slot of the 50000 range (`nat 50000 … from <jail> … out xmit`), not at
  40000+2·jid with a NAT instance 30000+jid of its own.
- Under rootless an auto-created bridge is removed with its last
  member.

#### Fixed

- **NAT `ipv6: true` never worked** (`lib/run_pure.cpp`, `lib/run.cpp`).
  `RunPure::epairIp6` built `fd00:cra7:e::…` — 'r' is not a hex digit —
  and every address was refused. The epair's teardown was armed after
  the IPv6 set-up, so each attempt, and each restart-policy retry, left
  an epair pair. The prefix is `fd00:c7a7:e` (`kNatUlaPrefix`), and the
  teardown is armed when the pair exists.
- **A jail with `ipv6: true` cut the host off IPv6** (`lib/fw_lease_*`).
  It needs `net.inet6.ip6.forwarding=1`, and a FreeBSD host that
  forwards drops the default router of every router advertisement
  (`nd6_ra_input`) — seen on 14.5: after the next RA the host's default
  route had moved off its uplink. `net.inet6.ip6.rfc6204w3` is set with
  it and restored with it.
- **The jail's unique-local address reached nothing beyond the host**
  (`lib/run.cpp`, `lib/auto_fw_pure`). The design was "no NAT, IPv6
  addresses are global", with an address nobody routes back to. pf
  translates it: `nat on <ext> inet6 from <jail6> to any -> <host6>` in
  the jail's anchor (`formatSnat6AnchorLine`), loaded together with the
  `firewall:` policy. Without pf, or with no global address on the
  uplink, crate says what the jail has.
- **IPv6 port forwards did nothing** (`lib/run_net.cpp`). The rule was
  `ipfw fwd <jail6>,<port> … to me6 <port> in`; fwd changes the next
  hop, not the destination, and ignores the port for an address that is
  not local. They are pf `rdr inet6` lines (`formatRdr6AnchorLine`).
  `outbound` without `lan` now also denies the host's IPv6 LAN.
- **ipfw as the backend of a bridge/auto jail: no outbound connectivity**
  (`lib/run_net.cpp`, `lib/run.cpp`; TODO §3 MED). Each jail had a NAT
  instance of its own with one rule, for what it sends; nothing handed
  the answers back. The jail is a user of the NAT instance that
  NAT-mode jails share — it has the inbound rule, counted by users —
  and adds its outbound rule in a slot (`RunNet::setupBridgeIpfwNat`).
  Gone with the old path: its `redirect_port` clauses (inbound-* is
  refused outside NAT mode since 1.1.71) and the `nat … tcp from me to
  me` hairpin, which sent the host's own loopback TCP through the
  jail's NAT. On a host with neither pf nor ipfw root loads ipfw the
  way NAT mode does (1.1.81). `crate doctor` looks for the shared
  instance.
- **The host stayed a router** (`lib/run.cpp`, `lib/fw_lease_registry`;
  TODO §3 MED). Root's `crate run` switched `net.inet.ip.forwarding`
  on for every `net:` jail and restored it from the outbound teardown
  of the one jail that had seen it 0: an inbound-only jail, any
  bridge / passthrough / netgraph jail, and two jails stopped in the
  "wrong" order all left it at 1. `net.inet6.ip6.forwarding` went back
  to 0 under any other IPv6 jail still running. Both are counted
  references now — `FwLeaseFile`, crated's lease model in a flock'ed
  `/var/run/crate/ctx-forwarding` for the root path, with the leases of
  jails that are gone dropped on every call.
- **Rootless: a NAT jail started next to a bridge jail had no NAT**
  (`lib/fw_lease_pure`, `lib/privops_wire_pure`). The shared NAT rule
  was made by "the first holder of an IPv4 forwarding reference", and
  bridge jails held one too. The lease replies carry `nat_users`, the
  leases with a slot, and the rule follows that.
- **`firewall:` on a jail bridged to a LAN was never applied**
  (`lib/run.cpp`). pf sees a bridge's traffic only where the host
  routes it, unless `net.link.bridge.pfil_member` is on — 0 on FreeBSD
  14. Seen on 14.5: `Evaluations: 0` on the anchor's rules, and the
  "blocked" ping answered. See "Changed behaviour". With DHCP the
  policy was skipped with a warning; it is scoped on the lease's
  address, which `configureDhcp` reads from dhclient's lease file.
- **`firewall:` with passthrough or netgraph: no policy, no word**
  (`lib/spec_pure.cpp`). The traffic never passes the host's pf.
- **ipfw NAT instances were never deleted** (`lib/run_net.cpp`).
  `nat 50000 config ip <host>` stayed after the last jail, and so did
  every inbound instance with its `redirect_port` table.
- **Under rootless the auto-created bridge stayed for good**
  (`daemon/privops_handlers.cpp`, `lib/bridge_pure`). crated removes a
  bridge that carries crate's mark when `bridge_del_member` takes its
  last member out; no verb removes a bridge by name.
- **passthrough with `static-mac`: the NIC came back with the jail's
  MAC** (`lib/run_net.cpp`). The host's MAC is remembered and put back.
  The reclaim is armed before the MAC and the VLAN are set.
- **A host on local_unbound gave its NAT jails no DNS** (`lib/run.cpp`,
  `lib/run_pure.cpp`). `nameserver 127.0.0.1`, copied into the jail, is
  the jail itself. The jail gets the first IPv4 `forward-addr` of
  `/var/unbound/forward.conf`; without one crate says so.
- `FwLeasePure::parse` took jids up to 65535: a lease of a later jail
  was written and then refused at crated's next start (FreeBSD's limit
  is 999999).

#### Checked on FreeBSD 14.5 (the QEMU guest of 1.1.82; root and rootless)

- NAT `ipv6: true`: addresses, ping6 to the host's side; without pf the
  note; with pf ping6 to the gateway beyond the host and a TCP port
  forward reached from a second jail; `rtsol` with the jail running —
  the host's default route stays (and goes with `rfc6204w3` at 0); two
  jails stopped one after the other — the sysctls go back with the
  last. The same through crated.
- auto + pool through ipfw: ping, DNS and HTTP out; two jails, the one
  that made the bridge and the NAT rule stopped first, the other still
  online; nothing left after the second. Rootless next to a NAT-mode
  jail, either stopped first.
- An inbound-only NAT jail: forwarding back to 0, no NAT instance left.
- `firewall:` on a DHCP bridge jail: refused with `pfil_member=0`
  (nothing left behind); with 1 — HTTP and DNS pass, ping is dropped.
  auto + pool: applied, with the note. passthrough: refused by
  `validate`.
- passthrough with `static-mac` and `ip6: slaac`: the NIC's MAC back.
  The IPv6 address and `accept_rtadv` it "came back with" in 1.1.82
  are the host's own rc.conf (`ifconfig_DEFAULT`), applied by devd when
  the interface returns: with RA off for that NIC in rc.conf it returns
  clean. The kernel resets both when an interface changes vnet.
- A host resolver of 127.0.0.1 with and without a forward.conf.

#### Left open

- The `firewall:` policy is scoped on the jail's source address, and a
  vnet jail's root can change its address (TODO §3, MED).
- `ip: dhcp` still waits dhclient's 60 s on a segment without a server;
  netgraph takes one jail per NIC; port forwards for a jail on a
  `network_pool`. Root's and crated's forwarding references are two
  books. All in TODO.
- Still not run anywhere: `gui/mode: gpu`, the `drm` backend and seatd,
  real PipeWire / PulseAudio, a spec with `pkg/install`, IPsec /
  WireGuard, `network_pool6`.

#### Tests

- `run_pure_test` (the prefix is hexadecimal, `needsIp4Forwarding`,
  `autoFwBackend`, `dhclientLeaseAddress`, `ifconfigEther`,
  `unboundForwarders`); `auto_fw_pure_test: nat66_anchor_lines`;
  `fw_lease_pure_test: ipv6_forwarding_keeps_router_advertisements`
  (FwLeaseFile, `origra6`, `nat_users`, jids past 65535);
  `bridge_pure_test` (`isUnusedAutoBridge`); `spec_validate_test:
  firewall_needs_a_mode_the_host_filters`; the lease replies in
  `privops_wire_pure_test`.

---

## [1.1.82] — 2026-12-02

**The network modes that had never been run — bridge, auto, netgraph,
passthrough — and the pf backend, on FreeBSD 14.5 (the QEMU guest, two
spare NICs). Most of them did not start: `ip: dhcp` called dhclient with
an option FreeBSD's does not have, `ip6: slaac` called rtsol at a path
where it is not, neither tool was in the crate, netgraph mode asked
ngctl for a path it refuses, and `mode: auto` could not create its
default bridge. What did start had gaps: `vlan:` tagged nothing, the
bridge crate created was destroyed under the other jails on it, and the
"stable" MAC of `static-mac` changed with the host's load.**

#### Changed behaviour — read before upgrading

- **A crate with `ip: dhcp` or `ip6: slaac` has to be created again**
  (or list the tools under `base/keep`): `crate create` now keeps
  `/sbin/dhclient`, `/sbin/dhclient-script`, what that script runs, and
  `/sbin/rtsol`. A run without a DHCP lease after dhclient's timeout
  (60 s) is an error.
- `vlan: <id>` — the jail's addresses are on `<interface>.<id>`
  (`epair0b.10`), not on the untagged parent, and the interface is no
  longer called `vlan<id>`. Anything in a spec's scripts that named
  `vlan<id>` has to follow.
- `static-mac` — hashed over the container's name and the interface's
  role. A container that ran alone on its host keeps its MAC; one that
  shared the host gets the MAC it would have had alone, and an `extra`
  interface gets a new one, once.
- A bridge crate created (`auto_create_bridge`, `mode: auto`) is marked
  `description: crate-auto-bridge` and is removed when its LAST member
  leaves. With a `network_pool` it carries the pool's first address.
  Under rootless it is created by crated and stays.
- `mode: netgraph` is refused for an unprivileged user up front. While
  a netgraph jail runs, its physical interface is promiscuous with
  `autosrc` off; both are restored at exit.

#### Fixed

- **`ip: dhcp` never got a lease** (`lib/run_net.cpp`,
  `lib/spec_pure.cpp`, `lib/create.cpp`). The call was `dhclient -T 10
  <iface>`; FreeBSD's dhclient has no `-T` ("illegal option -- T").
  And `/sbin/dhclient` was not in the crate unless its spec kept it.
  `Spec::NetOptDetails::addressingBaseFiles()` names what the
  addressing needs — also for `ip:` left out, which is DHCP outside NAT
  mode — and `crate create` keeps it. dhclient-script hands resolv.conf
  to resolvconf(8), which a crate's base does not have: crate writes
  `resolvconf_enable="NO"` into the jail's `/etc/dhclient-enter-hooks`,
  and the script writes the file itself. dhclient exits 0 with or
  without a lease, so the address is checked afterwards.
- **`ip6: slaac` failed with status 127** (`lib/pathnames.h`).
  `CRATE_PATH_RTSOL` was `/usr/sbin/rtsol`; rtsol(8) is in `/sbin`
  (`/usr/sbin` has rtsold). It is kept in the crate now, too.
- **netgraph mode did not start** (`lib/netgraph_ops.cpp`,
  `lib/run_net.cpp`, `lib/run.cpp`). `NetgraphOps::show` appended ':'
  to a path that ended in a hook — `ngctl show crate_br_5_0:link2:`,
  "send msg: Invalid argument" — so the eiface's name was never read;
  the ngctl fallbacks of connect, msg and shutdown doubled the ':' the
  same way. Past that:
  - the interface's name is asked of the eiface (`getifname`); the
    node's name is `<unnamed>` whenever another node holds it;
  - the physical interface was left non-promiscuous and rewriting
    source MACs: the jail got its DHCP lease (broadcast) and no unicast
    answer after it. `setpromisc 1`, `setautosrc 0`, undone at exit;
  - the eiface was never shut down (an ng_eiface outlives its bridge):
    one `ngeth<N>` stayed per run, and one per failed start;
  - the teardown ran after the jail was removed, while the interface
    was on its way back from the dying vnet: the kernel was left with
    an `ether` node named `ngeth<N>` and no interface behind it. It runs
    before the jail goes now, and when `crate stop` removed the jail
    first it waits for the interface to arrive on the host.
- **`mode: auto` on a host without `default_bridge`** (`lib/bridge_pure`,
  `lib/ifconfig_ops.cpp`, `lib/privops_pure.cpp`). The default bridge is
  `crate0`, and `ifconfig crate0 create` is "SIOCIFCREATE2: Invalid
  argument" — only cloner names are created that way. It is `ifconfig
  bridge create name crate0`; `create_bridge` accepts `crate<N>` next to
  `bridge<N>`.
- **`mode: auto` with a `network_pool`: a default route to nowhere**
  (`lib/run_net.cpp`, `daemon/privops_handlers.cpp`). The jail got
  10.66.0.2 and the gateway 10.66.0.1, which was on no interface. The
  bridge crate creates gets it; under rootless `create_bridge` carries
  `pool_gateway` and the daemon sets the gateway of its OWN
  `network_pool` — the request names no address. On a bridge crate did
  not create, the missing gateway is a warning with the command.
- **The jail that created the bridge destroyed it under the others**
  (`lib/run.cpp`, `lib/run_net.cpp`). The second jail on `crate0` lost
  its network when the first one stopped, and its own teardown then
  threw at `deletem` on a bridge that no longer existed and left its
  epair pair. The bridge goes with its last member
  (`destroyAutoBridgeIfUnused`), and `destroyBridgeEpair` destroys the
  epair whatever `deletem` says.
- **`vlan:` tagged nothing** (`lib/run.cpp`, `lib/run_net.cpp`).
  `vlan<id>` was created in the jail and the address went on the epair
  under it. `createVlanInJail` returns the interface the addresses
  belong on; it is `<parent>.<id>`, so a main and an extra interface
  can carry the same id. Seen on the wire: `ethertype 802.1Q, vlan 10`.
  rc.conf gets `ifconfig_epair0b_10`, not a name with a '.' in it.
- **`static-mac` was not stable** (`lib/run.cpp`). The hash took the
  epair's kernel name, and that is `epair2a` instead of `epair0a` when
  two other epairs exist: the same container came up as
  58:9c:fc:1b:54:2b alone and 58:9c:fc:bc:a8:4b next to another jail.
  `RunPure::staticMacKey` — the interface's role.
- **passthrough: the teardown threw** (`lib/run.cpp`,
  `lib/run_net.cpp`). The NIC was reclaimed from the jail named
  `<name>_pid<N>`, which is the kernel's name of a rootless jail only;
  a root-path jail is named by its jid. By jid now, skipped when the
  interface is back already, and a failure is a warning.
- **ipfw as the backend of a bridge/auto jail: `ipfw: unrecognised
  option ``if vtnet0''`** (`lib/run.cpp`). The NAT config went to
  ipfw(8) as one argument. With that fixed the instance and the rule are
  installed — and the jail still reaches nothing, as TODO §3 had as
  "plausible": answers are not translated back. crate says so at run
  time and points at pf; see "Left open".
- **The pf anchor warning was wrong both ways** (`lib/pfctl_ops.cpp`,
  `lib/auto_fw_pure`). It read `pfctl -s Anchors`, which lists anchors
  that hold rules: the first jail of a boot was told `anchor "crate"` is
  missing from a pf.conf that had it, and a pf.conf without
  `nat-anchor` — no SNAT at all — was never mentioned. The main ruleset
  is read (`pfctl -sr`, `-sn`) and the missing lines are named, also
  before the SNAT of a bridge/auto jail is loaded.
- An unprivileged `crate run` with `vlan:` was told to `kldload if_vlan`
  on GENERIC, where vlan is compiled in: `ensureKernelModuleIsLoaded`
  asks modfind(2) as well as kldfind(2).
- Noise: the pf/ipfw detection printed kldstat's table and "kldstat:
  can't find file ipfw" into every bridge/auto run (the kernel is asked
  now: `PfctlOps::present`, `IpfwOps::present`); `crate clean` on a host
  without ipfw or pf printed "ipfw: retrieving config failed" and told
  root to "run as root".

#### Checked on FreeBSD 14.5 (the QEMU guest; pf, if_bridge, netgraph; slirp DHCP and RA on two spare NICs)

- bridge: static address and SLAAC with a static MAC; DHCP and SLAAC —
  lease, default route, resolv.conf, HTTP out, ping6; `vlan: 10` on the
  main and on an extra interface at once; an auto-created bridge next
  to an operator's one. The same as an unprivileged user through
  crated.
- auto: `crate0` created, marked, with the pool's gateway; two jails,
  the creator stopped first, the second still online; the bridge gone
  with the last one. pf: `nat on vtnet0 from 10.66.0.2` and the
  `firewall:` rules in one anchor, HTTP out through it, the anchor
  flushed at stop. Rootless: bridge, lease, anchor and gateway through
  crated.
- `firewall:` policy by traffic, in auto and in NAT mode: an allowed
  port passes, `block-ip` and the default drop the rest (ping, DNS, tcp
  22), counted on the anchor's rules. NAT mode on a host with pf and no
  ipfw: ipfw comes in with default-accept (1.1.81) and the SSH session
  stays.
- netgraph: DHCP, SLAAC, static MAC, HTTP out; five start/stop cycles,
  the NIC's flags back each time. passthrough: static address, SLAAC,
  HTTP out; the NIC back on the host, no exception.
- Refusals: netgraph and passthrough for an unprivileged user (the
  first by crate, the second by crated's interface gate).

#### Left open

- ipfw as the backend of bridge/auto jails gives no outbound
  connectivity (TODO §3): use pf.
- netgraph takes one jail per physical interface; a passthrough NIC
  comes back with the IPv6 state the jail gave it; under rootless the
  auto-created bridge is never removed. All in TODO.
- Still not run anywhere: `gui/mode: gpu`, the `drm` backend and seatd,
  real PipeWire / PulseAudio, a spec with `pkg/install`.

#### Tests

- `spec_netopt_test: addressing_base_files`; `run_pure_test:
  net_mode_names` (netgraph paths and replies, VLAN and rc.conf names,
  the static-MAC key, the lease check); `bridge_pure_test: auto_bridge`;
  `auto_fw_pure_test: missing_crate_anchor_lines`; `create_bridge` with
  `crate<N>` and `pool_gateway` in the privops pure, nv, wire and
  client tests.

---

## [1.1.81] — 2026-12-02

**The rest of the run on FreeBSD 14.5 (the QEMU guest of 1.1.80):
network, shares, the socket proxy, warm templates, nested X and Wayland
— as root and rootless. One thing in it could cost an operator the
machine: the first `crate run` of a crate with `options: [net]` on a
host without ipfw loaded it with its deny-all default and cut the host
off the network. `socket_proxy/share` had never worked, and `crate
audit` could not see a single mount of the jail it looked into.**

#### Changed behaviour — read before upgrading

- **crate no longer takes the host off the network to give a jail
  NAT.** When ipfw is not on the host yet (no module, not in the
  kernel) and `net.inet.ip.fw.default_to_accept` is not set in the
  kernel environment, crate sets it to 1 before it loads `ipfw_nat`,
  and says so: the host's traffic stays as it was. A host that has ipfw
  already — whatever its rules — is not touched, and neither is one
  whose loader.conf sets the tunable. If you relied on crate's first
  run to turn a deny-all firewall on, configure one (rc.conf
  `firewall_enable` / `firewall_type`).
- `crate audit` lists the jail's mounts — shares, tmpfs, socket
  directories — and counts its processes; a shared host socket is a
  WARN where it was "jail-local". Expect a longer report and, for a
  jail with host sockets, exit status 1.

#### Fixed

- **`options: [net]` on a host without ipfw cut it off the network**
  (`lib/util.cpp`, `lib/run.cpp`). The NAT mode loads `ipfw_nat`, which
  pulls ipfw in; ipfw starts with `65535 deny ip from any to any`. On
  such a host the run then died of its own missing traffic — and so did
  every SSH session. Under rootless the message told the operator to
  run the same bare `kldload ipfw_nat` as root. See above for what
  happens now (`Util::ensureIpfwNatIsLoaded`, `ipfwNatLoadAdvice`).
- **`socket_proxy/share` never started a jail** (`lib/run.cpp`,
  `lib/run_gui.cpp`, `lib/run_services.cpp`): "nmount of
  '/var/run/x.sock' on '…/var/run/x.sock' failed: Invalid argument" —
  the socket was mounted over an empty file, which nullfs refuses, the
  fault 1.1.80 found behind the Wayland socket. It goes in the same
  way now: a private directory beside the socket on the host with a
  hard link to it, mounted read-only at `<dir>/.crate-sock-<name>` in
  the jail, and a symlink at the socket's path
  (`RunGui::bindHostSocketAtSamePath`, which the seatd bind of the
  `drm` backend uses too).
- **`socket_proxy/proxy` on a tree that had run before** — a warm
  template taken from a running jail — stopped with `"x.sock" exists`
  and the jail ran without its proxy. socat gets `unlink-early`.
- **`crate audit` saw no mounts and no processes**
  (`lib/jail_audit.cpp`, `lib/jail_audit_pure.cpp`). A crate jail has
  `enforce_statfs=2`: mount(8) inside shows `/` alone, so no share, no
  tmpfs and no X11 or socket directory was in the report, the 1.1.74 /
  1.1.78 lines about the X11 socket never appeared, and a host socket
  counted as the jail's own. The mounts under the jail's root are
  taken from the host's table now (`hostMountsForJail`; no mount(8)
  needed in the jail). The process list was asked for with
  `ps -axo user=,pid=,ucomm=`, which FreeBSD reads as one column with
  a long header: "0 processes", always. And `mount -p`'s stderr
  ("fstab: /etc/fstab:0: No such file or directory") was parsed as two
  mounts.

#### Checked on FreeBSD 14.5 (the QEMU guest; ipfw NAT, sway 1.12, Xephyr 21.1)

- Network, as root and rootless through crated: epair, `ipfw nat`, the
  default route, ping, HTTP and DNS from inside; the rules and the
  epair gone after `crate stop`.
- `dirs/share` (a trailing slash; `$HOME`), `files/share`, `tmpfs`,
  `socket_proxy` share and proxy; `crate logs` refuses a linked
  `/var/log/messages`.
- Warm templates (1.1.75–1.1.77): a hand-made template is refused
  until `crate template trust`; `run --warm-base` starts in seconds
  from a clone; `template warm` of a running jail takes its spec from
  the template it runs from; a rewritten `+CRATE.SPEC` in the template
  is not used; a template whose `/etc` is a link to the host's is
  refused ("'etc' is a symbolic link") with the host's rc.conf
  untouched, and so are a linked share file and a linked proxy
  directory.
- GUI: `nested` (Xephyr with its cookie, its own socket alone in the
  jail); `gui.mode: wayland` rootless against the user's own sway — the
  mount passes crated's path gate, a client in the jail connects;
  `wayland_security_context: off` with its warning and the audit's
  "host Wayland compositor socket".
- Rootless refuses `cow/backend: unionfs` up front.
- Still not run anywhere: `gui/mode: gpu`, the `drm` backend and seatd
  (no GPU in a guest), real PipeWire / PulseAudio, the bridge,
  passthrough and netgraph network modes, the pf backend, a spec with
  `pkg/install` (the guest's HTTPS is intercepted).

#### Tests

- `jail_audit_pure_test: report_host_mounts` (and the probe's ps and
  mount lines); `util_test: ipfw_nat_load_advice`;
  `run_gui_pure_test`: the shared-socket directory names.

---

## [1.1.80] — 2026-12-01

**The first run of crate on a real FreeBSD kernel since the functional
tests stopped gating — 14.5-RELEASE in a QEMU guest
(docs/on-hardware-validation.md §0a) — and what it found: `crate
create` did not work on 14.5 at all; a rootless `crate run` had never
got past creating its jail, on any FreeBSD; a `gui:` under rootless
died on the registry; and no Wayland, PipeWire, PulseAudio or seatd
socket ever reached a jail. All of that is fixed and was run there, as
root and as an unprivileged user. 1.1.79's IPv6 fix and most of 1.1.78
were confirmed on the way.**

#### Changed behaviour — read before upgrading

- **`gui: auto` on a Wayland host and `gui.mode: wayland` now do what
  they say.** Since 1.1.46 they bound nothing (below); the jail gets the
  restricted Wayland socket of 1.1.78 again — and the host's PipeWire
  and PulseAudio sockets, which are one shared bus (TODO §7).
  `gui.mode: wayland` with no socket at `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`
  is an error now, not a jail without a display.
- **`XDG_RUNTIME_DIR` must be mode 0700** for any of those sockets to be
  handed over (it is, wherever a login manager made it).
- **The GUI registry is per user.** root's stays
  `/var/run/crate/ctx-gui-registry`; a user's is
  `/var/run/crate/<uid>/ctx-gui-registry`, and `crate gui list` shows
  the caller's sessions.
- **`crate audit` says WARN `not-checked`** for what it could not look
  at, where it said PASS — its exit status is 1 for such a jail.
- **`crated` refuses arguments it does not know** and has `-V` /
  `--version`.

#### Fixed

- **`crate create` failed on FreeBSD 14.5** (`lib/create.cpp`):
  "remove directory: cannot stat '…/usr/share/pc-sysinstall'". The list
  of base directories a crate does not need named one that base.txz no
  longer has, and the removal helpers fail on a missing path. Every
  entry is now removed only if it is there.
- **No jail lookup by jid or name ever worked**
  (`lib/jail_query.cpp`). The parameter list of the query held its key
  twice — `{"name", "jid", "name", …}` — the second time without a
  value, and libjail takes the last one as the key: `jailparam_get()`
  answered "no jail specified" every time. Everything fell back to
  parsing `jls -N`, whose first column is the jail's NAME: fine for
  root's jails, which have none, and useless for a rootless one. So a
  rootless `crate run` stopped right after `create_jail` ("returned ok
  but … found no jail"), crated recorded no owner for the jail and
  answered 403 to every verb that followed, and the jail was left
  behind. The key is in the list once; the fallback reads
  `jls -n jid name path host.hostname ip4.addr` (`RunPure::jlsField`).
- **A non-root operator's run failed on `/usr/bin/id`**
  (`lib/run_jail.cpp`). After `pw useradd` the mirrored account was
  checked with id(1), which `crate create` does not keep in a crate
  (pw(8) it does): status 127. The check uses `pw usershow`.
- **GUI under rootless** (`lib/gui_registry.cpp`,
  `lib/runtime_paths_pure.cpp`): "gui registry: failed to open file
  /var/run/crate/ctx-gui-registry: Permission denied" — the file is
  root's, in a directory users cannot write. Per user now; and since
  display numbers are host-wide while the registries no longer are, a
  number whose `/tmp/.X11-unix/X<N>` or `/tmp/.X<N>-lock` exists is
  skipped.
- **No host socket was ever bound into a jail's XDG_RUNTIME_DIR**
  (`lib/run_gui.cpp`, `lib/util_pure.cpp`). Two faults, one behind the
  other. `Util::Fs::fileExists()` has meant "a regular file" since
  1.1.46, and the checks for the Wayland, PipeWire, PulseAudio and seatd
  sockets used it — none was found, silently unless progress logging
  was on. And behind that, the mount itself: nullfs mounts a directory
  or a regular file, and refuses a socket ("must be either a file or
  directory"). New `Util::Fs::socketExists()`; and the sockets get into
  the jail the way the X11 socket has since 1.1.74 — a private host
  directory holding the socket (the security context's own directory)
  or a hard link to it (the raw compositor socket; the sound sockets),
  mounted read-only at a dot-named directory of `/tmp/wayland`, with a
  symlink at the socket's usual name. `WAYLAND_DISPLAY` and
  `XDG_RUNTIME_DIR` in the jail are what they were. The same for the
  seatd socket of the `drm` backend (not run: it needs a GPU). So the
  1.1.77 warning and the 1.1.78 security context guarded a path that
  bound nothing — and the raw compositor socket was not exposed either,
  between 1.1.46 and now.
- **`crate stop` never sent SIGTERM** to a jail without `/bin/kill`
  (`lib/lifecycle.cpp`, `lib/jail_query.cpp`,
  `daemon/privops_handlers.cpp`) — which is most crates: it ran
  `jexec <jid> /bin/kill -TERM -1`, printed "execvp: /bin/kill: No such
  file or directory", waited out its timeout and killed the jail; under
  rootless crated's `signal_jail` answered 500 for the same reason.
  `JailExec::signalAll` signals from a child attached to the jail
  (`kill(-1, sig)`); nothing of the jail is executed. A stop takes a
  second or two.
- **A foreground `crate run` whose jail was stopped from elsewhere**
  ended with "EXCEPTION while another error is in progress: jail:
  failed to remove jail: Invalid argument" (`lib/run_jail.cpp`). A jail
  that is already gone counts as removed.
- **noVNC's page was not served on FreeBSD** (`lib/run_gui.cpp`): the
  www/novnc package installs `/usr/local/libexec/novnc`, the code
  looked in two `share/` directories, websockify ran without `--web`
  and answered `vnc.html` with 405. The first directory that holds
  `vnc.html` is used, and a missing one is said.
- **`crate gui url NAME`** (and `focus`, `screenshot`, …) found no
  session by container name (`lib/gui_registry.cpp`): the registry
  holds the jail name `NAME_pid<N>`, the lookup still expected the
  older `jail-NAME-<hex>`.
- **`crate audit` passed what it had not looked at**
  (`lib/jail_audit_pure.cpp`). Its probe runs mount(8), sockstat(1),
  netstat(1), ps(1) … inside the jail, and a crate's base rarely has
  them: "sh: mount: not found" was read as a mount table with nothing
  writable in it, no sockstat as no listener. The probe now reports
  which tools the jail lacks and each such section is a WARN; it no
  longer needs awk(1); sound sockets are told from the Wayland one.
- **`crated --version` started a second daemon** (`daemon/main.cpp`) —
  the flag did not exist and unknown arguments were skipped — which
  took the listening sockets over from the running one and removed
  them when it stopped. The validation runbook told operators to type
  exactly that.
- `crate validate`: a spec with `gui/mode: headless` was told to "set
  gui/mode=headless" (the `x11` option's warning ignored `gui/mode`).
  The websockify hint named `py311-websockify`; the package follows the
  default Python (`py312-` now).

#### Checked on FreeBSD 14.5 (QEMU guest; x11vnc 0.9.17, libvncserver 0.9.15, sway 1.12)

- 1.1.79: release 1.1.78 has x11vnc on `tcp6 *:5900` and `*:<port>` and
  answers "RFB 003.008" on the guest's global IPv6 address; 1.1.79 has
  it on `127.0.0.1:<port>` alone; `gui/vnc_bind6: "::1"` adds
  `[::1]:<port>` for x11vnc and a second websockify, nothing on the
  global address; the three spec refusals.
- 1.1.78: Xvfb with `-auth` — no cookie: "Authorization required", with
  it: fine; the cookie in the jail 0600, the jail's `/tmp/.X11-unix`
  with one socket; hooks see `DISPLAY` and `XAUTHORITY`; the `x11`
  shared mode shows the jail the one socket `DISPLAY` names, read-only;
  the security context against sway: 35 of 55 globals on the restricted
  socket (withheld: virtual keyboard and pointer, screencopy and image
  capture, data-control, foreign-toplevel, layer-shell, session-lock,
  input-method, output management, the manager itself, …), clients in
  the jail connect through the symlink, `kill -9` of the run makes the
  compositor refuse the socket.
- 1.1.75: hooks from `run:after-create-jail` on run in the jail (its
  interfaces, uid 0); `run:begin` in a throw-away jail; rootless
  refuses a spec with `run:begin`.
- Rootless, through crated's privops socket: `crate run` of a headless
  GUI crate, `crate gui list`, `crate stop`.
- Not run there: the `drm` backend and seatd, `gui/mode: gpu` and
  `nested`, real PipeWire / PulseAudio (stand-in sockets), warm
  templates, §4r and §4s, the network modes, a spec with `pkg/install`.

#### Tests

- `run_pure_test: jls_field`; `runtime_paths_pure_test:
  gui_registry_file`; `util_test`: `socketExists` next to the
  `fileExists` case that pinned the socket rejection;
  `run_gui_pure_test`: `host_socket_dirs`, `novnc_web_dirs`;
  `jail_audit_pure_test: report_missing_tools`; `privops_pure_test`:
  `signalNumber`; `validate_pure_test`: the `x11` warning under
  `gui/mode`.

#### Left open (TODO)

- CI runs no `crate create` / `crate run` on any FreeBSD: every item
  above passed it.
- Root's jails have no kernel name (`crate list` and `crate stop` show
  the jid); `crate audit` still needs the jail's own tools; `crate gui
  url` prints `localhost` whatever `gui/vnc_bind` is; `kill -9` of a
  run leaves its jail and its socket directories; rootless Wayland
  (crated's path gate for a source under XDG_RUNTIME_DIR) was not tried.

---

## [1.1.79] — 2026-11-24

**A VNC server crate starts no longer listens on IPv6 behind the
operator's back: with `gui/vnc_bind` at its loopback default, x11vnc
and the embedded server also answered on every IPv6 address of the
host, with no password unless one was set. IPv6 is now served only on
the address the new key `gui/vnc_bind6` names (`::1` for the IPv6
loopback), by the VNC server and by noVNC alike. Seen on Linux (x11vnc
0.9.16, libvncserver 0.9.14) and in both sources; not run on FreeBSD
yet (docs/on-hardware-validation.md §4u).**

#### Check your hosts

- A host that ran a crate with `gui/vnc: true` in `headless`, `nested`
  or `gpu` mode **and has an IPv6 address reachable from other
  machines** served that display — screen, keyboard and pointer — to
  whoever could reach TCP port 5900 or the VNC port over IPv6, without
  a password unless `gui/vnc_password` was set. Before 1.1.48 the
  server listened on every interface of both families; 1.1.48's
  "loopback by default" closed IPv4 only. A firewall that drops inbound
  IPv6 hid it.
  `sockstat -6 -l | grep -E 'x11vnc|crate'` on a host still running an
  older version shows the listeners (`*:5900`, `*:59NN`).

#### Fixed

- **x11vnc listened on `[::]:<port>` and `[::]:5900`**
  (`lib/run_gui.cpp`, `lib/run_gui_pure.cpp`). crate starts it with
  `-listen <gui/vnc_bind>`, 127.0.0.1 by default. That narrows IPv4
  only: x11vnc has its IPv6 mode compiled in as the default and takes
  the IPv6 address from `-listen6` — or from `-listen localhost` /
  `-localhost`, not from an IPv4 literal — so its second socket was on
  every interface; and libvncserver underneath opens a third one on
  its own default `ipv6port` 5900, any interface, whatever `-rfbport`
  says. x11vnc is now given `-no6` (or `-6 -listen6 <gui/vnc_bind6>`)
  and `-rfbportv6 0` (`RunGuiPure::x11vncListenArgs`). The last one is
  libvncserver's option and exists only in an IPv6 build, where
  `x11vnc -help` lists it: crate looks there first
  (`x11vncKnowsRfbPortV6`), since x11vnc exits on an option it does not
  know — and a library without IPv6 has no such listener.
- **The embedded VNC server (`gui/vnc_native`) listened on
  `[::]:5900`** (`lib/vnc_server.cpp`) for the same reason:
  `rfbGetScreen()` leaves `ipv6port` at 5900 and no IPv6 interface.
  It is set to 0, or to the VNC port on `gui/vnc_bind6`.
- **`gui/vnc_bind: "::1"` never worked outside `compositor` mode**:
  x11vnc does not start with `-listen ::1` ("failed to create rfb
  screen", into /dev/null), the embedded server fell back to 127.0.0.1
  and websockify then looked for it on `[::1]`. An IPv6 address there
  is now refused when the spec is read, with a pointer to
  `gui/vnc_bind6`; `compositor` mode (wayvnc, one address of either
  family) takes it as before.

#### Added

- **`gui/vnc_bind6`** (`vnc-bind6`): the IPv6 address the VNC server
  and noVNC listen on in addition to `gui/vnc_bind`. Default: none.
  `::1` gives the IPv6 loopback next to `127.0.0.1` — for a browser or
  an SSH tunnel that reaches `localhost` over IPv6 only. A numeric
  address, optionally with a `%scope`; anything but `::1` prints the
  same warning a non-loopback `gui/vnc_bind` does. noVNC gets a second
  websockify on that address and the same port (websockify takes one
  listen address); both connect to the VNC server over IPv4. Not valid
  in `wayland` mode (no VNC server) and `compositor` mode (wayvnc: one
  address, given as `gui/vnc_bind`). The port search also asks IPv6
  loopback when the key is set.

#### Tests

- `run_gui_pure_test`: `vnc_bind6` (the address syntax, loopback or
  not, which modes take which key) and `x11vnc_listen_args` (every
  combination of the two addresses and the library's IPv6 support; the
  `-help` probe).
- By hand, with a preloaded stand-in for the IPv6 socket calls (the
  test machine's kernel has no IPv6) that reports what a program binds:
  x11vnc as 1.1.78 started it binds 127.0.0.1:P, `[::]:5900` and
  `[::]:P`; with the new arguments 127.0.0.1:P alone, or with
  `[::1]:P`. The embedded server: `[::]:5900` before, nothing or
  `[::1]:P` now.

#### Left open (TODO §7)

- A listener that fails to start is not reported: x11vnc's and
  websockify's output goes to /dev/null.
- No IPv6-only VNC in the X11 modes: the IPv4 listener stays.

---

## [1.1.78] — 2026-11-14

**The display a jail gets is sealed or restricted where it used to be
open: the X servers crate starts want a cookie, the shared X11 mode
mounts one socket instead of the host's whole directory, noVNC listens
where VNC does, and on a Wayland host the jail gets a socket the
compositor restricts (a security context) instead of the compositor's
own. Services and hooks now see the jail's display. These were the
three items 1.1.77 left open in TODO §7; none of it has run on FreeBSD
yet (docs/on-hardware-validation.md §4t).**

### Changed behaviour — read before upgrading

- **noVNC listens on `127.0.0.1` by default.** websockify was started
  without a listen address and served the stream on every interface;
  it now listens on `gui/vnc_bind` like the VNC server it fronts. To
  reach noVNC from another machine, use an SSH tunnel or set
  `gui/vnc_bind` (with `gui/vnc_password`). `gui/vnc_bind` is now
  accepted in every mode that can have a VNC server — it was refused
  outside `gui/mode: compositor`, although x11vnc has taken it since
  1.1.48.
- **A client needs the cookie to open a `headless` / `nested` / `gpu`
  display.** Anything on the host that connected to `:10` and the like
  without one (a script, another user's `xdotool`) is refused. The
  cookie file is the `-auth` argument of the server (`ps`), and
  `crate gui list --json` does not print it; `crate gui screenshot`
  uses it by itself.
- **An `x11` shared jail sees one socket, read-only.** A jail that
  relied on reaching another display of the host through the shared
  directory, or on creating sockets there, no longer can. A host X
  server that restarts gets a new socket: restart the jail.
- **On sway 1.9+ / KWin 6 / Mutter 46+ a `gui: auto` / `gui.mode:
  wayland` jail no longer has the compositor's privileged protocols**
  (layer-shell, screencopy, virtual input, data-control, …). A jail
  that is meant to have them — a panel, a screen recorder — sets
  `gui/wayland_security_context: off`.

### Fixed

- **The X servers crate starts ran without access control.** Xvfb was
  started with `-ac`; Xephyr and Xorg with no `-auth`, which an X server
  takes as "every local client is welcome". Their sockets are in the
  host's `/tmp/.X11-unix`, so any local user — and any jail the shared
  X11 mode gave that directory to — could read the keystrokes and the
  screen of another tenant's display. Each run now makes a 16-byte
  `MIT-MAGIC-COOKIE-1`, writes it as a private 0600 Xauthority file
  (`RunGuiPure::xauthorityEntry`: one FamilyWild record, so the jail's
  different host name matches) and starts the server with `-auth`. The
  cookie is copied into the jail as `/var/run/crate-Xauthority` — after
  the spec's tmpfs mounts, owned by the user the command runs as — and
  `XAUTHORITY` points at it. x11vnc gets `-auth`; the embedded VNC
  server and the gpu-mode resolution probe present it through
  `X11Ops::useCookie` (XSetAuthorization, which leaves the environment —
  the HOST display's, for child processes — alone); `crate gui
  screenshot` finds the file in the GUI registry (an optional 8th field
  of the line). Xephyr also gets `-nolisten tcp` like the other two.
  Checked against a real Xvfb: no cookie and a wrong cookie are refused,
  the right one is accepted from a different host name.
- **The shared X11 mode mounted the host's whole `/tmp/.X11-unix`,
  read-write.** The jail reached every X server of the host, and could
  create entries there — for one, a socket named like the display a
  later run will be given (a file of the jail's root is uid 0 on the
  host, which the 1.1.74 owner check accepts). It now mounts a private
  directory
  (`/tmp/.X11-unix/.crate-host-XXXXXXXX`) holding a hard link to the
  socket of the display `DISPLAY` names, read-only — the arrangement
  1.1.74 introduced for the servers crate starts. A `DISPLAY` that is
  not a local socket (`localhost:10.0`) gets no mount. If the link
  cannot be made (`security.bsd.hardlink_check_uid` and a server of
  another user) the whole directory is mounted read-only with a
  warning. `crate audit` tells the three apart: this run's own server
  (PASS), the host display alone, the host's whole directory (WARN).
- **websockify listened on every interface** in front of an x11vnc that
  was on loopback and had no password unless `gui/vnc_password` was set
  — and with a non-loopback bind it looked for x11vnc on `localhost`,
  where it was not. Both addresses now come from `gui/vnc_bind`
  (`RunGuiPure::websockifyListenArg` / `websockifyTargetArg`; IPv6
  literals bracketed, a wildcard bind reached over loopback). A
  non-loopback bind without a password prints a warning.
- **`gui: auto` / `gui.mode: wayland` bound the host compositor's own
  socket**, which carries its privileged protocols: a client in the jail
  could type into, watch and drive every window of the session. crate
  now asks the compositor for a security context
  (`wp_security_context_v1`): it makes a listening socket in a private
  0700 directory under `XDG_RUNTIME_DIR`, hands it to the compositor
  with the sandbox engine `io.github.click0.crate`, the jail's name as
  the application id and the per-run jail name as the instance id, and
  mounts THAT socket in the jail. The compositor stops accepting on it
  when crate closes — or dies with — the pipe it keeps. No libwayland:
  the exchange is seven requests and three kinds of events, written in
  `lib/wayland_wire_pure` (encoding) and `lib/wayland_security_context`
  (the socket I/O, a 3 s timeout so a stuck compositor does not hang
  the run). New key `gui/wayland_security_context`: `auto` (default —
  the restricted socket when the compositor can, else its own socket
  with the 1.1.77 warning and the reason), `require` (the restricted
  socket or no run), `off` (the compositor's own socket on purpose).
  `crate doctor` has a `wayland-security-context` check; `crate audit`
  reports the restricted socket as a PASS. Checked against sway 1.9
  (headless): the restricted socket offers 29 of the compositor's 44
  globals — withheld are virtual keyboard and pointer, screencopy,
  export-dmabuf, data-control, foreign-toplevel, layer-shell,
  session-lock, input-inhibit, input-method, keyboard-shortcuts-inhibit,
  output management and power, gamma control and the security-context
  manager itself; `kill -9` of the owner makes the compositor refuse new
  connections; asking from inside a context is answered "not offered".
- **Services and hooks had no display.** The jail's `DISPLAY`,
  `XAUTHORITY`, `WAYLAND_DISPLAY` and `XDG_RUNTIME_DIR` went on the
  env(1) line of the main command only; what JailExec ran (`service x
  start`, `run:before-execute`, the healthcheck) got none — and before
  1.1.77 the root path gave them the HOST's values, which worked by
  accident against a shared display. `JailExec::setJailDisplayVar`
  carries the four on both paths: in the command's environment in
  process, and as new optional fields of the `exec_in_jail` privops
  request (`display`, `xauthority`, `wayland_display`,
  `xdg_runtime_dir`). The names are fixed and each value is checked for
  shape on the daemon's side (`PasswdPure::validateJailDisplayEnv`): a
  caller still cannot set an arbitrary variable.
- **A rootless `exec_in_jail` carried no `LANG`.** The request had
  `term` only; the root path has passed the operator's locale since
  1.1.77. New optional field `lang`, a plain locale name.
- **Jail environment values went onto the `sh -c` line unquoted** — the
  operator's `DISPLAY` among them. `setJailEnv` quotes every value.
- **Under a root `crate run` the jail's `XDG_RUNTIME_DIR`
  (`/tmp/wayland`) stayed root's, 0700**: a dedicated or named run user
  could not enter it. It is given to that user.

### Tests

- `wayland_security_context_test` (new): the wire encoding byte for
  byte, events cut at every offset, malformed sizes and strings; and
  the client against a stand-in compositor written in the test from the
  protocol text — the registry, the bind, both file descriptors (a
  client connecting to the path shows up on the fd the compositor got;
  the second fd hangs up when crate lets go), the metadata, "not
  offered", a protocol error, a compositor that hangs up, no leftovers.
- `run_gui_pure_test`: `xauthority_entry`, `local_display_number`,
  `websockify_args`, `wayland_context_policy`, the host-socket directory
  names. `jail_audit_pure_test`: the shared-mode directory and the
  restricted Wayland socket. `passwd_pure_test: jail_display_env`;
  `privops_client_pure_test` / `privops_wire_pure_test`: the new
  `exec_in_jail` fields round-trip and malformed values are refused.
- The unit test link line gains `-lpthread` (the stand-in compositor is
  a thread).

### Left open (TODO §7)

- The shared X11 mode still gives the jail the host's trusted cookie;
  an untrusted XSECURITY cookie would be an opt-in.
- A compositor without the protocol still gets the raw socket by
  default; the audio sockets (PipeWire / PulseAudio) are one shared bus.
- GUI under a rootless crate: the GUI registry in the root-owned
  `/var/run/crate` is not reachable (plausible, needs hardware).
- The clipboard proxy runs `jexec` with crate's environment.

---

## [1.1.77] — 2026-11-12

**The shares, mount targets and the socket proxy no longer follow a
symlink the jail made either: what 1.1.76 left open on the host's way
into the tree is closed, except a race against a running jail (TODO
§2). A container name finds only the caller's own crate jails, `crate
console` / `info` / `export` no longer fall back to whatever jail
matches loosely, and a command run in a jail gets an environment of its
own instead of crate's. The shared Wayland display, which hands a jail client the
whole host session, now warns like `x11` shared already did.**

- **files/share followed links in the tree** (`lib/run.cpp`,
  `lib/fs_beneath.cpp`). The share code linked, copied, unlinked and
  touched `<tree>/<jail file>` by path as host root. A symlink at the
  jail file sent the host's own file to the share's host path (link(2)
  follows it; a copy of /etc/master.passwd landed in the operator's
  file), and a symlinked directory put the hard link — a host file the
  user can write, in a host directory — or the mount target outside the
  tree. The jail's side now goes through FsBeneath (new `touch`,
  `linkIn`, `linkOut`, `parentDevice`): a link from the jail is made only
  from a regular file and checked again after linking, and the host's
  side is followed as before (a dotfile that is a symlink still shares).
- **Mount targets and nmount(2)** (`lib/mount.cpp`, `lib/run.cpp`,
  `lib/run_gui.cpp`, `lib/mounts_pure.cpp`). Directories for dirs/share,
  tmpfs, the thin jail, /tmp/.X11-unix, /tmp/wayland, the PulseAudio and
  seatd sockets were made with mkdir / create_directories, which follow
  links on the way, and nmount(2) follows a link anywhere in the mount
  point. The targets are made through FsBeneath now, and on the root
  path Mount refuses a mount point that does not resolve to itself
  (`realpath`) — the rule crated has applied to rootless mounts since
  1.1.35. Only the part inside the jail has to resolve to itself: the
  way to the jail root is the host's (`RuntimePathsPure::crateJailRootOf`),
  so a host whose /var or /var/run is a symlink still mounts. Mount
  points are normalised first (`//`, `/.`, a trailing
  slash), so `dirs/share` with a trailing slash still mounts. A share or
  tmpfs whose jail path runs through a symlink of the jail's own base
  (`/etc/unbound`, or `/home` where pw(8) of FreeBSD 13 made it a link)
  is refused now; `run/user` creates /home as a directory before pw
  does. The
  mounts still go by path after the check, and the shares come after
  /etc/rc: a jail process that swaps a component in between wins —
  that race stays in TODO §2 with the way to close it.
- **socket_proxy's socat bound by path** (`lib/run_services.cpp`).
  `UNIX-LISTEN:<tree>/<path>` let a symlinked directory put the
  root-owned socket into a host directory. socat now runs in the
  directory opened through FsBeneath (fchdir) and binds the bare name.
- **A container name reached other tenants' and non-crate jails**
  (`lib/jail_query.cpp`, `lib/run_pure.cpp`, `lib/runtime_paths_pure.cpp`,
  `daemon/routes.cpp`, `daemon/control_socket.cpp`). findContainer
  returned any jail with that kernel name or jid — a bastille `web` was
  stopped, restarted or updated — and matched the container name across
  every tenant: root's `crate stop web` with its own web not running
  stopped another tenant's web_pidN. Now (`RunPure::chooseContainer`)
  only crate jails count; for crate(1) the container name matches the
  caller's own jails (`/var/run/crate/<euid>/…`; others' stay reachable
  by kernel name or jid); a jid that names another jail than the
  container name is ambiguous (container `3` was shadowed by jid 3).
  crated, which is root but answers for its peers, keeps matching the
  container name among every tenant's jails (`anyOwner`) — the pool ACL
  judges the jail that was found, and two tenants' `web` are a 409 — and
  its start checks the container name of what it was given (start
  web_pid1 missed a running web_pid999).
- **`crate console web` could open a root login in `webapp`**
  (`lib/console.cpp`, `lib/info.cpp`, `lib/export.cpp`). After
  findContainer they fell back to "jail-"+name as a prefix, any jid
  stoi() read out of the name and the hostname — by default the host's,
  for every jail — and so bypassed the ambiguity refusal. Removed; an
  ambiguous name says how many jails it names. `crate export`'s default
  file name comes from the container name, not the hostname, which the
  jail can set (and which may hold '/').
- **The jail got crate(1)'s environment** (`lib/jail_query.cpp`,
  `lib/passwd_pure.cpp`, `daemon/privops_handlers.cpp`). On the root path
  a command run inside the jail (rc, services, hooks, the healthcheck,
  the command itself) inherited what crate(1) runs with. That is not the
  operator's shell — `cli/main.cpp` rebuilds the environment from a short
  list at startup, so tokens or SSH_AUTH_SOCK never got there — but it
  held the host's DISPLAY, WAYLAND_DISPLAY, XAUTHORITY and
  XDG_RUNTIME_DIR, host values that are wrong inside the jail, and
  differed from what the same command gets under rootless. Both paths
  build it with `PasswdPure::jailExecEnv` now: PATH, HOME, SHELL, USER,
  LOGNAME, TERM, and on the root path LANG (the operator's locale, as
  before). What crate sets for the command itself (CRATE, DISPLAY,
  XAUTHORITY, …) still travels in its env(1) line; services and hooks do
  not get those (TODO §7).
- **`crate logs` read the jail's /var/log/messages by path**
  (`lib/lifecycle.cpp`): a symlink the jail put there printed a host file,
  a FIFO hung the command. Read through FsBeneath, regular files only.
- **`crate import` wrote through a dangling symlink** (`lib/import.cpp`):
  copy_file took a link at the derived output name (another user's
  `/tmp/x.crate -> …` next to `/tmp/x.txz`) for a missing file and wrote
  through it as root; chown followed it too. The output is a new file now
  (O_EXCL, O_NOFOLLOW), owned through its descriptor — the import side of
  1.1.71's export fix. `CRATE_PATH_SHA256` replaces the spelled-out
  /sbin/sha256.
- **The shared Wayland socket bound into the jail had no warning**
  (`lib/run_gui.cpp`). `gui: auto` / `gui.mode: wayland` nullfs-mount the
  host compositor's `$WAYLAND_DISPLAY` socket, whose privileged protocols
  (virtual keyboard/pointer, screencopy, data-control, foreign-toplevel)
  let a jail client inject input into, capture and drive the whole host
  display session — other jails' GUI windows and the host's own included,
  the same exposure as `x11` shared. The X11 path warned; the Wayland
  bind only logged, and the X11 warning even misfired for a Wayland-only
  run (it routes through the shared block but binds no X11 socket). Each
  path now warns only when it binds — the Wayland one once the socket is
  mounted — with its own ack env var
  (`CRATE_X11_SHARED_ACK`, `CRATE_WAYLAND_SHARED_ACK`). The real fix — a
  socket restricted through `wp_security_context_manager_v1` — is TODO §7;
  the shared display plane is documented as a single trust domain, not a
  cross-tenant boundary.
- Docs: the on-hardware runbook §4s; `docs/trust-model.md` /
  `trust-model.uk.md` gain a "Shared display plane" section.

## [1.1.76] — 2026-11-12

**The host no longer follows a symlink the jail made when it writes into
the jail's tree, and a rootless `crate run` mounts the jail's /dev
through crated instead of failing with EPERM.**

- **Host writes into the tree followed symlinked directories**
  (`lib/fs_beneath.{h,cpp}` new; `lib/run.cpp`, `lib/run_net.cpp`,
  `lib/run_services.cpp`, `lib/run_gui.cpp`, `lib/run_jail.cpp`).
  `crate run` writes /etc/rc.conf, /etc/hostid, /etc/resolv.conf, the
  crontabs, the init marker, /run.sh, the dns_filter and D-Bus configs
  and the X cookies into the tree as host root, by path. O_NOFOLLOW
  guarded the last component only, so a symlinked directory — `/etc ->
  /etc`, absolute, resolves against the host's root when the host walks
  it — sent the append to the host's own /etc/rc.conf. A --warm-base
  clone's tree was written by the source jail's root, and an archive can
  carry any link. These writes now go through `FsBeneath`: the path is
  walked one component at a time with openat(2) and O_NOFOLLOW, a
  symlink anywhere on it is refused, "." and ".." too; a FIFO, device
  or directory where a file is expected is refused instead of blocking
  or being truncated; a copy replaces whatever the jail left at the
  destination; chown / chmod act on the open descriptor. The user's home
  in the jail is made the same way (a `/home -> /` put it in the host's
  root, owned by the user).
- **The X-cookie move copied a host file to the run user**
  (`lib/run.cpp`). 1.1.71's move of /root/.Xauthority to the run user's
  home ran for every root `crate run` and followed a link the jail's
  root had placed there: `/root/.Xauthority -> /etc/master.passwd`
  copied the host's file into the jail, owned by the run user. Both ends
  go through FsBeneath now; a link stops the move with a warning.
- **Rootless `crate run` failed on the jail's /dev** (`lib/mount.cpp`,
  `lib/privops_*`, `daemon/privops_handlers.cpp`). The devfs was
  nmount(2) from crate(1) — EPERM for a non-root caller, before any of
  the jail existed. New privops verb `mount_devfs`: a devfs at
  `<path>/dev` only, MNT_IGNORE, gated by `target` like `mount_tmpfs`
  (the caller's own jail or path prefix); unmounted by `unmount_nullfs`.
  `cow:` with backend unionfs has no verb and is refused under rootless
  up front instead of with EPERM after the shares were mounted.
- `dbus:` with a session bus failed when the jail had dbus installed:
  `mkdir` of /usr/local/etc/dbus-1 and /var/run/dbus refused an
  existing directory (EEXIST). dns_filter's unbound directory too.
- Docs: crate.5 (`cow/backend` unionfs under rootless), trust-model
  (mount_devfs among the path-gated verbs; mount_tmpfs was listed under
  `mount_path`), the on-hardware runbook §4r.

## [1.1.75] — 2026-11-12

**Nothing the jail controls runs or is read as the host's root any more:
`scripts:` sections run inside the jail (or, before it exists and after
it is gone, in a throw-away jail), and a warm template runs with a spec
kept outside its tree.**

- **Hooks ran as `chroot <tree> /bin/sh` as host root** (`lib/run.cpp`,
  `lib/scripts_pure.cpp`). Every `scripts:` section did — with the host's
  network and no jail limits — and from run:after-create-jail on the
  jail's root could have replaced /bin/sh, or any command a hook calls,
  which then ran as host root and could leave the chroot. Under rootless
  chroot(8) was EPERM, so a spec with scripts did not run at all. Now
  the sections from run:after-create-jail to run:before-remove-jail run
  inside the jail as its root (jail_attach; crated's exec_in_jail under
  rootless): the jail's network and limits. run:begin,
  run:before-create-jail and run:after-remove-jail run in a throw-away
  `jail -c path=<tree> ip4=inherit [ip6=inherit] command=/bin/sh -c …`
  (no vnet, gone when the command exits); they need root, and a rootless
  run refuses a spec that has them up front instead of failing with
  EPERM — run:after-remove-jail did so in the middle of the teardown. A
  failing run:before-remove-jail no longer skips the removal of the jail.
  The crontab `chmod 0600` runs inside the jail too.
- **A warm template could grant itself shares, scripts and `allow.*`**
  (`lib/warm.cpp`, `lib/warm_pure.cpp`, `lib/run.cpp`, `cli/`).
  `crate run --warm-base` read +CRATE.SPEC and +CRATE.THIN from the
  clone — files the source jail's root could rewrite before `template
  warm`. The spec a template runs with now lives in a root-only store,
  `/var/db/crate/warm/<guid>.spec` (and `.thin`), keyed by the template
  dataset's ZFS guid. `template warm` fills it from `--spec
  <file.crate>`, else from the .crate the jail was started from (the
  spec registry), else from the base template's entry; `run
  --warm-base` reads only that and refuses a template without an entry.
  **A template made before 1.1.75 needs one `crate template trust
  <dataset> --spec <file.crate>`** (new subcommand) before it runs
  again.
- Hygiene: `create.cpp`'s chroot calls and warm's zfs calls use the
  `CRATE_PATH_*` names (`/usr/sbin/chroot`, `/usr/bin/env`, `/usr/sbin/pw`,
  `/sbin/zfs` were spelled out); `CRATE_PATH_CHMOD` is new.
- Docs: crate.5 (every hook section, in run order, and where it runs —
  `create:begin` was documented, the section is `create:start`; template
  warm / trust), README / README_UK, usage text, shell completions, the
  on-hardware runbook §4q.

## [1.1.74] — 2026-11-12

**Six HIGH findings of the 1.1.71 bug hunt: one tenant can no longer
lock everyone out of privops, nor a viewer token the HTTP API; the
`firewall:` policy only touches the jail's own traffic and no longer
wipes bridge-mode SNAT; netgraph mode checks every step and cannot leave
the host NIC cut off; `crate snapshot restore` never destroys newer
snapshots; a nested, headless or gpu jail sees only its own X server.**

- **privops: one tenant blocked the socket for everyone**
  (`daemon/audit_per_user.cpp`, `daemon/privops_listener.cpp`,
  `lib/privops_nv_pure.cpp`). A FIFO at `/var/run/crate/<uid>/audit.log`
  (the directory is the operator's) made the root audit open, O_WRONLY
  without O_NONBLOCK, wait for a reader — the fstat check came after it
  — so 64 cheap requests pinned the listener's 64 slots and everyone got
  503 until a restart. The open is non-blocking now (a FIFO without a
  reader is ENXIO, one with a reader is refused by the fstat), one uid
  holds at most 16 of the slots, and after the header peek the listener
  waits for header + data with the 30 s deadline before nvlist_recv
  runs: libnv select()s without a timeout, so SO_RCVTIMEO did not bound
  a client that went quiet after a valid header (408 now).
- **A viewer token took the HTTP API down** (`daemon/routes.cpp`,
  `daemon/server.cpp`). The log-follow cap was 32, the size of the
  default worker pool, stats/stream (SSE) had none, and a quiet log
  never writes, so a closed client was never noticed: 32 `?follow=true`
  requests left `/healthz` and every other route without a thread, and
  `Server::stop()` waited for them (`service crated stop` hung). Both
  streams share a cap of 8, taken with a compare-and-swap, check
  `sink.is_writable()` on every tick, and end when the server stops.
- **The `firewall:` policy was not scoped to the jail**
  (`lib/auto_fw_pure.cpp`, `lib/pfctl_ops.cpp`, `lib/spec_pure.cpp`,
  `lib/run.cpp`). The anchor ended with `pass all` / `block drop all`,
  and the host evaluates `crate/*` for its own packets too: `default:
  block` (chromium-privacy) blocked the host's new connections, `default:
  allow` passed what non-quick host rules block. Every rule now matches
  `from <jail ip>` and is `quick` — `block drop quick from <ip> to
  <cidr>`, `pass quick proto tcp|udp from <ip> to any port N`, `block
  drop quick from <ip> to any` for `default: block` — and `default:
  allow` adds no rule. The policy governs what the jail sends;
  connections to the jail are left to the host's ruleset and rdr (the
  old `block drop all` dropped them along with the host's own). block-ip entries are validated as CIDRs
  (`crate validate` refuses a bad one; they went into the ruleset text
  as written). In bridge mode the policy load replaced the SNAT/rdr
  loaded into the same anchor just before (`pfctl -a X -f -` replaces
  the whole anchor); it carries them along now, nat/rdr first. In NAT
  mode a host without pf fails with what is missing instead of a bare
  pfctl error.
- **netgraph mode could not work and could cut the host NIC off**
  (`lib/netgraph_ops.cpp`, `lib/run_net.cpp`, `lib/run_pure.cpp`,
  `lib/run.cpp`). `NetgraphOps::show` called NgNameNode — the setter —
  with an uninitialised buffer, which renamed the eiface; every
  mkpeer / name / connect result was ignored; the bridge name
  `crate_br_<jail name>` was cut to NG_NODESIZ, could hold a '.' and was
  the same for a jail's main and extra interfaces; the teardown was
  armed only after the setup returned, so a failed run left the
  ng_bridge on the NIC's `lower` hook and the NIC's inbound traffic was
  lost until `ngctl shutdown` or a reboot. `show` is `ngctl show` only,
  every step is checked and a failure shuts the bridge down, bridges are
  `crate_br_<jid>_<n>`, the eiface name is parsed and checked, and the
  teardown (main and extra interfaces) is armed as soon as the interface
  exists.
- **`crate snapshot restore` destroyed newer snapshots**
  (`lib/zfs_ops.cpp`). With libzfs (HAVE_LIBZFS, the port's default)
  `zfs_rollback()` itself destroys every snapshot newer than the target
  and their clones — what `zfs rollback` refuses without -r — so backup
  and replicate bases and templates cloned from a newer @warm-* went
  silently. The restore always runs `zfs rollback` without -r, which
  refuses and names the newer snapshots.
- **gui nested gave the jail the host display** (`lib/run_gui.cpp`,
  `lib/run_gui_pure.cpp`, `lib/jail_audit_pure.cpp`). The nested,
  headless and gpu modes nullfs-mounted the host's whole /tmp/.X11-unix,
  and nested also got a copy of the host's .Xauthority: DISPLAY=:0 from
  the jail reached the host X server with a valid cookie (keylogging,
  input injection), and :N every other run's Xvfb, which runs `-ac`.
  The jail's /tmp/.X11-unix is now a read-only nullfs of a private
  directory `/tmp/.X11-unix/.crate-XXXXXXXX` holding only a hard link
  to the socket of the server crate started (checked to be a socket of
  ours or root's; the run fails rather than fall back), removed at
  teardown. The host cookies go to the shared mode only — also no longer
  to compositor, none, wayland, and auto resolved to headless or gpu.
  `crate audit` reports such a socket as PASS.
- Docs: crate.5 (firewall policy, snapshot restore, X11 isolation),
  README / README_UK (X11 modes), the on-hardware runbook §4p.

## [1.1.73] — 2026-11-12

**Root's jail directories move from /var/run/crate into /var/run/crate/0
(0700), and /var/run/crate itself becomes 0711: unprivileged users reach
crated's privops socket, its control sockets and their own per-user
roots at last, while jail trees stay out of their reach. A --warm-base
clone is mounted where the jail expects it on any layout.**

- **Non-root users could not reach any of crated's sockets**
  (`lib/misc.cpp`, `lib/runtime_paths_pure.cpp`, `daemon/main.cpp`).
  crated — and every root `crate` call — set /var/run/crate to 0700, and
  the default privops socket, `crated.sock`, `control/*.sock` and the
  per-user roots `/var/run/crate/<uid>` all live under it: the rootless
  path and the per-group control sockets were unreachable. 0711 alone
  would not do: root's jail trees sat directly in /var/run/crate, their
  paths are public (jls), and a searchable parent lets any host user run
  a setuid binary a jail's root planted in its tree. Root's jail
  directories, the `crate create` chroots and the unionfs overlays now
  live in `/var/run/crate/0` (the per-user root of uid 0, 0700), and
  /var/run/crate is 0711. While a jail tree of an earlier release still
  sits directly in /var/run/crate it stays 0700 (crated says so at
  start); once those containers are stopped or `crate clean` has removed
  the orphans, the next root `crate` call opens it.
- **crated's artifacts** (`daemon/routes.cpp`, `lib/lifecycle.cpp`): the
  export and import endpoints write into `/var/run/crate/0` — an export
  `<name>-<unixtime>.crate` (the whole container) or an upload would
  have been readable in a searchable /var/run/crate by anyone who
  guessed the name. The start endpoint and `crate restart` look for
  `<name>.crate` there first and in /var/run/crate second.
- **--warm-base clones are mounted at the jail path** (`lib/zfs_ops.cpp`,
  `lib/run.cpp`). The clone inherited its mountpoint from the parent
  dataset, which is the jail path only when the jails directory is that
  dataset's mountpoint — never on a default install, and not with the
  new subdirectory; libzfs' `zfs_clone()` did not mount it at all. The
  clone is now made with `zfs clone -o mountpoint=<jail path>`.
- `crate list` names a jail without a kernel name after its directory
  wherever that sits (`RuntimePathsPure::crateJailDirName`), and `crate
  clean` sweeps orphans and overlays in both places.
- crated.8 FILES describes /var/run/crate and /var/run/crate/0; the
  README and crate.5 examples show the new path.
- Tests: +1 unit case (`runtime_paths_pure_test`). The two releases' on-
  hardware checks are docs/on-hardware-validation.md §4o.

## [1.1.72] — 2026-11-11

**The post-1.1.71 bug hunt's HIGH findings that broke a basic setup or
destroyed data: a root `crate run` works again next to crated's privops
socket, crated creates its registry directory instead of aborting on the
first start, privops accepts the rulesets crate sends, a tenant can no
longer remove a jail by its jid, `crate clean` and the run teardown stop
deleting what is mounted under a jail, `clean` keeps the pf anchors of
running jails, backup / replicate / template warm stop taking the
host's root dataset, a stack's network_policy stays in force, crate-hub
polls TLS nodes, and crate-snmpd speaks AgentX with the right PDU
numbers.**

- **A root `crate run` failed whenever crated's privops socket existed**
  (`lib/privops_client_pure.cpp`, `lib/run.cpp`, `lib/spec_registry.cpp`,
  `lib/network_lease*.cpp`, `daemon/privops_handlers.cpp`).
  `detectSocketPath` did not look at the uid, so root went through
  privops with uid 0's per-user layout, and `ensure_user_root` answered
  400 to peer uid 0: every root `crate run` — and every start and
  restart crated spawns itself over HTTP and the control sockets — died
  as soon as crated listened on the default path. Root now keeps the
  direct path (an explicit `CRATE_PRIVOPS_SOCKET` still wins, with the
  /var/run/crate layout), and crated answers `ensure_user_root` for uid
  0 with the legacy root instead of 400.
- **crated aborted on the first container start** (`daemon/main.cpp`,
  `daemon/privops_handlers.cpp`). Nothing created `/var/db/crate` — not
  crated, the rc script or the package — so every owner-registry persist
  threw, and the status-stream watcher thread did not catch it:
  `std::terminate`. The registries lived in memory only, so after a
  restart every tenant jail was unknown. crated creates the directory
  0700 at start (refusing a symlink or a foreign owner), and a failed
  persist is logged, with the row kept in memory.
- **privops refused every pf ruleset crate sends**
  (`lib/privops_pure.cpp`). `add_pf_rule` took one line, but an anchor's
  text is a ruleset: NAT with `firewall:` did not start
  (chromium-privacy) and bridge jails ran without SNAT, rdr or policy.
  `validatePfRuleset` holds each line to the single-rule checks, up to
  32 KiB; the anchor is still loaded in one call.
- **A tenant could remove any jail by its jid**
  (`lib/privops_authz_pure.cpp`, `lib/privops_pure.cpp`). jail(8) and
  `ifconfig -vnet` read an all-digit name as a jid, and the name registry
  never knows such a name, so `destroy_jail` / `reclaim_iface_from_vnet`
  with name "17" got the bootstrap Allow. An all-digit name — any length,
  "0000000017" too — is now gated strictly as that jid; a name starting
  with '-' is refused.
- **`crate clean` and the run teardown deleted what was mounted under a
  jail** (`lib/util.cpp`). `rmdirHier` walked into mount points: after a
  killed `crate create` `clean` emptied the host's `/var/cache/pkg`,
  after a crashed run the `$HOME` shares, and a teardown whose unmount
  had failed walked its read-write shares as root. It now refuses a tree
  with anything mounted under it (`getfsstat`; nothing is deleted, and
  clean reports why), never descends into another file system (`st_dev`),
  and removes a symlink instead of following it; `rmdirHierExcept` skips
  mount points too.
- **`crate clean` flushed the pf anchors of running jails**
  (`lib/clean.cpp`, `lib/run_pure.cpp`). Anchors are
  `crate/<name>_pid<N>`, but a root-path jail is named by its jid, so the
  name test flushed the SNAT, rdr and firewall policy of every running
  root jail. An anchor is kept while its `crate run` (pid N) lives.
- **backup / replicate / template warm took the host's root dataset**
  (`lib/zfs_dataset.cpp`, `lib/warm.cpp`, `lib/util.cpp`). They used the
  dataset *containing* the jail directory, and a plain `crate run` jail
  is a directory — on a default install inside the root dataset: `crate
  backup web` sent the whole host, `template warm --promote` re-parented
  the boot environment. They now require the jail's own dataset (a
  --warm-base clone) and say so otherwise; backup and replicate find the
  jail by container name as well. A plain run getting a dataset of its
  own is in TODO §7.
- **A stack's network_policy was removed right after `stack up`**
  (`lib/stack.cpp`, `lib/util.h`). The rules' RunAtEnd guards lived in a
  local vector, so returning from `stack up` removed them: default-deny
  and stack isolation never applied. They are disarmed on success
  (`RunAtEnd::disarm`); `stack down` removes the rules.
- **crate-hub could not poll any TLS node** (`hub/main.cpp`,
  `hub/api.cpp`). Only `poller.cpp` built httplib with OpenSSL support;
  `main.o` links first, so the binary got the non-SSL `httplib::Client`
  and every `tls: true` node failed with "'https' scheme is not
  supported" — permanently down, and HA ordered failovers of healthy
  containers; `crate-hub schedule --hub-url https://…` aborted. Every
  hub object now defines the macro.
- **crate-snmpd's AgentX PDU numbers were off by one**
  (`snmpd/mib_pure.*`, `snmpd/mib.cpp`). Get, GetNext and GetBulk are 5,
  6 and 7 (RFC 2741), not 6, 7 and 8: snmpget got an empty answer and
  snmpwalk nothing. GetNext now honours the include bit and the range
  end, GetBulk is answered (non-repeaters, then up to max-repetitions),
  and TestSet is refused with notWritable.
- Not in this release: `/var/run/crate`'s 0700, which keeps non-root users
  away from crated's sockets, needs a layout decision first — 0711 alone
  would expose root-path jail trees (setuid binaries planted by a jail's
  root) to every host user. TODO §1 lists the options.
- Tests: +8 unit cases (`privops_client_pure_test`, `privops_pure_test`,
  `privops_authz_pure_test`, `run_pure_test` +1 each, `snmpd_agentx_test`
  +4) and extended validator tests. crate-hub and crate-snmpd were also
  built and linked on Linux; the old hub binary aborts on an https URL,
  the new one connects.

## [1.1.71] — 2026-11-08

**The bug hunt's MED findings: a tenant can no longer nullfs-mount a
directory that holds every tenant's slice, `${VAR:-default}` works (and
`examples/webapp.yml` parses at last), a profile's `.local` can no longer
slip loosening keys past the policy, profiles rebuild when their content
changes rather than their mtime, `etc/keep` keeps files the jail already
has, `run/user` gets its own HOME and X cookie under a root `crate run`,
`profile-from-trace` shares listed directories as directories, `crate
audit` stops warning about a well-isolated jail, backup and export
streams are private files, and crated starts warm-base containers.**

- **A tenant could nullfs-mount every tenant's rootfs**
  (`lib/privops_authz_pure.cpp`). `mount_nullfs`'s source gate refused a
  source *inside* another tenant's slice of `path_master_prefix`, but not
  one *above* the tenant root: `/var/run`, `/var` or `/` went through,
  mounted read-write into the caller's own jail, and `exec_in_jail` as
  root there reached every tenant's tree. A source that contains the
  tenant root is now `DenyForeignSource` too (the source is canonical by
  then — the 1.1.35 realpath gate). trust-model.md said the source end
  had been closed since 1.1.17; it says what is closed now.
- **`${VAR:-default}` was not supported** (`lib/spec_pure.cpp`,
  `lib/spec.cpp`, `lib/stack.cpp`). `SpecPure::substituteVars` replaced
  only an exact `${KEY}`, and only when some `--var` was given, so
  `examples/webapp.yml` did not parse (the port key
  `${LISTEN_PORT:-8080}` went to the port-range parser),
  `examples/postgres.yml` handed pkg the literal
  `postgresql${PG_VERSION:-16}-server` after base was extracted, and the
  stack files' defaults reached their members as text — the stack file
  went through its own copy of the substitution, which had the same
  gap. One left-to-right scan now takes the value of a given, non-empty
  `KEY` and the default otherwise, also with no `--var` at all
  (`create`, `run`, `validate`, `list`, `wrap` and the stack file); the
  default may nest (`${TURN_DOMAIN:-${DOMAIN}}`); inserted values are
  never rescanned. A `${KEY}` whose key was not given still stays as
  text for a script's own shell variable, and `${VAR-default}` (no
  colon) is left to the shell. The lite FreeBSD CI now runs `crate
  validate` on every `examples/*.yml`, not only `nginx.yml` — and its
  first run found four more that never got past `crate create`:
  `matrix-coturn.yml`, `matrix-nginx.yml`, `multi-interface.yml` and
  `nginx-vlan.yml` declared `inbound-tcp` / `inbound-udp` in bridge
  mode, where the spec refuses them (port forwarding is NAT-only; a
  bridged jail is reached at its own address). The maps are gone and a
  comment says where the ports are. `examples/**` left the workflow's
  `paths-ignore`, so a change to an example runs the check too.
- **The `.local` key policy could be sidestepped** (`lib/profile_pure.cpp`,
  `lib/profile.cpp`). The forbidden keys were compared as exact
  top-level strings: the parser's other spelling (`security-advanced`,
  `socket-proxy`) passed; the listed `securelevel` is no key at all —
  `security/securelevel` was allowed; a second `share:` under `dirs`
  went unchecked (yaml-cpp's lookup answers with the first, the merge
  and the parser take both); `devices`, `ipc/raw_sockets` and
  `zfs/datasets` were not listed. Keys are now key paths in the `_`
  spelling, checked on the top level and one level down;
  `security/{securelevel,enforce_statfs,children_max,allow_*}`,
  `ipc/{raw_sockets,sysvipc}`, `zfs/datasets` and `devices` join the
  list, and a key named twice (in either spelling) is refused. The
  overlay is checked on every run now, not only before a rebuild.
- **Profile caches were rebuilt by mtime** (`lib/profile.cpp`,
  `lib/profile_pure.cpp`). The `.crate` was rebuilt only when the
  profile or the `.local` was newer than it, in whole seconds: a removed
  `.local`, another spec winning the search order, a file replaced by an
  older copy (`cp -p`, a package upgrade) or other `--var` values kept
  the old archive. `~/.local/share/crate/profiles/NAME.key` now holds
  the sha256 of the merged spec text (which names its sources), the
  `--var` values and the crate version; the archive is reused only when
  that matches and the archive is newer than the merged spec it was
  built from (nanoseconds). The root recipe printed to an unprivileged
  operator carries the `--var` values. The first run after the upgrade
  rebuilds once.
- **`etc/keep` failed on a file the jail already had** (`lib/create.cpp`).
  Only directories were removed before the copy, and the file copy
  refuses an existing destination: base.txz ships `/etc/hosts`, so the
  typical `etc/keep: [localtime, hosts, ssl]` aborted `crate create`,
  and `etc/keep: [resolv.conf]` always failed (create copies one in
  first). Whatever the jail's `/etc` has under the name is removed
  first — by `lstat`, so a symlink in the jail's `/etc`, whose absolute
  target would be the host's, is unlinked and never written through.
- **`run/user` under a root `crate run` kept root's environment**
  (`lib/jail_query.cpp`, `lib/run.cpp`, `lib/run_pure.cpp`). The user
  switch in `JailExec` only called `setuid()`, so the command ran with
  `HOME=/root`, `USER=root` — and `/root` is 0700. After the switch the
  user's own `HOME`, `USER`, `LOGNAME` and `SHELL` are set from the
  jail's passwd and the working directory is the home, as `jexec -l` and
  crated's `exec_in_jail` already did. The X cookie (`.Xauthority`,
  `.ICEauthority`), which both GUI copy steps put into the jail's `/root`,
  moves into the run user's home, owned by it, and `XAUTHORITY` points
  there.
- **`profile-from-trace` read a directory listing as a file**
  (`lib/trace_pure.cpp`). An `O_DIRECTORY` open was a file read: a
  first-level `$HOME` directory landed in `files/share`, which `crate
  run` then refused (a file share wants regular files); outside `$HOME`
  the parent was shared — `/zdata/photos` shared all of `/zdata`, `/srv`
  nothing. A listed directory is now shared as itself; `/`, `/usr`,
  `/var`, `/home` and the like (ancestors of the system prefixes and of
  `$HOME`) and listings of `~/.config` / `~/.local/share` are skipped.
- **`crate audit` warned about a well-isolated jail**
  (`lib/jail_audit_pure.cpp`). The gateway probe ran `nc -z` without
  `-v`, so a refused or timed-out connect printed nothing and came out
  as WARN "nc(1) result not understood" instead of its PASS; and
  `bpf*`, which crate unhides for every `net` spec, was classed with
  `mem` / `kmem` as a host device. bpf is its own class now: PASS in a
  vnet jail (it sees the jail's own interfaces), WARN without vnet. Any
  WARN makes `crate audit` exit non-zero, so a networked jail used to
  fail it.
- **Backup and export streams were 0644 and followed symlinks**
  (`lib/util.cpp`, `lib/backup.cpp`, `lib/export.cpp`). The output file
  of `Util::execPipeline` was opened by the last child with
  `O_CREAT|O_TRUNC`, 0644, through whatever sat at the path: with
  `--output-dir` / `-o` in a directory others can write (`/tmp`) and a
  predictable name, a planted symlink made root overwrite any file, and
  the stream — a plain, decrypted `zfs send` of the jail, or the whole
  container — was world-readable. `execPipelineToPrivateFile` creates a
  new file, 0600, with `O_EXCL|O_NOFOLLOW`; backup and export use it,
  and only a partial file they created is removed on failure (export's
  existence check is an `lstat` now, so a dangling link no longer
  passes). The parent opens every pipeline output file now, never
  through a symlink, and reports why it could not.
- **crated could not start a warm-base container**
  (`daemon/control_socket.cpp`, `daemon/routes.cpp`,
  `lib/spec_registry_pure.cpp`). Start and restart — control socket and
  HTTP — resolved the registry with `SpecRegistry::lookup`, which
  answers "" for a `<name> warm-base=<dataset>` entry: such a container
  could be stopped there but never started again (404).
  `SpecRegistryPure::runArgsFor` gives the `crate run` arguments of
  either form (`-f <path>`, or `--warm-base <dataset> --name <name>`).
- `CRATE_PATH_CP` joins `lib/pathnames.h` (`etc/keep` directories).
- Tests: +13 unit cases (`spec_subst_test` +5, `profile_pure_test` +3,
  `privops_authz_pure_test`, `trace_pure_test`, `jail_audit_pure_test`,
  `run_pure_test`, `spec_registry_pure_test` +1 each, and extended
  `local_forbidden_keys` / `rebuild_decision` / device classes).
  On-hardware checks for what unit tests cannot reach are in
  docs/on-hardware-validation.md §4n.

## [1.1.70] — 2026-11-06

**The bug hunt's HIGH findings and the regressions of 1.1.65–1.1.69:
no host descriptor reaches a jail any more, a tenant can no longer
rewrite a shared or foreign devfs ruleset, `backup-prune` stops deleting
other jails' backups, the HTTP export packs only the container,
`restart` / `stop` / `start` find a container by the name it was started
under, the firefox and chromium profiles open a window again — and a
plain `crate run` no longer dies with SIGSEGV after its jail is removed,
warm-base runs stop leaking ZFS clones, `crate clean` keeps warm-base
registry entries, a stack with NAT members starts again, `crate -p stack
up` starts its members, and crated reaps the `crate run` processes it
spawns.**

- **Host descriptors leaked into every jail** (`lib/ifconfig_ops.cpp`,
  `lib/util.cpp`, `lib/jail_query.cpp`, `daemon/ws_console.cpp`,
  `lib/status_fd.cpp`). The cached ioctl socket of `IfconfigOps` — a
  UDP socket in the host's network stack, alive for the whole life of
  crated and `crate run` — had no close-on-exec, and the exec helpers
  passed every descriptor on: jexec'ed `/etc/rc`, ifconfig, ws-console
  shells and `jail_attach`ed commands inherited it, so a tenant process
  could send from the host stack past the jail's firewall (libifconfig's
  own sockets, other request threads' files, the same). The socket gets
  `SOCK_CLOEXEC`; the children of `Util::execCommand*`, `execPipeline`,
  `JailExec::execInJail*` / `spawnInJail` and the ws-console shell close
  everything above stderr before exec, and the supervisor crated starts
  keeps only stdio and its status pipe. The ws-console and status-pipe
  children no longer allocate between fork and exec.
- **A tenant could rewrite any devfs ruleset** (`lib/privops_authz_pure`,
  `daemon/privops_handlers.cpp`, `lib/run.cpp`, `lib/devices_pure`).
  `apply_devfs_rules` runs `devfs rule -s N delset` and refills N; the
  gate checked only the mount path, so a per-user caller could name
  ruleset 4 (devfsrules_jail, which every jail(8)-made jail uses) or
  another tenant's private set and unhide whatever it liked there.
  Now N must lie in the private range 10000..59999 and must not be in
  use by a live jail of another operator: crated records which caller —
  root included — filled which set for which mount (a claim lasts while
  that devfs is mounted; after that the number is free again), and a set
  it never recorded counts as taken while it holds rules (a root run
  without the socket, an operator's jail.conf, a set from before a
  daemon restart) — `DenyForeignDevfsRuleset`. `crate run` steps to the next
  number when crated refuses one (`DevicesPure::nextRulesetNumber`).
  `add_devfs_unhide_rule`, which writes into whatever set the mount uses
  (after `apply_devfs_ruleset 4`: the shared one), is refused to
  per-user callers (`DenyDevfsSharedRuleset`); crate(1) has not sent it
  since 1.1.62.
- **`backup-prune` without `--jail` deleted other jails' backups**
  (`lib/backup_prune_pure`). The retention buckets spanned the whole
  directory, so `daily=1` kept the newest stream of one jail and removed
  every other jail's fulls; an incremental of jail B whose base suffix
  matched a kept full of jail A counted as based. The policy now applies
  to each jail on its own (`explainKeeps` too). Streams of jails with
  65..128-character names (`crate backup` accepts `NameLimits::kJailName`)
  were never pruned: the parser stopped at 64.
- **The HTTP export carried host files** (`daemon/routes.cpp`).
  `POST /api/v1/containers/:name/export` ran `tar` without
  `--one-file-system` (the CLI export has had it since 1.1.48), so the
  archive held everything nullfs-mounted into the jail — shares, the
  X11 socket directory, a read-only base — plus devfs and tmpfs. Paths
  from `pathnames.h` now.
- **`crate restart` never worked; the daemons' start / restart missed
  running containers** (`lib/jail_query`, `lib/run_pure`,
  `lib/lifecycle.cpp`, `daemon/control_socket.cpp`, `daemon/routes.cpp`).
  The kernel jail name carries the pid of the run that made it
  (`web_pid4242`) — or, on the root path, is the jid — while the spec
  registry, `/var/run/crate/<name>.crate` and the control socket's start
  speak container names (`web`). `crate restart web_pid4242` stopped the
  container and then found nothing to start; the control socket's start
  of `web` spawned a second instance next to the running one and its
  restart answered 404; the HTTP restart killed the container and then
  404'd. `JailQuery::findContainer` resolves a target as kernel name,
  jid or container name (`RunPure::containerNameOf` /
  `containerNameOfJail`, which reads the name off the jail directory for
  a root-path jail; a name more than one running jail carries is refused,
  409 on the sockets), and the HTTP routes check the pool of the jail a
  jid or container name resolved to as well. Restart in all three places
  looks up what to start by container name BEFORE stopping — the CLI
  used to stop first and give up after — and the HTTP restart goes
  through `stopCrate` like DELETE; the HTTP start also consults the root
  spec registry. Every CLI target (`info`, `console`, `export`, `stats`,
  `logs`, `stop`, `inspect`, `audit`, `throttle`, `retune`, `update`,
  `template warm`) takes the three forms.
- **`tmpfs: [/tmp]` hid the X11 socket of the firefox and chromium
  profiles** (`lib/run.cpp`, `lib/mounts_pure`, `lib/validate_pure.cpp`).
  The 1.1.63 tmpfs mounts came after the shares, long after the X11
  setup had nullfs-mounted the host's `/tmp/.X11-unix` (and the Wayland /
  PulseAudio sockets under `/tmp/wayland`) into the jail, and landed on
  top of them. A tmpfs at or above those directories
  (`MountsPure::tmpfsMountedBeforeGui`) is now mounted before the X11
  setup; `crate validate` no longer says it hides the shares under it.
- **`crate -p stack up` started no member** (`lib/stack.cpp`,
  `lib/status_fd`, `lib/status_pure`). 1.1.65 passed `--log-progress`
  after `run`, where the parser refuses the global option, so every
  member's run exited at once. `StatusPure::crateRunArgv` puts it first.
- **A `--status-fd` stream could carry two terminal events**
  (`lib/status_fd`). A run whose post-exec phase (`run:after-execute`,
  stopping services, rc.shutdown) threw wrote `exited` and then
  `failed`; the writer now lets only the first terminal event through.
- **`jail_created` named a jail that did not exist on the root path**
  (`lib/run.cpp`). The event carried the composed `<name>_pid<N>`, but
  the root path creates the jail without a name and the kernel calls it
  by its jid; crated recorded that wrong name as the owner. The event
  now reports the kernel's name.

- **`crate run` crashed at the end of every successful run without
  x11/gui** (`lib/util.cpp`). `RunAtEnd::doNow()` dereferenced the
  handle unconditionally, and the success path calls it on handles that
  are armed only in some configurations: `killXephyrAtEnd` without
  x11/gui, `destroyJailDir` for a `--warm-base` run,
  `destroyAutoBridgeAtEnd` when the bridge already existed, the
  fw-slot / fw-lease pair of root and rootless NAT runs. The process
  died right after the jail was removed, before the unmounts, the
  network teardown and the jail directory removal (and before
  `teardown_done` on a `--status-fd` stream). An unarmed handle is now
  a no-op.
- **Every `--warm-base` run since 1.1.69 left its ZFS clone and the
  `@warm-run` snapshot behind** (`lib/run.cpp`). The 1.1.69 DirLock
  holds a descriptor on the clone's root directory, so the unmount
  inside `zfs destroy` got EBUSY, and the failure was swallowed. The
  lock is released first; a failed destroy is now a warning.
- **`crate clean` deleted every warm-base registry entry**
  (`lib/clean.cpp`). The orphan sweep stat()ed the entry's `.crate`
  path, which a `<name> warm-base=<dataset>` entry (1.1.69) does not
  have. A warm-base entry is now kept while `zfs list` finds its
  dataset. New `SpecRegistryPure::targetOf` for the messages.
- **`crate stack up` stopped on any NAT member of a stack with a pool**
  (`lib/stack.cpp`, `lib/stack_pure`, `lib/stack_spec`). 1.1.68 made the
  pool address actually reach the member, but handed one to every
  member with a net option; `Spec::validate` refuses a static `ip` in NAT
  mode, so the stack failed at the first such member (before 1.1.68 the
  address was silently lost and advertised in hosts/DNS for a jail that
  never held it). A pool address now goes only to a member in bridge
  mode (or `auto`) on that network's bridge that sets no `options/net/ip`
  of its own (`StackPure::poolEligible`); every member left without an
  address gets a warning and stays out of the stack's hosts/DNS. The
  prefix and gateway come from the network the address was drawn from
  (it was the first network with a subnet / a gateway). The members'
  networks are read from one template-merged YAML base per member,
  loaded before anything starts (`StackSpec::netInfo`, vars
  substituted), which also replaces the Spec-level `mergeSpecs` that
  `collectContainerIPs` used for static addresses.
- **crated left a zombie for every `crate run` it spawned**
  (`daemon/privops_handlers.cpp`). Since 1.1.65 the start watch read
  the status stream and ended without `waitpid` — for a failed start
  (the old jls poll used to reap it) and, as before, for a successful
  one. The watch thread now waits for the supervisor to exit.
- crate.5 (STACK FILES: who draws from `ip_range`; what a `target` is;
  restart, backup-prune, the lifecycle stream's single terminal event,
  the early tmpfs), docs/trust-model en/uk (the devfs ruleset gate),
  README en/uk, runbook §4m; TODO §4 gains the open design question of
  putting NAT / bridge-less members on the stack bridge, and the items
  this release left open.

Tests: `stack_test` (+1: pool eligibility for NAT, bridge, auto, another
bridge, own `ip`, passthrough/netgraph), `spec_registry_pure_test` (+1:
`targetOf`), `privops_authz_pure_test` (+3: the private range, the
ruleset's owner, `add_devfs_unhide_rule` refused; the path tests carry a
private ruleset), `backup_prune_pure_test` (+3: buckets per jail, an
incremental's base from the same jail, 100-character jail names),
`run_pure_test` (+2: `containerNameOf`, `containerNameOfJail`),
`mounts_pure_test` (+1: `tmpfsMountedBeforeGui`), `status_pure_test`
(+1: `crateRunArgv`), `devices_pure_test` (`nextRulesetNumber`),
`validate_pure_test` (no "hides it" for a `/tmp` tmpfs). `RunAtEnd`,
the exec helpers, `findContainer` and the daemons' handlers live in
files the Linux tests do not link; the crash was reproduced on a copy of
the class, the rest is runbook §4m. `StackSpec::netInfo` was exercised
with a scratch harness on `examples/postgres.yml`,
`examples/matrix-synapse.yml` and synthetic bridge / auto / dhcp / vars
specs.

---

## [1.1.69] — 2026-10-28

**TODO §7 MED, all six items: backup/replicate chains that survive a
failure, a prune that understands chains, a working `update
--pkg-only`, `restart` of a `--warm-base` container, `clean` that
cannot delete a container being born, and an honest `crate top`.**

- **Backup / replicate chain** (`lib/replicate.cpp`, `lib/zfs_dataset*`,
  `lib/backup_pure`, `lib/warm.cpp`, `lib/run.cpp`). `crate backup` and
  `crate replicate` shared the `backup-*` snapshot family and each
  `--auto-incremental` took the newest local one: a file backup between
  two replications became the base of the next `zfs send -i` and the
  remote answered "incremental source does not match"; a replicate
  snapshot could become the base of a file backup although no
  `.zstream` holds it (an unrestorable `inc-from-X`). Replicate now
  names its snapshots `repl-<utc-time>` and, with `--auto-incremental`,
  bases the send on the newest snapshot present on **both** sides
  (`zfs list -H -t snapshot -o name -d 1` locally and over the same ssh
  hop; `ZfsDatasetPure::pickLatestCommonSuffix` orders `backup-`/`repl-`
  by timestamp); nothing in common sends a full stream and says so.
  The base lookup uses `-d 1` and is pinned to `<dataset>@<prefix>` —
  it used `-r` with an unpinned regex, so a child dataset's snapshot
  (`…/web/data@backup-…`) could be chosen for `…/web`. A failed
  replicate destroys its snapshot (as 1.1.48 made `crate backup` do);
  `crate template warm` and the run-time `base_container`, `cow` and
  `--warm-base` clones destroy their snapshot when `zfs clone` fails
  instead of leaving `@warm-…` / `@base-clone-…` / `@cow-…` behind.
- **`crate backup-prune` and chained incrementals**
  (`lib/backup_prune_pure.cpp`). `--auto-incremental` bases each run
  on the previous stream (F ← inc1 ← inc2), but the prune accepted only
  a kept FULL as a base, so inc2 was always an "orphan" — and
  `--delete-orphans` deleted it while F and inc1 were kept. An
  incremental is now kept when its base is kept, full or incremental
  (oldest-first transitive walk); a chain dies with its full and a
  missing link orphans what was built on it.
- **`crate update --pkg-only` could not work on any crate that
  installs packages** (`lib/create.cpp`, `lib/update.cpp`, `lib/spec`):
  `crate create` ran `pkg delete -f pkg`, emptied `/var/db/pkg` and
  trimmed `/usr/sbin/pkg`, so the in-jail `pkg upgrade` of 0.8.41 ended
  in ENOENT. New **`pkg/keep-pkg`** (default `true`): pkg(8), its
  database and the `/usr/sbin/pkg` stub stay in the image when the spec
  installs packages; `false` gives the old smaller image. `mergeSpecs`
  lets either side's `false` win. `crate update` now checks the jail
  for `/usr/local/sbin/pkg` and `/var/db/pkg/local.sqlite` first and
  names what is missing and why (built with `keep-pkg: false`, or
  before 1.1.69).
- **`crate restart` of a `--warm-base` container** (`lib/spec_registry*`,
  `lib/lifecycle.cpp`, `lib/run.cpp`). Such a run has no `.crate` file,
  so restart said "no .crate file found". The spec registry gained a
  second line form, `<name> warm-base=<dataset>` (the field cannot be
  confused with a path, which must start with `/`), written by `crate
  run --warm-base … --name <name>`; `crate restart` replays
  `--warm-base <dataset> --name <name>` from it. `SpecRegistry::lookup`
  returns "" for such an entry, so crated's control-socket start/restart
  still treat a warm-base container as unknown (404) — left in TODO.
- **`crate clean` versus a `crate run` in progress** (`lib/dir_lock.{h,cpp}`,
  `lib/run.cpp`, `lib/create.cpp`, `lib/clean.cpp`). Between `mkdir
  jail-<name>-<hex>` and `jail_set` the directory is a tree being
  extracted with no jail for it, and `clean` removed every `jail-*`
  directory that was not a running jail's root. `crate run` now
  flock(2)s the directory (close-on-exec; held through teardown) and
  `crate create` its `chroot-create-*` directory; `clean` tries
  `LOCK_EX|LOCK_NB`, reports a held one as "in use … — skipped", and
  also sweeps `chroot-create-*` directories a killed create left
  (never swept before).
- **`crate top`** (`lib/top_pure`, `lib/top.cpp`). The DISK column showed
  RCTL `writebps` — the current write **rate** — as if it were usage
  ("DISK 352.5 MB"); it is now `WRITE/s` and rendered as `12.5 MB/s`
  (footer `WRITE <rate>`). CPU% comes from RCTL `pcpu` when the kernel
  reports it; the `cputime` fallback is whole seconds and quantised to
  0/100/200 % at 1 Hz — its baseline is now held for 5 s. README en/uk.
- crate.5 (`clean`, `restart`, `top`, `backup`, `backup-prune`,
  `replicate`, `update`, new `pkg/keep-pkg`), runbook §4l.

Tests: `backup_prune_pure_test` (+1: a four-stream chain kept whole in
any listing order, a missing link orphans its tail, a chain dies with
its full), `zfs_dataset_pure_test` (+2: pinned suffixes against
descendants / other families / a dataset with our name as prefix, the
common base by timestamp across prefixes, remote missing), `backup_pure_test`
(+1: the `repl-` prefix), `spec_registry_pure_test` (+2: warm-base
round trip, validation of the dataset and of "one or the other"),
`top_pure_test` (+1: `pcpu`, rates, no DISK; three cases adapted). kyua
on Linux; everything that touches zfs(8), flock on a jail directory,
pkg inside a jail and a remote over ssh is runbook §4l.

---

## [1.1.68] — 2026-10-28

**TODO §17 (the last open item): `crate stack up` builds each member
from the spec it actually composed — the template, the pool address,
the hosts/DNS scripts and the named volumes reach the running jail.**

- **`stack up` members ran their bare spec.** `lib/stack.cpp` merged
  the template into the parsed Spec, assigned the pool address, added
  the `__crate_stack_hosts` / `__crate_stack_dns` scripts and turned
  `volumes:` into shares — on the Spec object — and then called
  createCrate, which copies the spec FILE it is given into
  `+CRATE.SPEC` verbatim. The detached `crate run -f` reads that file,
  so none of it took effect: no template settings, no static address
  from `ip_range` (the member fell back to NAT/DHCP while
  `/etc/hosts` of the others and the network_policy rules named the
  pool address), no stack DNS, no volumes. Found in 1.1.59 while
  fixing the same gap for `crate create --template`. The composition
  now happens at the YAML level (`StackSpec::compose`, on top of the
  1.1.59 `Profile::mergeYaml`): the template under the spec, then
  `options/net/ip` + `gateway` (when the spec has a net option without
  an address; with a top-level `network: auto` the mode is spelled out
  so the result does not depend on key order), the two scripts under
  `scripts/run:before-start-services` (a section written as a scalar
  or a list is rewritten to the map form under the names the parser
  gives it, so the member's own lines still run), and the volumes as
  `dirs/share` entries (a share the spec already has is not added
  twice). The result is written to a private `mkdtemp` directory
  (removed when `stack up` ends; `-p` prints the path) and is the file
  createCrate archives.
- **`crate run --var` now reaches the spec.** `crate create` keeps the
  `${KEY}` placeholders in `+CRATE.SPEC` (the substituted values are
  used for the build), and `crate run` parsed the archived spec without
  its `--var` values, so a placeholder in a run-time field (a script,
  a share path) stayed literal — including every `vars:` a stack passes
  to its members (`from_file` secrets among them). `lib/run.cpp` parses
  `+CRATE.SPEC` with the run's vars; the archive still holds the
  placeholders, so a secret is not stored in the `.crate`.
- **`containers/<name>/template` is resolved like `--template`.** It
  was opened as given (relative to the current directory) although
  crate.5 shows a template NAME there. A bare name is searched in
  `~/.config/crate/templates/`, `/usr/local/share/crate/templates/`,
  then next to the stack file; a path (a slash or `.yml`/`.yaml`) is
  relative to the stack file, then as given. A miss names the places
  searched. (`StackPure::templateCandidates`.)
- Pure pieces moved out of the `up` loop so they are unit-tested:
  `StackPure::hostsCommand` / `dnsCommand` (the 1.1.25 sink-guards
  stay next to the shell fragment), `poolCidr`. New `lib/stack_spec.
  {h,cpp}` (yaml-cpp). crate.5 STACK FILES (template lookup, what the
  composed spec holds, vars at run time), README en/uk, runbook §4k.

Tests: `stack_test` (+4 cases: the hosts command text and its guard,
the DNS command, the pool CIDR prefix rule, template candidates for a
name / relative / `.yml` / absolute / no-home / empty). The YAML
composition was exercised on Linux against `examples/webapp.yml`,
`examples/postgres.yml` + `templates/privacy.yml` and the list / scalar
/ list-of-lists script shapes with a scratch harness (yaml-cpp is not
linked into the unit tests); the end-to-end run is runbook §4k.

---

## [1.1.67] — 2026-10-26

**TODO §17.10: `privacy/hostid`, `privacy/hostname` — the jail's own
machine identity (bwrap/firejail `--machine-id`, `--hostname`).**

- A jail shares the host's `kern.hostuuid` / `kern.hostid` unless it is
  created with its own, and crate passed only the host's name as the
  jail hostname, so every jail identified the machine to anything that
  read them (`crate audit` has warned since 1.1.61). **`privacy/hostid`**:
  `host` (the default, as before), `random` (a fresh UUID v4 every run)
  or a literal UUID (stable for the crate). The jail is created with
  `host.hostuuid` and `host.hostid` — derived the way `/etc/rc.d/hostid`
  does, the first 32 bits of md5 of the UUID text — and its `/etc/hostid`
  gets the UUID so rc(8) inside agrees with the kernel.
  **`privacy/hostname`**: `host`, `random` (`crate-<8 hex>`) or a literal
  host name. Root path: jail_setv with the two extra parameters;
  rootless: the privops `create_jail` parameter whitelist gained
  `host.hostuuid` (a UUID) and `host.hostid` (a 32-bit unsigned).
- `crate validate` warns when the `tor` or `i2pd` option is used without
  `privacy/hostid`. `templates/privacy.yml` and the tor / i2pd examples
  (`tor`, `chromium+tor`, `chromium-privacy`, `i2pd`, `chromium+i2pd`,
  `firefox+i2pd`, `qbittorrent+i2pd`) carry
  `privacy: {hostid: random, hostname: random}`.
- New `lib/privacy_pure.{h,cpp}` (modes, UUID v4 from random hex, a
  self-contained MD5 for the hostid derivation, the jail parameters);
  `RunJail::JailIdentity` on `createJail`. Docs: crate.5 (new Privacy
  subsection), README en/uk ("Machine identity"), runbook §4j.

Tests: `privacy_pure_test` (4 cases: the hostid/hostname modes, UUID
shaping incl. version/variant bits, MD5 against the RFC 1321 vectors and
the padding boundaries, the hostid derivation and jail parameters),
`privops_pure_test` (the two new whitelist keys and their shapes),
`spec_validate_test` (`privacy_validation`), `validate_pure_test`
(`privacy_warnings`). kyua on Linux; jail_setv with `host.hostuuid` /
`host.hostid` and the in-jail sysctls are runbook §4j.

---

## [1.1.66] — 2026-10-26

**TODO §17.9: `crate wrap install|remove|list` — launchers that start a
profile's container (firejail's firecfg).**

- **`crate wrap install <profile>`** writes `~/.local/bin/<profile>`, a
  four-line sh script ending in `exec /usr/local/bin/crate run <profile>
  -- "$@"`, so a program started from the shell runs in its container
  when `~/.local/bin` precedes `/usr/local/bin` in `PATH` (a note is
  printed when it does not). **`--desktop`** also writes
  `~/.local/share/applications/crate-<profile>.desktop` (`XDG_DATA_HOME`
  honoured): `Exec=/usr/local/bin/crate run <profile> -- %U`,
  `Name=<Profile> (crate)`, `Icon=` the profile name or `--icon`,
  `Terminal=true` unless the profile has x11/gui, `Categories=X-Crate;`.
  `--no-launcher` writes the desktop entry only; `--name` picks another
  launcher file name; the profile must be one `crate run` can find.
- Both files carry a marker naming the profile (`# crate wrap: <profile>`
  / `X-Crate-Profile=`). **`wrap remove`** deletes only files that carry
  it (a foreign file is kept with a note), **`wrap list`** shows what is
  installed, and `install` refuses to replace a file without the marker
  unless `--force`. Launcher names follow the profile-name rule and may
  not be `crate` (the launcher would exec itself). Files are written
  atomically (temp + rename), 0755 / 0644, in the invoking user's home;
  no privilege is used.
- New `lib/wrap_pure.{h,cpp}` (paths, the launcher and Desktop Entry
  text with sh / Exec quoting, marker parsing, `PATH` check, list
  rendering) and `lib/wrap.cpp` (the file I/O and profile lookup);
  `CmdWrap` in the CLI, bash/zsh completion, crate.5 (Commands), README
  en/uk ("Desktop launchers"), runbook §4i.

Tests: `wrap_pure_test` (4 cases: paths and `XDG_DATA_HOME`, launcher
and desktop round trips incl. quoting and foreign/garbled files,
display names, `PATH` matching, the list), `args_validate_test`
(`wrap_ok`, `wrap_rejects`: subcommands, the name rule, `crate` as a
name, option combinations). kyua on Linux; a desktop session starting
the entry is runbook §4i.

---

## [1.1.65] — 2026-10-24

**TODO §17.8: machine-readable lifecycle — `crate run --status-fd N`,
`run/timeout`, `stack up`/crated without polling.**

- **`crate run --status-fd N`** (bwrap `--json-status-fd`): one JSON
  object per line on an inherited descriptor (3 or higher, opened by the
  caller: `3>status.jsonl`), one line per phase: `started` (pid),
  `jail_created` (jid, name, path), `net_ready` (mode, ip when known),
  `mounts_ready`, `services_started`, `healthy`/`unhealthy` (healthcheck
  specs; the service-only monitor reports every transition),
  `exec_started` (user, command), `exited` (code, reason, timed_out),
  `teardown_done`; a run that throws ends with `failed` (error) and
  `teardown_done`. Values are flat strings/integers/booleans with an
  epoch `ts`. The descriptor is close-on-exec so nothing inside the jail
  inherits it; a reader that goes away gets the stream switched off
  (SIGPIPE blocked around the write), the run continues. Descriptors
  0-2 and closed ones are refused up front.
- **`run/timeout`** (firejail `--timeout`): `90`, `90s`, `15m`, `2h`
  (1 s .. 30 days). The command, or the service-only `/run.sh`, runs
  under `timeout(1) -k 10`: SIGTERM at the deadline, SIGKILL ten seconds
  later, exit 124 reported as "timed out after N s (run/timeout)" and
  `"timed_out": true`, then the usual teardown. `crate validate` warns on
  a service-only crate (the limit stops the container) and when the
  limit is not longer than `healthcheck/start_period`.
- **`crate stack up`** starts each member as a detached
  `crate run --status-fd 3` over a pipe and reads the stream until
  `jail_created` instead of polling jls(8) every 100 ms for a
  `<name>_pid<pid>` jail (1.1.51 `waitForStackJail`). A member whose
  run fails now says why ("Failed to start: db — crate run failed:
  ...") instead of a bare failure after 120 s.
- **crated**: the `start`/`restart` paths (control socket and HTTP)
  spawn the same way; `registerSpawnedJailOwner` records the jid, name
  and path from the `jail_created` event the moment the jail exists
  (was: a thread probing jls once a second for up to ten minutes). The
  poll remains the fallback when the pipe could not be made. Three
  copies of the fork/setsid/exec spawner (stack, routes, control socket)
  are now one `StatusFd::spawnCrateRun`.
- New `lib/status_pure.{h,cpp}` (the format: event names, `renderLine`,
  `parseLine` — a complete reader of what the writer emits —
  `LineBuffer`, `parseStatusFd`) and `lib/status_fd.{h,cpp}` (Writer,
  spawnCrateRun, waitForJail); `RunPure::parseRunTimeout`,
  `runTimeoutPrefix`, `runTimedOut`.
- Docs: crate.5 (`run/timeout`, the "Lifecycle stream" subsection, an
  example), `crate run -h`, README en/uk, completions, runbook §4h.

Tests: `status_pure_test` (render/parse round trip, 21 rejected
shapes, the line buffer incl. oversize lines, `--status-fd` values,
`run/timeout` parsing and the timeout(1) prefix), `validate_pure_test`
(`run_timeout_warnings`), `spec_validate_test` (`run_timeout_validation`).
kyua on Linux; the stream on a real run, timeout(1) inside the jail,
`stack up` and crated over the pipe are unverified on FreeBSD — runbook
§4h.

---

## [1.1.64] — 2026-10-24

**TODO §17.7: `run/user` — non-root by default, root on request.**

- **`run/user`** (firejail `--noroot`): the jail account the command runs
  as. Absent → the operator's own account mirrored into the jail (same
  name, uid, gid — what crate always did). **When the operator is root
  the dedicated unprivileged account `crate` is used** (created in the
  jail if missing); the mirror used to be root itself, and
  `pw groupadd root` failed on the existing group, so `crate run` as the
  real root had not worked since the user mirror was introduced.
  `run/user: root` runs the command as root inside the jail, an explicit
  opt-in `crate validate` warns about. Any other name is a jail account:
  one a package created (`www`, `git`) or one `crate create` adds with
  `pw useradd -m` in the chroot when the image has none (`crate run`
  repeats the check for warm templates and older crates). Such an
  account is not in `wheel`. `run/service` services are rc(8) services
  and keep their own users.
- The service-only `/run.sh` is root-owned 0555 when the run user is not
  the mirror (it was chown'ed to the operator and 0500). The healthcheck
  probe runs as the run user.
- `crate validate` warns when `run/user` is set with shares under `$HOME`
  (they belong to the operator's uid) or with X11/GUI (the authority
  file is copied for the operator's account).
- Docs: crate.5 (`run/user`), README en/uk (spec table, Security
  bullet), runbook §4g.

Tests: `run_pure_test` (`effectiveRunUser` for the four cases,
`runUserNeedsAccount`, the name rule), `spec_validate_test` (names),
`validate_pure_test` (the warnings). kyua on Linux; the root-operator
path and `pw useradd` in the chroot are unverified on FreeBSD — runbook
§4g.

---

## [1.1.63] — 2026-10-24

**TODO §17.6: read-only shares, `tmpfs:`, `etc/keep`.**

- **`dirs/share` read-only** (bwrap `--ro-bind`, firejail
  `--read-only`): the suffix `:ro` on a path (`$HOME/Documents:ro`) or a
  third list element (`[$HOME/Music, /mnt/music, ro]`; `rw` is the
  default) mounts the nullfs with MNT_RDONLY, under rootless through
  `mount_nullfs`'s existing `read_only`. A file share is a hard link or
  a copy and is refused with `:ro` ("share its directory instead").
  Stack volumes' `:ro` now reaches the mount — it was parsed and
  dropped on the way into the member's shares.
- **`tmpfs:`** (bwrap `--tmpfs`, firejail `--private-tmp`): a list of
  jail paths or a map path → size (`512m`, `2g`; null = no limit) that
  get a fresh tmpfs at every start, mounted after the shares. Inside
  the home the mount belongs to the jail user (0700), elsewhere to root
  with 01777. Paths are absolute or `$HOME/...`, normalised, and never
  `/`, `/dev`, `/proc`, `/etc`, `/bin`, `/sbin`, `/lib`, `/libexec`,
  `/usr`, `/usr/local` or `/var/run`. **New privops verb `mount_tmpfs`**
  (`target`, optional `size`/`uid`/`gid`/`mode` as validated strings),
  path-gated by `target` like `unmount_nullfs`, which also does the
  teardown (it is unmount(2) on a path). `Mount` gained string
  parameters for nmount(2) and routes tmpfs through the verb.
- **`etc/keep: [localtime, hosts, ssl]`** (firejail `--private-etc`,
  inverted): names under the host's `/etc` — files or directories, one
  path component each — copied into the jail's `/etc` when the crate is
  created; the jail's `/etc` is otherwise the pristine one from base.txz
  (a thin jail's `/etc` most of all). `resolv.conf` is handled by `crate
  run` and only kept at create time when listed.
- **Fixed:** the strict-mode "share destination mapped from two
  different host sources" check read the share pair the wrong way round
  (it flagged one host directory under two jail paths and missed two
  host directories behind one jail path). The pair is now a named
  `Spec::Share {jail, host, readOnly}`.
- `crate validate` warns about a whole `$HOME` / `/` / `/home` shared
  read-write, a tmpfs that hides a share beneath it, and `etc/keep` on a
  full (non-thin) jail. Profiles: a `.local` may use `:ro` on its
  shares; the host-path policy strips the suffix first.
- Docs: crate.5 (Shared resources, new Temporary filesystems and Host
  /etc entries), README en/uk, trust-model verb lists, runbook §4f;
  `examples/firefox.yml` and `chromium.yml` carry `tmpfs: [/tmp,
  $HOME/.cache]`.

Tests: `mounts_pure_test` (4 cases: the `:ro` suffix and flag, tmpfs
size and path rules incl. the refused directories, etc/keep names,
`isUnder` and the tmpfs parameter sets, the privops field validators),
`spec_validate_test` (read-only shares, tmpfs/etc rules),
`validate_pure_test` (the corrected duplicate-destination check and the
new warnings), `privops_pure_test` / nv / wire / client / authz
(`mount_tmpfs`). kyua on Linux; nmount(2) tmpfs options unverified on
FreeBSD — runbook §4f.

---

## [1.1.62] — 2026-10-24

**TODO §17.5: device classes — `devices: {sound, gpu, video, input, usb, serial}`; every jail gets a private devfs ruleset.**

- **Behaviour change.** `crate run` mounts the jail's devfs from the
  host before the jail exists, and nothing ever applied a ruleset to
  it: a jail without `terminal/devfs_ruleset` saw the host's **whole
  `/dev`** — disks, `mem`/`kmem`, keyboards, USB. (The 0.8.11 "auto-
  unhide /dev/dri" and the 0.8.45 compositor unhide added rules to a
  mount that had no ruleset to add them to.) Since 1.1.62 every jail
  gets a **private ruleset**: everything hidden, the basic nodes
  unhidden (`null`, `zero`, `random`, `urandom`, `crypto`, `tty`,
  `ptmx`, `pts/*`, `fd/*`, `stdin`/`stdout`/`stderr`, `fuse`, `zfs`;
  `bpf*` with the `net` option), then the device classes the spec
  names. A program that used `/dev/dsp` without asking now needs
  `devices: {sound: true}` — the desktop examples carry it. `devices:
  all` restores the old full view (`crate validate` warns).
- **`devices:`** (firejail's `--nosound`/`--novideo`/`--no3d`/
  `--noinput`/`--nou2f`, inverted) — map `{name: bool}`, list
  `[sound, gpu]`, or `all`/`none`. Classes: `sound` (`dsp*`, `mixer*`,
  `sndstat`, `audio*`, `midi*`), `gpu` (`dri`, `dri/*`, `drm/*`,
  `nvidia*`), `video` (`video*`), `input` (`input/*`), `usb` (`usb/*`,
  `usbctl`, `ugen*`, `uhid*`, `u2f*`), `serial` (`cua*`, `ttyu*`,
  `ttyU*`). `gl` implies gpu, `video` implies video, the gui gpu/auto/
  compositor modes imply gpu and the compositor's drm backend input, so
  existing specs keep working. `terminal/devfs_ruleset: N` stays the
  escape hatch: the operator's ruleset is `include`d in place of the
  built-in base and the classes go on top. `crate validate` warns about
  `all`, `input`, `usb` and `serial`. Templates merge their classes
  with the spec's (union). The `video` class also sets up the videoops
  group like the `video` option did.
- The ruleset number is `10000 + pid % 50000` (above the stock 1..5
  and hand-picked numbers, unique among running jails) and is deleted
  before it is filled, so a number reused after a long time cannot
  leak an old jail's rules. The base rules are spelled out rather than
  `include 1..3`, so a jail does not depend on the host having loaded
  `/etc/defaults/devfs.rules`. A devfs failure is a loud yellow warning
  with a `crate audit` pointer, not a refusal.
- **New privops verb `apply_devfs_rules`** (`mount_path`, `ruleset`,
  `argc` + `rule0..N`): `devfs rule -s N delset`, `add` each rule,
  `devfs -m <mount> ruleset N`, `rule applyset` — one round trip under
  rootless. The rulespec grammar is closed (`hide` | `include <n>` |
  `path <glob> unhide`; glob charset as before, no quoting, no
  mode/user/group). Path-scoped by `mount_path` like
  `apply_devfs_ruleset`, which stays (used with `devices: all`), as
  does `add_devfs_unhide_rule` (no caller left in crate).
- `crate profile-from-trace` now emits a `devices:` block (sound,
  input, usb) instead of the "needs terminal/devfs_ruleset" notes.
- Docs: crate.5 (new Devices section, Terminal), README en/uk ("Device
  classes"), trust-model (verb lists), runbook §4e; `lib/devices_pure`.

Tests: `devices_pure_test` (4 cases: classes, patterns, base and built
rules incl. the custom-ruleset include and the privops grammar
round-trip, ruleset numbers and warnings), `privops_pure_test` (the
rulespec grammar, the request), `privops_nv_pure_test` /
`privops_wire_pure_test` / `privops_client_pure_test` (parse, dispatch,
format, round trip), `privops_authz_pure_test` (path gating of the new
verb), `validate_pure_test`, `trace_pure_test`. kyua on Linux. The
devfs(8) sequence is unverified on FreeBSD — runbook §4e is the first
thing to run; a failure leaves the host view with a warning, as before.

---

## [1.1.61] — 2026-10-24

**TODO §17.4: `crate audit <target>` — the sandbox seen from the inside.**

- **`crate audit <container|jid> [-j] [--offline] [--dns <name>]`**
  (firejail's `--audit`). One `/bin/sh` probe runs inside the running
  jail with base-system tools only (`mount -p`, `ifconfig -a`,
  `netstat -rn`, `sysctl`, `ls /dev`, `sockstat -l`, `find -type s`,
  `ps`, `nc`, `drill`) and its output becomes the PASS/WARN/FAIL table
  `crate doctor` uses, or JSON with `-j`:
  `jail` (securelevel, hostname and `kern.hostid` compared with the
  host's, the `allow.*` flags as the jail sees them, enforce_statfs,
  devfs ruleset), `mounts` (every host path visible through nullfs with
  rw/ro; procfs, zfs, tmpfs), `devfs` (device classes gpu, video, sound,
  input, usb, serial, disks, raw), `interfaces` (addresses, default
  route), `sockets` (inet listeners; unix sockets on the filesystem that
  sit inside a nullfs mount are the host's: X11, system/session D-Bus,
  Wayland, sound server), `processes` (who runs what), `connectivity`
  (the resolver, one TCP connect to the default gateway, one DNS lookup).
  WARN is an exposure worth a look, not an error: a whole host area
  mounted read-write, raw disk or memory devices, keyboard devices, a
  host socket, a hostid equal to the host's, raw sockets / mount /
  chflags allowed, enforce_statfs 0. Exit status 0 / 1 (a WARN) / 2 (the
  probe did not run). `--offline` leaves the two network probes out;
  `--dns` picks the looked-up name (hostname charset only — it is pasted
  into the script). Needs root or the crated privops socket
  (exec_in_jail), like `crate console`.
- `lib/jail_audit_pure` owns the probe script, the section splitter, the
  parsers (mount, ifconfig, netstat, sockstat, sysctl, ps, resolv.conf),
  the device and nc(1) classifiers and the report builder; it reuses the
  `DoctorPure` Check/Report model, whose category order gained the audit
  categories. `lib/jail_audit` is the jail lookup, the host-side sysctls
  and the one `JailExec::execInJailGetOutput` call. Docs: `crate audit
  -h`, crate.5 (Commands), README en/uk ("Audit from the inside"),
  bash/zsh completion, hardware runbook §4d.

Tests: `jail_audit_pure_test` (7 cases: the script's shape with and
without the network probes; section splitting; the parsers; nc, device
and host-path classification; a desktop jail report end to end with
X11/D-Bus/home exposures; edge cases — empty and truncated probe output,
a server jail with raw devices and listeners, offline, no default route,
open / timed out / tool-missing connects). `args_validate_test` +3 (the
`--dns` injection guard), `audit_pure_test` target. The probe's command
set is base FreeBSD 14; a real run is runbook §4d.

---

## [1.1.60] — 2026-10-23

**TODO §17.3: `crate profile-from-trace` — a spec draft from one traced run.**

- **`crate profile-from-trace [-o spec.yml] -- <command> [args]`** runs
  the command once on the host, unsandboxed, under `truss -f` and turns
  the trace into a minimal spec draft: executed `/usr/local` programs →
  `pkg/install` (owners from `pkg which`; packages only read from are a
  comment); files under the home → `dirs/share` / `files/share` with
  `$HOME` substituted (`.config/<app>`, `.local/share/<app>`,
  `.mozilla`-style state directories listed separately with a "remove to
  keep it per container" comment; `.cache`, `.Xauthority` and login
  dotfiles skipped); other directories → `dirs/share` collapsed to their
  shortest ancestors (base system, `/usr/local`, `/tmp`, `/var`, `/dev`,
  `/mnt`, `/media` ignored); X11 and D-Bus sockets → `x11` /
  `dbus/session|system`; `/dev/dri` → `gl`; `/dev/video*` → `video`;
  certificate files → `ssl-certs`; outbound connections →
  `options/net/outbound` by address class (`wan`, `lan`, `host`, `dns`
  for port 53; the plain `net` option when all four are needed);
  `bind`+`listen` → `inbound-tcp`, datagram binds → `inbound-udp`.
  Destinations seen, sound/input/USB devices, Wayland sockets, unknown
  unix sockets, unowned `/usr/local` files and a missing `execve` become
  comments. `--trace-file` reads a saved truss output instead of
  running; `--keep-trace` keeps the raw one; the command's own exit
  status is reported, not propagated.
- `lib/trace_pure` parses the FreeBSD 14/15 truss line shapes
  (`open`/`openat`, the `stat` family, `execve` with argv, `socket`,
  `connect` including a non-blocking "in progress", `bind`, `listen`,
  `sendto`; optional pid, pid+tid and timestamp prefixes; C escapes and
  truncated strings; parentheses inside quoted paths), tracks sockets
  per pid+fd to tell TCP from UDP, and renders the YAML by hand — no
  yaml-cpp, so the whole pipeline is unit-tested on Linux. `lib/trace`
  runs truss and `pkg which` (output captured whatever the exit status:
  the "not found" lines are part of the answer).
- Docs: `crate profile-from-trace -h`, crate.5 (Commands), README en/uk
  ("Spec draft from a trace"), bash/zsh completion, hardware runbook §4c.

Tests: `trace_pure_test` (6 cases: open variants and line prefixes;
exec/stat/socket/connect/bind/listen/sendto lines; a 35-line
firefox-like trace summarised and generated end to end, rendered YAML
included; a server trace with inbound ports, the plain-`net` and the
empty-trace edge cases; helpers). No truss on the Linux side: the line
shapes come from the truss(1) sources and must be confirmed on hardware
(runbook §4c). FreeBSD sources syntax-checked.

---

## [1.1.59] — 2026-10-23

**TODO §17.2: per-application profiles — `crate run <name>`.**

- **`crate run <profile> [-- args]`** (no `-f`). The spec is found by
  name in `~/.config/crate/profiles/<name>.yml`,
  `/usr/local/share/crate/profiles/<name>.yml` and
  `/usr/local/share/examples/crate/<name>.yml`, first hit wins — the
  installed examples double as the profile set, so `crate run firefox`
  works right after `pkg install crate`. The `.crate` is built on first
  use into `~/.local/share/crate/profiles/<name>.crate` and reused;
  it is rebuilt when the profile or its `.local` is newer (built into
  `<name>.crate.new`, renamed on success). The jail is named after the
  profile and the spec-registry entry crated uses for PostStart points
  at the built archive, so everything downstream of `-f` is unchanged.
  The build is a `crate create`, which is not rootless yet: an
  unprivileged operator is refused with the exact `crate create -s
  <merged> -o <archive> && chown` recipe for root (the merged spec is
  written first) and runs normally once the archive exists.
- **`~/.config/crate/profiles/<name>.local.yml`** is merged on top of
  the profile (firejail's `<app>.local`): maps key by key, lists
  appended without duplicates, `options` by option name (a bare
  `- net` and a `tor: {control-port: false}` entry merge the same way
  whichever shape each file uses), scalars replaced. A `.local` may
  add packages, options, limits, run arguments and shares under
  `$HOME`; it may **not** set `security_advanced`, `dbus`, `base`,
  `scripts`, `encrypted`, `securelevel`, `socket_proxy`, nor share a
  host path outside the operator's home — refused with the reason and
  a hint to copy the profile into `~/.config/crate/profiles/`. The
  merged spec is written next to the archive as `<name>.yml` (with a
  "generated from" header) and is what `+CRATE.SPEC` contains.
- **Fixed: `crate create --template` never reached `crate run`.** The
  template was merged into the parsed `Spec` only, while `+CRATE.SPEC`
  is a verbatim copy of the `-s` file — a `--template privacy` crate
  ran without tor, encryption, COW, the DNS filter and clipboard
  isolation. The merge now happens at the YAML level (template = base,
  spec = overlay, same rules as above) into a file that is the spec
  for both the build and the archive. `--template X` without `-s` no
  longer merges the template with itself (every list was doubled).
- New `lib/profile_pure` (name rule, search order, layout, `.local`
  policy, rebuild decision) and `lib/profile` (YAML merge, policy walk,
  build). The audit-log target of a profile run is the profile name.
  bash/zsh completion offers profile names from the three directories.
  `crate run -h`, crate.5 (PROFILES, FILES), README, hardware runbook
  §4b. Profile names follow the jail-name rule, so the `chromium+tor`
  style examples need a copy under a dash name.
- Found, left in TODO: `crate stack up` has the same `+CRATE.SPEC` gap
  for its template merge and for the hosts/DNS scripts and named
  volumes it injects into the parsed spec.

Tests: `profile_pure_test` (5 cases: names incl. `.local` suffix and
leading `-`/`.`, search paths and layout, the seven forbidden keys and
fourteen allowed ones, share host paths in and out of `$HOME`, rebuild
decision), `args_validate_test` (profile vs `-f`/`--name`/`--warm-base`,
bad names), `audit_pure_test`. The YAML merge was exercised against
`templates/privacy.yml` + `examples/firefox.yml` and a `.local` on the
Linux side; the FreeBSD sources are syntax-checked. Not yet exercised on
hardware (runbook §4b).

---

## [1.1.58] — 2026-10-23

**TODO §17.1: thin jails on nullfs — `base/mode: host-ro`.**

- **`base/mode: host-ro`** (default `full`). The crate carries only the
  writable layer — `/etc /var /root /tmp` extracted from the cached
  base.txz of the host's release, plus empty `/home /usr/local` and the
  mount points — and `crate run` nullfs-mounts the host's own userland
  read-only into the jail before anything chroots into it or the jail
  starts: `/bin /sbin /lib /libexec /rescue /usr/{bin,sbin,lib,lib32,
  libexec,libdata,share,include}`. The archive is a few MB, the start
  skips the big extraction, and a host upgrade upgrades every thin jail
  at its next start (bwrap's `--ro-bind /usr`, the classic FreeBSD
  thin-jail layout). `/usr/local` stays per container and writable, so
  `pkg/install`, create-time scripts (the host dirs are mounted for the
  create chroot too) and `crate update --pkg-only` work unchanged.
- **`+CRATE.THIN` manifest** (`lib/thin_jail_pure`): mode, the host
  release the writable layer came from and the exact directory list.
  `crate run` mounts what the manifest says, not what the spec says, so
  a hand-edited spec cannot widen the list; a spec claiming host-ro on
  an archive without the manifest is refused. A writable layer from
  another release branch gets a warning (stronger wording across a
  major version), never a refusal. `/usr/lib32`, `/rescue` and
  `/usr/include` may be missing on the host and are skipped; any other
  missing directory is an error.
- **`base/host-dirs`** replaces the default list. Entries must be
  absolute and normalised; `/`, `/usr` itself (it would hide the
  container's `/usr/local`), anything in the writable layer, duplicates
  and nested entries are refused at spec parse time.
- `+CRATE.BOOTSTRAP` records `host-ro`; `--use-pkgbase` with host-ro is
  refused; `base/keep`/`base/remove` are skipped with a log line
  (`crate validate` warns about `base/remove`). `crate export` of a
  running thin jail already archives the writable layer only
  (`--one-file-system`, 1.1.48) and yields a valid thin crate. Under
  rootless the mounts go through crated's `mount_nullfs` with
  `read_only`, like every other nullfs mount.
- Docs: crate.5 (`base/mode`, `base/host-dirs`), README, new
  `examples/fetch-thin.yml` (in the port plist).
- CI: `release.yml` fills the Release page with every CHANGELOG section
  between the previous `v*` tag and the tagged one, not just the tagged
  version's — one tag per batch of TODO sections was leaving the
  intermediate versions off the page (v1.1.57 showed 1.1.57 only, not
  1.1.56). Several sections render as `### X.Y.Z — date` sub-headings
  under a one-line "this tag ships …" summary; a single section is laid
  out as before.

Tests: `thin_jail_pure_test` (default list, host-dir validation incl.
writable-layer and nesting rules, mount plan order, manifest round trip
and malformed inputs, release compatibility), `validate_pure_test`
warning. Version 1.1.58. Not yet exercised on hardware: a `crate create`
+ `crate run` of `examples/fetch-thin.yml` on FreeBSD 14.2 and 15.0 is
the first thing to do (docs/on-hardware-validation.md).

## [1.1.57] — 2026-10-22

**TODO §1: NAT mode works under rootless; shared firewall state lives
in crated.**

- **`acquire_fw_lease` / `release_fw_lease`** (jid-gated privops
  verbs). Root-mode `crate run` coordinates the per-container ipfw
  rule slot and the `net.inet.ip.forwarding` /
  `net.inet6.ip6.forwarding` refcount through root-owned files in
  `/var/run/crate`, so NAT mode was refused unprivileged (1.1.39).
  crated now keeps one lease per jid (`lib/fw_lease_pure`,
  `lib/fw_lease_registry`, `/var/db/crate/fw_leases.tsv`): it hands
  out the lowest free slot, switches a forwarding sysctl on for the
  first user that needs it (remembering the original value) and
  restores it after the last — on `release_fw_lease`, on
  `destroy_jail`, or when a reconcile at startup finds the jail dead.
  The response carries the refcounts, so the first rootless NAT user
  creates the shared outbound NAT instance + rule and the last one
  removes it (`RunNet::removeCommonOutRule`).
- **Rootless bridge mode on a host with `forwarding=0` was broken**:
  `run.cpp` set `net.inet.ip.forwarding` directly for every `net:`
  option and died with EACCES unprivileged. The lease (fwd4 only, no
  slot) covers bridge/passthrough/netgraph too.
- `set_iface_inet_addr` gained `inet6: true` (0..128 prefix, IPv6
  validated); the host-side IPv6 epair address in NAT mode was the
  last `ifconfig` run directly.
- `Util::ensureKernelModuleIsLoaded` checks `kldfind` first; when the
  module is missing and the caller is not root it says which module to
  `kldload` instead of failing inside the syscall.
- `setupFirewallRules` takes `sharedMode` (0 legacy FwUsers, 1 first
  rootless user, 2 not first); in modes 1/2 the teardown leaves the
  shared rule and the sysctl to the lease protocol.
- Build: `crated` links `-lutil` (the 1.1.56 `setusercontext` call;
  the lite CI link of `crated` caught the missing library).

Tests: `fw_lease_pure_test` (allocation, counts, exhaustion,
reconcile, TSV round trip, registry with fake sysctls incl. restart
and corrupt file), verb parsers/validators/builders/authz. Version
1.1.57.

## [1.1.56] — 2026-10-22

**TODO §1: exec_in_jail follow-ups and the small rootless gaps.**

- **No name-service calls in the pdfork child.** `exec_in_jail` used
  to call `getpwnam()` / `initgroups()` after `fork` inside the
  multi-threaded daemon. The parent now reads the jail's own
  `etc/master.passwd` (or `etc/passwd`) and `etc/group` through an fd
  of the jail root with `O_RESOLVE_BENEATH` (a symlink planted in the
  jail cannot redirect the daemon to a host file), parses them with
  the new `PasswdPure` module and hands the child plain
  uid/gid/groups/home/shell. Unknown user → 404 `user_not_found`; a
  user that maps to uid 0 → 403 `user_is_root`.
- **Per-process limits come from the jail.** After `jail_attach` the
  child runs `setusercontext(LOGIN_SETRESOURCES | SETPRIORITY |
  SETUMASK)` against the user's class from the jail's
  `/etc/login.conf` instead of inheriting crated's rlimits (the
  cpuset was already the jail's).
- `PfLock` lives under `/var/run/crate/<uid>/` for an unprivileged
  crate and a failed lock is reported once (it was silently never
  taken, so concurrent pf changes were unserialised).
- `crate inter-dns` and `crate stack up/down` refuse up front as
  non-root with the reason (they rewrite `/etc/hosts`, create bridges
  and run the stack resolver) instead of failing half-way.
- **Two test programs were never run.** `iface_owner_registry_pure_test`
  (1.1.43) and `mac_pure_test` (1.1.44) were in the Makefile but not
  in `tests/unit/Kyuafile`; kyua skipped them on every CI run (both
  pass). `make check-kyuafile` now gates `test`/`test-unit`.

Tests: `passwd_pure_test` (master.passwd / passwd parsing, group
membership) plus the two recovered programs. Version 1.1.56.

## [1.1.55] — 2026-10-20

**TODO §16 hygiene item: the crated.sock bind→chmod race is closed.**
⚠️ Behaviour change for the default config: `crated.sock` now really
gets `listen.unix_mode` (0660 by default, group = root's primary
group) — before, a config without `unix_owner`/`unix_group` and with
the default mode never ran the chmod at all, so the socket kept the
process umask's default mode (root-only under umask 022). Members of
the socket's group can now connect, as crated.8 always said.

- `daemon/server.cpp`: the main-API unix socket is bound
  synchronously under `umask(0077)` (file created 0700), then
  chown/chmod to the configured owner/group/mode, and only then does
  the accept loop start (`bind_to_port` / `listen_after_bind`). The
  0.8.19 detached "poll for the socket file, then chmod" thread and
  its documented race window are gone; a bind failure is reported
  instead of silently leaving no listener.
- docs/getpeereid-main-api-refactor.md §3.1 marked done, crated.8
  CAVEATS updated; TODO §16 notes that §14/§16 features wait for
  operator design input.

Version 1.1.55.

## [1.1.54] — 2026-10-20

**TODO §13: unit-test gaps, and a test bug ASan CI caught.**

- `privops_wire_pure_test` `escape_round_trips_control_bytes` (new in
  1.1.51) built its input with an explicit length of 28 over a
  25-byte literal — a global-buffer-overflow read that only the
  Linux ASan+UBSan job saw (kyua on Linux and FreeBSD passed). Fixed;
  the length is asserted.
- New tests: `throttle_pure` jid bound for the rule/pipe id space
  (0, 1, 4999, 5000; ids stay below the auto-fw NAT block);
  `util_test` `fileExists`/`dirExists` on a UNIX socket (the 1.1.46
  `S_ISREG`/`S_ISDIR` fix was untested), plus file/dir/missing;
  `auth_pure` pin of the WebSocket-console gate (`checkBearerAuthFull`
  with `admin`: viewer, out-of-scope admin, no header and a non-Bearer
  scheme are all rejected).
- TODO §13 audited against the suite: the privops `parameters`
  tokens, authz Mount/devfs/AttachZfs/anchor/iface cases, registry
  reconciliation, backup-prune chains, `foo..bar`, `parseHumanSize`,
  `humanBytes` edges, the real hub envelope, the snmpd decoder cases
  and inter-dns `_pid`/comma inputs were already covered by 1.1.35 →
  1.1.50; the remaining items need `lib/spec.cpp` (yaml-cpp) linked
  into the tests and are listed as such.

Tests: 1490 cases. Version 1.1.54.

## [1.1.53] — 2026-10-20

**TODO §12: documentation debt.**

- **crate.5** now documents every command (31, was 11) and the spec
  keys that had no entry: `healthcheck`, `restart`/`restart_policy`,
  `depends`, `base_container`, `zfs/datasets`, `limits/disk_quota`,
  the top-level `x11:` map, `gui/mode: compositor` with `gui/backend`,
  `gui/compositor`, `gui/vnc_bind`, `gui/vnc_native`, and the
  `wireguard` / `ipsec` options with their sub-keys. New **STACK
  FILES** section: `containers` (`spec`/`crate`, `template`,
  `depends`, `vars` incl. `from_file`, `volumes`), `volumes`,
  `networks` (`bridge`, `subnet`, `gateway`, `ip_range`, `dns`),
  `network_policy`, and the exact-name rule of `stack exec`.
- **crate-snmpd.8** written (it was referenced from crated.8 but did
  not exist): options, reconnect behaviour, the four scalars served,
  and an explicit statement that the container table and traps in
  `CRATE-MIB.txt` are not implemented. Installed by `make
  install-snmpd`, in the port plist and the release tarball.
- **crated.8**: `DELETE /api/v1/containers/:name` describes what it
  does since 1.1.43 (stop + `was_running`; dataset kept) instead of
  "remove its dataset".
- **README**: command count/list; the snmpd paragraph says what is
  actually exposed.
- **docs/trust-model.md(.uk.md)**: the gate range reads 1.1.12 →
  1.1.43; §2a states that the pool ACL confines *which* jails an
  `admin` control socket may start, not what a started `.crate` does
  as root.
- Stale "runs as root" comments in `lib/gui.cpp` reworded for the
  rootless model.

Version 1.1.53.

## [1.1.52] — 2026-10-20

**TODO §11: build, CI, packaging — crate-hub is built, shipped and
version-checked like the other binaries.**

- **`make crate-hub` / `make install-hub`** (`Makefile`). The hub had no
  build target anywhere: its runtime files were compiled by nothing, so
  the 1.1.49 TLS poller did not even compile (`httplib::SSLClient` is
  not a `Client`; now `httplib::Client("https://host:port")`, IPv6
  literals bracketed). First end-to-end run of the hub against a mock
  crated: every `/api/v1/*` endpoint, `/metrics`, the dashboard mount
  and `admin/prune` answer. `install-hub` installs the binary, the web
  dashboard and the man page; `install-snmpd` creates `sbin` first;
  `install-daemon` no longer seeds `etc/crated.conf` into a staged
  `DESTDIR` (port plist). `crate-hub -V/--version`; `db_path:` config
  key; a store that cannot be opened is reported before daemonising
  instead of `std::terminate` in the detached child.
- **One version source.** `VERSION` holds the release number; the
  Makefile generates `lib/version.h` (`CRATE_VERSION`) for `crate
  --version`, `crate-snmpd` (`g_version`) and `crate-hub`;
  `make check-version` verifies `port/Makefile` `PORTVERSION` and the
  `CHANGELOG.md` section agree. `release.yml` checks the tag against
  `VERSION` and runs it before publishing.
- **Release tarball** now holds `sbin/crate-hub`, `crated.8.gz`,
  `crate-hub.8.gz` and the hub web dir; the `|| true` copies are gone
  (a missing file fails the build instead of shipping silently); both
  binaries' `--version` is checked against the tag.
- **CI**: lite links `crate-hub` on every push and runs
  `check-version`; the smoke step compares `./crate --version` with
  `VERSION` and runs `crate validate examples/nginx.yml` as the
  unprivileged user; `System info` has `set -ex`; `crated.8` /
  `crate-hub.8` join `paths-ignore`; the full workflow builds the three
  daemons too; `sqlite3` added to every FreeBSD dependency list.
- **Port**: `BUILD_DEPENDS` rang (never listed), `cpp-httplib` for the
  DAEMON option, new `HUB` option (cpp-httplib + sqlite3), plist: no
  more `@mode 04755` on `bin/crate` (setuid went away in 1.0.0),
  `crated.8.gz`, the hub files.
- `hub/ha_pure` name cap = `NameLimits::kJailName` (was a private 64).

Tests: unit suite unchanged (1487). Version 1.1.52.

## [1.1.51] — 2026-10-20

**TODO §10: the carried-over `crate run` / `stack up` correctness
items.**

- **`crate run` teardown on the failure path** (`lib/run.cpp`). The
  network / lease / firewall `RunAtEnd` handlers were declared *after*
  `destroyJail`, so on a throw they ran before the jail was removed
  (interfaces torn out from under a live jail, MAC rules removed
  against a recycled jid). They are now declared before `destroyJail`
  and fire in the same order as the explicit happy-path `doNow()`
  sequence: jail → mounts → net → leases → firewall slot.
- **Handlers registered at acquisition, not later.** `releaseLeaseAtEnd`
  / `releaseLease6AtEnd` are armed right after `allocateFor` (a lease
  row used to stay forever when `configureStaticIp` or a copy threw in
  between); `destroyBridgeEpairAtEnd` right after `createBridgeEpair`;
  a new `destroyAutoBridgeAtEnd` destroys an auto-created bridge that
  `setUp` / `createBridgeEpair` then fail on. The happy path also
  destroys the auto-bridge explicitly.
- **`stack up` spawns each `crate run`** (`lib/stack.cpp`) in its own
  setsid'd process (`spawnCrateRunDetached`) and waits for the jail to
  appear (`waitForStackJail`, 120 s) instead of calling `runCrate()`
  in-process: a service-only first container never returned, so the
  second container of a stack was never started. `ip_range` bounds are
  now checked with `inet_pton` and a reversed range is rejected.
- **cron: one crontab per user.** All entries used to be written into
  the crontab of the user of the *first* entry; `user:` on later
  entries was silently ignored. Entries are grouped by user.
- **privops wire JSON** (`lib/privops_wire_pure.cpp`): `escape()`
  delegates to `JsonPure::escape` (control bytes in an error message
  used to be emitted raw — invalid JSON); the decoder understands
  `\uXXXX` (UTF-8 output, malformed sequences keep the text).
- LOW batch: `execPipelineImpl` kills and reaps children `0..i-1` when
  the `fork()` for child `i` fails; `jail_query.cpp` root paths retry
  `waitpid` on `EINTR` and never decode an uninitialised status;
  `run.cpp` joins the healthcheck thread through an `HcGuard` so an
  exception from `execInJail` no longer hits `std::terminate` (which
  skipped every `RunAtEnd`).

Tests: `privops_wire_pure_test` escape round-trip incl. control bytes
and `\u` decoding. Version 1.1.51.

## [1.1.50] — 2026-10-20

**TODO §9: crate-snmpd survives a master restart and speaks AgentX by
the RFC.**

- **100 % CPU spin, no reconnect.** After bsnmpd/snmpd closed the
  socket, `select()` was readable forever, `read()` returned 0 and the
  main loop called `dispatchOnce` again with no delay, with the dead fd
  kept open — monitoring was gone for good and a core was pinned.
  `dispatchOnce` now drops the connection on EOF/error;
  `agentxConnected()` tells `main()`, which reconnects with a 1 → 30 s
  backoff and re-registers the MIB.
- **Session id.** The subagent set `sessionId = transactionId` (= 1)
  instead of taking it from the Open Response header, so every later
  Register/Close carried a session the master never assigned (RFC 2741
  `notOpen`) on any master that does not hand out 1. `readResponse`
  returns the decoded header and the Open path uses its `sessionId`.
- **OctetString length overflow** (`mib_pure.cpp`): `n + 3` wrapped for
  `n >= 0xFFFFFFFD`, the bounds check passed and `out.assign(ptr, n)`
  read ~4 GB past the buffer — reachable through the NON_DEFAULT_CONTEXT
  string from a hostile or buggy master. Lengths are compared in
  `size_t` against what is actually present.
- **Little-endian masters**: only the header honoured the byte-order
  flag; OID sub-ids and string lengths were always read big-endian.
  `decodeOid` / `decodeOctetString` / `decodeSearchRange` take the flag,
  `decodeGetRequest` passes it down.
- Payload length capped at 1 MiB (`MibPure::kMaxPayloadLen`) in the
  dispatcher and in `readResponse` (unbounded `std::vector` allocation,
  uncaught `bad_alloc`); full-length `read`/`write` helpers (a short
  `read()` was taken as a whole PDU; `write()` return was ignored);
  `SIGPIPE` ignored; a Response PDU from the master is no longer
  answered with a Response; only the root subtree is registered (the
  two overlapping children were `duplicateRegistration`); `-i 0`
  rejected (it ran `jls`/`rctl` every 100 ms); `g_version` and
  `port/Makefile` `PORTVERSION` say 1.1.50 (both were 0.8.48).

Tests: `snmpd_mib_test` length overflow / short input, little-endian
decoding incl. through `decodeGetRequest`. Version 1.1.50.

## [1.1.49] — 2026-10-20

**TODO §8: crate-hub actually sees containers, actually polls when
daemonised, and stops exposing an unauthenticated API to the world.**
⚠️ The hub binds `127.0.0.1` by default (`-b`/`listen_host` to widen);
`POST /api/v1/admin/prune` is loopback-only; `/api/v1/containers`
embeds the container array instead of a string.

- **Container data path was dead end to end.** crated answers
  `{"status":"ok","data":<jls --libxo json>}` where `data` is an
  *object*; the hub stored the whole envelope, `countTopLevelObjects`
  wants an array and returned 0, so `/aggregate`, `/datacenters` and
  `/scheduling/least-loaded` saw zero containers on every node (the
  scheduler was always a tie) and the dashboard's `JSON.parse` of an
  already-parsed object threw "No containers" forever.
  `AggregatorPure::extractContainerArray` unwraps the envelope and
  `jail-information.jail`; the poller stores the bare array; `app.js`
  accepts an embedded array.
- **Daemonised hub never polled.** The poller thread was started before
  `fork()`; the child had only the forking thread, so no poll loop ran
  unless `-f` was given, and shutdown `join()`ed a thread that did not
  exist in that process. Fork first.
- **Dashboard action buttons targeted the wrong host**: the Datacenter
  column was inserted at index 1, so every start/stop/restart/destroy
  went to `https://default/...`. The host is read from column 2.
- **Unauthenticated API on 0.0.0.0** → default bind `127.0.0.1`
  (`-b`/`--bind`, `listen_host`); `listen_port` is finally read; long
  options as the man page always claimed; `/admin/prune` (destructive,
  CSRF-able) accepted from loopback only; new SECURITY section in
  `crate-hub.8`.
- **Node polling TLS**: `SSLClient` only existed with a client cert and
  never verified the server; `CPPHTTPLIB_OPENSSL_SUPPORT` was not even
  defined for the hub. `tls: true` / `ca_cert:` per node, server
  certificate verification always on under TLS.
- JSON output goes through `JsonPure::quote` (a node name or error with
  a quote broke the document; a non-JSON node body is normalised to
  `[]`); Prometheus label values escaped; `/api/v1/nodes` carries
  `datacenter` and `stale`.
- Poller: every status write under the mutex (data race on
  `std::string` with `getNodeStatuses()`); a failed poll keeps the
  previous container list but flags it `stale` and is not recorded as a
  fresh sample; IPv6 node hosts (`[::1]:9800`, `::1`) via
  `splitHostPort`; a node entry without `host` is skipped instead of
  aborting the rest; documented `port:` key honoured.
- `-p` validated (uncaught `stoi`), `/var/db/crate-hub` created, a
  failed `listen()` exits non-zero instead of sleeping forever.

Known: the hub still has **no build target** — only its pure modules
are compiled (by the unit tests); the runtime files are syntax-checked
here with the httplib/sqlite headers absent. See TODO §8.

Tests: `hub_aggregator_pure_test` envelope unwrapping (crated shape,
bare array, garbage) and host:port forms. Full suite 1484/1484.
Version 1.1.49.

## [1.1.48] — 2026-10-20

**TODO §7: snapshot restore no longer crashes, `crate export` no longer
leaks the host into the archive, inter-dns works, and a batch of
lifecycle/GUI/migrate hardening.** ⚠️ `crate export` output changes
(mounted shares are excluded); x11vnc and the embedded VNC server now
bind to 127.0.0.1 unless `gui/vnc_bind` says otherwise; `crate stop`
exits non-zero when the jail survived.

- **`crate snapshot restore` SIGSEGV under libzfs.** `zfs_rollback`
  takes `(fs, snap, force)`; the code passed the snapshot handle as `fs`
  and `nullptr` as `snap`, which libzfs dereferences. Same shape in
  `zfs diff`: `zfs_show_diffs` got the snap1 handle, snap2 as `fromsnap`
  and no `tosnap`, i.e. it showed snap2 → live. Both open the parent
  dataset for the handle and pass the snapshots where they belong.
- **`crate export` archived every filesystem mounted inside the jail
  root** (dirs/files shares, X11/Wayland/Pulse sockets, devfs) — a spec
  sharing `$HOME` exported the operator's home into a shareable
  `.crate`. `tar --one-file-system`; `crate.5` says so. The target
  lookup also matches the kernel name exactly instead of a `jail-<t>-`
  prefix (`web` matched `web-2`).
- **`crate inter-dns` was dead**: the kernel jail name is
  `<name>_pid<N>` and the hostname rule rejects `_`, so no crate jail was
  ever emitted (empty `/etc/hosts` block, bare unbound zone). The suffix
  is stripped (`InterDnsPure::hostnameFromJailName`) and the first
  address of a comma-joined `ip4.addr` list is used.
- **Backup chain corruption after a failed send**: the `@backup-<ts>`
  snapshot was taken before `zfs send` and stayed behind on failure, so
  the next `--auto-incremental` run based itself on a snapshot no stream
  holds. The snapshot and the partial stream file are removed on
  failure. `ZfsOps::send`/`recv` report `fork()` failure (pid −1 used to
  "succeed") and check `waitpid`.
- **Scratch files under `/tmp` with fixed names** (`crate-vncpw-<N>`,
  `crate-xorg-<N>.conf`, `crate-clipboard-<name>.sh`) are `mkstemp`
  0600 now — a pre-created attacker-owned file received the VNC
  password / could rewrite the Xorg config between write and exec.
- **Unauthenticated VNC on all interfaces**: x11vnc ran with no
  `-listen` and libvncserver defaulted to INADDR_ANY. Both bind to
  loopback by default; `gui/vnc_bind` widens it with a warning, like
  the compositor path already did.
- **Migrate token in `ps`**: `Authorization: Bearer <token>` was a curl
  argv element for the whole transfer. It is written to a 0600
  `mkstemp` file and passed as `-H @file`; the work directory is
  `mkdtemp` instead of `/tmp/crate-migrate-<pid>`.
- `crate stop` returns false with a red message when the jail is still
  there after `destroy_jail` soft-failed (it printed "stopped", exited
  0, and `crate restart` started a second instance); `crate restart`
  forwards `--var`; `crate logs TARGET` validates the name (it was a
  path component: `../../x`); `crate list` / `crate info` strip control
  characters from kernel-controlled names and hostnames
  (`allow.set_hostname` let a jail inject escape sequences into the
  operator's terminal); the in-process `execInJail` exits 124 on a
  failed user switch instead of continuing as root.

Tests: `inter_dns_pure_test` (jail name → hostname, first address),
`list_pure_test` (terminal sanitiser). Full suite 1482/1482. Version
1.1.48.

## [1.1.47] — 2026-10-20

**TODO §6: `crate doctor` stops failing every FreeBSD host.**

- **Wrong hand-typed paths.** The required-command table said
  `/usr/bin/jls`, `/sbin/jail` and `/sbin/rctl`; the real binaries are
  `/usr/sbin/jls`, `/usr/sbin/jail`, `/usr/bin/rctl` — exactly what
  `pathnames.h` has had all along. So `crate doctor` reported a
  required-command FAIL (exit 2) on every host and always skipped the
  RCTL presence check. The table uses the `CRATE_PATH_*` constants now.
- **racct is a kernel option, not a module.** `kldstat -n racct` fails
  everywhere, which made the exit code permanently ≥ 1. `checkRacct`
  reads `kern.racct.enable`: absent → WARN (kernel without RACCT), 0 →
  WARN with the loader.conf hint, 1 → PASS.
- **Firewall check** replaces the `ipfw` module entry (which warned on
  every pf-only host; pf is compiled into GENERIC and never shows in
  `kldstat`): pf via `/dev/pf`, ipfw via `net.inet.ip.fw.enable`;
  `firewall_backend: pf|ipfw` makes a missing one a FAIL, `auto` warns
  only when neither is there, `none` just reports.
- `audit.log` and the logs-directory check honour crate.yml `logs`
  instead of a hardcoded `/var/log/crate`; the rotation threshold is
  50 MB as the section header says (was 100).

Version 1.1.47.

## [1.1.46] — 2026-10-20

**TODO §5: spec parsing, crate.yml and the registries stop accepting
what they cannot use and start rejecting what they used to drop.**
⚠️ Specs with an unknown option name in the `options:` map form, a port
outside 1..65535, a reversed port range, `restart/delay: 0`, a non-list
`files/share`, a non-map `x11:`, or a multi-line cron entry are now
rejected at parse time. `restart: always` no longer restarts after
Ctrl-C / `crate stop`.

- **Unknown options in the map form** (`options: {nett: {...}}`) were
  collected and then dropped — only the list form was checked. Both
  forms reject unknown names now.
- **`security/securelevel: -1` and `enforce_statfs: -1`** are documented
  and were unparseable (`Util::toUInt` refuses a leading `-`), so the
  "auto" branches were dead. `SpecPure::parseIntInRange` parses signed
  bounded integers; also used for `vlan` (1..4094, was `as<int>()` →
  "internal error (std::exception)").
- **Ports.** `SpecPure::parsePort` (1..65535) for net inbound ranges,
  `firewall/allow-tcp|udp`, `mac_portacl/allow_ports`, `gui/vnc_port`;
  `parsePortRange` rejects reversed `90-80`. Port 0 / 70000 used to go
  straight into pf/ipfw rule text.
- **`restart: always` looped forever after Ctrl-C / `crate stop`**:
  `runCrate` reports a signalled run as 128+sig and the outer loop in
  `cli/main.cpp` never looked. It breaks on SIGINT/SIGTERM now; an
  unknown policy in an old `.crate` is reported and treated as `no`
  (it silently meant "run once"); `delay: 0` is rejected by the spec
  parser and clamped to 1 s in the loop.
- **Spec registry name rule** capped at 63 chars and forbade `.`, while
  a jail name may be 128 chars with dots: `my.app` started fine but
  `upsert` threw, so `SpecRegistry::lookup` and the daemon's `start`
  never found its spec. Same rule as the jail name now
  (`NameLimits::kJailName`).
- **Lock on a renamed inode.** The spec registry and both network
  lease files `flock`ed the data file, then `writeAllAtomic` renamed a
  fresh inode over it — a second process holding the old inode's lock
  was not serialised against the first and could read a stale snapshot
  or write over a newer one. All three lock a stable `<path>.lock`
  companion file.
- **crate.yml applied all-or-nothing** per file: a bad value used to
  apply the keys before it and skip the rest (tier precedence depended
  on key order). Unknown keys are reported. `securelevel` /
  `children_max` had no consumer; they are now the defaults for specs
  that leave `security/securelevel` / `children_max` at -1, and default
  to unset (-1) so nothing changes until configured (`crate.5`).
- `fileExists`/`dirExists` use `S_ISREG`/`S_ISDIR` instead of a bitmask
  (a UNIX socket satisfied both); `$HOME` alone is substituted and
  `$HOMER/x` is not; the audit file write loops to completion (a long
  argv could leave a truncated JSONL line); `files/` rejects unknown
  sub-keys and a non-list `share`; `x11:` must be a map; cron
  `schedule`/`command` must be single-line and the schedule five fields
  or an `@keyword`; `crate validate` recommends `gui/mode=headless`
  (`x11/mode` has no `headless`) and drops the dead `gui/mode ==
  "shared"` branch.

Tests: `spec_validate_test` bounded ints / ports / ranges,
`spec_registry_pure_test` name rule (dotted, 128/129). Version 1.1.46.

## [1.1.45] — 2026-10-20

**TODO §4: `crate stack` stops guessing — exact jail matching, real
`stack down`, collision-free network_policy numbering, and the overlay
fields mergeSpecs used to drop.** ⚠️ `stack down` now stops the
containers (it printed "scheduled for cleanup" and did nothing); a
`crate:` entry no longer receives a pool IP.

- **`stack exec` / `stack status` matched jails by substring**, so
  container `db` matched jail `mydb_pid…` and `stack exec db` ran the
  command as root in the wrong container. `StackPure::
  jailNameMatchesContainer` requires exactly `<name>_pid<digits>`.
- **`stack down` stops the containers**: every jail matching an entry
  goes through `stopCrate` (signal, wait, force-destroy on timeout; the
  supervisor's cleanup chain runs). It also deletes the stack bridges'
  network_policy rules left by a killed `stack up`
  (`StackPure::policyRulesForBridge`), then stops the per-stack DNS as
  before.
- **network_policy rule numbers**: the block in 30000..39999 was a
  per-process counter that restarted at 0, so every stack used 30000+
  and one stack's cleanup (`ipfw delete 30000`) removed another's. The
  block is now the first free one in the live `ipfw list`
  (`StackPure::freePolicySlot`); the cleanup `RunAtEnd` is armed before
  the first `addRule` (a mid-loop failure no longer leaks rules);
  `otherStackSubnets` — never passed, so the advertised isolation was
  dead code — is now the stack's other networks; `net.link.bridge.ipfw`
  is set to 1 when a policy is applied (host ipfw does not see bridged
  L2 traffic otherwise).
- **Pool IPs for `crate:` entries** were allocated and published in
  unbound and `/etc/hosts` but never applied (only the `spec:` path
  writes the address into the spec), so other containers resolved the
  name to an address nothing listened on. Prebuilt entries get no pool
  IP and a warning; they join stack DNS only through their own static
  `ip`.
- **mergeSpecs** (used by `crate stack` templates and `crate create
  --template`) silently dropped an overlay's `limits.disk_quota`,
  `securelevel`, `children_max`, `cpuset`, `cron:` jobs, `depends` and
  an explicit `services/auto_start: false` (new
  `servicesAutoStartExplicit`). All carried now.
- Stack `subnet` must be an IPv4 CIDR at parse time (a value without
  `/N` used to be caught only after the bridge was created); the unbound
  early-exit message decodes the wait status properly;
  `validateStackName` uses `NameLimits::kJailName` (128) instead of a
  drifted 64.

Tests: `stack_test` exact matching, rule-number parsing / free slot /
per-bridge rules, name cap. Version 1.1.45.

## [1.1.44] — 2026-10-19

**TODO §3 tail: MAC portacl stops clobbering the host list, `crate
stats` shows network I/O on FreeBSD, and the options/net fields are
validated where they are written.** ⚠️ Specs with a malformed
`options/net/ip`, `gateway`, `ip6` or `extra[].interface` are now
rejected at parse time instead of failing (or misbehaving) at jail start.

- **MAC portacl rules merged, not overwritten.** `crate run` wrote
  `security.mac.portacl.rules` wholesale with the current container's
  `mac_portacl/allow_ports`, deleting every other container's and the
  operator's rules, and never restored anything. `MacOps::
  addPortaclRules` now merges into the live list (`MacPure::
  mergePortaclRules`, no duplicates) and a `RunAtEnd` takes exactly this
  container's rules out again on stop. `crate.5` says so.
- **`crate stats` network I/O.** `netstat -I <epair> -b --libxo json`
  was requested and then never parsed — only the tabular fallback set
  the counters, so on FreeBSD (where libxo works) `net_in`/`net_out`
  were always "-". `LifecyclePure::parseNetstatIfaceBytesJson` reads
  `received-bytes`/`sent-bytes` from the interface object.
- **IPv6 NAT-mode epair addresses.** `fd00:cra7:e::<100+2n+idx>/126`
  put pairs n and n+1 into one /126 on two host interfaces and printed
  an invalid hextet past 0xffff. `RunPure::epairIp6` gives each pair
  its own /126 (`0x100 + 4n`, host +1, jail +2) and spreads the offset
  over two hextets when needed.
- **options/net validated at parse time.** `ip` (bare IPv4 or
  `/0..32`), `gateway` (bare IPv4), `ip6` (bare IPv6 or `/0..128`) and
  `extra[].interface` (interface-name charset) — `SpecPure::
  validateStaticIp4/6`, `validateGateway4`, `PrivOpsPure::
  validateIfaceName`. `run_net.cpp` keeps belt-and-braces guards: an
  IPv4 prefix > 32 used to be undefined behaviour in `1u << (32 - n)`,
  an IPv6 prefix token went to `ifconfig` verbatim.
- **Defensive parsing.** The epair unit from the privops `create_epair`
  reply is parsed by `RunPure::epairUnit` (a clear error instead of
  `substr()` throwing `out_of_range`); `net.cpp` checks the dotted-quad
  vector sizes before indexing; `MacOps::addUgidfwRule` passes one argv
  word per token (ugidfw parses per argv; the single-token form was
  rejected — dead path, now correct).
- **healthcheck `interval: 0`** is rejected (the monitor loop spun
  without sleeping).

Tests: `mac_pure_test` (new), lifecycle netstat JSON, `run_pure_test`
epair unit + IPv6 pairs, `spec_validate_test` address validators.
Version 1.1.44.

## [1.1.43] — 2026-10-19

**TODO §2: the interface-named privops verbs get an owner gate, the
privops listener caps request size before libnv allocates, and a
rootless-breaking validator bug is fixed.** ⚠️ Behaviour change for
per-user callers: naming a host interface (`em0`, `bridge0`, …) in an
interface verb is now refused.

- **Rootless move was rejected (bug).** `validateConfigureIface`
  demanded at least one of ipv4/ipv6, but `run_net.cpp`'s
  `moveToVnetPrivopsOrLocal` sends `configure_iface` with all of them
  empty for *every* epair and passthrough move under rootless — the
  "move-only" mode the handler has supported since 0.9.20. Every
  rootless network setup therefore failed with 400 at the move. Move-
  only is valid now; the test that pinned the old rule is inverted.
- **iface→owner registry.** `lib/iface_owner_registry{,_pure}.*`
  (`/var/db/crate/iface_owners.tsv`, `<ifname>\t<uid>`): both halves
  recorded at `create_epair` for the peer uid, forgotten at
  `teardown_iface`, reconciled against the host's live interfaces (the
  `a` half — the `b` half sits inside a vnet). The authz gate now has
  `OwnerLookup::byIface` and `Request::ifname`: `configure_iface`
  (ifname, in addition to the jid), `teardown_iface`, `bridge_add_member`
  / `bridge_del_member` (member), `reclaim_iface_from_vnet` (in addition
  to the jail name), `set_iface_up`, `disable_iface_offload`,
  `set_iface_inet_addr`, `set_iface_mac`. Another operator's epair half
  → `DenyForeignIface`; a non-epair name → `DenyHostIface` (closes
  "move any host NIC into my vnet"); an unregistered half → bootstrap
  Allow like an unknown jid; no registry wired → unchanged. The bridge
  argument stays shared host state. Root/HTTP-made epairs are not
  recorded (unknown → Allow).
- **nvlist request size cap.** `nvlist_recv()` allocates whatever the
  peer's header announces. The listener now peeks the 19-byte header
  (`MSG_PEEK|MSG_WAITALL`), decodes it (`PrivOpsNvPure::
  parseNvlistHeader`, both byte orders) and refuses `413` above 1 MiB
  or 3 descriptors before libnv reads anything.
- **HTTP `DELETE /api/v1/containers/:name`** stops through `stopCrate`
  (the control socket's path) instead of `kill -9 -1` + `jail -r`,
  which skipped the supervisor's teardown and leaked mounts, epairs and
  pf anchors; the reply carries `was_running` and `destroyed` is no
  longer `true` for a container that was not running.
- **crated.conf:** `role` must be `admin` or `viewer` (a typo such as
  `Admin` used to demote to viewer silently) for both `auth.tokens[]`
  and `control_sockets[]`; a top-level `zfs_master_prefix`/… set
  together with the same key under `rootless:` is reported (top-level
  wins, as before).

Tests: `iface_owner_registry_pure_test` (shape, serde, fail-closed
parse, reconcile through the `a` half), authz iface gate (own/foreign/
unknown/host, configure + reclaim both ends, no-registry unchanged),
nvlist header parse + limits, move-only accepted. Docs: trust-model
EN/UK. Version 1.1.43.

## [1.1.42] — 2026-10-19

**TODO §1 tail: GUI compositor/wayvnc through `exec_in_jail`, and
daemon-started containers get an owner.**

- **`JailExec::spawnInJail`** — a background process inside a jail
  (stdin `/dev/null`, stdout/stderr inherited) with a uniform handle:
  root path `fork` + `jail_attach` + `execv` (pid), rootless path
  `exec_in_jail` (process descriptor + the pid the daemon reports).
  `signalSpawned` (`kill` / `pdkill`) and `waitSpawned` (`waitpid` /
  kqueue) hide the difference. `run_gui.cpp` starts the Wayland
  compositor and `wayvnc` through it instead of a raw `jexec` fork —
  the last place in crate(1) that exec'd `jexec` directly, so GUI
  crates are no longer root-only by construction. (Other GUI pieces
  under rootless — seatd socket nullfs mount, devfs rules — already go
  through privops; none of it has been exercised unprivileged yet.)
- **Daemon-started containers are owned.** A `crate run` that `crated`
  spawns as root for control-socket / HTTP `start` and `restart`
  creates its jail with `jail_setv` directly, so it never passed
  `create_jail` and the jid→owner registry did not know it: every
  tenant's jid-scoped verb got the bootstrap Allow on it, and the
  operator who asked for the start could not `exec_in_jail`/`console`
  into it. `Crated::registerSpawnedJailOwner` now watches (detached
  thread, ≤10 min, reaps the child if it dies first) for the jail
  whose kernel name ends in `_pid<crate run pid>` — the suffix `crate
  run` has always used, now composed via `RunPure::jailXnamePidSuffix`
  on both sides — and records it: control-socket peer uid, or 0
  (admin-owned) for the bearer-token HTTP path. Effect: the starting
  operator owns the container; admin-started containers are known as
  uid 0, so tenants' `set_rctl`/`signal_jail`/… on them now answer 403
  instead of the unknown-jid Allow.

Tests: `run_pure_test` `jail_xname_pid_suffix`. Full unit suite
1469/1469. Version 1.1.42.

## [1.1.41] — 2026-10-19

**Rootless follow-ups to `exec_in_jail`: Ctrl-C reaches the container
again, the last three host-side primitives get verbs, audit and doctor
stop lying to an unprivileged operator.** ⚠️ Three new privops verbs
(`set_iface_mac`, `delete_ipfw_nat`, `create_bridge`); `query_jail_rctl`
gains an optional `limits` field.

- **Signal forwarding under rootless.** With `exec_in_jail` the
  container's command is `crated`'s child, not `crate run`'s, so a
  terminal SIGINT never reached it: `crate run`'s handler recorded the
  signal and the kqueue wait went on forever (the in-process path got
  the signal through the shared process group). The SIGINT/SIGTERM
  handler now `pdkill`s every process descriptor `JailExec` is waiting
  on (`forwardSignalToPrivopsChildren`, atomics + one syscall, async-
  signal-safe), and after an interrupt the wait is bounded — 5 s grace,
  then a "killed by SIGTERM" status — so `rc.shutdown` + `destroy_jail`
  run even when the command ignores the signal, mirroring the EINTR
  behaviour of `waitpid()` on the root path.
- **`set_iface_mac`** (host-side `static-mac`, was skipped with a
  warning), **`delete_ipfw_nat`** (auto-fw NAT instance teardown, was
  left in place with a warning) and **`create_bridge`**
  (`auto_create_bridge`, was a hard error). All host-global like
  `set_iface_up`; `create_bridge` accepts cloner names only
  (`bridge<N>`), since the daemon runs `ifconfig <name> create` and a
  tenant must not pick arbitrary host interface names.
- **`query_jail_rctl` `limits`.** `crate info` printed "(RCTL not
  available)" for an unprivileged operator because `rctl -h` is root-
  only and the verb only knew `-u`. `limits: true` returns the rule
  list; omitted/false keeps the 1.1.1 wire shape.
- **crate(1) audit trail no longer silently lost.** `lib/audit.cpp`
  appended to `Config.logs/audit.log` (default `/var/log/crate`) and
  ignored the `open()` failure every unprivileged call produced. It now
  falls back to `/var/run/crate/<uid>/crate-audit.log` (the operator's
  own runtime root, created and chowned by `crated` since 1.1.39) and
  warns once on stderr if even that fails.
- **Security — crated's per-user `audit.log` open.** Since 1.1.39 the
  daemon opens `/var/run/crate/<uid>/audit.log` as root inside a
  directory the operator owns. The open is now `O_NOFOLLOW|O_CLOEXEC`
  and the descriptor is `fstat`-checked (regular file, one link, owner
  root or the operator) before anything is written; a planted symlink,
  hard link, fifo or directory is refused with a log line. The file is
  then `fchown`ed to the operator, which is what "operator-readable
  copy" always meant.
- **`crate doctor` without root.** The filesystem check FAILed on
  `W_OK /var/run/crate` and the config check on `R_OK crated.conf` for
  every normal operator. Unprivileged: the per-user runtime root is
  checked (absent → WARN with the reason, not writable → FAIL, else
  PASS), the root-owned tree and `/var/log/crate` are reported as such,
  and an unreadable `crated.conf` is the expected state.
- **Release workflow fills the Release page.** `.github/workflows/
  release.yml` gained a `notes` job that runs first on a `v*` tag:
  it refuses a tag whose version is not the one compiled into
  `cli/args.cpp` or has no `## [X.Y.Z]` section here, then creates (or
  rewrites) the GitHub Release with that section as the body, a
  download table for the FreeBSD tarballs, the `sha256 -c` recipe and
  a compare link to the previous tag. The build jobs attach assets
  only, so they no longer race each other to create the Release, and
  `./crate --version` is checked against the tag before packaging.
  `workflow_dispatch` with a tag re-runs both stages.

Tests: validators for the three verbs (incl. cloner-name rule), nv/JSON
parsers + `limits`, builder round-trips (`limits` omitted when false),
host-global authz list extended, `perUserCrateAuditLog`. 1468/1468 unit
cases. TODO §1 updated (blocker fixed; remaining: on-hardware run, GUI
compositor via raw `jexec`, NAT mode, daemon-started containers
unowned). Version 1.1.41.

## [1.1.40] — 2026-10-19

**The rootless exec blocker is closed: new privops verb `exec_in_jail`
(TODO §1 option A).** ⚠️ New verb; rootless `crate run` now runs the
container's command for real.

- **`exec_in_jail`.** Every in-jail step of `crate run` (lo0 setup,
  `pw useradd`, `service … onestart`, the command itself), `crate
  console`, `crate update --pkg-only`, `crate info` and the healthcheck
  loop went through `JailExec::execInJail` → `jail_attach(2)` with a
  `jexec(8)` fallback, both root-only. When the caller is not root and
  a privops socket is present, `JailExec` now sends the request to
  `crated`: argv (`argc` + `argv0..N`), the jail-side `user`, `TERM`,
  and the caller's **stdin/stdout/stderr as nvlist descriptors**. The
  daemon `pdfork(PD_CLOEXEC)`s a child that `dup2`s them onto 0/1/2,
  `closefrom(3)`, `jail_attach`es, resolves `user` against the jail's
  passwd, `initgroups/setgid/setuid`, builds a minimal environment
  (`PATH HOME USER LOGNAME SHELL [TERM]`) and `execve`s `argv[0]`
  (absolute path, no shell, no PATH search). The reply carries the
  **process descriptor**; the client waits on it with
  `kqueue(EVFILT_PROCDESC, NOTE_EXIT)` and gets a wait(2)-style status,
  so callers see no difference between the two paths. No daemon
  thread is pinned for the command's lifetime, and closing the last pd
  reference (crate run exiting) kills it — the "container dies with
  its supervisor" semantics are preserved. `execInJailGetOutput` passes
  a pipe as stdout.
- **Strict authorisation.** `exec_in_jail` is jid-scoped like
  `signal_jail`, but the bootstrap concession (unknown jid → allow)
  does **not** apply: an unregistered jid, a foreign jid, or a missing
  registry all answer `403` (`DenyUnownedJid` / `DenyForeignJid`).
  Executing as root inside someone else's jail is what the registry
  exists to prevent. The HTTP transport refuses the verb (`400`, no
  descriptor passing).
- **Validation.** jid 1..65535; `user` pw(8) charset ≤32; `TERM`
  alnum/`._+-` ≤64; argv 1..256 arguments, ≤64 KiB total, `argv[0]`
  absolute, no embedded NUL; `argc` bounded before any loop.
- **`crate console`** under rootless goes through the verb with the
  operator's terminal; root keeps `jexec -l -U`.
- A clear error when neither root nor a privops socket is available
  ("executing inside a jail needs root or the crated privops socket")
  instead of the old exit-126 → jexec → EPERM chain.
- Listener: received descriptors are marked `FD_CLOEXEC` immediately
  and closed after dispatch; the pd is moved into the reply nvlist and
  released by `nvlist_destroy` once sent.

Still open after this release (TODO §1): no on-hardware run of the
rootless path yet; `crate run` cannot `pdkill` the command on
Ctrl-C (rc.shutdown + destroy_jail still do the job); GUI compositor
helpers in `run_gui.cpp` exec `jexec` directly and stay root-only.

Tests: `privops_pure_test` (validator + user/TERM charsets),
`privops_nv_pure_test` / `privops_wire_pure_test` (argc/argvN parsing,
bounds, 501 table), `privops_client_pure_test` (builder round-trip),
`privops_authz_pure_test` (strict jid gate incl. no-registry and
jid 0). 1464/1464 unit cases. Docs: trust-model EN/UK,
rootless-migration, on-hardware runbook §4.1.

## [1.1.39] — 2026-10-18

**Rootless plumbing (`TODO` §1) and the per-user pool split (§3 H2),
plus the `crate console` argv bug.** ⚠️ New privops verb
`ensure_user_root`; rootless jail directories move to
`/var/run/crate/<uid>/`; `crate console` works again.

What this release does **not** do — and now says so: an unprivileged
`crate run` still cannot execute the container's command.
`JailExec::execInJail` uses `jail_attach(2)` with a `jexec(8)` fallback,
both root-only, and the privops verb set has no exec. The rootless run
therefore sets the jail up and fails at the first in-jail command. The
two ways to close that (an `exec_in_jail` verb passing the client's
stdio over the libnv socket, or a daemon-run model where `crate run -f`
registers the spec and asks `crated` to run it) are laid out in
`TODO` §1 for a decision; everything below is groundwork either way.

- **Per-user runtime root is created *for the operator*.**
  `/var/run/crate/<uid>` was created by the audit writer as
  `root:wheel 0700`, so the lease file, spec registry and (now) jail
  directories the rootless paths put there were never writable by the
  uid they belong to. `crated` now creates **and chowns** it on every
  privops connection, and the new `ensure_user_root` verb (no fields;
  uid from `getpeereid`) lets `crate run` ask for it before its first
  mkdir and learn the path. `path_master_prefix: /var/run/crate` makes
  the 1.1.15 `create_jail` gate line up with this layout.
- **Rootless jail directories live under `/var/run/crate/<uid>/`.**
  `crate run` used the root-owned `/var/run/crate/jail-*` and died at
  `mkdir`. `RuntimePathsPure::isCrateJailPath` / `crateJailDirName`
  recognise both layouts; `jail_query` (crateOnly), `crate console`,
  `crate info` and the `crate clean` directory sweep use them, so
  per-user jails are no longer filtered out as foreign.
- **Per-user `network_pool` split.** Lease files are per user, so two
  operators drawing from one pool both got `base+2`. Under rootless each
  uid now allocates from a sub-block `network_pool_user_bits` (default
  8) below the pool prefix (`PerUserNetPure::composeIpv4`; `/16` → a
  `/24` per uid; must stay at `/28` or wider, else a warning and a
  shared pool); same for `network_pool6` (`network_pool6_user_bits`,
  default 16). Addresses keep the pool's prefix length and gateway.
- **Network teardown through privops.** `teardown_iface` had a client
  builder but no caller: every epair destroy and the auto-created
  bridge destroy shelled out to `ifconfig` and EACCES'd under rootless,
  leaking an epair pair per run. New `RunNet::teardownIface` (warn-only
  on teardown) and `RunNet::ipfwExec` (nat config / add / delete via
  `configure_ipfw_nat`, `add_ipfw_rule`, `remove_ipfw_rule`) replace the
  direct calls in the bridge/auto path. Host-side `static-mac` has no
  verb and is skipped with a warning under rootless; NAT instance
  deletion has none either and is reported (TODO: `delete_ipfw_nat`).
- **Clear refusals instead of EPERM deep inside:** NAT mode
  (`net: outbound/inbound`) under rootless — host-wide firewall slots
  and sysctls are not reachable through privops; `auto_create_bridge`
  under rootless — no `create_bridge` verb yet.
- **`crate console` fixed.** `jexec(8)` `execvp()`s `argv[0]` literally,
  and the code passed `"login -f <user>"` as ONE argv element (plus
  shell-quoted extra args glued on), so every interactive console
  failed with "No such file or directory". Each word is its own
  argument now; `-- args` are appended verbatim.
- `crate top` queries RCTL through privops like `crate inspect` does
  (unprivileged `rctl -u` fails and every column showed 0).
- Healthchecks run through `JailExec::execInJail` like every other
  in-jail command (the shell line was one argv token to a raw `jexec`);
  the deadline is enforced by `timeout(1)` inside the jail.

Docs: `crate.5` gains `network_pool`, `network_pool6`,
`network_pool_user_bits`, `network_pool6_user_bits`, `firewall_backend`
(none were documented); `docs/rootless-migration.md` layout + the exec
caveat; `docs/on-hardware-validation.md` switched to
`path_master_prefix: /var/run/crate` and lost a reference to a
`--override-jail-path` flag that never existed. Tests:
`runtime_paths_pure_test` (both layouts, rejects), verb round-trip
lists. 1458/1458 unit cases.

## [1.1.38] — 2026-10-18

**Networking runtime — the `TODO` §3 items that need no architecture
change.** ⚠️ `static-mac` addresses change once (they are now actually
stable); ipfw auto-fw rule numbers move to an interleaved layout.

- **Bridge/`network: auto` pf anchors are flushed at teardown.** The
  SNAT + rdr rules went into `crate/<name>_pid<pid>` with a comment
  claiming `destroyPfAnchor` would flush them — but that handler was
  only ever armed in the NAT branch, so every bridge/auto run left its
  anchor behind for good. Anchor names are per-pid, so they
  accumulated; worse, `inbound-tcp: 80:80` kept `rdr … -> 10.66.0.5`
  live after the jail died, and once the lease file handed 10.66.0.5 to
  the next jail, host port 80 was forwarded into a different container.
  The handler is now armed right after the rules load.
- **`crate clean` sweeps stale `crate/*` anchors and orphaned pool
  leases.** Anchors whose jail is not running are flushed (`pfctl -a
  crate -s Anchors`, needs root — skipped with a note otherwise). IPv4
  and IPv6 `network_pool` leases whose `jail-<name>-<hex>` key matches
  no running jail path are released: release was a `RunAtEnd`, so a
  SIGKILLed run kept its address out of the pool forever.
- **rdr host-port collision warning.** Before loading its rdr rules a
  bridge/auto jail lists the other crate anchors (`pfctl -a 'crate/*'
  -sn`) and warns when one of its host ports is already forwarded — pf
  takes the first match, so the new rule would silently never fire.
  Best-effort (needs `/dev/pf`); points at `crate clean`.
- **`firewall:` policy applies in bridge mode.** It was composed only
  in the NAT branch, so a bridge jail with `firewall: {default: block}`
  ran wide open while `crate.5` promised the policy for every mode. With
  a static IP or a `network_pool` address the policy now loads into the
  same per-jail anchor; with DHCP there is no address to anchor on and
  a warning says so.
- **`static-mac` is deterministic.** The MAC was hashed from
  `<name>_pid<pid>` — a new MAC on every run, so DHCP reservations never
  matched. It is now hashed from the jail name (`crate.5` said so all
  along). Existing reservations keyed on the old MACs need one update.
- **ipfw auto-fw ids no longer collide after ~1000 jails.** The 0.8.39
  layout (main 40000+jid, hairpin 41000+jid) made
  `ruleIdForJail(1000) == loopbackRuleIdForJail(0)`; jids are monotonic
  per host, so a new jail's main rule landed on an old jail's hairpin
  and teardown deleted both. New layout: main 40000+2·jid, hairpin
  40001+2·jid, unique up to jid 9999 (`validateIpfwIdsForJid`; beyond
  that the ipfw path is skipped with a warning). `crate throttle`
  likewise refuses jid > 4999 instead of writing rules into the NAT
  range. The orphan scan in `crate clean` follows the new layout —
  rules left by a pre-1.1.38 run are not recognised as crate's.
- `net.inet6.ip6.forwarding` is restored at teardown when NAT-mode IPv6
  enabled it (the v4 sysctl already was).

Tests: `auto_fw_pure_test` — id uniqueness over 1..9999, the motivating
collision, `validateIpfwIdsForJid`, `parseCrateAnchorJailNames`,
`parseRdrHostPorts`/`rdrHostPortTaken`; orphan-scan cases renumbered.
1456/1456 unit cases. `crate.5`: firewall-policy scope, `static-mac`.

## [1.1.37] — 2026-10-17

**Daemon robustness — the remaining `TODO` §2 items that are not
authorization gates.** ⚠️ Control-socket `POST restart` now returns
`202 restarting` instead of `200 restarted`; HTTP request bodies are
capped (default 1 GiB, `listen.max_body_mb`).

- **pf rules go to `pfctl -f -` over a pipe.** `lib/pfctl_ops.cpp`
  wrote them to `/tmp/crate-pf-<pid>.rules` — a predictable path in a
  world-writable directory, written as root inside `crated` (pid
  public). A local user who pre-created a regular file there could
  rewrite it between our write and pfctl's read and have their own
  rules loaded as root. New `Util::execCommandWithInput` feeds stdin
  through a `pipe2(O_CLOEXEC)`; SIGPIPE is blocked around the write so
  the CLI (which, unlike the daemon, does not ignore SIGPIPE) sees a
  normal exit-status error if pfctl dies early.
- **Connection timeouts and caps on the hand-rolled listeners.**
  `privops_listener.cpp` and `control_socket.cpp` set `SO_RCVTIMEO` /
  `SO_SNDTIMEO` (30 s) on every accepted connection — `nvlist_recv` /
  `read()` used to block forever on an idle client — and refuse with
  `503` beyond 64 in-flight connections per listener (one detached
  thread each, previously unbounded). `ws_console.cpp` gives the
  pre-auth handshake a 15 s read timeout (lifted once the session
  starts) and caps concurrent sessions at 64.
- **WebSocket frames capped at 1 MiB** (`WsPure::kMaxFramePayload`). A
  client announcing a 63-bit length made the console buffer until that
  much arrived; now it is a protocol error (close 1002).
- **HTTP body cap and worker pool.** cpp-httplib reads the whole body
  before routing (and before our auth gate), unbounded by default;
  `listen.max_body_mb` (default 1024) sets `set_payload_max_length`.
  `listen.http_workers` (default 32) sizes the thread pool — stop /
  restart / export run synchronously for seconds to minutes each, and
  a handful of concurrent calls starved `/healthz` on the small default
  pool. The listening sockets also get `FD_CLOEXEC`.
- **`accept4(SOCK_CLOEXEC)`** on the privops, control-socket and
  ws-console listeners: accepted connection fds no longer leak into
  the `crate run` children and jexec'ed shells crated forks (fd
  hygiene part 2, carried in `TODO` since 1.1.26).
- **Control-socket `POST …/restart` no longer runs the jail in-process.**
  It called `restartCrate()` → `runCrate()` on the connection thread —
  the defect 1.1.26 fixed for the HTTP plane: a service-only container
  never returned, pinning the thread and fd for the jail's lifetime,
  with runCrate's signal handlers and `getpid()`-keyed firewall slots
  applied to `crated`. Now: resolve the spec path first (404/410 if
  missing, container left running), bounded `stopCrate`, then the same
  detached `spawnCrateRun` as `start`; replies `202 restarting`.
- `configure_iface` validates the bridge/epair combination **before**
  `moveToVnet`; a request destined for `400 non_epair_with_bridge` had
  already moved the interface.

Tests: `ws_pure_test` frame-cap cases. 1452/1452 unit cases.
Docs: `crated.8` CONFIGURATION gains `listen.max_body_mb` /
`listen.http_workers`.

## [1.1.36] — 2026-10-17

**privops / HTTP authorization — the MED findings from `TODO` §2.**
⚠️ `GET /api/v1/containers`, `/api/v1/containers/:name/gui` and
`/api/v1/host` now require a token on the TCP listener.

- **Read routes require a viewer token.** The three routes above had no
  `isAuthorized()` call at all, so anyone who could reach the TCP
  listener could list every tenant's jails (names, paths, IPs), read a
  container's VNC/WS ports and read host facts. `crated.8`
  AUTHENTICATION has always said read endpoints need a viewer or admin
  token; now they do. Unix-socket peers stay open as everywhere else;
  `/healthz` and `/metrics` are unchanged (documented no-auth).
- **`GET /api/v1/exports/:filename` is pool-gated.** The artifact is
  `<container>-<unixtime>.crate` (what `POST …/export` produces); the
  container name is recovered (`TransferPure::artifactContainerName`)
  and run through the same per-container pool ACL as every other
  `:name` route. A pool-scoped admin token could previously download
  any tenant's export. A filename not of that shape is refused (400).
- **pf anchor verbs are name-scoped.** `add_pf_rule` / `remove_pf_rule`
  / `flush_pf_anchor` sat in the host-global Allow arm, but their
  `anchor` is crate's per-jail `crate/<kernel jail name>` — a tenant
  could flush or inject into another tenant's anchor. The jail name
  after the slash is now gated like `destroy_jail`'s name
  (`DenyForeignAnchor`); the root `crate` anchor, nested anchors and any
  non-crate anchor are refused for per-user callers.
- **`attach_zfs` / `detach_zfs` gate the jid too.** A caller could
  attach its own dataset to, or detach one from, another tenant's jail;
  the dataset check now runs first, then `checkOwnedJid`.
- **jid→owner registry reconciled against the kernel.** The registry is
  persisted across restarts, but jids restart at 1 after a reboot and
  jails die outside `destroy_jail` (crash, `jail -r`, HTTP `DELETE`), so
  a loaded row could name a jid now owned by a different jail — and its
  recorded tenant would pass the jid gate for `set_rctl` /
  `signal_jail` / cpuset / `configure_iface` against it. `crated` now
  installs a live probe ("jail with that jid exists and has that name"),
  drops stale rows at startup (`JidOwnerRegistryPure::reconcile`) and on
  every `byJid` / `byName` hit. `destroy_jail` forgets by the jid
  resolved **before** the jail is removed (name fallback only when the
  pre-dispatch lookup found nothing) — closing the forget-by-name item
  carried in `TODO` since 1.1.17.

Not changed, by design: an `admin` bearer token remains host-wide
(trust-model §2b caveat), so a pool-scoped admin can still import a
`.crate` for a name in its pool and have `crated` run it as root. The
interface-named verbs (`configure_iface` `ifname`, `teardown_iface`,
`bridge_*_member`) need an iface→owner registry fed by `create_epair`
before they can be gated — next item in `TODO` §2.

Docs: `docs/trust-model.md` / `.uk.md` (verb lists, 1.1.36 note),
`crated.8` (viewer token on the read routes, exports pool check).
Tests: `privops_authz_pure_test` (anchor parsing, anchor verbs,
attach_zfs jid), `jid_owner_registry_pure_test` (reconcile),
`transfer_pure_test` (artifactContainerName). 1451/1451 unit cases.

## [1.1.35] — 2026-10-17

**privops hardening — the four HIGH findings from the 2026-10 audit
(`TODO` §2).** ⚠️ `create_jail` now rejects jail parameters outside a
whitelist; path arguments must be canonical.

- **`create_jail` `parameters` whitelist.** The field was checked only
  for newlines and shell metacharacters and then split straight into
  `jail -c` argv, so any privops-group member could pass
  `exec.prestart=/tmp/x` (runs **on the host as root**), `mount.fstab=`,
  `allow.mount.*`, `devfs_ruleset=`, `ip4.addr=`, or a second `name=` /
  `path=` overriding the gated ones. New
  `PrivOpsPure::validateJailParameters` accepts exactly what
  `lib/run_jail.cpp` sends: `allow.raw_sockets allow.socket_af
  allow.sysvipc allow.mount allow.mount.zfs allow.quotas
  allow.set_hostname allow.chflags allow.mlock` (`0/1/true/false`),
  `enforce_statfs` (0–2), `securelevel` (−1–3), `children.max`
  (unsigned). Anything else is `400`. Operators who scripted raw
  `create_jail` requests with other parameters must move them to a
  jail.conf.
- **Path-scoped verbs confined to the caller's prefix.** With
  `path_master_prefix` configured, `mount_nullfs` / `unmount_nullfs`
  (`target`) and `apply_devfs_ruleset` / `add_devfs_unhide_rule`
  (`mount_path`) aimed at a path **no registered jail owns** were
  allowed by the bootstrap concession — i.e. at `/etc`, at
  `/var/db/crate` (the registry itself), at the host `/dev`, or at
  another tenant's *stopped* rootfs (forgotten by `destroy_jail`), with
  `read_only` client-settable and `MNT_FORCE` reachable. Such a path
  must now lie inside the caller's own `<master>/<uid>` slice
  (`DenyUnownedPath`, `403`). A registry hit still decides as before,
  and without `path_master_prefix` nothing changes.
- **Path canonicalisation in `crated`.** Every path argument (`target`,
  `source`, `mount_path`, `create_jail` `path`) is `realpath()`ed before
  the handler acts and refused with `400 path_not_canonical` if it does
  not resolve to itself. A tenant controls its own jail root, so a
  symlink planted there previously made a string that passed the
  registry/prefix checks while the kernel mounted or created elsewhere.
  Client side, `lib/run_gui.cpp` now `lstat()`s each nullfs mount target
  inside the jail (Wayland / PipeWire / PulseAudio / seatd sockets) and
  accepts only an empty regular file it created `O_EXCL` itself — the
  old `fileExists() ? skip : touch` skipped the touch for a planted
  symlink and let root mount a host socket over its target. Residual
  (tracked): a symlink swapped in between check and syscall needs
  fd-based mounts (`O_RESOLVE_BENEATH`).
- **ws-console honours token TTL and scope.** `daemon/ws_console.cpp`
  used the role-only `checkBearerAuth`; an `expires_at`-expired or
  scope-restricted admin token still opened a root `jexec /bin/sh`. It
  now uses `checkBearerAuthFull` against the request path, the same gate
  every HTTP route goes through.
- `daemon/routes.cpp` `jsonError()` escapes the message through
  `JsonPure::quote` (tool stderr with quotes/newlines produced invalid
  JSON bodies).

Docs: `docs/trust-model.md` / `.uk.md` items 1–2 and the "what remains
host-wide" paragraph updated. Tests: `privops_pure_test` gains the
whitelist cases (client string accepted; `exec.*`, `mount.fstab`,
`name=`, `path=`, `vnet`, bad values rejected);
`privops_authz_pure_test` gains `DenyUnownedPath` coverage and the two
bootstrap tests are split into "split off → Allow" / "split on →
confined". 1444/1444 unit cases.

## [1.1.34] — 2026-10-17

**The installed `crate(1)` binary runs again — the setuid-era uid gate is
gone.** ⚠️ Fixes every invocation of the 0755 binary, root or not.

Up to 0.9.x `crate(1)` was setuid root and `cli/main.cpp` refused to run
unless `euid == 0 && uid != 0`. The 1.0.0 setuid removal switched
`make install` to `-m 0755` but left that gate in place, so the
installed binary exited with

```
crate has to run as a regular user setuid to root (you ran it just as root, this isn't yet supported)
```

(or the `UID=…` variant) for **every** command — `--version` and
`--help` included — whether run by the operator, by root / under
`sudo`, or by `crated(8)` exec'ing `crate run` for a control-socket or
HTTP `start`. Only the legacy setuid `crate.x` (`make install-local`)
passed the check, and nothing in CI ever executed the built binary, so
the regression shipped in 17 releases and surfaced as the four
`tests/functional/crate_info_test` failures on a real host.

Fixed:

- `cli/main.cpp`: both uid checks and the `setuid(geteuid())` call are
  removed. The `security.jail.jailed` check and the environment
  sanitising stay; `HOME` is now the invoking user's home from the
  password database instead of a hard-coded `/root`, so
  `~/.config/crate/crate.yml` and `~/.config/crate/templates/` resolve
  for the operator.
- The runtime-directory check moved after argument parsing, so
  `--help`/`--version` have no filesystem side effects, and
  `lib/misc.cpp createDirectoryIfNeeded` no longer tries to create or
  `chmod 0700` `/var/run/crate` when crate runs unprivileged — that
  directory belongs to `crated(8)`; a non-root caller only refuses a
  symlink there.
- `freebsd-build-lite.yml` gains a smoke step that runs `crate
  --version`, `--help` and a failing `validate` as the runner user and
  under `sudo`, so a broken entry point fails the PR instead of the
  functional suite.

What this does **not** do: the remaining rootless gaps found in the
2026-10 audit (commands that still exec `ifconfig`/`jexec`/`rctl`
directly, root-owned `/var/run/crate/jail-*` paths, audit log location)
are tracked in `TODO` §1 and are the next work item.

## [1.1.33] — 2026-10-03

**`crate run -f` refuses a `.crate` file whose name is not a valid jail
name.** ⚠️ Behaviour change for oddly-named files.

`crate run -f <file>.crate` names the jail after the file name up to its
first `.`. That name becomes the jail directory (`jail-<name>-<hex>`),
the network-lease key and the kernel jail name — yet, unlike `--name`,
it was never checked. A name longer than 128 characters, or containing a
space, `+`, `@`, a UTF-8 byte or any other character outside
`[A-Za-z0-9._-]`, produced a lease line the lease parser later refused,
breaking **every** subsequent `crate run` that read the lease file.

The file name now has to obey the same rule as `--name`
(`WarmPure::validateJailName`: 1–128 chars from `[A-Za-z0-9._-]`, not
`.`/`..`). The check runs **before** anything is created — no jail
directory, no ZFS clone — and the error names the derived jail name and
says how to fix it:

```
the jail is named after the .crate file name 'my app': invalid character ' '
in jail name — rename the file to use only [A-Za-z0-9._-] (max 128 chars)
before the first '.', or run it with --warm-base/--name
```

**If you are upgrading:** rename any `.crate` files whose names fall
outside that rule (e.g. `my app.crate` → `my-app.crate`). The `--name`
check for `--warm-base` moved to the same early point; its rule and
message are unchanged. New `RunPure::validateCrateFileJailName` with
`run_pure_test` cases; documented in `crate.5` under `run`.

Verified locally: 1440/1440 unit cases under `-Wall -Wextra -Werror`
and under ASan + UBSan.

## [1.1.32] — 2026-10-03

**One jail-name length limit (128), and the limits derived from it now
actually fit — fixing a lease-file breakage for long names.**

A "jail name" meant 64 characters in `crate warm`, `crate backup` and
`crate migrate`, 63 in `crate vm-wrap --jail`, and 200 in the privops
plane — so a jail `crate run` created could then be refused by backup,
warm or migrate. The derived limits had never been checked against each
other either.

New `lib/name_limits.h` holds them in one place, with `static_assert`s
so they cannot drift apart again:

| Limit | Before | After |
|---|---|---|
| Jail / container name — warm, backup, migrate, vm-wrap `--jail` (`kJailName`) | 64 / 63 | **128** |
| Network-lease key `jail-<name>-<8 hex>` — IPv4 and IPv6 lease parsers (`kLeaseName`) | 64 | **142** |
| Export artifact `<kernel name>-<time>.crate` — daemon `validateArtifactName` (`kArtifactFile`) | 128 | **255** (`NAME_MAX`) |
| Kernel jail name `<name>_pid<pid>` — privops (`kKernelJailName`) | 200 | 200 |
| VM name in vm-wrap (names `/dev/vmm/<n>`) | 63 | 63 |

- **Bug fixed by the lease-key limit.** `crate run` writes the network
  lease under `jail-<name>-<randomHex(4)>`, but the IPv4/IPv6 lease
  parsers capped names at 64 — so any jail name longer than ~50
  characters produced a lease line the parser later refused, and every
  subsequent `crate run` that read the lease file failed. The key for a
  max-length name now round-trips (new `ip_alloc_pure_test` /
  `ip6_alloc_pure_test` cases).
- **Export artifacts.** With 128-character jail names the artifact name
  `<name>_pid<pid>-<time>.crate` reaches ~155 characters, past the old
  128 cap; it is now `NAME_MAX` (255), matching what `crate migrate`
  already accepted on the client side.
- The privops limit is unchanged on purpose: it validates the kernel name
  *with* its `_pid<pid>` suffix, which a 128-character name still fits.
- Every change except the first row only relaxes a check, so nothing
  that worked before is now rejected.

Left as recorded follow-ups in `TODO`: the cold path (`crate run -f
x.crate`) still takes the name from the `.crate` file stem without
validating it, and the not-yet-built hub keeps a 64 cap.

Verified locally: 1438/1438 unit cases pass under `-Wall -Wextra
-Werror`, and 1438/1438 under ASan + UBSan.

## [1.1.31] — 2026-09-23

**Docs: bring the security model, man pages and code comments in line
with what the code does today.** No behaviour change (one `crate
doctor` message is reworded).

- **`docs/trust-model.md` (+ `.uk.md`) described the pre-1.1.23 locality
  model.** §2d said Unix-socket peers are recognised from an empty
  `REMOTE_ADDR` and never mentioned the per-listener
  `X-Crated-Listener` marker that replaced it. It now explains the
  mechanism (two `httplib::Server` instances, a pre-routing handler that
  erases any client-supplied marker and stamps the authoritative one,
  fail-closed when absent) and why the old heuristic was a token bypass.

- **All 22 line-number references in the trust model were stale** —
  e.g. `privops_listener.cpp:90` now pointed at `uid_t uid = …` rather
  than the `getpeereid` call, `ws_console.cpp:231` at a bare `}`. They
  are replaced by symbol references (`handlePrivOp()`,
  `daemon/routes.cpp`), which do not rot on every edit. Every cited
  symbol was checked to exist in the named file.

- **The trust model's closing paragraph contradicted itself, differently
  in each language.** EN said "the path-scoped verbs remain host-wide"
  (gated since 1.1.14); UK said "until the jid-scoped verbs are gated"
  (gated since 1.1.13). Both now state what actually remains host-wide
  *by design*: the host-global verbs, the `admin`-only HTTP transport,
  and the registry's bootstrap concession. EN/UK code-token content is
  now identical (two unformatted `403`s in EN also fixed).

- **`crated.8`.** `.Xr crate 8` (no such page) → `crate 5`; the NAME
  line no longer says `crate(8)`; "three independent endpoints" → up to
  five, adding the control sockets and the privops socket (which
  crate(1) has used for all privileged work since 1.0.0); CAVEATS notes
  that a TCP client cannot reach the Unix listener's trust level (1.1.23)
  and names the `listen.unix_*` settings. `mandoc -Tlint`: 17 → 15
  messages, no new warnings.

- **`crate.5`: `cron` was accepted by the parser but not documented at
  all.** New "Scheduled jobs" section: `schedule`, `command`, `user`,
  including the `cron/user` character rule enforced since 1.1.22/1.1.27
  — and an honest note that all entries go into a **single** crontab
  owned by the *first* entry's user, so a different `user` on a later
  entry is currently ignored (recorded in `TODO` as a bug to fix).
  `socket_proxy/share` and `/proxy` now state the jail-side confinement
  enforced since 1.1.25.

- **"crate is a setuid binary" (present tense) in code comments and the
  README** — false since 1.0.0 (crate(1) is 0755 and delegates to
  crated). Reworded in `lib/run.cpp`, `lib/pathnames.h`,
  `lib/doctor.cpp`, `lib/gui.cpp`, `lib/audit_pure.h`,
  `daemon/control_socket.cpp` and `README.md`, keeping the rationale
  (absolute paths, `getpwuid`, euid auditing still matter: crated runs as
  root and the legacy `crate.x` build is setuid). Comments that already
  said "legacy setuid mode" were left alone. The `crate doctor`
  libseat message no longer says "matters once rootless containers ship".

- **`docs/container-interactions.md`** claimed "Host → VM ✅ Implemented
  (bhyve/libvirt API)". In fact `crate vm-wrap` only renders a jail
  enclosure for an operator-run bhyve, and the libvirt lifecycle code
  (`lib/vm_*`, `WITH_LIBVIRT`) has no caller. Now "⚠️ partial" with that
  explanation.

## [1.1.30] — 2026-09-23

**Refactor: shared IP/hostname predicates — and an IPv6 validation bug
that all five former copies shared.**

- **New `lib/netaddr_pure.{h,cpp}` (`NetAddrPure`).** `isV4Octet`,
  `isV4`, `isV6`, `looksLikeV4Shape` and `isHostname` had private copies
  in `wireguard_pure`, `ipsec_pure`, `migrate_pure`, `replicate_pure` and
  `throttle_pure` (ipsec_pure even said so: "we duplicate the small ones
  here for clarity"). Before consolidating, the copies were fingerprinted
  and checked **semantically identical** (wireguard's `n >= 0 &&` in
  `isV4Octet` is a no-op; migrate's `isV4` inlined the same octet check).
  Each module now pulls the predicates in with `using` declarations
  inside its anonymous namespace — zero call-site change, and every
  validator keeps its own error messages. Net −263 lines across the five
  modules. The header is dependency-free, which meets ipsec_pure's old
  reason for copying. New `netaddr_pure_test`.

- **Bug: `isV6` accepted digit runs with no `:` separator (LOW).** Found
  by the new direct tests. The parser stopped a group after four hex
  digits and silently began a *new* group on the next digit, so
  `12345::1` parsed as groups `1234`,`5`,`1` — and 32 bare hex digits
  passed as a complete IPv6 address. The same loop also accepted a
  trailing single colon (`1:2:3:4:5:6:7:8:`) and a single colon directly
  after `::` (`1:::2`). All three are invalid per RFC 4291 and are now
  rejected; every well-formed spelling still passes. Not an injection
  risk (the charset stays hex + `:`), but malformed endpoints/hosts no
  longer reach generated wg-quick / ipsec.conf / migrate configs. The
  wireguard, ipsec, migrate, replicate and throttle suites all still
  pass — none depended on the lax acceptance.

Verified locally: 1436/1436 unit cases pass under `-Wall -Wextra -Werror`.

## [1.1.29] — 2026-09-23

**Refactor: one JSON escaper, and a test-build dependency cliff removed
(plus a latent stale-object bug in the production build).**

- **One JSON string escaper — new `lib/json_pure.{h,cpp}`.** Ten
  hand-written copies lived in `doctor_pure`, `list_pure`, `inspect_pure`,
  `gui`, `audit_pure`, `audit_per_user_pure`, `control_socket_pure`,
  `routes_pure`, `hub/ha_pure` and `hub/scheduling_pure` — each comment
  saying "same shape as audit_pure", and two of them had already drifted
  into emitting invalid JSON (fixed in 1.1.27). Every one now delegates to
  `JsonPure::escape` / `JsonPure::quote`; each keeps its name and
  signature, so no caller or public API changes (`InspectPure::
  escapeJsonString`, `DoctorPure::jsonEscape` stay). Net −182 lines.
  Output is byte-identical for five of them; `gui`, `routes_pure` and
  `hub/scheduling_pure` now use the `\b`/`\f`/`\n`/`\r`/`\t` short forms
  where they emitted `\u00XX` (both valid JSON); `audit_per_user_pure`
  now escapes every control byte instead of passing all but `\n\r\t`
  through raw (latent invalid JSON). The module is dependency-free, so
  pure modules don't pull in `util.h`'s fan-in. New `json_pure_test`.
  Deliberately **not** converted: `privops_wire_pure`'s escaper — it is
  half of the crate↔crated wire protocol whose hand-rolled decoder does
  not understand `\u` escapes, so changing the encoder alone would break
  round-tripping. Recorded in `TODO`.

- **Test-build dependency cliff — `Makefile`.** The generated
  `lib/lst-all-script-sections.h` was a prerequisite of the generic
  test-object rule *and* the test link rule, and was regenerated
  unconditionally, so touching any `run*.cpp` recompiled **all 70** test
  objects and relinked **all 79** test binaries. It is now a prerequisite
  only of the one object that includes it (`spec_pure.o`), and generation
  is content-stable (`.tmp` + `cmp`): an edit that doesn't add or remove
  a `runScript()` section causes **zero** rebuilds (measured); adding one
  recompiles exactly `spec_pure.o`.

- **Latent stale-object bug in the production build — `Makefile`.** The
  generator also ran `touch lib/spec.cpp` (mutating a tracked source's
  mtime) plus a `lib/spec.cpp: <header>` edge, which forced only `spec.o`
  to rebuild. But `lib/spec_pure.cpp` includes the header too, and the
  main build has no `.d` tracking — so after adding a new `runScript()`
  section the production `spec_pure.o` kept a **stale**
  `allScriptSections` set. Both `lib/spec.o` and `lib/spec_pure.o` now
  depend on the header directly; the source-touching hack is gone.

Verified locally with the real toolchain: 1430/1430 unit cases pass
under `-Wall -Wextra -Werror`, and 1430/1430 under ASan + UBSan.

## [1.1.28] — 2026-09-14

**CI & build hygiene: a dead PR trigger, functional tests that never
ran, sanitizers, warnings-as-errors, parallel kyua, and a workflow
migration.**

- **Linux unit tests never ran on pull requests — `linux-unit.yml`.**
  The trigger said `pull_request: branches: [master]` while the default
  branch is `main`, so the fastest gate in the repo ran on `push` only
  and PR checks from forks got nothing. Now `[main]`.

- **The full FreeBSD workflow silently skipped every functional test —
  `freebsd-build.yml`.** `tests/functional/crate_info_test` does
  `atf_skip "crate binary not installed"` unless `/usr/local/bin/crate`
  exists, and nothing ever installed it. `sudo gmake install` now runs
  before kyua.

- **New Linux ASan + UBSan job — `linux-unit.yml`.** The pure modules
  are platform-independent, so `-fsanitize=address,undefined` on Linux
  is cheap and catches exactly the class the 1.1.22 `ctx.cpp`
  `erase(end())` UB belonged to. Built through the Makefile's existing
  `COVERAGE_CXXFLAGS`/`COVERAGE_LDFLAGS` hooks; the 1400+ ATF cases are
  run directly (`prog -l` / `prog <case>`) because kyua scrubs the test
  environment and `ASAN_OPTIONS`/`UBSAN_OPTIONS` would never reach it.

- **Warnings on the test build, `-Werror` on Linux — `Makefile`.** The
  two test rules had no warning flags at all (the production build has
  `-Wall`). New `TEST_CXXWARN ?= -Wall -Wextra`; Linux CI passes
  `-Werror` (gcc and FreeBSD clang disagree on enough diagnostics that a
  global `-Werror` would be brittle). The four real warnings that
  surfaced are fixed: an unused lambda parameter in `util.h`
  (`ckSyscallError` default), the dead `skipWs` (`privops_wire_pure.cpp`)
  and `isZero` (`ip6_alloc_pure.cpp`) helpers, and a `//` comment ending
  in `\` in `retune_pure.h` (`-Wcomment`).

- **Parallel kyua — `Makefile`, all three workflows.** New `KYUA_FLAGS`
  variable; CI runs `kyua -v parallelism=<ncpu>` instead of the previous
  fully serial run of ~1400 cases.

- **`freebsd-build-lite.yml` migrated off the action's deprecated `run:`
  input** to the `shell: cpa.sh {0}` custom shell (upstream: "The run
  parameter is deprecated. Use the custom shell on subsequent steps").
  Each phase is now a real step with its own timing; the redundant
  "compile changed components (smoke)" step (five files `gmake crate`
  compiles anyway) is gone; the stale "~1200 compiles / +1 min per test"
  comment (fixed in the Makefile since 0.7.12) is corrected. The full
  workflow keeps `run:` until the migrated lite has proven the syntax on
  a few pushes — it is manual-only, so a breakage there would go
  unnoticed.

## [1.1.27] — 2026-09-14

**Regressions introduced by the 1.1.21–1.1.25 hardening, found by an
adversarial self-review, plus two invalid-JSON emitters, the `FwUsers`
GC gap, and a small correctness batch.**

Regressions of our own fixes:

- **`cron/user` rejected legitimate dotted usernames — `lib/run_pure.cpp`
  (MED).** 1.1.22's `validateCronUser` allowed `[A-Za-z0-9_-]` only, but
  FreeBSD `pw(8)` accepts `.` in login names — a spec with
  `user: john.doe` (common on first.last hosts) aborted `crate run`. `.`
  is now allowed (shell-inert; `/` excluded and `.`/`..` reserved, so no
  traversal). The 1.1.22 comment "empty is accepted unchanged (caller's
  default handling)" was also **false** — no such handling existed (the
  `root` default lives in the Spec struct initializer), so an explicit
  `user: ""` reached `/var/cron/tabs/` (a directory). `run.cpp` now maps
  empty → `root` before validating; the validator rejects empty.

- **`validateStackIp` never checked the CIDR suffix — `lib/stack_pure.cpp`
  (LOW-MED).** 1.1.25 validated only the address part, so `10.0.0.5/999`,
  `10.0.0.5/abc` and `10.0.0.5/` all passed (the charset admits `/` and
  hex letters). Shell-inert, but garbage for `/etc/hosts`. A `/` now
  requires a bare decimal prefix within the family's range.

- **`crate migrate` refused artifacts its own server produced —
  `lib/migrate_pure.cpp` (LOW).** 1.1.21's `validateArtifactFile` rejected
  any `..` substring, stricter than the daemon's `validateArtifactName`
  and the jail-name validators, which allow `.` freely — a container
  named `app..v2` exported fine and then failed to migrate. With `/`
  excluded a single component cannot traverse, so the check bought
  nothing; dropped (exact `.`/`..` stay reserved).

- **Trailing-slash prefix in `datasetOwned`/`pathOwned` —
  `lib/privops_authz_pure.cpp` (LOW, latent).** Same bug class fixed in
  `Util::safePath` in 1.1.25: a prefix already ending in `/` made the
  separator check look at the child's first char and reject every
  descendant. Both now share one guarded helper.

- CHANGELOG correction: the 1.1.25 entry said `validateStackName`
  enforces "no `..`" — it reserves only the exact `.`/`..`; `a..b` is a
  legal single component (and is asserted so by `stack_test`).

Other fixes:

- **Two invalid-JSON emitters.** `hub/scheduling_pure.cpp` `jsonQuote`
  wrote `"\u" << std::hex << c` with no width/fill (byte 0x01 → `\u1`,
  and the stream stayed in hex mode), and compared a signed `char` so
  every UTF-8 byte ≥ 0x80 was "escaped". `daemon/routes.cpp`'s container
  log endpoint escaped only `" \ \n \r \t`, so an ESC from a colour code
  went out raw. Both now emit `\u00XX` for all control bytes.

- **`FwUsers` had no dead-pid garbage collection — `lib/ctx.cpp`,
  `lib/clean.cpp` (MED).** `FwSlots` always GC'd; `FwUsers` did not, and
  `crate clean`'s comment claimed it did while only locking/unlocking. A
  `crate run` killed without teardown (SIGKILL/OOM/panic) left its pid
  in `ctx-fw-users`, `isEmpty()` was never true again, and the shared NAT
  rule + `net.inet.ip.forwarding` were never restored. New
  `FwUsers::garbageCollect` (mirrors `FwSlots`), called from `del()` so
  the teardown's `isEmpty()` sees only live users, and explicitly from
  `crate clean`.

- **Small correctness batch.** `Util::Fs::writeFile(data, fd)` no longer
  closes the *caller's* fd on error (callers pass their flock'd context
  fd and close it themselves → double close). `S_ISREG`/`S_ISDIR` instead
  of `st_mode & S_IF*` (S_IFDIR's bits are a subset of S_IFSOCK's, so a
  UNIX socket under the chroot matched as a directory and
  `directory_iterator` threw out of `findElfFiles`, aborting
  `crate create`). `gmtime_r` instead of `gmtime` in the snapshot route
  (static buffer shared across worker threads). `socat` proxy `fork()`
  failure now errors instead of silently not starting the proxy.

Tests updated/added in `run_pure_test`, `stack_test`, `migrate_pure_test`,
`privops_authz_pure_test`. The `ctx`/`clean`/`util`/`routes` changes are
runtime-only, compile-gated by the FreeBSD lite build.

## [1.1.26] — 2026-09-14

**Correctness: seven daemon/runtime fixes from a correctness-lens audit
(exception safety, process/fd hygiene, threading) — "the daemon works".**

- **`crated` shut down with SIGABRT on every clean stop — `daemon/server.cpp`
  (HIGH).** The Unix-socket `httplib::Server` lived only inside its
  thread's lambda, so `Server::stop()` could never stop it, `listen()`
  never returned, and `~Impl` destroyed a still-joinable `std::thread` →
  `std::terminate`. With the default `unixSocket` configured this hit
  every `service crated stop`. The UDS server is now an `Impl` member;
  `stop()` stops it and joins its thread.

- **Enabling `console.port` broke every exec in the daemon —
  `daemon/ws_console.cpp` (HIGH).** `WsConsole::start` set
  `signal(SIGCHLD, SIG_IGN)` process-wide. On FreeBSD that flags
  `PS_NOCLDWAIT`: children are auto-reaped and `waitpid()` returns
  `ECHILD` for **all** of crated's children, so every
  `Util::execCommand*`/`execPipeline*` (privops verbs, stats, export/
  import, control-socket ops) threw "waitpid failed" even on success, and
  `JailExec` decoded an uninitialized status. The SIG_IGN is gone;
  session shells are reaped explicitly (SIGTERM, ~2s grace, then SIGKILL
  + blocking wait).

- **`POST …/start` and `…/restart` ran the container in-process —
  `daemon/routes.cpp` (HIGH).** Both called `runCrate()` on the httplib
  worker thread: (a) the worker blocked for the jail's lifetime — a
  service-only container never returned, and after ~8 starts the whole
  HTTP API incl. `/healthz` stopped responding; (b) `runCrate` installed
  SIGINT/SIGTERM handlers process-wide, so `service crated stop` hung;
  (c) `jailXname`/`FwSlots`/`FwUsers` are keyed on `getpid()`, so every
  daemon-started jail shared one key — a later start overwrote the first
  jail's firewall slot and the first teardown removed the shared NAT rule
  while other jails still ran. Both routes now fork+setsid+exec
  `crate run -f <file>` as its own process (the control-socket start
  path already did this). **API note:** the response is now async —
  `{"started":true,"async":true,"pid":N,…}` is returned as soon as the
  child is spawned; poll `GET /api/v1/containers/:name` for state.

- **fds leaked into long-lived children — `lib/util.cpp`,
  `lib/jail_query.cpp`, `daemon/{control_socket,privops_listener,ws_console}.cpp`
  (HIGH).** Capture pipes were created without `O_CLOEXEC`, so a pipe's
  write end leaked into any child forked concurrently on another daemon
  thread (the control-socket `crate run` supervisor, ws-console shells —
  both long-lived), and the reading request thread waited for an EOF that
  only came when *that* child exited. Listening sockets leaked the same
  way (→ `EADDRINUSE` on `service crated restart`; a jailed shell holding
  the host daemon's listener). Pipes now use `pipe2(O_CLOEXEC)` (dup2
  clears it on the intended child's stdio) and the three hand-rolled
  listeners use `SOCK_CLOEXEC`. Not yet covered: httplib's own TCP
  listener and `accept()`ed connection fds — recorded in `TODO`.

- **NAT-mode `crate run` failed on any host with an IPv6 default route —
  `lib/run_net.cpp` (MED).** `detectGateway` ran `netstat -rn` without
  `-f inet`, so the inet6 table's `default` line doubled the token count
  and the strict `!= 4` check threw "Unable to determine host's gateway".
  Now `-f inet` and `>= 4`, mirroring the IPv6 query.

- **Stack DNS was never stopped — `lib/stack.cpp` (MED).** unbound ran
  with `do-daemonize: yes`, so the pid `startStackDns` returned was the
  short-lived launcher (its 200ms liveness check then reported "exited
  immediately" on *success*), and `stack down` passed `-1` because it is
  a different process anyway → an orphan unbound stayed bound to
  `<gateway>:53` and the next `up` failed to bind. unbound now runs in the
  foreground under `setsid`, and `stopStackDns` signals the pid from the
  per-network `unbound.pid` file.

- **`GET /api/v1/host` was a permanent 500 on 64-bit — `daemon/routes.cpp`,
  `lib/util.cpp` (MED).** `hw.physmem` is `CTLTYPE_ULONG` (8 bytes) but
  was read through the 4-byte `getSysctlInt` → `ENOMEM`. New
  `Util::getSysctlUInt64`.

All seven are runtime-only (daemon / FreeBSD runtime; no pure unit
surface) and are compile-gated by the FreeBSD lite build. Exercising
them on a live host is recommended, especially the async start/restart
semantics. The remaining correctness-audit items (fd hygiene for
httplib/accept fds, teardown-after-throw leaks in `run.cpp`, `FwUsers`
dead-pid GC, listener read timeouts, and a LOW batch) are listed in
`TODO`.

## [1.1.25] — 2026-07-11

**Security & robustness: five fixes from a third-pass audit of the
modules no earlier pass had covered (GUI/session, VM stack, lifecycle/
runtime, audit/util/parsers).**

- **Infinite loop in `getAllJails(crateOnly=true)` — `lib/jail_query.cpp`
  (HIGH, DoS).** The `lastjid` cursor advance sat *after* the crateOnly
  filter, so a non-crate jail hit `continue` without moving the cursor
  and the next `jailparam_get` returned the very same jail forever —
  100% CPU the moment any foreign jail (bastille/pot/plain `jail(8)`)
  coexisted with crate. That wedged every crateOnly caller — `crate
  top/clean/doctor/info/list/console/stack` — **and the crated
  control-socket jail listing**. No attacker input needed. The cursor
  now advances before the filter.

- **Command injection into a root `sh -c` via stack-file fields —
  `lib/stack.cpp` (HIGH).** The container name, its static IP, and a
  network's `gateway` were interpolated unescaped into `printf '…' >>
  /etc/hosts` / `printf 'nameserver …' > /etc/resolv.conf` shell
  fragments stored in `run:before-start-services` and executed by
  `/bin/sh -c` as root. A container keyed `x';touch /tmp/pwned;'` ran
  arbitrary commands as root on `crate stack up`. New
  `StackPure::validateStackName` (`[A-Za-z0-9._-]`, ≤64, no leading `-`)
  and `validateStackIp` (charset-gated `inet_pton`, CIDR tolerated) are
  applied at parse time **and** re-applied as a sink-guard right where
  each value enters the shell string.

- **Path traversal via stack network name → root write + delete —
  `lib/stack.cpp` (HIGH).** `confDir = dnsBaseDir()/dns-<network.name>`
  was `create_directories`'d, written (`unbound.conf`), passed to
  `unbound -c`, and `remove_all`'d as root with an unvalidated YAML key.
  A name of `../../../etc/cron.d` let root write a config under an
  attacker-chosen path and recursively delete an attacker-chosen tree.
  Closed by the same `validateStackName` (no `/`, no `..`).

- **Predictable `/tmp` screenshot files → symlink attack —
  `lib/gui.cpp` (HIGH when run as root).**
  `/tmp/crate-screenshot-<displayNum>.{ppm,xwd}` (displayNum guessable,
  allocation starts at 10) was opened via `fopen`/`xwd -out` with no
  `O_EXCL`/`O_NOFOLLOW` in world-writable `/tmp`; `gui screenshot` runs
  with root's EUID (the registry is root-only), so a local user could
  pre-plant a symlink and have root truncate/overwrite an arbitrary
  file (CWE-59). Scratch files now live in a private `mkdtemp(3)`
  directory (0700, random name) removed on every exit path.

- **`Util::safePath` over-rejected every path when the prefix ends in
  `/` — `lib/util_pure.cpp` (MED, correctness).** The separator check
  demanded `canonical[prefix.size()] == '/'`, but a prefix that already
  ends in `/` (the root prefix `"/"` being the degenerate case) has
  consumed that separator, so the index points at a filename char and
  the check always failed. Only the separator is now demanded when the
  prefix does not supply it. This silently made `socketProxy.share`
  abort on every real socket path.

- **`socketProxy` jail-side confinement — `lib/run_services.cpp`.** With
  `safePath` fixed, the `share` loop's `safePath(sock, "/", …)` would
  have passed everything (prefix `/` cannot confine, and its return was
  discarded while the raw `..`-bearing path still reached `J()`), and
  the `proxy` loop had no guard at all. Both now validate the
  **concatenated** jail-side path stays under `jailPath` — the same
  guard `run.cpp` applies to `dirsShare`. This closes the socket_proxy
  item deferred in 1.1.22. (`proxy.host` is the operator's host-side
  connect target and is deliberately not jail-confined.)

New `stack_test` cases (name/IP injection + traversal rejection, clean
values accepted) and `util_security_test` cases (root prefix accepts,
trailing-slash prefix still rejects siblings). The `jail_query`,
`gui`, and `run_services` changes are runtime-only, compile-gated by
the FreeBSD build.

Also noted, not changed: `lib/vm_spec.cpp` / `vm_run.cpp` / `vm_stack.cpp`
carry libvirt-XML injection and path-traversal sinks (`vmName`,
`vol.tag`, `disk`, `sharedBridge`) that would be HIGH if reachable —
but `createVm`/`parseVmOptions`/`generateDomainXml` have no callers
today. Recorded in `TODO` so they are hardened before that code is
ever wired up.

## [1.1.24] — 2026-07-07

**Robustness: two low-severity fixes from the second-pass audit that
don't need on-hardware validation (compile-gated by the FreeBSD build).**

- **Null-pointer dereference in `getIfaceIp4Addresses` (`lib/net.cpp`).**
  The IPv4 interface loop dereferenced `a->ifa_addr->sa_family` without
  a NULL check, while the IPv6 sibling (`getIfaceIp6Addresses`) already
  guards `ifa_addr == nullptr`. `getifaddrs(3)` can return entries with
  a NULL `ifa_addr` (an interface with no address — e.g. a freshly
  created epair before configuration), so the IPv4 path could crash
  (local DoS). The loop now mirrors the IPv6 one: it skips NULL
  `ifa_addr`, non-AF_INET, name mismatches, and NULL `ifa_netmask`.

- **Extra-interface bridge name not validated (`lib/run.cpp`).** The
  primary bridge path runs `optionNet->bridgeIface` through
  `BridgePure::validateBridgeName`, but the extra-interfaces loop passed
  `ex.bridgeIface` straight into `RunNet::createBridgeEpair` →
  `ifconfig <bridge> addm <member>`. A leading-`-` value is taken as an
  `ifconfig(8)` option (argument injection; no shell involved). The loop
  now validates the name the same way as the primary path.

`BridgePure::validateBridgeName` (which rejects the leading dash, shell
metacharacters, `..`, and over-length names) is already covered by
`bridge_pure_test`; the `net.cpp` change is runtime-only (no pure unit
surface).

## [1.1.23] — 2026-07-07

**Security: decide daemon auth locality from the accepting socket, not
a client-supplyable `REMOTE_ADDR` header.**

`crated` grants full trust (bypassing the bearer token AND the pool
ACL) to "Unix-socket peers", and detected them with
`req.get_header_value("REMOTE_ADDR").empty()`. cpp-httplib stores
request headers in a multimap and `get_header_value` returns the first
match, so a remote client on the TCP listener that sent its own empty
`REMOTE_ADDR:` header could shadow the server-set value and be mistaken
for a local socket peer — a potential complete bypass of the token
layer (including `POST /api/v1/privops/:verb`, uid=0) when the TCP
listener is enabled. The same header keyed the rate-limit bucket, so a
client could also rotate its own bucket key.

The daemon already runs two separate `httplib::Server` instances (TCP
and Unix socket). `registerRoutes` now takes an `isUnixListener` flag
and installs a pre-routing handler that, on every request, **erases any
client-supplied `X-Crated-Listener` header and stamps the authoritative
value** (`unix` / `tcp`) from the server instance that accepted the
connection. `isUnixSocketPeer` reads that marker instead of
`REMOTE_ADDR`; `getClientId` keys the rate limiter on the marker plus
`req.remote_addr` (the address httplib fills from the accepted socket,
not a header). A missing marker reads as untrusted TCP — fail-closed.

This is a structural change on the httplib-coupled auth path (no pure
unit surface); it is compile-gated by the FreeBSD build and warrants a
runtime check against a live TCP+UDS daemon.

## [1.1.22] — 2026-07-07

**Security & robustness: four fixes from a fresh project-wide audit.**

A second-pass audit (shell-out surfaces, the root daemon, the
allocation/registry layer, and the remaining pure modules) surfaced
four cheap, unambiguous defects, fixed here:

- **`cron/user` injection (`lib/run.cpp`).** The crontab user from a
  `.crate` spec was emitted, unvalidated, into a root-run file path
  (`/var/cron/tabs/<user>`) and a `sh -c "chmod … <user>"` string. In
  the legacy setuid build that gave an unprivileged spec author path
  traversal (`../../etc/cron.d/pwn` → host root) and shell injection.
  New `RunPure::validateCronUser` constrains it to a POSIX-ish username
  (`[A-Za-z0-9_-]`, ≤32, no leading `-`) before use.

- **Unescaped JSON in `crate list --json` (`lib/list_pure.cpp`).**
  `renderJson` interpolated `name`/`hostname`/`ip`/`path`/`ports`/
  `mounts` without escaping, while the sibling `DoctorPure::renderJson`
  routes every string through `jsonEscape`. Those fields come from the
  kernel's jail state, so a jail created by another tool with a `"` in
  its hostname produced malformed/injectable JSON. Now escaped.

- **Undefined behavior in `FwUsers::del` (`lib/ctx.cpp`).**
  `pids.erase(pids.find(pid))` is UB when the pid is absent
  (`erase(end())`) — reachable on a stale/truncated context file or a
  double teardown. Switched to `erase(key)`, a safe no-op for a missing
  key (matching `FwSlots::release`).

- **Unvalidated `jailPath` in vm-wrap (`lib/vmwrap_pure.cpp`).**
  `validateSpec` checked every field except `jailPath`, which is
  emitted verbatim into `path = "…";` in the jail.conf fragment that
  `jail -c -f` runs as root. New `validateJailPath` requires an absolute
  path and rejects a double-quote or control byte (which would close the
  value or inject a directive).

New `run_pure_test`, `list_pure_test`, and `vmwrap_pure_test` cases
cover each. Three higher-touch items from the same audit — the auth
locality signal keyed on a client-supplied `REMOTE_ADDR` header
(`daemon/auth.cpp`), the lease-file `flock`-on-renamed-inode race
(`lib/network_lease*.cpp`), and the `socket_proxy/proxy` path confinement
gap (`lib/run_services.cpp`) — are recorded for a follow-up as they touch
the auth and concurrency paths and want on-hardware validation.

## [1.1.21] — 2026-07-07

**Security: reject control-char / path-traversal injection in
config free-text fields (WireGuard, IPsec, migrate).**

The pure-module audit found three sinks where a less-trusted string was
emitted verbatim into a generated config or used as a filesystem path
without a control-character / traversal check:

- `WireguardPure::validateConfig` validated keys, CIDRs, ports and
  endpoints but never the free-text `FwMark`, `DNS`, `MTU`, and peer
  `description` fields. Each is written straight into the wg-quick
  `.conf`; an embedded newline escapes the line and injects its own
  directive — most dangerously `PostUp = <cmd>`, which wg-quick runs as
  **root**. A new `hasControlChar` helper now rejects any byte `< 0x20`
  or `== 0x7f` (incl. `\n`/`\r`) in those fields.

- `IpsecPure::validateConfig` likewise never checked `leftid`,
  `rightid`, or `description`, all emitted into `ipsec.conf`
  (`leftid=…` / `rightid=…` / `# …`). A newline injects an arbitrary
  conn option (e.g. `rightsubnet=0.0.0.0/0`, silently widening the
  tunnel policy). Control bytes in those three fields are now rejected.

- `MigratePure` gained `validateArtifactFile`: the artifact filename in
  the migrate flow comes from the **source server's** `/export` JSON
  (`extractFileField`) and is concatenated into `workDir + "/" + name`,
  then used both as a `curl -o` target and an `unlink()` target. A
  hostile or compromised source returning `"../../../etc/cron.d/pwn"`
  got arbitrary file write **and** delete on the migrating host. The
  filename is now validated as a single safe path component (no `/`, no
  `..`, no control bytes, ≤ 255 chars) in `lib/migrate.cpp` before use.

New `wireguard_pure_test`, `ipsec_pure_test`, and `migrate_pure_test`
cases cover each rejection (newline / traversal / slash / control byte)
and confirm clean values still validate.

## [1.1.20] — 2026-07-05

**Fix: IPv6 lease parser didn't validate the jail-name charset.**
`Ip6AllocPure::parseLeaseLine6` only rejected an empty name, while its
IPv4 twin (`IpAllocPure::parseLeaseLine` → `nameLooksValid`) restricts
the name to `[A-Za-z0-9._-]`, 1–64 chars. A hand-edited or corrupt
IPv6 lease line whose name held control characters, embedded
whitespace, or `..` / `/` path-traversal parsed as **valid** on the v6
path and flowed downstream — an asymmetry with the v4 path that already
rejected them.

`parseLeaseLine6` now applies the same charset check (a local
`leaseNameLooksValid` mirroring the v4 rule) and rejects trailing
whitespace in the address, closing the v4/v6 gap. Found in the
project-wide pure-module audit.

New `ip6_alloc_pure_test` case rejects traversal / slash / shell-meta /
tab / oversized names and confirms a clean name still round-trips.

## [1.1.19] — 2026-06-10

**Security: fail closed when `getpeereid` fails on the privops libnv
socket.** `daemon/privops_listener.cpp` left `peerUid = 0` on a
`getpeereid` failure and proceeded to dispatch. With
`rootless_per_user` enabled the authorize-before-dispatch gate keys on
`operatorUid > 0`, so `peerUid = 0` was treated as the admin/host-wide
path and **every** per-tenant gate was skipped — a fail-open on
identity loss (e.g. the peer exiting between `accept` and `getpeereid`).

The listener now rejects such a connection with `403` when per-user
enforcement is on, rather than running the verb unauthenticated. When
`rootless_per_user` is off there is nothing to gate (`peerUid` only fed
the audit trail), so a failure there is harmless and the connection
proceeds unchanged. A root operator whose `getpeereid` *succeeds* with
uid 0 is unaffected — that path is still the intended admin treatment;
only a genuine `getpeereid` *failure* is rejected. Closes the
"fail closed on identity loss" guardrail in `docs/trust-model.md`.

## [1.1.18] — 2026-06-10

**Fix: per-user network sub-CIDR silently aliased colliding uids.**
`PerUserNetPure::composeIpv4` / `composeIpv6` mapped a uid into its
sub-CIDR slot with `uid & (slotCount - 1)` — a modulo wrap. Two uids
that differ by a multiple of `2^slotBits` therefore received the
**same** sub-CIDR, silently defeating the per-operator network
separation the function exists to provide. With the example
`10.66.0.0/16` → `/24` config (8 slot bits) every uid ≥ 256 aliased a
lower one — e.g. uid 1000 and uid 1256 both got `10.66.232.0/24`.

Now the functions **error** when a uid exceeds the slot space
(`uid >= 2^slotBits`) instead of handing out a colliding range:
`uid <N> exceeds the <B>-bit per-user slot space … widen the master
CIDR or shrink the sub-prefix`. Per `docs/trust-model.md` the per-user
network split is honest-operator convenience, not an adversarial
boundary; this turns a silent isolation failure into a loud
configuration error.

### Operator impact

Deployments that configured `network_master_cidr_v4` / `_v6` must size
the slot space (`subPrefix − masterPrefix` bits) to their uid range. A
`/16` master with `/24` subs only holds uids 0–255; real uids (≥ 1000)
need a wider master (e.g. `/8` → `/24` = 16 slot bits, 65 536 slots) or
a larger sub-prefix. Composition is opt-in (only when a network master
CIDR is set), and the authz path doesn't compose network CIDRs, so the
1.1.12 → 1.1.17 privops gates are unaffected. An over-tight config that
previously *appeared* to work for a single operator now reports the
limit at `crate run`.

### Tests

`per_user_net_pure_test` replaces the `uid 256 wraps back to slot 0`
assertion (which encoded the bug) with overflow-error cases for both
v4 and v6 (boundary uid OK, uid+1 errors, error names the uid) and
re-bases the typical/adjacency/non-canonical cases on slot spaces that
fit their uids. `per_user_env_pure_test` widens the example v4 master
to `/8`.

## [1.1.17] — 2026-06-10

**Security: close three cross-tenant holes in the privops authz gate.**
A self-audit of the 1.1.12 → 1.1.15 per-tenant gate series found three
verbs whose ownership check was incomplete or missing. In the strict
multi-tenant (rootless + `path_master_prefix`) model these let one
operator reach another tenant's resources. (In the single-trust-domain
model — privops access = root-equivalent — these are gate-completeness
fixes, not new escalation; but they were holes in gates documented as
closed.)

### Fixed

- **`mount_nullfs` source was unchecked.** 1.1.14 gated the mount
  `target` (must be inside an owned jail) but never the `source`. An
  operator could bind-mount **another tenant's** path prefix into their
  own jail and read it. Now the source is gated cross-tenant: a source
  inside `path_master_prefix/<other-uid>` is denied `403`
  (`DenyForeignSource`). Host paths (`/etc`, …) and GUI runtime sockets
  (`/tmp/.X11-unix`, the host Wayland/PulseAudio sockets) fall outside
  every tenant prefix and stay allowed — privops is a single trust
  domain w.r.t. the host; the gate only enforces tenant-vs-tenant.
- **`configure_iface` was in the host-global Allow arm** despite
  carrying a `jid` and `jexec`-ing `ifconfig` **inside** that jail (plus
  moving a host iface into its vnet). Naming a foreign `jid` was a
  cross-tenant operation. Now gated by `jid` against the jid→owner
  registry (like `signal_jail`).
- **`reclaim_iface_from_vnet` was ungated** despite naming a jail
  (`jail_name`) and pulling an iface out of its vnet — a foreign name
  could steal/DoS another tenant's networking. Now gated by `jail_name`
  (like `destroy_jail`).

### Mechanism

- `PerUserEnvPure::Env` gains `pathMasterPrefix` (the bare tenant root,
  no uid) so the authz layer can distinguish "inside another tenant's
  space" from "a host path".
- `PrivOpsAuthzPure`: new `Decision::DenyForeignSource`,
  `Request::source`, a `sourceForeign()` helper, and the three verbs
  moved to their correct gated groups.
- Dispatcher fills `req.source` (from `source`) for `mount_nullfs` and
  `req.jailName` (from `jail_name`) for `reclaim_iface_from_vnet`.

### Safety / compatibility

The gate only **denies on a confirmed-foreign target**; own and
registry-unknown targets always Allow (the bootstrap concession), so
legitimate `crate run` flows — which operate on the operator's own
freshly-created (and registered) jail — are unaffected regardless of
operation ordering. Deployments that didn't configure
`path_master_prefix` get the unchanged opt-in behavior (source gate
off). New `privops_authz_pure_test` cases cover own/host/GUI-socket
Allow, foreign-tenant Deny, foreign-target precedence, unconfigured
opt-in, the two interface verbs' own/foreign/unknown cases, and a
host-global-verbs-still-allowed regression. `per_user_env_pure_test`
asserts `pathMasterPrefix` composition.

### Still by design

Genuinely host-global verbs (`teardown_iface`, `set_iface_up`,
`bridge_*`, `add_pf_rule`, `add_ipfw_rule`, `configure_ipfw_nat`,
`create_epair`) remain ungated — they act on shared host state with no
tenant-specific target. See `docs/trust-model.md`.

## [1.1.16] — 2026-06-10

**Hygiene release: CI, build, and process fixes after the 1.1.12 →
1.1.15 per-tenant authz series.** No new user-facing features; every
change is in the build system, CI, or developer docs.

### Build

- `lib/nv_protocol.cpp` + `lib/privops_client.cpp` +
  `daemon/privops_listener.cpp` use FreeBSD's nvpair API
  (`<sys/nv.h>`, `nvlist_*`), but the Makefile only ever set
  `-lnvpair` (Solaris-style OpenZFS nvpair, distinct lib). The
  `crate(1)` / `crated` link silently relied on a transitive symbol
  resolution that broke on FreeBSD: `undefined symbol:
  FreeBSD_nvlist_create` and 11 siblings. Latent because the
  PR-level lite workflow didn't link the binaries. Fixed by adding
  `-lnv` to the unconditional `LIBS`.

### CI

- `freebsd-build-lite.yml` now also runs `gmake crate`, so a missing
  link library can't slip past PR review again. `lib/*` doesn't
  depend on `cpp-httplib`, so the lite pkg set is sufficient.
- `freebsd-build.yml`'s `push` / `pull_request` triggers had been
  pointing at `master` while the repo's default branch is `main` —
  the full workflow had not run on a merge for months and was
  effectively dead-code. Triggers retargeted to `main`; the cron
  cadence dropped from weekly to monthly.
- After observing the full workflow on real merges, GitHub-hosted
  FreeBSD runners (QEMU via `cross-platform-actions`) turn out to
  flake the SSH/DNS handshake on ~4 of 5 boots, and even a healthy
  boot can't fit the 29-section `ci-verify.sh` jail tests in 90 min.
  The full workflow was converted to `workflow_dispatch`-only; lite
  (boot + pkg + compile + link `crate(1)` + unit suite, ~3-5 min,
  stable green) now gates every push including `main`. Header in
  `freebsd-build.yml` documents the investigation and the path back
  to automation (self-hosted FreeBSD runner, or upstream slirp fix).
- `cross-platform-actions/action` bumped `v0.32.0` → `v1.2.0` in all
  three pinned sites for the June 16 Node 24 cutover. v1.x has no
  breaking changes affecting us (`ubuntu-latest` + QEMU). The
  superstitious `memory: 6G` / `cpu_count: 3` overrides were removed
  (the comment claimed they "restrained" defaults; v1.x default
  `cpu_count` is 2, so `3` was raising it).

### Operator docs

- `scripts/on-hardware-validation.sh` + `docs/on-hardware-validation.md`
  consolidate the "on real FreeBSD hardware" unchecked checkboxes
  from PRs #210..#213 (compositor runtime, jid→owner registry
  bookkeeping, path-scoped gate against `mount(8)` canonicalisation,
  `create_jail` path-prefix gate) into one POSIX-`sh` driver
  (`PASS:`/`FAIL:`/`SKIP:` lines + final summary) plus a runbook
  for the genuinely-manual cross-tenant 403 checks.
- `docs/getpeereid-main-api-refactor.md` records the design call to
  *defer* the big getpeereid refactor (trust model intentionally
  treats the main HTTP API as a single trust domain; per-tenant
  isolation lives on control sockets) and documents three options
  if a future feature forces it.
- `TODO` audit: retired completed entries that still presented as
  open or in-progress (Rootless containers — shipped through 1.0.0;
  Hub scheduling — shipped 0.8.40 + 0.8.43; `crate update --pkg-only`
  — shipped 0.8.41), backfilled the Done list from 0.8.21/0.8.37 to
  cover the 1.1.10–1.1.15 arrivals, and split off "full base-system
  update" as its own honest open entry.

### Series complete

`docs/trust-model.{md,uk.md}` Applies-to bumped from `1.1.15` to
`1.1.16`. The 1.1.12 → 1.1.15 per-tenant gate series remains the
substantive content; this release is the cleanup tail.

## [1.1.15] — 2026-06-07

**Per-tenant authorization for `create_jail`'s `path` argument —
last narrow item from the 1.1.x trust-model open gap.**

1.1.14 closed the path-scoped runtime verbs (`mount_nullfs`,
`unmount_nullfs`, the two devfs verbs) against the `JidOwnerRegistry`.
But `create_jail` still passed the gate because its `path` is brand
new — there was nothing in the registry to compare it against. A
hostile operator could create a jail whose path lived inside another
operator's allowed territory, and from there start using the
path-scoped verbs against it (1.1.14 would now block those, but the
foothold was wrong in the first place).

### What's wired

- **`PerUserEnvPure::Config::pathMasterPrefix`** + **`Env::pathPrefix`**
  — per-user jail-path prefix, composed as `<master>/<uid>` (same
  shape as the ZFS prefix). Composition strips a trailing slash so
  operators can write `/jails` or `/jails/`.
- **`PrivOpsAuthzPure::pathOwned(path, prefix)`** — slash-anchored
  prefix match, identical body shape to `datasetOwned`.
- **`authorize(CreateJail, …)`** — runs `pathOwned(req.path,
  env.pathPrefix)`. Foreign target -> `403 DenyForeignCreatePath`.
  Empty `pathMasterPrefix` keeps the legacy shape (Allow) — existing
  deployments don't need to reconfigure on upgrade.
- **`dispatchPrivOpFromMap`** fills `req.path` from the `"path"`
  libnv field for the `CreateJail` verb (mount/devfs verbs continue
  to use `target` / `mount_path` as in 1.1.14).
- **`daemon/config.{h,cpp}`** parses `path_master_prefix:` (both top-
  level shorthand and under `rootless:`, mirroring `zfs_master_prefix`).
- **`daemon/main.cpp`** passes `pathMasterPrefix` into
  `setPerUserAuthzConfig` so `composeForUid()` sees it on every
  dispatch.

### Tests

- `per_user_env_pure_test` extended: `pathPrefix` populated in the
  full-config case, empty in the legacy case, strips trailing slash
  (`/jails/` → `/jails/<uid>`), composes distinctly per-uid.
- `privops_authz_pure_test` extended: `pathOwned` prefix/descendant/
  substring-neighbor/empty cases; `authorize(CreateJail)` inside own
  prefix, outside the prefix (`DenyForeignCreatePath`), and the
  unconfigured-split fall-through. `decisionReason` covers the new
  code.
- Standalone end-to-end harness exercises composition + the
  `CreateJail` gate (`1.1.15 CHECKS PASSED`).

### Series complete

With 1.1.12 + 1.1.13 + 1.1.14 + 1.1.15, **every** privops verb that
carries an operator-controlled ownership signal in its request is
gated. The remaining ungated verbs (interface / pf / ipfw / nat /
epair) are host-global by design — they touch shared state and can't
be pool-scoped. `docs/trust-model.{md,uk.md}` updated accordingly.

## [1.1.14] — 2026-06-07

**Per-tenant authorization for path-scoped privops verbs.** Continues
the verb-by-verb closure of the trust-model open gap started in 1.1.12
and 1.1.13.

1.1.13 wired the `JidOwnerRegistry` for jid- and name-scoped verbs.
Path-scoped verbs — `mount_nullfs`, `unmount_nullfs`, the two devfs
verbs — still passed the gate, which meant a hostile operator could
mount over another operator's jail tree, or apply a hostile devfs
ruleset to their `/dev`.

### What's wired

- **`JidOwnerRegistryPure::findOwnerByPath`** — longest-prefix,
  slash-anchored lookup. Resolves `/jails/web/dev` to the jail at
  `/jails/web`; nested jails (`/jails/outer/inner`) resolve to the
  inner one. `/jails/web2` does NOT match `/jails/web` (substring
  neighbors stay distinct).
- **`PrivOpsAuthzPure`** — new `Decision::DenyForeignPath`,
  `OwnerLookup::byPath` callback, `Request::path` field. The four
  path-scoped verbs are now gated:

  | verb | request field |
  |---|---|
  | `mount_nullfs`, `unmount_nullfs` | `target` |
  | `apply_devfs_ruleset`, `add_devfs_unhide_rule` | `mount_path` |

- **`JidOwnerRegistry::lookupByPath` + `makeLookup`** — thread-safe
  wrapper, integrated into the `OwnerLookup` the dispatcher builds.
- **`dispatchPrivOpFromMap`** fills `req.path` per verb from the right
  libnv field.

### Tests

- `jid_owner_registry_pure_test` grows by 6 cases: exact match,
  descendant match, slash-anchored neighbor rejection, longest-prefix
  selection on nested jails, unknown-path miss, empty-path defensive.
- `privops_authz_pure_test` extended: own/foreign/unknown path across
  all four verbs, substring-neighbor falls through to bootstrap-Allow
  (not DenyForeignPath), `decisionReason` covers the new code.

### Still open

The `create_jail` `path` argument. Validating it needs a per-user
path prefix on `PerUserEnvPure::Env` (configured per-uid via
`crated.conf`) — there's nothing to compare a brand-new jail path
against today. That's the final narrow item on the per-tenant gate.

## [1.1.13] — 2026-06-07

**Per-tenant authorization for jid- and name-scoped privops verbs.**
Closes the largest remaining piece of the 1.1.x trust-model open gap
(see `docs/trust-model.md`).

1.1.12 added authorize-before-dispatch for the verbs that carry a robust
ownership signal in the request itself — ZFS dataset prefix (`attach_zfs`
/ `detach_zfs`) and RCTL umbrella loginclass. Every other libnv-socket
verb still passed the gate, which meant a hostile operator in the
privops group could name another operator's `jid` to `set_rctl`,
`signal_jail`, `set_jail_cpuset`, `query_jail_rctl`, or destroy a jail
by name.

### What's wired

- **New `JidOwnerRegistry`** (`lib/jid_owner_registry.{pure,h,cpp}`)
  persisted at `/var/db/crate/jid_owners.tsv`. Atomic
  tempfile+rename writes. Loaded at daemon startup.
- **`PrivOpsAuthzPure::authorize` extended** with a `Request` bag and an
  `OwnerLookup` callback. Six verbs now gated:
  - jid-keyed: `set_rctl`, `clear_rctl`, `set_jail_cpuset`,
    `query_jail_rctl`, `signal_jail`
  - name-keyed: `destroy_jail`
- **`handleCreateJail` records** the new jail's `(jid, uid, name, path)`
  after `jail(8)` succeeds (jid resolved via `JailQuery::getJailByName`).
- **`handleDestroyJail` forgets** the entry after the kernel removes
  the jail.
- **Bootstrap concession:** jails that pre-date 1.1.13 are not in the
  registry; the gate allows the verb through (the alternative would
  lock operators out of their existing jails on upgrade). The audit
  tail still records every dispatch so unowned activity is visible.

### Backward compatibility

- The HTTP path (`uid == 0`, admin-only) skips the gate by design and
  remains host-wide.
- The legacy 4-arg `authorize(verb, dataset, loginclass, env)` form is
  kept as a thin wrapper around the new one with a no-op lookup, so
  every existing 1.1.12 unit test still passes unchanged.

### Tests

- New `jid_owner_registry_pure_test` (14 cases): serde round-trip,
  blank/comment handling, fail-closed on malformed input (wrong column
  count, empty column, out-of-range jid, duplicate jid), lookup hits
  and misses.
- Extended `privops_authz_pure_test`: own-jid Allow, foreign-jid
  `DenyForeignJid`, unknown-jid bootstrap Allow, own/foreign/unknown
  jail-name cases, null-callbacks safety, decision-reason coverage
  for the two new codes.

### Still open

Path-scoped verbs (devfs `apply_ruleset` / `add_unhide_rule`,
`mount_nullfs` / `unmount_nullfs`) and the `create_jail` `path`
argument remain host-wide. Closing them needs a path→jail resolver
layered on top of the registry; tracked as the next slice.

## [1.1.12] — 2026-05-26

**Run a Wayland compositor *inside* a jail (`gui.mode: compositor`).**
Until now crate's Wayland support was client-only: `gui.mode: wayland`
binds the **host** compositor's socket so an in-jail app can connect
to it. The new `compositor` mode runs a full wlroots compositor —
sway, weston, cage, labwc, … — **inside** the jail. The compositor
command is operator-supplied via `gui.compositor` (a plain command +
args; no shell features), so the feature is not tied to any single
compositor.

### Two backends (`gui.backend`)

- **`headless`** (default) — `WLR_BACKEND=headless`, renders offscreen
  and is exposed over VNC via `wayvnc`. No input devices, no conflict
  with the host display. Touches `/dev/dri/*` only when a render node
  exists (GPU acceleration).
- **`drm`** — `WLR_BACKEND=drm`, the jail drives the physical GPU and
  input directly through `seatd`. crate unhides `/dev/dri/*` **and**
  `/dev/input/*` in the jail's devfs view and binds the host seatd
  socket. This is a real privilege surface (host-wide input visibility)
  — opt-in, and documented in `docs/trust-model.md`.

### What's wired

- New spec keys `gui.backend`, `gui.compositor`, and `gui.vnc_bind`,
  plus `compositor` added to the `gui.mode` enum (`lib/spec.{h,cpp}`),
  with fail-closed validation (compositor required; backend ∈ {headless,
  drm}; vnc_bind validated as an address/hostname).
- New pure module `lib/compositor_pure.{h,cpp}`: command-string parsing
  (rejects shell metacharacters and control bytes since we exec without
  a shell), backend parsing, devfs-unhide pattern selection, seatd
  need/socket candidates, compositor environment composition
  (`WLR_BACKEND`/`WLR_RENDERER`/`LIBSEAT_BACKEND`/`SEATD_SOCK`/…), and
  wayvnc bind resolution. 24 `compositor_pure_test` cases.
- VNC exposure is loopback-only by default: `wayvnc` serves an
  unauthenticated stream, so it binds `127.0.0.1` unless `gui.vnc_bind`
  is set (which emits an operator warning). Built-in wayvnc auth is a
  tracked follow-up.
- `lib/run.cpp` extends the GPU auto-unhide to the compositor mode
  (adding `/dev/input/*` for the drm backend, via the existing
  `add_devfs_unhide_rule` privops verb — no new verb).
- `lib/run_gui.cpp` adds `setupCompositor`, launched post-jail (it needs
  the jid) which fork+`jexec`s the compositor with the composed env and,
  for the headless backend, `wayvnc` to expose the output.

Note: the in-jail runtime path (seatd reachability, wayvnc, DRM master)
needs validation on real FreeBSD hardware; the pure logic and unit
tests are platform-independent and run in CI.

## [1.1.11] — 2026-05-18

**Graceful jail stop via new `signal_jail` verb.** Fixes a UX
regression in `crate stop` under rootless. `lib/lifecycle.cpp`
sent SIGTERM (then SIGKILL after timeout) to jail processes via
`jexec <jid> /bin/kill`. Under 1.0.0+ rootless those EACCES'd,
the SIGTERM never landed, and every stop waited the FULL
`stopTimeout` before falling through to the forced
`destroy_jail` — turning a 1-second graceful stop into a
10-second (default) hang.

### New verb: `signal_jail`

Wraps `jexec <jid> /bin/kill -<signal> -1`. The signal name is
whitelisted to `TERM`, `KILL`, `HUP`, `INT` — the set crate's
lifecycle path actually uses. An open-ended signal field invites
mistakes (e.g. `STOP` wedging a jail with no resumer), so the
validator rejects everything else, including signal numbers
and `SIG`-prefixed names.

Wire taxonomy grows from **28 to 29 verbs**.

```cpp
struct SignalJailReq {
  unsigned    jid = 0;
  std::string signal;     // "TERM" | "KILL" | "HUP" | "INT"
};
```

### Call-site changes

Both kill sites in `lib/lifecycle.cpp::stopCrate` (graceful
SIGTERM + forced SIGKILL) detect the privops socket and route
through the verb; legacy `jexec` exec preserved for non-privops
mode. Both are best-effort (a jail with no processes "failing"
the signal is expected and ignored).

### Behaviour restored

| Mode                        | `crate stop` graceful path                       |
|-----------------------------|--------------------------------------------------|
| Pre-1.1.11 rootless         | SIGTERM EACCES → full timeout → forced destroy   |
| 1.1.11 rootless             | SIGTERM via verb → processes exit → fast stop    |
| Legacy setuid               | unchanged (direct jexec)                         |

### Tests

`tests/unit/privops_pure_test.cpp` gains `signal_jail_minimal`
covering: all four whitelisted signals, jid=0 rejection,
non-whitelisted (`STOP`) rejection, signal-number rejection,
`SIG`-prefix rejection, empty rejection.
`dispatch_covers_every_verb` extended. Suite grows from 1316
to **1317**.

### Audit chain status

| Item                                              | Status        |
|---------------------------------------------------|---------------|
| validateAnchorName allows `/`                     | ✅ 1.1.2      |
| validateJailName / Anchor length                  | ✅ 1.1.3/1.1.4 |
| securelevel + children.max via privops            | ✅ 1.1.5      |
| RCTL apply/cleanup via privops                    | ✅ 1.1.6      |
| ipfw teardown + setup via privops                 | ✅ 1.1.7/1.1.8 |
| cpuset via SetJailCpuset                          | ✅ 1.1.9      |
| devfs ruleset + GPU unhide                        | ✅ 1.1.10     |
| **graceful stop via SignalJail**                  | ✅ **1.1.11** |
| chroot run-hooks, zfs snapshot/send               | needs design  |

### Remaining bare-shell calls — and why they're not mechanical

Two remain. Both need a design decision, not just verb-wiring:

1. **chroot run-hooks** (`lib/run.cpp:732,1752`) — runs
   operator-defined scripts via `chroot <jailPath> /bin/sh -c
   <cmd>`. A privops verb here is essentially "run arbitrary
   command as root in this chroot". Acceptable in the threat
   model (the operator owns the jail) ONLY if the daemon
   enforces that `<jailPath>` belongs to the requesting uid —
   otherwise alice could exec into bob's jail. Needs daemon-side
   path-ownership checking against the getpeereid uid.

2. **zfs send** (`lib/backup.cpp:86`, `lib/replicate.cpp:101`) —
   streams a multi-GB dataset image. The privops request/response
   wire protocol isn't built for streaming; a verb here needs
   either an fd-passing extension or a fundamentally different
   transport. `zfs snapshot` (the cheap half) could be a verb
   today, but shipping it without `zfs send` leaves `crate
   backup` half-rootless, so they should land together.

These are tracked for a 1.2.0 design pass.

### Files

- `lib/privops_pure.{h,cpp}` — `Verb::SignalJail`, request
  struct, whitelisted-signal validator
- `lib/privops_wire_pure.{h,cpp}` — JSON parser + formatter +
  dispatcher
- `lib/privops_nv_pure.{h,cpp}` — nv parser
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` — builder
- `daemon/privops_handlers.{h,cpp}` — handler + HTTP + libnv cases
- `lib/lifecycle.cpp` — both stop signals route through verb
- `tests/unit/privops_pure_test.cpp` — validator coverage
- `tests/unit/privops_wire_pure_test.cpp` — dispatch coverage
- `cli/args.cpp` — version `crate 1.1.11`
- `CHANGELOG.md` — this entry

---

## [1.1.10] — 2026-05-17

**Two new devfs privops verbs — terminal isolation + GPU unhide.**
Fixes silent loss of two security/feature controls under
rootless mode. `lib/run.cpp` had five bare `devfs(8)` shell-out
calls split across two sites; both EACCES'd for non-root
operators and dropped the requested configuration silently.

### New verbs (2)

| Verb                    | Target site                | Wraps                                                |
|-------------------------|----------------------------|------------------------------------------------------|
| `apply_devfs_ruleset`   | `lib/run.cpp:745-746`      | `devfs -m P ruleset N` + `devfs -m P rule applyset`  |
| `add_devfs_unhide_rule` | `lib/run.cpp:775-783`      | `devfs -m P rule add path X unhide` + applyset       |

Wire taxonomy grows from **26 to 28 verbs** (two additions
this release).

#### `apply_devfs_ruleset`

Wraps the paired set+applyset shape — both ops are meaningless
without the other, so a single verb handles them atomically.

```cpp
struct ApplyDevfsRulesetReq {
  std::string mountPath;     // absolute path to jail's /dev mount
  unsigned    ruleset = 0;   // ruleset number 1..65535
};
```

Validator: `validateAbsolutePath` on mountPath (rejects shell
metachars and traversals); ruleset bounded 1..65535 (devfs
ruleset 0 is the implicit "no rules" default, so an explicit
0 here is treated as a bug).

#### `add_devfs_unhide_rule`

```cpp
struct AddDevfsUnhideRuleReq {
  std::string mountPath;
  std::string pathPattern;     // "dri" or "dri/*"
};
```

Restricted to the `unhide` action — devfs(8) rule actions
include `hide`, `unhide`, `mode`, `group`, `user`, but only
`unhide` has a sensible privops use case. Locking it down
keeps the surface narrow even if the validator's path-pattern
check ever has a gap.

Path-pattern validator allows: alnum, `.`, `_`, `-`, `/`, `*`.
Leading slash rejected (devfs paths are relative to the
mount, not absolute filesystem paths). Shell metas rejected.

### Call-site changes

Two blocks in `lib/run.cpp` now detect the privops socket and
route through the new verbs; legacy `devfs(8)` exec preserved
for the non-privops path. The GPU unhide block goes from a
3-call (add + add + applyset) sequence to 2 verb calls
(each verb internally includes applyset — idempotent at the
kernel).

### Why these are real regressions — not hypotheticals

`devfs_ruleset` is a security control: the operator configures
it expecting hardening, the call fails silently, and the jail
runs with *more* device exposure than intended. Same shape as
1.1.5 (securelevel) and 1.1.6 (RCTL).

GPU unhide is the inverse: the operator opts INTO exposing
`/dev/dri/*`, the call fails, and GPU-accelerated apps inside
the jail break.

### Tests

`tests/unit/privops_pure_test.cpp` gains two cases:
- `apply_devfs_ruleset_minimal` — typical input, ruleset boundaries
  (1, 65535), ruleset=0 rejection, empty/relative/shell-meta path
  rejection
- `add_devfs_unhide_rule_minimal` — bare path ("dri"), glob ("dri/*"),
  nested ("snd/by-name/*"), empty/leading-slash/shell-meta rejection,
  bad-mount-path propagation

`dispatch_covers_every_verb` extended for both verbs. Suite grows
from 1314 to **1316** (2 new tests).

### Audit chain status

| Item                                              | Status        |
|---------------------------------------------------|---------------|
| validateAnchorName allows `/`                     | ✅ 1.1.2      |
| validateJailName 64 → 200 chars                   | ✅ 1.1.3      |
| validateAnchorName 64 → 256 chars                 | ✅ 1.1.4      |
| securelevel + children.max via privops params     | ✅ 1.1.5      |
| RCTL apply/cleanup via privops                    | ✅ 1.1.6      |
| ipfw teardown via privops                         | ✅ 1.1.7      |
| ipfw setup + ConfigureIpfwNat                     | ✅ 1.1.8      |
| cpuset via SetJailCpuset                          | ✅ 1.1.9      |
| **devfs ruleset + GPU unhide via 2 new verbs**    | ✅ **1.1.10** |
| chroot scripts, snapshot/zfs send                 | TBD           |

### Wire compatibility

Additive verb. 1.1.10 client → 1.1.9 daemon: 404 on
`apply_devfs_ruleset`, `crate run` fails loudly when
`devfs_ruleset` is in the spec. Operators bump daemon first.

### Files

- `lib/privops_pure.{h,cpp}` — both verbs + request structs +
  validators
- `lib/privops_wire_pure.{h,cpp}` — JSON parsers + formatters +
  dispatcher cases
- `lib/privops_nv_pure.{h,cpp}` — nv parsers
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` —
  client builders
- `daemon/privops_handlers.{h,cpp}` — both handlers (each runs
  the paired set+applyset / add+applyset shape); HTTP + libnv
  dispatcher cases
- `lib/run.cpp` — terminal-isolation block + GUI auto-unhide
  block both route through verbs when socket detected
- `tests/unit/privops_pure_test.cpp` — two validator tests
- `tests/unit/privops_wire_pure_test.cpp` — dispatch coverage
  extended for both verbs
- `cli/args.cpp` — version `crate 1.1.10`
- `CHANGELOG.md` — this entry

---

## [1.1.9] — 2026-05-17

**cpuset binding via new `set_jail_cpuset` privops verb.**
Fixes the silent-loss-of-feature bug at `lib/run.cpp:909`
where `cpuset -l <list> -j <jid>` shelled out directly.
Under 1.0.0+ rootless the call EACCES'd and the jail ran
unbound across all host CPUs even though the spec set
`cpuset: "0-3"`. Same shape as 1.1.5's securelevel fix.

### New verb: `set_jail_cpuset`

Wraps `cpuset -l <cpuset-list> -j <jid>`. Full 7-file
pattern. Wire taxonomy grows from **25 to 26 verbs**.

```cpp
struct SetJailCpusetReq {
  unsigned    jid = 0;        // 1..65535
  std::string cpuset;          // "0-3", "0,2,4-7" — digits/comma/hyphen only
};
```

The validator's charset is intentionally narrow (digits,
comma, hyphen). cpuset(1)'s `-l` list syntax doesn't accept
anything else — letting other chars through would only buy
trouble in the daemon's `execCommand` argv.

### Call-site change

`lib/run.cpp`'s cpuset application block detects the privops
socket and routes through the new verb; falls back to direct
`cpuset(8)` for legacy setuid mode. Same shape as the
securelevel/children.max gate from 1.1.5.

### Tests

`tests/unit/privops_pure_test.cpp` gains `set_jail_cpuset_minimal`
covering: range form ("0-3"), comma list ("0,2,4,6"), mixed
("0-3,8,12-15"), jid boundaries, empty cpuset, shell-meta
rejection, letter rejection. `dispatch_covers_every_verb`
extended. Suite grows from 1313 to **1314**.

### Audit chain status

| Item                                              | Status        |
|---------------------------------------------------|---------------|
| validateAnchorName allows `/`                     | ✅ 1.1.2      |
| validateJailName 64 → 200 chars                   | ✅ 1.1.3      |
| validateAnchorName 64 → 256 chars                 | ✅ 1.1.4      |
| securelevel + children.max via privops params     | ✅ 1.1.5      |
| RCTL apply/cleanup via privops                    | ✅ 1.1.6      |
| ipfw teardown via privops                         | ✅ 1.1.7      |
| ipfw setup + ConfigureIpfwNat                     | ✅ 1.1.8      |
| **cpuset via SetJailCpuset**                      | ✅ **1.1.9**  |
| devfs ruleset, chroot scripts, snapshot/zfs send  | TBD           |

### Wire compatibility

Additive verb. 1.1.9 client → 1.1.8 daemon: `set_jail_cpuset`
404s at daemon, `crate run` fails loudly when cpuset is in
the spec (no silent loss). Operators bump daemon first.

### Files

- `lib/privops_pure.{h,cpp}` — `Verb::SetJailCpuset`,
  `SetJailCpusetReq`, validator
- `lib/privops_wire_pure.{h,cpp}` — JSON parser + format +
  dispatcher
- `lib/privops_nv_pure.{h,cpp}` — nv parser
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` — builder
- `daemon/privops_handlers.{h,cpp}` — handler + HTTP + libnv cases
- `lib/run.cpp` — cpuset block routes through privops when
  socket detected
- `tests/unit/privops_pure_test.cpp` — validator coverage
- `tests/unit/privops_wire_pure_test.cpp` — dispatch coverage
- `cli/args.cpp` — version `crate 1.1.9`
- `CHANGELOG.md` — this entry

---

## [1.1.8] — 2026-05-17

**ipfw setup wired through privops + new `configure_ipfw_nat`
verb.** Closes the SETUP half of the ipfw shell-out chain
(1.1.7 closed the teardown half). Without this fix, rootless
`crate run` with `inbound_ports` or `outbound_nat` in the spec
EACCES'd on the very first `ipfw add` call, killing the run
before the jail finished setup.

### What changes

#### New verb: `configure_ipfw_nat`

Wraps `ipfw nat <number> config <body>`. Sibling to the
existing `add_ipfw_rule` (0.9.0) — both apply to the host's
ipfw state, but the NAT config command has a different argv
shape (`ipfw nat N config ...` vs `ipfw add N action ...`)
that doesn't fit `add_ipfw_rule`'s `set/number/action/body`
model.

Same 7-file pattern as 1.0.5–1.1.4. Wire taxonomy grows from
**24 to 25 verbs**.

```cpp
struct ConfigureIpfwNatReq {
  unsigned    number = 0;     // NAT instance 1..65534
  std::string config;          // "redirect_port tcp 10.0.0.1:80 ..."
};
```

Validator reuses `validateRuleText` for the config body (no
newlines, no `;`, `$`, backtick, backslash).

#### `lib/run_net.cpp::execFW` refactored

The setup lambda now inspects its argv shape and routes
through privops when the socket is detected:

| argv[0]        | Verb                 |
|----------------|----------------------|
| `nat`          | `ConfigureIpfwNat`   |
| `add`          | `AddIpfwRule`        |
| (other)        | bare exec + warn     |

Legacy setuid mode keeps the bare `ipfw -q <argv>` path
unchanged (no socket → no privops).

### Coverage

All ~15 `execFW(...)` call sites in `setupFirewallRules` now
route through privops in rootless mode. Combined with 1.1.7's
teardown wiring, the complete ipfw lifecycle (config NAT, add
rules, delete rules) is rootless-clean.

### Wire compatibility

New verb is additive. 1.1.8 client → 1.1.7 daemon: the
`configure_ipfw_nat` calls 404 at the daemon, `crate run`
fails loudly at setup (no silent feature loss). Operators
should bump daemon first.

### Tests

`tests/unit/privops_pure_test.cpp` gains
`configure_ipfw_nat_minimal` (number boundaries, real-world
redirect_port body, shell-meta rejection, empty/newline
rejection). `dispatch_covers_every_verb` includes the new
verb. Suite grows from 1312 to **1313**.

### Audit chain status

| Item                                              | Status        |
|---------------------------------------------------|---------------|
| validateAnchorName allows `/`                     | ✅ 1.1.2      |
| validateJailName 64 → 200 chars                   | ✅ 1.1.3      |
| validateAnchorName 64 → 256 chars                 | ✅ 1.1.4      |
| securelevel + children.max via privops params     | ✅ 1.1.5      |
| RCTL apply/cleanup via privops                    | ✅ 1.1.6      |
| ipfw teardown via privops                         | ✅ 1.1.7      |
| **ipfw setup + ConfigureIpfwNat**                 | ✅ **1.1.8**  |
| devfs/cpuset/chroot/snapshot bare-shell           | TBD (next pass) |

### Files

- `lib/privops_pure.{h,cpp}` — `Verb::ConfigureIpfwNat`,
  `ConfigureIpfwNatReq`, validator
- `lib/privops_wire_pure.{h,cpp}` — JSON parser + format + dispatcher
- `lib/privops_nv_pure.{h,cpp}` — nv parser
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` — builder
- `daemon/privops_handlers.{h,cpp}` — handler + HTTP + libnv cases
- `lib/run_net.cpp` — `execFW` lambda routes through privops
- `tests/unit/privops_pure_test.cpp` — validator coverage
- `tests/unit/privops_wire_pure_test.cpp` — dispatch coverage extended
- `cli/args.cpp` — version `crate 1.1.8`
- `CHANGELOG.md` — this entry

---

## [1.1.7] — 2026-05-17

**ipfw teardown wired through privops.** First half of the
1.1.5+ "bare CLI shell-out under privileged binary" cleanup
chain for ipfw. The cleanup callback in
`lib/run_net.cpp::setupFirewallRules` shelled out to
`ipfw delete <N>` for every per-jail firewall rule on teardown.
Under 1.0.0+ rootless that EACCES'd silently and **leaked
ipfw rules** into the host's table for every `crate stop` /
`crate run` failure.

### What changes

New `removeIpfwRulePrivopsOrLocal(ruleNumber, what)` helper in
`lib/run_net.cpp` — same shape as the IfconfigOps + PfctlOps
wrappers from 0.9.23–1.1.0. Routes through the existing
`RemoveIpfwRule` privops verb (0.9.0) when the socket is
detected; falls back to the bare `ipfw delete` exec for
legacy setuid mode.

Four cleanup sites updated:

| Pre-1.1.7                                                            | 1.1.7                                                   |
|----------------------------------------------------------------------|---------------------------------------------------------|
| `Util::execCommand({IPFW, "delete", ruleInS}, "...")`                | `removeIpfwRulePrivopsOrLocal(fwRuleInNo, "...")`       |
| `Util::execCommand({IPFW, "delete", fwRule6InNo}, "...")`            | same helper                                             |
| `Util::execCommand({IPFW, "delete", ruleOutS}, "...")`               | same helper                                             |
| `Util::execCommand({IPFW, "delete", fwRule6OutNo}, "...")`           | same helper                                             |
| `Util::execCommand({IPFW, "delete", ruleOutCommonS}, "...")` (shared)| same helper                                             |

### Coming next: ipfw setup

`setupFirewallRules`'s SETUP path (lines 283, 317-326, 334-340,
348-349, 358-366, 376-381 in the same file) still shells out
directly. Wiring it requires:

- Existing `AddIpfwRule` verb for `ipfw add N action body...` (matches naturally)
- New `ConfigureIpfwNat` verb for `ipfw nat N config redirect_port ...` (no existing verb)

That's a substantial mini-PR — gets its own release (1.1.8 or
1.2.0 depending on whether the new verb counts as a minor
bump). 1.1.7 closes the easier half so leaked ipfw rules on
rootless teardown stop happening even before the setup path
is wired.

### Wire compatibility

Uses existing `RemoveIpfwRule` verb (0.9.0). No new wire
surface. Taxonomy stays at 24 verbs.

### Tests

No new dedicated test — the wiring uses the same proven
helper pattern from 1.1.0 (PfctlOps) and 1.0.5
(reclaim_iface_from_vnet). Suite stays at 1312.

### Audit chain status (updated)

| Item                                              | Status        |
|---------------------------------------------------|---------------|
| validateAnchorName allows `/`                     | ✅ 1.1.2      |
| validateJailName 64 → 200 chars                   | ✅ 1.1.3      |
| validateAnchorName 64 → 256 chars                 | ✅ 1.1.4      |
| securelevel + children.max via privops params     | ✅ 1.1.5      |
| RCTL apply/cleanup via privops                    | ✅ 1.1.6      |
| **ipfw teardown via privops**                     | ✅ **1.1.7**  |
| ipfw setup via privops (incl. new ConfigureIpfwNat) | 1.1.8       |
| devfs/cpuset/chroot/snapshot bare-shell           | TBD          |

### Files

- `lib/run_net.cpp` — `removeIpfwRulePrivopsOrLocal` helper;
  5 teardown sites routed through it
- `cli/args.cpp` — version `crate 1.1.7`
- `CHANGELOG.md` — this entry

---

## [1.1.6] — 2026-05-17

**RCTL apply + cleanup wired through privops.** Closes the
last bare `rctl(8)` shell-out in the jail-creation flow.
`lib/run_jail.cpp::applyRctlLimits` previously called `rctl -a`
and `rctl -r` directly, which EACCES'd for non-root operators
under 1.0.0+ rootless and silently dropped every limit declared
in `spec.limits`.

### What changes

Three sites in `applyRctlLimits` routed through privops when
the socket is detected:

1. **Apply** (line 224 pre-1.1.6): each `rctl -a jail:<jid>:<key>:deny=<value>`
   becomes a `SetRctl` privops call. Failure surfaces as a real
   error from the daemon — pre-1.1.6 the bare exec error was
   swallowed only if the RCTL kernel wasn't loaded; the EACCES
   case looked the same to the operator.

2. **Verify diagnostic** (line 230 pre-1.1.6): suppressed under
   privops mode. `rctl -l` requires root; rather than add a
   `QueryJailRctlListing` verb just for the diagnostic, drop
   the post-hoc warning — a successful `SetRctl` response is
   stronger evidence than reading the rule back.

3. **Cleanup** (line 244 pre-1.1.6): the bulk `rctl -r jail:<jid>`
   form has no privops counterpart. The fix captures the spec's
   limit keys at apply time and loops `ClearRctl` per-key on
   teardown. Legacy bulk path preserved for the non-privops
   case.

### Why bare rctl wasn't caught by 0.9.x

The 0.9.15 release wired `set_rctl` / `clear_rctl` through
privops, but only for the `crate retune` command — not for the
jail-creation RCTL setup path in `run_jail.cpp::applyRctlLimits`.
The audit-agent's first pass classified `rctl` calls under
"privileged container lifecycle, not exposed in rootless mode";
correct for the destroy_jail teardown, but missed that
`applyRctlLimits` runs from the CLI side (not the daemon's
handler) and so still needs privops routing.

### Wire compatibility

Reuses existing `SetRctl` (0.9.0) and `ClearRctl` (0.9.0)
verbs. No new wire surface. Wire taxonomy stays at 24 verbs.

### Tests

No new dedicated test — the privops routing uses the same
helper pattern as `retune.cpp` (0.9.15) which is already
covered. Suite stays at 1312.

### Audit chain status

| Item                                              | Status     |
|---------------------------------------------------|------------|
| validateAnchorName allows `/`                     | ✅ 1.1.2   |
| validateJailName 64 → 200 chars                   | ✅ 1.1.3   |
| validateAnchorName 64 → 256 chars                 | ✅ 1.1.4   |
| securelevel + children.max at creation via privops | ✅ 1.1.5  |
| **RCTL apply/cleanup via privops**                | ✅ **1.1.6** |

The "validator vs runtime composition" and "bare shell-out in
non-privileged path" audit chains are now both fully closed.
Remaining 1.x backlog (test coverage on impure modules,
pure-stub completion) is structural debt, not latent bugs.

### Files

- `lib/run_jail.cpp` — `applyRctlLimits` routes through
  SetRctl + ClearRctl privops when socket detected; legacy
  bulk teardown preserved; new `#include <vector>` for the
  key-capture array
- `cli/args.cpp` — version `crate 1.1.6`
- `CHANGELOG.md` — this entry

---

## [1.1.5] — 2026-05-16

**securelevel + children.max applied at jail creation under
privops.** Fixes another 1.0.0+ silent failure shape: lib/run.cpp
shelled out to `jail -m <jid> securelevel=N` and `jail -m <jid>
children.max=N` after `RunJail::createJail` returned. Under
rootless mode that direct `jail(8)` invocation EACCES'd, but the
existing error handling logged a warning and the jail continued
without the requested securelevel — silent loss of a security
control.

### What changes

#### `lib/run_jail.cpp::createJail` privops path

The `parameters` string passed to the create_jail verb now
includes `securelevel=N` and `children.max=N` when `spec.securelevel`
/ `spec.childrenMax` are set. The daemon-side handler appends
these to the `jail -c ...` invocation, so they take effect
atomically with jail creation.

#### `lib/run.cpp` post-create gate

The post-create `jail -m` calls are kept for the legacy setuid
path (operators who patched `Makefile install` back to `04755`
or installed `crate.x` locally) but skipped when the privops
socket is detected:

```cpp
bool privopsActive = !PrivOpsClient::detectSocketPath().empty();

if (!securelevelStr.empty() && !privopsActive) { /* legacy jail -m */ }
if (!childrenMaxStr.empty() && !privopsActive) { /* legacy jail -m */ }
```

### Behaviour matrix

| Mode                   | securelevel/children.max applied via                      |
|------------------------|-----------------------------------------------------------|
| Rootless (1.0.0+)      | privops `create_jail` params at creation                  |
| Legacy setuid (`crate.x`) | post-create `jail -m` (unchanged)                       |
| crated stopped         | post-create `jail -m` (unchanged; same as legacy fallback) |

### Why a silent failure shape

Under 1.0.0+ rootless, the pre-1.1.5 `Util::execCommand(... jail -m ...)`
call would fail with EACCES. `Util::execCommand` throws, but the
caller doesn't try/catch around it — the exception propagates,
the jail is left half-configured, and downstream cleanup destroys
it. The operator sees a generic error.

The audit-agent's "bare shell-out calls" pass classified `jail -m`
under "privileged container lifecycle, not exposed in rootless
mode". That was correct for jail CREATE/DESTROY (already wired
through privops in 0.9.22 / 0.9.21) but missed the MODIFY step.

### Wire compatibility

No new verb; uses existing `create_jail` parameters field. Wire
taxonomy stays at 24 verbs. 1.1.5 client → 1.1.4 daemon works
(daemon just passes the params through to jail(8) unchanged).

### Tests

No new dedicated test — the change extends an existing string
composition. The validator already accepted these params via
the `parameters` field's `validateRuleText` constraint (space-
separated `key=value` pairs, no newlines / shell metas). Suite
stays at 1312.

### What's next on the audit chain

Same shape found in `lib/run_jail.cpp::applyRctlLimits` (line
210, 230): direct `rctl -a` / `rctl -r` calls that bypass the
existing `SetRctl` / `ClearRctl` privops verbs. Will land as
1.1.6. The retune command already uses the privops path
(0.9.15); only the jail-creation RCTL setup path is still bare.

### Files

- `lib/run_jail.cpp` — pre-stringify securelevel/childrenMax;
  privops params block includes them when set
- `lib/run.cpp` — post-create `jail -m` calls gated on
  `!privopsActive`
- `cli/args.cpp` — version `crate 1.1.5`
- `CHANGELOG.md` — this entry

---

## [1.1.4] — 2026-05-14

**Anchor-name length ceiling raised from 64 to 256.** Companion
fix to 1.1.3. Same bug shape: lib/run.cpp builds anchors as
`crate/<jailXname>`, and after 1.1.3 jailXname can be up to 200
chars — making the worst-case anchor 206 chars, well beyond the
old 64-char ceiling.

### What was wrong

`lib/run.cpp:1163` builds:

```cpp
auto anchor = std::string("crate/") + jailXname;
```

Same in `lib/pfctl_ops.cpp::composeContainerPolicy` (1.1.0)
which composes `STR("crate/" << jailXname)`. With jailXname
up to 200 chars (per 1.1.3) and the `crate/` prefix at 6 chars,
the anchor is up to 206 chars — but `validateAnchorName`
capped at 64.

Even BEFORE 1.1.3, a 60-char jailXname already produced a
66-char anchor that the old ceiling would have rejected.
The bug was masked because:

1. Existing tests only fed validateAnchorName short single-
   segment strings ("crate", "crate.dev_pool-1") — never the
   runtime `crate/<full-name>` shape
2. Operators who hit it under setuid (pre-1.0.0) would have
   seen direct pfctl(8) errors rather than the daemon's 400 —
   harder to attribute to validation

1.1.0's PfctlOps privops-wiring made the failure mode visible
(daemon 400) but the test suite still didn't exercise the
long-name path.

### The fix

`validateAnchorName`'s `name.size() > 64` check becomes
`name.size() > 256`. pf has no hard limit on anchor path
length (it's an in-kernel hash table key, not a kernel
identifier); 256 is well above any realistic crate-generated
anchor and stays well clear of `MAXHOSTNAMELEN`.

### Tests

New `anchor_accepts_runtime_long_form` regression test:

- 200-char `jailXname` → 206-char `crate/<...>` anchor validates
- 256-char anchor (at limit) validates
- 257-char anchor rejected

Suite grows from 1311 to **1312**.

### Wire compatibility

Daemon-side relaxation only. No wire format change.

### Files

- `lib/privops_pure.cpp` — `validateAnchorName` ceiling 64 → 256
- `tests/unit/privops_pure_test.cpp` — new
  `anchor_accepts_runtime_long_form` regression
- `cli/args.cpp` — version `crate 1.1.4`
- `CHANGELOG.md` — this entry

---

## [1.1.3] — 2026-05-14

**Jail-name length ceiling raised from 64 to 200.** Fixes a
latent 1.1.0+ bug where the daemon's `validateJailName`
rejected the runtime-composed jail xname for any spec name
longer than ~55 chars.

### What was wrong

`lib/run.cpp:802` builds the jail's exec name as:

```cpp
auto jailXname = STR(nameComponent << "_pid" << ::getpid());
```

For a typical pid like `12345`, the suffix `_pid12345` is 9
chars. So a spec name `nameComponent` of 56+ chars would
make `jailXname` exceed the 64-char ceiling — the daemon's
privops `create_jail` validator returns 400 before ever
calling `jail(8)`. Operators with descriptive jail names
(common in stack deployments where names encode purpose)
hit this deterministically.

The pre-1.0.0 rootless audit didn't surface this because no
test fed `validateJailName` a 60+ char input followed by a
pid suffix. The validator unit test only checked the 64/65
boundary against a plain `aaaa...` string.

### The fix

`validateJailName`'s `name.size() > 64` check becomes
`name.size() > 200`. FreeBSD's `MAXHOSTNAMELEN` is 256;
picking 200 leaves 56 bytes of headroom for the pid suffix
and any future composition while staying clear of the
kernel limit.

### Tests

Existing `jailname_rejects_too_long` updated to test the new
200/201 boundary. New `jailname_accepts_runtime_pid_suffix`
regression test that explicitly composes the `<long-name>_pid<num>`
shape that lib/run.cpp produces at runtime.

Suite grows from 1310 to **1311**.

### Wire compatibility

No wire change. The validator is daemon-side; a 1.1.3 daemon
relaxes what it accepts. Old daemons still reject long names
— operators hitting this should bump the daemon (no client
change needed).

### Files

- `lib/privops_pure.cpp` — `validateJailName` ceiling 64 → 200
- `tests/unit/privops_pure_test.cpp` — existing test updated;
  new `jailname_accepts_runtime_pid_suffix` regression
- `cli/args.cpp` — version `crate 1.1.3`
- `CHANGELOG.md` — this entry

---

## [1.1.2] — 2026-05-13

**Test coverage for recent verbs + anchor-name validator fix.**
Backfills validator + wire parser tests for the three privops
verbs added in 1.0.5–1.1.1 (`reclaim_iface_from_vnet`,
`flush_pf_anchor`, `query_jail_rctl`) and extends
`dispatch_covers_every_verb` to include every verb added since
0.9.23.

Adding those tests surfaced a latent 1.1.0 bug: the daemon's
`validateAnchorName` rejected `/`, while every real-world
crate anchor uses the `crate/<jail>` nested form (per pf.conf
convention). The 1.1.0 PfctlOps privops-wiring shipped looking
like it worked because the existing AddPfRule test cases used
a single-segment "crate" anchor — never exercising the
canonical `/`-separated path. 1.1.2 fixes the validator AND
adds the missing test coverage.

### validateAnchorName

```cpp
// 1.1.1 and earlier
bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-';

// 1.1.2 (this release)
bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-' || c == '/';
```

Shell metacharacters (`;`, ` `, `` ` ``, `$`, etc.) remain
rejected. pf's anchor namespace is internal to the kernel; `/`
is a logical path separator, not a filesystem path, so there
is no traversal risk.

### What's added

`tests/unit/privops_pure_test.cpp` gains 3 validator tests:

- `reclaim_iface_from_vnet_minimal` — happy path + 4 invalid
  inputs (shell metachar in ifname, path-traversal in jail name,
  empty fields)
- `flush_pf_anchor_minimal` — accepts `crate/web` and bare
  `crate`; rejects empty and shell-metachar
- `query_jail_rctl_minimal` — accepts jid 1..65535; rejects 0
  and > 65535

`tests/unit/privops_wire_pure_test.cpp` gains 4 tests:

- `parse_reclaim_iface_from_vnet` — JSON parse happy + missing
  field
- `parse_flush_pf_anchor` — JSON parse happy + missing field
- `parse_query_jail_rctl` — JSON parse happy + missing field
- `format_query_jail_rctl_escapes_newlines` — guards the first
  multi-line response formatter; verifies that `\n` in the
  `output` field gets JSON-escaped, the body stays single-line,
  and `extractStringField` round-trips the original

`dispatch_covers_every_verb` extended from the original 14
verbs (0.9.0) to all 24 verbs (0.9.0 → 1.1.1). The test
ensures every Verb enum value reaches a real dispatcher
branch; previously a new verb could be added to the enum
but missed in the dispatcher switch with no test catching it.

### Why now

The 1.0.5–1.1.1 mini-PRs each added a verb without dedicated
test scaffolding (relying on the existing patterns being
"proven enough"). That was fine for shipping but leaves the
test suite blind to regressions on those code paths. 1.1.2
backfills the gap with no new functionality.

### Tests

Suite grows from 1303 to **1310** (3 validator tests + 4 wire
tests). All previously-added test cases keep passing.

### Files

- `lib/privops_pure.cpp` — `validateAnchorName` allows `/`
- `tests/unit/privops_pure_test.cpp` — 3 validator tests; the
  `flush_pf_anchor_minimal` case asserts `crate/web` validates
- `tests/unit/privops_wire_pure_test.cpp` — 4 parser/formatter
  tests; `dispatch_covers_every_verb` extended
- `cli/args.cpp` — version `crate 1.1.2`
- `CHANGELOG.md` — this entry

---

## [1.1.1] — 2026-05-13

**Query-side privops: rctl read.** First read-side verb of the
1.1.x line. Fixes `crate inspect` silently dropping the RCTL
section under rootless. Wire taxonomy grows from 23 to 24
verbs; `query_jail_rctl` is the first verb whose 200-OK body
carries arbitrary text output for client-side parsing.

### What changes

`lib/inspect.cpp:96` previously called `rctl -u jail:<jid>`
directly via `Util::execCommandGetOutput`. Under rootless,
that fails for any non-root operator, the surrounding
`try/catch(...)` swallowed the exception, and the operator
got an inspect snapshot with no RCTL data.

1.1.1 adds a new privops verb `query_jail_rctl` and routes
the inspect call site through it when crated's socket is
detected:

```
crate inspect web
  ↓ (rootless)
  privops query_jail_rctl(jid=42)
  ↓
  crated runs `rctl -u jail:42` as root, returns output
  ↓
  client parses via InspectPure::applyRctlOutput (unchanged)
```

Legacy single-tenant (setuid) deployments keep the direct
shell-out path unchanged.

### Wire-format note: text in response body

This is the first verb where the response body's `output`
field carries multi-line text. The format uses standard JSON
string escaping (newlines become `\n`, etc.); the existing
`PrivOpsWirePure::extractStringField` handles the unescape
on the client side. The verb-name registry already supports
this — `CreateEpair` (0.9.26) was the first response-data
verb, just with short identifier strings rather than text.

### Doctor / migrate

The audit also listed `inspect/doctor/migrate` shell-out
sites. The doctor/migrate paths only call `Util::execCommand`
for the *probe* check (return zero = available, non-zero =
not), which doesn't need privileged access — they work
unchanged under rootless. No verb needed for those.

### What's left

Audit's rootless track now CLOSED.

Remaining 1.x backlog (out of scope for the audit, but tracked):

- Test coverage on impure modules — `run.cpp` (1810 lines) vs
  `run_pure.cpp` (24 lines), plus 47 lib/*.cpp without dedicated
  tests. 1.2.0+.
- `scripts_pure` / `lifecycle_pure` / `autoname_pure` /
  `import_pure` stub completion. 1.2.0+.

### Tests

No new dedicated test — the verb mirrors the existing
single-field-input shape; the response-data path is proven
by `CreateEpair`. Suite stays at 1303.

### Files

- `lib/privops_pure.{h,cpp}` — `Verb::QueryJailRctl`,
  `QueryJailRctlReq{jid}`, `validateQueryJailRctl`
- `lib/privops_wire_pure.{h,cpp}` — JSON parser, success
  formatter, dispatcher case; first formatter with multi-line
  text output
- `lib/privops_nv_pure.{h,cpp}` — nv parser
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` —
  `buildQueryJailRctl`
- `daemon/privops_handlers.{h,cpp}` — `handleQueryJailRctl`
  + HTTP + libnv dispatcher cases
- `lib/inspect.cpp` — RCTL call site routes through privops
  when socket detected; legacy shell-out preserved
- `cli/args.cpp` — version `crate 1.1.1`
- `CHANGELOG.md` — this entry

---

## [1.1.0] — 2026-05-13

**PfctlOps privops-wiring.** First minor release of the 1.x
line. Closes the last `crate(1) → /dev/pf` direct-access path
flagged by the pre-1.0.0 audit. Adds the 23rd privops verb
and refactors `PfctlOps::loadContainerPolicy` into a pure
composer + caller-driven addRules, so the rootless `crate(1)`
binary no longer needs root for any pfctl operation.

### Why this is the audit's biggest 1.x item

The audit originally flagged `lib/pfctl_ops.cpp:28` as "PfLock
file not per-user". On closer inspection that was a wrong
finding — `pf(4)` is host-wide and the lock must serialize
across operators. The real bug was that `lib/run.cpp` had
three direct call sites into `PfctlOps` (`addRules`,
`loadContainerPolicy`, `flushRules`) that all opened
`/dev/pf` or `/var/run/crate/pfctl.lock` as the calling uid.

After 1.0.0 removed the setuid bit, those calls fail for any
non-root operator. Single-tenant workflows that don't use
`spec.firewallPolicy` or auto-fw never hit the path; any
operator running a jail with firewall rules under rootless
mode hit it on first `crate run`.

### What changes

#### New verb: `flush_pf_anchor`

Symmetric companion to the existing `add_pf_rule` verb (0.9.0).
Same 7-file pattern as 0.9.23–1.0.5: enum + struct + validator
+ JSON parser + nv parser + client builder + daemon handler +
HTTP/libnv dispatcher cases.

Wire taxonomy grows from 22 to **23 verbs**.

#### `PfctlOps::loadContainerPolicy` refactor

Split into:

```cpp
// Pure composition — builds rule text from spec.firewallPolicy.
// No /dev/pf access, no shell calls. Safe to run as any uid.
struct ComposedPolicy { std::string anchor; std::string rulesText; };
ComposedPolicy composeContainerPolicy(spec, jailXname, ipv4, ipv6);

// Legacy entry point — composes then calls addRules() locally.
// Kept for binary compat / out-of-tree consumers.
std::string loadContainerPolicy(spec, jailXname, ipv4, ipv6);
```

#### `lib/run.cpp` routing helpers

Two new static helpers, same shape as `moveToVnetPrivopsOrLocal`
in `run_net.cpp`:

- `addPfRulePrivopsOrLocal(anchor, rulesText)` — sends the
  rule text via `AddPfRule` verb when the socket is detected,
  otherwise falls through to the bare `PfctlOps::addRules`
- `flushPfAnchorPrivopsOrLocal(anchor)` — sends the anchor
  name via `FlushPfAnchor` verb, otherwise bare flush

Three call sites updated:

| Site                                            | Before                                        | After                                            |
|-------------------------------------------------|-----------------------------------------------|--------------------------------------------------|
| `run.cpp:~1163` (auto-fw SNAT/rdr)              | `PfctlOps::addRules(anchor, rule)`            | `addPfRulePrivopsOrLocal(anchor, rule)`          |
| `run.cpp:~1513` (per-container firewall policy) | `PfctlOps::loadContainerPolicy(...)`          | `composeContainerPolicy(...)` + privops addRules |
| `run.cpp:~1518` (anchor teardown)               | `PfctlOps::flushRules(anchorName)`            | `flushPfAnchorPrivopsOrLocal(anchorName)`        |

### Why a minor version (1.0.5 → 1.1.0)

- Adds a new wire verb (`flush_pf_anchor`) — visible to API
  consumers and the privops dispatcher
- Refactors a public API (`loadContainerPolicy` no longer
  the only entry point; `composeContainerPolicy` is the
  preferred form)
- Changes runtime behaviour for any rootless deployment using
  firewall policy (latent crash → working code)

Patch releases (1.0.x) so far were either internal-only
(per-user path leaks) or single-verb additions that didn't
restructure an existing helper. This release does both, so
it earns the minor bump.

### Wire compatibility

Existing 22 verbs (0.9.0–1.0.5) unchanged. New verb is
additive. 1.1.0 daemons accept 1.0.x clients; 1.1.0 clients
talking to a 1.0.x daemon will get 404 on `flush_pf_anchor`
during jail teardown — operators upgrading should bump the
daemon first, then clients. Anchor teardown failures are
warn-only (the jail is already gone), so the only operator-
visible symptom would be a stale `crate/<jailname>` anchor
needing `pfctl -a crate/<jailname> -F all` manual cleanup.

### What's left from the pre-1.0.0 audit

| Area                            | Status     |
|---------------------------------|------------|
| Per-user path leaks             | ✅ done (0.9.27, 1.0.1–1.0.4) |
| Iface verbs (forward + reverse) | ✅ done (1.0.5) |
| **PfctlOps privops-wiring**     | ✅ **done (this release)** |
| Query-side privops verbs        | 1.1.x      |
| Test coverage on impure modules | 1.2.0+     |

The audit's main rootless work is now COMPLETE. Remaining
items are either polish (query-side verbs for
inspect/doctor/migrate; these never blocked 1.0.0) or larger
refactors (test coverage on run.cpp's impure half).

### Tests

No new dedicated test — the new verb mirrors the existing
`AddPfRule` shape (one struct field validation), reusing
the proven `validateAnchorName` field validator. The
`composeContainerPolicy` split is structure-only; the rule-
composition logic is unchanged from `loadContainerPolicy`.
Suite stays at 1303.

### Files

- `lib/privops_pure.{h,cpp}` — `Verb::FlushPfAnchor`,
  `FlushPfAnchorReq{anchor}`, `validateFlushPfAnchor`
- `lib/privops_wire_pure.{h,cpp}` — JSON parser, success
  formatter, dispatcher case
- `lib/privops_nv_pure.{h,cpp}` — nv parser
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` —
  `buildFlushPfAnchor`
- `daemon/privops_handlers.{h,cpp}` — `handleFlushPfAnchor`
  + HTTP + libnv dispatcher cases
- `lib/pfctl_ops.{h,cpp}` — `composeContainerPolicy` pure
  helper; `loadContainerPolicy` rewritten on top of it
- `lib/run.cpp` — `addPfRulePrivopsOrLocal` +
  `flushPfAnchorPrivopsOrLocal` static helpers; three call
  sites routed through them
- `cli/args.cpp` — version `crate 1.1.0`
- `CHANGELOG.md` — this entry

---

## [1.0.5] — 2026-05-12

**Reclaim-from-vnet privops verb.** Fifth patch release of the
1.x line. Adds a new privops verb so jail teardown no longer
shells out to `ifconfig -vnet` directly from `crate(1)`. First
verb added since 0.9.28; the wire taxonomy grows from 21 to 22.

### What changes

`lib/run_net.cpp:446` (the `reclaimPassthroughInterface`
function) previously called:

```cpp
Util::execCommand({CRATE_PATH_IFCONFIG, info.iface, "-vnet", jailName},
                  ...);
```

This requires `CAP_NET_ADMIN` / root, which `crate(1)` no
longer has since the setuid bit was removed in 1.0.0. The fix
wires the call through a new privops verb
`reclaim_iface_from_vnet`, mirroring the 0.9.20 pattern that
already routes the forward direction (host → jail) through
`ConfigureIface`.

### Wire taxonomy

| #  | Verb name                  | Release  | Direction         |
|----|----------------------------|----------|-------------------|
| 22 | `reclaim_iface_from_vnet`  | **1.0.5**| jail → host       |
| 21 | `clear_loginclass_rctl`    | 0.9.28   | (loginclass scope)|
| ... | (full list: see 0.9.0–0.9.28 entries) | | |

Same per-verb pattern as 0.9.25–0.9.28: validator, JSON parser,
nv parser, client builder, daemon handler, HTTP + libnv
dispatcher cases.

### Reasoning

The pre-1.0.0 audit flagged this site as "direct shell call".
The earlier 0.9.20 work routed the inverse direction
(host → jail) through `ConfigureIface` but missed the
teardown path because the call site lives in a different
helper. 1.0.5 closes that gap.

### What's left

| Area                            | Status     |
|---------------------------------|------------|
| Per-user path leaks             | ✅ done (0.9.27, 1.0.1–1.0.4) |
| Iface verbs (forward + reverse) | ✅ done (0.9.23–0.9.26, 1.0.5) |
| **PfctlOps privops-wiring**     | 1.1.0      |
| Query-side privops verbs        | 1.1.0+     |
| Test coverage (run.cpp impure)  | 1.2.0+     |

### Tests

No new dedicated test — the verb mirrors the 0.9.25
`SetIfaceInetAddr` shape, which is covered by the existing
validator + parser test scaffold. The new
`validateReclaimIfaceFromVnet` reuses the proven
`validateIfaceName` + `validateJailName` field validators.
Suite stays at 1303.

### Files

- `lib/privops_pure.h` — new `Verb::ReclaimIfaceFromVnet`,
  request struct, validator decl
- `lib/privops_pure.cpp` — verbName, parseVerb, validator
- `lib/privops_wire_pure.{h,cpp}` — JSON parser + success
  formatter + dispatcher case
- `lib/privops_nv_pure.{h,cpp}` — nv parser
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` —
  client builder
- `daemon/privops_handlers.{h,cpp}` — handler impl + HTTP +
  libnv dispatcher cases
- `lib/ifconfig_ops.{h,cpp}` — `moveFromVnet(iface, jailName)`
  primitive (shells `ifconfig <iface> -vnet <jail>`)
- `lib/run_net.cpp` — `moveFromVnetPrivopsOrLocal` wrapper;
  `reclaimPassthroughInterface` routes through it
- `cli/args.cpp` — version `crate 1.0.5`
- `CHANGELOG.md` — this entry

---

## [1.0.4] — 2026-05-12

**VM runtime + cloud-init paths per-user.** Fourth patch
release of the 1.x line. `lib/vm_run.cpp` now resolves the
VM DNS share and cloud-init user-data temp directories to
the per-user base when the privops socket is detected.

### What changes

New file-local `vmBaseDir()` helper in `lib/vm_run.cpp` —
same lazy-resolve pattern as `stack.cpp` (1.0.3) and
`network_lease.cpp` (0.9.27).

| Mode                          | DNS share base                       | cloud-init temp dir                  |
|-------------------------------|--------------------------------------|--------------------------------------|
| Legacy (no `crated`)          | `/var/run/crate/vm/<vmName>/dns/`    | `/var/run/crate/cloud-init/`         |
| Rootless (crated + privops)   | `/var/run/crate/<uid>/vm/<vmName>/dns/` | `/var/run/crate/<uid>/cloud-init/`|

Two functions updated:

- `configureVmDns()` — DNS share dir tree (`vm/<vmName>/dns/`)
  resolves under per-user root
- The cloud-init user-data writer (anonymous helper near line
  340) — writes `user-data-9p-<pid>.yaml` under per-user root

### Why this matters

Before this release, two operators on a rootless host with
the VM track enabled would clobber each other's resolv.conf
9p-share AND collide on cloud-init user-data files (despite
the PID suffix). Single-tenant deployments saw no impact.

VM track is `#ifdef HAVE_LIBVIRT`-gated, so non-libvirt
builds are completely unaffected.

### 1.x backlog

Path-leak track complete with this release. Remaining 1.x
items (different shapes):

- `lib/run_net.cpp:446` direct `ifconfig -vnet` (should use
  `SetIfaceUp` privops verb)
- **PfctlOps privops-wiring** — `lib/run.cpp` call sites
  (1.1.0)
- Query-side privops verbs (inspect/doctor/migrate)
- Test coverage on impure modules (run.cpp 1810 / run_pure.cpp
  24 lines)

### Tests

No new tests — single helper + 2 sites. Same `dnsBaseDir`
pattern from 1.0.3. Suite stays at 1303.

### Files

- `lib/vm_run.cpp` — `vmBaseDir()` helper; 2 sites routed
  through it; new includes
- `cli/args.cpp` — version `crate 1.0.4`
- `CHANGELOG.md` — this entry

---

## [1.0.3] — 2026-05-12

**Stack DNS dirs per-user.** Third patch release of the 1.x
line. The per-stack unbound config + pidfile directory now
resolves to `/var/run/crate/<uid>/dns-<network>/` when the
privops socket is detected.

### What changes

`lib/stack.cpp` gains a `dnsBaseDir()` static helper that
lazy-resolves the base directory for per-stack DNS state:

| Mode                          | Path                                 |
|-------------------------------|--------------------------------------|
| Legacy (no `crated`)          | `/var/run/crate/dns-<network>/`      |
| Rootless (crated + privops)   | `/var/run/crate/<uid>/dns-<network>/`|

Four sites updated:

- `generateUnboundConf()` — pidfile path inside the rendered
  unbound config (named + default cases)
- `startStackDns()` — `mkdir` target + path passed to
  `unbound -c <conf>`
- `stopStackDns()` — `remove_all` cleanup path

Net effect: when alice and bob each run a stack with a
network named `db`, their unbound instances no longer fight
over `/var/run/crate/dns-db/unbound.pid`.

### Why this matters

Before this release, every operator on a rootless host shared
the same DNS config directory. Two operators bringing up
stacks with the same network name would clobber each other's
unbound.conf and pidfile. The unbound process started first
held the pidfile; the second `crate stack up` would either
silently overwrite the conf and not restart unbound, or
deliver SIGTERM to the wrong process at teardown.

### 1.x backlog

Remaining latent per-user path leaks:

- `lib/vm_run.cpp` VM + cloud-init paths hardcoded
- `lib/run_net.cpp:446` direct `ifconfig -vnet` (should use
  existing `SetIfaceUp` privops verb)

Reclassified out of "latent path leak" into a separate 1.1.0
work item (real bug, but bigger fix):

- **PfctlOps privops-wiring**: `crate(1)` calls
  `PfctlOps::addRules` / `loadContainerPolicy` / `flushRules`
  directly from `lib/run.cpp`. Without setuid, the
  non-root operator cannot open `/dev/pf` nor the host-wide
  `/var/run/crate/pfctl.lock`. The original audit suggested
  per-user lock but that's incorrect — pf is host-wide, the
  lock must serialize across operators. The right fix is to
  route the three call sites through the existing `AddPfRule`
  privops verb (and add `FlushPfAnchor` / `LoadPfPolicy`
  verbs if needed). 1.1.0 will cover this.

### Tests

No new tests — the change is a single helper + 4 string
substitutions. The `dnsBaseDir()` cache uses the same lazy-
resolve pattern proven in `network_lease.cpp`. Suite stays
at 1303.

### Files

- `lib/stack.cpp` — `dnsBaseDir()` helper, 4 call sites
  routed through it; new includes for `privops_client.h` and
  `runtime_paths_pure.h`
- `cli/args.cpp` — version `crate 1.0.3`
- `CHANGELOG.md` — this entry

---

## [1.0.2] — 2026-05-12

**Spec registry per-user + restart wires through it.** Second
patch release of the 1.x line. Fixes two coupled multi-tenant
bugs that the 0.8.21 spec-registry feature inherited from the
pre-rootless filesystem-walk era.

### What changes

#### `lib/spec_registry.cpp` — lazy per-user path

Same `effectivePath()` lazy-resolve pattern as
`network_lease.cpp` (0.9.27) and `network_lease6.cpp` (1.0.1).
When the privops socket is detected, the registry file moves
from `/var/run/crate/spec-registry.txt` to
`/var/run/crate/<uid>/spec-registry.txt`. Alice's
`crate run -f web.crate` registers under alice's uid; bob
doing the same registers under bob's uid; neither sees the
other's entry.

#### `lib/lifecycle.cpp` — `restartCrate()` queries the registry

`crate restart <name>` now asks `SpecRegistry::lookup(name)`
for the `.crate` path before falling back to the legacy
filesystem walk under `/var/run/crate/<name>.crate`. The
fallback is preserved for two reasons:

1. Jails started before 0.8.21 (no registry entry, just a
   conventional file placement)
2. Single-tenant deployments that historically dropped
   `.crate` files manually under `/var/run/crate/`

Net effect: existing single-tenant homelabs see no behaviour
change; rootless multi-tenant deployments stop cross-
contaminating.

### Why this matters

Before this release, two operators on the same host running
`crate restart web` would race to find each other's `.crate`
path. Whoever pushed last to the shared
`/var/run/crate/spec-registry.txt` won. Cross-tenant
restarts then either picked up the wrong spec (silent data
corruption) or hit the legacy filesystem walk (silent
fall-through to a stale `/var/run/crate/web.crate` left over
from a previous deploy).

### 1.x backlog

Remaining latent per-user path leaks from the pre-1.0.0 audit:

- `lib/pfctl_ops.cpp` pf lock not per-user
- `lib/stack.cpp` DNS dirs hardcoded
- `lib/vm_run.cpp` VM + cloud-init paths hardcoded
- `lib/run_net.cpp:446` direct `ifconfig -vnet` (should use
  existing `SetIfaceUp` privops verb)
- Query-side privops verbs (inspect/doctor/migrate shell out)

### Tests

Existing `spec_registry_pure_test` covers parser + line
format. The `effectivePath()` lazy-cache uses the same pattern
proven in `network_lease.cpp`. No new test files; suite stays
at 1303.

### Files

- `lib/spec_registry.cpp` — `effectivePath()` helper, all I/O
  routed through it; `setPathForTesting` sets an override flag
- `lib/spec_registry.h` — header comment documents per-user
  storage
- `lib/lifecycle.cpp` — `restartCrate` queries SpecRegistry
  first, legacy fs walk as fallback; adds
  `#include "spec_registry.h"`
- `cli/args.cpp` — version `crate 1.0.2`
- `CHANGELOG.md` — this entry

---

## [1.0.1] — 2026-05-12

**IPv6 lease file per-user.** First patch release of the 1.x
line. Mirrors the 0.9.27 IPv4 lazy-resolve into the IPv6
sibling that was missed at the time.

### What changes

`lib/network_lease6.cpp` gains the same `effectivePath()`
helper that `network_lease.cpp` has had since 0.9.27. When the
crated privops socket is detected at first call, the IPv6
lease file path resolves to:

```
/var/run/crate/<uid>/network-leases6.txt
```

instead of the legacy single-tenant
`/var/run/crate/network-leases6.txt`. Empty-socket-path
deployments (no `crated` running, or unset
`privops_socket:`) preserve the legacy path byte-for-byte.

### Why this matters

Without this fix, every operator on a rootless host shared the
same v6 lease file, racing each other for the lock and seeing
each other's allocations. The v4 sibling was already isolated
since 0.9.27 — meaning two operators running parallel
`crate run` would race on v6 but not on v4, an
asymmetry that masked the bug from single-stack v4
deployments.

### Wire / API compatibility

None of the lease format, allocation algorithm, or public
function signatures changed. `NetworkLease6::leasePath()` now
returns the resolved per-user path instead of the legacy
constant; callers that printed this value see the new path
when rootless mode is active.

### 1.x backlog

Remaining latent per-user path leaks from the pre-1.0.0 audit
(unchanged from 1.0.0):

- `lib/lifecycle.cpp` `.crate` file path
- `lib/pfctl_ops.cpp` pf lock
- `lib/stack.cpp` DNS dirs
- `lib/vm_run.cpp` VM + cloud-init paths
- `lib/run_net.cpp:446` direct `ifconfig -vnet` (should use
  `SetIfaceUp` privops verb)

These will land in 1.0.2+ as mechanical mini-patches following
this PR's template.

### Tests

No new tests — the change mirrors the 0.9.27 pattern, which
is exercised by `tests/unit/ip6_alloc_pure_test.cpp` plus the
runtime-paths suite. The lazy-cache + override flag pair was
proven in network_lease.cpp.

### Files

- `lib/network_lease6.cpp` — `effectivePath()` helper, all
  I/O routed through it
- `lib/network_lease6.h` — header comment updated to document
  per-user storage path
- `cli/args.cpp` — version `crate 1.0.1`
- `CHANGELOG.md` — this entry

---

## [1.0.0] — 2026-05-12

**Rootless track complete — setuid bit removed.** First 1.x
release. The `Makefile install` target now installs `crate(1)`
at mode `0755` instead of `04755`; the binary can no longer
self-elevate. Every privileged operation (jail lifecycle,
mounts, RCTL, ZFS attach, network configuration, firewall
rules) is delegated to `crated(8)` via the libnv privops
socket (local clients, getpeereid-authenticated) or the HTTPS
API with bearer tokens (remote clients). This closes the
multi-step rootless track started at 0.9.0 and is the final
gate the security audit was waiting on.

### What changes

#### Makefile install target

```make
# 0.9.30 and earlier
install -s -m 04755 crate $(DESTDIR)$(PREFIX)/bin

# 1.0.0
install -s -m 0755 crate $(DESTDIR)$(PREFIX)/bin
```

That is the entire C++/build change for this release. The
preceding 31 mini-PRs (0.9.0 → 0.9.30) staged every other
piece — verb taxonomy, libnv listener, per-user namespacing
helpers, CLI call-site wiring, default flip — so the setuid
removal here is a one-line gate, not a code rewrite.

#### CLI binary behaviour

`crate(1)` runs as the operator's uid. It opens the privops
socket (path resolved via `privops_socket:` in `crated.conf`,
default `/var/run/crate/privops.sock`), packs nvlist requests,
and reads responses. The pre-1.0 setuid path (geteuid != ruid,
exec under root) is gone. Operators who script around
`crate(1)` as root no longer need `sudo` — the kernel does
the privilege handoff via getpeereid when the request crosses
the socket.

#### Operator visibility

```
# 0.9.30 install
$ ls -l /usr/local/bin/crate
-rwsr-xr-x  1 root  wheel  ... /usr/local/bin/crate
                       ^ setuid

# 1.0.0 install
$ ls -l /usr/local/bin/crate
-rwxr-xr-x  1 root  wheel  ... /usr/local/bin/crate
                       ^ no setuid
```

Compliance checklists that flag setuid-root binaries now pass
out of the box. The only privileged binary the port installs
is `crated(8)` at `/usr/local/sbin/crated`.

### Migration

Three upgrade paths:

| State pre-1.0.0                                | Action on upgrade                |
|------------------------------------------------|----------------------------------|
| 0.9.30 with `crated` running + `rootless: true`| Just `pkg upgrade`; nothing else |
| 0.9.30 with `rootless_per_user: false`         | Same — `crate(1)` still works, just talks to `crated` for every op |
| ≤ 0.8.x, no `crated` running                   | Install + enable `crated` first, THEN upgrade `crate`. See docs/rootless-migration.md |

`crated` MUST be running for `crate(1)` to function in 1.0.0.
Single-tenant operators who somehow avoided installing `crated`
in the 0.9.x track will get a clear error from `crate(1)`
pointing at `service crated start`.

### Rolling back

Patch the Makefile back to `-m 04755`, rebuild, and reinstall.
Or pin to 0.9.30. The wire-level privops protocol has not
changed since 0.9.29, so a 1.0.0 client talks to a 0.9.30
daemon and vice versa.

### Wire compatibility

No wire changes since 0.9.29. 21 privops verbs unchanged.
JSON, libnv, bearer token formats unchanged. Control sockets
unchanged. HTTPS API unchanged. Prometheus metrics unchanged.

### Series state

Rootless track:

- 0.9.0–0.9.7: privops verb taxonomy (14 verbs, JSON)
- 0.9.8–0.9.13: per-user namespacing pure modules + audit
- 0.9.14: libnv listener (FreeBSD-native, getpeereid)
- 0.9.15–0.9.29: CLI call sites wired through privops; verb
  set grew to 21
- 0.9.30: default flip (`rootless_per_user: true`)
- **1.0.0: setuid bit removed (this release)**

Out of scope for 1.0.0 (tracked in CHANGELOG under audit
findings, will land in 1.x):

- `lib/network_lease6.cpp` per-user lazy-resolve (IPv4
  sibling already done in 0.9.27)
- `lib/lifecycle.cpp` `.crate` file path per-user
- `lib/pfctl_ops.cpp` pf lock per-user
- `lib/stack.cpp` DNS dirs per-user
- `lib/vm_run.cpp` VM + cloud-init paths per-user
- `lib/run_net.cpp:446` direct `ifconfig -vnet` → `SetIfaceUp`
  privops
- Query-side privops verbs (inspect/doctor/migrate inspection
  currently shell out)
- Test coverage on the impure half (run.cpp 1810 lines vs
  run_pure.cpp 24 lines, plus 47 lib/*.cpp without dedicated
  tests)

### Tests

No new tests — the change is purely the install mode flag.
The behaviour was exercised across 31 prior mini-PRs; the
0.9.30 audit confirmed every call site is wired. Suite stays
at 1303.

### Files

- `Makefile` — `install` target: `04755` → `0755`, comment
  noting rollback procedure
- `cli/args.cpp` — version `crate 1.0.0`
- `docs/rootless-migration.md` — status promoted to "1.0.0,
  setuid removed", 1.0.0 release-log entry filled in
- `CHANGELOG.md` — this entry

### Thanks

To everyone who reviewed the per-verb mini-PRs across the
0.9.0–0.9.30 track. The architectural correction at 0.9.14
(libnv vs HTTP-on-unix-socket) was the right call and saved
us from a wheel-reinvention path.

---

## [0.9.30] — 2026-05-10

**Rootless track, default flip.** Thirty-first 0.9.x release.
The `rootless_per_user` master toggle now defaults to **true**.
New installs (and old installs whose `crated.conf` does not
set the field explicitly) compose paths, ZFS dataset prefix,
network sub-CIDR, and RCTL umbrella loginclass from the
connecting operator's uid. Operators who want the legacy
single-tenant shape must opt out with `rootless_per_user: false`.

### What changes

#### Default value flipped

```cpp
// daemon/config.h — was 0.9.12 .. 0.9.29
bool rootlessPerUser = false;

// daemon/config.h — 0.9.30+
bool rootlessPerUser = true;
```

The field default flips at the C++ level. The YAML key name
is unchanged (`rootless_per_user`), and the parser still
honours an explicit `false` value byte-for-byte the same way
it always did.

#### Sample config rewritten

`daemon/crated.conf.sample` now shows the toggle commented
out at its new default value (`# rootless_per_user: true`),
with prose explaining that operators wanting the legacy shape
must uncomment to `false` explicitly. The "0.9.14" forward-
reference is replaced with a "default since 0.9.30" note.

#### Migration doc updated

`docs/rootless-migration.md` rewrote two sections:

1. **Status** — bumped to "rootless model is on by default",
   with explicit `rootless_per_user: false` callout for
   operators who want to opt out
2. **Single-tenant migration** — split into two paths
   (accept the flip vs. pin to legacy), added a dedicated
   "Rolling back" subsection covering the toggle pin +
   restart + jail recycle procedure

The 0.9.13–0.9.30 release-by-release changelog inside the
doc was also brought up to date (was last touched at 0.9.13
planning).

### Behaviour for upgraders

| Pre-0.9.30 `crated.conf` state              | 0.9.30 effective value | Action needed       |
|---------------------------------------------|------------------------|---------------------|
| `rootless_per_user: true` (explicit)        | `true`                 | None                |
| `rootless_per_user: false` (explicit)       | `false`                | None                |
| key absent (most 0.8.x → 0.9.x upgrades)    | `true` (was `false`)   | Recycle jails OR pin to false |

The third row is the breaking case: a 0.8.x deployment that
upgraded through 0.9.x without ever touching `crated.conf`
gets rootless mode at the next `service crated restart`.
Operators in that boat who don't want to migrate jails should
add `rootless_per_user: false` before restarting crated.

The daemon does not auto-rearrange ZFS datasets or migrate
existing jails — operators control the cutover by stopping
and re-running their jails after the flip. See the migration
doc's "Path A — accept the flip" section.

### Wire compatibility

No wire changes. All 21 privops verbs from 0.9.0–0.9.28
unchanged. JSON + libnv schemas unchanged. Bearer token
format unchanged. The flip is purely a config-default change
in the daemon.

### Series state

Track complete except for setuid removal:

- 0.9.0–0.9.7: privops verb taxonomy (14 verbs, JSON)
- 0.9.8–0.9.13: per-user namespacing pure modules + audit
- 0.9.14: libnv listener (FreeBSD-native, getpeereid)
- 0.9.15–0.9.29: 14 CLI call sites wired through privops;
  verb set grew to 21
- **0.9.30: default flip (this release)**
- 1.0.0: setuid bit removed from `Makefile install`

### Tests

No new tests — the change is a single struct member default.
Suite stays at 1303. Existing `Crated::Config::load` coverage
exercises both the absent-field path (now defaults true) and
the explicit-false path. FreeBSD CI smoke-runs the daemon
startup which validates the default end-to-end.

### Files

- `daemon/config.h` — default flipped to `true`, comment
  expanded with 0.9.30 paragraph and rollback pointer
- `daemon/crated.conf.sample` — block rewritten to show
  new default + opt-out instructions
- `docs/rootless-migration.md` — status, schema example,
  migration path, and release-by-release log updated
- `cli/args.cpp` — version `crate 0.9.30`
- `CHANGELOG.md` — this entry

---

## [0.9.29] — 2026-05-10

**Rootless track, RCTL umbrella auto-apply.** Thirtieth 0.9.x
release. The `set_loginclass_rctl` primitive from 0.9.28 now
fires automatically after a successful `create_jail` privops
invocation, sourced from a new `rctl_umbrella:` block in
`crated.conf`. Operators no longer need a startup-script step
to seed loginclass quotas.

### What lands

#### Config schema

`Crated::Config` gains:

```cpp
std::vector<std::pair<std::string, std::string>> rctlUmbrella;
```

YAML form:

```yaml
rctl_umbrella:
  memoryuse: 4G
  pcpu:      200
  maxproc:   256
```

Keys / values validated via `RetunePure::validateRctlKey` /
`validateRctlValue` at config-load time — bad entries throw
at daemon startup, not at first jail-create.

#### Process-global rules

`Crated::setUmbrellaConfig(rules)` registers the parsed map
once at daemon startup. `daemon/main.cpp` calls it just
before opening the privops listener.

#### Auto-apply in dispatcher

`maybeApplyUmbrella(verb, uid, status)` runs after every
libnv-transport dispatch. Fires only when:

1. `verb == CreateJail`
2. `uid > 0` (peer credentials known — libnv socket only;
   HTTP path always has uid=0 → no-op)
3. `200 <= status < 300` (jail actually created)
4. `g_umbrellaRules` is non-empty

For each rule, runs `rctl -a loginclass:crate-<uid>:KEY:deny=VALUE`
via `Util::execCommand`. Best-effort: failures log to stderr
but do NOT fail the create_jail response — the jail is up,
losing an umbrella rule is a quota gap not a correctness
break.

### Behaviour

```
# crated.conf has:
#   rctl_umbrella:
#     memoryuse: 4G

# alice (uid 1000) sends create_jail "web1" via libnv socket
# crated:
#   1. handleCreateJail succeeds
#   2. maybeApplyUmbrella fires:
#      rctl -a loginclass:crate-1000:memoryuse:deny=4G
#   3. response 200 returned to client

# alice sends create_jail "web2"
# crated:
#   1. handleCreateJail succeeds
#   2. maybeApplyUmbrella re-applies the same rule
#      (idempotent — kernel no-ops the duplicate)

# Now alice has 2 jails. Per-jail rules cap each. Umbrella
# cap of 4G applies to alice's TOTAL across both jails.

# bob (uid 1001) sends create_jail
# crated applies rctl -a loginclass:crate-1001:memoryuse:deny=4G
# bob's umbrella is independent of alice's.
```

### HTTP path: no auto-apply

The HTTP transport never has a peer uid (cpp-httplib limitation;
0.9.14 architecture decision). Auto-apply skips on HTTP requests
— bearer-token API isn't multi-tenant in the operator-uid sense.
Operators wanting umbrella enforcement must use the libnv socket
(or call `set_loginclass_rctl` manually).

### Series state

CLI call-sites wired (12+):
- All `crate retune`, `crate stop`, full `crate run` chain
- All host-side iface verbs (createEpair / disableOffload /
  setUp / setInetAddr / bridge add+del)
- Lease file per-user path (0.9.27)
- Loginclass RCTL umbrella primitives (0.9.28)
- **Auto-apply umbrella at create_jail (this release)**

The `rootless_per_user: true` config block and per-user
namespacing (paths, ZFS, network sub-CIDR, RCTL groups) are
all wired and tested individually.

Remaining:
- 0.9.30 — default flip (`rootless_per_user: true` becomes
  default in `crated.conf.sample`; existing setuid-prod
  deployments unaffected, but new installs default to
  rootless)
- 1.0.0 — setuid bit removed from `Makefile install` target

### Tests

No new tests — the auto-apply path is daemon-side runtime
behaviour requiring a real `rctl(8)` to exercise meaningfully.
Covered by:
- `rctl_umbrella` config parsing tested implicitly via
  daemon startup on FreeBSD CI (bad config = startup throw)
- `maybeApplyUmbrella` logic mirrors `maybeWritePerUserAudit`
  shape (proven pattern from 0.9.13)
- `set_loginclass_rctl` validator coverage from 0.9.28
  (auto-apply uses the same key/value path)

Suite stays at 1303.

### Files

- `daemon/config.h` — `rctlUmbrella` field
- `daemon/config.cpp` — YAML parser, validates at load time
- `daemon/privops_handlers.{h,cpp}` — `setUmbrellaConfig`
  setter + `maybeApplyUmbrella` post-dispatch hook +
  `g_umbrellaRules` storage
- `daemon/main.cpp` — `setUmbrellaConfig(config.rctlUmbrella)`
  at startup
- `daemon/crated.conf.sample` — `rctl_umbrella:` block
- `cli/args.cpp` — version `crate 0.9.29`
- `CHANGELOG.md` — entry

---

## [0.9.28] — 2026-05-09

**Rootless track, RCTL umbrella verbs.** Twenty-ninth 0.9.x
release. Two new verbs that apply RCTL rules at the
loginclass scope (umbrella) instead of per-jail. The
infrastructure for 0.9.11's `crate-<uid>` loginclass is now
addressable end-to-end.

### What lands

#### Two new privops verbs

- **`set_loginclass_rctl`** — wraps
  `rctl -a loginclass:<name>:<key>:deny=<value>`. Fields:
  `loginclass`, `key`, `value`. Validates
  `loginclass` via `PerUserRctlPure::validateLoginclassName`
  (must be `crate-<uid>` shape), and `key`/`value` via
  the existing `RetunePure` whitelist (same gate as
  `set_rctl` from 0.9.0).
- **`clear_loginclass_rctl`** — symmetric remove via
  `rctl -r loginclass:<name>:<key>:deny`. Fields:
  `loginclass`, `key`.

#### Use case

Today's `set_rctl` (0.9.0) is jail-scoped — alice can
exceed her aggregate quota by spawning multiple jails,
each below the per-jail cap. With `set_loginclass_rctl`,
the kernel enforces a sum across all of alice's jails:

```
# Pre-0.9.28: alice spawns 3 jails, each at 2G memoryuse.
# Total = 6G. Per-jail set_rctl can't catch this.

# 0.9.28: at provisioning time, set the umbrella once:
POST /api/v1/privops/set_loginclass_rctl
{"loginclass":"crate-1000","key":"memoryuse","value":"4G"}

# Now: alice spawns 3 jails. Kernel enforces 4G total
# regardless of how many jails she has.
```

The umbrella rule and per-jail rules apply simultaneously
— kernel takes the more restrictive of the two whenever
both fire.

### Wire-up

Same files as previous verb-expansion releases —
`privops_pure.{h,cpp}`, `privops_wire_pure.{h,cpp}`,
`privops_nv_pure.{h,cpp}`, `privops_client.h`,
`privops_client_pure.cpp`, `privops_handlers.{h,cpp}`. Two
new functions/cases per file.

`privops_pure.cpp` gains `#include "per_user_rctl_pure.h"`
to reuse `validateLoginclassName`.

### CLI wiring (intentionally none for 0.9.28)

The verbs are primitives — no automatic invocation from
`crate run` or other CLI commands. Operators wanting
umbrella rules call them directly (e.g., from a startup
script) or wait for **0.9.29** which will auto-apply
umbrella rules from `crated.conf` at jail-create time.

This split keeps 0.9.28 small and reviewable — pure verb
addition. Auto-application requires a config-schema decision
(per-key map vs structured spec) that's worth its own PR.

### Series state

CLI call-sites wired (12+ in total). All host-side verbs
needed for `crate run` exist. RCTL umbrella primitives now
exist; auto-application coming in 0.9.29.

### Tests

- 2 new ATF tests in `privops_pure_test`
  (`set_loginclass_rctl_validates`,
  `clear_loginclass_rctl_validates`) covering happy path
  + bad loginclass + bad key + out-of-range value.
- `verb_token_roundtrips_for_every_verb` updated.
- Suite: 1301 → **1303**.

### Files

`privops_pure.{h,cpp}`, `privops_wire_pure.{h,cpp}`,
`privops_nv_pure.{h,cpp}`, `privops_client.h`,
`privops_client_pure.cpp`, `privops_handlers.{h,cpp}`,
`tests/unit/privops_pure_test.cpp`, `cli/args.cpp`,
`CHANGELOG.md`.

---

## [0.9.27] — 2026-05-09

**Rootless track, per-user lease file path.** Twenty-eighth
0.9.x release. The IP-lease file (`network-leases.txt`)
moves from a single shared `/var/run/crate/` location to a
per-user `/var/run/crate/<uid>/` subtree when crated's
privops socket is detected.

### What lands

`lib/network_lease.cpp::effectivePath()` — lazily resolves
the lease file path on first use:

```cpp
const std::string &effectivePath() {
  static std::string cached;
  static bool computed = false;
  if (!computed) {
    if (g_pathOverridden) {
      cached = g_path;  // honour test override
    } else if (!PrivOpsClient::detectSocketPath().empty()) {
      cached = RuntimePathsPure::perUserRoot((uint32_t)::getuid())
             + "/network-leases.txt";
    } else {
      cached = g_path;  // legacy single-tenant
    }
    computed = true;
  }
  return cached;
}
```

All call sites (`openLocked`, `readAll`, `writeAllAtomic`,
`leasePath()`) replaced `g_path.c_str()` references with
`effectivePath().c_str()`. Same path for the entire process
lifetime; cache eliminates per-call detection overhead.

### Behavior

| Mode | Lease file path |
|------|-----------------|
| Legacy (no privops socket) | `/var/run/crate/network-leases.txt` |
| Rootless (socket detected) | `/var/run/crate/<uid>/network-leases.txt` |
| Test override (`setPathForTesting`) | the supplied path |

The 0.9.10 sub-CIDR allocator already gives each operator a
disjoint IP range. Combined with this per-user lease file,
**alice's `crate run` never reads or writes bob's leases**
— two operators can both run a jail named `web` simultaneously
without IP collision.

### Trade-offs

- **Lease file location lock-in at process start.** The path
  is computed once on first call to `effectivePath()` and
  cached for the lifetime of the process. If the operator
  starts/stops crated mid-`crate run`, the lease file
  remains where it was first resolved. Acceptable: `crate
  run` invocations are short-lived.
- **Migration of existing lease entries.** Operators with
  pre-0.9.27 deployments switching to rootless mode will
  see an empty per-user lease file at first; existing leases
  in the legacy path are not auto-imported. Documented in
  the migration doc; manual `crate clean` + `crate run`
  rebuilds them per-user.

### Series state

CLI call-sites wired:
- `crate retune` (0.9.15)
- `crate stop` (0.9.17)
- `crate run` ZFS attach + detach (0.9.18)
- `crate run` nullfs mounts 8 sites (0.9.19)
- `crate run` vnet moveToVnet 4 sites (0.9.20)
- `crate run` removeJail teardown (0.9.21)
- `crate run` createJail (0.9.22)
- `crate run` setUp + disableOffload 5 sites (0.9.23)
- `crate run` bridge add + del 2 sites (0.9.24)
- `crate run` setInetAddr (0.9.25)
- `crate run` createEpair 2 sites (0.9.26)
- **`crate run` lease file path → per-user under
  /var/run/crate/<uid>/ ← this release**

Remaining:
- 0.9.28 — RCTL umbrella application (uses 0.9.11
  loginclass to apply `loginclass:crate-<uid>:KEY:deny=...`
  rules at jail-create time)
- 0.9.29 — default flip (`rootless_per_user: true`
  becomes default in `crated.conf.sample`)
- 1.0.0 — setuid bit removed from `Makefile install`

### Tests

No new tests added — existing `network_lease`-using tests
continue to pass via the `g_pathOverridden` test-override
path (set by `setPathForTesting`). Suite stays at 1301.

### Files

- `lib/network_lease.cpp` — `#include "privops_client.h"` +
  `#include "runtime_paths_pure.h"` + `effectivePath()`
  helper + `g_pathOverridden` flag + 7 call-site updates
- `cli/args.cpp` — version `crate 0.9.27`
- `CHANGELOG.md` — entry

---

## [0.9.26] — 2026-05-09

**Rootless track, `create_epair` verb — first response-data
verb.** Twenty-seventh 0.9.x release. Wraps
`IfconfigOps::createEpair()`, which the kernel auto-assigns
the next free epair unit number for. The verb returns the
A/B iface names so the client can plumb them downstream.

### What lands

#### New privops verb

`create_epair` — no request fields. Response body shape:

```
{"created":true,"a":"epair17a","b":"epair17b"}
```

This is the first verb whose response carries non-trivial
data. Previously all verbs returned status + a confirmation
body the client could ignore. `create_epair` is different
because the operator NEEDS the assigned names to do the
next steps (move B-half into vnet, attach A-half to bridge).

#### Wire protocol

- Daemon handler: builds the JSON response via
  `formatCreateEpairSuccess(a, b)` →
  `{"created":true,"a":"<A>","b":"<B>"}`.
- Client (run_net.cpp): receives `Response.body` as JSON
  string, calls existing `PrivOpsWirePure::extractStringField`
  twice (once for `a`, once for `b`). No new JSON parser
  needed — extractStringField already handles top-level
  string fields (used by daemon-side parsers).

The libnv transport wraps the same JSON body in an nvlist
field as before — clients on either transport use the same
extraction code.

#### CLI wiring

`lib/run_net.cpp` gets `createEpairPrivopsOrLocal()` returning
`std::pair<std::string, std::string>`. Two call-sites
migrate (lines 239 / 518) — both `auto epairPair =
IfconfigOps::createEpair();` patterns.

### Trade-offs

- **JSON body extraction at the client.** Native nvlist
  responses (per-verb structured fields) would be cleaner
  for libnv transport but require refactoring 14 handlers
  to expose typed responses. Current JSON-in-nvlist shape
  ships today; future optimisation if motivated.
- **No retry on transient failures.** If `create_epair`
  succeeds on the daemon but the response is dropped
  (network issue, timeout), an orphan epair leaks. Same
  constraint as direct `IfconfigOps::createEpair()` — that
  pattern is unchanged.

### Series state

CLI call-sites wired:
- `crate retune` (0.9.15)
- `crate stop` (0.9.17)
- `crate run` ZFS attach + detach (0.9.18)
- `crate run` nullfs mounts 8 sites (0.9.19)
- `crate run` vnet moveToVnet 4 sites (0.9.20)
- `crate run` removeJail teardown (0.9.21)
- `crate run` createJail (0.9.22)
- `crate run` setUp + disableOffload 5 sites (0.9.23)
- `crate run` bridge add + del 2 sites (0.9.24)
- `crate run` setInetAddr (host-side epair-A) (0.9.25)
- **`crate run` createEpair (2 sites) → create_epair ← this release**

**Full host-side iface plumbing now coverable via privops.**
The 5 `IfconfigOps::*` ops `crate run` uses
(createEpair / disableOffload / setUp / setInetAddr /
bridgeAddMember) all have privops paths. With 0.9.22's
createJail and 0.9.21's removeJail, **`crate run` and
`crate stop` no longer need root for any privileged step
when the privops socket is detected** — the legacy setuid
fallback is now optional.

### Remaining

- 0.9.27 — `network_lease.cpp` per-user paths + RCTL
  umbrella application (uses 0.9.10 sub-CIDR + 0.9.11
  loginclass)
- 0.9.28 — default flip
- 1.0.0 — setuid removed

### Tests

- 1 new ATF test in `privops_pure_test`
  (`create_epair_no_fields_required`)
- 1 new ATF test in `privops_wire_pure_test`
  (`format_create_epair_response_extracts`) that locks down
  the response shape AND verifies it round-trips through the
  client's `extractStringField` extraction path
- `verb_token_roundtrips_for_every_verb` updated
- Suite: 1299 → **1301**

### Files

Same set as 0.9.23/0.9.24/0.9.25 plus
`tests/unit/privops_wire_pure_test.cpp`:
`privops_pure.{h,cpp}`, `privops_wire_pure.{h,cpp}`,
`privops_nv_pure.{h,cpp}`, `privops_client.h`,
`privops_client_pure.cpp`, `privops_handlers.{h,cpp}`,
`run_net.cpp`, `tests/unit/privops_pure_test.cpp`,
`tests/unit/privops_wire_pure_test.cpp`, `cli/args.cpp`,
`CHANGELOG.md`.

---

## [0.9.25] — 2026-05-09

**Rootless track, `set_iface_inet_addr` verb.** Twenty-sixth
0.9.x release. Third atomic iface verb. The host-side IPv4
assignment primitive used by `run_net.cpp::createEpair` to
configure the host-side epair-A end after the jail-side
epair-B is moved into the jail.

### What lands

#### New privops verb

`set_iface_inet_addr` — wraps `IfconfigOps::setInetAddr(iface,
addr, prefixLen)`. Three-arg shape:

| Field | Type | Notes |
|-------|------|-------|
| `ifname` | string | Iface name (validated via `validateIfaceName`) |
| `addr` | string | Bare IPv4 (no `/prefix`) |
| `prefix_len` | unsigned | 0..32 |

Validator reuses `validateIpv4Cidr` by reassembling
`addr + "/" + prefixLen` — cheaper than duplicating IPv4
octet logic.

#### Wire-up across the stack

Same files as 0.9.23 / 0.9.24 — `privops_pure`,
`privops_wire_pure`, `privops_nv_pure`, `privops_client`,
`privops_handlers`. One new function/case in each.

#### CLI wiring

`lib/run_net.cpp::createEpair` line 229 (was line 209
pre-0.9.24) now calls `setInetAddrPrivopsOrLocal(info.ifaceA,
info.ipA, 31)` instead of direct `IfconfigOps::setInetAddr`.
The /31 epair-A side gets its IP via privops when the socket
is detected.

### Series state

CLI call-sites wired:
- `crate retune` (0.9.15)
- `crate stop` (0.9.17)
- `crate run` ZFS attach + detach (0.9.18)
- `crate run` nullfs mounts 8 sites (0.9.19)
- `crate run` vnet moveToVnet 4 sites (0.9.20)
- `crate run` removeJail teardown (0.9.21)
- `crate run` createJail (0.9.22)
- `crate run` setUp + disableOffload 5 sites (0.9.23)
- `crate run` bridge add + del 2 sites (0.9.24)
- **`crate run` setInetAddr (host-side epair-A) → set_iface_inet_addr ← this release**

Remaining iface verbs:
- 0.9.26 — `create_epair` (first response-data verb — returns
  the epair pair names since the kernel auto-assigns them)
- 0.9.27 — `network_lease.cpp` per-user paths + RCTL umbrella
- 0.9.28 — default flip
- 1.0.0 — setuid removed

### Tests

1 new ATF test (`set_iface_inet_addr_minimal`) covering happy
path + 3 reject cases (bad iface, bad addr, out-of-range
prefix). `verb_token_roundtrips_for_every_verb` updated.
Suite: 1298 → **1299**.

### Files

Same set as 0.9.23/0.9.24: `privops_pure.{h,cpp}`,
`privops_wire_pure.{h,cpp}`, `privops_nv_pure.{h,cpp}`,
`privops_client.h`, `privops_client_pure.cpp`,
`privops_handlers.{h,cpp}`, `run_net.cpp`,
`tests/unit/privops_pure_test.cpp`, `cli/args.cpp`,
`CHANGELOG.md`.

---

## [0.9.24] — 2026-05-09

**Rootless track, bridge membership verbs.** Twenty-fifth
0.9.x release. Symmetric pair around `IfconfigOps::bridgeAddMember`
and `bridgeDelMember`.

### What lands

#### Two new privops verbs

- **`bridge_add_member`** — wraps `IfconfigOps::bridgeAddMember(bridge, member)`.
  Fields: `bridge`, `member` (both validated as iface names).
- **`bridge_del_member`** — symmetric remove.

Different shape from 0.9.23's verbs (2 args vs 1) but same
overall pattern. Validators delegate to existing
`validateIfaceName` for both fields.

#### Wire-up across the stack

Same files as 0.9.23 — `privops_pure`, `privops_wire_pure`,
`privops_nv_pure`, `privops_client`, `privops_handlers`. Each
gained two new functions / cases.

#### CLI wiring

`lib/run_net.cpp` gets two more file-static helpers
(`bridgeAddMemberPrivopsOrLocal`, `bridgeDelMemberPrivopsOrLocal`)
and 2 call-sites migrate:

| Site | Op |
|------|-----|
| `setupBridgeEpair` line 481 | `bridgeAddMember(bridgeIface, ifaceA)` |
| `destroyBridgeEpair` line 491 | `bridgeDelMember(bridgeIface, ifaceA)` |

`bridgeAddMember` is hard-fail (matches existing exception
behaviour). `bridgeDelMember` is soft-fail (matches RunAtEnd
teardown pattern from earlier releases — warn on error,
continue cleanup).

### Series state

CLI call-sites wired:
- `crate retune` (0.9.15)
- `crate stop` (0.9.17)
- `crate run` ZFS attach + detach (0.9.18)
- `crate run` nullfs mounts 8 sites (0.9.19)
- `crate run` vnet moveToVnet 4 sites (0.9.20)
- `crate run` removeJail teardown (0.9.21)
- `crate run` createJail (0.9.22)
- `crate run` setUp + disableOffload 5 sites (0.9.23)
- **`crate run` bridge add + del 2 sites → bridge_add_member / bridge_del_member ← this release**

Remaining iface verbs:
- 0.9.25 — `set_iface_inet_addr` (3-arg verb: iface + addr + prefix_len)
- 0.9.26 — `create_epair` (first response-data verb — returns the epair pair names)
- 0.9.27 — `network_lease.cpp` per-user paths + RCTL umbrella
- 0.9.28 — default flip
- 1.0.0 — setuid removed

### Tests

2 new ATF tests (`bridge_add_member_minimal`,
`bridge_del_member_minimal`) in `privops_pure_test`.
`verb_token_roundtrips_for_every_verb` updated to include
both new verbs. Suite: 1296 → **1298**.

### Files

Same set as 0.9.23: `privops_pure.{h,cpp}`,
`privops_wire_pure.{h,cpp}`, `privops_nv_pure.{h,cpp}`,
`privops_client.h`, `privops_client_pure.cpp`,
`privops_handlers.{h,cpp}`, `run_net.cpp`,
`tests/unit/privops_pure_test.cpp`, `cli/args.cpp`,
`CHANGELOG.md`.

---

## [0.9.23] — 2026-05-09

**Rootless track, atomic single-iface verbs.** Twenty-fourth
0.9.x release. **First verb-set expansion since 0.9.0** —
previously the 14-verb taxonomy was treated as frozen, but
the `crate run` host-side bridge plumbing has primitives
(`setUp`, `disableOffload`) that don't compose well with
the existing `configure_iface` composite verb.

### What lands

#### Two new privops verbs

- **`set_iface_up`** — wraps `IfconfigOps::setUp(ifname)`.
  Single string arg; idempotent (already-up succeeds).
- **`disable_iface_offload`** — wraps
  `IfconfigOps::disableOffload(ifname)`. Same shape; the
  FreeBSD 15 checksum-offload workaround.

Why these two together: same shape (1 ifname, no
response data), called as a sibling pair in
`run_net.cpp::setupBridgeEpair`, and small enough that
splitting into separate releases would be unhelpful.

#### Wire-up across the stack

- `lib/privops_pure.{h,cpp}` — `Verb::SetIfaceUp`,
  `Verb::DisableIfaceOffload` + request structs +
  validators (delegate to existing `validateIfaceName`)
- `lib/privops_wire_pure.{h,cpp}` — JSON parsers +
  `formatSetIfaceUpSuccess` / `formatDisableIfaceOffloadSuccess`
  builders + dispatcher cases
- `lib/privops_nv_pure.{h,cpp}` — nv parsers (FieldMap)
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` —
  `buildSetIfaceUp` / `buildDisableIfaceOffload`
- `daemon/privops_handlers.{h,cpp}` —
  `handleSetIfaceUp` / `handleDisableIfaceOffload` +
  dispatcher cases (HTTP + libnv transports)

#### CLI wiring

`lib/run_net.cpp` gets two new file-static helpers
(`setUpPrivopsOrLocal`, `disableOffloadPrivopsOrLocal`)
mirroring the 0.9.20 `moveToVnetPrivopsOrLocal` pattern.
Five call-sites are migrated:

| Site | Op |
|------|-----|
| `createEpair` line 160 | disableOffload(ifaceA) |
| `createEpair` line 161 | disableOffload(ifaceB) |
| `setupBridgeEpair` line 436 | disableOffload(ifaceA) |
| `setupBridgeEpair` line 437 | disableOffload(ifaceB) |
| `setupBridgeEpair` line 440 | setUp(ifaceA) |

### Why expand the verb set

The `configure_iface` composite verb (0.9.6) bundles
move + IP/MAC config + bridge attach. It assumes a
spec-driven "give me everything at once" usage. The
`run_net.cpp` orchestration is streaming — interleave
IfconfigOps calls with state-tracking and other ops.
For that pattern, atomic verbs match better. The
0.9.0 taxonomy contract isn't broken; new verbs append
to the closed set.

### Trade-offs

- **No rollback** of either op. The handler succeeds or
  fails the entire op atomically. setUp + disableOffload
  are themselves idempotent, so retry-on-failure works.
- **Other host-side IfconfigOps still need root.**
  `bridgeAddMember`, `setInetAddr`, `createEpair` haven't
  got matching verbs yet. 0.9.24 plan: `bridge_add_member`
  + `set_iface_inet_addr`. 0.9.25: `create_epair` (returns
  pair names — first verb with non-trivial response data).

### Series state

CLI call-sites wired:
- `crate retune` → set_rctl / clear_rctl (0.9.15)
- `crate stop` → destroy_jail (0.9.17)
- `crate run` ZFS attach + detach → attach_zfs / detach_zfs (0.9.18)
- `crate run` nullfs mounts (8 sites) → mount_nullfs (0.9.19)
- `crate run` vnet moveToVnet (4 sites) → configure_iface move-only (0.9.20)
- `crate run` removeJail teardown → destroy_jail (0.9.21)
- `crate run` createJail → create_jail (0.9.22)
- **`crate run` setUp + disableOffload (5 sites) → set_iface_up / disable_iface_offload ← this release**

Remaining:
- 0.9.24 — `bridge_add_member` + `set_iface_inet_addr` verbs
- 0.9.25 — `create_epair` (first response-data verb)
- 0.9.26 — `network_lease.cpp` per-user paths + RCTL umbrella
- 0.9.27 — default flip
- 1.0.0 — setuid removed

### Tests

2 new ATF tests (`set_iface_up_minimal`,
`disable_iface_offload_minimal`) in privops_pure_test.
`verb_token_roundtrips_for_every_verb` updated to include
the 2 new verbs (catches future enum-add-without-mapping).
Suite: 1294 → **1296**.

### Files

- `lib/privops_pure.{h,cpp}` — verb enum + structs + validators
- `lib/privops_wire_pure.{h,cpp}` — JSON parsers + format builders
- `lib/privops_nv_pure.{h,cpp}` — nv parsers
- `lib/privops_client.h` + `lib/privops_client_pure.cpp` — builders
- `daemon/privops_handlers.{h,cpp}` — handlers + dispatcher cases
- `lib/run_net.cpp` — 2 new helpers + 5 call-site replacements
- `tests/unit/privops_pure_test.cpp` — 2 new tests
- `cli/args.cpp` — version `crate 0.9.23`
- `CHANGELOG.md` — entry

---

## [0.9.22] — 2026-05-09

**Rootless track, `createJail` via privops.** Twenty-third
0.9.x release. Seventh CLI call-site, fifth inside `crate
run` — and the **last major chunk** of `crate run` jail
lifecycle to land.

### What lands

`lib/run_jail.cpp::createJail` now privops-aware:

```cpp
JailInfo createJail(const Spec &spec, const std::string &jailPath,
                    const std::string &jailName, bool logProgress) {
  // ... build optAllowMlock etc. (same as before) ...

  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    std::ostringstream params;
    params << "allow.raw_sockets=" << optRawSockets
           << " allow.socket_af=" << optNet
           // ... all 9 allow.* + enforce_statfs ...
           ;
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildCreateJail(jailName, jailPath,
                                        Util::gethostname(),
                                        /*vnet=*/true,
                                        params.str()));
    // error handling
    auto jail = JailQuery::getJailByName(jailName);
    info.jid = jail->jid;
    return info;
  }
  // Legacy jail_setv() path unchanged
}
```

The signature gained a `jailName` parameter — caller
(`run.cpp`) passes `jailXname` which is `<nameComponent>_pid<PID>`
(unique per `crate run` invocation, well-formed for the
privops `validateJailName`).

### Design choice: pack into `parameters`

Of the two options from 0.9.21's CHANGELOG —
"pack into parameters string" vs "extend the verb" — went
with **option 1** (parameters packing). Reasoning:

- **No verb shape change.** `CreateJailReq` from 0.9.0 stays
  stable. The taxonomy contract is preserved.
- **`parameters` is operator-supplied free text already** — it
  already accepts arbitrary `jail.conf` fragments. Spec-derived
  flags fit that model naturally.
- **Spec values are constant alphabet** (`true` / `false` /
  `0` / `1` / `2`) — no risk of shell metas slipping past
  `validateRuleText`.

### Trade-offs

1. **JID fetched via post-create query.** The verb response
   doesn't include the jid (it returns success bool + name).
   We resolve via `JailQuery::getJailByName(jailName)`. Tiny
   race window if something destroys the jail between create
   and query; acceptable for crate-controlled flow. A future
   verb response extension (return the jid) closes this.
2. **No `JAIL_OWN_DESC` fd-based teardown via privops.** The
   FreeBSD 15 fd-teardown path needs the descriptor returned
   by `jail_setv()`. Privops verb returns nothing of the sort.
   Falls back to jid-based `jail_remove` from 0.9.21's
   `removeJail` privops route. Loses the
   exit-after-fd-close race-safety of the libjail path on
   FreeBSD 15+, but matches the CLI `jail -r NAME` semantics.
3. **No fallback on privops error.** Unlike 0.9.21's
   `removeJail`, createJail fails hard on privops error
   (no `jail_setv` fallback). Reason: a partial-failure
   scenario where privops fails mid-create then libjail
   creates a duplicate would be worse than just failing.
   Operators can rerun with `unset CRATE_PRIVOPS_SOCKET` to
   force legacy.

### Series state

CLI call-sites wired:
- `crate retune` → set_rctl / clear_rctl (0.9.15)
- `crate stop` → destroy_jail (0.9.17)
- `crate run` ZFS attach + detach → attach_zfs / detach_zfs (0.9.18)
- `crate run` nullfs mounts (8 sites) → mount_nullfs (0.9.19)
- `crate run` vnet moveToVnet (4 sites) → configure_iface move-only (0.9.20)
- `crate run` removeJail (RunAtEnd) → destroy_jail (0.9.21)
- **`crate run` createJail → create_jail ← this release**

Remaining:
- 0.9.23 — additional iface verbs (createEpair / bridgeAddMember /
  setUp / disableOffload / setInetAddr) for full rootless
  `crate run` coverage. Without these, rootless mode still
  needs root for the host-side bridge plumbing in `setupBridgeEpair`.
- 0.9.24 — `network_lease.cpp` per-user paths + RCTL umbrella
  application (uses 0.9.10 sub-CIDR + 0.9.11 loginclass)
- 0.9.25 — default flip
- 1.0.0 — setuid removed

### Tests

No new tests. Suite stays at 1294. Wire path needs
integration test infrastructure (real `crated`).

### Files

- `lib/run_jail.h` — `createJail` signature gains `jailName`
- `lib/run_jail.cpp::createJail` — privops route + legacy
  `jail_setv()` fallback path unchanged
- `lib/run.cpp` — caller passes `jailXname`
- `cli/args.cpp` — version `crate 0.9.22`
- `CHANGELOG.md` — entry

---

## [0.9.21] — 2026-05-09

**Rootless track, `removeJail` via privops.** Twenty-second
0.9.x release. Sixth CLI call-site through privops, fourth
inside `crate run` (the teardown side).

### What lands

`lib/run_jail.cpp::removeJail` — called during `crate run`
error rollback / `RunAtEnd` teardown. Now privops-aware:

```cpp
void removeJail(const JailInfo &info) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildDestroyJail(std::to_string(info.jid), false));
    if (resp.transportError.empty() && resp.status < 400) {
      // close jailFd if FreeBSD 15 path was used
      return;
    }
    // Fall through with warning — better to try legacy than leak
  }
  // Legacy jail_remove_jd / jail_remove path (unchanged)
}
```

The `name` field passed to `destroy_jail` is
`std::to_string(info.jid)`. The kernel auto-names jails with
their jid string when no explicit `name=` is given to
`jail_setv` — so `jail -r 12345` works for jails created by
the existing `crate run` flow.

### Why not `createJail` too?

`run_jail.cpp::createJail` calls `jail_setv()` (libjail) with
~12 spec-derived `allow.*` / `enforce_statfs` parameters.
Privops `create_jail` verb has only `name`, `path`,
`hostname`, `vnet`, `parameters` (string). The verb's design
assumed CLI-style use; the kernel-API style of `crate run`
needs richer params.

Two options for closing the gap:

1. **Pack params into `parameters`** — string-flatten the 12
   `allow.*=true|false` fields into a space-separated
   string. Requires no verb shape change. Limitation:
   `parameters` is single-line, validated for shell metas.
   Spec values are all `true`/`false`/`0`/`1`/`2`, so safe.
2. **Extend the verb** — add 12 new fields to
   `CreateJailReq`. Cleaner shape, but breaks the
   "stable verb taxonomy from 0.9.0" contract.

Both options are live design discussions for **0.9.22**.
0.9.21 ships only the teardown side (which is unambiguous —
`destroy_jail` already accepts everything we need).

### Behavior on privops failure

If the privops call fails (transport error or 4xx/5xx), the
handler **falls through to the legacy `jail_remove_jd` /
`jail_remove` libjail call** with a yellow warning to stderr.
Better to leak a libjail call than leave a stuck jail
registered.

### Series state

CLI call-sites wired:
- `crate retune --rctl` / `--clear` → set_rctl / clear_rctl (0.9.15)
- `crate stop` (force-remove) → destroy_jail (0.9.17)
- `crate run` ZFS attach + detach → attach_zfs / detach_zfs (0.9.18)
- `crate run` nullfs mounts (8 sites, auto-routed via Mount class) → mount_nullfs (0.9.19)
- `crate run` vnet moveToVnet (4 sites) → configure_iface move-only (0.9.20)
- **`crate run` removeJail (RunAtEnd teardown) → destroy_jail ← this release**

Remaining run-chain:
- 0.9.22 — `run_jail.cpp::createJail` wiring (decide on
  parameters-string vs verb-extension first)
- 0.9.23 — additional iface verbs (createEpair / bridgeAddMember /
  setUp / disableOffload / setInetAddr) for full rootless
  `crate run` coverage
- 0.9.24 — `network_lease.cpp` per-user paths + RCTL umbrella
- 0.9.25 — default flip
- 1.0.0 — setuid removed

### Tests

No new tests. Suite stays at 1294. Wire path needs
integration test infrastructure (real `crated`).

### Files

- `lib/run_jail.cpp::removeJail` — privops route + libjail
  fallback
- `cli/args.cpp` — version `crate 0.9.21`
- `CHANGELOG.md` — entry

---

## [0.9.20] — 2026-05-09

**Rootless track, vnet `moveToVnet` via privops + handler
move-only mode.** Twenty-first 0.9.x release. Fifth CLI
call-site (4 actual call points in `lib/run_net.cpp`) routed
through privops, third inside `crate run`.

### Daemon-side (handler change)

`Crated::handleConfigureIface` (added 0.9.6) used to
unconditionally `jexec ifconfig <iface> up` after the move +
optional IP/MAC config. 0.9.20 makes the `up` step
**conditional** on at least one of `ipv4_cidr` / `ipv6_cidr` /
`mac_addr` having been set.

This is the key enabler: a bare-bones `configure_iface`
request with all optional fields empty becomes equivalent to
a plain `IfconfigOps::moveToVnet(iface, jid)` call — no `up`
side-effect. Downstream `configureDhcp` / `configureStaticIp`
in `run_net.cpp` keep working unchanged because they manage
their own `up`/`inet`/`route` sequence inside the jail.

### Client-side wiring

`lib/run_net.cpp` gets a new file-static helper:

```cpp
static void moveToVnetPrivopsOrLocal(const std::string &iface, int jid) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildConfigureIface(jid, iface,
            "", "", "", ""));  // all optional fields empty -> move-only
    if (!resp.transportError.empty()) ERR2(...)
    if (resp.status >= 400) ERR2(...)
    return;
  }
  IfconfigOps::moveToVnet(iface, jid);
}
```

All 4 `IfconfigOps::moveToVnet` call sites in `run_net.cpp`
now use this wrapper:

| Site | Mode |
|------|------|
| `createEpair` (bridge mode) | epair-B → jail |
| passthrough mode line ~315 | host iface → jail |
| netgraph mode line ~376 | netgraph iface → jail |
| `setupBridgeEpair` line ~410 | epair-B → jail (bridge variant) |

### Trade-offs

- **Other IfconfigOps still need root.** `bridgeAddMember`,
  `disableOffload`, `setUp`, `setInetAddr`, `createEpair` —
  all of these are still called directly in `run_net.cpp` and
  need setuid until matching verbs land. 0.9.20 wires only the
  **vnet move** step. Operators in pure-rootless mode still
  need additional work; the existing setuid path keeps them
  functional today.
- **Why not bundle all the steps into one privops call?** The
  `configure_iface` verb is shaped for the spec-driven case
  (operator gives jid + iface + all fields → daemon does
  everything). The streaming-orchestration shape that
  `run_net.cpp` uses (createEpair → multiple Ops →
  moveToVnet → in-jail config) doesn't fit one verb cleanly.
  Future verbs (`create_epair`, `bridge_add_member`,
  `disable_offload`, `set_up`) plug the remaining gaps.

### Series state

CLI call-sites wired:
- `crate retune --rctl` / `--clear` → set_rctl / clear_rctl (0.9.15)
- `crate stop` → destroy_jail (0.9.17)
- `crate run` ZFS attach + detach → attach_zfs / detach_zfs (0.9.18)
- `crate run` nullfs mounts (8 sites) → mount_nullfs (0.9.19)
- **`crate run` vnet moveToVnet (4 sites) → configure_iface (move-only mode) ← this release**

Remaining run-chain:
- 0.9.21 — `create_jail` (the inner `jail -c`, last
  major chunk)
- 0.9.22 — `network_lease.cpp` per-user paths + RCTL
  umbrella application
- 0.9.23 — additional iface verbs (createEpair / bridgeAddMember
  / setUp / disableOffload / setInetAddr) for full
  rootless `crate run` coverage
- 0.9.24 — default flip
- 1.0.0 — setuid removed

### Tests

No new tests. Suite stays at 1294. Wire path needs
integration test infrastructure (real `crated`).

### Files

- `daemon/privops_handlers.cpp::handleConfigureIface` —
  conditional `up` step (anyConfig flag)
- `lib/run_net.cpp` — `moveToVnetPrivopsOrLocal` helper +
  4 call-site replacements
- `cli/args.cpp` — version `crate 0.9.20`
- `CHANGELOG.md` — entry

---

## [0.9.19] — 2026-05-09

**Rootless track, nullfs mounts via privops.** Twentieth 0.9.x
release. Fourth CLI call-site through privops, second
inside `crate run`.

### What lands

`lib/mount.{h,cpp}` — the `Mount` class gains privops awareness:

- Constructor detects the privops socket once via
  `PrivOpsClient::detectSocketPath()` **only when fstype is
  "nullfs"** (devfs and unionfs lack matching verbs).
- `mount()` — if the cached socket is non-empty, sends a
  `mount_nullfs` privops request (with `read_only` derived
  from `MNT_RDONLY` flag); else nmount(2). Hard error on
  failure (matches existing `ERR`).
- `unmount()` — symmetric. Soft-fail / hard-fail behaviour
  preserved (the `doThrow` parameter still gates whether
  failure raises or warns).

### Coverage

All 8 nullfs `Mount` construction sites in the codebase get
auto-routing for free — **no call-site changes needed**:

- `lib/run.cpp:1569,1603,1614` — file-share binds for the
  jail's spec-declared shares
- `lib/run_gui.cpp:315,656` — X11 socket bind for `gui:`
- `lib/run_gui.cpp:725,768` — Wayland socket / pipewire bind
- `lib/run_gui.cpp:814` — PulseAudio socket bind

### Trade-offs

- **MNT_IGNORE flag dropped on the privops path.** The
  daemon's `mount_nullfs` verb doesn't carry arbitrary
  mount flags. Operators using privops mode see the nullfs
  mounts in `mount(8)` output. A future verb extension can
  pass `MNT_IGNORE` through; documented as accepted.
- **Detection at construction, not mount().** A Mount object
  built before the daemon's socket appeared (or vice versa)
  uses whatever path was correct at construction time. In
  practice all `Mount` lifetimes are short (few-second
  startup window for a `crate run` invocation), so this is
  not a real concern.
- **Other fstypes unchanged.** `Mount("devfs", ...)` and
  `Mount("unionfs", ...)` continue using nmount(2). The
  privops verb taxonomy from 0.9.0 covers nullfs only;
  expansion is a future track.

### Series state

CLI call-sites wired:
- `crate retune --rctl` / `--clear` → set_rctl / clear_rctl (0.9.15)
- `crate stop` (force-remove) → destroy_jail (0.9.17)
- `crate run` ZFS attach + detach → attach_zfs / detach_zfs (0.9.18)
- **`crate run` nullfs mounts (8 sites) → mount_nullfs / unmount_nullfs ← this release**

Remaining run-chain:
- 0.9.20 — `configure_iface` (`lib/run_net.cpp` vnet plumbing)
- 0.9.21 — `create_jail` (the inner `jail -c`, last)
- 0.9.22 — per-user lease paths + RCTL umbrella
- 0.9.23 — default flip
- 1.0.0 — setuid removed

### Tests

No new tests. Suite stays at 1294. Wire path needs
integration test infrastructure (real `crated`) — landing
post-1.0.0.

### Files

- `lib/mount.{h,cpp}` — privops-aware mount/unmount; legacy
  nmount(2) path unchanged
- `cli/args.cpp` — version `crate 0.9.19`
- `CHANGELOG.md` — entry

---

## [0.9.18] — 2026-05-09

**Rootless track, `crate run` ZFS attach via privops.**
Nineteenth 0.9.x release. Third CLI call-site delegated to
`crated`. The first call-site inside `crate run` itself.

### What lands

`lib/run_jail.cpp::attachZfsDatasets` — wires both the attach
(at jail-create time) and the detach (in the `RunAtEnd`
teardown lambda) through privops when the socket is available:

- **Socket present:** `PrivOpsClient::sendRequest(socket,
  buildAttachZfs(jid, dataset))` per dataset. Teardown
  mirrors with `buildDetachZfs`. Daemon's `handleAttachZfs` /
  `handleDetachZfs` (0.9.4) call `ZfsOps::jailDataset` /
  `unjailDataset` as root.
- **Socket absent:** existing `ZfsOps::jailDataset(jid, ds)` /
  `unjailDataset` direct calls run unchanged. Legacy
  setuid-prod is byte-identical.

Attach errors are HARD: `crate run` aborts with the privops
error (`ERR2`) — same semantics as the existing
`ZfsOps::jailDataset` throwing on failure. **Detach errors
are SOFT** (logged, not fatal) — matches how `RunAtEnd`
handles teardown today; a half-removed jail with detached
datasets is less bad than a stuck `crate run -d` that won't
exit.

### Why ZFS attach first

Of the four `crate run` privileged operations
(`create_jail`, `attach_zfs`, `mount_nullfs`, `configure_iface`),
ZFS attach has the smallest blast radius:

- One call site (`run_jail.cpp::attachZfsDatasets`)
- Both directions (attach + detach) wired in one PR
- Spec field (`zfsDatasets`) is opt-in — operators not using
  this feature see zero behaviour change
- The verb already has full handler coverage from 0.9.4

`mount_nullfs` is the next candidate (file-share binds), then
`configure_iface` (vnet plumbing — most complex), then
`create_jail` itself (which depends on the previous three
having moved through privops first, so the rootless-`crate
run` flow doesn't need root for any step).

### Series state

CLI call-sites wired:
- `crate retune --rctl` / `--clear` → set_rctl / clear_rctl (0.9.15)
- `crate stop` (force-remove) → destroy_jail (0.9.17)
- **`crate run` ZFS attach + detach → attach_zfs / detach_zfs ← this release**

Remaining `crate run` chain:
- 0.9.19 — `mount_nullfs` (lib/run.cpp share/bind sites)
- 0.9.20 — `configure_iface` (lib/run_net.cpp vnet plumbing)
- 0.9.21 — `create_jail` (the inner `jail -c` itself, last)
- 0.9.22 — `network_lease.cpp` per-user paths + RCTL umbrella
- 0.9.23 — default flip
- 1.0.0 — setuid removed

### Tests

No new tests — wire path needs integration (real `crated`).
Suite stays at 1294. Existing privops_client builders +
nv_pure round-trips already cover the request shape.

### Files

- `lib/run_jail.cpp` — privops-aware attach/detach in
  `attachZfsDatasets`; legacy `ZfsOps::jailDataset` path
  unchanged
- `cli/args.cpp` — version `crate 0.9.18`
- `CHANGELOG.md` — entry

---

## [0.9.17] — 2026-05-09

**Rootless track, `crate stop` wired to privops.** Eighteenth
0.9.x release. Second CLI call-site (after `crate retune` in
0.9.15) actually delegates a privileged operation to `crated`
when the libnv socket is available.

### What lands

`lib/lifecycle.cpp::stopCommand` — the post-SIGKILL "remove
the jail if it's still around" step at line ~401:

- **Socket present:** `PrivOpsClient::sendRequest(socket,
  buildDestroyJail(jail->name, false))`. Daemon's
  `handleDestroyJail` runs `jail -r NAME` as root.
- **Socket absent:** existing `Util::execCommand({jail, -r,
  jid})` path runs unchanged. Legacy single-tenant
  deployments keep working byte-identically.

Soft-fail semantics preserved: if the privops call returns
4xx/5xx (e.g. jail already gone, race with another stop),
the warning is logged but `crate stop` still reports success
— same as the pre-0.9.17 `try/catch{...}` swallowed exec
errors.

### Why the force-remove path specifically

`crate stop` has two phases:

1. Graceful — send signal to PID 1 inside the jail, wait up
   to `--timeout` seconds for processes to exit. If exit
   detected, return success. **No `jail` invocation.**
2. Force — SIGKILL inside the jail, then `jail -r` to
   remove the registration. **The privops-routed step.**

Phase 1 doesn't need privops (operator-side `kill(1)` via
jexec is already root-effective on the live setuid path,
and on rootless will route through future `kill_in_jail`
verb when added). Phase 2 is the actual `jail(8)` call —
that's what 0.9.7's `destroy_jail` verb was built for.

### Tests

No new tests. Suite stays at 1294 (FreeBSD CI flow already
covers the privops_client builders + nv parser round-trip
from 0.9.14-0.9.16). The wire path itself needs an
integration test booting a real `crated` — that lands when
the integration test infrastructure does (post-1.0.0).

### Series state

- 14/14 verbs handled
- HTTP transport ✅, libnv transport ✅
- CLI call-sites wired:
  - `crate retune --rctl` → `set_rctl` (0.9.15)
  - `crate retune --clear` → `clear_rctl` (0.9.15)
  - **`crate stop` → `destroy_jail` ← this release**
- 0.9.18 — `crate run` (the heavy lifter — `create_jail` +
  `attach_zfs` + `mount_nullfs` + `configure_iface` chain)
- 0.9.19 — `network_lease.cpp` per-user paths + RCTL
  umbrella application
- 0.9.20 — default flip
- 1.0.0 — setuid removed

### Files

- `lib/lifecycle.cpp` — `#include "privops_client.h"` + the
  privops-aware fork in the force-remove block; legacy path
  unchanged
- `cli/args.cpp` — version `crate 0.9.17`
- `CHANGELOG.md` — entry

---

## [0.9.16] — 2026-05-09

**Hotfix.** Fixes FreeBSD CI failure introduced by 0.9.15 + LXQt
nested example multi-instance docfix.

### FreeBSD CI failure (root cause)

0.9.15 added `lib/privops_client.cpp` to BOTH `LIB_SRCS` and
`TEST_LINK_SRCS`. The file's `#ifdef __FreeBSD__` branch calls
`nvlist_send` / `nvlist_recv` / `nvlist_create` etc. from
`<sys/nv.h>`. On the lite CI's `gmake build-unit-tests` step,
every test binary's link line picks up `lib/privops_client.o`
via `TEST_LINK_OBJS` — and on FreeBSD 14.2 those libnv symbols
aren't satisfied without the right link recipe.

Linux unit tests passed because the file's `#else` branch has
no libnv refs. The 0.9.14 daemon-side `daemon/privops_listener.cpp`
also uses libnv but is `DAEMON_SRCS`-only — never compiled by
the lite CI's `build-unit-tests` step — so 0.9.14 passed.

### Fix

Split `lib/privops_client.cpp` along the pure / wire boundary:

- **`lib/privops_client_pure.cpp`** (new) — 14 verb builders +
  `detectSocketPath()` + stringification helpers. **No libnv
  references.** Goes into `LIB_SRCS` AND `TEST_LINK_SRCS`.
  Tests still get the builders for round-trip verification.
- **`lib/privops_client.cpp`** (slimmed down) — `sendRequest()`
  only: FreeBSD libnv impl + Linux stub. **`LIB_SRCS`-only;
  removed from `TEST_LINK_SRCS`.** No libnv leakage into test
  binaries.

The two `send_returns_transport_error_*` tests from 0.9.15 were
dropped — they exercised early-return branches uninteresting on
their own, and the wire path needs an integration test booting a
real `crated`. Suite count goes 1296 → 1294 (−2 dropped tests,
+0 net changes elsewhere).

### LXQt nested multi-instance docfix

`examples/lxqt-desktop-nested.yml` was shipped in 0.8.49 with a
multi-instance workflow comment that wouldn't actually work as
written:

```sh
# OLD (broken — second iteration would collide on jail name)
for i in 1 2 3 4; do crate run -f lxqt-desktop-nested.crate & done
```

Each `crate run` without `--name` derives the jail name from
the `.crate` archive — so all four instances competed for the
same name. Updated to the correct form:

```sh
# NEW
crate create -s lxqt-desktop-nested.yml         # builds .crate
for i in 1 2 3 4; do
  crate run --name lxqt-$i -f lxqt-desktop-nested.crate &
done
crate gui tile
```

Plus a clarifying paragraph that `GuiRegistry` (0.7.19+)
auto-allocates a unique `DISPLAY` per instance so the four
Xephyr windows don't clash.

### Examples audit (per-user request)

Spot-checked the other 53 examples. **Nothing else is broken
by 0.9.x.** The 0.9.x track is entirely daemon-side
(`daemon/privops_*`, `daemon/audit_per_user`,
`daemon/config.h` additions) plus pure helpers in `lib/`.
`lib/spec.cpp` (the spec parser) and `lib/validate_pure.cpp`
were not touched, so existing example specs validate
identically to 0.8.49.

The four LXQt examples (`lxqt-desktop.yml`,
`lxqt-desktop-nested.yml`, `lxqt-minimal.yml`,
`lxqt-wayland.yml`) all parse cleanly: `gui.mode: auto |
nested | headless | wayland` are valid (since 0.8.46);
`options: [net, x11, gl, video]` enum values are in
`allOptionsLst`; `limits: { memoryuse, pcpu, maxproc }` keys
are in `RetunePure::validateRctlKey`'s whitelist.

### Files

- `lib/privops_client_pure.cpp` (new — pure half)
- `lib/privops_client.cpp` (slimmed — wire half only)
- `tests/unit/privops_client_pure_test.cpp` — dropped 2 send
  tests; 17 builder/round-trip/detection tests remain
- `examples/lxqt-desktop-nested.yml` — multi-instance docfix
- `Makefile` — `_pure` to TEST_LINK_SRCS, wire file LIB_SRCS-only
- `cli/args.cpp` — version `crate 0.9.16`

### Series state

No functional change beyond the CI/docs fix. Series unchanged:

- 14/14 verbs handled
- HTTP transport (0.9.1) ✅, libnv transport (0.9.14) ✅
- `crate retune` wired to libnv (0.9.15) ✅
- 0.9.17 — wire `crate run` lifecycle commands
- 0.9.18 — `network_lease.cpp` per-user paths + RCTL umbrella
- 0.9.19 — default flip
- 1.0.0 — setuid removed

---

## [0.9.15] — 2026-05-09

**Rootless track, client-side libnv wiring.** Sixteenth 0.9.x
release. First call site in `crate(1)` actually delegates a
privileged operation to `crated` over the libnv socket from
0.9.14 — instead of doing it itself with the setuid bit.

`crate retune` is the first CLI command wired up. `set_rctl` /
`clear_rctl` round-trip end-to-end:

```
crate retune --rctl pcpu=20 myjail
                │
                ├─ detect privops socket (env var or
                │  /var/run/crate/crated-privops.sock)
                │
                ├─ socket present:
                │    build SetRctlReq FieldMap
                │    nvlist_send → crated listener
                │    listener: getpeereid(connFd) → uid
                │    dispatchPrivOpFromMap → handleSetRctl
                │    rctl(8) runs as root inside crated
                │    nvlist_send response → client
                │    client: 200 = success, 4xx/5xx = error
                │
                └─ socket absent (legacy):
                     Util::execCommand({rctl, -a, ...})
                     (existing setuid-style path, unchanged)
```

### What lands

#### Client library

`lib/privops_client.{h,cpp}`:

- `detectSocketPath()` — `$CRATE_PRIVOPS_SOCKET` env var takes
  priority; else `/var/run/crate/crated-privops.sock` if it
  exists as a socket; else `""` = legacy fallback
- 14 pure builders (`buildSetRctl`, `buildCreateJail`, etc.)
  emitting `PrivOpsNvPure::FieldMap` requests — one per verb,
  ready to hand to `sendRequest`
- `sendRequest(socketPath, fields) -> Response{status, body,
  transportError}` — opens AF_UNIX, packs FieldMap to nvlist,
  `nvlist_send`, `nvlist_recv`, parses status + body, closes.
  FreeBSD-only; Linux dev build returns `transportError =
  "libnv unavailable"`.

The 14 pure builders are dual-purpose:
1. Production callers (`lib/retune.cpp`) build a request and
   pass to `sendRequest`.
2. Tests round-trip them through `PrivOpsNvPure::parseXxx` —
   the daemon-side parsers from 0.9.14. If a future verb
   change drifts client and daemon apart, the round-trip test
   fires.

#### `crate retune` wiring

`lib/retune.cpp` calls `detectSocketPath()` once at the top of
the command. If the socket is present:

- **`--rctl key=val`** → `set_rctl` verb via libnv. 4xx/5xx
  responses become `ERR()` (operator-visible failure).
- **`--clear key`** → `clear_rctl` verb via libnv. Soft-fail
  preserved — non-200 logged as warning, command continues
  (matches existing `rctl(8)` exec behaviour where clearing a
  non-existent rule is graceful).

Socket absent: existing `Util::execCommand(rctl ...)` path
runs unchanged. Legacy single-tenant deployments keep working
byte-identically.

Operators flip on rootless behaviour by:
1. Configuring `crated.conf`: `privops_socket: ...` (0.9.14)
2. Restarting crated
3. (`crate(1)` auto-detects via well-known path; no client-side
   config needed)

### Tests

19 new ATF tests in `privops_client_pure_test.cpp`:

- All 14 builders: shape + field set assertion
- Optional-field handling: empty fields are present-but-empty
  (constant wire shape for round-tripping)
- 3 round-trip tests: builder output → `PrivOpsNvPure::parseXxx`
  → typed request struct (`set_rctl`, `create_jail`,
  `configure_iface`) — catches client/daemon divergence
- `detect_uses_env_var_when_set` / `_empty_when_no_env_no_default`
  / `_empty_env_treated_as_unset` — detection logic
- `send_returns_transport_error_when_no_socket` /
  `_when_unreachable` — transport error reporting

Suite: 1277 → **1296**, all passing.

### Series state

- Verb handlers: 14/14 ✅
- Wire transports: HTTP (0.9.1) ✅, libnv (0.9.14) ✅
- Per-user namespacing (0.9.8–0.9.13) ✅
- **0.9.15 — client-side libnv wiring (`crate retune` first) ← this release**
- 0.9.16 — wire `crate run` / `crate stop` / `crate destroy`
  to libnv (`create_jail` / `destroy_jail` + lifecycle
  ZFS / mount / iface verbs)
- 0.9.17 — `network_lease.cpp` per-user paths,
  RCTL umbrella application
- 0.9.18 — default flip
- 1.0.0 — setuid removed

### Files

- `lib/privops_client.{h,cpp}` (new)
- `tests/unit/privops_client_pure_test.cpp` (new)
- `lib/retune.cpp` — privops-aware delegation; legacy path
  unchanged
- `Makefile`, `tests/unit/Kyuafile`, `.gitignore` — wired
- `cli/args.cpp` — version `crate 0.9.15`

---

## [0.9.14] — 2026-05-09

**Rootless track, libnv unix-socket transport.** Fifteenth 0.9.x
release. The first release that solves uid plumbing without
forking cpp-httplib or proxying HTTP over a Unix socket.

### Architectural correction

0.9.0–0.9.13 added an HTTP/JSON privops surface
(`POST /api/v1/privops/:verb`) via cpp-httplib. Good for remote
clients (hub multi-host, CI), but cpp-httplib doesn't expose the
connection fd, so `getpeereid(2)` for local clients was
impossible. 0.9.13's per-user audit hook stayed dormant for that
reason.

A separate hand-rolled HTTP listener for local IPC (the pattern
0.7.10's control_socket plane took) is its own
wheel-reinvention. The right answer for FreeBSD-native local
IPC is **libnv** — kernel-blessed nvlist format, already used
by libcasper/cap_dns/cap_syslog and by `lib/nv_protocol.cpp`
in the crate codebase since 0.8.27.

0.9.14 adds libnv as a **second transport** for privops, **not
as a replacement** for HTTP. Both paths converge on the same
validators (PrivOpsPure) and the same handlers
(Crated::handle{SetRctl, ...}); only the wire format and auth
model differ:

| | HTTP transport (kept) | libnv transport (NEW) |
|---|---|---|
| Endpoint | `POST /api/v1/privops/:verb` | `/var/run/crate/crated-privops.sock` |
| Wire | cpp-httplib + JSON | nvlist over AF_UNIX |
| Auth | bearer token | `getpeereid(2)` SO_PEERCRED |
| Use case | hub, CI/CD, remote tooling | `crate(1)` → `crated` local |
| uid for audit hook | 0 (HTTP can't extract) | real peer uid |

### What lands

#### Pure module

`lib/privops_nv_pure.{h,cpp}`:

- `FieldMap` = `std::map<string,string>`. The listener walks an
  nvlist into a flat string-keyed map so the **pure parsers
  compile and test on Linux dev/CI** without `<sys/nv.h>`. Same
  approach `lib/nv_protocol.cpp` (0.8.27) already uses.
- 14 per-verb parsers (`parseSetRctl(map, &req)` etc.) — one-to-
  one with `PrivOpsWirePure::parseXxx` in field set, types,
  required/optional split.
- Generic accessors: `requireString`, `requireLong`,
  `requireUnsigned`, `optionalString`, `optionalBool`. Strict
  type-decoding from string (no leading whitespace, no decimal
  point on ints, leading-zero check on numbers).
- `extractVerb(map)` — reads the wire's `verb` field.

22 ATF tests including:
- per-accessor edge cases (typical / missing / wrong-type /
  garbage / canonical-bool-aliases)
- per-verb happy-path + missing-required
- defence-in-depth: `parsers_same_required_field_set_as_json`
  catches future drift between HTTP and libnv parsers

#### Daemon-side

- `daemon/privops_listener.{cpp,h}` — accept loop on AF_UNIX,
  `getpeereid` extracts uid, `nvlist_recv` → walk into
  `FieldMap` → dispatch, `nvlist_send` response. Capsicum
  rights applied to listener fd and per-connection fds.
  FreeBSD-only (Linux build returns false from `start()`).
- `Crated::dispatchPrivOpFromMap(map, rootlessPerUser, uid)` —
  parallel dispatcher mirroring `dispatchPrivOp`'s switch but
  using `PrivOpsNvPure::parseXxx`. Same handlers, same audit
  hook. Audit hook now **lights up automatically** for
  unix-socket clients (peer uid > 0).
- `daemon/main.cpp` — starts a `PrivopsListener` alongside the
  existing cpp-httplib server, control sockets, and
  ws-console. Same start/stop pattern as
  `ControlSocketsManager`.

#### Config schema

`Crated::Config` gains:

```cpp
std::string privopsSocketPath;     // empty disables (default)
std::string privopsSocketGroup;    // chown group
unsigned    privopsSocketMode = 0660;
```

Both top-level shorthand and nested `privops:` block accepted in
`crated.conf`:

```yaml
privops_socket: /var/run/crate/crated-privops.sock
privops_socket_group: crate-operators
privops_socket_mode: "0660"

# OR
privops:
    socket: /var/run/crate/crated-privops.sock
    group:  crate-operators
    mode:   "0660"
```

Documented in `crated.conf.sample`.

### Why a separate dispatcher (not a refactor)

`dispatchPrivOpFromMap` duplicates the 14-case switch from
`dispatchPrivOp` instead of refactoring both into a shared
`std::variant`-based core. Two reasons:

1. **HTTP path stays byte-identical to 0.9.13.** Zero risk to
   existing `/api/v1/privops/:verb` consumers (hub, CI, third-
   party tooling). They keep their wire contract.
2. **Mini-PR scope.** A variant-based unification is its own
   refactor; if duplication becomes a real cost we can fold
   later.

### Response shape

The libnv response wraps the existing JSON body in an nvlist
field for now:

```
nvlist {
  "status": <int>      // HTTP-style status
  "body":   <string>   // the JSON the HTTP path also produces
}
```

Native-typed nvlist responses (per-verb structured fields) are
deferred — would require refactoring 14 handlers. The current
shape lets clients use the same body parsers as HTTP, so the
operator-side libnv-vs-HTTP code is symmetric.

### Tests

22 new ATF tests in `privops_nv_pure_test.cpp`. Suite:
1255 → **1277**, all passing. `daemon/privops_handlers.o`,
`daemon/privops_listener.o`, `daemon/config.o` all compile clean.

### Series state

- Verb handlers: 14/14 ✅
- Per-user mini-track: 0.9.8–0.9.13 ✅
- **0.9.14 — libnv unix-socket transport ← this release**
- 0.9.15 — operator client side: `crate(1)` switches to libnv
  socket when available
- 0.9.16+ — network_lease.cpp per-user paths, RCTL umbrella
  application
- 0.9.17 — default flip
- 1.0.0 — setuid bit removed

### Files

- `lib/privops_nv_pure.{h,cpp}` (new)
- `daemon/privops_listener.{cpp,h}` (new)
- `tests/unit/privops_nv_pure_test.cpp` (new)
- `daemon/privops_handlers.{h,cpp}` — added `dispatchPrivOpFromMap`
- `daemon/config.h/.cpp` — 3 new fields + YAML parsing
- `daemon/main.cpp` — start `PrivopsListener` alongside HTTP
- `daemon/crated.conf.sample` — appended privops block
- `Makefile`, `tests/unit/Kyuafile`, `.gitignore` — wired up
- `cli/args.cpp` — version `crate 0.9.14`

---

## [0.9.13] — 2026-05-09

**Rootless track, first wiring step.** Fourteenth 0.9.x
release. The first release that lights up actual rootless
*behaviour*: per-user audit tail. Previous mini-PRs
(0.9.8–0.9.12) only added pure modules + config schema.

### What lands

#### Pure formatter

`lib/audit_per_user_pure.{h,cpp}` formats one JSONL audit
record per privops verb invocation:

```
{"ts":1715250000,"uid":1000,"verb":"set_rctl","status":200,"outcome":"ok"}
```

`outcome` classifies the status into a short token:
`ok` / `parse_or_validate` / `forbidden` / `not_found` /
`rate_limit` / `server_error` / `other`. Detail (response
body) is intentionally omitted — canonical record stays in
the system audit (cap_syslog dual-write from 0.8.24).

Verb name gets JSON-escaped defensively even though
`parseVerb`'s charset can't produce a quote in practice.

#### Daemon writer

`daemon/audit_per_user.{cpp,h}` — best-effort append-only
writer:

- `appendPerUserAuditLine(uid, jsonLine)` mkdirs
  `/var/run/crate/<uid>` (mode 0700) on first call, opens
  `/var/run/crate/<uid>/audit.log` with `O_APPEND|O_CREAT`
  mode 0600, writes one line + `\n`, closes
- POSIX-atomic line writes (well under PIPE_BUF)
- mkdir / open / write failures log a single line to stderr
  and return `false` — never throws, never fails the verb

#### Dispatcher hook

`Crated::dispatchPrivOp` gains two optional parameters:

```cpp
DispatchResult dispatchPrivOp(PrivOpsPure::Verb v,
                              const std::string &body,
                              bool rootlessPerUser = false,
                              uint32_t operatorUid = 0);
```

When `rootlessPerUser == true && operatorUid > 0`, the
dispatcher writes a per-user audit line after computing
its result (success or failure — both tracked).

`daemon/routes.cpp::handlePrivOp` now passes
`config.rootlessPerUser` and uid 0. **uid stays 0 in 0.9.13**
because cpp-httplib doesn't expose the connection fd for
`getpeereid(2)` and the bearer-token API doesn't carry uid.
The contract is wired and testable; the actual uid plumbing
lights up in 0.9.14 (control-socket plane already has peer
uid via 0.7.11; can drive the audit hook today).

### Why this scope

0.9.13 is the **first wiring** release of the namespacing
sub-track. Picking the smallest blast radius:

- Audit is **additive** — adding a per-user log doesn't
  change any existing audit path
- The hook **defaults to off** — uid=0 (current call site)
  is a no-op
- Open/write failures **don't fail the verb** — operator
  visibility loss, not a regression

Larger wirings (network_lease per-user paths, RCTL umbrella
application) defer to 0.9.14+ where they get a coherent
release alongside the uid-plumbing flip.

### Tests

6 new ATF tests in `audit_per_user_pure_test.cpp`:

- `format_typical_ok` — happy-path field-order + content
- `outcome_classification` — full status code → outcome
  table coverage (200/201/204/400/403/404/429/500/501/599/
  100/0)
- `format_outcome_matches_status` — formatLine actually
  uses outcomeFor, not a separate code path
- `format_escapes_verb_name` — defensive escape (smuggled
  quote in verb name doesn't break JSON)
- `format_no_detail_field` — locks down "no detail"
  contract (catches future regression adding response body)
- `format_distinct_records_alice_vs_bob` — uid varies →
  records differ

Suite: 1249 → **1255**, all passing.
`daemon/privops_handlers.o`, `daemon/audit_per_user.o`,
`daemon/routes.o` all compile clean.

### Series state

- Verb handlers: 14/14 ✅
- Per-user mini-track:
  - 0.9.8 — runtime path scheme ✅
  - 0.9.9 — ZFS dataset prefix ✅
  - 0.9.10 — network sub-CIDR ✅
  - 0.9.11 — RCTL accounting groups ✅
  - 0.9.12 — migration doc + config schema + composer ✅
  - **0.9.13 — first wiring (per-user audit) ← this release**
- 0.9.14 — uid plumbing + default flip
- 1.0.0 — setuid removed

### Files

- `lib/audit_per_user_pure.{h,cpp}` (new, pure)
- `daemon/audit_per_user.{h,cpp}` (new, syscall-bound)
- `daemon/privops_handlers.{h,cpp}` — dispatchPrivOp gains
  `rootlessPerUser` + `operatorUid` params
- `daemon/routes.cpp::handlePrivOp` — passes config toggle
- `tests/unit/audit_per_user_pure_test.cpp` (new)
- `Makefile`, `tests/unit/Kyuafile`, `.gitignore` — wired
- `cli/args.cpp` — version `crate 0.9.13`

---

## [0.9.12] — 2026-05-09

**Rootless track, migration doc + config schema + composition
helper.** Thirteenth 0.9.x release. Fifth (and final pure-only)
mini-PR of the namespacing sub-track.

This release lands the **operator-facing** pieces of the
rootless transition: the migration guide, the `crated.conf`
schema with new knobs (default off), and a pure helper that
ties 0.9.8-0.9.11 together. **Existing 0.8.x deployments are
byte-identical at the default `rootless_per_user: false`.**

The actual wiring (network_lease.cpp switch, RCTL umbrella
application, audit per-user) lands in 0.9.13. Default flip
moves to 0.9.14.

### What lands

#### Migration guide

`docs/rootless-migration.md` — comprehensive operator guide:

- TL;DR + framing
- Per-release timeline (0.9.0 verb taxonomy → 1.0.0 setuid
  removed)
- Migration steps for single-tenant (opt-in dry-run),
  greenfield multi-tenant, and existing-setuid-deployment
  scenarios
- "What the daemon takes over" (the verb call-sites that
  replace each direct `jail`/`mount`/`rctl` invocation in
  `crate(1)`)
- Compliance checklist for "no setuid root binaries" shops
- Out-of-scope items deferred to 1.x

#### Config schema

`Crated::Config` (in `daemon/config.h`) gains:

```cpp
bool rootlessPerUser = false;        // master toggle
std::string zfsMasterPrefix;         // e.g. "zroot/jails"
std::string networkMasterCidr4;      // e.g. "10.66.0.0/16"
unsigned    networkSubPrefixLen4 = 24;
std::string networkMasterCidr6;      // e.g. "fd00:dead::/48"
unsigned    networkSubPrefixLen6 = 64;
```

YAML keys accepted in two equivalent forms — top-level
shorthand or nested under `rootless:`:

```yaml
# Top-level form
rootless_per_user: true
zfs_master_prefix: "zroot/jails"
network_master_cidr_v4: "10.66.0.0/16"
network_sub_prefix_len_v4: 24

# Equivalent nested form
rootless:
    per_user: true
    zfs_master_prefix: "zroot/jails"
    network_master_cidr_v4: "10.66.0.0/16"
    network_sub_prefix_len_v4: 24
```

Both forms documented in the updated `crated.conf.sample`.
All defaults preserve the legacy single-tenant shape.

#### Composition helper

`lib/per_user_env_pure.{h,cpp}` aggregates the four
namespacing pieces from 0.9.8-0.9.11 into a single
`PerUserEnv` struct:

```cpp
struct Env {
  uint32_t uid;
  // Runtime paths (always populated)
  std::string runtimeRoot;       // /var/run/crate/<uid>
  std::string leasesDir;
  std::string exportsDir;
  std::string importsDir;
  std::string auditLog;
  // ZFS (empty if cfg.zfsMasterPrefix empty)
  std::string zfsPrefix;
  // Network (empty if corresponding master empty)
  std::string ipv4SubCidr;
  std::string ipv6SubCidr;
  // RCTL (always populated)
  std::string loginclass;          // crate-<uid>
  std::string loginclassSubject;   // loginclass:crate-<uid>
};

Result composeForUid(const Config &cfg, uint32_t uid);
```

This is the contract 0.9.13's wiring lands against: when
`network_lease.cpp` / RCTL handlers / audit log code want
"what's alice's stuff?" they call `composeForUid(cfg,
alice.uid)` once and read fields from the struct.

### Tests

8 new ATF tests in `per_user_env_pure_test.cpp`:

- `compose_full_config` — every field populated end-to-end
- `compose_empty_config_legacy_shape` — paths + RCTL still
  populate (always-on); ZFS + CIDRs empty (per-category
  opt-out)
- `compose_v4_only` — partial config (v4 yes, v6 no)
- `compose_isolation_alice_vs_bob` — every uid-varying
  field differs between operators
- `compose_rejects_bad_v4_master` / `_v6_master` —
  field-prefix error context preserved (`"ipv4: ..."`)
- `compose_rejects_bad_uid` — > INT32_MAX rejected via
  validateUid
- `compose_rctl_always_populated` — even with empty config

Suite: 1241 → **1249**, all passing.

### Series state

- Verb handlers: 14/14 ✅
- Per-user mini-track:
  - 0.9.8 — runtime path scheme ✅
  - 0.9.9 — ZFS dataset prefix ✅
  - 0.9.10 — network sub-CIDR ✅
  - 0.9.11 — RCTL accounting groups ✅
  - **0.9.12 — migration doc + config schema + composition
    ← this release**
- 0.9.13 — wiring flip (network_lease, RCTL umbrella
  application, audit per-user)
- 0.9.14 — default flip (`rootless_per_user: true`)
- 1.0.0 — setuid removed

### Files

- `docs/rootless-migration.md` (new)
- `lib/per_user_env_pure.{h,cpp}` (new)
- `tests/unit/per_user_env_pure_test.cpp` (new)
- `daemon/config.h` — 5 new fields
- `daemon/config.cpp` — top-level + nested YAML parsing
- `daemon/crated.conf.sample` — appended rootless block
- `Makefile`, `tests/unit/Kyuafile`, `.gitignore` — wired up
- `cli/args.cpp` — version `crate 0.9.12`

---

## [0.9.11] — 2026-05-09

**Rootless track, per-user RCTL accounting groups.** Twelfth
0.9.x release. Fourth mini-PR of the namespacing sub-track.
Pure module; no daemon-side wiring (lands in 0.9.12).

### Why loginclass

FreeBSD's rctl(8) gates resource limits per "subject":
jail / user / loginclass / process. Today crate sets per-jail
RCTL rules — fine for single-tenant. For multi-tenant
rootless, alice's jails should aggregate against alice's
umbrella quota.

Loginclass is the natural unit:

- rctl can express `loginclass:crate-1000:memoryuse:deny=4G`
- login.conf assigns loginclass to UNIX accounts
- crated assigns each operator a loginclass on first contact
  (the assignment + login.conf edit lands in 0.9.12)

Example flow:

```
alice (uid 1000) creates jail "web" → jid 7
crated applies:
  jail:7:memoryuse:deny=2G                     (per-jail, today)
  loginclass:crate-1000:memoryuse:deny=4G      (umbrella, this PR)
```

If alice creates a second jail with `memoryuse=3G`, the
umbrella keeps her total at 4G (kernel enforces). Bob's
loginclass `crate-1001` has its own 4G — no cross-tenant
interference.

### What lands

`lib/per_user_rctl_pure.{h,cpp}`:

- `loginclassName(uid)` → `crate-<uid>`
- `jailSubject(jid)` → `jail:<jid>` (ergonomic helper for
  symmetry with loginclassSubject)
- `loginclassSubject(uid)` → `loginclass:crate-<uid>`
- `buildRule(subject, key, rawValue)` → full
  `<subject>:<key>:deny=<value>` string for rctl(8)
- `buildUserUmbrellaRules(uid, [{key, value}, ...])` →
  whole quota set tagged with the per-user loginclass; one
  rule per pair
- `validateLoginclassName(name)` — accepts only what
  `loginclassName(uid)` produces (defence in depth: daemon
  rejects operator-supplied loginclass strings)

### Tests

11 new ATF tests in `per_user_rctl_pure_test.cpp`:

- typical loginclass / subject / rule formats
- `loginclass_isolation` — alice vs bob distinct, neither
  a prefix of the other (defence against prefix-matching
  loginclass tools)
- umbrella rules from a 3-key set
- empty input → empty output
- validator accepts well-formed
- `validate_loginclass_round_trips` — every loginclass we
  emit must round-trip (catches future format desync)
- validator rejects garbage: empty, no-uid suffix, alpha
  suffix, leading-zero suffix, missing prefix, wrong case,
  too-long suffix

Suite: 1230 → **1241**, all passing.

### Series state

- Verb handlers: 14/14 ✅
- Per-user mini-track:
  - 0.9.8 — runtime path scheme ✅
  - 0.9.9 — ZFS dataset prefix ✅
  - 0.9.10 — network sub-CIDR ✅
  - **0.9.11 — RCTL accounting groups ← this release**
  - 0.9.12 — migration doc + final wiring (login.conf
    edits, lease migration, `crated.conf` schema bump)
- 0.9.13 — default flip
- 1.0.0 — setuid removed

---

## [0.9.10] — 2026-05-09

**Rootless track, per-user network sub-CIDR allocator.**
Eleventh 0.9.x release. Third mini-PR of the namespacing
sub-track. Pure module; no existing call sites migrate yet.

### What lands

`lib/per_user_net_pure.{h,cpp}` — composes a per-user sub-CIDR
from a master CIDR + sub-prefix length + uid:

```
composeIpv4("10.66.0.0/16", 24, 1000)
  -> "10.66.232.0/24"             (1000 mod 256 = 232)

composeIpv4("10.66.0.0/16", 24, 1001)
  -> "10.66.233.0/24"

composeIpv6("fd00:dead::/48", 64, 1000)
  -> "fd00:dead:0:3e8:0:0:0:0/64" (1000 = 0x3e8)
```

### Allocation strategy

Deterministic hash: slot index = `uid mod (2^slotBits)`, where
`slotBits = subPrefixLen − masterPrefixLen`. Trade-off:

- ✅ Stable across crated restarts — no allocator state file
- ✅ No race on slot picking
- ❌ Collisions when `2^slotBits` operators exist, e.g. `/16`
  master + `/24` sub gives 256 slots, so uids congruent mod 256
  share a sub-CIDR. Typical deployments (<256 operators) are
  fine; large multi-tenant clusters need a wider sub or a
  state-backed allocator (tracked in TODO).

### Bounds

- IPv4: master prefix ≤ 32, sub prefix > master prefix, ≤ 32,
  slotBits ≤ 24 (16M slot cap)
- IPv6: master prefix ≤ 128, sub prefix > master prefix, ≤ 128,
  slotBits ≤ 32 (uid fits without truncation)

### Defence in depth

- Master low-bits masked off before composition. Operator who
  writes `"10.66.5.7/16"` gets the same result as `"10.66.0.0/16"`.
  Asserted by `ipv4_master_low_bits_are_ignored` /
  `ipv6_master_low_bits_are_ignored`.
- Leading-zero IPv4 octets rejected (octal foot-gun).
- Compressed IPv6 (`::`) accepted; double-`::` rejected.

### Tests

11 new ATF tests in `per_user_net_pure_test.cpp`:

- `ipv4_typical_16_to_24` — base case + uid wrap
- `ipv4_isolation_alice_vs_bob`
- `ipv4_master_low_bits_are_ignored`
- `ipv4_28_subnet` — non-default sub size
- `ipv4_rejects_bad_master` — malformed CIDRs
- `ipv4_rejects_sub_prefix_relations` — sub ≤ master, sub > 32,
  slotBits > 24
- `ipv6_typical_48_to_64`
- `ipv6_isolation_alice_vs_bob`
- `ipv6_master_low_bits_are_ignored`
- `ipv6_rejects_bad_master`
- `ipv6_rejects_sub_prefix_relations`

Suite: 1219 → **1230**, all passing.

### Series state

- Verb handlers: 14/14 ✅
- Per-user mini-track:
  - 0.9.8 — runtime path scheme ✅
  - 0.9.9 — ZFS dataset prefix ✅
  - **0.9.10 — network sub-CIDR ← this release**
  - 0.9.11 — RCTL accounting groups
  - 0.9.12 — migration doc + final wiring
- 0.9.13 — default flip
- 1.0.0 — setuid removed

### Note on lease migration

The full migration from `/var/run/crate/network-leases.txt`
(single shared file) to `/var/run/crate/<uid>/leases/<jail>.lease`
(per-user) is deferred to 0.9.12 alongside the final wiring,
since it touches `lib/network_lease.cpp`'s mutating IO path
and benefits from landing with the `crated.conf` schema bump.

---

## [0.9.9] — 2026-05-09

**Rootless track, per-user ZFS dataset prefix.** Tenth 0.9.x
release. Second mini-PR of the namespacing sub-track. Pure
composition helpers; existing call sites continue using the
single-tenant `zroot/jails/<jail>` shape.

### What lands

`lib/zfs_dataset_pure.{h,cpp}` extends with:

- `composePerUserPrefix(masterPrefix, uid)` —
  `zroot/jails` + 1000 → `zroot/jails/1000`. Tolerates a
  trailing `/` on the master prefix (operators write it both
  ways in their config).
- `composePerUserDataset(masterPrefix, uid, jailName)` —
  full path: `zroot/jails/1000/web`.

Same uid-as-segment design as `runtime_paths_pure` (0.9.8):
uid is the stable key, not the username. Operators wanting
username-shaped paths can `zfs rename` after creation.

### Why the master prefix is operator-supplied

The `zfs_master_prefix:` config knob (landing alongside this
in a future `crated.conf` schema bump) lets multi-tenant
operators pick:

- `zroot/jails` — production single-pool layout
- `tank/crate-tenants` — separate pool for crate isolation
- `zroot/users/${user}/crate` — username-shaped (operator
  trades the uid-stability win for nicer paths)

The compose functions accept any operator-supplied prefix
that passes `validateDatasetName`; result also passes
validation by construction (test asserts this).

### Tests

5 new ATF tests in `zfs_dataset_pure_test.cpp`:

- `per_user_prefix_typical` — base + uid composition
- `per_user_prefix_strips_trailing_slash` — operator-config
  tolerance
- `per_user_dataset_typical` — full dataset shape
- `per_user_dataset_isolation` — alice (1000) vs bob (1001)
  get disjoint paths even for same jail name; neither path
  a prefix of the other (same security invariant as 0.9.8's
  lease isolation)
- `per_user_dataset_passes_validate` — composed result
  round-trips through `validateDatasetName` (catches a
  future regression introducing `//` or trailing `/`)

Suite: 1214 → **1219**, all passing.

### Series state

- Verb handlers: 14/14 ✅
- Per-user mini-track:
  - 0.9.8 — runtime path scheme ✅
  - **0.9.9 — ZFS dataset prefix ← this release**
  - 0.9.10 — network sub-CIDR + lease migration
  - 0.9.11 — RCTL accounting groups
  - 0.9.12 — migration doc + final wiring
- 0.9.13 — default flip
- 1.0.0 — setuid removed

---

## [0.9.8] — 2026-05-08

**Rootless track, per-user runtime path scheme.** Ninth 0.9.x
release. First mini-PR of the namespacing sub-track (0.9.8 →
0.9.12).

This release introduces the path scheme **without wiring any
existing call sites to it.** Same shape as 0.9.0: contract
first, behaviour change later. That keeps the existing
setuid-prod flow byte-identical while giving 0.9.10
(`/var/run/crate/<uid>/leases/`) and 0.9.12
(`/var/run/crate/<uid>/exports/imports/audit.log`) a stable
contract to migrate one subsystem at a time.

### What lands

- **`lib/runtime_paths_pure.{h,cpp}`** — pure path helpers:
  - `legacyRoot()` → `/var/run/crate` (the pre-0.9.x compat
    root)
  - `perUserRoot(uid)` → `/var/run/crate/<uid>` (per-user
    parent — caller mkdirs with `0700 root:<user-group>`)
  - `perUserLeasesDir(uid)`, `perUserLeaseFile(uid, jail)` —
    moved here in 0.9.10
  - `perUserExportsDir(uid)`, `perUserImportsDir(uid)` —
    moved here in 0.9.12
  - `perUserAuditLog(uid)` — operator-readable audit tail per
    user (canonical record stays in cap_syslog dual-write)
  - `validateUid(int64_t)` — bounds 0..INT32_MAX (catches
    integer-handling bugs upstream)

### Design choices

- **uid 0 (root) does NOT alias the legacy root.** Root
  running rootless gets its own `/var/run/crate/0/` subtree
  just like any other operator. The legacy root remains as
  the explicit pre-0.9.x compat surface, accessed via
  `legacyRoot()`.
- **uid as path segment, not username.** Operators may
  deploy with NIS / LDAP where uid→name maps are mutable;
  uid is the stable key.
- **No `..` or doubled slashes** in any helper output.
  Defence-in-depth assertion in the test suite.

### Why mini-PR

The full per-user namespacing scope (jail name prefix,
ZFS dataset prefix, network sub-CIDR, RCTL accounting groups,
runtime paths, migration doc) is ~1500 LOC across the
codebase. Splitting into 5 mini-PRs (0.9.8 paths, 0.9.9 ZFS,
0.9.10 network, 0.9.11 RCTL+leases migration, 0.9.12 final
wiring + migration doc) keeps the same per-PR risk profile
as the verb-handler sub-track.

### Tests

- 10 new ATF tests in `tests/unit/runtime_paths_pure_test.cpp`:
  - `legacy_root_is_var_run_crate` — locks down the legacy
    path (a refactor moving to `/run/crate/` would fail this)
  - `per_user_root_format` — `/var/run/crate/<uid>` shape
  - `per_user_root_root_uid_does_not_alias_legacy` — explicit
    test for the uid-0 design choice
  - `per_user_subdirs` — leases/exports/imports/audit.log
  - `per_user_lease_file_isolation` — alice (uid 1000) and
    bob (uid 1001) get disjoint lease paths even for the
    same jail name; neither path is a prefix of the other
  - validators (positive, negative, too-big)
  - `per_user_paths_no_traversal_segments` — defence in depth
- Suite: 1204 → **1214**, all passing.

### Series state

- Verb handlers: 14/14 (0.9.2-0.9.7)
- Per-user namespacing mini-track:
  - **0.9.8** — runtime path scheme **← this release**
  - 0.9.9 — per-user ZFS dataset prefix
  - 0.9.10 — per-user network sub-CIDR + lease migration
  - 0.9.11 — per-user RCTL accounting groups
  - 0.9.12 — migration doc + final wiring
- 0.9.13 — default flip
- 1.0.0 — setuid bit removed

---

## [0.9.7] — 2026-05-08

**Rootless track, last 6 verbs.** Eighth 0.9.x release —
firewall + jail-lifecycle handlers land. **All 14 verbs from
0.9.0 now have real handlers; the 501 fallback path remains
only as a safety net for the `Verb::Unknown` case.**

### What lands

- **`add_pf_rule` / `remove_pf_rule`** — `PfctlOps::addRules`
  loads `ruleText` into the named anchor (atomic replace);
  `flushRules` clears the anchor entirely. Per-rule removal
  isn't a pfctl primitive, so `remove_pf_rule` flushes; the
  `ruleText` field stays in the wire format for forward
  compat with a future per-rule verb.
- **`add_ipfw_rule` / `remove_ipfw_rule`** — `add` builds
  `ipfw add <number> set <set> <action> <body>` argv directly
  (honouring the `set` field, which `IpfwOps::addRule` doesn't
  take); `remove` delegates to `IpfwOps::deleteRule(number)` —
  ipfw rule numbers are unique across sets, so the `set` field
  is informational on remove.
- **`create_jail` / `destroy_jail`** — `create_jail` runs
  `jail -c name=X path=Y [host.hostname=H] [vnet] [params]
  persist`. The privops layer creates only the jail
  registration; ZFS attach, mount, iface config are operator-
  driven via the other verbs (proper composition surface for
  rootless `crate run`). `destroy_jail` runs
  `jail -r NAME` (or `-R NAME` if `force=true`).

### Pure response builders (test-locked)

- `formatAddPfRuleSuccess(anchor, rule)` →
  `{"loaded":true,"anchor":...,"rule":...}`
- `formatRemovePfRuleSuccess(anchor)` →
  `{"flushed_anchor":true,"anchor":...}`
- `formatAddIpfwRuleSuccess(set, number, action, body)` →
  `{"added":true,...}`
- `formatRemoveIpfwRuleSuccess(set, number)` →
  `{"removed":true,...}`
- `formatCreateJailSuccess(name, path)` →
  `{"created":true,...}`
- `formatDestroyJailSuccess(name)` →
  `{"destroyed":true,...}`

### Wire examples

```http
POST /api/v1/privops/add_pf_rule
{"anchor":"crate","rule":"pass on em0 from 10.0.0.0/24"}

POST /api/v1/privops/remove_pf_rule
{"anchor":"crate","rule":""}     # rule field ignored, anchor flushed

POST /api/v1/privops/add_ipfw_rule
{"set":0,"number":100,"action":"allow","body":"ip from any to any"}

POST /api/v1/privops/remove_ipfw_rule
{"set":0,"number":100}

POST /api/v1/privops/create_jail
{"name":"alpine","path":"/zroot/jails/alpine","hostname":"alpine.local","vnet":true,"parameters":"allow.raw_sockets=1"}

POST /api/v1/privops/destroy_jail
{"name":"alpine","force":false}
```

Failure modes follow the same shape: 400 parse / 400 validate /
500 `pfctl_failed` / 500 `ipfw_failed` / 500 `jail_failed`.

### Tests

- 7 new ATF tests for response builders
  (`format_add_pf_rule_success`, `format_remove_pf_rule_success`,
  `format_add_ipfw_rule_success`, `format_remove_ipfw_rule_success`,
  `format_create_jail_success`, `format_destroy_jail_success`,
  plus existing taxonomy/dispatcher/parser tests).
- Suite: 1198 → **1204**, all passing.
- `daemon/privops_handlers.o` builds cleanly.

### Series state

| Verb | Status |
|------|--------|
| set_rctl | shipped 0.9.2 |
| clear_rctl | shipped 0.9.3 |
| attach_zfs / detach_zfs | shipped 0.9.4 |
| mount_nullfs / unmount_nullfs | shipped 0.9.5 |
| configure_iface / teardown_iface | shipped 0.9.6 |
| **add/remove pf, add/remove ipfw, create/destroy jail** | **shipped 0.9.7** |

**14/14 verbs handled.** Next: per-user namespacing in 0.9.8
(jail name prefix, `/var/run/crate/<uid>/`, network sub-CIDR,
RCTL accounting groups, migration doc).

---

## [0.9.6] — 2026-05-08

**Rootless track, VNET interface configuration.** Seventh 0.9.x
release — `configure_iface` / `teardown_iface` paired.

- `Crated::handleConfigureIface` — assumes the iface (typically
  `epair Nb`) already exists on host (operator created the epair
  pair). Handler:
  1. moves `ifname` into the jail's vnet
     (`IfconfigOps::moveToVnet`)
  2. inside the jail (jexec), sets ipv4 / ipv6 / MAC for fields
     that are non-empty
  3. inside the jail, brings the iface up
  4. on the host side, attaches the pair-A half (computed from
     `ifname` when it follows the `epair Nb` pattern) to the
     requested bridge
  - Bridge attach with non-epair `ifname` → 400 `non_epair_with_bridge`
- `Crated::handleTeardownIface` — `IfconfigOps::destroyInterface`
  on the host side. Iface still inside a jail → destroy fails;
  operator should `ifconfig <iface> -vnet <jail>` first or rely
  on jail teardown.
- Pure response builders:
  - `formatConfigureIfaceSuccess(jid, ifname, bridge, ipv4, ipv6, mac)` —
    echoes back every field including empty optionals so operator
    scripts can grep deterministically
  - `formatTeardownIfaceSuccess(ifname)` →
    `{"destroyed":true,"ifname":...}`

Wire example:

```http
POST /api/v1/privops/configure_iface
{"jid":5,"ifname":"epair0b","bridge":"bridge0",
 "ipv4_cidr":"10.0.0.5/24","ipv6_cidr":"fd00::5/64",
 "mac_addr":"02:00:11:22:33:44"}

HTTP/1.1 200 OK
{"configured":true,"jid":5,"ifname":"epair0b",
 "bridge":"bridge0","ipv4_cidr":"10.0.0.5/24",
 "ipv6_cidr":"fd00::5/64","mac_addr":"02:00:11:22:33:44"}

POST /api/v1/privops/teardown_iface
{"ifname":"epair0a"}

HTTP/1.1 200 OK
{"destroyed":true,"ifname":"epair0a"}
```

Failure modes: 400 parse / 400 validate / 400 non_epair_with_bridge /
404 jail_not_found / 500 exec_failed (configure) / 500
destroy_failed (teardown).

Tests: 3 new ATF tests for response builders. Suite: 1195 →
**1198**, all passing.

Series progress: 9/12 verbs handled. Next: `add_pf_rule` /
`remove_pf_rule` / `add_ipfw_rule` / `remove_ipfw_rule` +
`create_jail` / `destroy_jail` in 0.9.7.

---

## [0.9.5] — 2026-05-08

**Rootless track, nullfs mount/unmount.** Sixth 0.9.x release —
`mount_nullfs` / `unmount_nullfs` paired (lifecycle pair).

- `Crated::handleMountNullfs` / `handleUnmountNullfs` — calls
  `nmount(2)` / `unmount(2)` syscalls directly, mirroring the
  `iov` pattern from `lib/mount.cpp::Mount::mount` but without
  the RAII unmount-on-destruct. Privops mounts persist across
  handler returns; lifetime owned by the operator via paired
  `unmount_nullfs` calls.
  - `read_only` defaults to true (matching the parser default;
    explicit RW requires `"read_only":false` in the body)
  - `force` on unmount maps to `MNT_FORCE`
  - Non-FreeBSD daemon builds return 500 `platform_unsupported`
    (defence in depth — daemon production builds are FreeBSD-only,
    but the platform guard keeps non-FreeBSD CI builds clean)
- `formatMountNullfsSuccess(source, target, readOnly)` →
  `{"mounted":true,"source":...,"target":...,"read_only":...}`.
- `formatUnmountNullfsSuccess(target)` → `{"unmounted":true,"target":...}`.

Wire example:

```http
POST /api/v1/privops/mount_nullfs
{"source":"/host/data","target":"/jail/data","read_only":true}

HTTP/1.1 200 OK
{"mounted":true,"source":"/host/data","target":"/jail/data","read_only":true}

POST /api/v1/privops/unmount_nullfs
{"target":"/jail/data","force":false}

HTTP/1.1 200 OK
{"unmounted":true,"target":"/jail/data"}
```

Failure modes: 400 parse / 400 validate / 500 nmount_failed (with
nmount(2) errno + kernel `errmsg` if any) / 500 unmount_failed.
No 404 jail-lookup since the operation targets paths, not jids —
the daemon trusts the operator's chosen path (validators already
forbid `..` segments and shell metacharacters).

Tests: 3 new ATF tests (`format_mount_nullfs_success_ro`,
`format_mount_nullfs_success_rw`, `format_unmount_nullfs_success`).
Suite: 1192 → **1195**, all passing.

Series progress: 7/12 verbs handled (set_rctl, clear_rctl,
attach_zfs, detach_zfs, mount_nullfs, unmount_nullfs).
Next: `configure_iface` / `teardown_iface` in 0.9.6.

---

## [0.9.4] — 2026-05-08

**Rootless track, ZFS jail attach/detach.** Fifth 0.9.x
release — `attach_zfs` / `detach_zfs` ship paired since they're
a natural lifecycle pair and use the same `ZfsOps` underlying
function.

- `Crated::handleAttachZfs(AttachZfsReq)` / `handleDetachZfs(DetachZfsReq)`
  — jail lookup, then `ZfsOps::jailDataset(jid, dataset)` /
  `unjailDataset(jid, dataset)`. The existing `ZfsOps` functions
  (used by `crate run` / `crate stop`) prefer `libzfs` when
  available and fall back to `zfs(8)` otherwise — privops gets
  both for free.
- `dispatchPrivOp` switch grew `AttachZfs` and `DetachZfs` cases.
- `lib/privops_wire_pure.{h,cpp}` — `formatAttachZfsSuccess(jid,
  dataset)` returns `{"attached":true,"jid":N,"dataset":"..."}`;
  `formatDetachZfsSuccess` returns the same shape with `detached`.
  Body distinction asserted in tests so a future regression
  swapping the two doesn't slip through.

Wire example:

```http
POST /api/v1/privops/attach_zfs
{"jid":3,"dataset":"zroot/jails/alpine/data"}

HTTP/1.1 200 OK
{"attached":true,"jid":3,"dataset":"zroot/jails/alpine/data"}
```

```http
POST /api/v1/privops/detach_zfs
{"jid":3,"dataset":"zroot/jails/alpine/data"}

HTTP/1.1 200 OK
{"detached":true,"jid":3,"dataset":"zroot/jails/alpine/data"}
```

Failure modes match the rest of the rootless track:
400 parse / 400 validate / 404 jail_not_found / 500 exec_failed.

Tests: 2 new ATF tests (`format_attach_zfs_success`,
`format_detach_zfs_success`). Suite: 1190 → **1192**, all
passing.

Series progress: 5/12 verbs handled (set_rctl, clear_rctl,
attach_zfs, detach_zfs). Next: `mount_nullfs` /
`unmount_nullfs` in 0.9.5.

---

## [0.9.3] — 2026-05-08

**Rootless track, `clear_rctl` handler.** Fourth 0.9.x
release — `clear_rctl` lands using the same template as
`set_rctl` from 0.9.2.

- `Crated::handleClearRctl(ClearRctlReq)` — looks up jail by jid,
  builds `rctl -r jail:<jid>:<key>:deny` via existing
  `RetunePure::buildClearArgv`, executes via `Util::execCommand`.
  `404 jail_not_found` if the jail is gone, `500 exec_failed` if
  rctl(8) returns non-zero.
- `dispatchPrivOp` switch grew a `ClearRctl` case routing to
  the real handler.
- `lib/privops_wire_pure.{h,cpp}` — `formatClearRctlSuccess(jid,
  key)` returns `{"cleared":true,"jid":N,"key":"..."}`.

Wire example:

```http
POST /api/v1/privops/clear_rctl
{"jid":7,"key":"pcpu"}
```

```http
HTTP/1.1 200 OK
{"cleared":true,"jid":7,"key":"pcpu"}
```

Note: clears in `crate retune --clear` are soft-fail (the rule may
not exist yet). The IPC surface returns the operator's exec error
verbatim — strict-vs-idempotent semantics will be configurable
via a future query flag if needed.

Tests: 1 new ATF test for `formatClearRctlSuccess` shape (asserts
distinct from `set_rctl` body — no `set` / `value` fields).
Suite: 1189 → **1190**, all passing.

Series progress: 3/12 verbs handled (set_rctl, clear_rctl).
Next: attach_zfs / detach_zfs in 0.9.4.

---

## [0.9.2] — 2026-05-08

**Rootless track, first real handler.** Third 0.9.x release —
`set_rctl` ships its actual privileged-operation handler. Verbs
2-13 still return 501; they land verb-by-verb in 0.9.3..0.9.7.

### Why `set_rctl` first

Smallest blast radius: the operation already exists end-to-end
in `crate retune`, so the handler is essentially a wrapper
around `RetunePure::buildSetArgv` + `rctl(8)` exec. No new
syscalls, no new file paths, no new state to reason about.
A clean precedent for the 12 verbs to follow.

### What lands

- **`daemon/privops_handlers.{h,cpp}`** (new) — privileged-
  operations dispatcher. Each verb that has a real handler gets
  its own case in `Crated::dispatchPrivOp`; the rest fall back
  to `PrivOpsWirePure::parseValidateAndDispatch` (501).
  - `Crated::handleSetRctl(SetRctlReq)` — looks up the jail by
    jid (rejects with `404 jail_not_found` if it's gone), builds
    `rctl -a jail:<jid>:<key>:deny=<value>` via the existing
    `RetunePure::buildSetArgv`, executes via `Util::execCommand`.
    Exec failures bubble up as `500 exec_failed` with the
    rctl(8) stderr text in the body.
- **`daemon/routes.cpp`** — `handlePrivOp` now delegates to
  `Crated::dispatchPrivOp` instead of the pure dispatcher.
- **`lib/privops_wire_pure.{h,cpp}`** — added pure response
  builders so the wire shape stays test-locked:
  - `formatHandlerError(kind, reason)` — generic 4xx/5xx body.
    `kind` tokens land in the operator log as
    `exec_failed` / `jail_not_found` / etc. for triage.
  - `formatSetRctlSuccess(jid, key, value)` — 200 OK body
    confirming what was applied.

### Wire example

```http
POST /api/v1/privops/set_rctl
Authorization: Bearer <admin-token>
Content-Type: application/json

{"jid":7,"key":"pcpu","value":"20"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"set":true,"jid":7,"key":"pcpu","value":"20"}
```

Failure modes:

- `400 parse:` — wire-format error (missing `jid`/`key`/`value`,
  wrong type).
- `400 validate:` — semantic error (key not in RCTL whitelist,
  value out of range for the key).
- `404 jail_not_found` — `jid` doesn't match any running jail.
- `500 exec_failed` — `rctl(8)` returned non-zero.

### Tests

- 3 new ATF tests in `tests/unit/privops_wire_pure_test.cpp`:
  `format_handler_error_includes_kind`,
  `format_set_rctl_success`,
  `format_set_rctl_escapes_value` (multi-line / metachar
  escaping defence-in-depth).
- Suite count: 1186 → **1189**, all passing.
- `daemon/privops_handlers.o` builds cleanly.

### Series progress

| Release | Verb | Status |
|---------|------|--------|
| 0.9.0 | (taxonomy) | shipped |
| 0.9.1 | (wire format) | shipped |
| **0.9.2** | **set_rctl** | **shipped** |
| 0.9.3 | clear_rctl | next |
| 0.9.4 | attach_zfs / detach_zfs | |
| 0.9.5 | mount_nullfs / unmount_nullfs | |
| 0.9.6 | configure_iface / teardown_iface | |
| 0.9.7 | pf+ipfw rules + create_jail / destroy_jail | |
| 0.9.8 | per-user namespacing + migration doc | |
| 0.9.9 | default flip | |
| 1.0.0 | setuid bit removed | |

### Files

- `daemon/privops_handlers.{h,cpp}` (new)
- `daemon/routes.cpp` — dispatcher swap
- `lib/privops_wire_pure.{h,cpp}` — response builders
- `tests/unit/privops_wire_pure_test.cpp` — 3 new tests
- `Makefile` — `daemon/privops_handlers.cpp` added to `DAEMON_SRCS`
- `cli/args.cpp` — `crate 0.9.2`
- `CHANGELOG.md` — entry

---

## [0.9.1] — 2026-05-08

**Rootless track, JSON wire format.** Second 0.9.x release —
the verb taxonomy from 0.9.0 gets a concrete HTTP/JSON surface
on `crated`. **Still no handlers** — daemon returns
`501 Not Implemented` for every verb. This release nails down
the wire shape so the verb-handler PRs in 0.9.2..0.9.7 can
focus on the privileged work, not on parsing.

### What lands

- **`lib/privops_wire_pure.{h,cpp}`** — JSON parsers for all 14
  privops verbs from 0.9.0. Each parser fills the matching
  request struct from a JSON object and returns `"" | reason`
  for wire-format errors (missing required field, wrong type,
  malformed JSON). Hand-rolled — same approach as
  `daemon/routes_pure.cpp::extractStringField`. Bodies are
  tiny; no JSON library dependency added.
- **Generic field extractors** (`extractStringField`,
  `extractLongField`, `extractUnsignedField`,
  `extractBoolField`) with a `kPresent` sentinel return so
  callers can distinguish absent-vs-malformed cleanly.
- **`requireXxxField` wrappers** that report `missing field
  'foo'` for absent required fields.
- **`parseVerbFromPath`** — extracts the verb segment from
  `/api/v1/privops/<verb>` URL paths, returning
  `Verb::Unknown` for non-matching paths.
- **Response-body builders**:
  - `formatNotImplemented(verb)` — `{"error":"verb 'X' not yet
    implemented"}` for the 501 branch.
  - `formatParseError(reason)` — `{"error":"parse: ..."}` for
    HTTP 400 wire errors.
  - `formatValidateError(reason)` — `{"error":"validate: ..."}`
    for HTTP 400 semantic errors.
  - Distinct prefixes (`parse:` vs `validate:`) so operators
    immediately know whether the problem is in their HTTP
    client or in the requested operation.
- **`parseValidateAndDispatch(verb, body)`** — the pure
  dispatcher the daemon route delegates to. Three-step
  pipeline:
    1. parse → 400 with `parse:` prefix on error
    2. validate → 400 with `validate:` prefix on error
    3. dispatch → 501 (no handlers in 0.9.1)
  Returns a `DispatchResult{status, body}` struct. The 501
  branch will be replaced verb-by-verb with actual handler
  calls in 0.9.2..0.9.7; this dispatcher dissolves at that
  point.

### Daemon side

- **`POST /api/v1/privops/:verb`** — generic handler in
  `daemon/routes.cpp`. Admin-only auth (privops touch host-wide
  state, so per-container scope from F2 doesn't apply).
  `kMutating` rate-limit bucket. Body delegated to
  `parseValidateAndDispatch`. Status + body taken straight from
  the pure result.

### Tests

- **`tests/unit/privops_wire_pure_test.cpp`** — 33 ATF tests:
  - field extractors (string/long/unsigned/bool) covering
    present, absent, wrong-type, escape-decoding, and
    unterminated cases
  - required-field wrappers report `missing` clearly
  - `parseVerbFromPath` accepts known verbs, rejects garbage
    (empty, trailing slash, sub-path, unknown verb,
    non-privops path)
  - per-verb parsers happy-path + missing-required-field
    (covers all 14 verbs)
  - response builders escape quotes, distinguish `parse:` vs
    `validate:` prefixes, include the verb name in the 501
    body
  - dispatcher: 404 on Unknown verb, 400 with `parse:` on
    wire errors, 400 with `validate:` on semantic errors,
    501 with verb name on success; "covers every verb" loop
    confirms switch handles all 14 cases
- Suite count: 1186 (was 1153) — all passing.

### Wire format reference

```http
POST /api/v1/privops/create_jail HTTP/1.1
Host: crated.local
Authorization: Bearer <admin-token>
Content-Type: application/json

{"name":"alpine","path":"/zroot/jails/alpine","hostname":"alpine.local","vnet":true}
```

```http
POST /api/v1/privops/set_rctl HTTP/1.1
{"jid":7,"key":"pcpu","value":"20"}
```

```http
POST /api/v1/privops/configure_iface HTTP/1.1
{"jid":5,"ifname":"epair0b","bridge":"bridge0","ipv4_cidr":"10.0.0.5/24","mac_addr":"02:00:11:22:33:44"}
```

Field names are snake_case to match the existing `/api/v1`
convention. Field shapes mirror the request structs from
`lib/privops_pure.h`: required scalars are required JSON
fields; optional scalars (`hostname`, `vnet`, `force`,
`ipv4_cidr`, `bridge`, etc.) use the request struct's default
when absent.

### Files

- `lib/privops_wire_pure.{h,cpp}` (new)
- `tests/unit/privops_wire_pure_test.cpp` (new)
- `daemon/routes.cpp` — `handlePrivOp` static handler +
  `srv.Post("/api/v1/privops/:verb", ...)` registration;
  `#include "privops_wire_pure.h"` added.
- `Makefile`, `tests/unit/Kyuafile`, `.gitignore` — wired up.
- `cli/args.cpp` — version bumped to `crate 0.9.1`.

---

## [0.9.0] — 2026-05-08

**Rootless track opens.** First release on the `0.9.x` series
branch. Goal of the series: remove the setuid root bit from
`crate(1)` and delegate privileged operations to `crated`. The
setuid bit will flip off by default in 0.9.9 and be removed in
1.0.0. Today's setuid model is well-hardened (env-sanitize,
absolute paths, no shell, audit logging) — see TODO for the full
"why rootless still matters" framing — but blast-radius
reduction, multi-tenant safety, and "no setuid root binaries"
compliance are real wins worth the multi-week refactor.

This release is **contract only — no behaviour change.**
`crate(1)` still does its work setuid-style. What lands:

- `lib/privops_pure.{h,cpp}` — the privileged-operations verb
  taxonomy that crated will eventually accept over the existing
  control-socket plane (`daemon/control_socket_pure.h`):
    - `create_jail` / `destroy_jail`
    - `mount_nullfs` / `unmount_nullfs`
    - `set_rctl` / `clear_rctl`
    - `attach_zfs` / `detach_zfs`
    - `configure_iface` / `teardown_iface`
    - `add_pf_rule` / `remove_pf_rule`
    - `add_ipfw_rule` / `remove_ipfw_rule`
- Per-verb request structs (concrete fields, no shell-strings).
- Per-verb validators returning `"" | reason` — same code runs
  on caller (pre-flight) and daemon (post-receive) for defence
  in depth.
- Field-level validators exposed for reuse:
  jail name / hostname (RFC 1123) / absolute path (no `..`,
  no shell metas) / ZFS dataset / iface name (IFNAMSIZ) /
  MAC (rejects multicast bit) / IPv4 + IPv6 CIDR / pf+ipfw
  rule text / ipfw action (closed set).
- `tests/unit/privops_pure_test.cpp` — 46 ATF tests covering
  the verb name<->token round-trip, every field validator
  edge case, and per-verb request validation. Suite goes from
  1107 to 1153 tests, all passing.

### What comes next

Each subsequent 0.9.x release picks one verb (or one piece of
plumbing) and ships it end-to-end:

- **0.9.1** — JSON wire format on the control socket: parsers
  building request structs from `POST /v1/privops/<verb>`
  payloads, re-running `validate*()` on the daemon side. Still
  no handlers — the daemon returns 501 Not Implemented for
  every verb. This release nails down the wire shape so future
  releases can focus on handlers.
- **0.9.2 → 0.9.7** — one verb-handler per release, simplest
  first (`set_rctl` reuses the existing rctl(8) integration
  from `crate retune`), broadest last (`create_jail`).
- **0.9.8** — per-user namespacing: jail name prefix
  (`<user>-<jailname>`), per-user `/var/run/crate/<uid>/`,
  network sub-CIDR per user, RCTL accounting groups.
  Documentation: `docs/rootless-migration.md`.
- **0.9.9** — opt-out flag flip. The `crate.conf` knob
  `rootless: false` becomes the legacy escape hatch; default
  becomes "delegate to crated". Setuid bit still installed for
  backwards compat with operators who haven't migrated.
- **1.0.0** — setuid bit removed from the install target.
  Operators upgrading from <0.9.x see a one-line `pkg upgrade`
  warning pointing at the migration doc.

Foundations the rootless track stands on (already in tree,
shipped over earlier releases):

- 0.6.4 — WebSocket console listener (pattern for replacing
  cpp-httplib with a hand-rolled accept loop)
- 0.7.11 — control sockets with getpeereid + per-group access
- 0.7.14 — Capsicum sandbox (per-fd cap_rights_limit)
- 0.8.19 — filesystem-perm gate on the main socket
- 0.8.21 — spec registry `{name -> abs-path}`
- 0.8.23 — DrmSession via libseat (rootless DRM access)
- 0.8.24 — cap_syslog dual-write for audit resilience

### Why a pure-types module first

The verb set frozen up-front means wire format, daemon
handlers, and `crate(1)` callers can be developed against a
stable contract instead of a moving target. Validators
hard-link-tested at the pure-module level keep the security
boundary covered as crated grows. Subsequent PRs are
incremental: add wire parser → add handler → add caller →
release. No big-bang refactor.

### Files

- `lib/privops_pure.h` (new)
- `lib/privops_pure.cpp` (new)
- `tests/unit/privops_pure_test.cpp` (new)
- `Makefile` — `lib/privops_pure.cpp` added to `LIB_SRCS`,
  `TEST_LINK_SRCS`; `privops_pure_test` added to `UNIT_TESTS`.
- `tests/unit/Kyuafile` — `privops_pure_test` registered.
- `cli/args.cpp` — version string bumped to `crate 0.9.0`.
- `TODO` — Rootless containers entry annotated with the
  `0.9.0` foundation landing.

---

## [0.8.49] — 2026-05-08

LXQt 2.4 desktop examples.

Following the upstream LXQt 2.4.0 release (2026-04-20, which
split X11 and Wayland session settings and refreshed the panel /
session / runner components), four new specs land in
`examples/` covering the multi-instance crate use case:

- **`lxqt-desktop.yml`** — full session, `gui: auto` + VNC/noVNC
  (workstation analogue of `xfce-desktop.yml`). Typical RSS
  ≈ 250-350 MB; `limits.memoryuse=1G`.
- **`lxqt-desktop-nested.yml`** — Xephyr (`gui: nested`) variant
  for local "desktop walls" arranged via `crate gui tile`
  (which only handles nested sessions).
- **`lxqt-minimal.yml`** — slim stub: `lxqt-session` + panel +
  runner + openbox. Aimed at stacking many instances; RSS
  budget ≈ 512 MB per jail.
- **`lxqt-wayland.yml`** — experimental placeholder for
  `gui.mode: wayland` (added in 0.8.46). Marked as a stub
  pending FreeBSD port maturity for `lxqt-wayland-session` and
  a Wayland compositor (labwc / kwin / wayfire).

No code changes — examples only. The existing GUI infrastructure
(GuiRegistry display allocation, per-jail D-Bus isolation,
PipeWire socket bind from 0.8.44, PulseAudio compat from 0.8.47,
env-sanitize XDG_RUNTIME_DIR fix from 0.8.48, Wayland readiness
check from 0.8.45) already covers everything LXQt needs.

README desktop-applications list updated in both EN and UK.

---

## [0.8.48] — 2026-05-08

**Critical fix.** Env-sanitize at startup (`cli/main.cpp:42-69`)
was wiping `XDG_RUNTIME_DIR` from the operator's shell. That
broke the entire Wayland subsystem in setuid-prod since 0.8.18:
the Wayland-bind / PipeWire-bind / PulseAudio-bind blocks all
read `getenv("XDG_RUNTIME_DIR")` AFTER the wipe and got
`nullptr`, so they silently no-op'd.

Plus a small win on top of the fix: compositor-ID hint surfaced
in the `wayland-readiness` doctor check.

### The bug

Pre-0.8.48 the env-sanitize block at line 42-69 wiped `environ`
and rebuilt with a tight safelist:

```cpp
const char* term    = ::getenv("TERM");
const char* display = ::getenv("DISPLAY");
const char* wayland = ::getenv("WAYLAND_DISPLAY");
const char* lang    = ::getenv("LANG");
const char* xauth   = ::getenv("XAUTHORITY");
const char* nocolor = ::getenv("NO_COLOR");
// XDG_RUNTIME_DIR NOT preserved -> ::getenv() in setupX11
//                                   returns nullptr in setuid-prod
```

`XDG_RUNTIME_DIR` was missed when the env-sanitize landed; later
Wayland releases (0.8.18 / 0.8.44 / 0.8.45 / 0.8.47) all
predicated their bind blocks on this env var being non-null.
Result: the entire Wayland audio + video binding chain was a
silent no-op for any setuid invocation. Operators reproducing
locally without the setuid wrapper saw it work; under
production install (setuid 04755) it didn't.

This is exactly the class of bug we hunted in 0.8.31 — operator
config (in this case `gui: auto`) parsed and validated cleanly,
but the runtime silently dropped the binding.

### Fix

Add `XDG_RUNTIME_DIR` and `XDG_CURRENT_DESKTOP` to the env-
sanitize preserve list:

```cpp
const char* xdgRun  = ::getenv("XDG_RUNTIME_DIR");
const char* xdgCur  = ::getenv("XDG_CURRENT_DESKTOP");
// ... wipe environ + safelist re-set ...
if (xdgRun)  ::setenv("XDG_RUNTIME_DIR", xdgRun, 1);
if (xdgCur)  ::setenv("XDG_CURRENT_DESKTOP", xdgCur, 1);
```

After this, all the Wayland releases since 0.8.18 actually do
what their CHANGELOG entries claimed.

### Compositor-ID hint (small win)

`crate doctor wayland-readiness` now appends compositor identity
from `XDG_CURRENT_DESKTOP` to the pass message:

```
gui   wayland-readiness   PASS    ready for `gui: auto` — Wayland
                                  socket /var/run/user/1000/wayland-0 +
                                  PipeWire core/manager present at
                                  /var/run/user/1000 [compositor: sway]
```

Helps operators confirm doctor sees the right session — without
the hint it's not obvious which compositor exposed the socket
(Sway / Hyprland / KDE Plasma / GNOME / labwc).

Hint added to two paths: the audio-silent-but-otherwise-ready
pass and the fully-ready pass. Empty hint when env unset (SSH
session, init script without DE bootstrap, etc.) — falls
through silently.

### What this release does NOT do

- **Audit other env-sanitize gaps** — XDG_RUNTIME_DIR was the
  obviously-broken one because it gated multiple bind blocks;
  there could be others (e.g. `PIPEWIRE_RUNTIME_DIR` is
  technically supported by libpipewire as an override but
  defaulted from XDG_RUNTIME_DIR which we now preserve, so
  fine in practice). A systematic audit is tracked.
- **Tests for env preservation** — would need integration test
  that exec's the setuid binary with a known env and checks
  what made it through. Not in unit-test scope.
- **Compositor-ID hint in failure paths** — only added to the
  two pass paths where operator most cares about confirmation.

1107/1107 unit tests pass locally.

---

## [0.8.47] — 2026-05-08

PulseAudio compat socket bind for `gui: auto` / `gui: wayland`.
Closes the gap left by 0.8.44 (PipeWire-only); apps still on
PulseAudio (Discord, OBS Studio's PulseAudio backend, some
legacy Qt apps) now get sound in the jail too.

### What this release adds

```
host                                            jail
$XDG_RUNTIME_DIR/pulse/native     <--nullfs-->  /tmp/wayland/pulse/native
```

The bind needs a sub-directory (`pulse/`) on the jail side
because PulseAudio convention puts the socket inside that
subdir; flat bind from 0.8.44 doesn't apply. crate creates
`/tmp/wayland/pulse/` on demand at jail-start time, then
nullfs-binds the socket file.

`XDG_RUNTIME_DIR=/tmp/wayland` env in the jail (set by 0.8.18 /
0.8.44 already) makes `libpulse` look in the right place
without operator config.

### Implementation

- New pure helper `RunGuiPure::pulseSocketRelpath()` returns
  `"pulse/native"` (single string — only one PulseAudio socket
  per session). Distinct from `pipewireSocketNames()` which
  returns flat names.
- New runtime block in `lib/run_gui.cpp` after the PipeWire
  block: detects sub-dir form via `find('/')`, creates the
  parent (`/tmp/wayland/pulse/`) before touching the bind
  target, then nullfs-binds.
- 2 new ATF cases (canonical relpath, sub-dir-shape sanity).

### What this release does NOT do

- **`pulse/cli` inspector socket** — useful for `pactl
  list-sinks` from inside the jail. Operators using
  PulseAudio-native typically don't need pactl in-jail; we'd
  add it as a list extension if a real ask comes in.
- **Direct device access** (`/dev/dsp`, `/dev/sndstat`) —
  some legacy apps want raw OSS. crate doesn't unhide audio
  devfs entries today; tracked separately.

1107/1107 unit tests pass locally.

---

## [0.8.46] — 2026-05-08

Two small Wayland-track items:

1. **`gui.mode: wayland`** — explicit Wayland-only spec mode.
   Strict counterpart to `gui: auto` for operators who don't
   want X11 fallback (security-conscious — the X11 socket bind
   is a real attack-surface widening).
2. **`gui/resolution` ignored warning** — surfaces at `crate
   validate` time when operator sets `resolution: 1920x1080`
   together with a mode where the host compositor decides the
   resolution.

### `gui.mode: wayland`

Pre-0.8.46 the operator could only get Wayland binding via
`gui: auto`, which falls back to shared X11 (with cookie copy)
when both `$DISPLAY` and `$WAYLAND_DISPLAY` are set. For
operators who explicitly don't want the X11 socket bind:

```yaml
gui:
  mode: wayland     # 0.8.46: Wayland-required, no X11 fallback
```

Behaviour:

- **`WAYLAND_DISPLAY` unset** → ERR at jail start (refuse to
  silently downgrade to no-display jail)
- **`WAYLAND_DISPLAY` set, `XDG_RUNTIME_DIR` set, socket exists**
  → bind Wayland socket + PipeWire sockets (same as `gui: auto`
  Wayland branch)
- **`/tmp/.X11-unix` is NOT bound** — the in-jail process can't
  open the host's X server even if it tries
- **`DISPLAY` env is NOT set in the jail**
- **`XAUTHORITY` is NOT copied**

Strict semantic — operator opted out of X11 fallback. If the
user's compositor crashes mid-session, the jail won't silently
slide onto X11 next time.

### `gui/resolution` ignored warning

`crate validate` now surfaces:

```
warning: gui/resolution is ignored when gui/mode resolves to
shared or wayland (the host compositor decides resolution via
wl_output / X11 root window size); only honoured for
mode=nested (Xephyr) and mode=headless (Xvfb)
```

Triggers when `gui.resolution` differs from the default
`"1280x720"` AND mode is `wayland` / `auto` / `shared`. Avoids
the "I set resolution: 1920x1080 but my Wayland jail is still
showing 4K" confusion.

### Implementation

- `lib/spec.cpp` accepts `wayland` in both the scalar shorthand
  and the `gui.mode` map field (rejected at parse time
  pre-0.8.46)
- `lib/run_gui.cpp::resolveGuiMode` routes `mode=wayland` to
  the existing shared block via `return "shared"`. New
  `isWaylandFlow` flag inside `setupX11` differentiates from
  `isAutoFlow`:
  - X11 socket bind / DISPLAY env / XAUTHORITY copy gated on
    `!isWaylandFlow`
  - Wayland + PipeWire bind gated on `isAutoFlow ||
    isWaylandFlow`
  - `WAYLAND_DISPLAY` unset → ERR (no fallback)
- `lib/validate_pure.cpp` adds the resolution-ignored warning
  to the existing warn-collection block

No new pure helpers; the change is dispatch flag + spec
validation strings.

### What this release does NOT do

- **Test for the `wayland` mode parsing** — would need YAML-load
  spec test infrastructure that doesn't exist; the existing
  scalar-shorthand and map-mode validators cover the strings
  via inline checks
- **Nested Wayland (cage / labwc)** — separate architectural
  item; tracked
- **Wayland VNC (`wayvnc`)** — separate; tracked

1105/1105 unit tests pass locally.

---

## [0.8.45] — 2026-05-08

`crate doctor wayland-readiness` check — predicts whether
`gui: auto` will succeed at binding the host's compositor and
audio sockets, so operators catch silent-broken-jail cases at
diagnostic time instead of after starting firefox and noticing
no audio / blank window.

### Outcomes

| Operator state | Severity | Message hint |
|---|---|---|
| `WAYLAND_DISPLAY` unset | info pass | "X11-only or headless; if you expected Wayland, check compositor exports it" |
| `WAYLAND_DISPLAY` set, `XDG_RUNTIME_DIR` unset | warn | "mount will be skipped; check login script" |
| `WAYLAND_DISPLAY` not a valid basename | warn | "same diagnostic that runtime would emit at jail-start time" |
| Socket file missing | warn | "compositor may have crashed" |
| Socket OK, PipeWire missing | pass | "video will work; in-jail audio will be silent — install/start pipewire" |
| Socket OK, PipeWire partial | warn | "pipewire-manager hasn't started; service pipewire onestart" |
| All sockets present | pass | "ready for `gui: auto`" |

### Implementation

`checkWaylandReadiness` in `lib/doctor.cpp`, runs after
`checkDrmSession` (both fall under the `gui` category from 0.8.23):

- Reads `$WAYLAND_DISPLAY` + `$XDG_RUNTIME_DIR` from the env
  (preserved through `cli/main.cpp` setuid env-sanitize for
  exactly this reason)
- Validates basename via the same `RunGuiPure::parseWaylandDisplay`
  parser the runtime uses — ensures doctor flags exactly what
  `gui: auto` would reject
- Stat's the resolved socket path (`$XDG_RUNTIME_DIR/<basename>`)
- Stat's each PipeWire socket from `RunGuiPure::pipewireSocketNames()`
  (0.8.44) — same source-of-truth list as the runtime

No new pure helpers — the analysis is all dispatching env-var
strings + filesystem stat into pre-existing parsers. Tests would
require mocking `getenv` + `stat`; deferred. The pre-existing
parser tests (0.8.18 + 0.8.44) cover the validator inputs the
check hands off.

### What this release does NOT do

- **Stat-mock unit tests** — environment + filesystem probes
  aren't easily ATF'd. The pre-existing parser tests cover the
  string-handling part; the boolean dispatch is straight-through.
- **Wayland VNC readiness (`wayvnc`)** — separate concern;
  tracked when Wayland VNC ships.
- **Compositor identity detection** (Sway / labwc / Hyprland /
  KDE Plasma / GNOME) — pure ID is informational. Can land
  later as a doctor sub-check ("WAYLAND_DISPLAY=wayland-0,
  compositor=sway/1.10").

1105/1105 unit tests pass locally.

---

## [0.8.44] — 2026-05-08

PipeWire socket bind for `gui: auto` — closes the silent
audio-broken case for Wayland (and X11 + PipeWire) desktop
jails.

### The problem

Pre-0.8.44, an operator who wrote `gui: auto` and ran firefox
inside the jail saw video work (Wayland socket bound by 0.8.18,
DRM unhid by 0.8.11) but **no sound** — WebRTC mute, Discord
silent, video calls one-way. PipeWire's sockets weren't bound.
This was a silent-broken-feature: the operator got no warning,
just dead audio.

### What this release adds

`gui: auto` now also binds PipeWire sockets from the host's
`$XDG_RUNTIME_DIR` into the jail's `/tmp/wayland/`:

```
host                                                 jail (in-mount)
$XDG_RUNTIME_DIR/pipewire-0           <--nullfs-->   /tmp/wayland/pipewire-0
$XDG_RUNTIME_DIR/pipewire-0-manager   <--nullfs-->   /tmp/wayland/pipewire-0-manager
```

Plus sets in-jail `XDG_RUNTIME_DIR=/tmp/wayland` (idempotent
with the Wayland branch) so PipeWire's auto-discovery finds the
sockets.

Independent of Wayland: an X11 + PipeWire setup (legacy X
session with modern audio stack) is also a valid configuration
and the bind fires there too. Gated only on `gui: auto`.

Best-effort: any individual socket missing on the host is
skipped silently — operators on PulseAudio-only systems (no
PipeWire) see no error or noise, just no audio bind. Hard
failures (mount errors) log a yellow warning but don't abort
the jail start.

### Implementation

Pure helper in `lib/run_gui_pure.{h,cpp}`:

- `pipewireSocketNames()` — returns the fixed list
  `["pipewire-0", "pipewire-0-manager"]`. Order matters
  (libpipewire opens client API socket before manager).
  Pure, testable; future audit can confirm the list against
  `pkg info -l pipewire | grep .sock`.

Runtime in `lib/run_gui.cpp` (parallel block to the existing
Wayland binding from 0.8.18):

- Iterate `pipewireSocketNames()`, skip any socket missing on
  the host
- Touch a placeholder file at the jail-side target (FreeBSD
  nullfs needs an existing target)
- `mount("nullfs", target, hostSock, MNT_IGNORE)`
- Set `XDG_RUNTIME_DIR=/tmp/wayland` if any socket was bound

2 new ATF unit cases:

- `pipewireSocketNames_lists_two_canonical` — pin the order +
  count
- `pipewireSocketNames_excludes_pulse_compat` — defensive guard
  against an accidental future `pulse/native` addition that
  would break the flat-bind strategy (the path contains a slash;
  belongs in a separate subdir bind)

### What this release does NOT do

- **PulseAudio compat socket (`pulse/native`)** — lives under
  `$XDG_RUNTIME_DIR/pulse/`, requires a sub-directory bind. Most
  modern apps use PipeWire native; PulseAudio compat tracked as
  a follow-up if a real ask comes in.
- **Operator opt-out** — there's no `gui.audio: false` flag.
  Operators who want audio-isolated jails today must avoid
  `gui: auto` and configure manually. Tracked.
- **Doctor check** — `crate doctor` doesn't yet verify PipeWire
  socket presence. Tracked for 0.8.45 (Wayland readiness check
  will surface this together).
- **PipeWire client perms** — same caveat as Wayland: sockets
  are typically mode 0700 owned by the operator's UID. Jails
  running as root (default without `user:` field) bypass perms
  and work; jails with `user:` may hit permission-denied.
  Documented in the 0.8.18 Wayland section; same applies here.

1105/1105 unit tests pass locally.

---

## [0.8.43] — 2026-05-08

`crate-hub schedule <jail-name>` CLI helper — closes the
hub-scheduling loop. 0.8.40 shipped the
`/api/v1/scheduling/least-loaded` endpoint and pointed operators
at a manual `curl + jq + crate migrate` pipeline. This release
ships the helper that does it in one invocation.

### Operator UX

```sh
% crate-hub schedule myapp \
    --from alpha:9800 \
    --from-token-file /etc/crate/.alpha-admin \
    --to-token-file /etc/crate/.beta-admin \
    --current alpha
crate-hub schedule: target='beta' host='beta:9800', invoking `crate migrate`...
migrate: ...
```

When anti-flap kicks in (current node already least-loaded
within 10% tolerance), the helper exits 0 without invoking
`crate migrate`:

```
crate-hub schedule: 'myapp' stays on 'alpha' (already on
least-loaded; no migration needed)
```

`--dry-run` prints the resolved target + the `crate migrate`
argv that would be exec'd, without exec'ing — useful in
shell wrappers / cron jobs that want to log the decision
before acting.

### Implementation

The helper lives in the existing `crate-hub` binary as a
subcommand (no new package, no new install target). When
invoked as `crate-hub schedule <…>`, dispatch in
`hub/main.cpp` runs the one-shot CLI path and exits without
starting the daemon.

Pure helpers in `hub/scheduling_pure.{h,cpp}` (extending the
0.8.40 module):

- `buildLeastLoadedUrl(hubUrl, currentNodeHint)` — composes
  the endpoint URL; tolerates a trailing `/` on the base;
  percent-encodes the hint for the `?current=` param;
  returns just the path when called with empty base (so the
  CLI can pass it to `httplib::Client::Get(path)` without
  doubling up scheme+host)
- `extractTargetField(jsonBody)` — regex-based field pull;
  handles `"target":"alpha"` AND `"target":null`; tolerates
  jq-style whitespace around the colon. Mirrors the existing
  `lib/migrate.cpp::extractFileField` pattern (no JSON
  library dragged in — the format is daemon-controlled and
  stable)
- `extractHostField(jsonBody)` — same shape for the host
- `buildMigrateArgv(crate, jail, fromHost, toHost,
  fromTokenFile, toTokenFile)` — canonical `crate migrate`
  argv as a single source of truth

Runtime in `hub/main.cpp::scheduleSubcommand` does the HTTP
GET via cpp-httplib's `Client`, decodes the response, prints
the rationale, and `execv`'s `/usr/local/bin/crate migrate`
(replaces the helper process — operator's exit code is
`crate migrate`'s exit code).

10 new ATF unit cases on the pure helpers (URL composition
across base/trailing-slash/empty-base/hint-encoding variants,
target/host extraction across quoted/null/whitespace/missing
input, migrate argv shape).

### What this release does NOT do

- **Auto-detect `--from <host>`** — the helper requires the
  operator to pass the source `host:port`. Could be derived
  from `/api/v1/nodes` lookup-by-name, but that adds a second
  HTTP request and complicates error handling.
- **Resource-aware confidence threshold** — `--min-confidence
  N` flag for cron jobs to skip low-confidence recommendations
  is straightforward but out of scope here.
- **Auto-token-discovery** — `crate migrate`'s token-file
  contract is operator-managed (chmod 600 paths). The helper
  passes them through verbatim.

1103/1103 unit tests pass locally.

---

## [0.8.42] — 2026-05-07

**Documentation-only release.** Expanded the `Rootless containers`
TODO entry with an honest assessment of the current setuid root
hardening state, foundations already laid, and the actual scope
of the refactor.

### What changed

The pre-0.8.42 TODO entry was a 7-line summary that read like
"setuid root is bad, rootless is good". That framing
mischaracterised the codebase — the current setuid model has the
expected hardening for a 2026 setuid binary:

- env-sanitization at startup (CWE-426 + CWE-250 explicitly cited)
- absolute paths via `CRATE_PATH_*` for every external binary
- all execs via `execv` with explicit argv (no shell, no
  `system()`/`popen()` calls anywhere in the tree)
- pure-module validators on every operator-supplied string
- audit logging of every mutating command

The new TODO entry:

1. Names the current hardening explicitly so future readers
   don't think rootless is "fixing security holes"
2. Lists the three real reasons rootless still matters
   (blast-radius reduction on hypothetical 3rd-party CVE,
   multi-tenant safety, compliance "no setuid root" policies)
3. Catalogs foundations already in the tree (0.6.4, 0.7.11,
   0.7.14, 0.8.19, 0.8.21, 0.8.23, 0.8.24)
4. Itemises the work needed (privileged-daemon protocol,
   `lib/run.cpp` split, per-user resource namespacing, setuid
   bit removal, docs, security-boundary tests)
5. Estimates 4-6 weeks / ~10 point releases (0.9.0 → 1.0.0)
6. Names the trigger conditions that would move it from
   "tracked" to "current priority"

No code changes. Just clarity for future readers / contributors
considering picking the work up.

---

## [0.8.41] — 2026-05-07

`crate update TARGET --pkg-only` — in-place pkg upgrade inside a
running jail. Closes the medium-priority TODO item (the full
base-system update remains open, see "What this release does NOT
do" below).

### Operator pain pre-0.8.41

To pick up new package versions, operators had to:

1. `crate stop myapp`
2. Edit the spec / use a fresh tag
3. `crate create -s myapp.yml -o myapp.crate`
4. `crate run -f myapp.crate`

…losing the jail's in-memory state, warm caches, open tabs / DB
connections, and any RAM-backed data. For a long-running web app
or postgres, that's a non-trivial outage every time you want a
security patch.

### What 0.8.41 ships

```sh
% sudo crate update myapp --pkg-only -n     # see what's pending
update: pkg upgrade in jail 'myapp' (jid 5) (dry-run)
The following 3 package(s) will be upgraded:
  curl: 8.5.0 -> 8.7.1
  nginx: 1.24.0_1 -> 1.26.0
  ...
update: dry-run complete; nothing applied

% sudo crate update myapp --pkg-only -y     # apply, skip confirm
update: pkg upgrade in jail 'myapp' (jid 5)
[5/5] Fetching ... done
[5/5] Installing ... done
update: pkg upgrade succeeded in 'myapp'
```

The jail keeps running through the upgrade. `pkg upgrade`'s
existing post-install scripts handle service restarts where
appropriate (rc.d scripts, package-shipped service definitions);
for app-level reload, the operator's existing healthcheck /
service-monitor hooks fire as usual.

### Why `--pkg-only` is mandatory

Full base-system update touches `/usr/lib`, `/usr/sbin`, `/lib`
while the jail is using them — needs a snapshot+rollback dance
plus a managed restart. That's a much bigger surface (file-by-
file replacement strategy, library symbol-version checks, jail
restart timing, recovery on partial failure). 0.8.41 commits to
pkg-only so the contract is clear; a future release tackles the
base-system path with the design pass it deserves.

If the operator omits `--pkg-only`, validation rejects the
command with a clear message:

```
error: `crate update` currently requires --pkg-only
       (full base-system update tracked separately)
```

### Implementation

- New `enum Command` value `CmdUpdate`, `Args.updateTarget /
  updatePkgOnly / updateDryRun / updateAssumeYes` fields.
- `lib/update.cpp::updateCommand` resolves the jail (name or
  JID), validates `--pkg-only` is set, dispatches
  `JailExec::execInJail(jid, [pkg, upgrade, [-n], [-y]])`.
- Audit-log entry added (`ev.cmd = "update"`) — same shape as
  other mutating commands so cron/eyeball auditors pick it up.
- Bash + zsh completions updated.

### What this release does NOT do

- **Base-system update** — file-by-file replacement of
  `/usr/lib/...` while the jail's processes hold those files
  open is non-trivial. Tracked as a separate item; needs the
  snapshot-and-rollback design pass.
- **Auto-restart of foreground command** — pkg's post-install
  scripts handle rc.d services; for the spec's `start: <cmd>`
  foreground process, the operator runs `crate restart` if the
  upgrade replaced the binary they're serving from. Adding
  auto-restart is a behavioural choice with operator-config
  implications (mid-upgrade outage vs. stale-binary risk);
  defer.
- **Rollback on failure** — pkg's atomic install model handles
  partial failures within itself. Rollback to a pre-upgrade
  snapshot needs the snapshot-and-rollback work above.

1093/1093 unit tests pass locally.

---

## [0.8.40] — 2026-05-07

Hub scheduling — `GET /api/v1/scheduling/least-loaded` returns a
recommendation for which node to place the next jail on. Closes
the medium-priority TODO item; operators get a one-liner to
discover the best target host without manual `for host in $hosts;
do curl .../containers; done | sort | head` analysis.

### What this release adds

```
% curl -s http://hub:9001/api/v1/scheduling/least-loaded | jq
{
  "status": "ok",
  "data": {
    "target": "alpha",
    "host": "alpha.example.com:9800",
    "container_count": 3,
    "runner_up_count": 5,
    "confidence": 40,
    "rationale": "place on 'alpha' (count 3 vs runner-up 'beta' count 5)"
  }
}
```

Operator workflow:

```sh
target=$(curl -s http://hub:9001/api/v1/scheduling/least-loaded \
           | jq -r .data.host)
crate migrate myjail --to "$target" \
  --from-token-file .source-token --to-token-file .dest-token
```

### Anti-flap (`?current=<name>`)

Without anti-flap, the recommendation can ping-pong: jail A on
node `alpha` (count 3), jail B arrives on `beta` (count 4) —
next call recommends `alpha` again, etc. The `?current=` query
param lets the caller say "I'm already on this node; only
recommend a move if it's a meaningful improvement":

```
% curl -s 'http://hub:9001/api/v1/scheduling/least-loaded?current=beta' | jq
{
  "data": {
    "target": "beta",
    "container_count": 5,
    "rationale": "keep on 'beta' (count 5 within 10% of least-loaded 'alpha' count 5)"
  }
}
```

When the current node's count is within 10% of the least-loaded
node, scheduling recommends keeping the container in place.
Threshold is `SchedulingPure::kAntiFlapPercent` — 10% by design,
configurable later if a real ask comes in.

### Confidence score (0..100)

| Scenario | Score |
|---|---|
| Single reachable node | 100 |
| Anti-flap fires (keep current) | 100 |
| Big spread (1 vs 100 containers) | ~99 |
| Tight spread (10 vs 11) | ~9 |
| Tied at non-zero | 0 |
| All nodes empty (multi-tie at zero) | 50 |

The score is a hint to the operator: low confidence means
"either choice is fine, don't sweat it"; high means "this is
clearly the right place".

### Implementation

Pure module `hub/scheduling_pure.{h,cpp}`:

- `NodeView` — `{name, host, reachable, containerCount}`,
  fed from existing `AggregatorPure::countTopLevelObjects`
- `pickLeastLoaded(nodes, currentNodeHint = "")` — returns
  `Recommendation` with target name/host, counts, confidence,
  human-readable rationale
- `renderRecommendationJson` — emits the data envelope shown above
- 14 ATF unit cases cover empty input, all-unreachable,
  lowest-count picking, unreachable-skip, stable name tie-breaker,
  sole candidate, confidence scaling (big vs tight spread),
  anti-flap keep / migrate / unknown-hint / unreachable-hint,
  JSON shape + special-char quoting

Endpoint in `hub/api.cpp` at `GET /api/v1/scheduling/least-loaded`,
reuses the same poller-cached node statuses as `/api/v1/aggregate`.
No additional polling.

### What this release does NOT do

- **`crate-hub schedule <crate-file>` CLI helper** — operators
  on the curl + jq + migrate path today. CLI sugar tracked.
- **CPU/memory-based scoring** — `containerCount` is a proxy.
  Real load metrics need crated to expose `loadavg_1min` /
  `mem_free` from `/api/v1/host` (currently static info only).
  Tracked for a future "richer hub metrics" sprint.
- **Datacenter-aware scheduling** — the endpoint operates on the
  whole cluster; per-DC placement could be a `?datacenter=foo`
  filter. Operator can filter clientside today via
  `/api/v1/datacenters`.
- **Resource-aware refusal** — endpoint always recommends
  *something* if any reachable node exists. A future "no
  candidate has capacity" gate would need the real-load
  metrics above.

1093/1093 unit tests pass locally.

---

## [0.8.39] — 2026-05-07

**Bug fix.** Closes long-standing **bug#239590** (host-LAN-loopback
rejected by ipfw auto-fw). Pre-0.8.39, a jail with
`network: auto` + `inbound-tcp: 8080` was reachable from external
LAN clients (`nc <host-LAN-IP> 8080` from another machine works)
but rejected from the host itself (`nc <host-LAN-IP> 8080` on the
crate host returned "Connection refused"). External `pf` deployments
weren't affected — the bug was specific to the ipfw auto-fw branch
shipped in 0.8.2.

### Why it broke

Host-self packets to the host's own LAN IP take the kernel's lo0
shortcut — they never traverse the external interface (`em0` /
`vtnet0` / etc.). The existing auto-fw rules:

```
ipfw add 40000+jid nat 30000+jid ip from <jail> to any out via em0   # outbound SNAT
ipfw nat 30000+jid config if em0 redir_port tcp 10.66.0.5:80 8080    # inbound rdr
```

…both pinned to `via em0`, so host-loopback bypassed them entirely.
The packet hit the host's local TCP stack on port 8080, which had
nothing bound, and got RST.

### Fix

One additional ipfw rule per jail at rule ID `41000+jid`:

```
ipfw add 41000+jid nat 30000+jid tcp from me to me
```

`from me to me` matches host-self TCP traffic without `via <iface>`,
so it fires on the lo0 path too. The rule passes the packet through
the same NAT instance (`30000+jid`); the redir_port table inside
that NAT looks up dst-port and rewrites destination address+port
to the jail. External clients still hit the original
`40000+jid` + `via em0` rules — no behaviour change for the
non-loopback path.

Now from the host:

```
% nc 192.168.1.10 8080      # host's own LAN IP -> jail
HTTP/1.1 200 OK
...
```

### Implementation

- Pure helpers in `lib/auto_fw_pure.{h,cpp}`:
  - `loopbackRuleIdForJail(jid)` → `41000 + jid`
  - `buildIpfwHostLoopbackNatArgv(ruleId, natId)` → the rule above
- Reserved-range scanner (`pickOrphanIpfwRulesByJid`) narrowed
  from "anything in 40000-49999" to specific sub-ranges
  (`40000+jid` for main, `41000+jid` for loopback). Stray rules
  in the broader range are now treated as operator-managed and
  left alone — fewer false-positive orphans.
- `lib/run.cpp` ipfw branch installs the loopback rule after the
  main NAT-activation rule; cleanup deletes it before the main
  rule. Soft-fail with warning if loopback install fails — the
  external-LAN-client path still works.
- `lib/doctor.cpp` updated to recognise `41000+jid` in its
  `validNatRuleIds` set so doctor doesn't false-warn.

3 new ATF unit cases:
- `loopback_rule_id_distinct_from_main` — different sub-ranges
- `loopback_argv_shape` — the canonical `from me to me` form
- `orphan_scan_recognises_loopback_range` — round-trip with
  the reserved-range scanner

### What this release does NOT do

- **UDP host-loopback** — only TCP. Operators rarely need
  UDP-self-loopback (DNS / discovery don't typically loop this
  way); tracked if a real ask comes in.
- **pf branch** — pf already handles host-loopback correctly
  via its built-in `route-to` / `redirect-to` semantics on lo0.
  Operators on `firewall_backend: pf` aren't affected by
  bug#239590.
- **Range port-forwards (`ports: 8000-8999`)** — the loopback
  rule fires regardless, but the NAT instance's redir_port table
  must contain a matching entry. Range entries work the same way
  as for external clients (per 0.8.3); the fix here just routes
  host-self traffic into the same machinery.

1079/1079 unit tests pass locally.

---

## [0.8.38] — 2026-05-07

**Documentation-only release.** Cleanup of TODO/TODO2 to reflect
the audit-closure sprint (0.8.22-0.8.37) and the broader "easy +
medium" sprint before it.

### What changed

- **TODO:** moved `network: auto` and `gui: auto` from
  "Medium priority" to "Done (removed)" — both shipped, the
  `*Shipped*` annotations had become noise. Added concise
  one-liners under "Done" pointing at the assembling releases.
- **TODO:** added two new Medium-priority items that match the
  state of the codebase:
  - `crate update TARGET --pkg-only` — tractable single-release
    in-place pkg upgrade; full base-system update remains big.
  - Hub scheduling — `/api/v1/scheduling/least-loaded` endpoint
    + CLI helper. Anti-flap notes included.
- **TODO:** Low-priority items reframed as "future enhancements
  (architectural)" with the explicit note that each is multi-week
  / multi-release work, not suitable for one-shot sprints.
- **TODO:** Unix-socket peer credentials item updated to reflect
  0.8.19's filesystem-perm partial mitigation; clarifies what's
  open (true getpeereid via cpp-httplib refactor).
- **TODO:** known bug `bug#239590` (host-LAN inbound rejected by
  ipfw) gets a concrete reproducer + likely fix outline. Tractable
  in a single release; tracked for 0.8.39.
- **TODO2:** `crate vm-wrap` (item B) marked as **SHIPPED in
  0.8.16**. Item A (full bhyve backend) still open with the
  original 2-3 week estimate.

No code changes. Just clarity for future readers / contributors.

---

## [0.8.37] — 2026-05-07

`crate clean` now sweeps orphan ipfw rules and NAT instances in
crate's reserved ranges. Wires `IpfwOps::deleteRule` and
`IpfwOps::deleteNat` (already used at jail-teardown for
non-orphan paths) into a sweep section that removes leftovers
from crashed jails. `crate doctor` (0.8.14) has been *warning*
about these for a while; this release actually deletes them.

### What this release adds

A 5th section in `lib/clean.cpp::cleanCrates` between the
existing COW-overlay sweep and the spec-registry orphan sweep.
Three reserved ranges are checked:

| Range | Purpose | Delete via |
|---|---|---|
| `20000..29999` | throttle pipe binds (per-jail pair, 0.7.7) | `IpfwOps::deleteRule` |
| `30000..39999` | auto-fw NAT instances (per-jail, 0.8.0) | `IpfwOps::deleteNat` |
| `40000..49999` | auto-fw NAT-rule pointers (per-jail, 0.8.0) | `IpfwOps::deleteRule` |

For each range, pure helper in `lib/auto_fw_pure.cpp` parses
`ipfw -q list` (or `ipfw nat show`), maps rule number → jid,
and returns the orphan IDs. `crate clean` then iterates and
deletes via the IpfwOps helpers.

Throttle bind delete is soft-fail: throttle uses *pairs* of
rules per jail (`20000+jid*2`, `20000+jid*2+1`) and operators
sometimes half-clear via `crate throttle --clear`, leaving one
rule of a pair. Best-effort delete avoids spurious warnings on
that path.

### Pure helpers

Three new functions in `AutoFwPure`:

- `pickOrphanIpfwRulesByJid(listOutput, runningJids)` —
  rules in `40000..49999` whose `n - 40000` jid isn't running
- `pickOrphanIpfwThrottleRulesByJid(...)` — same for
  `20000..29999`, jid derived as `(n - 20000) / 2`
- `pickOrphanIpfwNatIds(natListOutput, runningJids)` —
  parses `ipfw nat <id> config ...` lines (different format
  than rule list)

6 ATF unit cases cover normal path, out-of-range filtering,
CRLF tolerance, throttle pair-divisor logic, NAT-line skip
for non-NAT noise.

### What this release does NOT do

- **Wire `IpfwOps::deleteRulesInSet`** — the audit-targeted
  helper. Crate's per-jail rule numbers aren't grouped into
  ipfw "sets" today; they're individual numbered rules. Wiring
  `deleteRulesInSet` requires the auto-fw runtime to refactor
  toward `add set <set> <num> ...` form, which is a larger
  architectural change. Tracked in `lib/ipfw_ops.h` doc comment.
- **Refactor `doctor::checkIpfwReservedRanges`** to use the new
  pure helpers — it does its own inline scan today. Could share
  with clean now; deferred to keep this release minimal.
- **Throttle pipe deletion** (`10000..19999`) — pipes need
  `ipfw pipe N delete` which doesn't have an IpfwOps wrapper
  yet. Operator runs that by hand for now.

1076/1076 unit tests pass locally.

---

## [0.8.36] — 2026-05-07

`crate gui screenshot` uses native libX11 when available, dropping
two fork+exec calls per screenshot. Wires `X11Ops::screenshot`
which existed since the X11 wrappers landed but had no production
caller — `getResolution` was the only `X11Ops::*` function in use.

### What changes

| Build | Pipeline | fork+exec count |
|---|---|---|
| Pre-0.8.36 | `xwd` -> `xwdtopnm` -> `pnmtopng` -> PNG | 3 |
| 0.8.36, `WITH_X11` | `X11Ops::screenshot` (in-process PPM) -> `pnmtopng` -> PNG | 1 |
| 0.8.36, no `WITH_X11` | falls back to xwd pipeline | 3 |
| 0.8.36, `.ppm`/`.pnm` output | `X11Ops::screenshot` only | 0 |

Operator sees which path was used in the success message:

```
% crate gui screenshot firefox -o snap.png
Screenshot saved (native libX11): snap.png

% crate gui screenshot firefox -o snap.ppm
Screenshot saved (native libX11, PPM): snap.ppm
```

`xwd` + `xwdtopnm` are still required for builds without
`WITH_X11`, so the `xorg-xwd` package dependency stays for
non-libX11 builds. With `WITH_X11=1`, only `pnmtopng` is needed
on the host (and only for non-PPM output).

### Implementation

- `gui.cpp::guiScreenshot` branches on `X11Ops::available()`
- Lower-cases the output filename to detect `.ppm` / `.pnm`
  suffixes — those skip the conversion entirely
- Soft-fall-through: if X11Ops is built in but `XOpenDisplay`
  fails (XAuth not copied in, display permissions, etc.),
  warns and falls back to `xwd` rather than aborting
- Makefile moves `lib/x11_ops.cpp` out of the `WITH_X11`
  conditional — `available()` always links and returns
  false-or-true per build

### What this release does NOT do

- **Wire `X11Ops::isDisplayAvailable` / `setResolution`** —
  no natural caller. `gui resize` already uses xrandr(1)
  shell; refactoring to native is a separate effort.
- **PNG output without `pnmtopng`** — needs libpng linkage,
  which is a new dependency. Defer.
- **Multi-monitor / partial-region capture** — `screenshot`
  only does the root window. Operators wanting subregion
  pass through xwd's `-icmap -silent` flags by hand.

1070/1070 unit tests pass locally.

---

## [0.8.35] — 2026-05-07

`crate doctor --refresh-cache` — drops the in-memory NetDetect
default-route cache before running checks. Wires
`NetDetect::clearCache` which was declared in 0.8.6 but had no
caller until now.

### Why operators want this

`NetDetect::defaultIfaceCached` (0.8.6) parses
`route -4 get default` once per process and caches the result.
That's correct for `crate run` (one-shot) but inconvenient for
**crated** which is a long-lived daemon — when the upstream
router gets restarted and the host's default route shifts to a
different interface, crated keeps using the cached old name
until restart.

```
% sudo crate doctor --refresh-cache
... (runs checks with fresh route -4 get default lookup) ...
```

The cache clear is cheap (one static-string assignment) and
survives the doctor run, so subsequent `crate run` calls
within the same process pick up the fresh value.

### What this release does NOT do

- **Hot-reload signal for crated** — refreshing the cache via
  `crate doctor` is per-process. crated has its own NetDetect
  cache that's separate. A SIGHUP handler that calls
  `clearCache` on the daemon side is the natural follow-up;
  not in scope here.
- **Refresh-on-route-change** — kqueue + RTM_NEWADDR/RTM_DELADDR
  notifications could auto-clear the cache. Significant
  surface; deferred.
- **Clear OTHER caches** — auto-fw kldstat probe, RCTL probe,
  etc. Scope creep; one cache per release.

1070/1070 unit tests pass locally.

---

## [0.8.34] — 2026-05-07

`crate clean` now sweeps spec-registry orphans — entries
mapping `{jail-name -> abs-crate-path}` whose `.crate` file no
longer exists on disk. Wires `SpecRegistry::remove` which was
declared in 0.8.21 but had no caller until now.

### Why this matters

`crate run -f /home/op/firefox.crate` registers the path
(0.8.21) so the daemon's control-plane PostStart can find the
spec on a later `start <name>` request, even after the jail has
stopped. Entries intentionally persist past stop/restart.

But when the operator deletes or renames the `.crate` file from
disk, the registry entry becomes a dangling pointer.
PostStart then returns:

```
HTTP 410 Gone
{"error":"registered .crate path no longer exists: /home/op/firefox.crate"}
```

…confusingly, since the operator never explicitly removed the
entry. `crate clean` now sweeps these.

### What this release adds

A 5th section in `lib/clean.cpp::cleanCrates` after the
existing four (jail dirs, interface records, context entries,
COW overlays):

```
% sudo crate clean
Scanning for orphaned jail directories...
Scanning for stale interface records...
Cleaning stale context entries...
Scanning for stale COW overlays...
Scanning for spec-registry orphans...
  removing registry entry: firefox -> /home/op/firefox.crate
  removing registry entry: postgres -> /tmp/postgres-2025.crate

Cleanup complete: 2 items removed.
```

`--dry-run` prints `[dry-run] would remove registry entry: ...`
without calling `SpecRegistry::remove`, matching the rest of
the clean command's contract.

`SpecRegistry::readAll` parse failures (corrupt registry file,
permission errors) log a warning and skip just this section —
they don't abort the rest of the cleanup, since registry health
shouldn't gate jail-directory cleanup.

### What this release does NOT do

- **`--orphans` flag for the operator to opt INTO orphan
  sweep** — sweep is now unconditional. Earlier sketch had
  this as a flag but then `crate clean` would have asymmetric
  behaviour (sweeps 4 things by default, 5 with the flag).
  Always-on is more discoverable, and the existing
  `--dry-run` covers the "I want to see first" case.
- **`crate clean --orphan-ipfw` for `IpfwOps::deleteRulesInSet`** —
  separate scaffolding, separate PR. Tracked.
- **Pure helper for the orphan-pick logic** — could extract a
  `pickOrphans(entries, exists_predicate)` to `zfs_dataset_pure`
  pattern, but the side effect (file-exists check) is what
  matters and the loop is 4 lines. Inlined.

1070/1070 unit tests pass locally.

---

## [0.8.33] — 2026-05-07

`crate stats --rctl-pressure` — operator-facing view into how
close a jail is to its RCTL caps, before
`crate retune` becomes necessary. Wires `RunJail::getRctlUsagePercent`
which was scaffolding from 0.7.x — declared, unit-tested, and
never called from production.

```
% crate stats myapp --rctl-pressure
NAME          CPU%    MEM         MEM LIM   PIDS      PID LIM   ...
myapp         42%     512.0M      1G        87        200       ...

RCTL pressure (usage / limit):
  memoryuse        50%
  pcpu             42%
  maxproc          43%
  writebps         87%       <- yellow
  readbps          92%       <- red
```

Pressure column highlights:

- `>=70%` — yellow (operator may want to plan retune)
- `>=90%` — red (jail is about to hit cap; OOM/throttle imminent)

### Implementation

- New `--rctl-pressure` flag, `Args.statsRctlPressure` boolean,
  parser branch in `cli/args.cpp::CmdStats`.
- New rendering block in `lib/lifecycle.cpp::statsCrate` that
  iterates over the already-fetched `limits` map (alphabetical
  for stable diff) and calls `RunJail::getRctlUsagePercent`
  for each.

### Signature extension on `getRctlUsagePercent`

The pre-existing helper did 2× `rctl(8)` fork+exec per call (one
for `-u`, one for `-l`). Naively iterating it for `crate stats`
would have done 2N forks for N resources — too expensive for an
interactive command. So the function gains two optional pointer
params:

```cpp
int getRctlUsagePercent(int jid, const std::string &resource,
                        const std::map<std::string, std::string> *prefetchedUsage = nullptr,
                        const std::map<std::string, std::string> *prefetchedLimits = nullptr);
```

Stats passes its already-parsed maps; old single-resource
callers stay shell-shelling. Defaulted to `nullptr` so the
existing zero-call signature still compiles (no-op cleanup
since pre-0.8.33 there were no callers anyway).

### Defensive numeric parser

`rctl(8) -u` output is raw integers on stock FreeBSD, but
operators sometimes pipe it through humanize-aware tooling.
`std::stoll("1G")` silently returns `1` (parses leading digits
only), which would produce nonsense pressure %. The pre-0.8.33
helper had the same bug — surfaced only now because nobody was
calling it. New `parseAllDigits` lambda inside
`getRctlUsagePercent` rejects anything non-digit and returns
-1, causing the stats path to skip that resource gracefully.

### What this release does NOT do

- **`isOomKill` / `wasKilledByRctl` wired into restart policy** —
  these need raw exit status, which `cli/main.cpp`'s on-failure
  loop doesn't have today. Plumbing requires a `runCrate`
  signature change to pipe `int *outStatus` alongside
  `outReturnCode`. Tracked separately.
- **JSON output for pressure** — only the human-readable table
  rendering ships. JSON could land later; needs a sub-object
  in the existing JSON schema.
- **`crate top --rctl-pressure`** — `crate top` already shows a
  CPU% column; adding pressure% is a UI re-layout. Out of
  scope here; same `getRctlUsagePercent` would be the call.

1070/1070 unit tests pass locally.

---

## [0.8.32] — 2026-05-07

Two small dead-code removals + one audit-finding correction.

### Removed: `JailQuery::getJidByName`

Declared in `lib/jail_query.h:39` and defined in
`lib/jail_query.cpp:246`. Zero callers anywhere in the tree —
verified by 6-pass grep against:

1. namespace-prefixed callers (`JailQuery::getJidByName`)
2. `using` declarations
3. bare-name calls (would-be ADL pickups)
4. test files (`tests/`)
5. namespace-qualified `::getJidByName`
6. final exhaustive `grep -rn 'getJidByName'`

All six checks returned only the declaration + definition lines.
Production paths use `JailQuery::getJailByName(name)->jid` which
returns the full info struct in a single call. The deleted
function was a thin one-liner over `::jail_getid(3)`; if a future
caller needs it without the surrounding info, re-add then.

### Moved: `RunNet::epairNumToIp` into file-static

Declared in `lib/run_net.h:46` but only called from inside
`lib/run_net.cpp` (lines 92, 93). Header export was redundant.
Now `static` in the .cpp; symbol no longer leaks into other
translation units.

### Audit-finding correction: `JailQuery::execInJail*` does NOT exist

The 0.8.21 dead-code audit flagged
`JailQuery::execInJail / execInJailGetOutput / execInJailChecked`
as orphaned. **That namespace doesn't have those functions** —
the audit subagent confused a header line range
(`lib/jail_query.h:49-59`) which is in the `JailExec` namespace,
not `JailQuery`. All three `JailExec::execInJail*` are heavily
used in production:

| Function | Production callers |
|---|---|
| `JailExec::execInJail` | `lib/run.cpp:1654`, `lib/run.cpp:1697`, `lib/stack.cpp:1008` |
| `JailExec::execInJailGetOutput` | `lib/info.cpp:115`, `lib/info.cpp:148`, `lib/lifecycle.cpp:119` |
| `JailExec::execInJailChecked` | `lib/run.cpp:880` |

So the only real dead-code from that audit flag was
`getJidByName` (deleted in this release). Lesson: trust audits
but verify with grep before deletion. Sprint protocol now
enforces a 6-pass verification before any code removal.

1070/1070 unit tests pass locally.

---

## [0.8.31] — 2026-05-07

**Bug-fix release.** Three operator-facing YAML keys were parsed
and validated cleanly but their runtime side was either missing
or broken. All three are real broken-contract bugs surfaced
by the deeper read of the 0.8.21 dead-code audit findings.

### Fix #1: `disk_quota: 10G` actually applies refquota now

`lib/spec.cpp:805-820` parsed `disk_quota`, validated the K/M/G/T
suffix, stored it in `spec.diskQuota`. `lib/run_jail.cpp:316`
had `applyDiskQuota` that computes the dataset and calls
`ZfsOps::setRefquota`. **`lib/run.cpp` never invoked
`applyDiskQuota`.**

Operator wrote `disk_quota: 10G`, validation succeeded, ZFS
refquota was never set, jail could fill the entire pool. Bug
since 0.3.0 when the YAML key was added.

Wired in after `RunJail::applyRctlLimits` and before
`attachZfsDatasets`, so a delegated dataset inherits the quota
at attach time.

### Fix #2: `mac_portacl.allow_ports` actually installs rules now

`lib/spec.cpp:1107-1119` parsed
`security_advanced.mac_portacl.allow_ports: [80, 443]` into
`spec.securityAdvanced->macAllowPorts`. `lib/run.cpp:631-636`
loaded the kernel module + LOG'd each port… but **never called
`MacOps::setPortaclRules`**. Operator's allow-list silently
dropped.

Now build a `MacOps::PortaclRule[]` (uid=0, tcp+udp per port)
and call `setPortaclRules` which writes the
`security.mac.portacl.rules` sysctl atomically. Soft-fail with
operator-visible warning if the module isn't loaded or the
sysctl fails.

### Fix #3: `mac_bsdextended` cleanup actually removes rules now

`lib/run.cpp:625-628` had a cleanup `RunAtEnd` whose body was:

```cpp
removeMacRules.reset([&args]() {
  std::vector<std::string> rules;
  MacOps::listUgidfwRules(rules);   // <-- collects, doesn't remove
});
```

It listed rules into a local vector that immediately fell out of
scope. **Rules persisted in `/dev/ugidfw` between runs** —
`ugidfw list` showed accumulated entries from every previous
`crate run` since 0.5.x.

The remover (`MacOps::removeUgidfwRules(jid)`) needs the jid,
which isn't available at the point the lambda is wired (the
`RunAtEnd` is declared before `RunJail::createJail` returns).
Fix uses a `std::shared_ptr<int>` published after createJail —
the lambda checks `*shared > 0` and skips cleanup if the jail
never came up.

The pre-existing companion bug — `addUgidfwRuleRaw` doesn't
inject `jailid <jid>` so operator rules apply host-wide — is
**not fixed here**, only documented in the cleanup-skipped
branch's log message. That's a spec-level issue (rule strings
come from the operator) and needs a separate design pass.

### What this release does NOT do

- **Fix the host-wide-rule bug for `mac_bsdextended`** —
  needs spec-side rewrite to inject `jailid <jid>` into each
  operator-supplied rule string. Tracked separately.
- **Add tests for the runtime wiring** — the runtime side calls
  ZFS / mac kernel modules / spec parsing, none of which can
  be exercised on Linux dev boxes via ATF. Verifying these on
  FreeBSD is integration-test territory (Kyua + a real jail).

1070/1070 unit tests pass locally.

---

## [0.8.30] — 2026-05-07

`IpfwOps::configureNat` + `IpfwOps::deleteNat` wired into the
auto-fw ipfw NAT path (lib/run.cpp). Closes the audit's "declared
but uncalled" finding for those two functions.

Pre-0.8.30, the ipfw branch of auto-fw fork+exec'd `ipfw nat <id>
config <…>` and `ipfw nat <id> delete` directly via
`Util::execCommand(AutoFwPure::buildIpfwNat*Argv(...))`. The
`IpfwOps::configureNat` wrapper existed but had no callers — it
was scaffolding for a future native `IP_FW3` setsockopt path
that nobody had reached for.

### What this release adds

- **Single replacement point** — when the native `IP_FW3` path
  for NAT instances finally lands, only `IpfwOps::configureNat`
  needs to change. `lib/run.cpp` keeps calling the same
  function.
- **NAT-instance collision warning** — `IpfwOps::configureNat`
  internally calls `isNatInstanceInUse(natId)` before writing.
  If a previous `crate run` left a stale instance behind (or
  another tool grabbed the same ID), the operator now sees:
  ```
  WARNING: ipfw NAT instance 30042 already exists — another
  application may be using it; overwriting
  ```
  Pre-0.8.30 the second `crate run` would silently overwrite.
- **Cleanup symmetry** — `IpfwOps::deleteNat` already swallowed
  its own errors and warned via `WARN(...)`. The outer
  try/catch in `run.cpp`'s `ipfwAutoFwCleanup` is now mostly
  redundant; kept for safety in case a future impl changes.

### What this release does NOT do

- **Native `IP_FW3` setsockopt path for NAT** —
  `IpfwOps::configureNat` itself still fork+exec's
  `/sbin/ipfw`. Wiring through the facade lets that change
  without touching callers when someone implements it.
- **Wire `IfconfigOps::createVlan` / `setInet6Addr`** — both
  are also shell-only stubs today. The natural callers
  (`RunNet::createVlanInJail`, `RunNet::configureStaticIp6`)
  run inside the jail context via the `execInJail` lambda,
  not on the host, so swapping them in is non-trivial — the
  jail-side ifconfig invocation has different argv shape
  (`vlan create`, `vlan vlandev`, etc.) than the host-side
  helper. Tracked separately as a `RunNet` refactor.
- **`IfconfigOps::disableLroTso` / `setDown` / `setDescription`
  / `useNativeApi` toggle / `setLogProgress`** — minor helpers
  with no natural caller. Stay as scaffolding.

1070/1070 unit tests pass locally.

### Audit follow-up sprint summary

Eight releases (0.8.22 → 0.8.29 → 0.8.30) on top of the
0.8.21 dead-code audit:

| Release | Audit finding | Closure |
|---|---|---|
| 0.8.22 | `lib/vnc_server.cpp` orphan | wired via `gui.vnc_native` |
| 0.8.22 | `releaseCpuset` stray RunAtEnd | replaced with comment |
| 0.8.23 | `lib/drm_session.cpp` orphan | wired via doctor probe |
| 0.8.24 | `lib/capsicum_ops.cpp` orphan | wired via `audit_syslog` |
| 0.8.25 | `datasetForJail` 3× duplicate | extracted to `zfs_dataset.{cpp,h}` |
| 0.8.26 | `*Ops::available` predicates unused | wired via `native-api` doctor cat |
| 0.8.27 | `lib/nv_protocol.cpp` orphan | wired via `nvlist-protocol` self-test |
| 0.8.28 | `RunJail::diagnoseExitReason` unused | wired into post-exit logging |
| 0.8.29 | `ZfsOps::recv` unused | wired into `crate restore` |
| 0.8.30 | `IpfwOps::configureNat` / `deleteNat` unused | wired into auto-fw ipfw branch |

10 distinct audit findings, all closed. The remaining unused
functions in `MacOps`, `NetgraphOps`, `IfconfigOps` (the small
helpers), `RunJail::applyDiskQuota`, `JailQuery::execInJailChecked`
remain as scaffolding with no natural caller in the current
architecture — documented in code, kept against future feature
work.

---

## [0.8.29] — 2026-05-07

`crate restore` uses `ZfsOps::recv` natively when libzfs is
linked. Pre-0.8.29 the restore path always fork+exec'd
`/sbin/zfs` via `Util::execPipeline`; now it opens the
`.zstream` file in-process and hands the fd to
`ZfsOps::recv`, which calls `lzc_receive(3)` directly when
`HAVE_LIBZFS` is set, falling back to `fork+exec` only when
the library wasn't linked at build time.

```
% crate restore /backups/web-2026-05-07.zstream --to tank/jails/web
restore: zfs recv ← /backups/web-2026-05-07.zstream into tank/jails/web (native libzfs)
restore: tank/jails/web recovered from /backups/web-2026-05-07.zstream
```

The "(native libzfs)" / "(fork+exec zfs(8))" hint is printed at
start so the operator can confirm which path their build is on
(matches the `crate doctor` `native-api/libzfs` check from
0.8.26).

### Why restore but not backup

`ZfsOps::send(snapName, fd)` only does *full* sends — there's no
`-i since` parameter for incremental streams. Most production
backups are incremental (operators set `--auto-incremental`), so
wiring full-only would be half a deliverable.

`ZfsOps::recv` has no such limitation: a `zfs recv` from a
.zstream file is the same call shape regardless of whether the
sender did full or incremental — `lzc_receive(3)` walks the
stream and figures it out. Restore is the clean win.

### What this release does NOT do

- **`zfs send` native path for backup** — needs ZfsOps::send API
  extension to take an optional `sinceSnapName` for the
  incremental case. Tracked separately.
- **Replace the shell ssh pipeline in `crate replicate`** — that
  pipeline is `zfs send | ssh ... 'zfs recv'`, all running on
  the source host. Going native means re-implementing the SSH
  stream multiplexing in C++. Not worth it; the existing
  pipeline is robust.
- **Doctor "restore native path active" check** — the existing
  `native-api/libzfs` check from 0.8.26 already says whether
  libzfs is linked. The runtime hint at restore time is the
  same datapoint at the point of action.

1070/1070 unit tests pass locally.

---

## [0.8.28] — 2026-05-07

`RunJail::diagnoseExitReason` wired into `lib/run.cpp` post-exit
logging — flagged as scaffolding by the 0.8.21 audit (the four
diagnostic helpers `diagnoseExitReason`, `isOomKill`,
`wasKilledByRctl`, `getRctlUsagePercent` were declared and tested
but never called from production code).

Pre-0.8.28, when a jail's command exited non-zero, the operator
saw:

```
... command has finished in jail: returnCode=137
```

…and had to run `dmesg | grep -i kill`, `rctl -u jail:N`, and
correlate timestamps to figure out whether the jail was OOM'd
by RCTL, killed by an external signal, or just exited badly.

Now the same path emits:

```
... command has finished in jail: returnCode=137 (OOM: killed by RCTL (memoryuse=536870912))
```

The diagnosis runs only on non-zero / signal-killed exits — clean
exits keep the original one-liner. Both the executable-mode
(`runCmdExecutable: ...`) and service-mode (`services: ...`)
paths get the diagnosis.

### What this release does NOT do

- **Plumb the diagnosis into the audit log** — `audit.cpp::logEnd`
  receives `errMsg` from `cli/main.cpp`'s exception catch, which
  doesn't see the inner exit status. Surfacing diagnosis there
  needs a `runCrate(...)` signature change to return raw status
  alongside `returnCode`. Tracked separately.
- **Wire `isOomKill` into the restart policy** — `cli/main.cpp`'s
  on-failure restart only sees `returnCode`, not raw status.
  Calling `isOomKill` from there would let the operator say
  "restart only on OOM, not on clean failure" — useful but needs
  the same plumbing as above.
- **`crate stats --rctl-pressure`** — `getRctlUsagePercent` is
  the foundation for a memory-pressure view in `crate stats`.
  Tracked as a UX improvement.

The four helpers stay as scaffolding for those follow-ups; this
release just gives `diagnoseExitReason` its first production
caller so it's no longer silent dead code.

1070/1070 unit tests pass locally.

---

## [0.8.27] — 2026-05-07

Wires `lib/nv_protocol.cpp` (~116 LOC) — last orphaned unit
flagged by the 0.8.21 audit. Pre-0.8.27 the file built but had
zero production callers; the only inter-call within the file
itself was `sendCommand` invoking its own `connectToDaemon`/
`sendMessage`/`recvMessage`. Operator linked nothing for it
(libnv is in FreeBSD base, but the wire format wasn't speaking
to anything).

### Why kept and not deleted

`NvProtocol` is the foundation for a future control-plane v2
that bypasses cpp-httplib + the hand-rolled HTTP parser in
`daemon/control_socket_pure.cpp`. The nvlist wire format is
materially better than that manual HTTP parser:

- native framing (no Content-Length tracking)
- native peer-credential support over Unix sockets
- smaller on the wire
- no risk of misparsing HTTP edge cases (chunked, folded
  headers, CRLF in values)

Throwing the code away would lose ~116 LOC of FreeBSD-native
plumbing that the eventual refactor needs. So the right move is
**document it as scaffolding + give it a production caller** so
it stops being silent dead code.

### What this release adds

- **`NvProtocol::available()`** — `true` on FreeBSD builds,
  `false` on Linux dev boxes. Mirrors the `available()`
  pattern from `ZfsOps`/`IfconfigOps`/`PfctlOps`/`IpfwOps`.
- **`NvProtocol::selfTest()`** — opens a `socketpair(AF_UNIX,
  SOCK_STREAM)`, sends a fixed test `Message` on one end, reads
  it back on the other, validates round-trip equality. No
  daemon needed — exercises the codepaths in-process.
- **`crate doctor` `nvlist-protocol` check** in the
  `native-api` category. Three outcomes:
  - libnv not built in (Linux dev) → info pass
  - libnv + selfTest succeeds → pass ("scaffolding ready")
  - libnv + selfTest fails → warn ("exotic — file a bug")
- **Header rewrite** — the file-top comment now explicitly
  marks `NvProtocol` as scaffolding for the future
  control-plane v2, lists the four reasons libnv is better
  than the HTTP parser, and notes the doctor self-test as the
  only production caller today.

### Closes the 0.8.21 dead-code audit follow-up

| Release | Audit finding | Closure |
|---|---|---|
| 0.8.22 | `lib/vnc_server.cpp` (~109 LOC) orphaned | wired via `gui.vnc_native: true` |
| 0.8.22 | `releaseCpuset` RunAtEnd never reset | replaced with explanatory comment |
| 0.8.23 | `lib/drm_session.cpp` (~80 LOC) orphaned | wired via `crate doctor` libseat probe |
| 0.8.24 | `lib/capsicum_ops.cpp` (~136 LOC) orphaned | wired via `audit_syslog: true` |
| 0.8.25 | `datasetForJail` + `findLatestBackupSuffix` duplicated 3× | extracted to `lib/zfs_dataset.{cpp,h}` + pure parser |
| 0.8.26 | `*Ops::available` predicates never queried | wired via `native-api` doctor category |
| 0.8.27 | `lib/nv_protocol.cpp` (~116 LOC) orphaned | wired via `nvlist-protocol` doctor self-test (this) |

All seven audit findings now have a production caller, a
documented rationale, or a removal commit. The full audit
output (10 categories) was clean except for these seven; the
codebase is in a state where deletions don't lose
functionality and additions don't sit silent.

Six releases (0.8.22 → 0.8.27) added a new `gui` + `audit` +
`native-api` doctor category each, growing `crate doctor` from
9 checks to 22.

1070/1070 unit tests pass locally.

---

## [0.8.26] — 2026-05-07

Surfaces native-API build matrix via `crate doctor`. The 0.8.21
audit found that `ZfsOps::available`, `IfconfigOps::available`,
`PfctlOps::available`, `IpfwOps::available` were declared but
never queried. They sit on top of substantial wrappers
(libzfs / libifconfig / libpfctl / native ipfw socket) that the
runtime does call into for the production code paths — when
those libs are linked at build time. When they're not, the
runtime fork+exec's the equivalent shell utility.

Pre-0.8.26 the only way to know which path your build was on
was to read `kldstat` + `pkg info -l crate | grep .so` and
piece it together. Now `crate doctor` says it directly.

### What this release adds

A new `native-api` category in the doctor report with four
checks:

| Check | Reports |
|---|---|
| `libzfs` | linked → snapshot/clone/jail-attach skip fork+exec'ing zfs(8); else falls back to `/sbin/zfs` |
| `libifconfig` | linked → interface ops skip fork+exec'ing ifconfig(8) |
| `libpfctl` | linked → pf anchor + rule ops skip fork+exec'ing pfctl(8) |
| `ipfw-native` | kernel ipfw socket reachable → rule ops skip fork+exec'ing ipfw(8) |

All four emit `pass` severity (informational); fork+exec is a
fully-supported path, just slower per-call. Operators who care
about latency can rebuild with the appropriate `HAVE_LIB*`
macros and the runtime picks up the native path on next
invocation — no config change needed.

`category` rank set to 10 in `lib/doctor_pure.cpp`'s sort table
(after the existing `gui` rank from 0.8.23) so the four checks
land in a contiguous block at the bottom of the report.

### Why not "wire native APIs as opt-in via config"

The audit's terse summary made it sound like the native APIs
were entirely unwired ("`ZfsOps::*` declared but never called").
Closer reading: only specific *functions* are unused
(`ZfsOps::send / recv / mount / available`,
`IfconfigOps::setInet6Addr / disableLroTso / setDown / setDescription /
createVlan`, etc.). The high-traffic operations (`snapshot`,
`clone`, `getMountpoint`, `jailDataset`, etc.) are already on
the production runtime path through `lib/run.cpp`,
`lib/snapshot.cpp`, `lib/run_jail.cpp`, `lib/run_net.cpp`.

So there's no "lost runtime" to recover here — what's missing is
**operator visibility** into which path their build is on. That's
what the doctor check delivers.

### What this release does NOT do

- **Wire `ZfsOps::send / recv` into backup/replicate** — the
  shell `zfs send | ssh ... 'zfs recv'` pipeline today is
  battle-tested and handles errors consistently. Replacing it
  with native fd-passing is a perf optimisation (avoids one
  fork+exec per backup), not a "lost-functionality" fix.
  Tracked separately if anyone needs the perf.
- **Wire `JailQuery::execInJailChecked`** — the audit flagged
  it as dead, but the production code uses a local `execInJail`
  lambda in `lib/run.cpp` that captures `jid` + log progress
  flag implicitly. Replacing with the namespace-scoped helper
  would lose that capture; not worth it.
- **Wire `RunJail::diagnoseExitReason / isOomKill /
  wasKilledByRctl / getRctlUsagePercent`** — these are
  diagnostic helpers for "why did this jail exit". Useful but
  needs a hookpoint (e.g. `crate logs --diagnose`). Tracked
  separately.
- **Remove the per-function dead code** — keeping the unused
  helpers in headers as scaffolding for the future use cases
  above. Audit closure is achieved via documentation
  (this CHANGELOG + per-namespace header comments shipped in
  the previous releases).

1070/1070 unit tests pass locally.

---

## [0.8.25] — 2026-05-07

Dedup of `datasetForJail` + `findLatestBackupSuffix` flagged by
the 0.8.21 audit. Pre-0.8.25 these helpers were verbatim copies
in `lib/backup.cpp` (35,48) and `lib/replicate.cpp` (30,40), with
a third near-copy in `daemon/routes.cpp:620`.

### What this release adds

- **`lib/zfs_dataset_pure.{h,cpp}`** — pure parser of
  `zfs list -H -t snapshot -o name -r <ds>` output:
  - `pickLatestBackupSuffix(out)` — returns lex-greatest
    `backup-*` suffix; tolerates CRLF, blank lines, comment
    lines, recursive-descendant entries
  - `validateDatasetName(ds)` — rejects relative paths, `..`
    segments, shell metas, leading/trailing `/`
- **`lib/zfs_dataset.{h,cpp}`** — runtime wrapper that calls
  `zfs(8)` + delegates parsing to the pure module:
  - `datasetForJail(name, errContext)` — strict (throws if jail
    missing or path not on ZFS); `errContext` appears in
    diagnostics so operators see which command failed
  - `findLatestBackupSuffix(dataset)` — runs `zfs list` and
    pipes through `pickLatestBackupSuffix`; returns "" on
    `zfs(8)` error (caller treats as "no prior", same as the
    pre-0.8.25 `try { ... } catch (...) {}` pattern)

`lib/backup.cpp` and `lib/replicate.cpp` updated to delegate;
~70 LOC of duplicate logic removed.

`daemon/routes.cpp::datasetForJail` is **intentionally not
unified** because its semantics differ — when the URL parameter
doesn't match a running jail, it returns the parameter as-is
(treating it as a dataset name), to support the snapshot
endpoints' "operate on a raw dataset" path. Comment added so
future readers don't try to merge it.

### Tests

9 ATF unit cases on `pickLatestBackupSuffix`:

- empty input → empty
- no backup-* snapshots → empty
- multiple backup-* → lex-greatest wins (UTC-ISO-8601 lex
  monotonicity is what makes this safe)
- mixed with `daily-*` / `warm-*` / `manual-*` → only `backup-*`
  count
- CRLF + blank-line tolerance
- comment-line tolerance
- recursive-descendant entries (multi-line `zfs list -r`)

3 cases on `validateDatasetName` — typical accepted, traversal/
shell-meta/space rejection.

### What this release does NOT do

- **Native `ZfsOps`/`IfconfigOps`/`IpfwOps`/`PfctlOps`
  wiring** — the audit's other "lost-functionality" finding.
  Tracked for 0.8.26 (operator opt-in via
  `prefer_native_apis: true`).
- **`NvProtocol` documentation** — final audit closure item.
  Tracked for 0.8.27.
- **`daemon/routes.cpp` dedup** — different semantics, kept
  separate (now with a comment).

1070/1070 unit tests pass locally.

---

## [0.8.24] — 2026-05-07

Wires `lib/capsicum_ops.cpp` (~136 LOC) — third and last of the
orphaned units flagged by the 0.8.21 audit. Pre-0.8.24 the file
built but production code never called any `CapsicumOps::*`
function; operators with `HAVE_CAPSICUM` linked libcasper +
cap_dns + cap_syslog and got nothing for it.

### What this release adds

**Audit-event dual-write to syslog via `cap_syslog`**, opt-in
via a new `crate.yml` knob:

```yaml
# crate.yml
audit_syslog: true
```

When set, `lib/audit.cpp` writes each audit event to the existing
`$logs/audit.log` file *and* ships it to syslog at
`LOG_AUTH | LOG_NOTICE` via `CapsicumOps::logSyslog`. The casper
channel is initialised lazily (atomic flag — first audit-logged
command pays for it once, subsequent ones are branch-free).

When `HAVE_CAPSICUM` isn't built in, `logSyslog` falls back to
plain `syslog(3)` — the operator still gets the dual-write,
just without cap_enter resilience.

The on-disk `audit.log` continues to be the system of record;
syslog is a convenience fan-out for ops dashboards
(rsyslog forwards, journald, syslog-ng filters, etc.).

**`crate doctor` capsicum-casper check** under the existing
`audit` category. Four outcomes:

| `HAVE_CAPSICUM` | `audit_syslog` | Severity | Message |
|---|---|---|---|
| no  | no  | pass | "build doesn't include casper; audit log is file-only" |
| no  | yes | warn | "fallback to plain syslog(3); loses cap_enter resilience" |
| yes | no  | pass | "casper available; opt in with audit_syslog: true" |
| yes | yes | pass | "casper available; audit dual-written to file + syslog" |

### Why this wiring (and not the others)

Looking at all four `CapsicumOps::` entry points:

- `enterCapabilityMode()` — would freeze new fd opens; crated
  spawns subprocess utilities (rctl, jail, jexec, ipfw) that
  need `execve` to open more fds. Calling cap_enter on crated
  itself would break those. Tracked as a "privsep daemon
  refactor" follow-up.
- `initCapDns / resolveDns` — DNS isn't on crate's hot path
  (it's a jail manager, not a network client). No natural
  caller.
- `initCapSyslog / logSyslog` — **this** is the natural fit:
  audit log is already a "ship event somewhere" surface; adding
  a casper-resilient destination is direct value.
- `limitFdRights` — already used directly by daemon/sandbox.cpp
  since 0.7.14 (it didn't go through CapsicumOps because that
  module wasn't wired yet; deduplication is a future cleanup).

So `audit_syslog` is the one case where wiring CapsicumOps gives
operators something they didn't have before, on existing code
paths.

### What this release does NOT do

- **`cap_enter` on crated** — needs the privsep refactor
  mentioned above. Tracked separately as low-priority.
- **Replace `daemon/sandbox.cpp::applyListenerRights` with
  `CapsicumOps::limitFdRights`** — both call the same
  underlying `cap_rights_limit(2)`. Deduplication is a pure
  refactor; deferred.
- **Use `CapsicumOps::resolveDns` anywhere** — no caller in
  crate's design space. The function stays as a building block
  for any future code path that does need cap_dns DNS.

1061/1061 unit tests pass locally.

### Closes the 0.8.21 dead-code audit follow-up

| Release | Orphaned unit wired |
|---|---|
| 0.8.22 | `lib/vnc_server.cpp` via `gui.vnc_native: true` + `releaseCpuset` cleanup |
| 0.8.23 | `lib/drm_session.cpp` via `crate doctor` probe + future rootless prep |
| 0.8.24 | `lib/capsicum_ops.cpp` via `audit_syslog: true` (this) |

Three "lost-functionality" units now have at least one production
caller. The audit's other findings (`NvProtocol`, native
`ZfsOps`/`IfconfigOps`/`IpfwOps`/`PfctlOps` wrappers,
`datasetForJail` duplication) remain open and can land in a
future cleanup sprint.

---

## [0.8.23] — 2026-05-07

Wires `lib/drm_session.cpp` (~80 LOC) — second of three orphaned
units flagged by the 0.8.21 audit. Pre-0.8.23 the file built when
`WITH_LIBSEAT=1` was set, but no production code path called any
`DrmSession::` function. Operator linked libseat and got nothing.

### What this release adds

- **`DrmSession::probeDevice(path)`** — open + immediate close
  via libseat (or via a plain `open(O_RDWR)` fallback when
  libseat isn't built in). Surfaces seatd setup issues without
  needing to start a jail first.
- **`crate doctor` "drm-session-libseat" check** under the new
  `gui` category. Three outcomes:
  - `WITH_LIBSEAT` not built in → info-level pass ("not relevant
    for setuid-root crate today; matters once rootless ships")
  - `/dev/dri/card0` absent on host → info pass (no GPU)
  - libseat + DRM device + probe succeeds → pass
  - libseat + DRM device + probe fails → warn ("seatd not
    running, or current user not on an active seat;
    `service seatd onestart`")
- **Makefile** moves `lib/drm_session.cpp` out of the
  `WITH_LIBSEAT` conditional. The .cpp's internal
  `#ifdef HAVE_LIBSEAT` guards already stub out the
  libseat-specific code, and the doctor check needs the symbol
  to link unconditionally.

### Why "doctor check" rather than "wire into Xorg"

The orphaned `DrmSession::openDevice` is the foundation for a
**rootless containers** flow (TODO low-priority) where crate
sheds setuid root and needs libseat coordination to legitimately
open `/dev/dri/cardN` from a regular user's session. Today crate
runs as setuid root, so the kernel lets it `open(O_RDWR)` the
DRM device directly without libseat involvement — wiring
DrmSession into the Xorg fork would add a layer with no
operational benefit.

The doctor check is the honest delivery for today: it makes the
libseat path **observable + testable** so operators can
pre-validate their seatd setup before the rootless work lands,
and the module stops being pure scaffolding.

### What this release does NOT do

- **Wire DrmSession into Xorg startup** — needs the rootless
  containers path first. The probe + doctor check are the
  building blocks.
- **Mouse/keyboard input on embedded VNC** — still tracked from
  0.8.22.
- **CapsicumOps wiring** — third dead-code finding from 0.8.21
  audit. Tracked for 0.8.24.

1061/1061 unit tests pass locally.

---

## [0.8.22] — 2026-05-07

Wires up two pieces of long-orphaned functionality flagged by the
0.8.21 dead-code audit, plus a small `releaseCpuset` cleanup.
Pre-0.8.22 these compilation units (`lib/vnc_server.cpp`,
~109 LOC) were built when `WITH_LIBVNCSERVER=1` was set but
never called from any production code path — the operator linked
the library and got nothing for it.

### `gui.vnc_native: true` — embedded libvncserver

Operator opt-in to drop the `x11vnc` package dependency from the
host. When set on a `gui:` block, `setupVncAndRegister` now
calls `VncServer::start()` instead of fork+exec'ing `x11vnc`.

```yaml
gui:
  mode: gpu
  vnc: true
  vnc_native: true     # 0.8.22: use embedded libvncserver
  vnc_port: 5901
  vnc_password: secret
```

The embedded server polls the X11 root window of the spawned
display via `XGetImage` at ~25 FPS and copies the frame into
the libvncserver framebuffer. Resolution is auto-detected via
`XGetGeometry` at server-start time — no need to pre-supply
width/height. Password handling, port allocation, and the
RunAtEnd teardown contract match the existing x11vnc path so
`gui list` / `gui url` keep working unchanged.

Build matrix:

| WITH_LIBVNCSERVER | WITH_X11 | Behaviour |
|---|---|---|
| set | set | full embedded VNC, X11 grab loop active |
| set | unset | embedded VNC runs, framebuffer stays blank (warning logged); fall back is automatic |
| unset | * | `VncServer::available()` returns false; runtime auto-falls back to `x11vnc` with warning |

The Makefile change moves `lib/vnc_server.cpp` out of the
`WITH_LIBVNCSERVER` conditional — the .cpp's internal
`#ifdef HAVE_LIBVNCSERVER` guards already stub out the
libvncserver-specific code, so the symbol always links.
Without that, builds without libvncserver would fail to link
because `lib/run_gui.cpp` references `VncServer::available()`
unconditionally now.

### `releaseCpuset` cleanup

`lib/run.cpp:798` declared a `RunAtEnd releaseCpuset` that was
never `.reset()`'d, so the named teardown was always a no-op.
The variable predates 0.7.x. Replaced with an explicit comment
noting that cpuset is jail-scoped and the kernel drops the
binding when the jail dies (which `destroyJail` handles
unconditionally). No behaviour change — just removes the
misleading declaration so future readers don't mistake it for
a wired teardown.

### What this release does NOT do

- **Mouse / keyboard input on the embedded VNC** — libvncserver
  receives input events but we don't forward them to the X11
  display via `XTest`. Operators get a view-only screen; for
  interactive use, fall back to `gui.vnc_native: false`
  (default). Tracked for 0.8.23 follow-up.
- **Visual auto-detection** — the X11 grab assumes the host's
  default visual matches the framebuffer layout (BGRA,
  same bytes-per-line). Exotic visuals show colour-swapped
  frames. Operator can fall back to x11vnc.
- **`DrmSession` (libseat) wiring** — the other dead-code
  finding from the 0.8.21 audit. Tracked for 0.8.23.
- **`CapsicumOps` (cap_dns / cap_syslog) wiring** — third dead
  finding. Tracked for 0.8.24.

1061/1061 unit tests pass locally.

---

## [0.8.21] — 2026-05-06

Spec registry + control-plane PostStart. Closes the 0.8.13
deferred item — control sockets returned `501 Not Implemented`
for `POST /v1/control/containers/<name>/start` because crated
didn't track which `.crate` file produced a given jail name.
0.8.21 adds a tiny file-backed registry that `crate run -f`
populates automatically, and wires PostStart to consult it.

### What this release adds

```sh
% sudo crate run -f /home/op/firefox.crate    # registers automatically
% cat /var/run/crate/spec-registry.txt
# crate spec registry — managed by `crate run -f`
# format: <jail-name> <abs-crate-path>
firefox /home/op/firefox.crate

% crate stop firefox       # registry entry stays — by design
% curl --unix-socket /var/run/crate/control/op.sock \
       -X POST http://x/v1/control/containers/firefox/start
{"status":"starting","container":"firefox","crate_path":"/home/op/firefox.crate"}
```

`crate run -f` writes the {name -> abs-path} pair after the
jail successfully comes up (best-effort: a registry write
failure logs but doesn't abort the jail). Entries are
intentionally NOT auto-removed when the jail stops — that's
what lets a control-plane PostStart find the path again.

### Lifecycle

- **Register**: `crate run -f <file>` after `RunJail::createJail`
  succeeds (warm-base runs skip the registry; no .crate file).
- **Re-register**: same name + different `.crate` path replaces
  the entry. Idempotent if the path is unchanged.
- **Persist**: stop/restart leave the entry in place.
- **Manual remove**: future `crate clean --orphans` will sweep
  entries whose `.crate` file no longer exists. For now, the
  operator can edit `/var/run/crate/spec-registry.txt` by hand.

### Control-plane PostStart contract

| Condition | Response |
|---|---|
| Jail already running | `409 Conflict` |
| No registry entry for the name | `404 Not Found` |
| Registered path no longer exists | `410 Gone` |
| `fork()` failure | `500 Internal Server Error` |
| Otherwise | `202 Accepted` + `{"status":"starting","container":"<n>","crate_path":"<p>"}` |

The 202 is intentional — `crate run` is the foreground supervisor
of the jail, so the spawned process lives for as long as the
jail is up (hours, days). Operators poll
`GET /v1/control/containers/<name>` for the actual running state.

### Implementation

Pure module `lib/spec_registry_pure.{h,cpp}`:

- `Entry` (name + cratePath), validators reused from the existing
  jail-name conventions, `parseLine`/`formatLine`,
  `findIndex` for the read-after-write idempotency check
- Path validator rejects relative paths, `..` segments, control
  characters, and a tight set of shell metas (`$ ` `` ` `` `;`,
  `|`, `&`, `*`, `?`, `<`, `>`, `\`, `"`, `'`, `\n`, `\r`).
  Internal spaces are allowed because validatePath already
  permits them — useful when staging crates under user homes
  with unusual paths.

Runtime `lib/spec_registry.{h,cpp}` mirrors `NetworkLease` —
flock-protected atomic-rename writes, `readAll` / `upsert` /
`remove` / `lookup` API.

`lib/run.cpp` wiring (one new call after `createJail` returns):

```cpp
auto absPath = std::filesystem::absolute(args.runCrateFile).string();
SpecRegistry::upsert(nameComponent, absPath);
```

`daemon/control_socket.cpp::handleStart`:

- looks up the registered path via `SpecRegistry::lookup`
- pre-flight checks (running? path exists?) before forking
- `fork() + setsid()` then `execl(CRATE_PATH_CRATE, "crate",
  "run", "-f", path)`. Stdio is redirected to `/dev/null` so
  the child outlives crated SIGHUP / restart cycles.

10 ATF unit cases cover the pure helpers (name validation, path
validation including shell-meta rejection + control-char
rejection, line round-trip, single-space separator semantics,
findIndex behaviour).

### What this release does NOT do

- **`crate registry list/add/rm` CLI** — operators manage the
  file via `crate run -f` (auto-write) or by editing
  `/var/run/crate/spec-registry.txt` directly. A CLI surface
  could ship later; it's pure operator UX.
- **Auto-prune of orphans** — `crate clean --orphans` will sweep
  entries pointing at deleted .crate files. Tracked separately;
  the registry is small enough that operators won't notice
  staleness for a while.
- **Wiring on the bearer-token main API** — the F2 main API has
  always supported `POST /containers` with the .crate body
  inline; PostStart-by-name is a control-plane-specific feature
  for tray-app workflows.

1061/1061 unit tests pass locally.

---

## [0.8.20] — 2026-05-06

IPv6 NPTv6 — **Phase 2: runtime allocator + jail interface
configuration.** Builds on 0.8.15's Phase 1 hook (the
`network_pool6:` config field) so `network: auto` jails now get
an actual IPv6 address from the configured ULA pool, not just an
accepted-but-ignored config line.

### What this release adds

```yaml
# crate.yml — already accepted since 0.8.15
network_pool6: fd00:0:0:0::/64
```

…now triggers, alongside the existing IPv4 path:

1. **Allocate** an IPv6 from the pool via `NetworkLease6::allocateFor`
   (atomic, flock-protected, idempotent — same jail re-running
   keeps its existing address).
2. **Configure** the address as a static IPv6 on the jail-side
   epair via `RunNet::configureStaticIp6` — the same code path
   `options.net.ipv6: <addr>` already used.
3. **Release** the lease on jail teardown so the address comes
   back into the pool.

The lease store lives at `/var/run/crate/network-leases6.txt` —
parallel to the existing `/var/run/crate/network-leases.txt`.
Kept separate so v4-only tooling that reads the old file doesn't
choke on hex-shaped lines.

Example session:

```sh
% cat /usr/local/etc/crate.yml
network_pool:  10.66.0.0/24
network_pool6: fd00::/64
default_bridge: crate0

% cat firefox.yml
network: auto
start: firefox

% sudo crate run -f firefox.crate
bridge mode: auto-allocated IP 10.66.0.2/24 (gw 10.66.0.1) on bridge_b
bridge mode: auto-allocated IPv6 fd00::2/64 on bridge_b

% sudo jexec firefox ifconfig bridge_b
bridge_b: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
        inet 10.66.0.2 netmask 0xffffff00
        inet6 fd00::2 prefixlen 64
```

### Implementation

Pure module `lib/ip6_alloc_pure.{h,cpp}`:

- `Addr6` (16 raw bytes) + `Network6` types
- `parseIp6` / `formatIp6` — RFC 5952 canonical form (lowercase
  hex, longest run of >=2 zeros collapsed to `::`, ties broken
  leftmost)
- `parseCidr6` — rejects unaligned base addresses, double `::`,
  malformed groups, prefix outside 1..128
- `gatewayFor` (base + 1), `allocateNext` (skips base + gateway +
  taken set; bounded scan cap so a /127 misconfig doesn't loop),
  `inPool` predicate
- `Lease6` + `parseLeaseLine6` / `formatLeaseLine6`
- 18 ATF unit cases covering parser edge cases (full form,
  shorthand at ends/middle, double-`::` rejection, 9-group
  rejection, 5-digit-group rejection), formatter cases (RFC 5952
  longest-run, single-zero-no-collapse, all-zero, lowercase
  normalisation), CIDR (aligned/unaligned), allocator (skips
  base/gateway/taken), pool predicate, lease round-trip.

Runtime module `lib/network_lease6.{h,cpp}`:

- Mirror of `NetworkLease` but typed for IPv6 — same flock +
  atomic-rename pattern, same idempotency guarantee
- Separate file path so v4-only operator scripts don't break

`lib/run.cpp` wiring: in the bridge-mode IP-config block, after
the v4 lease has succeeded, call into the v6 path if
`Settings.networkPool6` is non-empty. Best-effort release on
teardown via a separate `RunAtEnd releaseLease6AtEnd`.

### What this release does NOT do

- **NPTv6 / NAT66 pf rules** — the jail gets a ULA address but
  packets leaving the host with `fd00::2` source aren't
  translated to a globally-routable v6. Operators wanting external
  v6 reachability still configure NPTv6 manually in `pf.conf`
  for now. The auto-rule will reuse the existing `auto_fw_pure`
  pattern from 0.8.0 — tracked for a future release.
- **ipfw IPv6 path** — only the lease + interface configuration
  ships here. Hosts running ipfw rather than pf still need to
  hand-roll their v6 firewall rules.
- **`route -6 get default` auto-detect** — the v4 path uses
  `NetDetect::defaultIfaceCached` (0.8.6) to pick the egress
  interface when `network_interface:` is unset; v6 needs the
  same treatment paired with NPTv6 since the egress iface is
  also where the prefix translation rule lands.
- **Doctor IPv6 checks** — `crate doctor` doesn't yet verify
  `network_pool6:` is parseable / aligned. The runtime catches
  that with an ERR at first jail run; operators who want
  upfront validation can run `crate validate` against a spec
  with `network: auto` after setting the pool.
- **Per-spec static v6** — `options.net.ipv6: <static-addr>`
  still works for operators who want a specific address; the
  pool path only kicks in when ipv6 is left as default.

1051/1051 unit tests pass locally.

---

## [0.8.19] — 2026-05-06

Operator-controlled filesystem perms on `/var/run/crate/crated.sock`.
First step toward closing the long-standing TODO item
"`daemon/auth.cpp::isUnixSocketPeer` trusts an empty REMOTE_ADDR
as proof of unix-socket origin". Pre-0.8.19 the only knob was the
OS umask at bind time — operators couldn't scope access to a
custom group without manual `chmod`/`chown` after `crated` started.

### What this release adds

Three new `crated.conf` knobs under `listen:`:

```yaml
listen:
    unix: /var/run/crate/crated.sock
    unix_owner: root        # default: leave at bind-time state
    unix_group: crate-ops   # default: leave at bind-time state
    unix_mode: "0660"       # default: 0660
```

After `crated` binds the unix socket, it `chown`s + `chmod`s the
file to those values. Operators get an OS-level allowlist (only
members of `crate-ops` can `connect()`) without touching `pf` /
`ipfw` / userland session managers.

Mode is parsed via `SocketPermsPure::parseUnixModeStr`, which
accepts the three spellings operators come from: `"0660"`,
`"660"`, `"0o660"`. Owner/group go through length + alphabet
validators that mirror FreeBSD's `pw(8)` constraints. `chmod` /
`chown` failures log to stderr but don't abort startup — the
socket remains usable at the umask-default mode.

If the configured mode is looser than `0660` (e.g. world-
readable), `crated` prints a one-shot warning to stderr at startup
so operators see the "looser than typical" choice in their logs.

### What this release does NOT do

- **Per-connection `getpeereid(2)`** — cpp-httplib's accept loop
  owns the connection fd and doesn't expose it to handlers. A
  proper getpeereid fix would require either forking httplib
  internally or replacing the unix-socket transport with a
  hand-rolled accept loop (the same pattern as
  `daemon/control_socket.cpp` since 0.7.11). That's tractable
  but outside this release's scope.
- **Closing the bind-to-chmod race** — there's a window between
  cpp-httplib's `bind()` (inside `listen()`, in another thread)
  and our perm fixup in which the socket has the umask-default
  mode (typically world-writable). Pre-0.8.19 had the same race;
  this release narrows it by also applying owner/group, doesn't
  close it.

The TODO item stays open with a more concrete path forward
documented in `crated.conf.sample`.

### Implementation

Pure helpers in `daemon/socket_perms_pure.{h,cpp}`:

- `parseUnixModeStr(s, *out)` — three octal spellings; rejects
  hex (`0x660`), decimal-but-non-octal (`888`, `999`), too-long
  (>4 digits), leading whitespace
- `validateUserName` / `validateGroupName` — `[A-Za-z0-9_-]`,
  length 1..32, no leading dash; empty string accepted as
  "leave alone"
- `validateUnixSocketPerms` — one-shot validator over the triple
- `isModeTight` — predicate for the "<=0660 with no world bits"
  startup warning

Runtime in `daemon/server.cpp`:

- After spawning the unix-socket thread, a fixup helper polls
  for the socket file (max ~2s), resolves owner/group via
  `getpwnam`/`getgrnam`, and calls `chown`/`chmod`
- All errors log to stderr; nothing is fatal

8 ATF unit cases cover the pure helpers (mode parsing across
spellings + garbage rejection, name validation, triple
short-circuit, tight/loose mode predicate).

1033/1033 unit tests pass locally.

---

## [0.8.18] — 2026-05-06

`gui: auto` now also auto-handles X11 cookies and Wayland sockets,
closing the medium-priority TODO `gui: auto` item. Combined with
0.8.11's auto-`/dev/dri/*` unhide, a single spec line now covers
the full desktop-app jail flow:

```yaml
gui: auto
start: firefox
```

…and `crate run` does:

| Pre-0.8.18 manual config | 0.8.18 automatic |
|---|---|
| `terminal.devfs_ruleset:` for /dev/dri | `gui: auto` (since 0.8.11) |
| Mount `/tmp/.X11-unix` | `gui: auto` (this release) |
| Copy `~/.Xauthority` into jail | `gui: auto` (this release) |
| Bind `$XDG_RUNTIME_DIR/wayland-0` | `gui: auto` (this release) |
| Set `DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY` env | `gui: auto` (this release) |

### What this release adds

When `gui: auto` resolves to the shared path (i.e. host has
`$DISPLAY` and/or `$WAYLAND_DISPLAY`), `setupX11` now:

1. **Bind-mounts `/tmp/.X11-unix`** into the jail and sets
   `DISPLAY` env (when the host has `$DISPLAY`)
2. **Copies `$XAUTHORITY`** (or the default `~/.Xauthority` if
   unset) to `<jailpath>/root/.Xauthority`, chmod 0600, and sets
   the in-jail `XAUTHORITY=/root/.Xauthority`. We copy rather
   than bind-mount so a jail compromise can't overwrite the
   operator's host cookie file.
3. **Bind-mounts the Wayland socket** when `$WAYLAND_DISPLAY` is
   set: `$XDG_RUNTIME_DIR/<sock>` -> `<jailpath>/tmp/wayland/<sock>`,
   and sets in-jail `XDG_RUNTIME_DIR=/tmp/wayland` +
   `WAYLAND_DISPLAY=<sock>`. The Wayland socket basename is
   validated through `RunGuiPure::parseWaylandDisplay` to reject
   path-traversal / shell-meta input.

### Behaviour change for `gui: auto`

Pre-0.8.18, `gui: auto` resolved to:

| `$DISPLAY` set | GPU present | Resolved to |
|---|---|---|
| no  | yes | gpu      |
| yes | yes | nested (Xephyr) |
| yes | no  | nested (Xephyr) |
| no  | no  | headless |

0.8.18 routes through `RunGuiPure::resolveAutoMode`:

| `$DISPLAY` or `$WAYLAND_DISPLAY` set | GPU present | Resolved to |
|---|---|---|
| yes | * | **shared** (was nested) |
| no  | yes | gpu (unchanged) |
| no  | no  | headless (unchanged) |

The "shared" path is what desktop-app jails actually want — fast,
matches the pattern every "firefox in a jail" guide uses. Operators
who relied on Xephyr from `gui: auto` should write `gui: nested`
explicitly. The shared mode keeps its security warning (host
keystroke / window-manipulation exposure), suppressible via
`CRATE_X11_SHARED_ACK=1` as before.

### Implementation

Pure helpers in `lib/run_gui_pure.{h,cpp}`:

- `resolveAutoMode(displaySet, waylandSet, hasGpu)` — table-driven
  resolution; testable without env-var setup
- `parseWaylandDisplay(env)` — validates the host's `WAYLAND_DISPLAY`
  is a basename (no slashes, no `..`, no shell metas, length
  <=64); empty string on rejection

Runtime in `lib/run_gui.cpp`:

- `resolveGuiMode` calls the pure helper for `gui: auto`
- The shared X11 block conditionally skips X11 work when DISPLAY
  is unset (Wayland-only host) and adds the cookie copy +
  Wayland mount when `gui: auto` is in effect
- All file copies / mounts are soft-fail (warn but don't ERR) so
  a misconfigured host still gets a jail with /dev/dri/* available

6 ATF unit cases on the new pure helpers (2 paths through
`resolveAutoMode` for each input axis; basenames + traversal
rejection for `parseWaylandDisplay`).

### What this release does NOT do

- **Per-jail user uid/gid in cookie copy** — the cookie lands at
  `/root/.Xauthority` because the in-jail user is currently always
  root. Once non-root in-jail users land (TODO low-priority
  rootless containers), cookie target needs to follow.
- **Wayland-only hosts without DISPLAY** — supported (we skip the
  X11 socket bind cleanly), but most operators still have an X
  server running side-by-side on FreeBSD. Pure-Wayland
  walk-throughs in docs/ are deferred.
- **Detect from `start:` cmd** (firefox/gimp/blender/...) — the
  TODO mentioned this as a "could also" trigger; spec-level
  `gui: auto` is enough surface for now.

1025/1025 unit tests pass locally.

### Closes the 3-release follow-on sprint

| Release | Item | Status |
|---|---|---|
| 0.8.16 | crate vm-wrap (bhyve jailer, TODO2 B) | DONE |
| 0.8.17 | network: auto top-level shorthand | DONE |
| 0.8.18 | gui: auto X11 cookie + Wayland | DONE (this) |

---

## [0.8.17] — 2026-05-06

`network: auto` — top-level spec shorthand for zero-config vnet
networking. Closes the medium-priority TODO item for desktop-app
jails: a single line at spec root replaces the four-line
`options.net` block that pulls everything together.

```yaml
# Before — works since 0.7.18 (verbose form)
options:
  net:
    mode: auto

# Now (0.8.17) — same effect, no nesting
network: auto
```

Both spellings continue to work; pick whichever reads better. The
runtime is unchanged — `mode: auto` already expanded into the full
bridge + auto-create-bridge + ip-auto chain since 0.7.18, which
in turn drives:

- Auto-create the configured default bridge (`crate.yml`'s
  `default_bridge:`, falling back to `crate0`)
- Auto-allocate an IPv4 from the configured `network_pool:` (or
  fall back to DHCP if no pool is configured)
- Auto-render SNAT + per-port rdr rules into pf or ipfw, picking
  whichever firewall is loaded (`firewall_backend:` config field
  forces the choice if both are loaded)
- Auto-detect the egress interface via `route -4 get default` if
  `network_interface:` is unset

So the full zero-config chain is one line of YAML on top of two
optional config knobs. This release closes that loop.

### Implementation

Top-level `network:` parses through a tiny pure validator
`SpecPure::validateTopLevelNetwork` that today accepts only `auto`
— other values (`host`, `none`, a literal bridge name, ...) are
reserved for future shortcuts and rejected with a diagnostic
pointing at `options.net` for richer config.

Conflict detection: if both top-level `network: auto` and
`options.net.mode: bridge|passthrough|netgraph` are present, the
parser refuses the spec rather than silently picking one. Two
"auto"s in different places resolve consistently.

3 ATF unit cases cover the validator (accept "auto", reject empty,
reject reserved-for-future values).

### What this release does NOT do

- **`gui: auto`** — same shorthand-on-top-of-existing-pieces story
  for X11/Wayland desktop-app jails. Tracked for 0.8.18 (next
  release in this batch).
- **Top-level `ports:` shorthand** — operators who want auto-rdr
  port-forwards still write `options.net.inbound-tcp: [80, 443]`.
  Adding a top-level `ports:` is straightforward but interacts
  with at-least-three other features (firewall: per-container
  rules, socket_proxy: Tor mode, X11 forwarding ports) so it
  warrants its own design pass.

1019/1019 unit tests pass locally.

---

## [0.8.16] — 2026-05-06

`crate vm-wrap` — bhyve jailer (FreeBSD-flavoured analogue of
Firecracker's [jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md)
pattern). Closes [TODO2 item B](TODO2). Defence-in-depth wrapper
for operators who already manage bhyve VMs via `vm-bhyve` /
hand-rolled bhyveload — crate does NOT take over the VM lifecycle,
it only renders the *enclosure*: a vnet jail with `allow.vmm`, a
tight devfs ruleset whitelisting just `/dev/vmm/<vmname>`,
`/dev/vmmctl`, the VM's `/dev/nmdm*` console pair and the specific
`/dev/tap*` it uses, plus an optional delegated ZFS dataset.

### Threat model recap

A future bhyve user-space CVE (e.g. CVE-2021-29626 class) lands
the attacker inside the cage instead of on the host:

| Scenario                  | No jailer       | With vm-wrap          |
|---------------------------|-----------------|-----------------------|
| bhyve user-space CVE      | Host root       | Empty vnet jail       |
| Disk image confused-deputy| Host filesystem | One ZFS dataset       |
| Network: ARP/DHCP shenans | Host bridge     | Jail's vnet, isolated |
| `vmm.ko` kernel CVE       | Host kernel     | Host kernel (no help) |
| Side-channel (Spectre)    | Host memory     | Host memory (no help) |

The wrapper is a second wall, not a kernel boundary. It only helps
against bugs confined to bhyve's user-space binary or its ancillary
devices. See `docs/bhyve-jailer.md` for the full threat model and
manual recipe — `crate vm-wrap` automates the rendering work.

### Surface

```
crate vm-wrap <vmname> --jail <name>
              [--dataset DS] [--tap N] [--nmdm N]
              [--path P] [--ruleset N]
              [--output-dir DIR]
```

Default mode prints three labelled blocks to stdout:

1. **devfs.rules block** — paste into `/etc/devfs.rules`
2. **jail.conf fragment** — use with `jail -c -f <path>`
3. **`jexec ... bhyve ...` invocation hint** — operator-edited
   launch line for the VM from inside the cage

With `--output-dir DIR` each block is written to a separately-named
file (`devfs.snippet`, `<jail>.jail.conf`, `<jail>.bhyve.sh`) so
the operator integrates them on their own terms. Render-only — no
side-effects (no `service devfs restart`, no `jail -c`, no
`zfs jail`); a future `--apply` mode can drive those steps via the
argv builders shipped in this release.

### Implementation

Pure builders in `lib/vmwrap_pure.{h,cpp}`:

- Validators: `validateVmName`, `validateJailName`, `validateDataset`,
  `validateTap` (-1 or 0..9999), `validateNmdm`, `validateRulesetNum`
  (1..65535), `validateSpec` (one-shot)
- Builders: `buildDevfsRuleset`, `buildJailConfFragment`,
  `buildBhyveInvocationHint`
- argv: `buildDevfsReloadArgv`, `buildJailCreateArgv`,
  `buildZfsJailArgv` (deferred to future --apply mode)
- `deriveRulesetNum(jailName)` — FNV-1a 32-bit hash folded into
  `100..199` so the same jail name always gets the same number;
  collisions can be resolved with explicit `--ruleset N`

22 ATF unit cases cover validators, derivation determinism + range,
all three builders, and the three argv-builders.

Runtime in `lib/vmwrap.cpp` — print-mode by default, file-mode
under `--output-dir DIR`. Output dir is created at mode 0700.

### Defaults

- `--path` defaults to `/` (vm-bhyve convention; the devfs ruleset
  + vnet + `allow.vmm` are the real walls)
- `--ruleset` defaults to derived per jail name
- `--tap` and `--nmdm` default to "none" so operators who manage
  multiple TAPs / consoles per VM can hand-write those lines

### What this release does NOT do

- **`--apply` mode** — vm-wrap is a renderer; the operator runs
  `service devfs restart`, `jail -c -f`, and `zfs jail` themselves.
  The argv builders are shipped so a future --apply can drive them
  without a second design pass.
- **Auto-allocate tap / nmdm** — operator picks indices.
  Auto-allocation interacts with whatever VM-management layer the
  operator already uses (vm-bhyve has its own counter); we
  deliberately don't compete with that.
- **TODO2 item A (full bhyve backend)** — vm-wrap is the *small*
  bhyve track item. Item A (`backend: bhyve` in the spec, full VM
  lifecycle) is a 2-3 week effort tracked separately.

1016/1016 unit tests pass locally.

---

## [0.8.15] — 2026-05-06

IPv6 NPTv6 — **Phase 1 hook only.** Adds the `network_pool6:`
config field with shape validation. Full IPv6 implementation
(per-jail allocation, NAT66/NPTv6 pf rules, lease store) is a
larger piece of work tracked separately.

### Why ship a hook without implementation

The "easy + medium" sprint's IPv6 item was the largest in scope —
generalising `IpAllocPure` to 128-bit addresses, mirroring lease
management, choosing between NAT66 and true NPTv6 (RFC 6296), and
designing how it composes with SLAAC + DHCPv6 + operator-managed
prefixes. Doing it in a single release would either rush the
design or skip the validation work that made IPv4 (0.7.17 / 0.8.0
/ 0.8.1) reliable.

This hook lets operators **declare intent today** so the eventual
runtime work can read existing config without a follow-up
crate.yml migration:

```yaml
# crate.yml — accepted today, runtime is a no-op
network_pool6: fd00:0:0:0::/64
```

### What this release does

- New `Settings.networkPool6` field
- YAML parser validates basic shape:
  - Must contain `::` (IPv6 shorthand)
  - Must contain `/` (CIDR mark)
  - Detailed validation (prefix length, address arithmetic) lives
    in a future `Ip6AllocPure` module
- Stored in `Settings`; **not yet consulted by `lib/run.cpp`** —
  jails today get IPv6 via the existing `options.net.ipv6: slaac`
  / static-IPv6 spec fields, unchanged

### What this release does NOT do (Phase 2+)

- **`lib/ip6_alloc_pure.{h,cpp}`** — 128-bit address arithmetic,
  CIDR parsing for `/48`–`/64`–`/126`, allocator that skips
  reserved hosts (anycast, multicast, etc.)
- **IPv6 lease store** — `/var/run/crate/network-leases6.txt` or
  shared-format extension to existing `network-leases.txt`
- **NAT66 vs NPTv6 decision** — NAT66 is simpler (`pf nat on em0
  inet6 from <pool> -> (em0)`) but stateful; NPTv6 (RFC 6296) is
  stateless prefix translation, requires `binat` rule shape
- **`route -6 get default`** auto-detect (mirror of 0.8.6)
- **`crate doctor` IPv6 checks** — pool exhaustion, prefix
  conflicts with operator's other allocations
- **ipfw IPv6 path** — `ipfw nat <id> config ... ipv6` is not
  supported by `ipfw nat`; would need a different mechanism

### Operator workflow today

For IPv6 in jails today (pre-Phase 2), operators continue to use
the existing per-spec fields:

```yaml
options:
  net:
    mode: bridge
    bridge: bridge0
    ipv6: slaac          # or static address; pre-existing
```

Setting `network_pool6` in crate.yml is harmless — it parses,
validates shape, gets stored, and the runtime ignores it. Future
Phase 2 will read it.

### Tests

No new pure tests — the validator is a 2-line shape check at
config load. Future `Ip6AllocPure` work will introduce its own
test module. **994/994 unit tests pass locally**.

### Closes the "easy + medium" sprint

The 10-release sprint asked for in this conversation:

| Release | Item | Status |
|---|---|---|
| 0.8.6 | network_interface auto-detect | DONE |
| 0.8.7 | firewall_backend override | DONE |
| 0.8.8 | routes.cpp rate-limit refactor | DONE |
| 0.8.9 | doctor: verify auto-fw loaded | DONE |
| 0.8.10 | IPsec auto-render-conf | DONE |
| 0.8.11 | gui:auto X11/DRM auto-binds | DONE |
| 0.8.12 | log auto-reopen on rotate | DONE |
| 0.8.13 | lifecycle endpoints on control sockets | DONE (PostStart deferred) |
| 0.8.14 | doctor: network policy + RCTL drift | DONE |
| 0.8.15 | IPv6 NPTv6 | **Phase 1 hook only** (this release) |

10 releases shipped end-to-end. Next sprint can start from a
clean roadmap.

---

## [0.8.14] — 2026-05-06

`crate doctor` extended with two new operational checks:

### `network` category — ipfw reserved-range orphans

crate's auto-features each reserve a high rule-number range:
- `crate throttle` (0.7.7): pipe `10000+jid*2`, rule `20000+jid*2`
- `crate run --auto-fw` (0.8.2/0.8.3): nat `30000+jid`, rule `40000+jid`

Operator-defined rules SHOULD live below 10000. Doctor now scans
`ipfw -q list`, finds rules in the reserved ranges (20000+, 40000+),
and flags any that don't correspond to a currently-running jail —
typically stale rules from a destroyed jail that didn't get cleaned
up (crash mid-teardown, manual `kill -9` of crate run, etc.).

```
network:
  [PASS] ipfw   no orphan rules in crate-reserved ranges (20000+, 40000+)
  [WARN] ipfw   3 ipfw rule(s) in crate-reserved ranges without a
                matching running jail — likely stale from a destroyed
                jail; clean with `ipfw delete <N>` or wait for next
                `crate clean` to surface them
```

### `network` category — per-jail RCTL presence

For each running crate-managed jail, invokes `rctl -l jail:<name>`
and counts active rules. Surfaces:
- Rules present → PASS (jail bounded; spec presumably declared limits)
- Zero rules → WARN ("jail can OOM the host — FAIL if spec
  declared limits:; check `crate inspect`")

Doctor doesn't re-load specs at runtime, so this is informational
not authoritative — operators with NAT-mode unbounded jails will
see WARN, which is correct (those jails CAN exhaust the host).

### Implementation

`lib/doctor.cpp`:
- `checkIpfwReservedRanges` — `ipfw -q list` + parse first column,
  cross-reference against `JailQuery::getAllJails(crateOnly=true)`
  for valid IDs, count orphans
- `checkRctlPresence` — `rctl -l jail:<name>` per running jail,
  count non-empty lines

`lib/doctor_pure.cpp` — added `network` to canonical category sort
order (rank 8, after `auto-fw`).

### Tests

No new pure tests — both checks are shell-out heavy + per-host.
Existing `doctor_pure_test` cases (13) continue to pass.

**994/994 unit tests pass locally**.

### NOT in this release

- **Spec-aware FAIL promotion** — load each spec's `limits:` and
  compare against actual `rctl -l` output for true drift detection.
  Tracked.
- **pf rule count** — analogue of the ipfw orphan check for pf
  anchors. Defer — pf anchors auto-flush on jail teardown via
  `destroyPfAnchor` `RunAtEnd`, so orphans are rare.

---

## [0.8.13] — 2026-05-06

Lifecycle endpoints on control sockets — POST stop / restart from
the bearer-token-less control plane. Operators can wire desktop
trays / IDE plugins to stop or restart their pool's containers
without holding admin tokens.

### New endpoints

| Method | Path                                       | Role required |
|--------|--------------------------------------------|---------------|
| `POST`   | `/v1/control/containers/<n>/stop`        | admin          |
| `POST`   | `/v1/control/containers/<n>/restart`     | admin          |
| `POST`   | `/v1/control/containers/<n>/start`       | (501)          |

### Defence in depth (unchanged)

Same 4-layer chain as 0.7.10/0.7.11/0.7.14:
1. Filesystem perms (kernel, primary gate)
2. `getpeereid(2)` re-check
3. Pool ACL — operator can only target jails in their pool
4. Role gate — `viewer` socket rejects all POST verbs

The new POST verbs are MUTATING (`actionIsMutating()` returns true)
so they ride the same rate-limit cap as `PATCH /resources` (10
req/s per peer-uid+gid).

### PostStart deferred

`POST /start` returns HTTP 501 with a clear message:
> "POST /start not implemented on control sockets — use bearer-token
> main API or `crate run -f <file.crate>`"

Reason: starting a stopped jail requires the .crate file path.
crated doesn't track a "spec registry" mapping jail-name → archive
path. Future work: persist the .crate path at `crate run` time so
control-socket PostStart can pick it up.

### Implementation

- `daemon/control_socket_pure.h` — `Action` enum extended:
  `PostStart`, `PostStop`, `PostRestart`
- `daemon/control_socket_pure.cpp`:
  - parser handles `/start`, `/stop`, `/restart` (POST verbs only)
  - `actionIsMutating()` returns true for all three
  - `actionLabel()` returns `"start"` / `"stop"` / `"restart"` —
    these become rate-limit bucket keys
  - `authorize()` extends pool ACL to lifecycle actions
  - `reasonForStatus(501)` → `"Not Implemented"`
- `daemon/control_socket.cpp`:
  - `handleStop`, `handleRestart` — construct `Args` with
    stopTarget/restartTarget, delegate to existing
    `stopCrate()` / `restartCrate()` from `lib/lifecycle.cpp`
  - `PostStart` case returns 501

### Tests

No new pure tests — the change is mostly enum + dispatch
additions. Existing 29 ATF cases for `control_socket_pure_test`
continue to pass; pool ACL invariants (admin-only PATCH) carry
over to the new POST verbs.

**994/994 unit tests pass locally**.

### NOT in this release

- **PostStart** — see above (needs spec registry).
- **POST /destroy** — destruction is one-way; deliberately kept
  on the bearer-token main API to require a stronger credential.
- **POST /snapshot** — snapshot CRUD via control sockets. Defer.

---

## [0.8.12] — 2026-05-06

Log-stream auto-reopen on rotate. `?follow=true` clients survive
log rotation (newsyslog, logrotate) without operator intervention.
Pre-0.8.12 the stream ended cleanly on `NOTE_DELETE`/`NOTE_RENAME`
and the operator had to re-curl.

### Mechanism

When `kqueue` fires with `NOTE_DELETE | NOTE_RENAME` on the watched
fd:
1. Brief `usleep(50ms)` so the rotator has a chance to create the
   replacement file (logrotate typically does rename-then-create
   in two syscalls; we'd hit ENOENT in the gap).
2. Close old fd; loop `open(logPath, O_RDONLY | O_CLOEXEC)` up to
   20 times with 50ms backoff (1s total).
3. If the new file appears, re-register the kqueue filter on the
   new fd and reset the `std::ifstream` to the new file from start.
4. If it never appears, end the stream cleanly so the client can
   re-curl manually.

### Operator-visible behaviour

Before:
```sh
$ curl -N https://crated/api/v1/containers/myjail/logs?follow=true
... live tail ...
                          # (newsyslog rotates here — connection drops)
$ # operator manually retries:
$ curl -N https://crated/api/v1/containers/myjail/logs?follow=true
```

After:
```sh
$ curl -N https://crated/api/v1/containers/myjail/logs?follow=true
... live tail ...
... (newsyslog rotates — invisible to operator) ...
... live tail of new file continues ...
```

### Implementation

`daemon/routes.cpp::handleContainerLogs` streaming branch:
- Inspects `triggered.fflags` after each `kevent` call
- On rotate event: usleep + retry-open loop + re-arm kqueue + reset
  ifstream
- Uses the existing `FdCloser` RAII for proper teardown of the
  old fd

Linux fallback path is unchanged (still `usleep(500ms)` polling;
no rotate detection — Linux dev-only path).

### Tests

No new unit tests — the change is platform-specific runtime I/O
behind `#ifdef __FreeBSD__` exercising kqueue+open+ifstream-reset.
End-to-end testing remains a future functional-test addition.

**994/994 unit tests pass locally**.

### NOT in this release

- **Auto-recover from `NOTE_REVOKE`** — currently treated like
  delete. Not commonly hit.
- **Inode-stable detection** — currently we re-open by path. If
  the path itself disappears (entire /var/log/crate/<jail>/
  removed), stream ends. Acceptable for the typical rotate flow.
- **Linux `inotify` rotate detection** — gated on broader Linux
  port work.

---

## [0.8.11] — 2026-05-06

`gui: auto` and `gui: { mode: gpu }` now auto-unhide `/dev/dri/*`
in the jail's devfs view. Saves the operator from writing a custom
devfs ruleset for the common case "I want hardware-accelerated
firefox in this jail."

### What's automated

| Already automatic (pre-0.8.11) | New in 0.8.11 |
|---|---|
| `/tmp/.X11-unix` bind-mount (since X11 support landed) | `/dev/dri/card*` + `/dev/dri/renderD*` unhidden in jail's devfs view |

So with `gui: auto` (0.7.19 scalar shortcut) the only operator
config now is the spec line itself:

```yaml
gui: auto
start: firefox
```

That's the whole spec for "run firefox with GPU acceleration in
a jail" — no `terminal.devfs_ruleset:`, no manual
`mounts: { host: /dev/dri/card0, jail: ... }` needed.

### Trigger conditions

- `guiOptions->mode == "gpu"` (explicit GPU mode), OR
- `guiOptions->mode == "auto"` AND `/dev/dri/card0` exists on host

Skipped when:
- No `guiOptions` at all (no GUI wanted)
- `mode == "headless"` or `"nested"` (software/Xephyr — no GPU
  needed)
- `/dev/dri/card0` doesn't exist on host (nothing to expose)

### Mechanism

```sh
devfs -m <jail-path>/dev rule add path dri unhide
devfs -m <jail-path>/dev rule add path 'dri/*' unhide
devfs -m <jail-path>/dev rule applyset
```

Operates on the jail's devfs mount only. Host devfs untouched.

### Defence in depth

- Only the `dri` subdirectory and its children are unhidden — no
  blanket `path '*' unhide` that would expose unrelated devices.
- Soft-fail with operator-visible warning if `devfs(8)` fails:
  jail still starts, just without GPU access. Operator can add
  a manual ruleset to recover.
- Operator's explicit `terminal.devfs_ruleset:` setting wins —
  this auto-unhide only adds rules; if the operator's custom
  ruleset is more restrictive, it gets the last word via the
  existing `applyset` after this block.

### Implementation

`lib/run.cpp` — after the existing `terminal.devfs_ruleset` apply,
add the auto-unhide block conditional on `spec.guiOptions->mode`.
~30 LOC of run.cpp; no new files.

### Tests

No new unit tests — the change is shell-out + filesystem state,
not pure logic. Existing GUI tests cover the mode-resolution
side. **994/994 unit tests pass locally**.

### NOT in this release

- **Auto-detect GUI need from `start:` command** (firefox,
  gimp, blender) → enable `gui: auto` implicitly. Risky (false
  positives like `firefox-stats-collector`); deferred until
  requested.
- **NVIDIA / AMDGPU specific device exposure** — currently we
  only handle the standard `/dev/dri/*` paths. NVIDIA adds
  `/dev/nvidia*`; AMDGPU adds `/dev/kfd`. Future work to detect
  + expose those automatically.

---

## [0.8.10] — 2026-05-06

`options.ipsec.conf:` — auto-install strongSwan conn snippet
into `/usr/local/etc/strongswan.d/` at jail start, remove on
teardown. Operator no longer pre-loads the conn into ipsec.conf.

### Spec

```yaml
options:
  ipsec:
    conn: my-tunnel-1
    conf: /etc/crate/ipsec/my-tunnel-1.conf   # NEW (0.8.10)
```

### Lifecycle

| When | What |
|---|---|
| Jail start | Copy `<conf>` → `/usr/local/etc/strongswan.d/crate-<jail>.conf`; `ipsec reread`; `ipsec auto --add/--up <conn>` (existing 0.8.4 behaviour) |
| Jail teardown | `ipsec auto --down/--delete <conn>`; remove the installed file; `ipsec reread` (cleanup) |

`conf:` is optional — if omitted, behaviour matches 0.8.4 (operator
preconfigures the conn). If specified, the file is auto-deployed.

### Pairs naturally with `crate vpn ipsec render-conf`

```sh
# operator workflow:
crate vpn ipsec render-conf my-tunnel.yml > /etc/crate/ipsec/my-tunnel-1.conf
# spec.yml then references it:
#   options:
#     ipsec:
#       conn: my-tunnel-1
#       conf: /etc/crate/ipsec/my-tunnel-1.conf
crate run -f my-jail.crate
```

`render-conf` (0.6.10) writes the strongSwan conn block; `conf:`
(this release) auto-deploys it. Operator does both steps once;
crate handles the lifecycle from there.

### Implementation

- `lib/spec.h` — `IpsecOptDetails::confPath` field
- `lib/spec.cpp` — `options.ipsec.conf` parser
- `lib/run.cpp` — at jail start (after WireGuard, before bringing
  conn up): if `confPath` set, validate file exists, copy to
  `/usr/local/etc/strongswan.d/crate-<jail>.conf`, invoke
  `ipsec reread`. `RunAtEnd ipsecConfCleanup` removes the file
  + reread on teardown.

### Defence in depth

- File-exists check before copy — surfaces operator typos at jail
  start with clear error rather than silently leaving the conn
  unloaded.
- `ipsec reread` failure is soft-fail (warn, continue) — same
  posture as wg-quick errors. Better to start the jail and let
  the operator `crate doctor` later than block on a strongSwan
  hiccup.

### Tests

No new unit tests — the change is runtime I/O (file copy + shell
exec), not pure logic. Existing IPsec tests cover the conn-name
side. **994/994 unit tests pass locally**.

### NOT in this release

- **Conn name auto-derive** from spec — currently operator must
  match the conn name in conn snippet to the `conn:` value. Auto-
  derive (parse the snippet's `conn <name>` line) is a future
  ergonomics win.
- **Multi-conn install** — currently one conn per jail. If
  operators want N conns, they pre-load them all into
  ipsec.conf and reference one by name.

---

## [0.8.9] — 2026-05-06

`crate doctor` now verifies auto-fw rules are actually loaded for
each running jail. Surfaces silent breakage when operators flush
pf or delete ipfw nat instances out from under crate.

### New `auto-fw` check category

```
auto-fw:
  [PASS] postgres-prod  pf anchor present (auto-fw active)
  [PASS] redis-cache    pf anchor present (auto-fw active)
  [WARN] dev-postgres   no crate/dev-postgres_pid* pf anchor —
                        auto-fw inactive (OK for jails not using
                        mode:auto; FAIL for auto-mode jails —
                        outbound traffic likely broken)
```

For each running crate-managed jail:
- **pf path**: invoke `pfctl -a crate -s Anchors`, look for an
  anchor matching `crate/<jail-name>_pid*`. Found → PASS;
  missing → WARN.
- **ipfw path**: invoke `ipfw nat <natIdForJail(jid)> show`.
  Exit 0 → PASS; non-zero → WARN.
- **No jails running**: PASS with "no jails to check".

### Why WARN instead of FAIL

`crate doctor` doesn't know each jail's spec at runtime — operators
running NAT-mode jails (no auto-fw) or hand-rolled bridge jails
legitimately have empty anchors. We can't distinguish "expected
empty" from "auto-fw broken" without re-loading the spec, which
costs more than the check is worth.

WARN-level is the right call: visible in the report, exit code 1,
but doesn't fail-hard for setups that don't use mode:auto. Future
enhancement: persist the spec-side intent ("this jail uses
auto-fw") in the lease file so doctor can promote WARN → FAIL only
when there's a known auto-fw expectation.

### Implementation

- `lib/doctor.cpp::checkAutoFwRules` — the new check function:
  - kldstat for pf/ipfw to pick the inspection path
  - per-jail invocation + parse
  - sane fallbacks on missing tools (ipfw not installed → WARN,
    not crash)
- `lib/doctor_pure.cpp` — added `auto-fw` to canonical category
  rank (sorts after `audit`)

### Tests

No new pure tests — the check is shell-out heavy + per-host
specific (which jails are running, which firewall loaded). The
existing `tests/unit/doctor_pure_test.cpp` (13 cases) still
covers the data model + render + exit-code aggregation.

**994/994 unit tests pass locally** (no new tests).

### NOT in this release

- **Spec-aware FAIL promotion** — load the .crate to learn
  "should have auto-fw" then FAIL instead of WARN on absence.
  Tracked.
- **Per-jail rule count** — currently checks "any rule in
  anchor"; future could check "expected SNAT + N rdr rules
  present". Defer until operator reports a partial-rule scenario.

---

## [0.8.8] — 2026-05-06

`daemon/routes.cpp` rate-limit refactor onto the shared
`RateLimit::check` module. Mechanical no-op: same key shape,
same per-second counter, same cap values — both API planes
(main API + control sockets) now share state and any future
tuning lands in one place.

### Before

```cpp
// daemon/routes.cpp:
static std::mutex g_rateMutex;
static std::map<std::string, std::pair<int, time_t>> g_rateBuckets;
static bool checkRateLimit(...) {
  std::lock_guard<...> lock(g_rateMutex);
  // ... 10 lines of bucket-management duplicated from
  //     daemon/rate_limit_pure.cpp ...
}
static constexpr int RATE_LIMIT_MUTATING = 10;
static constexpr int RATE_LIMIT_READ     = 100;
```

### After

```cpp
static bool checkRateLimit(const std::string &clientId,
                           const std::string &endpoint,
                           int maxPerSecond) {
  return RateLimit::check(clientId + "|" + endpoint, maxPerSecond);
}
// All RATE_LIMIT_MUTATING / RATE_LIMIT_READ refs replaced with
// RateLimit::kMutating / RateLimit::kRead (same values).
```

### What this unlocks

- Future config-driven cap tuning in `crated.conf` (`rate_limit.read:`,
  `rate_limit.mutating:`) lands in one place + applies to both
  planes consistently.
- Single bucket store: a sustained burst from one client gets
  consistently rate-limited regardless of which plane it's hitting.
- ~25 LOC removed from `daemon/routes.cpp`.

### Behaviour change

None observable to operators. Same key (`<clientId>|<endpoint>`),
same caps, same algorithm. The shared store is process-wide so
buckets carry over across hot reload (which is the same as before
since both files used static state).

### Tests

`tests/unit/rate_limit_pure_test.cpp` (10 cases from 0.7.15)
already covers the algorithm. **994/994 unit tests pass locally**
(no new tests; pure refactor).

### NOT in this release

- **Config-driven caps** — `crated.conf` overrides for
  `RateLimit::kRead` / `kMutating`. The 100/10 defaults are
  conservative; tighter caps for paranoid operators or looser
  caps for trusted-network deployments are a future configurable.

---

## [0.8.7] — 2026-05-06

`firewall_backend:` config override for hybrid pf+ipfw hosts and
operators who want explicit control over auto-fw routing.

```yaml
# crate.yml
firewall_backend: pf       # force pf even if ipfw is also loaded
# OR
firewall_backend: ipfw     # force ipfw even if pf is loaded
# OR
firewall_backend: none     # skip auto-fw entirely; operator owns rules
# OR
# (omitted)                # auto-detect via kldstat (0.8.0..0.8.6 default)
```

### When this matters

FreeBSD supports running both pf and ipfw simultaneously (different
rule chains, no collision). Pre-0.8.7 if both were loaded, crate
auto-fw silently picked pf. That's the right default but didn't
help operators who:
- Use ipfw+dummynet for shaping (0.7.7 throttle) and want auto-fw
  in the same backend for visibility
- Run pf for inbound DMZ filtering but want auto-fw isolated to ipfw
- Want zero auto-fw because they have a custom rule generator

### Implementation

- `lib/config.{h,cpp}` — `Settings.firewallBackend` field; YAML
  parser validates against `["", "pf", "ipfw", "none"]` whitelist
  and throws on bad value
- `lib/run.cpp` — auto-fw branch consults `cfg.firewallBackend`
  before kldstat detection. Forced backends skip the kldstat
  invocation entirely (small startup-time saving). `"none"` value
  emits a LOG line and skips both pf and ipfw paths.

### Defence in depth

- Whitelist enforcement at config-load time. Typos like
  `firewall_backend: pflog` fail-fast at daemon start with a
  clear error message rather than silently falling back to
  auto-detect.

### Tests

No new unit tests — the change is a 4-way switch on a string
value (pf / ipfw / none / unset) with the validation already
covered at YAML-parse time. Existing test suite continues to
pass.

**994/994 unit tests pass locally** (no new tests; behaviour
change exercised by FreeBSD CI's compile path).

### NOT in this release

- **Per-jail firewall_backend override** in the spec. Currently
  hostwide only. Defer until requested.
- **`firewall_backend: nft`** for hypothetical Linux port. Not
  applicable until Linux support lands.

---

## [0.8.6] — 2026-05-06

`network_interface` auto-detect via `route -4 get default`. Closes
the "operator must set network_interface in crate.yml" requirement
that the auto-fw work (0.8.0+) introduced.

### Behaviour

```yaml
# crate.yml
network_pool: 10.66.0.0/24
# network_interface: em0   <-- now optional
```

When unset, `crate run` invokes `route -4 get default`, parses the
`interface:` line, and uses the result for SNAT / port-forward
rules. Operator can still pin the value explicitly (recommended
for hosts with multiple uplinks where the default route changes).

Cached: detection happens once per daemon lifetime. `crate doctor`
+ future hooks can `NetDetect::clearCache()` to force a re-detect.

### Defence in depth

- Parser only accepts FreeBSD-shaped iface names (1..15 chars,
  alnum + `.` + `_`). Garbage after the `interface:` token (e.g.
  shell-injection attempt via a malicious `route` binary on
  `$PATH`) returns empty and falls back to skip.
- Tab/space tolerance, CRLF tolerance — survives operators piping
  output through tools that mangle whitespace.
- Localised output not supported (we match English `interface:`
  only). FreeBSD `route(8)` doesn't localise output, so this is
  safe in practice.

### Soft-fail

If both `network_interface` is unset AND auto-detection fails
(no default route, route(8) missing), the warning gets more
useful:

```
auto-fw: network_interface unset in crate.yml AND default-route
auto-detection failed (no `route -4 get default` interface line);
skipping SNAT auto-rule — outbound traffic from 10.66.0.5 will
require operator-written pf/ipfw rules
```

### Implementation

- `lib/net_detect_pure.{h,cpp}` — pure parser:
  - `parseRouteOutput(text) -> ifaceName | ""`
  - Robust against whitespace variations, CRLF, multiple
    interface lines (takes first), garbage after the colon
- `lib/net_detect.{h,cpp}` — runtime: invokes
  `/sbin/route -4 get default`, caches result with mutex.
  `defaultIfaceCached()` API + `clearCache()` for test/doctor
  hooks.
- `lib/run.cpp` — auto-fw block now resolves to either
  `cfg.networkInterface` (explicit) or `NetDetect::defaultIfaceCached()`
  (auto). Validates result either way before passing to pf/ipfw.

### Tests

`tests/unit/net_detect_pure_test.cpp` — **9 ATF cases**:

- `typical_route_output` — exact FreeBSD 14 `route -4 get default`
  format pinned
- `vlan_iface` — dotted form (`vlan0.100`) accepted
- `no_interface_line` — fallback returns ""
- `empty_input` — handles empty file/output
- `crlf_line_endings` — survives Windows-edited inputs
- `rejects_garbage_value` — shell-injection / spaces / empty value
  all rejected
- `takes_first_match` — robustness invariant
- `rejects_oversized_iface` — > 15 chars (IFNAMSIZ - 1) rejected
- `tab_separator_accepted` — whitespace tolerance

**994/994 unit tests pass locally** (985 prior + 9 new).

### NOT in this release

- **Cache invalidation on host network change** — operator could
  manually `service crated restart` if their default route
  switches; auto-invalidation via routing socket events
  (`route monitor`) is a future hook.
- **IPv6 default route detection** — currently IPv4-only. When
  IPv6 NPTv6 lands (future), we'll need
  `route -6 get default ::/0` parsing.

---

## [0.8.5] — 2026-05-06

Log-streaming tail now uses `kqueue(2)` + `kevent(2)` instead of
`usleep(500ms)` busy-polling. Each `?follow=true` streaming client
gets its own kqueue fd watching its own log file; the per-client
thread blocks until the kernel signals a write. The 32-cap from
0.8.4 stays as belt-and-suspenders.

### Mechanism

```
kq      = kqueue();
watchFd = open(logPath, O_RDONLY | O_CLOEXEC);
EV_SET(&ev, watchFd, EVFILT_VNODE,
       EV_ADD | EV_CLEAR,
       NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE | NOTE_RENAME,
       0, NULL);
kevent(kq, &ev, 1, NULL, 0, NULL);

// tail loop:
while (read new bytes via std::getline → sink.write):
    ;
struct timespec timeout{1, 0};   // 1s — also forces a periodic
struct kevent triggered;          //      disconnect-check
kevent(kq, NULL, 0, &triggered, 1, &timeout);
// loop back, read newly-arrived bytes, write to sink
```

### Wakeup characteristics

Before (0.8.4 and earlier):
- 500ms polling — average wake latency 250ms even when log is hot
- One wakeup per client per 500ms regardless of activity (CPU
  usage scales with client count, not log rate)

After (0.8.5):
- ~0ms wake latency on append (kernel notifies via kqueue)
- One wakeup per actual log write per client (CPU scales with
  log rate, not client count)
- 1s timeout still fires periodically so a quiet log + a vanished
  client are detected within 1s

### Rotation safety

The kqueue filter watches `NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE
| NOTE_RENAME`. A log rotator (newsyslog, logrotate) renaming the
file mid-stream wakes us up; the next `getline` round hits EOF
gracefully and the operator can re-curl when the rotator creates
the fresh file. We do NOT auto-reopen — that's a future
enhancement; today's behaviour is "stream ends cleanly on rotate."

### Linux fallback

cpp-httplib runs on FreeBSD in production; the codebase is built
on Linux only for unit tests. The `kqueue(2)` syscall is
FreeBSD-native (and macOS/OpenBSD) and not available on Linux,
so the new code is gated by `#ifdef __FreeBSD__`. On Linux the
old `usleep(500ms)` path is preserved — unit-test compatibility,
no behaviour change for crated's actual deployment.

A future Linux port would use `inotify(7)` for the equivalent
mechanism. Tracked but not blocking.

### Implementation

- `daemon/routes.cpp::handleContainerLogs` streaming branch:
  - Opens an extra read-only fd for kqueue's filter target
  - Registers `EVFILT_VNODE` events
  - Replaces `usleep(500000)` with `kevent(... 1s timeout)`
  - RAII `FdCloser` struct ensures both fds close on any return
    path (sink-write fail, client disconnect, exception)
- New includes (FreeBSD-only): `<sys/event.h>`, `<sys/types.h>`,
  `<sys/time.h>`

### Tests

No new unit tests — the change is platform-specific runtime I/O
behind `#ifdef`. Existing tests that don't exercise the streaming
path are unaffected.

**985/985 unit tests pass locally** (no new tests; same as 0.8.4).

The actual streaming mechanism is exercised by the FreeBSD CI
build (compile success → kqueue API used correctly). End-to-end
streaming testing remains a future functional-test addition.

### NOT in this release

- **Cross-client kqueue mux** — sharing one kqueue/bg-thread
  across all clients to reduce thread count below O(N). Requires
  bypassing cpp-httplib's content-provider model (which keeps a
  worker thread per active stream). Not blocking; current 32-cap
  + efficient sleep is operationally fine.
- **Auto-reopen on rotate** — currently stream ends when the log
  is rotated. Operators re-curl. A `tail -F` style auto-follow
  would re-open by path on `NOTE_DELETE` / `NOTE_RENAME`. Defer.
- **Linux `inotify` port** — only matters if crated ever runs on
  Linux. Defer.

---

## [0.8.4] — 2026-05-06

Three code-health fixes from the second-pass audit. All three were
real debt items rather than aesthetic concerns; this release closes
each with the smallest reasonable patch + doc/comment.

### Fix #1: hub `poll_interval:` config now actually wired

`hub/poller.cpp::loadNodes` read `root["poll_interval"]` but threw
the value away — operators setting a custom interval saw it
silently ignored, and the hard-coded 15s default was used instead.

This release:
- `loadNodes(path, unsigned *outPollIntervalSec = nullptr)` —
  matches the `loadHaSpecs(path, long *outThresholdSeconds)`
  out-param pattern from 0.7.3
- `Poller(nodes, store, unsigned pollIntervalSec = 15)` —
  constructor takes the value
- `hub/main.cpp` reads + passes through

Sanity bounds: `[1, 3600]` seconds. Below 1 caps the daemon at
something useful; above 3600 (1h) caps an operator-typo from
leaving a node looking "down" for days.

### Fix #2: log-streaming concurrency cap

`daemon/routes.cpp::handleContainerLogs` (the `?follow=true`
streaming variant) ties up one server thread per active client
via a polling tail-f loop. The TODO comment at line 385
acknowledged this could exhaust the daemon's thread pool under a
burst of log shippers / Prometheus exporters / curl-in-a-loop
scripts.

The "right" fix is a single bg thread + kqueue/epoll multiplex.
That's a substantial refactor (queued separately). This release
ships the **operational guard**:

- `g_streamingClients` atomic counter, capped at
  `kMaxStreamingClients = 32`
- Beyond the cap: HTTP `503 Service Unavailable` with
  `Retry-After: 5` so well-behaved clients back off
- Decremented in the chunked-content-provider's cleanup callback
  whether the stream finished cleanly or errored out

Converts "ties up a server thread per client" from
**unbounded** resource exposure to **bounded** (32) resource
exposure. The kqueue refactor remains tracked for a future
release; not blocking 0.8.4.

### Fix #3: IPsec runtime hook (closes 0.6.10's split-half TODO)

0.6.10 shipped `crate vpn ipsec render-conf` (validate + render
strongSwan ipsec.conf snippets) with a header comment noting that
"full kernel-level integration with crate jails is a separate
runtime concern (TODO)." This release fills in the runtime half:

```yaml
options:
  ipsec:
    conn: my-tunnel-1
```

When a jail's spec has the new `options.ipsec.conn:` field set,
`crate run`:
- before jail start: `ipsec auto --add <conn>` then
  `ipsec auto --up <conn>`
- on teardown (incl. crash): `ipsec auto --down <conn>` then
  `ipsec auto --delete <conn>`

Mirrors the WireGuard runtime pattern from 0.6.13. Operator
prerequisites (operator's responsibility, NOT crate's):
- strongSwan installed and the daemon running on the host
- the conn block referenced by `conn:` already in
  `/usr/local/etc/ipsec.conf` (or an included file). The
  `crate vpn ipsec render-conf` command can generate this file.

### Implementation

- `lib/ipsec_runtime_pure.{h,cpp}` — new pure module:
  - `validateConnName(name)` — ASCII alnum + `._-`, length 1..32,
    `%default` reserved (strongSwan keyword)
  - `buildAddArgv` / `buildUpArgv` / `buildDownArgv` /
    `buildDeleteArgv` — `/usr/local/sbin/ipsec auto --<verb> <name>`
  - `isEnabled(name)` — non-empty predicate
- `lib/spec.h` — `IpsecOptDetails { connName }` class added
  alongside existing `WireguardOptDetails`
- `lib/spec.cpp` — `options.ipsec.conn:` parser (mirrors
  wireguard's `options.wireguard.config:`)
- `lib/spec_pure.cpp` — `optionIpsec()` accessor + validate hook +
  added `"ipsec"` to `allOptionsLst` whitelist
- `lib/run.cpp` — `RunAtEnd ipsecDownAtEnd` declared and reset
  alongside the existing `wgDownAtEnd`. Lifecycle parity.

### Tests

`tests/unit/ipsec_runtime_pure_test.cpp` — **6 ATF cases**:

- `conn_typical` — alphabet acceptance
- `conn_invalid` — empty, oversized, `%default` reserved, shell
  metas, slashes
- `add_argv_shape` — `/usr/local/sbin/ipsec auto --add <name>` 4-token
  shape pinned
- `up_down_delete_argv_verbs` — verbs at index [2], conn at [3]
- `absolute_ipsec_path` — all builders use absolute path
  (matches WireGuard's `/usr/local/bin/wg-quick` policy)
- `enabled_predicate` — non-empty test

**985/985 unit tests pass locally** (979 prior + 6 new).

`lib/ipsec_pure.h` header comment updated to point at the new
runtime module instead of the TODO marker.

Also: `lib/lifecycle.h` got a documentation comment in this
release explaining why it has zero direct includers (re-exported
via `lib/commands.h`). No code change.

### NOT in this release

- **kqueue/epoll log-stream multiplex** — still tracked as
  follow-up; the 32-client cap from this release is the
  operational guard until then.
- **`firewall_backend:` config override** for hybrid pf+ipfw
  hosts where operators want auto-fw on ipfw even when pf is
  loaded. Defer until requested.
- **IPsec auto-render** — automatically `crate vpn ipsec
  render-conf` + drop into strongSwan's include dir. Currently
  operator does that step manually.

---

## [0.8.3] — 2026-05-06

`ipfw redir_port` for port-forward — closes the pf/ipfw symmetry
gap left by 0.8.2. The ipfw auto-fw path now supports the same
inbound: declarations as the pf path (0.8.1).

### Mechanism

`ipfw nat ... config` accepts multiple `redir_port` clauses on the
same line. Per jail (jid=5, IP 10.66.0.5, iface em0):

```sh
ipfw nat 30005 config if em0 \
  redir_port tcp 10.66.0.5:80 8080 \
  redir_port udp 10.66.0.5:53 53 \
  redir_port tcp 10.66.0.5:5000-5099 5000-5099
ipfw add 40005 nat 30005 ip from 10.66.0.5 to any out via em0
```

Same spec syntax produces equivalent firewall behaviour regardless
of which backend is loaded. Range form on either side is supported
(jail collapses to `host:lo` if `lo == hi`; otherwise `host:lo-hi`).

### Hybrid pf + ipfw on the same host

FreeBSD supports running both pf and ipfw simultaneously, and crate
takes advantage:

| Subsystem | Backend |
|---|---|
| `mode: auto` SNAT + port-forward (this release line) | pf if loaded, else ipfw |
| `crate throttle` rate limiting (0.7.7)              | always ipfw + dummynet |

Operators using throttle on a pf-primary host don't need to switch:
ipfw remains loaded for dummynet pipes; pf does the NAT/rdr; the
two firewalls don't conflict because they operate on different rule
chains. crate auto-fw picks one for its own rules; the other stays
free for whatever the operator's running on it.

### Implementation

- `lib/auto_fw_pure.{h,cpp}` extended:
  - `RedirPort` struct (proto + host range + jail addr + jail range)
  - `buildIpfwNatConfigWithRedirsArgv(natId, iface, redirs)` —
    builds the full config command including all redir_port
    clauses on one ipfw invocation
  - Empty `redirs` produces an argv equivalent to the basic
    `buildIpfwNatConfigArgv` form (back-compat with 0.8.2 SNAT-only).
- `lib/run.cpp` — ipfw branch builds the redirs vector from
  `optionNet->inboundPortsTcp` and `inboundPortsUdp`, passes to the
  new builder. The asymmetry-warning that 0.8.2 emitted is removed.

### Tests

`tests/unit/auto_fw_pure_test.cpp` extended with **5 new ATF cases**:

- `ipfw_nat_with_no_redirs_equivalent_to_basic` — back-compat
  invariant
- `ipfw_nat_redir_single_port` — single-port form
  (`10.66.0.5:80 8080`)
- `ipfw_nat_redir_range` — range form
  (`10.66.0.5:5000-5099 5000-5099`)
- `ipfw_nat_redir_asymmetric_range` — host range, jail single
- `ipfw_nat_redir_multiple` — three redirects on one config line,
  18 argv tokens total, 3 `redir_port` keywords

**979/979 unit tests pass locally** (974 prior + 5 new).

### NOT in this release

- **icmp passthrough** for either backend — would need separate
  rule shape; defer until requested.
- **IPv6 NAT** — both paths IPv4-only. Defer until 0.8.x adds
  IPv6 pool support to 0.7.17's allocator.
- **`firewall_backend:` config override** — currently auto-detect
  (pf preferred). If operators want to force ipfw on a host where
  both are loaded, that's a future config-surface addition.

---

## [0.8.2] — 2026-05-06

`mode: auto` ipfw alternative — operators using `ipfw(8)` instead
of `pf(4)` now also get auto-fw. Backend detected at jail-start
via `kldstat -n {pf,ipfw}`; pf preferred if both loaded (matches
0.8.0/0.8.1 behaviour), ipfw used if only ipfw is loaded.

### ipfw NAT path

```sh
# Per jail (jid=5, network_interface=em0, allocated IP 10.66.0.5):
ipfw nat 30005 config if em0
ipfw add 40005 nat 30005 ip from 10.66.0.5 to any out via em0
```

ID conventions:
- NAT instance id: `30000 + jid`
- Rule id: `40000 + jid`

These ranges sit above throttle's 10000/20000 (0.7.7), leaving
the low rule numbers for operator-defined ipfw.

### Cleanup

`RunAtEnd ipfwAutoFwCleanup` declared at function scope; reset on
successful setup. On jail teardown:

```sh
ipfw delete 40005           # delete rule first ...
ipfw nat 30005 delete       # ... then NAT instance
```

Same word-order quirk as 0.7.7 throttle ("delete" comes LAST in
`ipfw nat <id> delete`).

### Backend selection

| pf loaded | ipfw loaded | Path                                       |
|-----------|-------------|--------------------------------------------|
| yes       | yes         | pf (matches 0.8.0/0.8.1 behaviour)         |
| yes       | no          | pf                                         |
| no        | yes         | ipfw (this release)                        |
| no        | no          | warn + skip; jail starts but no auto-fw    |

### Asymmetric feature set (port-forward)

The ipfw path in this release supports SNAT only. Port-forward
via `ipfw nat ... redir_port` is planned for 0.8.3. If the spec
declares `inbound:` ports AND ipfw is the active backend, the
auto-fw step warns:

```
auto-fw[ipfw]: inbound: declarations ignored in 0.8.2 (port-forward
via ipfw redir_port deferred to 0.8.3); switch to pf for full
auto-fw or add ipfw fwd rules manually
```

This is a deliberate scope split — the pf path was the primary
workflow; the ipfw path catches up over 0.8.2 + 0.8.3.

### Implementation

- `lib/auto_fw_pure.{h,cpp}` — extended:
  - `natIdForJail(jid)` / `ruleIdForJail(jid)` — deterministic
    per-jid ids in reserved ranges
  - `validateIpfwNatId` — sanity belt against typos
  - `buildIpfwNatConfigArgv`, `buildIpfwNatRuleArgv`,
    `buildIpfwRuleDeleteArgv`, `buildIpfwNatDeleteArgv` — argv
    builders (string-form, no shell escaping needed)
- `lib/run.cpp` — backend detection (`kldstat -n {pf,ipfw}`),
  dispatch on result, register `ipfwAutoFwCleanup` `RunAtEnd` for
  the ipfw path. Soft-fail with `std::cerr` warnings on every
  failure mode (backend not loaded, ipfw setup fails) — jail still
  starts.

### Tests

`tests/unit/auto_fw_pure_test.cpp` extended with **6 new ATF cases**:

- `ipfw_ids_deterministic_per_jid` — same jid → same ids
- `ipfw_ids_in_reserved_ranges` — 30000+/40000+ above throttle's range
- `ipfw_validate_id_range` — rejects below-base + above-16-bit
- `ipfw_nat_config_argv_shape` — `ipfw nat <id> config if <iface>`
- `ipfw_nat_rule_argv_shape` — full rule + from/to/out/via tokens pinned
- `ipfw_delete_argvs` — rule delete + NAT delete word-order quirk

**974/974 unit tests pass locally** (968 prior + 6 new).

### NOT in this release (Phase 2 continued)

- **ipfw port-forward** via `redir_port` in the nat config — 0.8.3.
- **icmp passthrough** — neither pf nor ipfw path supports icmp
  yet. Defer.
- **IPv6 NAT** — IPv4-only. Defer until 0.8.x adds IPv6 pool.

---

## [0.8.1] — 2026-05-06

Auto port-forward (pf rdr) for `mode: auto` jails — the second
slice of network DX Phase 2 (after 0.8.0's SNAT auto-rule).

When the spec declares inbound TCP/UDP ports, `crate run` now
emits one `rdr` rule per port (or range) into the jail's pf
anchor, alongside the SNAT rule from 0.8.0:

```yaml
options:
  net:
    mode: auto
    inbound:
      tcp:
        - { from: 8080,       to: 80 }
        - { from: 5000-5099,  to: 5000-5099 }
      udp:
        - { from: 53, to: 53 }
```

becomes (per-jail anchor `crate/<jailXname>`):

```
nat on em0 inet from 10.66.0.5 to ! 10.66.0.5 -> (em0)
rdr on em0 inet proto tcp from any to (em0) port 8080 -> 10.66.0.5 port 80
rdr on em0 inet proto tcp from any to (em0) port 5000:5099 -> 10.66.0.5 port 5000:5099
rdr on em0 inet proto udp from any to (em0) port 53 -> 10.66.0.5 port 53
```

Operator does NOT need to write any pf.conf rdr rules. Same anchor
as SNAT, so cleanup is automatic via the existing
`destroyPfAnchor` `RunAtEnd`.

### Format details

- Single port form (`port 8080`) when host range collapses to one
  port (lo == hi); range form (`port 8080:8090`) otherwise. Same
  for the jail side independently — asymmetric host-range to
  jail-single is also supported (pf accepts both).
- `(<iface>)` parens for the destination match — robust against
  DHCP changes on the host's external interface.
- `inet` qualifier confines to IPv4.

### Defence in depth

- **proto whitelisted**: `tcp` or `udp` only. `icmp` and others
  rejected (would need different rule shape; defer).
- **port range 1..65535**: port 0 rejected.
- **silent skip on validation failure**: a malformed port pair
  is dropped without aborting the run; the rest of the rules
  still load. The spec parser already validates port ranges
  upstream, so this is belt-and-braces.

### Implementation

- `lib/auto_fw_pure.{h,cpp}` — extended with:
  - `validateProto` — whitelist `tcp` / `udp`
  - `validatePort` — 1..65535
  - `formatRdrRule` / `formatRdrAnchorLine` — per-rule formatter
    with smart range-vs-single output
- `lib/run.cpp` — extends the SNAT auto-fw block: iterate
  `optionNet->inboundPortsTcp` and `inboundPortsUdp`, append
  rdr lines to the same anchor text loaded via
  `PfctlOps::addRules`.

### Tests

`tests/unit/auto_fw_pure_test.cpp` extended with **10 new ATF cases**:

- `proto_typical` / `proto_invalid` — whitelist + injection guard
- `port_typical` / `port_invalid` — 0 reserved, > 65535 rejected
- `rdr_single_port_shape` — `port 8080` form (no `:8080:8080`)
- `rdr_range_both_sides` — `port 5000:5099 -> ... port 5000:5099`
- `rdr_range_host_single_jail` — asymmetric form, range collapsed
  to single on the jail side
- `rdr_uses_iface_token_for_dest` — `to (em0)` parens pinned
- `rdr_inet_qualifier_present` — `inet proto tcp` invariant
- `rdr_anchor_line_has_trailing_newline` — concatenation contract

**968/968 unit tests pass locally** (958 prior + 10 new).

### NOT in this release (Phase 2 continued / Phase 3)

- **ipfw alternative** — for operators who use ipfw instead of
  pf. Different rule shape (`ipfw fwd` for port-forward,
  `ipfw nat` for SNAT). Tracked as 0.8.2.
- **icmp passthrough** — needs separate pf rule type. Defer.
- **IPv6 rdr** — currently IPv4-only. Defer until 0.8.x adds
  IPv6 pool support.

---

## [0.8.0] — 2026-05-06

**Major version bump.** First release on the `0.8.0` branch.

`mode: auto` now auto-generates the SNAT rule that was previously
the operator's responsibility. Combined with 0.7.17's pool
allocator and 0.7.18's spec shortcut, a single-line spec gets
true outbound-internet jails on a fresh host:

```yaml
# crate.yml (operator-written, once)
network_pool:      10.66.0.0/24
network_interface: em0       # NEW REQUIREMENT for SNAT auto-rule

# spec.yml (per-jail)
options:
  net:
    mode: auto
```

`crate run` with the above:
1. (0.7.18) expands `mode: auto` to bridge + auto-create-bridge
2. (0.7.17) allocates `10.66.0.2` from the pool, registers a lease
3. (0.7.17) configures static IP on the jail-side iface
4. **(0.8.0) emits one nat rule** into the jail's pf anchor:
   ```
   nat on em0 inet from 10.66.0.2 to ! 10.66.0.2 -> (em0)
   ```
5. Jail starts; outbound traffic from the jail's `10.66.0.2`
   gets translated to the host's `em0` address; reply packets
   route back through the established state.

Operator does NOT need to write any pf.conf rule for routine
desktop-app jails.

### Why a major version bump

`mode: auto` semantics changed. Pre-0.8.0 the shortcut produced
a jail that needed operator-supplied SNAT to work — many specs
relied on operator-written pf.conf. Post-0.8.0 the same spec
auto-loads SNAT into the per-jail pf anchor, which can interact
with operator's existing rules.

This is a behaviour change visible to operators, hence 0.8.0.
Specs that don't use `mode: auto` are unaffected.

### Defence in depth

- **External interface validated** before reaching `pfctl`: 1..15
  chars, alnum + `.` (vlan tags) + `_`, no shell metacharacters.
- **Jail address validated**: digits + dots + optional `/<prefix>`,
  ≤18 chars. Catches shell-injection attempts in the network_pool
  config.
- **`to ! <jailAddr>`** clause excludes intra-jail traffic — replies
  between two jails on the same bridge stay on the bridge instead
  of being NAT'd to the host's address.
- **`-> (em0)`** with parens means "translate to whatever address
  is currently on em0" — robust against DHCP lease changes on the
  host's external interface.
- **`inet`** qualifier confines the rule to IPv4 — no accidental
  IPv6 NAT (which pf would warn about anyway, but explicit > implicit).

### Soft-fail behaviour

If `network_interface` is unset in `crate.yml`, the auto-fw step
warns and continues:
```
auto-fw: network_interface unset in crate.yml; skipping SNAT
auto-rule — outbound traffic from 10.66.0.2 will require
operator-written pf/ipfw rules
```

If `pfctl` fails to load the rule (pf.ko not loaded, syntax error
in the operator's main pf.conf, ...), the auto-fw step warns and
continues:
```
auto-fw: SNAT rule load failed: <error> — outbound traffic may not
work; configure pf manually
```

These soft-fails preserve the pre-0.8.0 behaviour of "jail starts
even if firewall is broken." Operators relying on the auto-fw can
trip-wire detection via `crate doctor` (0.7.13) which checks
`zpool` health + `network_pool` config — a future doctor check
could also verify the auto-fw rule was loaded.

### Implementation

- `lib/auto_fw_pure.{h,cpp}` — pure module:
  - `validateExternalIface` — IFNAMSIZ + alnum + `.` + `_`
  - `validateRuleAddress` — IPv4 with optional CIDR suffix
  - `formatSnatRule(iface, addr)` — produces the canonical pf
    nat rule string
  - `formatSnatAnchorLine` — same plus trailing newline so
    multiple lines concatenate cleanly
- `lib/run.cpp` — wired into the bridge-mode auto-IP block:
  validates inputs, builds the rule line, loads via existing
  `PfctlOps::addRules(anchor, rulesText)`. Cleanup is automatic
  (existing `destroyPfAnchor` `RunAtEnd` flushes the anchor at
  teardown).

### Tests

`tests/unit/auto_fw_pure_test.cpp` — **11 ATF cases**:

- iface validator: typical (em0/igb0/vlan0.100/bridge0/vtnet1) +
  invalid (empty, oversized, space, semicolon, backtick, slash,
  newline)
- address validator: typical IPv4 + CIDR + 0.0.0.0/0 catch-all +
  rejection of shell-injection (`;rm -rf /`, backticks, `$(...)`,
  multiple slashes, oversized)
- SNAT rule shape: single IP + CIDR + invariants pinned (`inet`
  qualifier present, `to ! <jailAddr>` exclusion present, `(<iface>)`
  parens for dynamic translation)
- anchor line format: trailing newline + starts with rule

**958/958 unit tests pass locally** (947 prior + 11 new).

### NOT in this release (future Phase 2 / Phase 3)

- **Port-forward auto-rules** (rdr) from `inbound:` declarations.
  0.8.1.
- **ipfw alternative** for operators using ipfw instead of pf.
  0.8.2.
- **IPv6 SNAT (NPTv6)** for IPv6 pool allocation. Defer until
  0.8.x adds IPv6 pool support.
- **`crate doctor` integration** — verify auto-fw rule actually
  loaded for each running jail. 0.8.x quality-of-life.
- **`network_interface` auto-detect** — read from `route -4 get
  default` if unset in config. Defer; explicit config is safer
  for production hosts with multiple uplinks.

---

## [0.7.19] — 2026-05-06

`gui: auto` scalar shortcut — companion to 0.7.18's `mode: auto`
for the GUI side. Operators write:

```yaml
gui: auto
```

instead of the equivalent map form:

```yaml
gui:
  mode: auto
```

The runtime side (`run_gui.cpp::resolveGuiMode`) already had the
`auto` mode branch — at jail start it inspects the host:

| Host condition                     | Resolved mode |
|------------------------------------|---------------|
| `/dev/dri/card0` exists, no $DISPLAY | `gpu`         |
| `$DISPLAY` set                       | `nested`      |
| Otherwise                            | `headless`    |

So the only piece missing was the spec ergonomics — operators
had to write 2 lines for what was conceptually 1. This release
adds the scalar shorthand to the parser; everything else flows
through the existing GUI runtime.

### Accepted scalar values

`gui: auto`, `gui: nested`, `gui: headless`, `gui: gpu` — same
set as the existing `gui.mode:` map field. Anything else is
rejected with a clear error message.

### Implementation

- `lib/spec.cpp` — `else if (isKey(k, "gui"))` branch now
  accepts a scalar in addition to the existing map form. When
  scalar, builds a `GuiOptions` with just `mode` set.

### Combined with 0.7.18

The two shortcuts compose naturally for typical desktop-app
specs:

```yaml
options:
  net:
    mode: auto    # 0.7.18: bridge + auto-IP + auto-create-bridge

gui: auto         # 0.7.19: pick gpu/nested/headless from host

start: firefox
```

That's the whole spec for "run firefox in a jail" — pre-0.7.18
the same spec needed ~10 lines.

### Tests

No new unit tests — the change is a 6-line scalar branch in the
parser. Existing `gui:` map-form tests continue to pass; FreeBSD
CI exercises the integration path. **947/947 unit tests pass
locally** (no new tests added).

### NOT in this release (future)

- **Auto-bind `/tmp/.X11-unix`** when GUI is detected — currently
  operator must add it to `mounts:` explicitly. Phase 2.
- **Auto-add `/dev/dri/*` to devfs ruleset** when GPU mode picked
  — currently operator must list devices. Phase 2.
- **Auto-detect GUI need from `start:` command** (e.g. firefox
  → enable GUI implicitly). Risky (false positives); deferred
  until requested.

---

## [0.7.18] — 2026-05-06

`mode: auto` spec shortcut — single-line replacement of the
`options.net.{...}` boilerplate for the typical bridged-jail
case. Operators now write:

```yaml
options:
  net:
    mode: auto
```

instead of:

```yaml
options:
  net:
    mode: bridge
    bridge: bridge0
    auto_create_bridge: true
    # ip: omitted = ipMode=Auto = pool allocation
```

### Expansion

`mode: auto` is recognised at parse time and expanded during
`Spec::preprocess()` to:

| Field             | Value                                                     |
|-------------------|-----------------------------------------------------------|
| `mode`            | `Bridge`                                                  |
| `bridgeIface`     | `Settings.defaultBridge` if set, else `crate0`            |
| `autoCreateBridge`| `true`                                                    |
| `ipMode`          | unchanged (default `Auto`, so 0.7.17's pool allocator hands out an IP) |

If the operator overrides `bridge:`, `auto_create_bridge:`, or
`ip:` alongside `mode: auto`, the explicit values win — the
shortcut only fills in defaults that aren't already set.

### Practical effect

Combined with 0.7.17's `network_pool` config:

```yaml
# /usr/local/etc/crate.yml (operator-written, once)
network_pool: 10.66.0.0/24
default_bridge: bridge0   # optional, falls back to crate0

# spec.yml (per-jail, minimal)
options:
  net:
    mode: auto
```

A fresh `crate run` now: creates `bridge0` if missing, allocates
the next free IP from `10.66.0.0/24`, configures the bridge, and
runs the jail. No pf.conf / ipfw editing for routine desktop-app
jails; pre-0.7.17 specs continue to work unchanged.

### Implementation

- `lib/spec.h` — `Mode::Auto` enum value
- `lib/spec.cpp` — parser branch (`modeStr == "auto"` → `Mode::Auto`)
  + preprocess expansion (Auto → Bridge with sensible defaults)

The shortcut is intentionally tiny — the heavy lifting (pool
allocator, lease store, atomic file ops) was done in 0.7.17.
This release is the ergonomics layer on top.

### Tests

No new unit tests added for this small ergonomics shortcut —
the change touches three functions and is structurally tiny.
FreeBSD CI exercises the full preprocess + jail-create path.

**947/947 unit tests pass locally** (no new tests; existing
spec parser + preprocess tests continue to pass with the new
enum value + branch).

### NOT in this release (future Phase 2 / Phase 3)

- **SNAT auto-rule generation** — a `pf` or `ipfw` rule for the
  jail's outbound traffic. Detect which firewall is loaded; add
  rule on `crate run`; remove on teardown.
- **Port-forward auto-rules** — generate `rdr` rules from the
  spec's `inbound:` declaration. Same lifecycle as SNAT.
- **IPv6 pool allocation** — IPv4-only in 0.7.17/0.7.18. A
  separate `network_pool6` field for ULA / GUA pools.
- **Pool reservation in passthrough/netgraph modes** — currently
  bridge-only.

---

## [0.7.17] — 2026-05-06

Auto-IP allocation for `IpMode::Auto` bridge mode (Phase 1 of
`network: auto` from the libkrun-inspired roadmap). The
`IpMode::Auto` enum value has been declared since the early
networking work but its runtime fell through to DHCP. This release
activates pool-based allocation: when a global `network_pool` CIDR
is configured, the auto branch picks a free IP, registers a lease,
and configures it as a static address.

### Configuration

```yaml
# /usr/local/etc/crate.yml or ~/.config/crate/crate.yml
network_pool: 10.66.0.0/24
```

When set, every bridged jail with `ipMode: auto` (the default if
no explicit `ip:` is given) gets an allocated IP from the pool.
When unset, behaviour is unchanged from 0.7.16 — auto mode falls
back to DHCP. So the change is opt-in and pre-existing specs
continue to work.

### Allocator semantics

- The pool's `.0` (network), `.1` (gateway, by convention), and
  the broadcast (`.255` for /24) are reserved.
- Allocation is "next lowest free IP" — deterministic, cron-friendly.
- Pool exhausted → `crate run` exits with a clear error before
  any jail state is created.
- Idempotent: re-running `crate run` for the same jail-instance
  picks up the existing lease (no double-allocation).

### Lease store

`/var/run/crate/network-leases.txt` — flat text file:

```
# crate network leases — managed by crate run / crate clean
# format: <jail-name> <ip>
jail-firefox-abcd 10.66.0.2
jail-postgres-1234 10.66.0.3
```

- Atomic writes via tmpfile + `rename(2)` — crash mid-write
  doesn't leave a half-written file.
- Concurrent `crate run` invocations serialised via `flock(2)` on
  the lease file — no two jails can ever pick the same IP.
- Released on jail teardown via a `RunAtEnd` hook (best-effort:
  failure logs but doesn't mask the real teardown error).

### Implementation

- `lib/ip_alloc_pure.{h,cpp}` — pure helpers:
  - `parseCidr`, `parseIp`, `formatIp` — IPv4 round-trip
  - `gatewayFor`, `broadcastFor` — pool arithmetic
  - `allocateNext(pool, taken)` — next free, skips `.0`, `.1`,
    broadcast, and any IP in `taken`
  - `parseLeaseLine`, `formatLeaseLine` — wire format
- `lib/network_lease.{h,cpp}` — runtime: `flock`-protected
  read/write/append/release on the lease file. Atomic.
- `lib/config.{h,cpp}` — `Settings.networkPool` (string CIDR).
  Empty = disabled.
- `lib/run.cpp` — bridge-mode `IpMode::Auto` branch consults
  `Config::get().networkPool`; if set, allocates + configures
  static IP + registers `RunAtEnd` lease release. If not set,
  falls through to existing DHCP path.

### Tests

`tests/unit/ip_alloc_pure_test.cpp` — **14 ATF cases**:

- IP round-trip + bad-input rejection (5 forms)
- CIDR typical / bad (no slash, empty prefix, /0, /31, /33,
  bad octet, misaligned base)
- gateway/broadcast for /24 + /30
- `allocateNext` happy path, skips taken, skips gateway even if
  in `taken` (defensive), pool-exhausted returns 0, /30 full pool,
  doesn't assign broadcast
- Lease line round-trip + rejection (5 forms: empty, name-only,
  bad ip, slash in name, leading/double space)

**947/947 unit tests pass locally** (933 prior + 14 new).

### NOT in this release (Phase 2 / Phase 3)

- **`mode: auto` shortcut** in spec — single line replaces the
  full `options.net.{...}` section. Phase 2 (0.7.18).
- **SNAT auto-rule generation** — pf or ipfw rule for jail's
  outbound traffic. Phase 2.
- **Port forwarding auto-rules** — generate pf/ipfw rdr from
  the spec's `inbound:` declaration. Phase 2.
- **IPv6 pool allocation** — only IPv4 in this phase. Phase 3.
- **Pool reservation in passthrough/netgraph modes** — currently
  bridge-only. Future.

---

## [0.7.16] — 2026-05-06

`crate validate --strict` + completions refresh + Makefile header-dep
regression fix from 0.7.12.

### `crate validate --strict`

Promotes warnings to errors AND adds new structural checks that
the regular `crate validate` doesn't catch. Designed for CI gates
where "warning" is too soft — the spec is rejected on first error.

```sh
crate validate spec.yml             # standard: schema + warnings
crate validate --strict spec.yml    # rejects on any warn or structural error
```

Strict-mode catalogue (v1):

| Check | Rationale |
|---|---|
| Duplicate inbound TCP/UDP host ports | Two rules binding the same host port silently override; almost always a copy-paste error |
| Duplicate share destinations | Two host paths mapped to the same jail-side path is ambiguous and likely a typo |
| Empty share source/destination | Surfaces at validate-time instead of cryptic runtime mount errors |
| `x11/mode=shared` (was a warning) | Promoted to error: no display isolation, jail processes can sniff host keystrokes |
| Unbounded RCTL | `limits:` absent OR no `memoryuse`/`maxproc` — runaway processes can OOM-kill the host |

All warnings from the regular validate are also promoted to errors
in `--strict` mode. Operators who deliberately want a warning-laden
spec can drop `--strict`; CI pipelines should add it.

### Completions refresh

`completions/crate.sh` was last updated when crate had ~12 commands.
Modern crate has **28** commands. This release brings the file up
to date for both bash and zsh:

- All commands now in the bash `commands` variable
- Per-command flag completions added: `backup`, `restore`,
  `backup-prune`, `replicate`, `template`, `retune`, `throttle`,
  `doctor`, `migrate`, `inspect`, `top`, `inter-dns`, `vpn`,
  `stats`, `logs`, `stop`, `restart`
- File-completion hints for new flags: `--from-token-file`,
  `--ssh-key`, `--output-dir`, etc.
- zsh `_arguments` blocks for all new commands with `:` descriptors
  for tab-help

Auto-generation from CLI usage is tracked as a future enhancement;
the file is hand-maintained against `cli/args.cpp` for now.

### Makefile -MMD -MP (regression fix)

The 0.7.12 test-build refactor moved `TEST_LINK_SRCS` compilation
into per-source `.o` files cached under `tests/unit/.test-objs/`,
which gave us the 17× speedup. But the pattern rule:

```
$(TEST_OBJ_DIR)/%.o: %.cpp lib/lst-all-script-sections.h
	$(CXX) ... -c $< -o $@
```

did NOT track header dependencies. Changing `lib/args.h` (or any
other shared header) would NOT trigger a rebuild of the objects
that `#include` it — make would see the `.cpp` unchanged and
re-link the cached stale `.o` into the test binary.

This bit me hard during 0.7.16 development: 21 unit tests started
failing with `validate() did not throw Exception as expected`
because `args_pure.o` was built against a pre-`validateStrict`
`args.h`. A `make clean-tests && make` resolved it locally, but
the regression would have hit FreeBSD CI cache too.

Fix: add `-MMD -MP` to the compile rule and `-include` the
generated `.d` files. Now any header change triggers the right
rebuilds without manual cleanup.

### Tests

- **12 new ATF cases** in `validate_pure_test` covering the
  strict-mode checks: minimal-spec-unbounded, bounded-spec-no-error,
  bounded-via-maxproc, TCP port conflict (single + range overlap),
  UDP port conflict, no-conflict baseline, duplicate share dest,
  same-share-twice-not-conflict, empty share paths, x11/mode=shared
  promoted, x11/mode=nested no-error.
- **933/933 unit tests pass locally** (921 prior + 12 new).

### NOT in this release (future)

- **Completion auto-gen** — a make target that runs `crate -h`
  and `crate <cmd> -h` for every command, parses the usage output,
  and emits completions. Tracked separately; current hand-
  maintained file is a stop-gap.
- **--strict checks for namespaces / network policies** — once
  the network-policy section grows beyond inbound port ranges,
  add cross-rule conflict detection (same proto+port forwarded to
  two destinations, etc.).
- **`--strict` integration into `crate run`** — currently
  `--strict` is `crate validate` only. A future enhancement could
  reject specs at run time too; for now operators enforce via CI.

---

## [0.7.15] — 2026-05-06

Rate limiting on control sockets. The 0.7.10/0.7.11 control-socket
plane shipped without one, so a buggy GUI/tray app polling `/v1/control/
containers/<n>/stats` in a tight loop could spin crated up. This
release closes the gap with a per-uid + per-action token bucket
(same per-second-counter algorithm as the existing main-API limiter
in `daemon/routes.cpp`), factored into a reusable module so both
planes can share it.

### Limits

| Action class | Cap (per second per peer-uid+gid) |
|---|---|
| GET (list, get, stats)            | **100 req/s** |
| PATCH (resources)                 | **10 req/s** |

Same caps as the main API's `RATE_LIMIT_READ` / `RATE_LIMIT_MUTATING`,
intentionally — operators don't have to learn two models.

### Bucket key

```
uid:<peerUid>|gid:<peerGid>|<actionLabel>
```

`actionLabel` is one of `list`, `get`, `stats`, `patch` — coarse
enough to not fragment the counter into thousands of buckets per
container; fine enough that a runaway PATCH loop doesn't starve out
GET polling and vice versa.

Multiple users in the same operator group share a counter — that's
intentional. A runaway tray app deserves the same throttle as a
runaway script run by the operator beside them; the unit of trust
is the group, matching how the rest of the control-socket plane
authenticates.

### Behaviour on cap

- Response: `HTTP 429 Too Many Requests`
- Body: `{"error": "rate limit exceeded; retry in 1s"}`
- The retry-after hint is always `1` — the bucket flips at the next
  wall second, and a longer hint would mislead well-behaved clients.

### Implementation

- `daemon/rate_limit_pure.{h,cpp}` — the pure check function:
  - `Bucket {counter, second}` state struct
  - `Decision check(prev, now, max)` — pure: takes prior state +
    wall second + cap, returns new state + allow/deny
  - `retryAfterSeconds()` — pinned at 1 (see above)
  - Pathological inputs handled: `max <= 0` treated as disabled
    (always allow); non-monotonic clock (operator running ntpd /
    stepping clock backward) still resets cleanly.
- `daemon/rate_limit.{h,cpp}` — runtime: `std::mutex` +
  `std::unordered_map<std::string, Bucket>` shared store with
  `check(key, max)` that walks one round of the pure module.
  Constants `kRead = 100`, `kMutating = 10`.
- `daemon/control_socket_pure.{h,cpp}` — extended:
  - `actionLabel(Action)` — `list` / `get` / `stats` / `patch`
  - `actionIsMutating(Action)` — only `PatchResources` returns true
  - `reasonForStatus(429)` — `"Too Many Requests"`
- `daemon/control_socket.cpp::handleConnection` — between authorize
  and dispatch, run `RateLimit::check(<bucket-key>, cap)`. On deny,
  emit a 429 and close.

### Tests

`tests/unit/rate_limit_pure_test.cpp` — **10 ATF cases**:

- `fresh_bucket_is_allowed` — empty sentinel `{0, 0}` allows the
  first request
- `below_cap_increments` — counter increments on allow
- `at_cap_last_request_allowed` — exactly `max` requests in a
  second succeed (off-by-one guard)
- `above_cap_denied` — request beyond cap denied
- `many_denies_dont_drift_counter` — flood of post-cap requests
  doesn't push counter past `max` (telemetry invariant)
- `second_rollover_resets_counter` — wall-second tick resets to 1
- `non_monotonic_clock_still_resets` — bucket second "in the future"
  also resets (operator clock-step survives)
- `zero_max_treated_as_disabled` — typo flipping cap to 0/-N is
  always-allow, not always-deny (don't brick the daemon)
- `retry_after_is_one_second` — pinned constant
- `allows_exactly_max_requests_per_second` — property: of `max+5`
  requests in a single second, exactly `max` succeed and 5 are denied

`tests/unit/control_socket_pure_test.cpp` — **3 new ATF cases**:

- `action_labels_distinct` — collision-free action labels (would
  lump unrelated actions into one bucket)
- `action_labels_stable` — exact strings pinned (operator alerts /
  log scrapers depend on them)
- `action_is_mutating_only_for_patch` — only PATCH classified as
  mutating; future actions default to non-mutating until explicitly
  added

**921/921 unit tests pass locally** (908 from prior + 13 new).

### Followup

- Refactor `daemon/routes.cpp::checkRateLimit` to call into the
  shared `RateLimit::check` — pure mechanical no-op refactor,
  deferred so the `0.7.15` release stays focused on the
  control-socket gap.
- Config-driven caps: make `kRead`/`kMutating` overridable in
  crated.conf. Defer until at least one operator reports needing
  it; current values are conservative.

---

## [0.7.14] — 2026-05-06

`crated` Capsicum sandbox — per-fd `cap_rights_limit(2)` on control-socket
listeners and accepted connections. Activates the `lib/capsicum_ops.cpp`
infrastructure that has been in the tree (since the early Capsicum
plumbing) but never wired into the daemon's listen/accept paths.

### Threat model

Defence-in-depth against memory-corruption bugs in the daemon. If a
buffer-overflow (or similar) gives an attacker a stale `int fd`
reference to a control-socket listener, they cannot turn it into:

- a sender of arbitrary bytes (no `CAP_SEND` on the listener)
- a connection-establisher to other hosts (no `CAP_CONNECT`)
- a configuration-modifier (no `CAP_SETSOCKOPT`)

The accept-only listener can only accept new clients — so the worst
case is "attacker accepts a connection and serves a 403 from a
half-corrupted handler", which is still bounded by the existing
3-layer auth (filesystem perms → getpeereid → pool ACL/role).

For accepted connection fds: limited to recv/send/shutdown the
moment `getpeereid(2)` finishes. A parser-side bug can't repurpose
the fd into an arbitrary file write or new socket op.

### Why no `cap_enter()`

`cap_enter(2)` would put the entire `crated` process into capability
mode, which makes `execve(2)` of subprocesses fail with `ENOTCAPABLE`.
crated routinely spawns `rctl(8)`, `jail(8)`, `jexec(8)`, `ipfw(8)`,
`pfctl(8)`, `tar(1)` — all path-based. Whole-process sandbox is
therefore architecturally incompatible with crated's current "spawn
a tool for every state-changing op" pattern.

A future hardening track (privsep, à la OpenSSH: sandboxed network
front + privileged worker over a Unix-socket protocol) is out of
scope for 0.7.x.

### Right mappings

| FdRole       | Rights                                                          | Count |
|--------------|------------------------------------------------------------------|-------|
| `Listener`   | `CAP_ACCEPT, CAP_GETSOCKOPT, CAP_FSTAT`                          | 3     |
| `Connection` | `CAP_RECV, CAP_SEND, CAP_SHUTDOWN, CAP_GETSOCKOPT, CAP_FSTAT`     | 5     |
| `LogWrite`   | `CAP_WRITE, CAP_FSYNC, CAP_FSTAT`                                 | 3     |
| `ConfigRead` | `CAP_READ, CAP_FSTAT`                                             | 2     |

`CAP_FSTAT` is included in every category so libc's `fstat`-based
buffering optimisations (stdio block-size detection, etc.) keep
working — without it many calls hit `ENOTCAPABLE` paths.

### Implementation

- `daemon/sandbox_pure.{h,cpp}` — pure helpers:
  - `FdRole` enum (`Listener`/`Connection`/`LogWrite`/`ConfigRead`)
  - `labelFor()` — stable diagnostic strings (log-scrapers depend
    on them)
  - `rightCountFor()` — expected number of `cap_rights_t` entries
    per role, pinned by unit tests so a runtime drift surfaces
  - `describe(fd, role)` — one-line log helper
- `daemon/sandbox.{h,cpp}` — runtime: thin wrappers over
  `cap_rights_init` + `cap_rights_limit`, behind `#ifdef HAVE_CAPSICUM`.
  Linux build emits no-op stubs returning `false` so unit tests still
  compile and link.
- `daemon/control_socket.cpp` — wired:
  - `bindSocketOrThrow` → `Sandbox::applyListenerRights(listenFd)`
    immediately after `listen(2)`
  - `handleConnection` → `Sandbox::applyConnectionRights(connFd)` the
    moment `getpeereid(2)` finishes, before HTTP parsing runs

### Tests

`tests/unit/sandbox_pure_test.cpp` — **6 ATF cases**:

- `labels_are_distinct` — role labels are unique
- `labels_are_stable` — exact strings pinned (log-scraper contract)
- `right_counts_match_runtime` — pin the (3, 5, 3, 2) tuple; if
  someone adds a `CAP_*` to `daemon/sandbox.cpp` without bumping
  this count, the test fails — surfacing the drift
- `right_counts_strictly_positive` — no role should have zero rights
  (zero rights = unusable fd = bug)
- `connection_has_strictly_more_rights_than_listener` — invariant
  (a connection is bidirectional + closable; a listener only accepts)
- `describe_format` — output shape for log lines

**908/908 unit tests pass locally** (902 from prior + 6 new).

### NOT in this release (future hardening)

- **Privsep architecture** — sandboxed network-front + privileged
  worker process. Would enable real `cap_enter(2)` on the front. ~2
  weeks of work; queued behind C4/D2/D5 in current roadmap.
- **`cap_rights_limit` on the main daemon's httplib sockets** —
  cpp-httplib doesn't expose the per-connection fd to handlers;
  control-socket plane was rebuilt with a custom accept loop in
  0.7.11 so we have the hooks there. Same custom-loop refactor on
  the main daemon could activate per-fd sandbox there too.
- **Whole-process audit-log fd limiting** — audit log is opened
  per-record (O_APPEND | O_CLOEXEC), so there's no long-lived fd
  to limit. A future change could keep the fd open and `applyLogWriteRights`
  it; would speed up high-volume audit slightly.

---

## [0.7.13] — 2026-05-06

`crate doctor` — one-shot health check command. First command an
operator runs when something looks off; surfaces ~half the common
support-ticket conditions in a single go.

### Usage

```sh
crate doctor          # text report, exits 0/1/2
crate doctor --json   # machine-readable, same exit codes
```

Exit code:

| | meaning |
|---|---|
| `0` | all checks PASS |
| `1` | at least one WARN, no FAIL — degraded but functional |
| `2` | at least one FAIL — operator action needed |

Cron-friendly: `crate doctor --json | jq '.summary'` makes alerts trivial.

### Sample output

```
kernel:
  [PASS] if_bridge       loaded — vnet jails (bridge interfaces)
  [PASS] if_epair        loaded — vnet jails (paired veth-style links)
  [WARN] dummynet        not loaded — crate throttle (kldload dummynet if you need it)

command:
  [PASS] /sbin/zfs       found — ZFS dataset / snapshot operations
  [PASS] /sbin/jail      found — jail(8) lifecycle
  ...

filesystem:
  [PASS] /var/run/crate  crated runtime state — 5234 MB free
  [WARN] /var/log/crate  audit log + per-jail create logs — 32 MB free (below recommended 50 MB)

zfs:
  [PASS] zpool           all pools healthy

jails:
  [PASS] postgres        jid=12, ip4=10.0.1.5
  [WARN] redis           marked dying — `crate clean` may help

audit:
  [PASS] /var/log/crate/audit.log  size = 14 MB

Summary: 9 PASS, 3 WARN, 0 FAIL
```

### Check catalog (v1)

| Category | What |
|---|---|
| `kernel`     | `kldstat -n` for `if_bridge`, `if_epair` (required); `racct`, `dummynet`, `ipfw`, `vmm`, `nmdm` (recommended) |
| `command`    | `access(X_OK)` on `/sbin/zfs`, `/sbin/jail`, `/usr/sbin/jexec`, `/usr/bin/jls`, `/sbin/ifconfig`, `/usr/bin/{grep,tar,xz}`, `/sbin/{rctl,ipfw,pfctl,kldstat}` |
| `filesystem` | `/var/run/crate` and `/var/log/crate` exist + writable + free-space warning thresholds (100 MB / 50 MB) |
| `zfs`        | `zpool status -x` parsed for "all pools are healthy" / "no pools available" / anything else |
| `config`     | `/usr/local/etc/crated.conf` parseability sniff (read first 4 KB, reject NUL bytes) |
| `jails`      | `JailQuery::getAllJails(crateOnly=true)` — flag dying jails as WARN |
| `audit`      | `/var/log/crate/audit.log` size — WARN at ≥100 MB suggesting rotation |

Categories sort in canonical order in text output (kernel → command →
filesystem → zfs → config → jails → audit) so day-to-day diffs are
clean. Within a category, checks sort alphabetically by name.

### Implementation

- `lib/doctor_pure.{h,cpp}` — `Check`/`Severity`/`Report` data model,
  `passCheck`/`warnCheck`/`failCheck` constructors, text + JSON
  rendering, exit-code aggregation. No system surface — testable on
  any platform.
- `lib/doctor.cpp` — runtime: kldstat per-module, `access(X_OK)` on
  command paths, `statvfs(2)` for free-space, `zpool status -x` parse,
  `crated.conf` text-sniff, JailQuery walk, `stat(2)` on audit log.
  Read-only by construction.
- `cli/args.cpp` + `cli/args_pure.cpp` — `CmdDoctor`, `-j/--json`
  flag, no positional args.
- `lib/audit.cpp` — added to the `isReadOnly` whitelist (alongside
  list/info/stats/logs/top/inspect) so `crate doctor` runs don't
  fill the audit log on a polled monitor.

### Tests

`tests/unit/doctor_pure_test.cpp` — **13 ATF cases**:

- Constructor severity, label strings, tally counters, exit-code priorities (FAIL > WARN > PASS)
- Text rendering: groups by category, severity labels present, summary
  line, ANSI-colour gating (`--no-color`), detail field surfaced,
  canonical category order
- JSON rendering: top-level shape, empty-report shape, escapes for
  quotes/newlines

**902/902 unit tests pass locally** (889 from prior + 13 new).

### NOT in this release (future)

- **Network policy check** — would inspect ipfw rules vs operator-
  defined rules for conflicts. Tricky to do without false positives.
- **Per-jail RCTL drift** — verify the actual rctl rules match what
  the spec said. Needs spec-loading machinery; deferred.
- **WireGuard / IPsec config sanity** — render to /tmp and diff
  against installed config. Defer until operators ask.

---

## [0.7.12] — 2026-05-05

Build infrastructure: Makefile test-link refactor. The per-test
`tests/unit/%: $(TEST_LINK_SRCS) ...` rule was inline-compiling
every pure source for every test binary (~30 sources × ~40 tests =
~1200 compilations on a clean build). Each new pure-test added
about a minute to the FreeBSD-lite CI job, which hit the 20-minute
inner timeout on the 0.7.9 release commit (workaround: bumped to 30m
in 0.7.9 followup).

This release moves the pure sources into per-source object files
under `tests/unit/.test-objs/` that are compiled **once** and then
linked into every test binary:

```
tests/unit/.test-objs/lib/util_pure.o
tests/unit/.test-objs/lib/spec_pure.o
... (one .o per TEST_LINK_SRCS source) ...
tests/unit/.test-objs/tests/unit/_test_config_stub.o
```

A `.SECONDARY:` directive marks them as non-intermediate so make
keeps them across runs (incremental rebuilds become near-instant —
no-op finishes in milliseconds).

### Measured speedup

On a 32-vCPU dev box (`make -j32 build-unit-tests` from clean):

| variant                              | wall clock |
|--------------------------------------|------------|
| 0.7.11 (per-test inline compile)     | **4m 07s** |
| 0.7.12 (compile-once + link-many)    | **0m 14s** |

That's ~17× on this box. On the 4-vCPU FreeBSD CI VM the absolute
numbers will be larger but the ratio holds.

Incremental no-op:

```
$ make build-unit-tests
make: Nothing to be done for 'build-unit-tests'.
real    0m0.008s
```

### Implementation

- `Makefile`:
  - New `TEST_OBJ_DIR = tests/unit/.test-objs`
  - New `TEST_LINK_OBJS` derived via
    `$(patsubst %.cpp,$(TEST_OBJ_DIR)/%.o,$(TEST_LINK_SRCS))` —
    keeps source dir layout under TEST_OBJ_DIR so the same
    `$(TEST_OBJ_DIR)/%.o: %.cpp` pattern rule covers all five
    top-level dirs (lib/ daemon/ cli/ hub/ snmpd/) without
    duplicate rules.
  - Pattern rule auto-creates the per-dir parent via
    `@mkdir -p $(@D)`.
  - `.SECONDARY: $(TEST_LINK_OBJS) $(TEST_STUB_OBJ)` keeps the
    objects across builds (without it, make treats them as
    intermediate and `rm`s them after each test links — defeating
    the whole point of caching).
  - `clean-tests` now also `rm -rf $(TEST_OBJ_DIR)`.
- `.gitignore` ignores `tests/unit/.test-objs/`.
- `TODO` entry for "Makefile test-link refactor (medium priority)"
  removed — done in this release.

### Why we didn't lower the freebsd-build-lite CI timeout

Stays at 30m (raised in the 0.7.9 followup). The clean build will
now fit comfortably under 5m on the CI VM, but a slow runner day
or future test additions will still benefit from the headroom.
Lowering the timeout is a one-line followup we can defer.

### Coverage target unaffected

The `coverage` target still uses `COVERAGE_CXXFLAGS` / `COVERAGE_LDFLAGS`
which the new pattern rule honours during the per-source compile.
gcov instrumentation lands in `.test-objs/` alongside the .o files,
which `find tests/unit -name '*.gcda' -delete` continues to clean
correctly (the find walks the .test-objs subtree too).

---

## [0.7.11] — 2026-05-05

Closes the defence-in-depth gap left in 0.7.10: control sockets now
verify peer credentials via `getpeereid(2)` on each connection,
matching what the design document promised.

The 0.7.10 prototype used cpp-httplib for control sockets, which
gave routing for free but did not expose the per-connection fd to
handlers — making `getpeereid(2)` impossible to call. We had to
synthesise `peerGid = expectedGid` and rely solely on filesystem
permissions. 0.7.11 replaces the httplib code path for control
sockets with a hand-rolled accept loop that captures peer creds
the moment `accept(2)` returns:

```
accept(listenFd) -> connFd
getpeereid(connFd, &uid, &gid)  ← layer 2 active here
read header until \r\n\r\n
parseHttpHead(...)
read body up to Content-Length
parseRoute(method, path)
authorize(...)                  ← real peerGid passed in
dispatch + writeResponse
close
```

Defence in depth (now complete, 4 layers):

1. **Filesystem permissions** (kernel) — outer gate.
2. **`getpeereid(2)` re-check** (THIS RELEASE) — even if perms get
   loosened by misconfiguration, peer.gid must match the socket's
   configured group.
3. **Pool ACL** — request paths scoped to `socket.pools`.
4. **Role gate** — `viewer` socket rejects PATCH.

### Implementation

- `daemon/control_socket_pure.{h,cpp}` — extended with strict
  HTTP/1.0–1.1 wire parser (`parseHttpHead`) and response builder
  (`buildHttpResponse`):
  - Method whitelist (alpha only, ≤16 chars)
  - Path validation (printable ASCII only, ≤1024 chars)
  - Strict Content-Length (digits only, capped at 64KB)
  - Header line cap 4KB; total head cap 8KB
  - Case-insensitive header names
  - No chunked encoding, no continuation lines, no keep-alive
- `daemon/control_socket.cpp` — fully rewritten:
  - `bindSocketOrThrow` — `socket(AF_UNIX) → bind → chmod → chown
    → listen(16)`. Per-spec fail-soft: errors during bind log and
    skip just that socket; other sockets keep going.
  - `acceptLoop` — `SO_RCVTIMEO`-driven so a stop-flag check fires
    every second for graceful shutdown.
  - `handleConnection` — `getpeereid` first, parse, authorize,
    dispatch, write, close. Per-connection thread, detached.
- The `extern "C" int getpeereid(int, uid_t *, gid_t *);` declaration
  is portable across FreeBSD (where it's in `<unistd.h>`) and Linux
  glibc (where it requires `_DEFAULT_SOURCE`); a duplicate
  declaration matches the BSD signature stable since 4.4BSD.

### Tests

`tests/unit/control_socket_pure_test.cpp` extended with **8 new
ATF cases** for the wire parser:

- `http_parse_typical_get` — happy path
- `http_parse_patch_with_content_length` — extracts CL header
- `http_parse_content_length_case_insensitive` — `CONTENT-LENGTH`,
  `content-length` both work (RFC 9110 case-insensitivity)
- `http_parse_http_1_0_accepted` — both 1.0 and 1.1 supported
- `http_parse_rejects_malformed` — empty input, no CRLF, missing SP,
  unsupported version, space in path, non-numeric CL, oversized CL,
  header without colon, truncated head
- `http_parse_rejects_bad_method_chars` — non-letter / over-cap
  method names
- `http_response_shape` — status/CT/CL/connection-close all present;
  body verbatim after empty CRLF
- `http_response_status_codes` — 400/403/404/500 reason phrases

**889/889 unit tests pass locally** (881 from prior + 8 new).

### NOT in this release (still future)

- **Lifecycle endpoints** (start/stop/destroy) on control sockets.
  Those keep the bearer-token requirement on the main API.
- **Per-jail (not per-group) sockets.** The current per-group model
  covers the multi-team use case; per-jail isolation can come if
  operators ask for it.

---

## [0.7.10] — 2026-05-05

`crated` control sockets — bearer-token-less Unix-socket REST API for
GUI/tray applications, with **per-group isolation via filesystem
permissions**. Operator A in unix group `dev-team` connects to
`/var/run/crate/control/dev.sock`; operator B in group `ops`
connects to `/var/run/crate/control/prod.sock`. The kernel rejects
operator B's `connect(2)` on operator A's socket with `EACCES`
before crated sees a byte — true sibling isolation.

This release picks up the Firecracker control-plane idea (item 4 of
the Firecracker comparison series), adapted to multi-tenant single-host
operators: where Firecracker spawns one mini-daemon per VM, we get
the same isolation properties via N Unix sockets in one daemon, with
no per-jail process overhead.

### Configuration

```yaml
control_sockets:
    - path: /var/run/crate/control/dev.sock
      group: dev-team           # resolved at startup via getgrnam(3)
      mode:  "0660"             # default; 0660 root:dev-team
      pools: [dev, stage]       # which pools this socket can manage
      role:  admin              # admin = full; viewer = read-only

    - path: /var/run/crate/control/prod.sock
      group: ops
      mode:  "0660"
      pools: [prod]
      role:  admin

    - path: /var/run/crate/control/monitoring.sock
      group: developers
      mode:  "0660"
      pools: ["*"]              # everything, but read-only
      role:  viewer
```

### API surface (per socket)

| Method | Path                                            | Required role |
|--------|-------------------------------------------------|---------------|
| `GET`   | `/v1/control/containers`                        | viewer        |
| `GET`   | `/v1/control/containers/<name>`                 | viewer        |
| `GET`   | `/v1/control/containers/<name>/stats`           | viewer        |
| `PATCH` | `/v1/control/containers/<name>/resources`       | admin         |

`PATCH /resources` body is a flat JSON object with a strict whitelist:
`pcpu` (0..100), `memoryuse`, `readbps`, `writebps` (K/M/G/T suffix).
Unknown keys are **rejected**, not silently ignored — a typo by a
tray-app developer fails loudly instead of being a no-op. The
backing implementation is `rctl(8)` — same mechanism as `crate retune`
(0.7.6), but reachable from non-root users via filesystem-permission
ACL instead of admin token.

Lifecycle-changing operations (start/stop/restart/destroy) are
**deliberately not exposed** on control sockets. Those remain on
the bearer-token main API. The control plane is for **status polling
and live tuning** by trusted user-level processes.

### Defence in depth

1. **Filesystem permissions (kernel-enforced).** A 0660 root:ops
   socket cannot be opened by operators outside the `ops` group.
   `connect(2)` returns `EACCES` before crated runs a single line of
   code. This is the primary isolation boundary.
2. **Pool ACL.** Even if a peer reaches a socket, `/v1/control/
   containers/<name>` is rejected with HTTP 403 if `<name>`'s
   inferred pool isn't in the socket's `pools:` list. "*" is the
   explicit all-pools grant.
3. **Role gate.** A `viewer` socket rejects `PATCH /resources` with
   HTTP 403 even if everything else allows. Read-only by construction.

### Operator-friendly defaults

- **Missing group** in the system database → log a warning and
  **skip that one socket entry**; crated continues with the rest.
  Avoids "the prod box won't start because dev-team isn't in
  /etc/group on the prod host".
- **Mode > 0660** (world-readable bits set) → log a warning and
  **proceed as configured**. Operators may have legitimate reasons
  to relax (e.g. a multi-team monitoring pipeline); we surface the
  risk without forcing a specific policy.
- **Sockets live under** `/var/run/crate/control/`. The path is
  validated against this prefix at config-load time — operators
  cannot accidentally drop sockets in `/tmp` or `/etc`.

### Implementation

- `daemon/control_socket_pure.{h,cpp}` — pure module:
  - `ControlSocketSpec` config struct + `validateSocketSpec()`
  - `parseRoute(method, path)` — `/v1/control/containers/...`
    parser; rejects unknown methods and bad container names
  - `authorize(...)` — five-way decision matrix (Allow + 4 Deny
    reasons) with HTTP status mapping
  - `parseResourcesPatch(json)` — strict whitelist + minimal flat
    JSON parser; rejects malformed body, unknown keys, empty `{}`
  - `renderContainersJson()`, `renderErrorJson()`,
    `renderPatchOkJson()` — stable, sorted JSON output
- `daemon/control_socket.{h,cpp}` — runtime: bind N Unix sockets
  with proper mode/ownership; one `httplib::Server` per socket on
  a detached thread; route handlers delegate every decision to the
  pure module
- `daemon/config.{h,cpp}` — `control_sockets:` YAML section parser
  + validation hook into `ControlSocketPure::validateSocketSpec`
- `daemon/main.cpp` — `ControlSocketsManager` lifecycle alongside
  the existing `Server` and `WsConsole`
- `daemon/crated.conf.sample` — three example sockets covering
  the typical multi-team deployment shape

### Tests

`tests/unit/control_socket_pure_test.cpp` — **29 ATF cases**:

- `validateSocketSpec` — typical/invalid path (must live under
  `/var/run/crate/control/`), group alphabet, mode range, role
  enum, pools list including "*"
- `isModeSafe` — 0660 ok, 0666/0664/0661/0777 flagged
- `parseRoute` — list/get/stats/patch + method-mismatch + unknown
  prefix + malformed container name
- `authorize` — full ACL decision matrix:
  - typical allow on all four actions
  - gid mismatch → `DenyGidMismatch`
  - pool filter (matches "*", pool-less containers, alt separator)
  - viewer + PATCH → `DenyRoleMismatch`
  - viewer GET on all paths still allowed
  - unknown action → `DenyUnknownAction`
- `parseResourcesPatch` — typical, all-keys, unknown-key reject,
  empty-body reject, malformed-JSON reject (5 forms)
- `renderContainersJson` — stable sort, empty-list shape
- `renderErrorJson` — escapes `"` and `\n`
- `renderPatchOkJson` — omits empty fields
- `httpStatusFor` — 200/403/404 mapping
- `poolVisibleOnSocket` — "*" matches anything (incl. pool-less)

**881/881 unit tests pass locally** (852 from prior + 29 new).

### Defence-in-depth caveat (0.7.11 follow-up)

`ControlSocketPure::authorize()` includes a `peerGid != socketExpectedGid`
check intended as a layer-2 re-verification using `getpeereid(2)`
on the connection fd. cpp-httplib (the framework crated uses for
HTTP) does not currently expose the per-connection fd through its
public API, so the runtime synthesises `peerGid = expectedGid` —
i.e. trusts the kernel's filesystem-permission gate to have already
filtered out wrong-group peers. The pure-module check exists, is
unit-tested, and will activate the moment the runtime grows access
to the connection fd (planned: 0.7.11, via either a custom
HTTP-on-unix accept loop or a small cpp-httplib patch).

For 0.7.10 this is acceptable: filesystem permissions alone are
already a substantial improvement over bearer tokens for the GUI
use case, and the layer-2 re-check is defence-in-depth — not the
primary boundary.

### NOT in this release (future)

- **Per-connection `getpeereid(2)`** — see caveat above. (0.7.11)
- **Lifecycle endpoints** (start/stop/destroy) on control sockets.
  Those keep the bearer-token requirement on the main API.
- **WebSocket console / screenshots** through the control socket.
  The console uses a separate listener (0.6.4) and screenshots
  need X11 + XAUTHORITY context that's hostile to a generic daemon
  handler.
- **Per-jail (not per-group) sockets.** If operators want true
  N-sockets-per-N-jails isolation, that's a future Variant 3 from
  the design analysis. For multi-team setups the per-group model
  in this release is sufficient and N-jails-times-cheaper.

---

## [0.7.9] — 2026-05-05

`crate run --warm-base <dataset> --name <name>` — Part 2 of the
warm-template story (Part 1 was 0.7.5's `crate template warm`).
A new jail boots from a fresh ZFS clone of the warm template,
bypassing tar-extract + cold-create work entirely. Where the cold
path takes 30+ seconds (xz decompress, base.txz extract, pkg
install replay, profile init), warm-base typically lands at
1-2 seconds — the whole speed-up story for ZFS-backed workflows.

### Usage

```sh
# 1. Once: bake an image (run jail, install pkgs, configure, then
# capture). 0.7.5 territory.
crate run -f firefox.crate
crate template warm firefox --output tank/templates/firefox-warm

# 2. From now on, fresh jails come up near-instantly:
crate run --warm-base tank/templates/firefox-warm --name fox-1
crate run --warm-base tank/templates/firefox-warm --name fox-2
crate run --warm-base tank/templates/firefox-warm --name dev-fox
```

`-f / --file` and `--warm-base` are mutually exclusive. With
`--warm-base` the rootfs comes from the ZFS clone; the spec is
parsed from `+CRATE.SPEC` inside the cloned dataset (the source
jail's directory had it from when it was extracted from the
original .crate).

`--name` is required and only valid with `--warm-base` — without
the .crate file there is no name to derive.

### Mechanism

```
zfs snapshot <warmDataset>@warmrun-<utc>
zfs clone    <warmDataset>@warmrun-<utc> <jailsParent>/jail-<name>-<hex>
# ZFS auto-mounts the clone at <jailsParent.mountpoint>/jail-<name>-<hex>
# which is precisely where lib/run.cpp expected jailPath.
... (normal jail startup, no tar extraction) ...
# At teardown:
zfs destroy <jailsParent>/jail-<name>-<hex>     # auto-unmounts
zfs destroy <warmDataset>@warmrun-<utc>         # marker snapshot
```

Two distinct snapshot-suffix prefixes, so operators can prune them
with different retention rules:

| Prefix       | Owner                      | When pruned                              |
|--------------|----------------------------|-------------------------------------------|
| `warm-...`   | `crate template warm`      | When operator retires the template       |
| `warmrun-...`| `crate run --warm-base`    | At jail teardown (best-effort cleanup)   |

### Defence in depth

- **Warm-base + `-f` is rejected at validate time.** The two paths
  are mutually exclusive; the validator surfaces the typo before
  any ZFS call.
- **Warm dataset name validated** with the same rules as
  `crate template warm` (alnum + `._-/`, no `..`, no `//`, no
  leading/trailing `/`). Rejection happens before any `zfs(8)`
  invocation.
- **Jail name validated** as alnum + `._-`, length 1..64. No
  shell metas, no path separators.
- **Jails dir must be on ZFS.** Surfaces a clear error if
  `Locations::jailDirectoryPath` isn't a ZFS mountpoint —
  warm-base is a ZFS-only feature by construction.
- **Missing `+CRATE.SPEC` in clone** raises a structured error
  pointing at the expected path, instead of letting the YAML parser
  fail with a cryptic "file not found".
- **Teardown is best-effort.** A failure in `zfs destroy <clone>`
  during cleanup logs but does NOT mask the actual run-time error.
  This matches the existing `RunAtEnd` semantics for the cold path.

### Implementation

- `lib/warm_pure.{h,cpp}` — extended with three consumer-side
  helpers:
  - `validateJailName(name)` — same alphabet as
    `BackupPure::validateJailName`
  - `warmRunSnapshotSuffix(epoch)` — distinct `warmrun-` prefix
  - `warmRunCloneName(parent, name, hex)` — same naming as
    `Locations::jailDirectoryPath/jail-<name>-<hex>` so
    mountpoint inheritance lands the rootfs at the expected path
- `lib/run.cpp` — new branch gated by `args.runWarmBase`:
  - Skip `mkdir(jailPath)` (ZFS creates it via auto-mount)
  - `ZfsOps::snapshot(warmSnap)` + `ZfsOps::clone(warmSnap, clone)`
  - `RunAtEnd destroyWarmClone` replaces the cold path's
    `RunAtEnd destroyJailDir` (rmdirHier on a mounted clone
    would either fail or wipe through the mount)
  - Skip the tar validate + extract block; sanity-check
    `+CRATE.SPEC` exists in the clone
- `cli/args.cpp` — `--warm-base` and `--name` flags; updated
  `usageRun()` documents the two modes
- `cli/args_pure.cpp` — `Args::validate` for `CmdRun` enforces
  the mutual exclusion + `--name` requirement
- `cli/main.cpp` — outer-loop restart-policy extraction skipped
  when no `-f` is given (warm-base operators wrap their jail in
  rc.d if they want outer restart)
- `lib/args.h` — `runWarmBase`, `runName` fields

### Tests

`tests/unit/warm_pure_test.cpp` extended with 6 new ATF cases:

- `warm_base_jail_name_typical` / `_invalid` — alphabet, length cap,
  reserved-name rejection, shell-meta rejection
- `warm_run_suffix_distinct_from_template_suffix` — invariant that
  `warmrun-` and `warm-` prefixes never alias each other
- `warm_run_suffix_canonical_epochs` — known epoch -> known string
- `warm_run_suffix_lex_sort_matches_chrono` — cron-pruning property
  inherited from the backup module convention
- `warm_run_clone_name_shape` — same naming as
  `jail-<name>-<hex>` for two parent datasets

**852/852 pass locally.** Total warm_pure_test cases: 16.

### NOT in this release

- **Spec override.** `crate run --warm-base <ds> -f <other.crate>`
  to take rootfs from the clone but a different spec from the
  archive. Flagged as a future enhancement; current 0.7.9
  rejects this combo as an error.
- **Multi-host pull.** Cloning warm templates across hosts goes
  through `crate replicate` (0.7.2) explicitly — not auto-pulled
  by `--warm-base`.
- **Outer-loop restart policy.** With no `-f`, the
  `cli/main.cpp` top-level restart loop has no spec to read. The
  spec inside the clone IS still honoured for in-jail restart;
  operators wanting outer-loop restart should run the jail under
  rc.d.

---

## [0.7.8] — 2026-05-04

`crate backup-prune <dir> --keep <spec>` — Proxmox-style retention
pruning of `crate backup` stream files. Operators write daily backups
to a directory (NFS share, USB disk, S3-mounted FS); this command
deletes the old ones under a bucketed retention policy without the
operator having to script `find -mtime` rules.

The Firecracker / Proxmox-VE comparison series picked off another
operator pain point: backup files accumulate forever on the backup
volume, and existing tooling (Proxmox vzdump-prune) bucketing
semantics aren't trivial to script with shell. This release ships
the same semantics in a one-shot command.

### Usage

```sh
# Daily=7, weekly=4, monthly=6 — same syntax as Proxmox vzdump
crate backup-prune /backups --keep daily=7,weekly=4,monthly=6

# Filter to one jail (useful when one dir holds several jails)
crate backup-prune /backups --keep daily=14 --jail postgres

# Preview without deleting
crate backup-prune /backups --keep daily=7 --dry-run

# Also remove orphaned incrementals (default: keep + warn)
crate backup-prune /backups --keep daily=7 --delete-orphans
```

### Bucketing semantics

For each retention bucket type with `N>0` (`hourly | daily | weekly
| monthly`), walk the **full** stream files newest → oldest. The
newest stream that lands in a fresh bucket key is kept; subsequent
streams in the same bucket are dropped. Stop after `N` distinct
buckets are seen.

The kept set is the **union** across bucket types. A file pinned by
multiple types still counts as one keeper.

Bucket key derivations (all UTC):

| bucket  | key                          |
|---------|------------------------------|
| hourly  | `epoch / 3600`               |
| daily   | `epoch / 86400`              |
| weekly  | `epoch / (86400 * 7)`        |
| monthly | `gmtime → year*12 + month`   |

`monthly` is calendar-aligned — months don't have uniform length so
plain integer division would drift over the years.

### Incremental chains

`crate backup --auto-incremental` produces files like
`<jail>-backup-<curr>.inc-from-backup-<prev>.zstream` that depend on
their base full. Two safety rules:

1. **Incrementals follow their base.** If the base full is kept,
   the incremental is kept too — chains stay restorable. If the
   base is dropped, the incremental is flagged as an *orphan*.
2. **Orphans default to keep + warn.** Operators can pass
   `--delete-orphans` to remove them as well. We don't auto-delete
   because partial chains are sometimes intentional (e.g. an
   operator wants the last full + some recent incrementals before
   a destructive change).

### Defence in depth

- **Filename schema enforced.** The pure parser only matches
  `<jail>-backup-YYYY-MM-DDTHH:MM:SSZ.zstream` (and the optional
  `.inc-from-...` tail). Files in the directory that don't match —
  README.md, .DS_Store, an external tool's output — are silently
  skipped, never touched.
- **Right-most `-backup-` boundary.** Jail names containing `-`
  (e.g. `dev-postgres`) parse correctly; we use `rfind` so the
  rightmost `-backup-` separator wins.
- **Epoch parsing rejects out-of-range values.** Bad month/day/hour
  values produce a parse failure (file goes to "skipped", not
  "removed"). The 1970-01-01T00:00:00Z epoch is treated as a
  parse-failure sentinel — nobody names a backup that.
- **Unparseable timestamps are orphans, never auto-removed.** Even
  with `--delete-orphans`, files with an unrecognisable suffix stay
  put — we don't know what they are.
- **`unlink` failures don't abort.** If one file can't be removed
  (permissions, vanished mid-run), the rest still process; the
  failure is reported in red without aborting.

### Implementation

- `lib/backup_prune_pure.{h,cpp}` — pure module:
  - `validateDir`, `validateJailFilter` — input sanitisation
  - `parseSuffixEpoch` — UTC ISO-8601 → `time_t` via Howard
    Hinnant's days_from_civil algorithm (no `timegm` dependency,
    no `TZ` race)
  - `parseStreamFilename` — splits the schema into
    `(jail, suffix, incFromSuffix, epoch)`
  - `hourBucket`, `dayBucket`, `weekBucket`, `monthBucket` —
    bucket-key derivations
  - `decidePrune` — the policy core; returns
    `{keep, remove, orphans}` triple
  - `explainKeeps` — keep-set with per-file reason ("daily:1",
    "monthly:3" etc.) for verbose / debug use
- `lib/backup_prune.cpp` — runtime: `std::filesystem` directory
  scan, calls into pure module, `Util::Fs::unlink` per decision,
  size summary in MB
- CLI: `cli/args.cpp` adds `usageBackupPrune()` + parser case;
  `cli/args_pure.cpp` adds `isCommand("backup-prune")` and
  validation; `lib/args.h` adds `Cmd BackupPrune` + 5 fields
- `lib/audit.cpp`, `lib/audit_pure.cpp` — recorded as
  state-changing (writes the `backup-prune` line into audit.log
  with target = `<dir> keep=<spec>`)

### Tests

22 ATF cases in `tests/unit/backup_prune_pure_test.cpp`:

- Directory + jail-filter validators
- Epoch parsing — known dates, round-trip through
  `BackupPure::snapshotSuffix`, malformed-input rejection
- Filename parser — full / incremental / dashed-jail-name (rfind
  correctness), garbage-file rejection
- Bucket distinctness across hour/day/week/month
- Calendar-aligned month bucketing across Feb→Mar boundary
- Daily-only, mixed daily+monthly union
- Empty policy keeps nothing
- Incremental kept with surviving base; orphaned with dropped base
- `--delete-orphans` flag promotes orphans to removals
- Lists are disjoint (no file appears in more than one bucket)
- Empty input + "more buckets requested than files exist" both
  produce sensible decisions

### Caveats

- Operates on **stream files** in the backup directory, never on
  source-side ZFS snapshots. Operators who want snapshot pruning
  on the source pool should keep using `zfs destroy` — that's a
  separate concern with different blast radius.
- Only files matching the `crate backup` schema are touched. Other
  files in the directory are visible (in the "skipped" count) but
  never deleted — even with `--delete-orphans`.
- No interactive confirmation prompt. Operators are expected to
  run `--dry-run` first or wrap the command in their own
  confirmation. Adding a `--yes` requirement would force operators
  to plumb `--yes` through cron, which we deemed worse.

---

## [0.7.7] — 2026-05-04

`crate throttle <jail>` — **true token-bucket network rate
limiting** via FreeBSD's `dummynet(4)` accessed through
`ipfw(8)`. Sister to `crate retune` (0.7.6) which targets RCTL
hard caps for CPU/disk/memory. This release fills the
"Firecracker-style sustained-rate-with-burst" gap for network
traffic — torrent client gets 1Mbit/s sustained but can burst to
1MB so initial DHT chatter doesn't lag.

### Usage

```sh
# Cap a torrent client to 10Mbit/s ingress, 5Mbit/s egress, 1MB burst:
crate throttle torrent --ingress 10Mbit/s --egress 5Mbit/s \
                       --ingress-burst 1MB --egress-burst 1MB

# Egress-only (downloads fine, uploads fighting your IDE):
crate throttle torrent --egress 1Mbit/s --queue 100

# Inspect current pipe state:
crate throttle torrent --show

# Drop all throttling for the jail:
crate throttle torrent --clear
```

### Mechanism

```
ipfw pipe <pipeId> config bw <rate> burst <burst> queue <queue>
ipfw add <ruleId> pipe <pipeId> ip from <jailIp> to any out  (egress)
ipfw add <ruleId> pipe <pipeId> ip from any to <jailIp> in   (ingress)
```

`bw` is sustained rate (Firecracker's "refill rate"), `burst` is
bucket capacity (Firecracker's "size"). Together a textbook
token bucket.

### Pipe ID allocation

Per-jail deterministic IDs: `pipeId = 10000 + jid*2 + (egress?1:0)`,
`ruleId = 20000 + jid*2 + (egress?1:0)`. Two pipes per jail
(ingress/egress). The deterministic mapping means:

- Re-running `crate throttle torrent --ingress 5Mbit/s` after
  earlier `--ingress 10Mbit/s` **replaces** the old config; no
  orphan pipes.
- A teardown after a daemon restart can find the right pipe to
  delete.
- `kPipeBase = 10000` and `kRuleBase = 20000` leave the low IDs
  for operator-defined ipfw rules.

### Defense in depth

- **Rate** rejects the bare `"10M"` form on purpose. ipfw accepts
  it but the bit/s vs byte/s ambiguity bites operators. We force
  `Mbit/s` or `MB/s` to be spelled out.
- **Burst** rejects `/s` suffix — burst is bytes, not bytes/s.
  Catches the common typo where someone writes `--burst 1MB/s`.
- **Queue slot count** capped at 1..1000. Without that, an
  operator could turn it into an unbounded memory sink for
  dummynet's per-packet allocations.
- **Burst without rate** is flagged as a config error — burst
  alone has no effect, surfacing the typo instead of silently
  accepting it.
- **Jail IP** validated as IPv4 (octet bounds checked) before
  reaching ipfw — otherwise the wrong octet would silently
  rule-bind to nothing.

### Implementation

- **`lib/throttle_pure.{h,cpp}`** — pure helpers:
  `validateRate`/`validateBurst`/`validateQueue`/`validateIp`,
  `pipeIdForJail`/`ruleIdForJail` (deterministic),
  `ThrottleSpec` + `validateSpec`, argv builders for `pipe
  config`/`add bind`/`delete rule`/`pipe delete`/`pipe show`.
- **`lib/throttle.cpp`** — runtime: jail-name → JID + IPv4 via
  `JailQuery`, soft-delete prior config (so repeats replace
  cleanly), apply per-direction. `--clear` strips both
  directions; `--show` runs `ipfw pipe show` for each.
- **`cli/args.cpp` + `main.cpp`** — `CmdThrottle` enumerator,
  full flag set wired.
- **`lib/audit*.cpp`** — recorded as state-changing.

### Tests

`tests/unit/throttle_pure_test.cpp` — 20 ATF cases:

| Group | Notable cases |
|---|---|
| `validateRate` | typical bit/s + byte/s; **bare `10M` REJECTED** (ambiguity guard); lowercase `mbit/s` rejected (ipfw is finicky); `Mbps` rejected |
| `validateBurst` | empty allowed; `/s` suffix rejected (burst is bytes, not bytes/s) |
| `validateQueue` | slot count 1..1000; byte size `KB`/`MB`; out-of-range rejected |
| `validateIp` | typical, octet > 255 rejected, missing/extra octet rejected |
| `pipeIdForJail` | deterministic per JID+direction, distinct ranges from `ruleIdForJail` |
| `validateSpec` | full spec, single direction, **burst-without-rate flagged** |
| argv builders | full pipe config; **optional burst+queue omitted when empty**; egress vs ingress `from`/`to` ordering; `pipe delete` word order (delete LAST for pipes) |

**Verified locally: 20/20** in `throttle_pure_test`.

---

## [0.7.6] — 2026-05-04

`crate retune <jail> --rctl KEY=VALUE [--clear KEY]... [--show]`
— live RCTL adjustment for a running jail. **No restart required;
the jail's in-memory state survives.** Operator throttles a
runaway container (torrent client suddenly sucking the disk)
without losing its work.

Inspired by Firecracker's per-VM rate limiter, but built on top
of FreeBSD's existing `rctl(8)` — same hard-cap mechanism crate
already uses at create time, just exposed as a runtime knob.

### Usage

```sh
# Throttle a torrent client so it stops fighting your IDE for disk:
crate retune torrent --rctl writebps=2M --rctl readbps=2M

# Cap CPU + show before/after rctl usage:
crate retune torrent --rctl pcpu=20 --show

# Drop a previously-set rule:
crate retune ide --clear pcpu --clear writebps

# Combine — clears run before sets, so you can re-tune in one call:
crate retune torrent --clear writebps --rctl writebps=512K
```

### What's NOT in this release

True **token bucket** (sustained rate + burst) for network
throughput requires `dummynet(4)` integration — that's the topic
of 0.7.7. RCTL is a hard cap, not a token bucket.

### Validators (typos caught at parse time)

- **`--rctl KEY=VALUE`**: KEY whitelisted against the supported
  set (pcpu, memoryuse, vmemoryuse, readbps, writebps, readiops,
  writeiops, maxproc, openfiles, nthr, ...). Typos like `witebps`
  produce an error that **lists the supported keys** instead of
  shrugging — operators look at this, not the source.
- **VALUE** rejected per key class: `pcpu` is 0..100 with no
  suffix; `*bps`/`memoryuse` accept K/M/G/T (1024-based,
  matches `rctl(8)`); `*iops` and counts must be plain ints.
- **`--clear KEY`** validates the key against the same whitelist.

### Implementation

- **`lib/retune_pure.{h,cpp}`** — pure helpers:
  `validateRctlKey` (whitelist with helpful error),
  `validateRctlValue` (per-key kind: percentage / byte rate /
  plain int), `parseHumanSize` (1024-based; supports decimals
  like `1.5M`), argv builders for `rctl -a` (set), `rctl -r`
  (clear), `rctl -u` (show).
- **`lib/retune.cpp`** — runtime: jail-name → JID via
  `JailQuery`, optional pre-show `rctl -u`, apply `--clear`s
  first (soft-fail; rule may not exist), apply `--rctl`s, optional
  post-show. Raw operator value passes through to `rctl(8)` —
  no double-conversion of the suffix.
- **`cli/args.cpp` + `main.cpp`** — `CmdRetune` enumerator,
  repeatable `--rctl`/`--clear`, `--show` toggle.
- **`lib/audit*.cpp`** — recorded as state-changing.

### Tests

`tests/unit/retune_pure_test.cpp` — 16 ATF cases:
- 2 `validateRctlKey` (whole whitelist accepted; typos rejected
  with the supported-set list embedded in the error)
- 3 `validateRctlValue` per key class (pcpu range, byte rate
  with K/M/G/T, IOPS/counts no suffix)
- 3 `validatePairs` (typical, empty rejected, **error message
  contains the offending pair index** for multi-flag debugging)
- 4 `parseHumanSize` (plain int, K/M/G/T 1024-based, decimal
  `1.5M`, invalid → `-1`)
- 3 argv builders (set, clear, show — including the property
  that `set` passes the **raw suffix** through to rctl(8)
  unchanged so we don't double-convert)

**Verified locally: 16/16** in `retune_pure_test`.

---

## [0.7.5] — 2026-05-04

ZFS warm-template caching (part 1) — `crate template warm <jail>
--output <dataset>` captures a running jail's on-disk state as a
ZFS clone the operator can later pass to `crate run --warm-base
<dataset>` (planned for 0.7.6) to skip cold-create work like
`pkg install`, profile initialisation, or asset-cache priming.

### Inspired by but **not** Firecracker snapshot

Firecracker (and bhyve via `bhyvectl --suspend/--resume`) saves
**memory** state — open browser tabs, X11 sessions, in-flight
HTTP connections all come back. That requires either KVM/bhyve
hypervisor instrumentation or CRIU-style process checkpoint, and
**neither is available for FreeBSD jails today** (no CRIU port
that's production-ready; bhyve VMs are a separate product
class). Documented in `lib/warm_pure.h` and the usage screen.

What `crate template warm` actually captures vs. doesn't:

| Captured (on-disk)                    | NOT captured (memory) |
| ------------------------------------- | --------------------- |
| `pkg install` output, `/var/db/pkg`   | process memory        |
| fontconfig caches                     | open file descriptors |
| db migrations applied                 | unflushed page cache  |
| `npm install` output                  | browser tabs          |
| profile dirs, `/root/.config/...`     | X11 sessions          |

Practical effect: jail launch goes from 30+ seconds (cold create)
to 1-2 seconds (clone+launch). Firefox window appears, but tabs
must be re-opened.

### Usage

```sh
# Prime a jail with everything you want pre-installed:
crate run -f firefox.crate
# ... install, configure, log into accounts, browse a few sites ...

# Capture the on-disk state as a warm template:
crate template warm firefox --output tank/templates/firefox-warm

# Optional: promote the clone so deleting old warm snapshots
# doesn't break the template
crate template warm firefox --output tank/templates/firefox-warm --promote
```

### Design notes

- **Snapshot suffix** is `warm-YYYY-MM-DDTHH:MM:SSZ` (UTC, lex-
  sortable), matching the backup module convention so retention
  pruning is a one-liner: `ls -1 ...@warm-* | sort | head -n -N`.
- **Without `--promote`** the template dataset is a ZFS clone of
  the warm snapshot — near-zero space until written, but
  prevents deletion of the source snapshot. With `--promote`
  the clone graph is flipped (operator can delete old warms).
- **Validation gates** apply to the destination dataset: alnum
  + `._-/`, no `//`, no `.`/`..` segments, no leading/trailing
  slash, no `:` (reserved for snapshot/bookmark separators).
- **Audit log** records `template:warm:<jail>-><dataset>`.

### Implementation

- **`lib/warm_pure.{h,cpp}`** — pure helpers:
  `warmSnapshotSuffix(unixEpoch)` (UTC ISO 8601),
  `validateTemplateDataset` (same alphabet rules as
  `ReplicatePure::validateDestDataset`), `validateSnapshotSuffix`
  (rejects `@`/`/`/shell metas), and three argv builders for
  `zfs snapshot/clone/promote`.
- **`lib/warm.cpp`** — runtime: jail → ZFS dataset via
  `JailQuery`+`Util::Fs::getZfsDataset`, run snapshot, run
  clone, optional promote.
- **`cli/args.cpp` + `main.cpp`** — `CmdTemplate` enumerator;
  parser-side subcommand dispatch on `templateSubcmd` so we
  can grow `template list/destroy/...` later without breaking
  this contract.
- **`lib/audit*.cpp`** — recorded as
  `template:warm:<jail>-><dataset>`.

### Tests

`tests/unit/warm_pure_test.cpp` — 10 ATF cases:
- 2 `validateTemplateDataset` (typical, invalid: leading/trailing
  slash, double slash, `.`/`..`, `:`, shell metas)
- 2 `validateSnapshotSuffix` (typical, invalid: empty, 65 chars,
  `@`, `/`, shell metas)
- 2 `warmSnapshotSuffix` (canonical UNIX epochs, **lex-sort =
  chrono-sort invariant**)
- `fullSnapshotName` shape
- 3 argv-shape tests (snapshot, clone, promote)

**Verified locally: 10/10** in `warm_pure_test`.

### What's NOT in this release

`crate run --warm-base <dataset>` — the consumer side that
actually picks up the template at run time. That requires
modifying `lib/run.cpp`'s create-jail-directory path to clone
from the operator's warm dataset instead of extracting
`base.txz`. Tracked as 0.7.6.

---

## [0.7.4] — 2026-05-04

Resource pools + per-token ACL — operators carve their container
fleet into pools (teams / tenants / environments) and bind each
API token to a whitelist of pools it may touch. Inspired by
Proxmox's resource pools + permissions model; the daemon-side ACL
is the foundation that a future admin-UI repository will surface.

### Configuration

```yaml
auth:
    pool_separator: "-"     # default; use "_" or "." if jail names already use "-"
    tokens:
      - name: dev-team
        token_hash: "sha256:..."
        role: admin
        pools: ["dev", "stage"]    # cannot touch prod-* jails
      - name: ci-runner
        token_hash: "sha256:..."
        role: admin
        pools: ["*"]               # explicit all-pools grant
      - name: legacy
        token_hash: "sha256:..."
        role: admin
        # `pools:` omitted -> unrestricted (pre-0.7.4 behaviour)
```

### Pool inference (no schema migration)

We deliberately do NOT add a new `pool:` field to `crate.yml` —
that would force every existing spec to be rewritten. Instead the
pool is derived from the jail name using a configurable separator:

| jail name           | inferred pool (separator: `-`) |
| ------------------- | ------------------------------ |
| `dev-postgres-1`    | `dev`                          |
| `stage-redis`       | `stage`                        |
| `prod-web`          | `prod`                         |
| `monolithic`        | `""` (no pool)                 |

Operators who already use hyphens in container names can switch
the separator to `_` or `.`.

### ACL semantics

- `pools: []` (or omitted) → unrestricted; matches pre-0.7.4
  behaviour, so existing configs need no changes.
- `pools: ["*"]` → explicit all-pools grant; preferred over
  leaving the field out when the operator wants the intent
  visible in the config audit.
- `pools: ["dev"]` → only jails inferred to pool `dev`. Jails
  with no separator in the name (`monolithic`) are **invisible**
  to this token — operators must add `*` to reach them. Silent
  leakage of jails that don't follow the naming convention
  would defeat the ACL.

### Enforcement

12 F2 endpoints that take a `:name` URL parameter (stats, logs,
start, stop, restart, destroy, snapshot list/create/delete,
stats stream, export, restart) now use
`isAuthorizedForContainer(req, config, role, name)` instead of
`isAuthorized(req, config, role)`. The new helper runs the
existing role + TTL + scope chain, then consults the matching
token's `pools:` against `PoolPure::inferPool(name, config.poolSeparator)`.

The WebSocket console (`/api/v1/containers/<name>/console`)
applies the same ACL after the bearer-token handshake but before
opening the PTY — a token that can't see the pool gets
`token not allowed for this container's pool` at upgrade time.

`handleExportDownload` (which addresses an artifact `:filename`
rather than a container) keeps plain `isAuthorized` — artifact
filenames have their own validation and the pool concept doesn't
apply there.

Unix-socket peers bypass the pool ACL the same way they bypass
the bearer-token check — the unix-socket file mode (root:wheel
0660) is the gate, documented in CAVEATS in `crated.8`.

### Implementation

- **`lib/pool_pure.{h,cpp}`** — pure helpers: `inferPool`
  (single-byte separator; leading separator yields no-pool, not
  pool ""), `validatePoolName` (alnum bookend rules + `*`
  carve-out), `tokenAllowsContainer` (the full ACL matrix).
- **`daemon/config.{h,cpp}`** — `AuthToken.pools` and
  `Config.poolSeparator`. YAML parser reads `pool_separator:` as
  a single-char string; `pools:` as scalar or sequence.
- **`daemon/auth.{h,cpp}`** — new `isAuthorizedForContainer`
  wraps `isAuthorized` + the per-token pool check.
- **`daemon/routes.cpp`** — 12 F2 handlers migrated from
  `isAuthorized` to `isAuthorizedForContainer`.
- **`daemon/ws_console.cpp`** — pool ACL applied before PTY
  upgrade.
- **`daemon/crated.conf.sample`** — documents `pool_separator:`
  and `pools:` with a `dev-team` example.

### Tests

`tests/unit/pool_pure_test.cpp` — 13 ATF cases:
- 5 `inferPool`: typical dash separator, alternative `_`/`.`,
  no-separator-is-no-pool, **leading-separator-is-no-pool** (the
  property that prevents pool-restricted tokens from reaching
  `-foo` as pool `""`), empty input.
- 3 `validatePoolName`: typical accepted, wildcard accepted,
  invalid rejected (empty, 33 chars, leading `-`/`_`, dots,
  slashes, shell metas).
- 5 `tokenAllowsContainer`: empty = unrestricted (backward
  compat), wildcard = unrestricted, pool match allowed, pool
  mismatch denied, **no-pool jail reachable only by
  unrestricted/wildcard tokens** (the property that gates
  silent leakage).

**Verified locally: 13/13** in `pool_pure_test`.

---

## [0.7.3] — 2026-05-03

HA failover policy in hub — operators declare per-container HA
specs in `crate-hub.conf`; hub poller tracks how long each node
has been unreachable; new `GET /api/v1/ha/orders` publishes
deterministic migration orders that an operator/cron consumes via
`crate migrate`. Hub does NOT auto-execute, by design.

### Configuration

```yaml
ha:
    threshold_seconds: 60       # default; anti-flap window before HA fires
    specs:
      - container: postgres-prod
        primary:   alpha
        partners:  [beta, gamma]
      - container: redis-cache
        primary:   delta
        partners:  [epsilon]
```

### New endpoint

```
GET /api/v1/ha/orders
{ "status": "ok",
  "data": [
    { "container":"postgres-prod",
      "from_node":"alpha",
      "to_node":"beta",
      "reason":"primary node 'alpha' down for 120s (>= threshold 60s)" }
  ] }
```

Empty array when no failovers needed. **Deterministic**: same node
state → same orders → consumers don't see flapping.

### Why hub doesn't execute

A hub that auto-executes failover would need admin tokens for the
per-node daemons. That breaks the 0.6.7 architecture where admin
tokens stay in operator localStorage / chmod-600 files and never
cross hub-side logging. So hub publishes orders, operator runs:

```sh
curl -sf https://hub:9810/api/v1/ha/orders \
  | jq -r '.data[] | "\(.container) \(.from_node) \(.to_node)"' \
  | while read c from to; do
      crate migrate "$c" \
        --from "$from:9800" --from-token-file /etc/crate/tokens/"$from" \
        --to   "$to:9800"   --to-token-file   /etc/crate/tokens/"$to"
    done
```

A future `crate ha-execute` could wrap this; for now the shell
recipe is documented and shipped.

### Decision rules (deterministic)

- Primary reachable → no order.
- Primary unreachable for < `threshold_seconds` → no order
  (anti-flap window).
- Primary unreachable ≥ threshold → emit order to the **first
  reachable partner in declared order**. Order matters: list
  higher-priority hosts first.
- No partners reachable → emit **no** order. Half-failovers (move
  container off the dead primary into nowhere) are worse than
  letting the operator notice.

### Implementation

- **`hub/ha_pure.{h,cpp}`** — pure decision module:
  `evaluateFailoverOrders`, `renderOrdersJson` (stable shape,
  escapes `reason`), `validateSpecs` (alphabet, no duplicates,
  partner ≠ primary).
- **`hub/poller.{h,cpp}`** — `NodeStatus.firstDownAt` (UNIX
  epoch when current down-streak started; reset to 0 on
  successful poll). New `loadHaSpecs(path, *thresholdOut)`.
- **`hub/api.{h,cpp}`** — `registerApiRoutes` extended with
  `haSpecs` + `haThresholdSeconds`; new `GET /api/v1/ha/orders`.
- **`hub/main.cpp`** — loads + validates specs, wires through.

### Tests

`tests/unit/ha_pure_test.cpp` — 13 ATF cases:
- 4 decision-table: no-order-reachable, no-order-below-threshold,
  **emit at exact threshold** (boundary), partner pick order.
- No-order-when-all-partners-down (no-half-failover invariant).
- Missing primary skips silently.
- Multi-spec independence.
- **Deterministic invariant** (same input → same output —
  consumer loop stability).
- 3 JSON-render shape tests (incl. escape of `"`/`\n` in `reason`).
- 2 `validateSpecs` cases incl. partner == primary rejection.

**Verified locally: 13/13** in `ha_pure_test`.

---

## [0.7.2] — 2026-05-03

`crate replicate` — ZFS storage replication over `ssh`. Streams a
fresh snapshot of a jail's dataset to a remote host as a
`zfs send | ssh ... 'zfs recv'` pipeline. Supports incremental
sends (`--since` / `--auto-incremental`). All SSH transport options
are operator-controllable.

### Usage

```sh
# Daily snapshot to a DR host:
crate replicate myjail \
    --to backup@dr.example.com \
    --dest-dataset tank/jails/myjail \
    --auto-incremental \
    --ssh-port 2222 \
    --ssh-key /root/.ssh/id_ed25519 \
    --ssh-opt StrictHostKeyChecking=accept-new \
    --ssh-opt ConnectTimeout=30
```

### SSH transport — what operators can drive

| Flag | Purpose |
|---|---|
| `--ssh-port N` | non-default port |
| `--ssh-key PATH` | identity file (passed via `-i`) |
| `--ssh-config PATH` | custom `ssh_config` (passed via `-F`) |
| `--ssh-opt KEY=VAL` | repeatable; passed verbatim as `-o KEY=VAL` |

`--ssh-opt` is the deliberate escape hatch — we don't enumerate
every OpenSSH option in the CLI. Any of `StrictHostKeyChecking`,
`UserKnownHostsFile`, `ProxyJump`, `ConnectTimeout`, ... can be
threaded through.

**Defaults set automatically**: `BatchMode=yes` (no password
prompts in cron), `ServerAliveInterval=30` (keeps long sends
alive across firewalls). Both can be overridden via `--ssh-opt`.

### Defense in depth

Every input passes through pure validators **before** any
filesystem or process touchpoint:

- `--to`: `[user@]host` — user must be alnum + `._-`, host must
  be IPv4 (with octet bounds checked — `256.0.0.1` rejected) or
  RFC 1123 hostname. Shell metacharacters rejected.
- `--dest-dataset`: alnum + `._-/`, no `//`, no `.`/`..`
  segments, no leading/trailing `/`. ZFS dataset alphabet only.
- `--ssh-opt KEY=VAL`: KEY must be alnum (≤64 chars). VAL
  rejects whitespace, control chars, and shell metacharacters
  — values are passed unquoted to ssh, an unsanitised `;` would
  break out of the command.
- `--ssh-key` / `--ssh-config`: absolute paths only, no `..`
  segments, no metacharacters.

So even if `crated.conf` or a CI YAML is compromised, the worst
case is a `crate validate`-style error — never `ssh
host '...; rm -rf /'`.

### Implementation

- **`lib/replicate_pure.{h,cpp}`** — pure SSH-side helpers:
  `validateSshRemote` / `parseSshRemote` (with the IPv4-shape
  fix from 0.6.10 reused), `validateSshOpt` /
  `validateSshKey` / `validateDestDataset`, `buildSshArgv`
  (sets default `BatchMode=yes` + `ServerAliveInterval=30`,
  threads `-p`/`-i`/`-F`/`-o`), `buildRemoteRecvCommand`,
  `buildReplicationPipeline` (returns the two-stage argv-list
  for `Util::execPipeline`).
- **`lib/replicate.cpp`** — runtime: resolves jail → ZFS dataset
  via `JailQuery` + `Util::Fs::getZfsDataset`, finds latest
  `backup-*` snapshot for `--auto-incremental`, takes a fresh
  snapshot, runs the pipeline. Reuses `BackupPure::choosePlan`
  + `snapshotSuffix` from 0.7.0.
- **`cli/args.cpp` + `main.cpp`** — `CmdReplicate`,
  `usageReplicate()`, all flags wired.
- **`lib/audit*.cpp`** — recorded; target is
  `<jail>-><[user@]host>:<dest-dataset>`.

### Tests

`tests/unit/replicate_pure_test.cpp` — 15 ATF cases:
- 2 `validateSshRemote` (typical incl. v4/v6/hostname/no-user;
  invalid incl. empty user, empty host, `256.0.0.1`,
  underscore-hostname, shell metacharacters)
- 1 `parseSshRemote` user/host split
- 2 `validateSshOpt` (typical incl. `StrictHostKeyChecking=no`,
  `UserKnownHostsFile=/dev/null`, `ProxyJump=bastion`,
  `ConnectTimeout=30`; invalid incl. empty key, dash in key,
  whitespace in value, shell metas, control chars)
- 2 `validateSshKey` (typical, invalid: relative, `..`, metas)
- 2 `validateDestDataset` (typical, invalid: leading/trailing
  slash, double slash, `.`/`..` segments, `:`, metas)
- 3 `buildSshArgv` (minimal with defaults present, full options
  stitched in correct positions, no-user shape)
- 1 `buildRemoteRecvCommand` shape
- 2 `buildReplicationPipeline` (full two-stage; incremental
  uses `-i prev curr`)

**Verified locally: 15/15** in `replicate_pure_test`.

---

## [0.7.1] — 2026-05-03

API tokens gain optional **TTL** and **scope** fields — tighten the
blast radius of a leaked CI runner token without rewriting the
auth flow. Inspired by Proxmox's API token model (where each token
carries an explicit expiry and a path-prefix ACL).

### Configuration

```yaml
auth:
    tokens:
      - name: ci-runner
        token_hash: "sha256:..."
        role: admin
        expires_at: "2026-12-31T23:59:59Z"
        scope:
          - /api/v1/containers/*
          - /api/v1/exports/*
```

`expires_at` is a UTC ISO 8601 timestamp (`Z` or `+00:00`/`-00:00`
suffix; non-UTC offsets rejected). `scope` is a list of path
globs:

- exact match: `/api/v1/host`
- trailing prefix: `/api/v1/containers/*` matches any path that
  starts with `/api/v1/containers/`. **The slash is required** —
  the bare prefix `/api/v1/containers` does NOT match the glob,
  so granting per-resource access doesn't accidentally leak the
  collection-list endpoint.

### Backward compatibility

Pre-0.7.1 configs keep working unchanged. Missing `expires_at`
parses to `0`, which `isExpired()` treats as "never expires".
Missing `scope` parses to an empty list, which `pathInScope()`
treats as "no restriction". So an existing token with just
`name`/`token_hash`/`role` has identical behaviour after upgrade.

### Implementation

- **`lib/auth_pure.{h,cpp}`** — extends the pure module with
  `parseIso8601Utc(s)` (returns `-1` on bad shape, bad month
  range, or non-UTC offset; uses `timegm`), `isExpired(t, now)`
  (strict-after; `expiresAt=0` always returns false),
  `pathInScope(scope, path)` (empty scope → true; exact match or
  `/*`-suffix prefix match), and the combined
  `checkBearerAuthFull(...)` which folds expiry + scope into the
  hash + role-check sequence.
- **`daemon/config.{h,cpp}`** — `AuthToken` gains
  `expiresAt: long` and `scope: vector<string>` (defaults `0` /
  empty). YAML parser reads `expires_at:` (rejects malformed) and
  `scope:` (scalar or sequence).
- **`daemon/auth.cpp`** — `isAuthorized()` calls
  `checkBearerAuthFull` with `req.path` and `time(nullptr)`.
- **`daemon/crated.conf.sample`** — documents the new fields with
  a `ci-runner` example.

### Tests

`tests/unit/auth_pure_test.cpp` — 13 new ATF cases on top of the
existing 15:
- 3 `parseIso8601Utc` (canonical epochs at 1970/2000/2026 with
  exact UNIX values; invalid-shape rejection incl. bad month
  `2026-13-31`; `+00:00`/`-00:00` accepted as UTC)
- 2 `isExpired` (0 means never; strict-after at the boundary —
  exact-second still alive)
- 4 `pathInScope` (empty scope unrestricted; exact match without
  partial prefix; trailing `/*` glob; **glob requires slash —
  bare prefix doesn't match**, the property that gates
  per-resource access)
- 4 `checkBearerAuthFull` integration (expired-rejected even with
  matching role+scope; out-of-scope-rejected even with matching
  role; in-scope admin happy path; backward-compat with
  expiresAt=0 + empty scope = pre-0.7.1 behaviour)

**737/737** unit tests expected (was 724; pure tests verified at
28/28 for auth_pure_test alone).

---

## [0.7.0] — 2026-05-03

**0.7 series — enterprise-grade operations.** Inspired by what
Proxmox VE 8/9 ships (snapshot-based vzdump, replication,
HA failover, RBAC). The `0.7.x` line lands these one feature
per release without breaking the 0.6.x F2 API surface.

`crate backup` + `crate restore` — first piece. ZFS-send-based
snapshot streams, with incremental support, that operators can
park on cheap storage and replay months later.

### Usage

```sh
# Full backup nightly:
crate backup myjail --output-dir /var/backups/crate

# Daily incremental (auto-detects last backup-* snapshot):
crate backup myjail --output-dir /var/backups/crate --auto-incremental

# Explicit incremental from a known parent:
crate backup myjail --output-dir /var/backups/crate \
    --since backup-2026-05-01T00:00:00Z

# Restore (creates a fresh dataset):
crate restore /var/backups/crate/myjail-backup-2026-05-03T03:33:20Z.zstream \
    --to tank/jails/myjail-restored
```

### File naming

Filenames sort lexicographically by time, so retention pruning is
`ls -1 backup-* | sort | tail -n +N | xargs rm`. Incremental
streams carry a self-describing `inc-from-<parent>` tag so the
operator knows which chain a file belongs to without keeping a
separate index.

```
myjail-backup-2026-05-03T03:33:20Z.zstream                       (full)
myjail-backup-2026-05-04T03:33:20Z.inc-from-backup-2026-05-03T03:33:20Z.zstream
```

### Why no compression wrapper

ZFS already compresses datasets and the send-stream format is
designed to be dedup-friendly. Adding gzip/xz/zstd on top would
shrink streams by ~5% in typical container workloads while
doubling restore time. Operators who need network-pipeline
compression can pipe through their tool of choice —
`crate backup ... | zstd | ssh remote "zfs recv pool/dr/myjail"`
is two syscalls away.

### Implementation

- **`lib/backup_pure.{h,cpp}`** — pure helpers: snapshot suffix
  (UTC ISO 8601, lex-sortable), filename builder, validators,
  argv builders for `zfs snapshot/send/recv/destroy`, retention
  parser, full-vs-incremental plan chooser.
- **`lib/backup.cpp`** — resolves jail → dataset via `JailQuery`,
  finds latest backup-* via `zfs list` for `--auto-incremental`,
  pipes `zfs send` into the output file. `restore` runs
  `zfs recv` reading the stream file as stdin.
- **`cli/args.cpp` + `cli/main.cpp`** — `CmdBackup`+`CmdRestore`
  enumerators, dispatch, usage.
- **`lib/audit*.cpp`** — both recorded in audit.log; targets
  `<name>-><dir>` and `<file>-><dataset>` respectively.

### Tests

`tests/unit/backup_pure_test.cpp` — 23 ATF cases including the
**lex-sort = chronological-sort invariant** (the property that
makes cron-driven retention pruning trivial), full vs.
incremental argv shape, plan-choice priority (`--since` >
auto-incremental > full fallback on first run), retention parser
edge cases, and shell-metacharacter rejection in output dir.

**724/724** unit tests pass (was 701).

---

## [0.6.15] — 2026-05-03

Datacenter grouping in `crate-hub`. Operators running containers
across multiple regions can now label each node with a `datacenter:`
key in `crate-hub.conf`; the hub aggregates node + container counts
per-DC and exposes a new endpoint for the dashboard:

```
GET /api/v1/datacenters
```

```yaml
# /usr/local/etc/crate-hub.conf
nodes:
  - name:       alpha
    host:       alpha.eu-west-1.example.com:9800
    datacenter: eu-west-1
    token:      <admin-token>
  - name:       beta
    host:       beta.us-east-1.example.com:9800
    datacenter: us-east-1
    token:      <admin-token>
```

Response shape:

```json
{
  "status": "ok",
  "data": [
    {"name":"eu-west-1","nodes_total":1,"nodes_reachable":1,"nodes_down":0,"containers_total":5},
    {"name":"us-east-1","nodes_total":1,"nodes_reachable":0,"nodes_down":1,"containers_total":0}
  ]
}
```

The web dashboard now renders a Datacenters table above the Nodes
table; the Nodes table grew a "Datacenter" column. Nodes without
an explicit `datacenter:` are canonicalised to `default` so
upgrades from 0.6.14 don't see a phantom DC.

### What's NOT in this release

The DC admin UI — adding/renaming/deleting datacenters from the
dashboard, drag-drop node moves, per-DC quotas — is intentionally
deferred. The aggregation API and config-driven membership land
first so an operator can group nodes today; the UI piece can layer
on top later without touching the backend shape again.

### Implementation

- **`hub/datacenter_pure.{h,cpp}`** — pure helpers:
  `validateName` (alnum + `.`/`_`/`-`, ≤32 chars),
  `canonicalName` (empty → `default`), `groupAndSummarise`
  (alphabetical by name, mirrors `AggregatorPure::summarise`'s
  "stale containerCount on unreachable node is excluded" rule),
  `renderJson` (stable field order).
- **`hub/poller.h`** — `NodeConfig` and `NodeStatus` gain a
  `datacenter:` field.
- **`hub/poller.cpp`** — YAML parser reads `datacenter:`,
  `Poller` constructor mirrors it into the status cache.
- **`hub/api.cpp`** — `GET /api/v1/datacenters` route. Reuses
  `AggregatorPure::countTopLevelObjects` for container counting
  so the per-DC and the global aggregate stay byte-consistent.
- **`hub/web/`** — `index.html` adds the Datacenters table and a
  Datacenter column on the Nodes table; `app.js` fetches the new
  endpoint and renders.

### Tests

`tests/unit/datacenter_pure_test.cpp` — 11 ATF cases:
- 2 `validateName` (typical incl. `eu-west-1`/`default`/32-char
  boundary; invalid: empty, 33-char, whitespace, `/`, `;`, `$`)
- `canonicalName` empty → default
- 5 `groupAndSummarise` cases including the **stale-count-on-
  unreachable invariant** (the same correctness property we test
  for in `AggregatorPure::summarise`)
- 3 `renderJson` cases (empty, field-order pin, multi-DC
  comma-separation)

**701/701** unit tests pass (was 690).

---

## [0.6.14] — 2026-05-03

`crate migrate` — orchestrate moving a container between two
crated-managed hosts via the existing F2 API, in five strict-order
steps. The source container keeps running until the destination
reports a successful start, so a network blip between steps 1-4
leaves the original alive.

### Usage

```sh
crate migrate myjail \
    --from alpha.example.com:9800  --from-token-file /root/tokens/alpha \
    --to   beta.example.com:9800   --to-token-file   /root/tokens/beta
```

### Plan

| Step | Method | URL                                                |
| ---- | ------ | -------------------------------------------------- |
|  1   | POST   | `{from}/api/v1/containers/{name}/export`           |
|  2   | GET    | `{from}/api/v1/exports/{file}` → /tmp              |
|  3   | POST   | `{to}/api/v1/imports/{name}` (octet-stream upload) |
|  4   | POST   | `{to}/api/v1/containers/{name}/start`              |
|  5   | POST   | `{from}/api/v1/containers/{name}/stop`             |

Step 5 only fires after step 4 reports success — abort on any
earlier failure leaves the source intact.

### Why curl(1) for HTTP

Pulling in a real HTTP/TLS client would mean either bundling
cpp-httplib's client mode (untested at our auth-flow surface) or
reimplementing the chunked + Bearer + cert-verification dance.
`curl(1)` ships in FreeBSD base and on every Linux distro; the
operator running migrations already has it.

### Token handling

Tokens are read from chmod-600 files instead of command-line flags
so they never appear in `ps`/process listings. The runtime also
adds the `Authorization: Bearer ...` header via curl's `-H`
argument, which is the smallest token leak surface curl provides
(short of the env-driven form, which FreeBSD base curl doesn't
honour).

### Defense in depth

`MigratePure::validateEndpoint` rejects dotted-numeric strings that
*look* like IPv4 but have invalid octets (e.g. `256.0.0.1:80`)
instead of silently accepting them as hostnames — the same fix we
landed for the IPsec validator in 0.6.10. Container names are
checked against the same allowed-character set the daemon's F2
endpoints use; bearer tokens reject whitespace/control chars that
would corrupt the `Authorization` header.

### Implementation

- **`lib/migrate_pure.{h,cpp}`** — pure validators
  (`validateEndpoint`, `validateBearerToken`,
  `validateContainerName`), plan builders (`buildExportStep`,
  `buildRemainingSteps`), `normalizeBaseUrl`, `describeStep`
  (token-redacting), `redactToken`.
- **`lib/migrate.cpp`** — runtime: `curl(1)` invocation,
  `Authorization` header, JSON `file:` field extraction from the
  export response, per-run `/tmp/crate-migrate-<pid>` work dir
  with cleanup on success and on exception.
- **`cli/args.cpp` + `cli/main.cpp`** — `CmdMigrate` enumerator,
  `usageMigrate()`, dispatch.
- **`lib/audit.cpp` + `audit_pure.cpp`** — `migrate` is recorded
  in `/var/log/crate/audit.log` (it mutates state on two hosts);
  the target field encodes `<name>@<from>-><to>`.

### Tests

`tests/unit/migrate_pure_test.cpp` — 13 ATF cases:
- 2 `validateEndpoint` (typical incl. v4/v6/bracketed/scheme;
  invalid incl. missing port, out-of-range port, `256.0.0.1:80`,
  bare scheme)
- 2 `validateBearerToken` (typical; invalid: empty, whitespace,
  control char, 513 chars)
- 2 `validateContainerName` (typical; invalid: empty, `.`, `..`,
  65 chars, `/`, space, `;`)
- 2 `normalizeBaseUrl` (adds `https://` when missing; preserves
  `http://`/`https://` when present)
- 1 `buildExportStep` shape
- 2 `buildRemainingSteps` (full chain shape; **stop-source-after-
  start-dest invariant** — the most important security/correctness
  property of the plan)
- 1 `describeStep` (token never appears in log description)
- 1 `redactToken` (value never leaks; length OK to expose)

**690/690** unit tests pass (was 677).

---

## [0.6.13] — 2026-05-03

WireGuard runtime — `crate run` now brings a tunnel up before the
jail starts and tears it down with the container, driven by a single
`options.wireguard.config:` line in the spec:

```yaml
options:
    wireguard:
        config: /usr/local/etc/wireguard/wg0.conf
```

The runtime invokes `/usr/local/bin/wg-quick up <path>` after the
spec is parsed and registers a `RunAtEnd` handler that calls
`wg-quick down <path>` on every exit path — clean, exception, or
signal. No new kernel touchpoints in this binary; we stand on the
shoulders of `wg-quick(8)`.

### Why delegate to wg-quick

A from-scratch in-process WG client would need either the `if_wg`
kmod's ioctl interface (FreeBSD 13+) or a userspace wg-go
embedding. Both are substantial subsystems that need their own
RAII for interface destruction, route fixup, jail-side IPv6 RA
suppression, and idempotent reconciliation across crash recovery.
Delegating the kernel/userspace plumbing to `wg-quick` and limiting
this release to lifecycle wiring keeps the surface tractable. The
TODO entry for full kernel-level integration is preserved as a
future item.

### Defense in depth

`wireguard.config` paths are validated server-side before any I/O:
- non-empty, ≤255 chars
- absolute path (`/...`)
- no `..` segments (defense against config traversal)
- no shell metacharacters (`;`, `` ` ``, `$`, `|`, `&`, `<`, `>`,
  `\\`, `\n`, `\r`)

Even with a compromised spec, the worst case is a `crate validate`
error — never `wg-quick up '/etc/foo;rm -rf /'`.

### Implementation

- **`lib/wireguard_runtime_pure.{h,cpp}`** — pure validators +
  argv builders (`buildUpArgv`, `buildDownArgv`). Both argv lists
  start with the absolute path to `wg-quick` so the runtime never
  trusts `PATH` (which `crate(8)` re-sets at setuid-init time
  anyway).
- **`lib/spec.h`** + **`lib/spec.cpp`** + **`lib/spec_pure.cpp`** —
  new `WireguardOptDetails` option class, `wireguard` added to the
  allowed-options whitelist, YAML parser handles `config:` field,
  `Spec::validate()` runs `validateConfigPath` when the option is
  active.
- **`lib/run.cpp`** — calls `wg-quick up` after `parseSpec` and
  registers a RunAtEnd handler so all exit paths run `wg-quick
  down`. Teardown is best-effort (try/catch swallowed) so a stuck
  WG interface doesn't block jail destruction.

### Tests

`tests/unit/wireguard_runtime_pure_test.cpp` — 10 ATF cases:
- 6 `validateConfigPath`: typical accepted, empty rejected,
  relative rejected, 255/256-char boundary, `..` segment rejected
  (with the carve-out that `..` *inside* a longer name like
  `foo..bar.conf` is fine), all 10 shell metacharacters (`;`,
  `` ` ``, `$`, `|`, `&`, `<`, `>`, `\\`, `\n`, `\r`)
- 3 argv-shape tests for `buildUpArgv` / `buildDownArgv` plus an
  invariant that argv[0] is the same absolute path in both.
- 1 `isEnabled` predicate.

**677/677** unit tests pass (was 667).

---

## [0.6.12] — 2026-05-03

Man pages for `crated(8)` and `crate-hub(8)`. Operators now have a
proper offline reference for both daemons — endpoints, auth model,
config keys, and file layout — so `man crated` works the way it
should on a FreeBSD system.

### What's there

- **`crated.8`** — REST API daemon. Documents:
  - The three independent listeners (unix socket, TCP/TLS,
    WebSocket console) and how they relate to the auth model.
  - Every F1 + F2 endpoint with one-line descriptions, in the
    order they appear in `daemon/routes.cpp`.
  - The full `crated.conf` shape with a sample.
  - File paths (`/usr/local/etc/crated.conf`,
    `/var/run/crate/crated.sock`, etc.).
  - Caveats — explicitly calls out the "unix socket peer is
    trusted as admin without `getpeereid(2)`" gap so operators
    auditing the daemon find it from the man page first.
- **`crate-hub.8`** — multi-host aggregator. Documents:
  - Why the hub is read-mostly: mutating actions go direct to the
    per-node `crated`, so admin tokens stay in the operator's
    browser `localStorage`.
  - All `/api/v1/*` aggregate endpoints.
  - Sample `crate-hub.conf` with node + token list.
  - Web dashboard layout under `/usr/local/share/crate-hub/web/`.

Both pages follow the existing `crate.5` mdoc style — same
copyright header, same `.Sh` section ordering, same `.Bl -tag`
formatting.

### Install

- `make install-daemon` now also installs `crated.8.gz` into
  `${PREFIX}/man/man8/`. Existing operators who run
  `make install-daemon` after upgrade pick this up automatically.
- `make install-hub-man` (new) installs `crate-hub.8.gz`. The hub
  binary itself isn't built from this Makefile (separate build),
  so this target ships only the documentation; the hub package
  invokes it.

### Tests

Pure documentation; no test changes. **667/667** unit tests
unchanged.

---

## [0.6.11] — 2026-05-03

`crate inspect TARGET` — pretty-printed JSON snapshot of a running
container's runtime state. Useful for `crate inspect myjail | jq`
ad-hoc queries, for capturing pre/post-deploy state into
revision-controlled diffs, and as the data source for the upcoming
hub web dashboard's container detail page.

### Output

```json
{
  "name": "myjail",
  "jid": 7,
  "hostname": "myjail.local",
  "path": "/jails/myjail",
  "osrelease": "14.2-RELEASE",
  "jail_params": {
    "allow.mount.nullfs": "1",
    "securelevel": "2",
    "vnet": "1"
  },
  "interfaces": [
    {"name": "primary", "ip4": "10.0.0.5", "ip6": "", "mac": ""}
  ],
  "mounts": [
    {"source": "tmpfs", "target": "/jails/myjail/tmp", "fstype": "tmpfs"}
  ],
  "rctl_usage": {
    "cputime": "120",
    "memoryuse": "12345678"
  },
  "zfs_dataset": "tank/jails/myjail",
  "zfs_origin": "",
  "process_count": 14,
  "has_gui": false,
  "gui_display": 0,
  "gui_vnc_port": 0,
  "gui_ws_port": 0,
  "gui_mode": "",
  "started_at": 0,
  "inspected_at": 1730000123
}
```

### Implementation

- **`lib/inspect_pure.{h,cpp}`** — pure JSON renderer + RFC 8259
  `escapeJsonString` + `applyRctlOutput`/`applyMountOutput`
  parsers. The `applyMountOutput` parser carefully avoids
  prefix-collision false positives (`/jails/myjail-other` will not
  match a `/jails/myjail` filter — the trailing-slash sentinel
  catches it).
- **`lib/inspect.cpp`** — runtime gather: `JailQuery::getJailParam`
  for a curated set of jail params (the security-relevant +
  name-mapping ones), `rctl(8)` for usage counters, `mount(8)` for
  jail-rooted mounts, `zfs(8)` for dataset/origin (clones), `ps -J`
  for process count, `Ctx::GuiRegistry` for any active GUI session.
- **`cli/args.cpp` + `cli/main.cpp`** — `CmdInspect` enumerator,
  `crate inspect <name|JID>` argument parsing, `usageInspect()`.
- **`lib/audit*.cpp`** — `inspect` is read-only; not recorded in
  `/var/log/crate/audit.log`.

### Tests

`tests/unit/inspect_pure_test.cpp` — 17 ATF cases:
- 4 `escapeJsonString` (ASCII passthrough, `"`/`\\`, control chars
  incl. ``/``, UTF-8 `Олексій` passthrough)
- 6 `renderJson` shape/content (minimal-shape with stable keys,
  jail-params alphabetic order, interfaces array, mounts array,
  GUI fields, escape integration in fields)
- 3 `applyRctlOutput` (typical, blank-line + malformed tolerance,
  empty input)
- 4 `applyMountOutput` (filter to jail subtree, jail-root itself
  included, prefix-collision rejected, malformed-line tolerance)

**667/667** unit tests pass (was 650).

### Status

`started_at` is left at 0 — libjail doesn't expose a creation
timestamp, and we don't yet store our own. A future release will
record this either via a per-jail metadata file written by
`crate run` or via `kern.proc` of the jail's init process.

---

## [0.6.10] — 2026-05-03

IPsec config rendering — sister tool to 0.6.9's WireGuard renderer.
`crate vpn ipsec render-conf <spec.yml>` reads a YAML spec and emits
a strongSwan-style `ipsec.conf` on stdout, validating endpoints,
subnets, cipher proposals, and the strongSwan keyword enums
(`auto=`, `authby=`, `keyexchange=`) before rendering.

### Usage

```sh
$ cat ipsec-spec.yml
conns:
    - name: dc1-dc2
      description: "primary site link"
      left: 203.0.113.5
      leftsubnet: ["10.0.1.0/24"]
      right: 198.51.100.7
      rightsubnet: ["10.0.2.0/24"]
      keyexchange: ikev2
      ike: aes256-sha256-modp2048
      esp: aes256-sha256
      authby: psk
      auto: start

$ crate vpn ipsec render-conf ipsec-spec.yml | sudo tee /usr/local/etc/ipsec.conf
$ sudo ipsec reload && sudo ipsec up dc1-dc2
```

### Validation

- **Hosts** (`left=` / `right=`) accept IPv4 literal, bracketed IPv6,
  RFC 1123 hostname, or `%any` (strongSwan road-warrior wildcard).
  Dotted-numeric strings must validate as IPv4 — so `256.0.0.1`
  fails with "host looks like IPv4 but has invalid octets" instead
  of silently falling through to hostname validation.
- **Subnets** — IPv4 (prefix 0..32) / IPv6 (prefix 0..128).
- **Cipher proposals** — alnum + `-`/`_`, length 1..128. Catches
  shell-injection-shaped typos before they reach `ipsec.conf`.
- **`auto=`** ∈ `{ignore, add, route, start}`.
- **`authby=`** ∈ `{psk, pubkey, rsasig, ecdsasig, never}`.
- **`keyexchange=`** ∈ `{ike, ikev1, ikev2}`.
- **Conn names** — alnum + `.`/`_`/`-`, length 1..32, `%default`
  reserved.
- Errors include a `conn #N: ...` prefix for multi-conn files.

### Implementation

- **`lib/ipsec_pure.{h,cpp}`** — pure validators + INI renderer.
  Parallels `wireguard_pure` in spirit; the IP/hostname validators
  are reimplemented locally so this header stays self-contained.
- **`lib/vpn.cpp`** — extended: `vpn ipsec render-conf` dispatches
  to `vpnIpsec()`; YAML adapter parses `conns:` list with
  `left`/`leftsubnet`/`right`/`rightsubnet`/`ike`/`esp`/
  `keyexchange`/`authby`/`auto`/`description`.
- **`cli/args*.cpp`** — argument validation now accepts both
  `wireguard` and `ipsec` subcommand keywords; usage updated with
  side-by-side examples.

### Tests

`tests/unit/ipsec_pure_test.cpp` — 23 ATF cases:
- 4 `validateHost` (v4, bracketed v6, hostname/`%any`, invalid)
- 3 `validateSubnet` (v4 typical, v6 typical, invalid)
- 2 `validateProposal` (typical, invalid metacharacters)
- 2 enum keyword tests (`auto=`, `authby=`)
- 2 `validateConnName` (typical, invalid: empty, 33-char, `%default`,
  whitespace, metacharacters, `/`)
- 4 `validateConfig` integration (minimal valid, no conns, invalid
  `keyexchange`, conn-index in error message)
- 6 `renderConf` (setup+conn block, CSV-joined subnets, optional-
  field omission, `ike`/`esp` emission, description comment, multi-
  conn separation)

**650/650** unit tests pass (was 627).

---

## [0.6.9] — 2026-05-03

WireGuard config rendering — `crate vpn wireguard render-conf` reads
a small YAML spec and emits a `wg-quick(8)`-compatible INI config.
Validates keys, CIDRs, and endpoint forms before rendering, so
operators see "PublicKey is too short" instead of a cryptic
`wg(8)` error two screens later.

### Why pure tooling, not auto-integrated runtime

WireGuard kernel-level integration on FreeBSD requires the `if_wg`
kmod, privileged interface creation, route management, and jail-side
RA suppression — each of which is a separate, vetted-in-production
piece of plumbing. Until that lands, the pragmatic step is a tested
config-renderer the operator pipes into `wg-quick up`. The runtime
TODO tracks the rest.

### Usage

```sh
$ cat vpn-spec.yml
interface:
    private_key: "AAAA…AAAA="
    addresses: ["10.0.0.1/24", "fd00::1/64"]
    listen_port: 51820
peers:
    - public_key: "BBBB…BBBB="
      allowed_ips: ["10.0.0.2/32"]
      endpoint: "vpn.example.com:51820"
      persistent_keepalive: 25
      description: "edge router"

$ crate vpn wireguard render-conf vpn-spec.yml | sudo tee /etc/wireguard/wg0.conf
$ sudo wg-quick up wg0
```

### Validation

- **Keys** (private/public/preshared) must be exactly 44 base64
  characters ending with `=` — the canonical form for 32 raw bytes.
  Stray whitespace or an alphabet typo is caught here, not by `wg`.
- **CIDRs** accept both IPv4 (prefix 0..32) and IPv6 (prefix 0..128).
  The IPv4 path enforces octets ≤ 255; the IPv6 path allows one `::`
  shorthand and rejects two.
- **Endpoints** support `host:port` (IPv4 / RFC 1123 hostname) and
  bracketed `[ipv6]:port`. Port range 1..65535.
- **Spec invariants**: `[Interface]` requires `private_key` and at
  least one `addresses` entry; the file requires at least one
  `[Peer]` section; each peer requires `public_key` and at least one
  `allowed_ips` entry. The first error includes a `peer #N` index so
  multi-peer files are easy to debug.

### Implementation

- **`lib/wireguard_pure.{h,cpp}`** — pure validators + INI renderer:
  `validateKey()`, `validatePort()`, `validateCidr()`,
  `validateEndpoint()`, `validateConfig()`, `renderConf()`. No
  socket/kernel touchpoints — the entire module is unit-testable on
  Linux.
- **`lib/vpn.cpp`** — YAML adapter: parses the spec via yaml-cpp,
  builds the pure structs, validates, prints the INI to stdout.
- **`cli/args.cpp` + `cli/args_pure.cpp`** — new `CmdVpn` enumerator,
  `crate vpn wireguard render-conf <spec>` argument parsing.
- **`lib/audit*.cpp`** — `vpn` is read-only with respect to jails
  (it only reads the spec file and writes to stdout), so it's not
  recorded in `/var/log/crate/audit.log`.

### Tests

`tests/unit/wireguard_pure_test.cpp` — 26 ATF cases:
- 4 `validateKey` (zero-bytes accepted, wrong-length rejected,
  missing-padding rejected, non-base64-char rejected)
- 2 `validatePort` (typical range, edge cases including `0`,
  `65536`, negative, non-numeric)
- 4 `validateCidr` (v4 typical, v4 invalid incl. octet > 255 and
  prefix > 32, v6 typical, v6 invalid incl. double `::` and
  prefix > 128)
- 4 `validateEndpoint` (v4, bracketed v6, hostname, malformed —
  no port, missing `]`, port out of range, illegal hostname char)
- 4 `validateConfig` integration (minimal valid, no peers, no
  addresses, peer-index in error message)
- 8 `renderConf` (interface section emitted, CSV-joined addresses,
  optional `ListenPort` omitted when empty, peer section with
  description+endpoint+keepalive, `PresharedKey` emitted when set,
  omitted when empty, multiple peers separated, output ends with
  newline)

**627/627** unit tests pass (was 601).

---

## [0.6.8] — 2026-05-02

Inter-container DNS — drops the manual-`/etc/hosts` ritual that
operators previously had to do to make containers in different
stacks (or no stack at all) resolve each other by name. The
existing per-stack DNS (0.3.0) only covers containers within the
same stack; this release adds a *host-wide* `.crate` zone.

### Usage

```sh
# After starting / stopping any container:
crate inter-dns

# Or wire it into a lifecycle hook in your spec:
hooks:
    post-run: /usr/local/bin/crate inter-dns
    post-stop: /usr/local/bin/crate inter-dns
```

The command walks `JailQuery::getAllJails(crateOnly=true)` and
writes two files atomically:

1. **`/etc/hosts`** — replaces the section between
   `# >>> crate inter-container DNS <<<` and
   `# <<< crate inter-container DNS >>>` markers, leaving the rest
   of `/etc/hosts` (including `localhost`, your own static entries)
   untouched. Recovers gracefully from a half-written block left
   by a previous interrupted run.
2. **`/usr/local/etc/unbound/conf.d/crate.conf`** — auto-generated
   `local-zone: "crate." static` plus one `local-data:` line per
   container per address family. After writing, the runtime tries
   `unbound-control reload` first, falls back to `service unbound
   reload`; both being unavailable is a non-fatal soft failure
   (the file is still written).

A jail named `alpha` with IPv4 `10.0.0.1` is now resolvable as both
`alpha` and `alpha.crate` from any other jail that uses the host
as its resolver (the default for NAT-mode containers).

### Implementation

- **`lib/inter_dns_pure.{h,cpp}`** — pure helpers:
  - `validateHostname()` — RFC 1123 label rules: 1..63 chars, must
    start and end with `[A-Za-z0-9]`, body adds `-`. Catches typos
    before the runtime touches DNS files.
  - `normalizeName()` — case-insensitive lower-casing for canonical
    DNS records.
  - `buildUnboundFragment()` — sorts entries by name, emits one
    `local-data:` line per (name, family) pair. Empty IP is skipped
    so a v4-only jail doesn't produce a stray AAAA.
  - `buildHostsBlock()` — `/etc/hosts` block with stable
    `>>> crate inter-container DNS <<<` markers.
  - `replaceHostsBlock()` — atomic in-string replace; recovers from
    a half-written block (BEGIN marker present, END missing) by
    dropping everything from BEGIN forward.
- **`lib/inter_dns.{h,cpp}`** — runtime: walks `JailQuery`, atomic
  write via `<path>.tmp.<pid>` + `rename(2)`, best-effort
  `unbound-control reload`. Returns a `RebuildResult` so callers
  can report counts/paths.
- **`cli/args.cpp` + `lib/audit*.cpp`** — new `CmdInterDns`,
  `usageInterDns()`, dispatch in `cli/main.cpp`. Marked read-only
  in the audit log (it doesn't mutate jails — only host config).

### Tests

`tests/unit/inter_dns_pure_test.cpp` — 19 ATF cases:
- 6 `validateHostname` cases (empty, 63/64-char boundary, leading
  `-` / `.` / `_`, trailing `-` / `.`, underscore + dot in body,
  positive list with `MyJail-Prod-2026`)
- `normalizeName` lower-casing + idempotent on already-lowercase
- 6 `buildUnboundFragment` cases (empty zone marker, A only, AAAA
  only, dual-stack, sort order across 3 names, lower-cases input)
- 3 `buildHostsBlock` cases (markers present, v4-first preference,
  v6 fallback when no v4)
- 3 `replaceHostsBlock` cases (append when missing, preserve
  surrounding lines, recover from truncated block)

**601/601** unit tests pass (was 582).

---

## [0.6.7] — 2026-05-02

Hub web dashboard — populates the long-empty `hub/web/` directory
with a minimal vanilla-JS dashboard: cluster summary banner, node
table with reachability indicators, and a containers table with
start/stop/restart/destroy buttons. Reuses the existing
`set_mount_point("/", webDir)` static-file plumbing in `crate-hub`,
so deployment is "drop the files in
`/usr/local/share/crate-hub/web/` and reload".

### What's there

- **`hub/web/index.html`** — three sections (summary / nodes /
  containers), polled every 5 s from the hub's read-only F1
  endpoints. No bundler; one CSS file, one JS file.
- **`hub/web/style.css`** — dark-mode-only minimal CSS, ~110 lines.
  No framework dependencies.
- **`hub/web/app.js`** — vanilla `fetch` + DOM rendering. Mutating
  actions (start/stop/restart/destroy) hit the **per-node daemon's**
  F2 API directly — the hub itself doesn't proxy mutations, so the
  admin Bearer token stays in `localStorage` on the operator's
  machine and never crosses through hub-side logging. The token is
  prompted for on first action and remembered for the session.

### New endpoint

`GET /api/v1/aggregate` — single-shot summary that the dashboard's
banner consumes:

```json
{
  "status": "ok",
  "data": {
    "nodes_total": 4,
    "nodes_reachable": 3,
    "nodes_down": 1,
    "containers_total": 17
  }
}
```

### Implementation

- **`hub/aggregator_pure.{h,cpp}`** — pure helpers:
  - `summarise(nodes)` — counts reachable / down nodes, sums
    `containerCount` only for reachable nodes (so a stale cached
    count for a freshly-down node doesn't inflate the total).
  - `renderSummaryJson(s)` — stable JSON shape.
  - `countTopLevelObjects(jsonArray)` — counts `{...}` entries in a
    JSON array string without pulling in a parser; understands
    string escaping so `{` inside a quoted value doesn't bump the
    count. Used by the runtime to project each node's
    `s.containers` blob into a single number.
- **`hub/api.cpp`** — new `/api/v1/aggregate` route wired through
  the pure helpers.
- **`hub/web/`** — three new static files installed by deployment.

### Tests

`tests/unit/hub_aggregator_pure_test.cpp` — 9 ATF cases:
- `summarise` for empty / mixed-reachability / unreachable-with-stale-
  count input (the "stale count must be ignored" case is the
  important one — it's why we lock the count behind `reachable`).
- `renderSummaryJson` field-order pin.
- `countTopLevelObjects`: empty array, simple objects, nested
  objects (only top-level counted), brace-in-string (`{` inside a
  quoted value), malformed-input safety (`""`, `[{`, `[`, raw
  object).

**582/582** unit tests pass (was 573).

### Status

The web dashboard is intentionally read-mostly: lifecycle buttons
work but the dashboard does not include log streaming, console
attachment, or snapshot management. Those need a richer UI shell
(component framework, route management) and will land when somebody
wants them — TODO already tracks the underlying API surface.

---

## [0.6.6] — 2026-05-02

SNMP AgentX wire protocol — full Get/GetNext PDU dispatcher replaces
the stub mode that previously sent Open/Register PDUs and then
ignored every incoming request from the master agent. CRATE-MIB
scalars are now actually queryable from `snmpwalk`, `snmpget`, and
NMS dashboards (Zabbix, Observium, LibreNMS).

### What was wrong

`snmpd/mib.cpp` had only encoders — every `Get`/`GetNext` from the
master agent was silently dropped. Worse, `encodeOid()` emitted a
**4-byte** `n_subid` field where RFC 2741 §5.1 mandates **1 byte**.
A real master agent would either reject our PDUs as malformed or
misinterpret the OID length. The bug had been there since 0.2.5.

### What's now in place

`snmpd/mib_pure.{h,cpp}` is the pure RFC 2741 §5 codec. It handles
both directions of the wire protocol:

- **Header**: 20-byte encode/decode, honours the `NETWORK_BYTE_ORDER`
  flag (some older masters send little-endian, the bit is clear in
  that case). PDU-type enum (Open/Close/Register/Get/GetNext/
  GetBulk/Notify/Response).
- **OID** (the bug fix): 1-byte `n_subid`, prefix optimization for
  `1.3.6.1.<≤255>` paths, include-bit, encode/decode round-trip.
- **OctetString**: 4-byte length + bytes + zero-padding to 4-byte
  alignment.
- **SearchRange + GetRequest payload**: skips a leading context
  octet-string when the `NON_DEFAULT_CONTEXT` flag is set.
- **VarBind encoders** for every type the MIB uses: `Integer32`,
  `OctetString`, `Null`, `OID`, `Counter32`, `Gauge32`, `TimeTicks`,
  `Counter64`, plus the three exception tags (`noSuchObject`,
  `noSuchInstance`, `endOfMibView`).
- **Response payload prefix**: `sysUpTime(4) + errStatus(2) +
  errIndex(2)`.
- **OID comparison + walking helpers**: `compareOid()`,
  `oidIsChildOf()`, `oidEquals()` — needed to resolve `GetNext`.

`snmpd/mib.cpp` gains a `dispatchOnce(timeoutMs)` loop:

1. `select()` on the AgentX socket with a short timeout (100 ms).
2. Read 20-byte header + payload.
3. For `PDU_GET`: exact-match the OID against the scalar table
   (`crateContainerTotal`, `crateContainerRunning`, `crateVersion`,
   `crateHostname`); reply with the appropriate `VarBind` or
   `noSuchInstance` for the container table (table walk is a future
   release — listed in the comments).
4. For `PDU_GETNEXT`: lexicographic next OID in the scalar table or
   `endOfMibView`.
5. Write the response PDU back.

`snmpd/main.cpp` now drives `dispatchOnce(100)` in a tight loop and
re-runs the metrics collector every `pollInterval` seconds — no more
30-second blackout windows where the daemon is unresponsive to SNMP.

### Tests

`tests/unit/snmpd_agentx_test.cpp` — 20 ATF cases covering:
- Header encode/decode round-trip + short-input safety + LE flag
- OID round-trip (no-prefix, with-prefix, include-bit)
- OctetString round-trip with multiple lengths
- SearchRange round-trip
- GetRequest payload decode (1 OID, 2 OIDs, with leading context
  octet-string when `NON_DEFAULT_CONTEXT` flag set)
- VarBind type tags for `Integer32`/`Counter64`/`OctetString`/`Null`/
  `EndOfMibView` (eight-byte encoding of `Counter64`, 4-byte
  alignment of `OctetString` padding)
- Response header layout (`sysUpTime`, error status, error index)
- `compareOid` (lexicographic, prefix-shorter-is-less, unsigned
  32-bit subids)
- `oidIsChildOf` (strict child only — equal OIDs return false)

`tests/unit/snmpd_mib_test.cpp` — 6 existing cases updated to the
correct RFC 2741 byte layout (had been pinning the buggy 4-byte
`n_subid`).

`tests/unit/adversarial_test.cpp:encodeOid_minimal` — likewise
updated.

**573/573** unit tests pass (was 553).

---

## [0.6.5] — 2026-05-02

crated export/import endpoints — closes the last open item under
the F2 write API. External tooling can now produce, fetch, and
upload `.crate` archives over HTTPS without the operator having to
SSH into the host.

### New endpoints

| Method | Path                                          | Role  |
| ------ | --------------------------------------------- | ----- |
| POST   | `/api/v1/containers/{name}/export`            | admin |
| GET    | `/api/v1/exports/{filename}`                  | admin |
| POST   | `/api/v1/imports/{name}`                      | admin |

`POST /export` runs the same `tar | xz` pipeline the CLI uses,
writing to `/var/run/crate/<name>-<unixtime>.crate`. The response
JSON carries `file`, `size`, and `sha256` so a hub or CI can verify
the artifact independently:

```json
{"status":"ok","data":{
  "file":"myapp-1777698300.crate",
  "size":24576123,
  "sha256":"d4a..."
}}
```

`GET /exports/<file>` streams the artifact back via cpp-httplib's
`set_content_provider` (chunked, 64 KB at a time). The filename is
validated server-side so the endpoint cannot be coaxed into reading
arbitrary files — see "Path traversal" below.

`POST /imports/<name>` accepts the raw archive body (Content-Type:
`application/octet-stream`). The handler sniffs the leading 16
bytes for the xz signature (`FD 37 7A 58 5A 00`) or the
`Salted__` prefix from `openssl enc`, rejects anything else with
400, atomically writes to `/var/run/crate/<name>.crate.tmp.<pid>`
then renames into place — so a connection drop mid-upload doesn't
leave a half-written `.crate` for the next `crate run` to choke on.

### Path traversal

`TransferPure::validateArtifactName()` enforces:
- Length 1..128
- Allowed: `[A-Za-z0-9._-]` only (so `.crate` suffix is fine)
- Reserved: `.` and `..`
- Forbidden: `/`, `\`, NUL, whitespace, shell metacharacters
  (`;`, `` ` ``, `$`, `|`)

This is dispatched **before** any filesystem access, so even with a
compromised admin token the worst case is a 400 — never a leak of
`/etc/passwd` via `/api/v1/exports/../../etc/passwd`.

### Implementation

- **`daemon/transfer_pure.{h,cpp}`** — pure helpers:
  - `validateArtifactName()` — the rules listed above.
  - `formatExportResponse` / `formatImportResponse` — JSON shapes.
  - `sniffArchiveType()` — `"xz"` / `"encrypted"` / `"unknown"`
    classifier from the leading bytes.
  - `hexEncode()` — bytes → lowercase hex digest.
- **`daemon/routes.cpp`** — three new handlers + route registration:
  `handleContainerExport`, `handleExportDownload`,
  `handleContainerImport`. SHA-256 via OpenSSL's `SHA256_*` API
  (already linked for auth).

### Tests

`tests/unit/transfer_pure_test.cpp` — 13 ATF cases:
- 7 `validateArtifactName` cases: empty, `.`, `..`, 128/129-char
  boundary, `..` traversal, `/` and `\` rejection, whitespace,
  metacharacters (`;`, `` ` ``, `$`, `|`), and a positive list
  (`myapp.crate`, `backup_20260502.crate`, `v0.6.5.crate`)
- 2 response-shape tests
- 3 `sniffArchiveType` tests covering xz, encrypted, unknown +
  truncated-signature edge case
- 1 `hexEncode` vector test (empty, NUL, 0xff, ASCII, deadbeef)

**553/553** unit tests pass (was 540).

### Status

The F2 write API is now feature-complete: lifecycle (start/stop/
restart/destroy), snapshot CRUD, SSE stats stream, WebSocket
console, and export/import are all in place. The TODO file no
longer carries any F2-related entries.

---

## [0.6.4] — 2026-05-02

WebSocket console — RFC 6455-compliant interactive-shell endpoint
for `crated`. Lets the upcoming hub web dashboard (and any
EventSource-equivalent client) attach to a `/bin/sh` running inside
a jail, with byte-faithful TTY output and full bidirectional input,
without needing SSH access to the host.

### Endpoint

```
GET /api/v1/containers/{name}/console HTTP/1.1
Host: <consoleWsBind>:<consoleWsPort>
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: <16-byte-base64-nonce>
Sec-WebSocket-Version: 13
Authorization: Bearer <admin-token>
```

The handshake authenticates with the same admin Bearer token used by
the F2 mutating endpoints. After the upgrade, the daemon proxies
bytes between the WebSocket and a `/bin/sh -i` running under
`jexec(8)` inside the target jail. Server→client traffic is sent as
binary frames so raw TTY escape sequences pass through unchanged;
client→server text or binary frames are written to the shell's
stdin. PING/PONG round-trips work as expected; CLOSE terminates the
shell with SIGTERM.

### IPv6 + IPv4 dual stack

The listener is opt-in via `console_ws_port` (default 0 = disabled)
and binds via `getaddrinfo(3)`, accepting either IPv4 literals
(`127.0.0.1`), IPv6 literals (`::1`, `::`), or hostnames. When the
resolver returns an IPv6 candidate the socket sets `IPV6_V6ONLY=0`
so a single `::` listener also accepts IPv4-mapped clients —
matching the rest of the daemon.

### crated.conf

```yaml
listen:
    unix: /var/run/crate/crated.sock
    tcp_port: 9800
    tcp_bind: 0.0.0.0

console_ws:
    port: 9802
    bind: "::"      # dual-stack, or 127.0.0.1 / ::1 for loopback only
```

### Implementation

- **`daemon/ws_pure.{h,cpp}`** — pure WebSocket protocol module
  (no OpenSSL, no sockets):
  - `sha1Raw()` — RFC 3174 SHA-1 implementation, ~80 lines.
  - `base64Encode()` — RFC 4648, no line breaks.
  - `computeAcceptKey()` — RFC 6455 §1.3 handshake digest.
  - `parseHandshakeRequest()` — case-insensitive header parsing,
    rejects non-GET, missing Upgrade/Connection/Key/Version, wrong
    version (must be 13).
  - `buildHandshakeResponse()` / `buildHandshakeRejection()` —
    101 Switching Protocols / 400 Bad Request templates.
  - `parseFrame()` / `encodeFrame()` / `encodeCloseFrame()` —
    full RFC 6455 §5 framing including 16-bit and 64-bit length
    extensions, masking, control-frame validation (FIN=1, ≤125
    bytes), reserved-opcode rejection.
- **`daemon/ws_console.{h,cpp}`** — runtime: dedicated TCP listener
  on its own thread (separate from cpp-httplib), per-connection
  worker, PTY-based session. SIGCHLD ignored so disconnected
  shells auto-reap.
- **`daemon/main.cpp`** — `WsConsole::start(config)` after the HTTP
  server starts; `WsConsole::stop()` before exit.
- **`daemon/config.{h,cpp}`** — `consoleWsPort` (0 disables) and
  `consoleWsBind` (default `127.0.0.1`).

### Tests

`tests/unit/ws_pure_test.cpp` — 22 ATF cases:
- 3 SHA-1 vectors (empty, "abc", 56-byte FIPS vector, 1-million-byte
  vector that crosses block boundaries)
- 7 base64 RFC 4648 vectors (empty through "foobar")
- RFC 6455 §1.3 canonical accept-key vector
- 6 handshake parsing tests (valid, lowercase/mixed-case headers,
  missing key, wrong version, missing Upgrade, non-GET method)
- 2 handshake response/rejection format tests
- 9 frame tests (short unmasked, short masked with RFC §5.7
  "Hello" vector, 16-bit medium length, incomplete returns 0,
  reserved opcode rejection, oversized control frame rejection,
  short/medium/large round-trip, masked round-trip, CLOSE frame
  status code encoding)

**540/540** unit tests pass (was 518).

### Security notes

- Bearer-token authentication runs **before** the handshake is
  accepted; an unauthenticated client receives 400 with no upgrade.
- Body of the rejection 400 includes the failure reason (missing key,
  wrong version, etc.) so legitimate clients can debug; this is not
  a side channel because the failure modes are protocol-level, not
  credential-level.
- The endpoint is opt-in. Operators who don't run `console_ws.port`
  see no listener at all — zero attack surface.
- The session shell is started under `jexec(8)`, the same path the
  CLI's `crate console` uses, so jail confinement guarantees apply
  exactly as for an interactive operator session.

---

## [0.6.3] — 2026-05-02

Auto-create bridge interfaces — drops the requirement that an
operator pre-create the `bridge0` (or whichever) interface before
running a container in bridge mode. Specs that opt in with
`options.net.auto_create_bridge: true` get the bridge created on
demand and torn down with the container.

### Why

Bridge mode is the easiest way to expose a container on the host's
LAN, but for years it required the operator to remember a one-line
`ifconfig bridge create name=bridge0; ifconfig bridge0 up` ritual
before `crate run` would succeed. Forgetting the ritual produced an
opaque `cannot add to bridge: No such device` error from `ifconfig`.

### How

Opt-in stays opt-in: the default behaviour is unchanged, so existing
specs that depend on a hand-managed bridge are unaffected. When
`auto_create_bridge: true` is set:

```yaml
options:
    net:
        mode: bridge
        bridge: bridge0
        auto_create_bridge: true
        ip: dhcp
```

…the runtime decision table picks one of three actions:

| bridge exists | `auto_create_bridge` | action          |
| ------------- | -------------------- | --------------- |
|       ✓       |        any           | proceed (NoOp)  |
|       ✗       |        true          | create + setUp  |
|       ✗       |        false         | error           |

Only bridges that **crate** created in this run are torn down on
container exit. Pre-existing bridges are left alone — exactly what
you want when several containers share `bridge0`.

### Validation

- `BridgePure::validateBridgeName()` rejects empty names, names
  longer than IFNAMSIZ-1 (15 chars), names without a driver prefix,
  names without a unit number, and names containing shell
  metacharacters or `/`. Catches typos before they hit `ifconfig(8)`.
- `Spec::NetOptDetails::validate()` rejects
  `auto_create_bridge: true` outside bridge mode.

### Implementation

- **`lib/bridge_pure.{h,cpp}`** — pure decision module (`Action` enum
  + `chooseAction()`) plus the name validator. No I/O.
- **`lib/ifconfig_ops.cpp`** — new `createNamedInterface(name)` that
  goes through `libifconfig` when available and falls back to
  `ifconfig <name> create`.
- **`lib/run.cpp`** — bridge mode now consults `chooseAction()` and
  remembers `weCreatedBridge` so the `RunAtEnd` cleanup destroys the
  bridge if and only if crate created it.
- **`lib/spec.{h,cpp}` + `lib/spec_pure.cpp`** — `NetOptDetails`
  gains a `bool autoCreateBridge`; YAML key `auto_create_bridge`
  parsed as a relaxed boolean (`true`/`yes`/`on`/`1`).

### Tests

`tests/unit/bridge_pure_test.cpp` — 11 ATF cases:
- `chooseAction` for all four cells of the decision table + a
  totality check + name uniqueness.
- `validateBridgeName` against empty, too long (15 vs 16 chars),
  shell metacharacters (`;` `` ` `` `$` space `/` `..`), missing
  driver prefix, missing unit number, and a positive list of
  typical names (`bridge0`, `br0`, `vmbr0`, `br0a1`).

**518/518** unit tests pass (was 507).

---

## [0.6.2] — 2026-05-02

`crate top` — live, htop-style resource monitor for all
crate-managed jails. Refreshes once per second; press `q` (or Ctrl-C)
to quit. Aimed at operators who need a quick "what's the cluster
doing right now" view without spinning up Grafana.

### Output

```
crate top    (press 'q' to quit)

NAME               JID              IP    CPU%        MEM       DISK  PROC
postgres            12      10.0.0.20    14.2    420.0 MB    12.5 MB    23
nginx-edge          15      10.0.0.21     3.1     48.0 MB     0 B        7
build-ci            18      10.0.0.22   210.5      1.2 GB    340.0 MB   42
3 jails  CPU 227.8%  MEM 1.7 GB  DISK 352.5 MB  PROC 72
```

CPU is computed from RCTL `cputime` deltas across one-second samples,
so values exceed 100% on multi-core jails (the build-ci row above is
running on three cores). MEM/DISK come from RCTL `memoryuse` /
`writebps` and are humanised with base-1024 suffixes. PROC is the
RCTL `maxproc` usage counter.

When stdout is not a terminal (`crate top | grep`, `watch crate top`,
etc.) the renderer emits one plain-text frame and exits — handy for
ad-hoc shell scripts and cron checks.

### Implementation

- **`lib/top_pure.{h,cpp}`** — pure formatting and arithmetic:
  `humanCount`, `humanBytes` (base-1024), `cpuPercent` (handles
  counter rollback on jail restart), `truncateForColumn` (ASCII-safe
  with `~` marker), `formatHeader` / `formatRow` / `formatFooter` /
  `formatFrame`, plus an `applyRctlOutput` that picks the curated
  RCTL keys we care about and ignores the rest.
- **`lib/top.cpp`** — runtime glue: signal handling (SIGINT/TERM/HUP
  exit cleanly), terminal control via ANSI escapes (alternate screen
  + hidden cursor; restored on every exit path), per-JID CPU sample
  cache for delta calculation, RCTL polling via `execCommandGetOutput`,
  and a `RawStdin` RAII wrapper that flips stdin into non-canonical
  non-blocking mode so we can read 'q' without ncurses.
- **`cli/main.cpp` + `cli/args.cpp`** — new `CmdTop` enumerator,
  `usageTop()`, dispatch wiring. `crate top` takes no arguments.

### Tests

`tests/unit/top_pure_test.cpp` — 21 ATF cases covering:
- `humanCount` boundary values (0, 999, 1K, 12.3K, 1M, 1.2T)
- `humanBytes` boundary values (0 B, 1023 B, exact KB/MB/GB/TB,
  intermediate 1.5 MiB)
- `cpuPercent` basics, multi-core (>100%), zero/negative dt, counter
  rollback on jail restart (must return 0, not wrap)
- `truncateForColumn` shorter / longer / width=1 / zero/negative width
- `formatHeader` column presence + no trailing whitespace
- `formatRow` alignment + humanisation + name truncation
- `formatFooter` totals aggregation across N rows + zero-jails edge
- `formatFrame` shape (header + N rows + footer, exact newline count)
- `applyRctlOutput` known-key picking, malformed-line tolerance,
  non-numeric-value tolerance

**507/507** unit tests pass (was 486).

### Notes

`crate top` is a read-only command and is therefore *not* recorded in
`/var/log/crate/audit.log` (alongside `validate`/`list`/`info`/
`stats`/`logs`). On a non-tty stdout the binary exits after one
frame, so `watch -n5 crate top` works as a poor-man's auto-refresh
without burning a server thread.

---

## [0.6.1] — 2026-05-01

crated F2 write API expanded — five new endpoints land restart, full
snapshot CRUD, and a server-sent-events stats stream so external
tooling (the upcoming hub web dashboard, cron-driven snapshot scripts,
Grafana/agent collectors) can drive `crate` over HTTPS without
shelling into the host.

### New endpoints

| Method | Path                                             | Role   |
| ------ | ------------------------------------------------ | ------ |
| POST   | `/api/v1/containers/{name}/restart`              | admin  |
| GET    | `/api/v1/containers/{name}/snapshots`            | viewer |
| POST   | `/api/v1/containers/{name}/snapshots`            | admin  |
| DELETE | `/api/v1/containers/{name}/snapshots/{snap}`     | admin  |
| GET    | `/api/v1/containers/{name}/stats/stream`         | viewer |

`POST /snapshots` accepts an optional JSON body `{"name":"<snap>"}`;
when absent the daemon generates a UTC timestamp-based name
(`auto_YYYY-MM-DD_HHMMSS`). Snapshot names are validated server-side
against `[A-Za-z0-9._-]{1,64}` (rejecting `.` and `..`) before being
passed to `zfs(8)`, so the API surface itself can't be coaxed into
shell-injection or dataset-traversal even by a compromised admin
token.

`GET /stats/stream` opens a `text/event-stream` (SSE) connection. One
JSON event per second carries `name`, `jid`, `ip`, `ts`, plus every
RCTL counter (`cputime`, `memoryuse`, `pcpu`, ...). The handler
self-terminates with `event: end` if the jail exits while the stream
is open, so clients don't need separate liveness checks.

### Implementation

- **`daemon/routes_pure.{h,cpp}`** — testable formatting + validation:
  `formatStatsSseEvent()` (renders one SSE frame), `validateSnapshotName()`
  (returns "" if accepted, otherwise a one-line reason), and
  `extractStringField()` (a tiny brace-/quote-aware extractor used
  instead of pulling in a JSON parser for daemon request bodies).
- **`daemon/routes.cpp`** — five new handlers wired into
  `registerRoutes()`. Auth gates apply: read endpoints require the
  `viewer` role, mutating endpoints require `admin`. Per-endpoint
  rate limits reuse the existing buckets.

### Tests

`tests/unit/routes_pure_test.cpp` — 16 ATF cases:
- 5 SSE shape/escape/numeric-detection tests (including JSON escaping
  of `"`, `\`, `\n` in the jail name; numeric detection of `-7`/`1.5`
  vs string fallback for `1.2.3`)
- 5 snapshot-name validator tests (empty / 64+ chars / `.`/`..` /
  forbidden characters / valid examples)
- 6 JSON-field extractor tests (whitespace tolerance, escape decoding,
  missing-field empty return, non-string value rejection,
  unterminated-string safety)

**486/486** unit tests pass (was 470).

### What's still missing for full F2 parity

Tracked in `TODO`: WebSocket console (interactive shell over WS) and
export/import endpoints (multipart upload + `.crate` streaming). Both
need substantial transport plumbing and will land in their own
releases.

---

## [0.6.0] — 2026-05-01

Cross-device file shares — drops the long-standing requirement that the
host source and the jail-side mount point share a filesystem. `files:`
shares now transparently fall back to a single-file nullfs bind-mount
whenever a hard link would cross device boundaries.

### Why

`crate` previously implemented `files:` shares with `link(2)`. That
syscall returns `EXDEV` whenever the two paths live on different
devices — common in any setup where the jail dataset is on a separate
ZFS pool, the host source is on tmpfs, or the user mounts an external
disk. Symptom on the user side: a confusing `link: Cross-device link`
error at run time, with no obvious workaround.

### How

The decision logic is centralised in `lib/share_pure.{h,cpp}`. Given
three observable booleans — `hostExists`, `jailExists`, `sameDevice`
— it picks one of:

| host | jail | sameDev | strategy                       |
| ---- | ---- | ------- | ------------------------------ |
|  ✓   |  ✓   |    ✓    | unlink jail; hard-link host→jail |
|  ✓   |  ✓   |    ✗    | unlink jail; touch jail; nullfs-bind host→jail |
|  ✓   |  ✗   |    ✓    | hard-link host→jail            |
|  ✓   |  ✗   |    ✗    | touch jail; nullfs-bind host→jail |
|  ✗   |  ✓   |    ✓    | hard-link jail→host (creates host) |
|  ✗   |  ✓   |    ✗    | copy jail→host; touch jail; nullfs-bind |
|  ✗   |  ✗   |    —    | error (spec invalid)           |

The same-device hard-link paths preserve existing semantics
byte-for-byte. The new `nullfs-bind-host-to-jail` path is the one that
unblocks cross-device specs: the jail-side path is created as an empty
regular file, and `mount -t nullfs <host> <jail>` overlays the host
file's vnode onto it. Single-file nullfs has been part of FreeBSD
since 7.x; the in-jail process sees the file with full read/write
fidelity, including in-place edits.

### New helpers

- `Util::Fs::sameDevice(a, b)` — `stat(2)`-based comparison that walks
  up to the nearest existing ancestor when either path is missing, so
  the runtime can ask "would these end up on the same device?" before
  actually creating the file.
- `Util::Fs::touchFile(path, mode)` — creates an empty regular file
  with `O_NOFOLLOW`, used as a placeholder for the bind-mount.

### Tests

`tests/unit/share_pure_test.cpp` — 9 ATF cases covering all 7 cells of
the decision table plus a 2×2×2 totality check (every input triple
maps to a known strategy) and a name-uniqueness assertion to catch
accidental collisions when the enum grows. **470/470** unit tests
pass (was 461).

### Files

- `lib/share_pure.{h,cpp}` — pure decision module (new)
- `lib/util.{h,cpp}` — `sameDevice`, `touchFile` (new)
- `lib/run.cpp` — file-share loop refactored to dispatch on strategy
- `tests/unit/share_pure_test.cpp` — coverage (new)

### Compatibility

Pure addition. Specs that already work continue to use the hard-link
path. Cross-device specs that previously failed with `EXDEV` now
succeed via nullfs.

---

## [0.5.9] — 2026-05-01

Audit logging — closes the second-to-last "high priority" item in
TODO. Every state-changing crate command now appends a one-line JSON
record to `/var/log/crate/audit.log` so a multi-user host has a
compliance-friendly trail of who did what, when.

### Why

Crate is installed setuid root. On a shared host, an unprivileged
user invokes it; the kernel hands `crate` root via euid. Without
explicit audit, there is no record of "user X did Y" — both
`getuid()` (real) and `geteuid()` (effective, 0) are needed for a
reviewer to map an action back to its initiator.

### Format

JSON Lines (one event per line), schema:

```json
{
  "ts":      "2026-05-01T20:55:01Z",
  "pid":     12345,
  "uid":     1000,
  "euid":    0,
  "gid":     1000,
  "egid":    0,
  "user":    "alice",
  "host":    "build-server",
  "cmd":     "create",
  "target":  "spec.yml",
  "argv":    "'crate' 'create' '-s' 'spec.yml'",
  "outcome": "started" | "ok" | "failed: <msg>"
}
```

### Added

- **`lib/audit_pure.cpp`/`.h`** (new):
  - `Event` struct + `renderJson(Event)` with proper escapes
    (`"`, `\`, control chars, `\u00XX` for low ASCII; UTF-8 above
    0x7F passes through)
  - `pickTarget(args)` — chooses the primary subject for each
    command (spec/archive/dataset@snap/etc.)
  - `formatTimestampUtc(time_t)` — ISO 8601 (`gmtime_r` + strftime)
  - `joinArgv(argc, argv)` — shell-quoted replayable command line
- **`lib/audit.cpp`/`.h`** (new):
  - `Audit::logStart(argc, argv, args)` — emits `"started"` record
    after `Args::validate()` succeeds.
  - `Audit::logEnd(argc, argv, args, errMsg)` — emits `"ok"` or
    `"failed: ..."` based on outcome.
  - Read-only commands (`list`, `info`, `stats`, `logs`, `validate`)
    skipped to keep the log lean.
  - Single `write()` call per record (atomic per POSIX for size ≤
    `PIPE_BUF`).
  - File: mode 0640, `O_APPEND` — fits `auditd(8)` / `newsyslog(8)`.

### Hooked in

`cli/main.cpp` calls `logStart` after `args.validate()`, wraps the
dispatch switch in try/catch + always-flushed lambda so:
- Successful command → `outcome: "ok"`
- `Exception` thrown → `outcome: "failed: <msg>"`, then re-throw
- Any other `std::exception` → `outcome: "failed: std::exception: ..."`
- `succ == false` from a command → `"failed: command returned failure"`

### Added — tests (+17 cases)

`tests/unit/audit_pure_test.cpp`:
- JSON shape (all fields present, no embedded newlines)
- Escapes: `"`, `\`, `\n`/`\r`/`\t`, low Unicode `\u00XX`, UTF-8 passthrough
- Argv with embedded shell metacharacters → safely quoted
- `pickTarget` for every command (create/run/snapshot/info/console/
  export/import/stats/logs/stop/restart) + empty for list/clean/none
- Timestamp formatting at UNIX epoch, Y2K, plus regex pattern check
- `joinArgv` basic, special chars, empty

### Documentation

`README.md` + `README_UK.md` gained an "Audit log" / "Журнал аудиту"
section with example record and operational notes (rotation, mode,
correlating started/ok pairs by pid).

### Verification

- `make build-unit-tests` → 30 binaries built
- `cd tests && kyua test unit` → **461/461 pass** (was 444, +17)

---

## [0.5.8] — 2026-05-01

ed25519 signatures for `.crate` archives via `crate export -K
<secret-key>` and `crate import -V <public-key>`. Closes the last
"high priority" item in TODO and pairs with the 0.5.4 symmetric
encryption to give independent **confidentiality** + **authenticity**.

### Added

- **`lib/sign_pure.cpp`/`.h`** (new):
  - `validateSecretKeyFile` — must be regular, non-empty, mode 0600.
  - `validatePublicKeyFile` — must be regular, non-empty (mode irrelevant).
  - `buildSignArgv(secretKey, archive, sigOut)` — pinned to
    `openssl pkeyutl -sign -rawin -inkey ... -in ... -out ...`.
  - `buildVerifyArgv(publicKey, archive, sigFile)` — pinned to
    `openssl pkeyutl -verify -pubin -rawin -inkey ... -sigfile ...`.
  - `sidecarPath(archive)` — `<archive>.sig`.
- **CLI**:
  - `crate export -K, --sign-key <file>` — sign with ed25519 secret key
  - `crate import -V, --verify-key <file>` — verify with ed25519 public key
- **Auto-detection on import**: if `<archive>.sig` exists, `-V` is
  required (or `--force` to skip). If `-V` is given but no sidecar
  exists, the import fails (or `--force` to skip).
- The signature covers the **on-disk archive bytes**, including any
  encryption layer added by 0.5.4. So a tampered ciphertext fails
  signature check **before** the recipient enters their passphrase.

### Threat model recap

| Property | Provided by |
|---|---|
| Confidentiality | `-P` (AES-256-CBC + PBKDF2, 0.5.4) |
| Content integrity | `.sha256` sidecar |
| **Authenticity** | `-K` / `-V` (ed25519, 0.5.8) |

The three are independent; combine as needed.

### Added — tests (+13 cases)

`tests/unit/sign_pure_test.cpp`:
- Secret key file: 0600 OK; 0644 / 0640 / empty / missing / dir rejected
- Public key file: 0644 OK; 0600 also OK; empty / missing rejected
- argv shape pinned for sign + verify (positions 0–9 for sign, 0–10 for verify)
- `-rawin` flag presence (ed25519 requires it)
- Sidecar path computation

### Added — documentation

`README.md` + `README_UK.md` gain a "Signed export/import (ed25519)"
section with:
- One-time keypair generation (openssl genpkey)
- Combined `-P` + `-K` example for confidentiality + authenticity
- What gets signed (on-disk bytes including encryption layer)

### Verification

- `make build-unit-tests` → 29 binaries built
- `cd tests && kyua test unit` → **444/444 pass** (was 431, +13)

---

## [0.5.7] — 2026-05-01

`pkg install` failure inside a jail no longer eats its own diagnostics.
When `crate create` shells `pkg` inside a jail and `pkg` exits non-zero,
the captured stdout/stderr is now appended to a per-jail log file so
operators running crate non-interactively (cron, CI) can recover the
output.

### Why

Previously, `runChrootCommand()` inherited the controlling terminal —
so an interactive `crate create` user saw `pkg`'s output, but a
background invocation (cron, CI, daemon) lost it entirely. The thrown
`Exception` only said `'install the requested packages...' failed
with exit status N` — no log path, no error context, nothing for
post-mortem.

### Added

- **`Util::execCommandLogged(argv, what, logFile)`** — like
  `execCommand` but redirects child stdout AND stderr to `logFile`
  (open with `O_CREAT | O_APPEND`, mode 0640). On non-zero exit the
  thrown Exception's message includes the log path:
  ```
  exec command: 'install the requested packages into the jail'
    failed with exit status 1 — output captured in
    /var/log/crate/create-myapp.log
  ```
- **`Util::Fs::mkdirIfNotExists(dir, mode)`** — `mkdir(2)` that
  tolerates `EEXIST`; lets callers lazily create shared directories
  like `/var/log/crate` without racing.
- **`lib/log_pure.cpp`** (new): `LogPure::sanitizeName` and
  `LogPure::createLogPath` — filesystem-safe path computation.
  - `sanitizeName` replaces `/`, `\`, NUL with `_`; collapses
    leading dots (`.` and `..` can't be valid log names); empty
    name → `unnamed`.
  - `createLogPath(logsDir, kind, name)` →
    `<logsDir>/<kind>-<sanitized>.log`.

### Changed

- `lib/create.cpp::runChrootCommand` now takes an optional
  `logFile` parameter. When set, it routes through
  `execCommandLogged` and the captured pkg/script output is appended
  to that file.
- `installAndAddPackagesInJail` accepts the log path and threads it
  through every chroot invocation in the function.
- `createCrate` computes the log path from `Config::get().logs`
  (default `/var/log/crate`) and the jail's basename, lazily
  creating the log directory with `mkdirIfNotExists`.

### Lifecycle on failure (recap)

A `pkg` failure now leaves:
- The jail directory **deleted** (existing `RunAtEnd destroyJailDir`
  RAII at lib/create.cpp:447 — unchanged).
- The captured pkg output **preserved** at
  `/var/log/crate/create-<jail>.log` for post-mortem.
- An Exception message that **points to the log path**.

### Added — tests (+11 cases)

`tests/unit/log_pure_test.cpp`:
- `sanitizeName`: passthrough of safe names; replacement of `/`,
  `\`, NUL; collapsing of leading dots; empty → `unnamed`; long
  input passthrough; mid-string dots preserved.
- `createLogPath`: basic shape; sanitisation removes path
  separators (no traversal escape); `kind` distinguishes outputs.

### Verification

- `make build-unit-tests` → 28 binaries built
- `cd tests && kyua test unit` → **431/431 pass** (was 420, +11)

---

## [0.5.6] — 2026-05-01

X11 shared-mode security hardening: the warning is now always
visible (was previously gated behind the verbosity flag), the
`crate validate` warnings list includes it, and the README documents
all five X11 modes with their isolation properties.

### Fixed

- **Security warning for `x11/mode=shared` is now always shown at
  runtime.** Previously the WARN sat under `if (logProgress)` in
  `lib/run_gui.cpp`, so a user running `crate run app.crate` without
  `-p` would silently start a shared-mode container with full
  host-X access. The warning has real security implications and
  must not be gated by a verbosity flag.
- Operators who knowingly accept the risk can suppress the runtime
  warning with `CRATE_X11_SHARED_ACK=1`.

### Added — `crate validate` warnings

`ValidatePure::gatherWarnings` now flags:
- `x11/mode=shared` — explicit shared mode
- `options: [x11]` without `x11/mode` block — implicit shared default

### Added — tests (+3 cases)

`tests/unit/validate_pure_test.cpp`:
- `x11_shared_warns`
- `x11_headless_no_warn` (negative — must NOT warn)
- `x11_option_implicit_shared_warns` (no x11Options block)

### Added — documentation

`README.md` + `README_UK.md` gained an "X11 mode security" section
with a comparison table of the 5 modes (nested/headless/gpu/shared/none),
explanation of why `shared` is dangerous (keystroke leak, window
manipulation, screen capture), and a do/don't YAML example.

### Verification

- `make build-unit-tests` → 27 binaries built
- `cd tests && kyua test unit` → **420/420 pass** (was 417, +3)

---

## [0.5.5] — 2026-05-01

`pkg/add` spec section now works (was a stub returning a "not yet
implemented" error).

### Fixed

- **`pkg/add` is no longer rejected by the spec parser.** The
  underlying executor `installAndAddPackagesInJail()` (lib/create.cpp)
  has actually shipped support for adding pre-built `.txz` packages
  via `pkg add` for a long time — it copies each listed file into
  `/tmp/<basename>` inside the jail and invokes `pkg add`. The spec
  parser was the one rejecting `pkg/add` entries with a
  `not yet implemented` message. Replace the stub with a list parser
  matching `pkg/install`.

### Added — validation

- `Spec::validate()` now requires every `pkg/add` entry to be an
  absolute path. Relative paths are rejected before the jail is
  created, with a clear error.

### Added — tests (+3 cases)

`tests/unit/spec_validate_test.cpp`:
- `pkg_add_relative_path_throws`
- `pkg_add_absolute_path_ok`
- `pkg_add_multiple_one_relative_throws`

### Spec example

```yaml
pkg:
    add:
      - /host/local/pkgs/myapp-1.0.txz
      - /host/local/pkgs/mylib-2.3.txz
```

### Verification

- `make build-unit-tests` → 27 binaries built
- `cd tests && kyua test unit` → **417/417 pass** (was 414, +3)

---

## [0.5.4] — 2026-05-01

Optional **passphrase-based encryption** for `.crate` archives via
`crate export -P <passphrase-file>` and `crate import -P
<passphrase-file>`. Lets operators move container images privately
between hosts — addressing the use case where reproducible
applications travel as `.crate` artefacts.

### Added — encryption envelope

- `lib/crypto_pure.cpp`/`.h` (new): AES-256-CBC + PBKDF2 envelope
  layered on top of the existing tar+xz pipeline using the standard
  `openssl enc` CLI. No new build-time deps — `openssl(1)` is already
  installed on FreeBSD by default.
- New CLI flags:
  - `crate export -P, --passphrase-file <path>`
  - `crate import -P, --passphrase-file <path>`
- Auto-detection on import via magic bytes:
  - `Salted__` prefix (8 bytes) → encrypted, requires `-P`
  - `\xFD7zXZ\x00` xz magic → plain
  - anything else → reject
- Passphrase files are validated: must be a regular non-empty file
  with mode `0600` (owner-only). Loose permissions reject the
  invocation before any work starts.
- Passphrases are passed to `openssl` via `-kfile`, never on the
  command line — so they don't leak via `ps`/`procfs`.

### Security model

- **Confidentiality**: AES-256-CBC with PBKDF2 key derivation (OpenSSL
  default ≈ 10 000 iterations). Per-archive 8-byte random salt.
- **Integrity**: provided by the existing `.sha256` sidecar, which is
  computed over the encrypted ciphertext on export. Out-of-band
  verification of that hash before decryption is the operator's
  responsibility.
- **Authenticity**: not yet provided. Asymmetric signing (ed25519/GPG)
  remains open in TODO.
- The passphrase itself is never embedded in the artefact — same
  passphrase produces a different ciphertext each time (random salt).

### Added — tests (+17 cases)

`tests/unit/crypto_pure_test.cpp`:
- Magic-byte detection: xz/Salted/short/garbage/almost-match.
- File-level detection on real `mkstemp` fixtures (xz / Salted /
  missing).
- Passphrase-file validation: 0600 OK, world-readable rejected,
  group-readable rejected, empty rejected, missing rejected, dir
  rejected.
- argv shape pinned for both encrypt and decrypt invocations,
  including a regression guard that the passphrase is **never**
  passed inline (no `-k`/`-pass`, only `-kfile <path>`).

### Verification

- `make build-unit-tests` → 27 binaries built
- `cd tests && kyua test unit` → **414/414 pass** (was 397, +17)

---

## [0.5.3] — 2026-04-29

Version-string sync. Tag `v0.5.3` was published from the 0.5.2 merge
commit (`aa5e6bf`); the release artefacts are named
`crate-0.5.3-freebsd-*-amd64.tar.xz`, but the source still reported
`0.5.2`. Bump the in-source version strings so `crate --version`,
`port/Makefile` `PORTVERSION`, and the SNMP `crateVersion` MIB scalar
all report `0.5.3` to match the release tag.

No code changes — pure version-string synchronisation.

---

## [0.5.2] — 2026-04-29

`xorg.conf` generator and `crate snapshot list` renderer under test.

### Changed — extracted to pure modules

- `lib/run_gui_pure.cpp`: added `RunGuiPure::generateGpuXorgConf` —
  full headless-GPU `xorg.conf` body builder. Now uses the
  hardened `parseResolution` (so a malformed resolution like
  `"abc"` falls back to `1280x720` instead of throwing via
  `Util::toUInt`).
- `lib/snapshot_pure.cpp` (new): `SnapshotPure::renderTable` for
  `crate snapshot list` output.

### Added — tests (+11 cases)

- `run_gui_pure_test`: 6 new cases for `generateGpuXorgConf`
  (default driver → `dummy`, explicit driver + BusID, NVIDIA
  extras present, no NVIDIA extras for non-NVIDIA, all required
  sections present, garbage resolution falls back to 1280x720).
- `snapshot_pure_test` (new, 5): empty dataset, header presence,
  data columns, multiple rows, long names don't crash padding.

### Verification

- `make build-unit-tests` → 26 binaries built
- `cd tests && kyua test unit` → **397/397 pass** (was 386, +11)

---

## [0.5.1] — 2026-04-29

GUI mode VESA-CVT modeline math + resolution helpers under test.

### Changed — extracted to pure module

- `lib/run_gui_pure.cpp` (new):
  - `RunGuiPure::computeCvtModeline(w, h, refresh)` — VESA CVT v1.1
    reduced-blanking timing calculation. Drives the `xrandr --newmode`
    output for `crate gui` non-default resolutions.
  - `RunGuiPure::resolveResolution(spec)` — picks effective resolution
    from `guiOptions` / `x11Options`, fallback `1280x720`.
  - `RunGuiPure::parseResolution("WxH", w, h)` — `WxH` parser.

### Added — tests (+13 cases)

`tests/unit/run_gui_pure_test.cpp` covers:
- CVT modeline pinned values for 720p/1080p/4K@60Hz; structural
  invariants across 6 common sizes; higher refresh → higher
  pixel clock.
- `resolveResolution` default / `guiOptions` overrides /
  `x11Options` fallback / `guiOptions` wins over `x11Options`.
- `parseResolution` basic / zero rejected / garbage / extra
  chars (leading/trailing whitespace).

### Hardened along the way

`parseResolution` initially relied on `std::stoul`, which silently
skips leading whitespace — so `" 1920x1080"` would parse as valid.
Added explicit checks rejecting whitespace at position 0 and
position-after-`x`. (Same kind of latent bug the 0.4.5 `Util::toUInt`
fix addressed for unsigned overflow.)

### Verification

- `make build-unit-tests` → 25 binaries built
- `cd tests && kyua test unit` → **386/386 pass** (was 373, +13)

---

## [0.5.0] — 2026-04-28

Daemon Bearer-token auth and `crate list` rendering now under unit-test
coverage. Both pieces touched user-facing behaviour that previously had
zero direct tests.

### Changed — extracted to pure modules

- `lib/auth_pure.cpp` (new): `AuthPure::parseBearerToken`,
  `AuthPure::checkTokenRole`, `AuthPure::checkBearerAuth`. The full
  Bearer-token gate from `daemon/auth.cpp` is now in a tiny pure module
  parameterised by an injected `sha256Fn` — production passes
  `OpenSSL::SHA256` indirectly via `daemon/auth.cpp::sha256hex`, tests
  pass an identity-mapping fake. No new CI dependencies needed.
- `lib/list_pure.cpp` (new): `ListPure::renderJson`,
  `ListPure::renderTable` and stream/string variants. The display logic
  for `crate list` (and `crate list -j`) lives here as pure functions
  taking a `vector<Entry>`. `lib/list.cpp` keeps the FreeBSD-jail
  discovery side and forwards to these for output.

### Added — tests (+24 cases)

- `tests/unit/auth_pure_test.cpp` (+15) — Bearer-token parsing
  (basic, empty, just-prefix, wrong-scheme, embedded spaces); role
  gate (unknown hash, viewer-allows-any, admin-required, writer-required,
  admin-as-superset, empty-tokens); end-to-end happy/missing-header/
  wrong-scheme/role-escalation-blocked/admin-superset.
- `tests/unit/list_pure_test.cpp` (+9) — JSON output (empty,
  single entry, comma separator, healthcheck=false); Table output
  (empty, headers, singular/plural footer, dash-for-empty fields,
  `Y/-` healthcheck column).

### Verification

- `make build-unit-tests` → 24 binaries built
- `cd tests && kyua test unit` → **373/373 pass** (was 349, +24)

---

## [0.4.8] — 2026-04-28

Four more small pure helpers extracted, 13 new test cases.

### Changed — extracted to pure modules

- `lib/run_pure.cpp` (new): `RunPure::argsToString` (from `lib/run.cpp`),
  `RunPure::envOrDefault` (from `lib/run_net.cpp`).
- `lib/autoname_pure.cpp` (new): `AutoNamePure::snapshotName` (from
  `lib/snapshot.cpp::autoSnapshotName`), `AutoNamePure::exportName`
  (from `lib/export.cpp::autoExportName`).

The originals are now thin forwarders.

### Added — tests (+13 cases)

- `tests/unit/run_pure_test.cpp` (+8): `argsToString` empty/basic/
  injection-quoting; `envOrDefault` unset/valid/garbage/empty/
  overflow (verifies the 0.4.5 `toUInt` overflow guard does flow
  through to `envOrDefault`).
- `tests/unit/autoname_test.cpp` (+5): `snapshotName` format check
  (15 chars `YYYYMMDDTHHMMSS`), year sanity; `exportName` regex
  match, basename preservation, empty-basename edge case.

### Verification

- `make build-unit-tests` → 22 binaries built
- `cd tests && kyua test unit` → **349/349 pass** (was 336, +13)

---

## [0.4.7] — 2026-04-28

`validateCrateSpec` warning logic now under unit-test coverage. The
`crate validate <spec>` CLI emits warnings for security-relevant
configuration choices (sysvipc, allow_chflags, securelevel < 2, COW
backend implications, X11 nested mode, etc.). A regression that
silently drops a warning ships unannounced risk; this PR pins down
each branch with a dedicated test.

### Changed — extracted to pure module

- The 30+ warning branches inside `validateCrateSpec()` (lib/validate.cpp)
  moved into a new pure helper `ValidatePure::gatherWarnings(spec)` in
  `lib/validate_pure.cpp`. The CLI now just calls that and prints
  what it returns.

### Added — `tests/unit/validate_pure_test.cpp` (+30 cases)

Covers every warning branch:
- ipc/sysvipc, net/lan-with-tor, ipv6 (no-outbound + with-tor)
- limits-without-maxproc (positive + negative)
- encrypted, dns_filter (empty rules + without-net)
- allow_chflags, allow_mlock, securelevel < 2 (positive + negative)
- children_max, cpuset (invalid char + valid)
- COW backend=zfs / mode=persistent
- x11 nested, clipboard isolated (without/with nested)
- dbus session, socket_proxy empty
- firewall (without net + block-no-allow)
- capsicum, mac_bsdextended rules
- terminal devfs_ruleset
- multi-warning sanity check

### Verification

- `make build-unit-tests` → 20 binaries built
- `cd tests && kyua test unit` → **336/336 pass** (was 306, +30)

---

## [0.4.6] — 2026-04-28

`Spec::validate()` now under unit-test coverage — the largest
previously-untested function in the codebase (~200 lines, 30+ branches).

### Changed — extracted to pure module

- **`Spec::validate()`** moved from `lib/spec.cpp` to `lib/spec_pure.cpp`.
  Pulls in: `allOptionsSet` constant, `lst-all-script-sections.h`
  (generated header), and `Config::get()` (declared in
  `lib/config.h`, stubbed for tests).
- **`Spec::NetOptDetails::createDefault`**, **`Spec::TorOptDetails`
  ctor + `createDefault`**, **`Spec::optionNet/optionNetWr/optionTor`**,
  and the `getOptionDetails` template helpers also moved to
  `spec_pure.cpp` so the test suite can construct/inspect Spec
  objects without linking against yaml-cpp-bound `lib/spec.cpp`.

### Added — Config test stub

`tests/unit/_test_config_stub.cpp` provides minimal stubs for
`Config::get`, `Config::load`, `Config::resolveCrateFile`. Returns an
empty `Settings` object so `optNet->networkName` lookups in
`Spec::validate()` always fail with "not found" — exactly the
scenario tests want to assert.

### Added — `tests/unit/spec_validate_test.cpp` (+48 cases)

Covers **every branch** of `Spec::validate()`:
- "must do something": `runCmdExecutable`, `runServices`, or `tor`
- duplicate `pkg-local-override` entries
- absolute-path checks for `runCmdExecutable`, `dirsShare`, `filesShare`
- options whitelist (every documented option) + unknown rejected
- script sections whitelist + empty section rejected
- `inboundPortsTcp/Udp` span consistency
- `networkName` lookup against (empty stub) Config
- mode-specific validation:
  - `bridge`/`passthrough`/`netgraph` need their iface fields
  - `nat` rejects `bridge`/`dhcp`/`static`/`vlan`/`static-mac`/`ip6=slaac|static`
  - non-NAT rejects `inbound-tcp/udp`
  - `gateway` requires static IP
  - `ip6=static` requires address
  - `extra` interfaces require non-NAT primary; `extra mode=nat` rejected
- ZFS dataset names: empty / absolute / `..`
- RCTL limits: known list (~25 names), unknown rejected
- Encryption: method/keyformat/cipher whitelists
- `enforce_statfs` range `0..2`
- Firewall ports `1..65535`
- Terminal `devfs_ruleset` range `0..65535`

### Verification

- `make build-unit-tests` → 19 binaries built
- `cd tests && kyua test unit` → **306/306 pass** (was 258, +48)

---

## [0.4.5] — 2026-04-28

Boundary / adversarial test pass. **Two more real bugs caught and fixed**
— making this the fifth bug found by the tests added in this PR cycle.

### Fixed

- **`Util::toUInt`** silently truncated when the parsed value
  exceeded `UINT_MAX`. On 64-bit platforms `unsigned long` is 64-bit
  but `unsigned` is 32-bit, so e.g. `toUInt("99999999999")` returned
  the low 32 bits instead of throwing. Practical impact: a port-range
  spec like `99999999999` would parse as a random small port. Also
  silently accepted leading-`-` and leading whitespace via `stoul`'s
  permissiveness. Fix: explicit guard against `-`/whitespace and
  range-check the parsed value before casting.
- **`StackPure::parseCidr`** accepted any prefix length — including
  `/64` for IPv4 (silently kept) and `/-1` (parsed by `std::stoul` as
  `ULONG_MAX`). Fix: reject prefixes outside `0..32` and reject leading
  `-`. `/-1` and `/64` now return `false`.

### Changed — extracted to pure module

- `Scripts::escape` moved from `lib/scripts.cpp` to
  `lib/scripts_pure.cpp` (`ScriptsPure::escape`).

### Added — tests (+36 cases)

- `tests/unit/scripts_test.cpp` (+5) — covers `escape` with empty
  input, plain text, single quote, classic injection attempt, and a
  `/bin/sh` round-trip.
- `tests/unit/adversarial_test.cpp` (+31) — boundary/edge tests
  across the existing pure surface:
  - `shellQuote`: 100KB input, 1000 single quotes, embedded null
    bytes, high-byte (0x80–0xFF) bytes
  - `splitString`: only-delimiters, 1000-element split, leading/
    trailing delimiters
  - `Fs::hasExtension`: case sensitivity, dotfile, no-dot
  - `isUrl`: minimum-valid (8 vs 9 chars), uppercase scheme
  - `parseCidr`: 0/32 boundaries, oversize, negative, extra text,
    empty addr/prefix
  - `parsePortRange`: overflow, negative, inverted range
  - `humanBytes`: `UINT64_MAX`, just-below-1K
  - `MibPure`: 1023-byte octet string, empty OID
  - `topoSort`: 100-node chain, fan-out
  - `isLong`: triple-dash, just `--`

### Bug-discovery score so far this PR cycle

| Release | Bug found | Severity |
|---|---|---|
| 0.4.0 | `safePath` accepts `/foo_neighbour` for prefix `/foo` | path-traversal in setuid binary |
| 0.4.0 | `isLong` rejects every long option | every `--help`-style flag broken |
| 0.4.4 | `pathSubstituteVarsInString` infinite loop on `$HOMER` | DoS |
| 0.4.5 | `Util::toUInt` silent truncation past UINT_MAX | wrong port/limits silently accepted |
| 0.4.5 | `parseCidr` accepts impossible prefixes (`/64`, `/-1`) | wrong netmask silently accepted |

### Verification

- `make build-unit-tests` → 18 binaries built
- `cd tests && kyua test unit` → **258/258 pass** (was 222, +36)

---

## [0.4.4] — 2026-04-27

Variable-substitution coverage + a third real bug caught by new tests.

### Fixed

- **`Util::pathSubstituteVarsInString()`** had an infinite loop when
  the input contained a token that matched `$HOME`/`$USER` as a prefix
  but was followed by an alphanumeric (e.g. `"$HOMER"`, `"$USERNAME"`).
  The loop's word-boundary check prevented substitution but did not
  advance the cursor, so `s.find(key)` returned the same offset
  forever. Fixed by walking with an explicit `pos` cursor that
  advances past every match (substituted or not). Caught by the new
  `stringSubst_word_boundary` test, which timed out at 300 s before
  the fix.

### Changed — extracted to pure modules

- `Util::pathSubstituteVarsInPath`, `Util::pathSubstituteVarsInString`
  moved from `lib/util.cpp` to `lib/util_pure.cpp`.
- `substituteVars` moved from `lib/spec.cpp` to `lib/spec_pure.cpp`
  (now `SpecPure::substituteVars`).

### Added — tests (+22 cases)

- `tests/unit/util_subst_test.cpp` (+11 cases) — `pathSubstituteVarsInPath`
  and `pathSubstituteVarsInString` coverage, including the adversarial
  `$HOMER` / `$USERNAME` cases that surfaced the infinite-loop bug.
- `tests/unit/spec_subst_test.cpp` (+11 cases) — `${KEY}` substitution
  used by `crate create --var KEY=VALUE`. Covers empty input, multiple
  keys, repeated tokens, unknown keys, empty values, recursion guard
  (a value containing `${X}` is not re-expanded), adjacent tokens,
  `$X`-without-braces ignored.

### Verification

- `make build-unit-tests` → 16 binaries built
- `cd tests && kyua test unit` → **222/222 pass** (was 200, +22)

---

## [0.4.3] — 2026-04-27

CLI input-validation hardening: 36 new test cases for `Args::validate`.

### Changed

- **`Args::validate()`** moved from `cli/args.cpp` into `cli/args_pure.cpp`
  so it can be linked into unit tests without dragging in
  `cli/args.cpp`'s rang/usage()/exit() dependencies.
- The default `CmdNone` branch now throws `Exception` (via `ERR(...)`)
  instead of calling the static `err()` helper that printed `usage()`
  and `exit(1)`. Net behaviour is the same — `cli/main.cpp`'s catch
  chain prints `e.what()` in red and returns 1 — except that the
  bare `crate` (no args) path no longer prints the usage hint.
- `Util::Fs::fileExists`, `Util::Fs::dirExists`, `Util::Fs::getUserHomeDir`
  moved from `lib/util.cpp` to `lib/util_pure.cpp`. All three are
  POSIX (`stat`, `getpwuid`) so they compile and link on Linux too.

### Added — tests

`tests/unit/args_validate_test.cpp` (+36 cases) exercises every branch
of `Args::validate()`:
- `Create`: empty, spec-only, template-not-found
- `Run`: empty, missing file, existing file
- `Validate`: empty, with spec
- `Snapshot`: each subcommand's required-arg combinations
- `List` / `Clean`: no-arg paths
- Target-only commands (`Info`, `Console`, `Stats`, `Logs`, `Stop`,
  `Restart`): empty + set
- `Gui`: subcommand variations (focus/attach/url/screenshot/resize
  require target; resize requires resolution)
- `Stack`: `up`/`exec` argument requirements
- `CmdNone`: bare-crate path

### Verification

- `make build-unit-tests` → 14 binaries built
- `cd tests && kyua test unit` → **200/200 pass** (was 164, +36)

---

## [0.4.2] — 2026-04-27

Test methodology rollout: every unit test now links against the real
production code. The old "duplicate the function under test into the
test source" pattern is gone. A regression in any extracted helper
will now actually fail the suite.

### Changed — extraction of pure helpers into `*_pure.cpp` modules

| New module | Function(s) extracted from |
|---|---|
| `cli/args_pure.cpp`        | `cli/args.cpp`        — `strEq`, `isShort`, `isLong`, `isCommand` |
| `snmpd/mib_pure.cpp`       | `snmpd/mib.cpp`       — `encodeUint32`, `encodeOid`, `encodeOctetString` |
| `daemon/metrics_pure.cpp`  | `daemon/metrics.cpp`  — `parseRctlUsage` |
| `lib/stack_pure.cpp`       | `lib/stack.cpp`       — `parseCidr`, `ipToString`, `ipFromCidr`, `buildHostsEntries`; templated `topoSort<T>`. Also hosts `isIpv6Address` from `lib/net.cpp`. |
| `lib/spec_pure.cpp`        | `lib/spec.cpp`        — `parsePortRange`; pure methods of `Spec::NetOptDetails` (`allowOutbound`, `allowInbound`, `isNatMode`, `needsIpfw`, `needsDhcp`); `Spec::optionExists`; ctors/dtors for `OptDetails` and `NetOptDetails` |
| `lib/lifecycle_pure.cpp`   | `lib/lifecycle.cpp`   — `humanBytes` |
| `lib/import_pure.cpp`      | `lib/import.cpp`      — `parseSha256File`, `archiveHasTraversal`, `normalizeArchiveEntry` |

Every original `.cpp` keeps a thin forwarder (or `using` declaration)
so existing call sites are unchanged.

### Changed — tests

All 13 unit-test files no longer duplicate the function under test.
They `#include` the appropriate `*_pure.h` and link against the
matching `*_pure.cpp`. Result: every test now exercises the real
production symbol.

### Build

`Makefile` `tests/unit/%` rule links every test against the full set
of pure modules:
```
TEST_LINK_SRCS = lib/util_pure.cpp lib/err.cpp lib/spec_pure.cpp \
                 lib/stack_pure.cpp lib/lifecycle_pure.cpp \
                 lib/import_pure.cpp cli/args_pure.cpp \
                 daemon/metrics_pure.cpp snmpd/mib_pure.cpp
```

`-Icli`/`-Idaemon`/`-Isnmpd` added to test include path so the
respective `*_pure.h` files resolve.

`topoSort` is now a header-only template (`StackPure::topoSort<T>`)
so production and test code share one implementation.

### Notes

- 164/164 kyua unit tests pass on Linux.
- Test-count dropped from 166 (0.4.1) to 164 because two duplicated
  `toUInt` cases that used to live in both `util_test` and `spec_test`
  now live only in `spec_test` (against the real `Util::toUInt`).

---

## [0.4.1] — 2026-04-27

Unit-test methodology fix: tests can now link against the production
code instead of embedding frozen copies of the functions under test.

### Changed

- **Pure helpers extracted from `lib/util.cpp` into `lib/util_pure.cpp`**.
  The platform-independent subset (`filePathToBareName`,
  `filePathToFileName`, `splitString`, `stripTrailingSpace`, `toUInt`,
  `reverseVector`, `shellQuote`, `safePath`, `isUrl`, `Fs::hasExtension`)
  now lives in a separate translation unit with no FreeBSD-specific
  dependencies. Production `crate`/`crated`/`crate-snmpd` still pull
  these in via `LIB_SRCS` (Makefile updated), so behaviour is identical.
- **`lib/util.h`** no longer `#include <rang.hpp>` — the include was
  unused inside the header and blocked unit-test inclusion on Linux
  (no `librang-dev`). Files that use `rang::fg` / `rang::style` now
  include `<rang.hpp>` explicitly (`lib/capsicum_ops.cpp`).
- **`lib/err.h`** no longer `#include <rang.hpp>`. The `WARN(...)` macro
  still uses rang colours; callers that use `WARN` and didn't already
  include `<rang.hpp>` had it added (`lib/{ctx,config,mount,pfctl_ops,
  gui_registry,ipfw_ops,vm_run,vm_stack}.cpp`).
- **Test build rule** now links every test against
  `lib/util_pure.cpp + lib/err.cpp`. Tests can `#include "util.h"` /
  `#include "err.h"` and call the real `Util::shellQuote` etc. instead
  of duplicating the implementation.
- **`tests/unit/util_security_test.cpp`** rewritten to use the real
  `Util::safePath` and `Util::shellQuote` from `lib/util_pure.cpp`.
  This is the proof-of-concept: a regression introduced into
  `safePath` will now fail the suite (versus the previous pattern,
  which only checked a frozen copy in the test source).
- **`tests/unit/err_test.cpp`** rewritten to use the real `Exception`
  class. Adds one new case (`err2_macro_throws_with_message`) that
  exercises the `ERR2` macro directly.

### Notes

- 165/165 kyua unit tests pass on Linux.
- The remaining test files still use the duplicate-the-function
  pattern — they will be migrated incrementally as their target code
  joins `lib/util_pure.cpp` or new pure modules.

---

## [0.4.0] — 2026-04-26

Test-coverage and CLI argument parser hardening release. Two real
bugs were caught by new unit tests during this cycle (one CLI parser,
one path-validation) and fixed in the same commit.

### Security

- **`Util::safePath()`** (lib/util.cpp) — the canonical-path prefix
  guard used a raw string-prefix comparison without requiring a path
  separator after the prefix. With `requiredPrefix = "/var/run/crate"`,
  the path `"/var/run/crate_attacker/payload"` was wrongly accepted as
  inside the prefix. One-line fix: also require
  `canonical[prefix.size()] == '/'`. `crate` is installed setuid root,
  so the impact is real if any caller relies on `safePath()` to scope
  filesystem access.

### Fixed

- **`isLong()`** (cli/args.cpp) — long-option parser had a logically
  impossible loop condition (`!islower || !isdigit`, which always
  evaluates true since no character is *both* lowercase AND a digit).
  Result: every long option (`--help`, `--log-progress`, command-level
  `--help`, etc.) returned `nullptr` from `isLong()` and silently fell
  through to "unknown argument". The CLI worked only for the few options
  with explicit `strEq` checks before `isLong` (`--no-color`,
  `--version`, `--use-pkgbase`, `--var`). Fix accepts `[a-z0-9-]+`,
  matching the documented surface.

### Added — tests

Added 6 new unit-test files, **83 new ATF cases**, all passing.
Total kyua suite: **165/165** (was 82).

| File | Cases | Covers |
|---|---|---|
| `snmpd_mib_test`      | 14 | AgentX wire encoders byte-exact vs RFC 2741 |
| `daemon_metrics_test` |  9 | `parseRctlUsage` parser |
| `stack_test`          | 17 | `ipFromCidr`, `buildHostsEntries`, `topoSort` (cycles, duplicates, missing deps, diamond, disconnected) |
| `util_security_test`  | 11 | `safePath` traversal guard + `shellQuote` injection escaping (with `/bin/sh` round-trip) |
| `import_test`         | 14 | `.sha256` parsing (BSD/GNU formats), tar-listing `..` detection, archive entry normalisation |
| `cli_args_test`       | 18 | `strEq`, `isShort`, `isLong`, `isCommand` |

### Added — build

- `make build-unit-tests` — builds every unit-test binary without
  running anything (handy when CI builds as user but runs kyua as root).
- `make coverage` — gcov/lcov instrumented build + HTML report at
  `coverage-html/index.html`. Note: tests embed local copies of the
  functions under test, so the report measures coverage of the test-
  local copies — useful for spotting un-exercised branches in test
  logic, less useful as production-code coverage.
- `.github/workflows/{linux-unit,freebsd-build-lite}.yml` now drive
  the test build through the Makefile (`make test-unit` /
  `gmake build-unit-tests`) so adding a new test takes a single edit
  (`UNIT_TESTS` in `Makefile`) instead of three (Makefile + Kyuafile +
  workflow).

---

## [0.3.15] — 2026-04-22

Full FreeBSD build restoration. After the 0.3.0 firewall rewrite,
the new CI matrix (14.2 + 15.0, full `gmake crate`) surfaced a
large backlog of latent compile/link issues that had been hidden
by the old CI (which only built a subset of files). This patch
release fixes every one of them so `gmake crate`, `gmake crated`,
and `gmake crate-snmpd` succeed cleanly on both FreeBSD versions.

### Added
- `.github/workflows/release.yml` — on tag push, builds on FreeBSD
  14.2 + 15.0 and attaches `crate-<ver>-freebsd-<rel>-amd64.tar.xz`
  (with SHA256) as GitHub Release assets. Previously the Release
  page only had auto-generated source tarballs.
- Release tarball layout: `bin/crate`, `sbin/crated`,
  `sbin/crate-snmpd`, `man/man5/crate.5.gz`,
  `share/snmp/mibs/CRATE-MIB.txt`, `crated.conf.sample`,
  `crated.rc`, `README.md`, `LICENSE`, `CHANGELOG.md`.
- `cpp-httplib` added to CI `pkg install` for the `crated` daemon.

### Fixed — missing system headers (FreeBSD 14.2 / 15.0 clang)
- `run_jail.cpp` — add `<sys/param.h>` before `<sys/jail.h>` (for
  `MAXPATHLEN`, `MAXHOSTNAMELEN`); add `<sys/wait.h>` for
  `WIFSIGNALED`/`WIFEXITED`/`WEXITSTATUS`; add `<signal.h>` for
  `SIGKILL`.
- `jail_query.cpp` — add `<sys/param.h>` before `<sys/jail.h>`.
- `zfs_ops.cpp` — add `<sys/wait.h>` for `waitpid`.
- `capsicum_ops.cpp` — add `<sys/socket.h>`, `<netinet/in.h>`,
  `<arpa/inet.h>`, `<syslog.h>`.
- `ifconfig_ops.cpp`, `stack.cpp` — add `<netinet/in.h>` for
  `struct in_addr`/`sockaddr_in`.
- `stack.cpp` — add `<sys/socket.h>` for `AF_INET`.
- `mac_ops.cpp` — add `<sys/param.h>` + `<sys/mount.h>` for
  `fsid_t` / `struct statfs`.
- `netgraph_ops.cpp` — add `<sys/socket.h>` before netgraph
  headers (for `sa_family_t`).
- `daemon/main.cpp` — add `<fcntl.h>` for `::open()`.
- `import.cpp` — add `<iomanip>` for `std::setprecision`.
- `snmpd/collector.h`, `snmpd/mib.cpp` — add `<cstdint>` for
  `uint8_t`/`uint16_t`/`uint32_t`/`uint64_t`.

### Fixed — language / standards issues
- `cli/args.cpp`, `lib/stack.cpp` — wrap raw `std::stoul` /
  `std::stoi` to throw `Exception` via `ERR2` instead of leaking
  `std::invalid_argument`/`std::out_of_range` (continuation of
  0.3.0 Util::toUInt fix).
- `run_net.h`, `run_jail.h`, `run_gui.h`, `run_services.h`,
  `pfctl_ops.h` — replace `const class Spec &spec` in-namespace
  forward declarations with proper `#include "spec.h"`. The
  in-namespace form silently created `RunNet::Spec` etc. instead
  of referencing the global `::Spec`.
- `lib/spec.h` + `lib/spec.cpp` — add `Spec` copy constructor
  and copy-assignment with deep-copy of 13 `unique_ptr` members.
  Required by `preprocess()` and `mergeSpecs()`. Previously
  silently relied on compiler-specific copy-elision behaviour.
- `lib/spec.h` — add missing `RestartPolicy` struct + `unique_ptr`
  member that were referenced in the parser but never declared.
- `lib/spec.cpp` — include `servicesAutoStart` field in copy
  constructor (was silently defaulted to `true` on copy).
- `ctx.h`, `gui_registry.h` — move `FwUsers` / `FwSlots` /
  `GuiRegistry` default constructors from `private` to `public`.
  FreeBSD 15.0 libc++ (clang 19) enforces that `std::make_unique`
  requires a public constructor.
- `lib/stack.cpp`, `lib/vm_spec.cpp` — fix yaml-cpp temp-ref
  binding (`auto &x = node["key"]`) → `auto x = ...`.
- `ipfw_ops.cpp` — remove explicit `op->ctxid = 0`. The `ctxid`
  field only exists in FreeBSD 15.0+ `ip_fw3_opheader`; callers
  already zero the struct with `memset`.
- `daemon/auth.cpp`, `daemon/routes.cpp`, `daemon/server.cpp` —
  define `CPPHTTPLIB_OPENSSL_SUPPORT` before `#include <httplib.h>`
  in every translation unit that uses httplib (ODR violation
  otherwise — different `httplib::Server` layout).
- `daemon/auth.h` — change forward declaration of `httplib::Request`
  from `class` to `struct` (`-Wmismatched-tags`).
- `run_gui.cpp` — guard `X11Ops::getResolution()` call with
  `#ifdef HAVE_X11` (was unconditional but `x11_ops.cpp` only
  compiles with `WITH_X11`).
- `cli/args.cpp` — remove `const` from scalar return type
  (`-Wignored-qualifiers`).
- `lib/spec.cpp` — add braces around ambiguous `if ... ERR ...` /
  `for` block (`-Wmisleading-indentation`).

### Fixed — linker
- `Makefile` — add `-lnetgraph` (NgMkSockNode etc.), `-lmd`
  (SHA256_Data), `-lpthread` (std::thread) to base `LIBS`. These
  are transitively required by always-compiled lib/ files.

### Fixed — tests
- `tests/functional/crate_info_test` — change shebang from
  `#!/bin/sh` to `#!/usr/bin/env atf-sh`. ATF shell functions
  (`atf_test_case`, `atf_check`) require the atf-sh interpreter;
  plain `sh` produced no ATF protocol output and kyua reported
  "broken: Invalid header for test case list".

### Removed — dead / non-functional code
- `RunNet::setupPfAnchor()` — never called; superseded by
  `PfctlOps::loadContainerPolicy()` introduced in 0.3.0.
- `PfctlOps::addNatRule()`, `PfctlOps::addRdrRule()`,
  `IpfwOps::addNatForJail()`, `IpfwOps::addPortForward()` — never
  called.
- `MacOps::nativeAddRule()` / `nativeRemoveRule()` ioctl path (79
  lines): `MAC_BSDEXTENDED_ADD_RULE` / `_REMOVE_RULE` are not
  defined in any public FreeBSD header, and `/dev/ugidfw` does
  not exist on stock FreeBSD. The `ugidfw(8)` command fallback
  is preserved and is the correct interface.
- `lib/stack.cpp::updateStackDns()` — defined but never called.
- `lib/clean.cpp::getRunningJailJids()`, `pidAlive()` — defined
  but never called.
- Duplicate `fwSlotSize` / `fwRuleRangeOutBase` statics in
  `lib/run.cpp` — single source of truth is `run_net.cpp`.

### Verification
- 39/39 non-FreeBSD files pass `-Wall -Wextra -Werror=reorder
  -Werror=return-type -Werror=mismatched-tags`.
- 16 FreeBSD-only files compile on FreeBSD CI (require
  `<sys/jail.h>`, `<libzfs.h>`, `<libpfctl.h>`, etc.).
- 82/82 kyua unit tests pass on both Linux (libatf) and FreeBSD.

---

## [0.3.1] — 2026-04-19

### Fixed
- **Build error in full `gmake crate`**: `const class Spec &spec`
  forward declarations inside `RunNet`, `RunJail`, `RunGui`,
  `RunServices` namespaces created `RunNet::Spec` (etc.) instead of
  referencing the global `::Spec`, causing "member access into
  incomplete type" errors. Replaced with proper `#include "spec.h"`
  in all five headers (`run_net.h`, `run_jail.h`, `run_gui.h`,
  `run_services.h`, `pfctl_ops.h`). This bug was hidden by the old
  CI (which compiled only 5 files) and surfaced once the new
  `freebsd-build.yml` ran the full `gmake crate`.

---

## [0.3.0] — 2026-04-19

### Added
- **Per-container firewall policy** — full IPv4+IPv6 support:
  - IPv6 outbound rules consolidated into `RunNet::setupFirewallRules()`
    (previously inline in `run.cpp`).
  - IPv6 inbound port forwarding via `ipfw fwd` (global IPv6 addresses,
    no NAT needed).
  - Unified cleanup lambda handles both IPv4 and IPv6 rule deletion.
- **`PfctlOps::loadContainerPolicy()`** — single authoritative place to
  build per-container pf rules from `spec.firewallPolicy`, with dual
  IPv4/IPv6 output.
- **Neighbor-safe firewall operations**:
  - `pfctl -s Anchors` probe on first use — `WARN` if
    `anchor "crate/*"` is missing from `/etc/pf.conf`.
  - `ipfw nat N show` probe before `configureNat()` — `WARN` on
    collision with other jail managers.
  - `CRATE_IPFW_RULE_BASE_IN`, `CRATE_IPFW_RULE_BASE_OUT`,
    `CRATE_IPFW_SLOT_SIZE` environment variables override the default
    ipfw rule ranges (10000 / 50000 / 10) so operators can avoid
    collisions with bastille/appjail/custom rulesets.
  - `PfLock` RAII (`O_EXLOCK` on `/var/run/crate/pfctl.lock`) serializes
    concurrent pfctl operations from parallel `crate run` processes.
- **CI workflows**:
  - `linux-unit.yml` — ~30 s unit-test job on `ubuntu-latest` using
    `kyua` + `libatf-dev` from Ubuntu universe.
  - `freebsd-build-lite.yml` — fast smoke check on feature branches.
  - `freebsd-build.yml` — full gated build (matrix 14.2 + 15.0) on
    master / PRs / weekly cron, with artifact upload.
- `make test-unit` target — runs `kyua test unit` (skips FreeBSD-only
  `functional/crate_info_test`), enabling local Linux development.

### Changed
- **`Util::toUInt()`** now wraps `std::stoul` and converts
  `std::invalid_argument` / `std::out_of_range` into the project's
  `Exception` via `ERR2`. No more raw stdlib exceptions leaking from
  YAML config parsing.
- Applied the same wrapping idiom across **9 additional call sites**:
  `cli/args.cpp` (logs/stop/restart timeout args), `lib/stack.cpp`
  `parseCidr()`, `lib/net.cpp` netmask, `lib/run_net.cpp` epair+CIDR,
  `lib/run_gui.cpp` resolution, `lib/lifecycle.cpp` rctl output,
  `snmpd/main.cpp` `-i interval`, `lib/spec.cpp` `children_max`,
  `lib/ctx.cpp` pid-file reader.
- `PfctlOps::flushRules()` and `IpfwOps::deleteNat()` now emit `WARN`
  on failure instead of silently swallowing exceptions.

### Removed
- Dead code: `RunNet::setupPfAnchor()` (never called, superseded by
  inline code in `run.cpp` which is now in `PfctlOps::loadContainerPolicy`).
- Dead code: `PfctlOps::addNatRule()`, `PfctlOps::addRdrRule()` — never
  called from anywhere in the tree.
- Dead code: `IpfwOps::addNatForJail()`, `IpfwOps::addPortForward()` —
  never called from anywhere in the tree.
- Duplicate `fwSlotSize` / `fwRuleRangeOutBase` statics in `run.cpp`
  (single source of truth is now `run_net.cpp`, configurable via env).

### Fixed
- Failing ATF tests `parsePortRange_invalid_throws`,
  `toUInt_empty_throws`, `toUInt_negative_throws`,
  `toUInt_trailing_chars_throws` (expected `std::runtime_error` but
  received `std::invalid_argument` from unwrapped `stoul`).

---

## [0.2.5] — 2026-03-07

### Added
- **Native FreeBSD API wrappers** — replace fork+exec shell commands with
  direct library calls where available:
  - `lib/jail_query.{cpp,h}` — libjail `jailparam_*` API replaces `jls(8)` parsing
  - `lib/zfs_ops.{cpp,h}` — libzfs/libzfs_core replaces `zfs(8)` commands
  - `lib/ifconfig_ops.{cpp,h}` — libifconfig replaces `ifconfig(8)` commands
  - `lib/pfctl_ops.{cpp,h}` — libpfctl replaces `pfctl(8)` commands
  - `lib/mac_ops.{cpp,h}` — ugidfw ioctl + `sysctlbyname()` replaces `ugidfw(8)`
  - `lib/ipfw_ops.{cpp,h}` — ipfw wrapper (native `IP_FW3` planned)
  - `lib/capsicum_ops.{cpp,h}` — libcasper for `cap_enter()`, `cap_dns`, `cap_syslog`
  - `lib/netgraph_ops.{cpp,h}` — `PF_NETGRAPH` socket replaces `ngctl(8)`
  - `lib/nv_protocol.{cpp,h}` — libnv nvlist IPC over Unix socket
  - `lib/vm_spec.{cpp,h}` — YAML parsing for `type: vm` (bhyve) spec
  - `lib/vm_run.{cpp,h}` — libvirt bhyve driver for VM lifecycle
  - `lib/vnc_server.{cpp,h}` — libvncserver embedded VNC (replaces x11vnc fork)
  - `lib/x11_ops.{cpp,h}` — libX11/XRandR for display management
  - `lib/drm_session.{cpp,h}` — libseat for DRM session without suid
- `JailExec` namespace — `jail_attach()` with automatic `jexec(8)` fallback
- Compile-time feature flags: `HAVE_LIBZFS`, `HAVE_LIBIFCONFIG`,
  `HAVE_LIBPFCTL`, `HAVE_CAPSICUM`, `WITH_LIBVIRT`, `WITH_LIBVNCSERVER`,
  `WITH_X11`, `WITH_LIBSEAT`
- All wrappers fall back to shell commands when compiled without optional flags

### Changed
- `list.cpp` — use `JailQuery::getAllJails()` instead of `jls -N` parsing
- `info.cpp` — use `JailQuery` for jail lookup + `JailExec` for in-jail commands
- `console.cpp` — use `JailQuery` for container resolution
- `clean.cpp` — use `JailQuery::getAllJails()` for running jail enumeration
- `export.cpp` — use `JailQuery` for container resolution
- `run.cpp` — use `JailQuery`, `JailExec`, `ZfsOps`, `MacOps` throughout
- `run_jail.cpp` — use `ZfsOps::jailDataset()`/`unjailDataset()`
- `run_net.cpp` — use `IfconfigOps`, `NetgraphOps`, `PfctlOps`
- `snapshot.cpp` — use `ZfsOps` for all ZFS snapshot operations
- `util.cpp` — delegate `isZfsEncrypted()`/`isZfsKeyLoaded()` to `ZfsOps`
- Makefile updated with optional library flags and P2-P4 source files

---

## [0.2.4] — 2026-03-07

### Fixed
- `spec.cpp` — remove dead `listOrScalarOnly()` call before `ERR` in pkg/add handler
- `run_gui.cpp` — X11 shared mode security warning now respects `logProgress` flag
  and no longer produces double output
- `config.cpp` — silent `catch(...)` blocks now emit `WARN()` messages for
  config parsing errors (system config, drop-in fragments, user config)

### Added
- `snmpd/mib.cpp` — AgentX stub warning at startup

---

## [0.2.3] — 2026-03-06

### Added
- `--var KEY=VALUE` command-line substitution for spec variables
- Healthcheck support (`healthcheck:` spec section) with configurable
  retries, interval, timeout, and start period
- `depends:` spec section for container dependency ordering
- `crate stack` command for multi-container orchestration
- Healthcheck runtime — background monitoring, retry reporting, service-only
  crate health loop
- Enhanced `crate list` with ports, mounts, and healthcheck columns
- URL fetch support for remote crate archives
- `base_container:` spec section for ZFS-clone-based container templates
- jailrun (hyphatech) comparison analysis in `docs/research/`

### Fixed
- Healthcheck retry counter off-by-one
- Timeout enforcement missing on healthcheck commands
- SIGINT handler typo in service-only crate run loop

### Changed
- Comparison docs moved to `docs/research/`

---

## [0.2.2] — 2026-03-05

### Added
- **Networking expansion** (7 phases):
  - Bridge mode with DHCP and static IP (Phase 1)
  - Static MAC address generation and VLAN support (Phase 2)
  - Passthrough mode for direct NIC assignment (Phase 3)
  - Netgraph mode with ng_bridge + eiface (Phase 4)
  - IPv6 SLAAC and static IPv6 support (Phase 5)
  - Multiple interfaces via `extra[]` config (Phase 6)
  - System config defaults and network mode templates (Phase 7)
- Named networks in system config `/usr/local/etc/crate.conf`
- `/usr/local/etc/crate.d/` drop-in config fragment support
- `loader.conf` tunable comment for VNET/VIMAGE sysctl
- Comprehensive `TODO-IMPROVEMENTS.md`

### Changed
- README.md and README_UK.md fully rewritten
- crate.5 manpage updated with new networking modes
- Docs: compatibility section — FreeBSD 13.0+ supported

---

## [0.2.1] — 2026-03-04

### Added
- **crate-snmpd** — AgentX SNMP subagent with CRATE-MIB (F3)
- **crate-hub** — multi-host aggregator dashboard skeleton (F4)
- **crated** — REST API daemon skeleton (F1)
- **libcrate.a** — extracted shared library from monolithic binary (F0)
- GUI session manager for multi-container display switching
  - GPU headless mode, 7 GUI mode example configs
- `gui` command (11th subcommand)

### Fixed
- 9 bugs in GUI manager — security, correctness, reliability
- 6 issues in GPU headless mode
- Duplicated jail/networking code removed, uses RunNet/RunJail modules
- Export/import commands wired into build and dispatch
- License corrected: ISC → BSD 3-Clause in docs

---

## [0.2.0] — 2026-03-03

### Added
- **Phase 1**: IPC controls, RCTL resource limits, `crate validate` command
- **Phase 2**: ZFS snapshots, encrypted containers, DNS filtering,
  security hardening
- **Phase 3**: COW filesystem (ZFS + unionfs), templates, X11 isolation
  (shared/nested/headless/gpu), D-Bus isolation, managed services, socket proxy
- **Phase 4**: PF firewall anchors, Capsicum/MAC stubs, template merging,
  clipboard proxy, terminal isolation
- **Phase 5**: FreeBSD 15.0 compatibility — version-mismatch detection
- **Phase 6**: Code cleanup, pkgbase support, dynamic ipfw rule allocation
- `list`, `info`, `clean`, `console`, `export`, `import` commands
- IPv6 pass-through networking
- Security hardening — securelevel, children.max, cpuset
- UX improvements — `NO_COLOR`, `--version`, shell completions
- Modularized `run.cpp` into `run_net.cpp`, `run_jail.cpp`, `run_gui.cpp`,
  `run_services.cpp`
- 3-tier config: system → drop-in → user YAML

---

## [0.1.x] — 2024–2025 (pre-fork history)

### Added
- Core jail containerization with `jail_setv()` / `jail_remove()`
- VNET networking with epair + ipfw NAT
- Crate archive format (tar.xz with `+CRATE.SPEC`)
- Variable substitution in scripts (`$HOME`, `$USER`)
- Examples: qbittorrent, qbittorrent+tor
- GitHub Actions CI for FreeBSD build testing
- FreeBSD 15.0 jail descriptor API (`JAIL_OWN_DESC`)

### Security
- Command injection hardening — exec-based process execution
- USER env spoofing prevention — `getpwuid(getuid())`
- Directory traversal validation for shared dirs/files
- RAII resource cleanup (`RunAtEnd`, `UniqueFd`)
- SIGINT/SIGTERM signal handling for clean jail shutdown
- Unpredictable jail directory names (random hex)

### Fixed
- Build fix for FreeBSD 11.3 (`_WITH_GETLINE`)
- `sys/jail.h` C++ safety with `extern "C"` wrapper
- Resource leaks — RAII popen, strdup in mount, pointer in ctx
- Base.txz URL for releases vs snapshots
