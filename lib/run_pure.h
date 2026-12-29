// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Tiny pure helpers extracted from lib/run.cpp and lib/run_net.cpp.
// Both are used by lots of jail-spawning code paths but are themselves
// simple string / env-var manipulations.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace RunPure {

// Render argv as a single shell-safe space-separated string.
// Used to log the original command line.
std::string argsToString(int argc, char **argv);

// Read CRATE_* env var, parse as unsigned, fall back to default on
// missing or unparseable value.
unsigned envOrDefault(const char *name, unsigned def);

// 1.1.22: validate a `cron/user` spec field before it is used to build
// the crontab path (`/var/cron/tabs/<user>`) and a `sh -c "chmod ...
// <user>"` string. Both are root-run in the setuid build, so an
// unvalidated value gives path traversal (`../../etc/cron.d/pwn`) and
// shell injection. Constrain to a POSIX-ish username: [A-Za-z0-9._-]
// (1.1.27: '.' allowed, as FreeBSD pw(8) does), 1..32 chars, no leading
// '-', not "."/"..". Empty is REJECTED (1.1.27) — the caller maps an
// empty spec value to the documented default "root" before calling.
// Returns "" on success.
std::string validateCronUser(const std::string &user);

// 1.1.33: `crate run -f <file>.crate` names the jail after the file STEM
// (Util::filePathToBareName). That name becomes the jail directory
// `jail-<name>-<hex>`, the network-lease key, and the kernel jail name, so
// it must obey the same rule as `--name` (WarmPure::validateJailName:
// [A-Za-z0-9._-], 1..NameLimits::kJailName, not "."/".."). It used to be
// taken unchecked: a stem over the limit or with a space / '+' / '@' /
// UTF-8 byte wrote a lease line the lease parser then refused, breaking
// every later `crate run`. Returns "" when the derived name is valid,
// otherwise a message telling the operator to rename the file.
std::string validateCrateFileJailName(const std::string &crateFile);

// 1.1.42: the kernel jail name `crate run` composes is
// "<name>_pid<pid of crate run>". The suffix is the one thing the
// daemon knows about a `crate run` it spawned (it has the child pid),
// so it finds the jail by it to record the owner. Both sides use these
// so the format cannot drift.
std::string jailXnamePidSuffix(long pid);
// 1.1.154: the kernel name of the jail of container `name` run by `pid`:
// "<name>_pid<pid>", with '_' for a '.' (`--warm-base … --name my.app`).
// In a jail's name '.' separates parent and child: the kernel looked for
// a jail "my" and refused.
std::string jailXname(const std::string &name, long pid);
bool jailXnameHasPid(const std::string &jailName, long pid);

// 1.1.142: `jail -f /dev/null -r|-R <target>` — remove a running jail by
// name or jid without reading /etc/jail.conf. Without -f, jail(8) -r
// loads it and stops a jail its name matches an entry of as that entry
// (usr.sbin/jail/state.c start_state, find_jail): the entry's
// exec.prestop / exec.poststop on the host, its mounts unmounted, its
// ip4.addr / ip6.addr taken off the host's interface. A tenant names its
// jails, so it could have the host run an operator's teardown. crate
// keeps nothing in jail.conf. `force`: -R (no stop.timeout grace).
std::vector<std::string> jailRemoveArgv(const std::string &target, bool force);

// 1.1.70: the container name a kernel jail name was composed from —
// "web_pid4242" -> "web". The spec registry, /var/run/crate/<name>.crate
// and the control socket's start all speak container names, while the
// kernel (and `crate list`) carry the pid suffix; `crate restart` and
// the daemons' restart looked the kernel name up in the registry and
// never found it. A name without a well-formed "_pid<digits>" tail is
// returned unchanged.
std::string containerNameOf(const std::string &jailName);

// 1.1.80: one line of `jls -n jid name path host.hostname ip4.addr` —
// space-separated key=value pairs, a value with spaces in double quotes
// — into the value of `key` ("" when the line has no such key). The
// jls(8) fallback of JailQuery read `jls -N`, whose first column is the
// jail's NAME: a named jail (every rootless one) parsed as jid 0 and
// was never found.
std::string jlsField(const std::string &line, const std::string &key);

// 1.1.82: `sh -c <this> sh <iface>` exits 0 when the interface has an
// IPv4 address. Shell built-ins and ifconfig(8) only: a crate's base has
// no grep.
std::string ifaceHasInet4Script();

// 1.1.72: the <N> of "<name>_pid<N>" (the last well-formed _pid suffix,
// as containerNameOf strips it); false when there is none. A pf anchor
// crate/<name>_pid<N> belongs to the `crate run` with pid N, and so does
// the jail of that name (root's jails are named so since 1.1.154).
bool jailXnamePid(const std::string &jailName, long &pidOut);

// 1.1.82: what `static-mac` hashes with the container's name: the
// interface's role. The main bridge interface keys as "epair0a" and the
// main netgraph one as "ngeth0" — the names a jail alone on the host
// gets, so the MAC such a jail had before stays; an extra interface
// keys as "extra<i>".
std::string staticMacKey(const std::string &mode, int extraIndex);

// 1.1.82: the VLAN interface crate creates in the jail for `vlan: <id>`
// on parentIface: "<parent>.<id>" (ifconfig(8)'s own notation), or
// "vlan<id>" when that would not fit an interface name.
std::string vlanIfaceName(const std::string &parentIface, int vlanId);
// 1.1.82: an interface name as rc.conf(5) spells it in ifconfig_<name>:
// what is not a letter or a digit becomes '_' ("epair0b.10" ->
// "epair0b_10") — a '.' there is a shell syntax error for every rc script.
std::string rcConfIfaceName(const std::string &iface);

// 1.1.82: the netgraph path of a crate bridge's eiface — the peer on
// the bridge's link2 hook. A path that ends in a hook takes no ':'.
std::string netgraphEifacePath(const std::string &bridgeNode);

// 1.1.74: the ng_bridge node of a netgraph-mode interface:
// "crate_br_<jid>_<seq>" — short enough for NG_NODESIZ (31 chars), only
// characters a netgraph name may hold, and unique per interface.
std::string netgraphBridgeNodeName(int jid, unsigned seq);
// 1.1.74: the node name from `ngctl show <path>` output ("  Name: ngeth0
// Type: eiface ..."); "" when there is none.
std::string ngctlShowName(const std::string &showOutput);
// 1.1.82: the interface name from an eiface's reply to `getifname`
// ("Args:\t\"ngeth0\""); "" when there is none. The node's NAME is not
// the interface's: with another node called ngeth0 around, the eiface
// stays <unnamed> while its interface is ngeth0 all the same.
std::string ngctlIfName(const std::string &msgReply);

// 1.1.83: a host that resolves through its own local_unbound has
// `nameserver 127.0.0.1` in resolv.conf — an address that means the jail
// itself once it is copied there. isLoopbackResolver tells that case;
// unboundForwarders reads the resolvers unbound forwards to (the
// `forward-addr:` lines of /var/unbound/forward.conf, IPv4 only, without
// an @port suffix), which the jail can reach through the NAT.
bool isLoopbackResolver(const std::string &nameserver);
std::vector<std::string> unboundForwarders(const std::string &forwardConf);

// 1.1.83: the address of the newest lease in dhclient's lease file
// (/var/db/dhclient.leases.<iface>: `fixed-address 10.0.3.15;` in the
// last block), "" when there is none.
std::string dhclientLeaseAddress(const std::string &leasesText);

// 1.1.83: the MAC in `ifconfig <iface>` output ("ether
// 52:54:00:aa:00:02"; not the "hwaddr" line), "" when there is none.
std::string ifconfigEther(const std::string &ifconfigOut);

// 1.1.70: the container name of a RUNNING jail, from its kernel name
// "<name>_pid<N>" (containerNameOf). A jail named by its jid ("12": root's
// up to 1.1.153, or when the name was taken) has it in its directory,
// "<root>/jail-<name>-<8 hex>"; so has one whose name has a '.', which the
// kernel name cannot hold (jailXname). Falls back to `jailName` when
// neither tells.
std::string containerNameOfJail(const std::string &jailName, const std::string &jailPath);

// 1.1.77: JailQuery::findContainer's choice among the running jails, so
// it can be tested. Only crate jails count (a bastille `web` is never a
// container). Exact kernel name first; then the container name, among
// the CALLER's jails only (root reaches another tenant's jail by its
// kernel name or jid, never because its own `web` is not running);
// then the jid. A jid and a container name that name different jails
// are ambiguous. index is -1 when nothing or more than one jail
// matches; matches says how many did.
struct JailRef {
  int jid = 0;
  std::string name;
  std::string path;
  bool dying = false;
};
struct ContainerChoice {
  int index = -1;
  unsigned matches = 0;
};
// anyOwner: the container name counts among every tenant's jails — for
// crated, which answers for its peers (euid 0 is not the caller there;
// the pool ACL judges the jail that was found).
// 1.1.103: `j` is container `name` of `ownerUid`: a crate jail of that
// owner (RuntimePathsPure::crateJailOwnerUid) whose container name is
// `name` (containerNameOfJail: the kernel name "<name>_pid<N>", or the
// jail directory for a jail named by its jid). `crate stack` matched "<name>_pid<N>" only: on such a host it
// found no member, and it matched every user's jails of that name.
bool jailIsContainer(const JailRef &j, const std::string &name, uint32_t ownerUid);
ContainerChoice chooseContainer(const std::vector<JailRef> &jails, const std::string &target,
                                uint32_t callerUid, bool anyOwner = false);

// 1.1.44: unit number of an epair half ("epair12a" -> 12). False when
// the name is not "epair<N>a|b" — the privops create_epair reply is
// data from another process and used to be substr()'d blindly.
bool epairUnit(const std::string &ifname, unsigned &unitOut);

// 1.1.83: the firewall that translates for a bridge jail on a
// network_pool: `configured` (firewall_backend of crate.yml) when it is
// "pf", "ipfw" or "none"; else pf when the kernel has it, else ipfw when
// the kernel has it, else "ipfw" for a run that may load it and "" for
// one that may not.
std::string autoFwBackend(const std::string &configured, bool pfPresent, bool ipfwPresent,
                          bool mayLoadIpfw);

// 1.1.83: does this jail need the host to route IPv4 — NAT mode, or a
// bridge jail that takes its address from a configured network_pool.
bool needsIp4Forwarding(bool natMode, bool bridgeIpAuto, bool poolConfigured);

// 1.1.44: NAT-mode IPv6 point-to-point address for epair pair `num`,
// idx 0 = host side, 1 = jail side. Each pair gets its own /126:
// <kNatUlaPrefix>::<0x100 + 4*num + 1 + idx>, with the offset spread over
// two hextets once it exceeds 0xffff (the old "100 + 2*num" layout put
// pairs n and n+1 into one /126 on two different host interfaces, and
// printed an invalid literal past 0xffff).
// 1.1.83: the prefix was "fd00:cra7:e" — not hexadecimal.
constexpr const char *kNatUlaPrefix = "fd00:c7a7:e";      // the /48 of NAT-mode jails
std::string epairIp6(unsigned num, unsigned idx);

// 1.1.121: the NAT-mode IPv4 /31 of epair pair `num` (lib/run_net.cpp's
// §19 layout: 10.0.0.0/8 from offset 100, idx 0 = host side, 1 = jail
// side), "" past the /8. crated derives a jail's address from its epair
// with it (set_jail_fw) instead of taking one from the request.
std::string epairIp4(unsigned num, unsigned idx);

// 1.1.64 (TODO §17.7, firejail --noroot): the jail account the container
// command runs as.
//
//   run/user absent  -> the operator's own account mirrored into the jail
//                       (same name, uid, gid — what crate always did);
//                       when the operator IS root the mirror would be root,
//                       so the dedicated unprivileged account `crate` is
//                       used instead (created in the jail if missing)
//   run/user: root   -> root inside the jail, explicit opt-in
//   run/user: <name> -> that jail account (a package's `www`, `git`, …,
//                       or one `crate create` / `crate run` creates)
struct RunUser {
  std::string name;
  bool root = false;        // runs as root inside the jail
  bool mirrored = false;    // the operator's own mirrored account
  bool dedicated = false;   // the built-in `crate` account (root operator, no run/user)
};
constexpr const char *kDedicatedRunUser = "crate";
RunUser effectiveRunUser(const std::string &specUser, const std::string &operatorName,
                         unsigned operatorUid);

// true when the account must exist in the jail's passwd before the
// command runs and crate has to make sure of it (not root, not the
// mirrored operator — createUserInJail covers that one).
bool runUserNeedsAccount(const RunUser &u);

// 1.1.71: the jail home the X cookie (.Xauthority / .ICEauthority) moves
// to for `u`, whose passwd home in the jail is `pwHome`; "" when it
// stays where the GUI set-up put it. Under a root `crate run` both copies
// land in the jail's /root (0600 root, /root 0700), which a dedicated or
// named run/user cannot read; root reads it there, and the mirrored
// operator's copy is already in their own home.
std::string runUserCookieHome(const RunUser &u, const std::string &pwHome);

// `run/user` value rule: "" (default), "root", or a pw(8)-style login
// name (letter or '_' first, then [A-Za-z0-9._-], <= 32 chars). Returns
// "" when acceptable, otherwise the reason.
std::string validateRunUser(const std::string &user);

// 1.1.65 (TODO §17.8, firejail --timeout): `run/timeout` — how long the
// container command may run. "90" / "90s" seconds, "15m" minutes, "2h"
// hours; 1 .. kRunTimeoutMax seconds. Returns "" and sets `secondsOut`,
// otherwise the reason ("" / "0" are rejected: omit the key instead).
constexpr unsigned kRunTimeoutMax = 30u * 24 * 3600;   // 30 days
std::string parseRunTimeout(const std::string &text, unsigned &secondsOut);

// The timeout(1) prefix that wraps the command inside the jail:
// `/usr/bin/timeout -k <kRunTimeoutKillAfter> <seconds>` — TERM at the
// deadline, KILL kRunTimeoutKillAfter seconds later. Empty when seconds
// is 0 (no timeout). timeout(1) is in FreeBSD base.
constexpr unsigned kRunTimeoutKillAfter = 10;
constexpr int kRunTimeoutExitCode = 124;   // timeout(1): the deadline was hit
std::vector<std::string> runTimeoutPrefix(unsigned seconds);

// true when `exitCode` of a command wrapped by runTimeoutPrefix(seconds)
// means the deadline fired (false without a timeout: 124 is then the
// program's own code). 1.1.158: `tookSeconds` — how long the command ran;
// a program that ends with 124 by itself does so before the deadline.
bool runTimedOut(unsigned seconds, int exitCode, double tookSeconds);

// 1.1.158: the exit code for a wait(2) status, as sh(1) and timeout(1)
// give it: 128 + N after signal N. `crate run` gave 1 for every signal.
int exitCodeOfWait(int waitStatus);

// --- 1.1.174: why the command ended ---
//
// The reason `crate run` gives (the exited status event, the end line of
// the console log). After any SIGKILL it said "possible OOM", and with an
// answer from rctl(8) "OOM: killed by RCTL (memoryuse=N)": memoryuse is in
// every answer, N was what the jail used after the process had died, and a
// deny rule kills nothing. It says what it can show.

// "SIGKILL" for 9; "" for a signal without a name here
std::string signalName(int sig);

// A process the kernel killed itself, as it logs it (kern_sig.c killproc:
// out of memory or swap, the CPU rlimit):
//   pid 1234 (stress), jid 7, uid 0, was killed: failed to reclaim memory
struct KernelKill {
  unsigned    pid = 0;
  std::string comm;
  std::string why;
};
// Those lines of the kernel's message buffer that are about the jail `jid`,
// in their order. A line may have a priority ("<3>") or a time before it.
std::vector<KernelKill> kernelKillsOf(const std::string &msgbuf, int jid);

// A sigkill rule of the jail whose resource is at or over its amount:
// "cputime:sigkill=2 is reached (it has used 3)", "" for none. `rules` is
// `rctl <subject>` or `rctl -h <subject>`, `usage` `rctl -u <subject>`.
// The use is the jail's now: for what does not fall back when a process
// dies (cputime, wallclock) that is the use the rule saw.
std::string sigkillRuleReached(const std::string &rules, const std::string &usage);

// What there is to show for a SIGKILL
struct ExitEvidence {
  std::vector<KernelKill> kernelKills;   // the kernel's lines about the jail since the command started
  std::string rctlRules;                 // "" when not read
  std::string rctlUsage;
};
// Killed by SIGKILL, or ended with 137 — what sh(1) and timeout(1) end
// with after a command of theirs was: only then is the evidence looked for
bool exitWantsEvidence(int waitStatus);
// "exited normally", "exited with code 3", "killed by SIGTERM", "killed by
// signal 33"; after a SIGKILL with evidence "killed by SIGKILL; the kernel
// killed pid 1234 (stress): failed to reclaim memory" or "...; the jail's
// rctl rule cputime:sigkill=2 is reached (it has used 3)".
std::string exitReasonOf(int waitStatus, const ExitEvidence &evidence);

// 1.1.106: the healthcheck. One probe is `/bin/sh -c <test>` behind
// runTimeoutPrefix(timeoutSec) — the bare `timeout N` before it had no
// -k, so a probe that ignored TERM held the check forever.
std::vector<std::string> healthcheckArgv(const std::string &test, unsigned timeoutSec);
// Consecutive failures that make the container unhealthy, at start-up and
// in the background monitor alike: `retries` (crate.5), at least 1. The
// start-up wait made retries+1 attempts and the monitor gave up after
// `retries`, so the same spec could be healthy at start and unhealthy in
// the monitor on the same probe results.
unsigned healthcheckFailureLimit(unsigned retries);

// 1.1.100: securelevel / children.max of a new jail. The spec's value
// wins; -1 there (auto) takes crate.yml's `securelevel` /
// `children_max` (1.1.46); -1 in both leaves the kernel's default.
int effectiveJailLimit(int specValue, int configValue);
// The jail(8) parameters for those two values: "securelevel=N" and
// "children.max=N" for each one >= 0, in that order. Used by both the
// privops create_jail `parameters` and the direct path's `jail -m`,
// which used to see the crate.yml defaults on the direct path only.
std::vector<std::string> jailLimitParams(int securelevel, int childrenMax);

// 1.1.101: what `crate console` runs in the jail. `cmd` are the words
// after the target, `rest` those after `--` (appended verbatim — they may
// start with a dash); with neither, a login shell of `user`
// (/usr/bin/login -f <user>). One argv element per word: nothing between
// crate and the jail splits a string again (jexec(8) execvp()s, crated's
// exec_in_jail execve()s).
std::vector<std::string> consoleArgv(const std::vector<std::string> &cmd,
                                     const std::vector<std::string> &rest,
                                     const std::string &user);

}
