// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Jail query and exec wrappers using libjail C API.
// Replaces jls(8) parsing with direct jailparam_* calls.
// JailExec provides jail_attach()-based exec with jexec(8) fallback.

#pragma once

#include <optional>
#include <string>
#include <vector>

namespace JailQuery {

struct JailInfo {
  int jid = 0;
  std::string name;
  // 1.1.129: the jail's tree as its owner reaches it on the host — a
  // per-user caller's jail runs from crated's root-only view of
  // /var/run/crate/<uid> (RuntimePathsPure::perUserView), and `path` is
  // its tree under /var/run/crate/<uid> (RuntimePathsPure::treePathOf).
  // kernelPath is the path the kernel has (where the jail's mounts are).
  std::string path;
  std::string kernelPath;
  std::string hostname;
  std::string ip4;
  bool dying = false;
};

// Query all jails visible to the current process.
// Filters to crate-managed jails if crateOnly is true (checks path prefix).
// 1.1.163: *complete is false when the jails could not be listed (the
// kernel refused the query and jls(8) failed too): the answer is then
// what was read so far, not "no jail runs". What deletes the leftovers
// of jails that are gone asks.
std::vector<JailInfo> getAllJails(bool crateOnly = false, bool *complete = nullptr);

// Lookup a specific jail by name (returns nullopt if not found).
std::optional<JailInfo> getJailByName(const std::string &name);

// Lookup a specific jail by JID (returns nullopt if not found).
std::optional<JailInfo> getJailByJid(int jid);

// 1.1.172: the interfaces on the host that are the jail's — the halves of
// its epairs that stayed here, by the label they got when the other half
// went into the jail (EpairRunPure::jailLabel). Nothing of the jail's is
// run or read for it. Empty for a jail with no epair (no network, the
// host's stack, netgraph, a passed-through interface), or one a crate
// before 1.1.172 started. Throws when ifconfig(8) cannot be run.
std::vector<std::string> hostIfacesOf(const JailInfo &jail);

// 1.1.141: the rctl(8) subject of the running jail `jid` — jail:<its
// name>, the key of its rules and usage in the kernel
// (RetunePure::jailSubjectOf); jail:<jid> when it is gone.
std::string rctlSubjectOfJid(int jid);

// 1.1.70: what an operator calls a container: the kernel jail name
// (`crate list`: "web_pid4242"), a jid, or the container name `crate run`
// was given ("web" — RunPure::containerNameOfJail: from the kernel name,
// or from the jail directory for a root-path jail the kernel names by
// its jid; dying jails are not considered for it). nullopt when nothing matches, or
// when the container name matches more than one running jail —
// *matches (optional) then says how many did. 1.1.77: crate jails only;
// the container name counts among the caller's (euid's) own jails only;
// a jid that names another jail than the container name is ambiguous
// (RunPure::chooseContainer).
// anyOwner: the container name counts among every tenant's jails. For
// crated only — it runs as root on behalf of its peers, so "the
// caller's own" would be root's; what the peer may reach is the pool
// ACL's to say, on the jail that was found.
std::optional<JailInfo> findContainer(const std::string &target, unsigned *matches = nullptr,
                                      bool anyOwner = false);

// Get a single string parameter from a jail identified by JID.
// Returns empty string on failure.
std::string getJailParam(int jid, const std::string &paramName);

// 1.1.151: the processes in the jail `jid` (not those of jails in it),
// from the kernel's process list; -1 when it cannot be read. To a caller
// that is not root the kernel may show only some of them.
int processCount(int jid);
// 1.1.173: their pids, the same way; none when the list cannot be read
std::vector<int> pidsOf(int jid);

// 1.1.114: the addresses of a jail's own interfaces — for a vnet jail they
// live in its network stack, where jls' ip4.addr never sees them: read by
// a child attached to the jail (getifaddrs(3); no program in the jail is
// needed). Loopback and IPv6 link-local addresses are left out. False
// when the jail could not be attached to.
bool jailAddresses(int jid, std::vector<std::string> &ipv4, std::vector<std::string> &ipv6);

// 0.8.32: getJidByName(name) deleted — was declared and defined
// since 0.2.5 but had zero callers (production paths use
// getJailByName(name)->jid instead, which gives the operator
// the full info struct in the same call). Audit confirmed nothing
// referenced it. The native ::jail_getid(3) call it wrapped is a
// one-liner anyway; if a future caller needs it, re-add then.

}

namespace JailExec {

// 1.1.132: jail_attach(2) for a forked child that has not exec'd yet and
// so still holds a copy of its parent's memory (crated's: other tenants'
// requests, the TLS key, the registries) and whatever descriptors it
// kept. jail_attach marks the process set-id-changed, and a jail's root
// may debug such processes of its jail (PRIV_DEBUG_SUGID is granted in a
// jail): between the attach and execve(2) — the jail's login class and
// passwd are read there, and getcap(3) / getpwnam(3) open
// /etc/login.conf.db and /etc/pwd.db whatever kind of file they are, so
// a FIFO there parks the child for as long as the jail's root likes —
// it could PT_ATTACH and read (PT_IO) or drive the child. Tracing is
// turned off first (procctl PROC_TRACE_CTL_DISABLE: a jail's root lacks
// PRIV_DEBUG_DENIED; core dumps are off with it), while the child is
// still outside the jail; the kernel turns it back on when execve
// succeeds — the program then running is the jail's to debug like any
// other of its processes. Async-signal-safe (two system calls).
enum class Attach { Ok, TraceCtlFailed, AttachFailed };
Attach attachUntraceable(int jid);

// Execute a command inside a jail.
// Primary: fork + jail_attach(jid) + execv.
// Fallback: fork + execv(jexec ...) if jail_attach fails.
// Returns raw wait status.
int execInJail(int jid, const std::vector<std::string> &argv,
               const std::string &user = "root",
               const std::string &what = "exec in jail");

// 1.1.111: execInJail with the command's stdin / stdout / stderr given
// (the console log's pipes or pseudo-terminal); `controllingTty` makes
// `outFd` — a pty slave — its controlling terminal, in a session of its
// own. The privops path passes the descriptors to crated as they are.
int execInJailStdio(int jid, const std::vector<std::string> &argv,
                    const std::string &user, const std::string &what,
                    int inFd, int outFd, int errFd, bool controllingTty);

// Execute a command inside a jail and capture stdout.
std::string execInJailGetOutput(int jid, const std::vector<std::string> &argv,
                                const std::string &user = "root",
                                const std::string &what = "exec in jail");

// Execute a command inside a jail, throwing on non-zero exit.
void execInJailChecked(int jid, const std::vector<std::string> &argv,
                       const std::string &user = "root",
                       const std::string &what = "exec in jail");

// 1.1.78: the jail's own display for everything this process runs in it
// from now on: `name` is DISPLAY, XAUTHORITY, WAYLAND_DISPLAY or
// XDG_RUNTIME_DIR (any other name is ignored), `value` the jail-side
// value. `crate run` calls it as its GUI setup settles each one, so
// services and hooks see the display the main command gets on its
// env(1) line. Both paths carry them: the in-process one in the
// command's environment, the rootless one in the exec_in_jail request.
void setJailDisplayVar(const std::string &name, const std::string &value);

// 1.1.80: send `sig` to every process of the jail: a child attaches to
// it (jail_attach) and calls kill(-1, sig), which inside a jail reaches
// the jail's processes and no others. Nothing of the jail is executed.
// `crate stop` and crated's signal_jail ran `jexec <jid> /bin/kill`: a
// crate's base is stripped down to what its command needs, /bin/kill is
// rarely in it, so the SIGTERM was never sent — every stop waited out
// its timeout and then killed the jail. Needs root. false when the jail
// could not be attached to or signalled; a jail with no process left is
// not a failure.
bool signalAll(int jid, int sig);

// 1.1.41: deliver `sig` (pdkill) to every in-jail command this process
// is currently waiting on through the exec_in_jail path. Those
// commands are crated's children, so a terminal SIGINT does not reach
// them on its own. Async-signal-safe (atomics + pdkill / kill). 1.1.105:
// on the in-process (root) path SIGTERM is passed to the command too (a
// terminal's SIGINT / SIGHUP reach it as our process group), and its
// wait is bounded the same way. After a
// forwarded signal the wait gives the command a short grace period
// and then returns a "killed by SIGTERM" status so the caller's
// teardown (rc.shutdown, destroy_jail) proceeds even if the command
// ignores the signal.
void forwardSignalToPrivopsChildren(int sig);

// 1.1.42: a long-running background process inside a jail (GUI
// compositor, wayvnc). stdin is /dev/null, stdout/stderr are inherited.
// Root path: fork + jail_attach + execv, handle = pid. Rootless path:
// exec_in_jail, handle = process descriptor (+ the pid the daemon
// reported). signalSpawned/waitSpawned hide the difference; wait closes
// the descriptor. spawnInJail throws on failure.
struct Spawned {
  pid_t pid = -1;
  int   pd  = -1;
  bool valid() const { return pid > 0; }
};
Spawned spawnInJail(int jid, const std::vector<std::string> &argv,
                    const std::string &user = "root",
                    const std::string &what = "spawn in jail");
void signalSpawned(const Spawned &s, int sig);
int  waitSpawned(Spawned &s);

}
