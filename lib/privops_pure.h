// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for the privileged-operations contract — the verbs
// that crated will eventually accept from a non-setuid `crate(1)`
// over the existing control-socket plane (see daemon/control_socket_pure.h).
//
// 0.9.0 is the first release of the rootless track (TODO,
// "Rootless containers"). The track removes the setuid root bit
// from `crate(1)` and delegates privileged operations to a daemon
// (`crated`) running as root.
//
// This release does NOT change behaviour. It only declares the
// contract:
//
//   - the enum of verbs the daemon must support
//   - per-verb request structs (concrete fields, no shell-strings)
//   - per-verb validators (`validate(req) -> "" | reason`)
//
// Subsequent 0.9.x releases will:
//   - add wire-format parsers (JSON over the existing control socket)
//   - add daemon-side dispatch + handler functions, one verb per
//     release, starting with the simplest (set_rctl) and ending
//     with the broadest (create_jail)
//   - wire `crate(1)` to dispatch to crated, behind an opt-in
//     setting, so legacy setuid deployments keep working during
//     the transition
//   - flip the default in 0.9.9, remove the setuid bit in 1.0.0
//
// Why a pure-types module first:
//   - committing the verb set up-front means the wire format,
//     daemon handlers, and crate(1) callers can be developed
//     against a frozen contract instead of chasing a moving target
//   - per-verb validators run on BOTH sides — the caller validates
//     before sending (fail fast, clean error messages), the daemon
//     re-validates on receive (defence in depth — never trust the
//     caller's input even if the caller is our own binary; future
//     callers may include third-party tooling)
//   - the validators are hard-link-tested at the pure-module level
//     so the security boundary stays covered as crated grows
//
// Naming: a "PrivOp" is one privileged action, named with a verb
// (CreateJail, MountNullfs, ...). Each verb has a request struct
// (e.g. `CreateJailReq`) holding the inputs the daemon needs, and
// a free function `validate(req)` returning "" on success or a
// human-readable reason. We do NOT define response structs in this
// release — the response shape is wire-format territory and lands
// with the JSON parsers in 0.9.1.
//

#include "passwd_pure.h"   // 1.1.78: JailDisplayEnv

#include <cstdint>
#include <functional>   // 1.1.173: CpuRepinOps
#include <set>      // 1.1.140: CPU lists
#include <string>
#include <vector>

namespace PrivOpsPure {

// 1.1.100: FreeBSD's JAIL_MAX (sys/jail.h). jids only grow until a
// reboot, so a busy host passes 65535 — the bound the jid validators
// and the jid owner registry's parser used to have (a later jail then
// failed every jid verb, and its registry row stopped crated from
// starting again). Shared by every jid check of the privops layer.
constexpr unsigned kMaxJid = 999999;
// "" when 1 <= jid <= kMaxJid, else "jid: out of range (1..999999)".
std::string validateJid(unsigned jid);

// --- Verb taxonomy ---

// One value per privileged operation. The set is closed: the
// daemon refuses any verb not in this list. New verbs require
// adding here, adding a request struct, adding a validator, and
// adding a handler in the daemon — four-step intentional surface
// growth, not "any operation crated can do".
enum class Verb {
  Unknown = 0,

  // Lifecycle of the jail itself (jail(8), jail.conf rules).
  CreateJail,
  DestroyJail,

  // Filesystem mounts inside a jail's chroot prefix.
  // Today implemented inline in lib/run.cpp via mount(8); the
  // rootless refactor moves these to a daemon RPC so an unprivileged
  // crate(1) can request them.
  MountNullfs,
  UnmountNullfs,

  // RCTL accounting and limits. The set/get split mirrors `rctl
  // -a` (add) and `rctl -u` (usage dump).
  SetRctl,
  ClearRctl,

  // ZFS dataset attachment to a jail. `zfs jail <jid> <dataset>`.
  AttachZfs,
  DetachZfs,

  // VNET interface configuration: epair pair creation, bridge
  // membership, IP/IPv6 assignment.
  ConfigureIface,
  TeardownIface,

  // Firewall rule injection. Today crate(1) writes to /etc/pf.conf
  // fragments and runs pfctl(8) directly; rootless moves this to
  // crated which validates each rule before applying.
  AddPfRule,
  RemovePfRule,
  AddIpfwRule,
  RemoveIpfwRule,

  // 0.9.23: atomic host-side iface ops needed by `crate run`'s
  // setupBridgeEpair flow. The 0.9.0 ConfigureIface verb is the
  // composite "move + config + bridge attach" path; these atomic
  // verbs are the host-side primitives operators chain manually
  // when they need finer control. Targets the `IfconfigOps::setUp`
  // and `IfconfigOps::disableOffload` call sites in lib/run_net.cpp.
  SetIfaceUp,
  DisableIfaceOffload,

  // 0.9.24: bridge membership ops. Symmetric pair around
  // IfconfigOps::bridgeAddMember / bridgeDelMember. The 0.9.6
  // composite ConfigureIface verb embeds bridgeAddMember when
  // its `bridge` field is non-empty, but only for the
  // computed-pair-A pattern (epair host-side). These atomic
  // verbs target run_net.cpp's setupBridgeEpair (add) and
  // destroyBridgeEpair (del) where the iface to attach is
  // operator-supplied directly.
  BridgeAddMember,
  BridgeDelMember,

  // 0.9.25: set host-side IPv4 address on a non-jail iface.
  // Wraps IfconfigOps::setInetAddr (three-arg primitive:
  // iface + addr + prefixLen). Targets the run_net.cpp
  // createEpair flow where the host-side epair-A end gets a
  // /31 IP after the jail-side epair-B is moved into the jail.
  SetIfaceInetAddr,

  // 0.9.26: create epair pair. First response-data verb —
  // returns the kernel-assigned A/B iface names. Wraps
  // IfconfigOps::createEpair() (no inputs; output is a pair
  // of strings). Targets run_net.cpp::createEpair (line 117)
  // and setupBridgeEpair (line 396) where the existing code
  // unpacks `auto epairPair = IfconfigOps::createEpair();`.
  CreateEpair,

  // 1.1.39: make sure the caller's per-user runtime root
  // (/var/run/crate/<uid>, RuntimePathsPure::perUserRoot) exists and
  // is owned by the caller. crate(1) needs it before its first
  // privileged call (jail directory, lease file, spec registry), and
  // the parent is root-owned, so only the daemon can create it. The
  // uid is the peer's (getpeereid), never a request field.
  EnsureUserRoot,

  // 0.9.28: per-loginclass RCTL rules. Wraps
  // `rctl -a loginclass:crate-<uid>:KEY:deny=VAL` semantics
  // (PerUserRctlPure::loginclassName generates the loginclass).
  // The set_rctl verb (0.9.0) is jail-scoped; this is the
  // umbrella variant that aggregates resource use across all
  // of a single operator's jails — alice can't exceed her
  // total memoryuse cap regardless of how many jails she
  // spawns.
  SetLoginclassRctl,
  ClearLoginclassRctl,

  // 1.0.5: reclaim a host iface from a jail's vnet (inverse of the
  // ConfigureIface-move path). Wraps `ifconfig <iface> -vnet <jail>`.
  // Targets the run_net.cpp::reclaimPassthroughInterface call site
  // where a passthrough interface is moved back to the host before
  // the jail is destroyed.
  ReclaimIfaceFromVnet,

  // 1.1.0: flush a pf anchor. Symmetric companion to AddPfRule
  // (0.9.0). Targets the run.cpp jail-teardown path where
  // PfctlOps::flushRules is called to clear the per-jail anchor.
  FlushPfAnchor,

  // 1.1.1: first read-side verb that returns command output.
  // `rctl -u jail:<name>` is privileged on FreeBSD; rootless
  // `crate inspect` previously swallowed the failure via
  // try/catch and silently dropped the RCTL section. This
  // verb hands the read to crated and returns the textual
  // output for client-side parsing via InspectPure.
  QueryJailRctl,

  // 1.1.8: configure an ipfw NAT instance.
  // `ipfw nat <number> config <body>` — body holds the
  // `redirect_port` rules and other NAT instance settings.
  // Sibling to AddIpfwRule (which handles `ipfw add ...`);
  // needed because lib/run_net.cpp's auto-fw setup creates a
  // NAT instance before adding rules that point to it.
  ConfigureIpfwNat,

  // 1.1.9: bind a jail's processes to a CPU set.
  // Wraps `cpuset -l <cpuset> -j <jid>`. Targets the
  // `crate run` path's `spec.cpuset` application (lib/run.cpp).
  // No teardown verb — cpuset binding evaporates with the
  // jail (destroyJail handles the rest).
  SetJailCpuset,

  // 1.1.10: apply a devfs ruleset to a jail's /dev mount.
  // Runs `devfs -m <mount> ruleset <N>` followed by
  // `devfs -m <mount> rule applyset` (the two are paired —
  // setting the ruleset is meaningless without applyset).
  // Targets terminal isolation in lib/run.cpp.
  ApplyDevfsRuleset,

  // 1.1.10 (same release): add a `path <P> unhide` devfs rule
  // to a jail's /dev mount, then applyset. Used by the GUI
  // auto-unhide path in lib/run.cpp that exposes /dev/dri/* for
  // GPU-accelerated jails. Restricted to `unhide` action to
  // keep the attack surface narrow — `hide`, `unhide`,
  // `mode`, `group`, `user` are the only devfs rule actions,
  // and only `unhide` has a sensible privops use case.
  AddDevfsUnhideRule,

  // 1.1.11: send a signal to all processes in a jail.
  // Wraps `jexec <jid> /bin/kill -<signal> -1`. Targets the
  // graceful-stop path in lib/lifecycle.cpp (SIGTERM then
  // SIGKILL). The signal name is whitelisted. Without this,
  // rootless `crate stop` can't signal jail processes and
  // always falls through to the full stop-timeout + forced
  // destroy_jail.
  SignalJail,

  // 1.1.40: execute a command inside a jail on the caller's behalf.
  // The one verb a rootless `crate run` cannot do without: every
  // in-jail step (lo0 setup, pw useradd, service start, the container
  // command itself) is a jail_attach(2) + exec, and jail_attach needs
  // root. Only the libnv transport carries it — the caller's
  // stdin/stdout/stderr travel as nvlist descriptors and the daemon
  // hands back a process descriptor (pdfork) the client waits on, so
  // no daemon thread is pinned for the lifetime of the command and the
  // command dies with the client (last pd reference closed → SIGKILL).
  // Authz is strict: the jid must be registered to the caller
  // (no bootstrap concession — exec as root into an unregistered jail
  // is the one thing the registry exists to prevent).
  ExecInJail,

  // 1.1.41: the last three host-side primitives `crate run` still
  // called directly under rootless. All host-global (no tenant target
  // the daemon can resolve), gated by privops-group membership like
  // set_iface_up / create_epair.
  SetIfaceMac,      // ifconfig <iface> ether <mac>   (host-side static-mac)
  DeleteIpfwNat,    // ipfw nat <n> delete            (auto-fw teardown)
  CreateBridge,     // ifconfig bridge<N> create + up (auto_create_bridge)

  // 1.1.57: shared firewall state for NAT / bridge mode under rootless —
  // the per-jail ipfw rule slot and the net.inet(6).ip(6).forwarding
  // refcount that root-mode crate keeps in /var/run/crate/ctx-*. The
  // daemon owns the registry (lib/fw_lease_registry.h), keys it by jid
  // (reconciled against live jails, released by destroy_jail) and flips
  // the sysctls itself on the first / last user. jid-gated.
  AcquireFwLease,
  ReleaseFwLease,

  // 1.1.62: fill a PRIVATE devfs ruleset for one jail and apply it to
  // the jail's /dev mount in one round trip: `devfs rule -s N delset`
  // (a stale set with the same number from an old run), `devfs rule -s
  // N add <rulespec>` for each rule, `devfs -m <mount> ruleset N`,
  // `devfs -m <mount> rule applyset`. The rulespec grammar is closed
  // (validateDevfsRuleSpec): "hide", "include <n>", "path <glob>
  // unhide" — the three shapes lib/devices_pure.cpp emits. Path-scoped
  // by mount_path like apply_devfs_ruleset. Replaces the per-pattern
  // add_devfs_unhide_rule calls of `crate run`, which added rules to
  // whatever ruleset the mount happened to have (none, or a shared
  // stock one).
  ApplyDevfsRules,

  // 1.1.63: mount a tmpfs at a path inside a jail (spec `tmpfs:`).
  // Optional size (digits + k/m/g), uid/gid (decimal) and mode (octal)
  // travel as strings and are passed to nmount(2) as tmpfs options.
  // Path-scoped by `target` like unmount_nullfs; the unmount at
  // teardown is unmount_nullfs itself (unmount(2) on the target).
  MountTmpfs,

  // 1.1.76: mount a devfs at a jail's /dev (MNT_IGNORE). Rootless `crate
  // run` called nmount(2) for it directly — EPERM for a non-root caller.
  // The target must end in "/dev"; path-scoped by `target` like
  // mount_tmpfs. The mount starts with no ruleset (the host's view, but
  // with the host's node permissions — what /dev itself gives the
  // caller); apply_devfs_rules narrows it next, before the jail exists.
  // The unmount at teardown is unmount_nullfs.
  MountDevfs,

  // 1.1.121 (TODO §1 HIGH): the ipfw rules of a jail's firewall slot,
  // composed by crated (lib/ipfw_jail_pure) from what the run asks for —
  // NAT mode (its epair, forwarded ports, outbound flags, IPv6) or a
  // bridge jail on the network pool (its address) — and owned by the
  // jail's fw lease: release_fw_lease, destroy_jail and the reconcile of
  // a dead jail remove them, and the shared outbound NAT comes and goes
  // with its first and last user. Replaces add_ipfw_rule /
  // configure_ipfw_nat, which a per-user caller no longer gets.
  // jid-gated strictly, and the epair must be the caller's.
  SetJailFw,

  // 1.1.122 (TODO §1 HIGH): the jail's pf anchor crate/<jail>, composed
  // by crated (AutoFwPure::composeJailAnchor) from values — the bridge
  // jail's pool address (SNAT), the NAT-mode epair (NAT66 + rdr6) and
  // the `firewall:` policy on the jail's host-side interfaces — and kept
  // with the jail's fw lease, which flushes it. Replaces add_pf_rule /
  // remove_pf_rule, whose free-form text a per-user caller no longer
  // gets. jid-gated strictly; every interface named must be the
  // caller's epair half.
  SetJailPf,
};

// Returns the verb's canonical wire-format token (lowercase, no
// underscores in the public name? — actually we use snake_case to
// match the existing /api/v1/ control-plane convention). E.g.
// CreateJail -> "create_jail". Returns "unknown" for Verb::Unknown
// or any unhandled value.
const char *verbName(Verb v);

// Reverse of verbName(). Returns Verb::Unknown for any unknown
// token. Case-sensitive: wire format is canonical lowercase.
Verb parseVerb(const std::string &name);

// --- Per-verb request structs ---

struct CreateJailReq {
  std::string name;            // jail name (alnum + ._-, <=64 chars)
  std::string path;            // absolute jail prefix path
  std::string hostname;        // jail hostname (RFC 1123-ish)
  bool        vnet = false;    // allocate vnet (vs. inherit host stack)
  std::string parameters;      // optional jail.conf fragment, validated separately
};

struct DestroyJailReq {
  std::string name;            // jail name
  bool        force = false;   // jail -R semantics: kill running processes
};

struct MountNullfsReq {
  std::string source;          // absolute host path (must exist, no `..`)
  std::string target;          // absolute target path under the jail prefix
  bool        readOnly = true; // default RO; spec must explicitly opt into RW
};

struct UnmountNullfsReq {
  std::string target;          // absolute target path
  bool        force = false;   // umount -f
};

struct SetRctlReq {
  long        jid = -1;        // jail ID, must be >= 1
  std::string key;              // RCTL resource key (validated via RetunePure)
  std::string rawValue;         // value (validated via RetunePure)
};

struct ClearRctlReq {
  long        jid = -1;
  std::string key;
};

struct AttachZfsReq {
  long        jid = -1;
  std::string dataset;          // pool/path/...
};

struct DetachZfsReq {
  long        jid = -1;
  std::string dataset;
};

struct ConfigureIfaceReq {
  long        jid = -1;          // target jail (epair B half goes inside)
  std::string ifname;            // interface name in jail (e.g. "epair0b")
  std::string bridge;             // bridge to attach the host-side half to
  std::string ipv4Cidr;           // optional, may be empty
  std::string ipv6Cidr;           // optional, may be empty
  std::string macAddr;            // optional explicit MAC, may be empty
};

struct TeardownIfaceReq {
  std::string ifname;             // host-side epair name to destroy
};

struct AddPfRuleReq {
  std::string anchor;              // pf anchor name (validated like pool name)
  std::string ruleText;             // rule body — validated to be one line, no shell metas
};

struct RemovePfRuleReq {
  std::string anchor;
  std::string ruleText;             // exact-match removal
};

struct AddIpfwRuleReq {
  unsigned    set = 0;              // ipfw set 0..31
  unsigned    number = 0;           // rule number 1..65534
  std::string action;                // "allow", "deny", "skipto", "nat", ...
  std::string body;                  // remainder of the rule, validated
};

struct RemoveIpfwRuleReq {
  unsigned    set = 0;
  unsigned    number = 0;
};

// 0.9.23: atomic single-iface ops.
struct SetIfaceUpReq {
  std::string ifname;
};

struct DisableIfaceOffloadReq {
  std::string ifname;
};

// 0.9.24: bridge membership ops. Both validate via existing
// validateIfaceName for both `bridge` and `member` fields.
struct BridgeAddMemberReq {
  std::string bridge;   // bridge interface name (e.g. "bridge0")
  std::string member;   // member interface name (e.g. "epair0a")
};

struct BridgeDelMemberReq {
  std::string bridge;
  std::string member;
};

// 0.9.25: set host-side IPv4 address on a non-jail iface.
struct SetIfaceInetAddrReq {
  std::string ifname;
  std::string addr;       // IPv4 address (no /prefix here; bare addr)
  unsigned    prefixLen = 32;  // 0..32 (0..128 with inet6)
  // 1.1.57: `inet6: true` makes `addr` an IPv6 address (NAT mode's
  // host-side epair address was the last ifconfig run directly).
  bool        inet6 = false;
};

// 0.9.26: create epair pair — the kernel picks the next free unit
// number (epair<N>a / epair<N>b).
struct CreateEpairReq {
  // 1.1.150: the pid of the `crate run` the pair is for: once that
  // process is gone and no jail has the pair, crated may destroy it
  // (EpairRunPure). 0, or not sent (an older crate(1)): it stays until
  // teardown_iface.
  unsigned runPid = 0;
};

// 1.1.39: no request fields — the target uid is the connection's
// peer uid.
struct EnsureUserRootReq {
};

// 0.9.28: per-loginclass RCTL rules. Loginclass is the umbrella
// "crate-<uid>" generated by PerUserRctlPure; key + value
// validate via the same RetunePure whitelist as SetRctl.
struct SetLoginclassRctlReq {
  std::string loginclass;   // e.g. "crate-1000"
  std::string key;           // RCTL key (validated via RetunePure)
  std::string rawValue;      // value (validated via RetunePure)
};

struct ClearLoginclassRctlReq {
  std::string loginclass;
  std::string key;
};

// 1.0.5: reclaim a host iface from a jail's vnet. Inverse of
// the ConfigureIface "move" path. Inputs are validated like
// ifname (no shell metachars) and a jail name (same charset
// as PoolPure::validatePoolName).
struct ReclaimIfaceFromVnetReq {
  std::string ifname;      // host iface currently inside the jail
  std::string jailName;    // jail that holds the iface
};

// 1.1.0: flush a pf anchor. Anchor is validated like
// PoolPure::validatePoolName (slashes allowed for "crate/<jail>"
// nested form).
struct FlushPfAnchorReq {
  std::string anchor;
};

// 1.1.1: query RCTL usage for a running jail by jid.
struct QueryJailRctlReq {
  unsigned jid = 0;          // jail id (validated 1..kMaxJid)
  // 1.1.41: false (default) -> `rctl -u jail:<name>` (usage counters,
  // what inspect/top read); true -> `rctl -h jail:<name>` (the rules
  // that apply, what `crate info` prints). Optional on the wire.
  bool     limits = false;
  // 1.1.175: with `limits`, the rules with their amounts in full
  // (`rctl jail:<name>`) — what `crate stats` and crate run's exit reason
  // count with. `rctl -h` rounds: "977K" for 1000000, "1.0G" for
  // 1127000000. Optional on the wire; a crated before 1.1.175 does not
  // know it and answers as for `limits` alone.
  bool     exact = false;
};

// 1.1.41: host-side MAC change. `mac` is required here (the empty =
// "kernel-assigned" meaning validateMacAddress allows makes no sense
// for an explicit set).
struct SetIfaceMacReq {
  std::string ifname;
  std::string mac;
};

// 1.1.41: delete an ipfw NAT instance (inverse of ConfigureIpfwNat).
struct DeleteIpfwNatReq {
  unsigned number = 0;       // 1..65534
};

// 1.1.41: create a bridge interface and bring it up. The name must be
// a cloner name (`bridge<N>`) — that is what `ifconfig <name> create`
// understands and what a spec's `auto_create_bridge` can ask for.
struct CreateBridgeReq {
  std::string name;
  // 1.1.82: also give the new bridge the gateway address of the
  // DAEMON's network_pool (crate.yml) — the caller names no address.
  bool poolGateway = false;
};

// 1.1.57: shared firewall state (see Verb::AcquireFwLease). `slot` asks
// for an ipfw rule slot (NAT mode); fwd4 / fwd6 take a reference on the
// forwarding sysctls. Idempotent per jid.
struct AcquireFwLeaseReq {
  unsigned jid = 0;
  bool slot = false;
  bool fwd4 = false;
  bool fwd6 = false;
  // 1.1.85: a reference on the two bridge pfil sysctls. The daemon takes
  // it only when ITS crate.yml has firewall_bridge_pfil: true; otherwise
  // the field is ignored and the caller finds the sysctls as they were.
  bool bridgePfil = false;
};

struct ReleaseFwLeaseReq {
  unsigned jid = 0;
};

// 1.1.121: set_jail_fw (see Verb::SetJailFw).
struct SetJailFwReq {
  unsigned jid = 0;
  std::string kind;        // "nat" | "bridge"
  std::string epair;       // nat: the host-side half (epair<N>a) — the jail's address is its peer's
  std::string jailIp;      // bridge: the jail's address on the network pool
  std::string inbound;     // nat: forwarded ports, IpfwJailPure::formatPortMaps form
  bool outbound = false;   // nat: the jail may go out (through the shared NAT)
  bool outDns = false;
  bool outHost = false;
  bool outLan = false;
  bool noWan = false;      // 1.1.149: outbound without `wan`; "no" for the crate(1) that does not send it
  bool ipv6 = false;       // nat: the epair's IPv6 pair is configured
};

// 1.1.122: set_jail_pf (see Verb::SetJailPf). Lists travel comma-
// separated. The anchor is crated's: crate/<kernel name of jid>.
struct SetJailPfReq {
  unsigned jid = 0;
  std::string snatIp;       // bridge jail on the network pool: its IPv4 (SNAT)
  std::string nat66Epair;   // NAT mode with ipv6: the host-side half epair<N>a
  bool nat66Out = false;    // ... the nat line (outbound)
  // 1.1.177: where that line translates to — "" anywhere (wan and lan in
  // the jail's `outbound:`; all a crate before 1.1.177 asks for), "lan"
  // the host's IPv6 network alone, "wan" anywhere but it. crated finds
  // the network itself. A crated before 1.1.177 does not know the field
  // and translates to anywhere.
  std::string nat66To;
  std::string rdr6;         // ... forwarded ports, IpfwJailPure::formatPortMaps form
  std::string ifaces;       // the policy's host-side interfaces (epair<N>a,...)
  std::string blockIp;      // the policy's block-ip CIDRs
  std::string allowTcp;     // the policy's allowed ports
  std::string allowUdp;
  std::string policyDefault;   // "block" | "allow"; "" = no policy
  bool dhcp = false;        // the jail renews a DHCP lease through one of them
};

// 1.1.62: apply_devfs_rules (see Verb::ApplyDevfsRules). `rules` travels
// as "argc" + "rule0".."rule<argc-1>" string fields, like exec_in_jail's
// argv. Each rule is one devfs rulespec without the leading "add".
struct ApplyDevfsRulesReq {
  std::string              mountPath;
  unsigned                 ruleset = 0;    // 1..65535
  std::vector<std::string> rules;
};
constexpr unsigned kApplyDevfsRulesMaxRules = 128;

// 1.1.63: mount_tmpfs. Optional fields are "" when absent.
struct MountTmpfsReq {
  std::string target;   // absolute mount point under the jail prefix
  std::string size;     // "512m"; "" = no limit
  std::string uid;      // decimal; "" = root
  std::string gid;      // decimal; "" = wheel
  std::string mode;     // octal "01777" / "0700"; "" = tmpfs default
};

// 1.1.76: mount_devfs.
struct MountDevfsReq {
  std::string target;   // absolute "<jail>/dev"
};

// 1.1.62: one devfs rulespec: "hide" | "include <1..65535>" |
// "path <glob> unhide" (glob: alnum . _ - / *, no leading slash,
// <=256 chars). "" when valid, otherwise the reason.
// 1.1.86: classVocabularyOnly restricts a `path <glob> unhide` rule to
// the globs crate(1) emits (DevicesPure::allowedUnhideGlobs); default
// off keeps the shape-only grammar for root callers.
std::string validateDevfsRuleSpec(const std::string &rule, bool classVocabularyOnly = false);

// 1.1.8: configure an ipfw NAT instance. The `config` field is
// the textual body following `ipfw nat <number> config` — e.g.
// "ip 192.168.1.1" or "redirect_port tcp 10.0.0.1:80 192.168.1.1:80".
// Validated like validateRuleText (no newlines, no shell metas).
struct ConfigureIpfwNatReq {
  unsigned    number = 0;     // NAT instance 1..65534
  std::string config;
};

// 1.1.9: bind a jail's processes to a CPU set. `cpuset` is the
// cpuset(1) list syntax — comma-separated cpu IDs and ranges
// (e.g., "0-3", "0,2,4-7"). Validated charset is digits, comma,
// hyphen only.
struct SetJailCpusetReq {
  unsigned    jid = 0;
  std::string cpuset;
};

// 1.1.10: apply a devfs(8) ruleset to a jail's /dev mount.
// `mountPath` is the absolute path of the jail's /dev mount;
// `ruleset` is the numeric ruleset identifier (1..65535).
struct ApplyDevfsRulesetReq {
  std::string mountPath;
  unsigned    ruleset = 0;
};

// 1.1.10: add a `path <P> unhide` rule to a jail's devfs mount,
// then `rule applyset`. The path pattern is validated for the
// limited charset devfs(8) actually accepts in a `path` glob —
// alnum, dot, slash, hyphen, underscore, asterisk.
struct AddDevfsUnhideRuleReq {
  std::string mountPath;
  std::string pathPattern;     // e.g. "dri" or "dri/*"
};

// 1.1.11: send a signal to every process in a jail. `signal` is
// the bare signal name (no "SIG" prefix, no number) and is
// whitelisted to the set crate's lifecycle path actually uses.
struct SignalJailReq {
  unsigned    jid = 0;
  std::string signal;          // "TERM", "KILL", "HUP", "INT"
};
// 1.1.80: the number of a signal validateSignalJail accepts (the same on
// FreeBSD and Linux: 15, 9, 1, 2); 0 for any other name.
int signalNumber(const std::string &name);

// 1.1.40: exec_in_jail. `argv[0]` is the absolute path of the program
// INSIDE the jail (no PATH search — the daemon execve()s it after
// jail_attach). `user` is the jail-side account to switch to after
// attaching ("" or "root" = stay root); it is resolved against the
// jail's own passwd. `term` is the only environment the caller may
// pass through (the daemon builds a minimal env: PATH, HOME, USER,
// LOGNAME, SHELL, and TERM when given). On the wire argv travels as
// "argc" + "argv0".."argv<N-1>" string fields, since both transports
// are flat string maps.
// 1.1.78: `term` is no longer the only one — `lang` (a locale name) and
// the jail's own display variables (`display`, `xauthority`,
// `wayland_display`, `xdg_runtime_dir`) may come too, each checked for
// shape (PasswdPure::validLocaleName / validateJailDisplayEnv). The
// names are fixed: a caller still cannot set an arbitrary variable.
struct ExecInJailReq {
  unsigned                 jid = 0;
  std::string              user;
  std::vector<std::string> argv;
  std::string              term;
  std::string              lang;
  PasswdPure::JailDisplayEnv display;
};

// Bounds for exec_in_jail argv (shared by parsers and validator).
constexpr unsigned kExecInJailMaxArgs      = 256;
constexpr size_t   kExecInJailMaxArgvBytes = 65536;   // sum of all args

// --- Per-verb validators ---
//
// Each `validate*(req)` returns "" on success, otherwise a one-line
// human-readable reason. Validators are deterministic and have no
// side effects (no syscalls, no logging) so they can be called
// from both `crate(1)` (pre-flight) and `crated` (post-receive)
// with identical results.

// 1.1.86: perUser narrows the jail-parameter whitelist (rejects
// allow.mount*, enforce_statfs=0) for an unprivileged caller.
// 1.1.126 (the privops audit): the devfs rulesets a per-user caller may
// apply (apply_devfs_ruleset) or include (apply_devfs_rules "include N"):
// crated.conf rootless.devfs_rulesets, 4 (devfsrules_jail) by default. Any
// number was taken: an operator's set that unhides disks, or one that
// does not exist — an empty set that hides nothing. "" or the reason.
std::string devfsRulesetRefusal(unsigned ruleset, const std::vector<unsigned> &allowed);
std::string devfsIncludesRefusal(const std::vector<std::string> &rules,
                                 const std::vector<unsigned> &allowed);

// 1.1.126: children.max a per-user caller's jail may have (nesting, not
// a jail factory)
constexpr unsigned kPerUserMaxChildren = 16;
bool allDigitsName(const std::string &s);
std::string validateCreateJail(const CreateJailReq &r, bool perUser = false);
// 1.1.35: create_jail `parameters` whitelist. Whitespace-separated
// key=value tokens; key must be one of allow.raw_sockets,
// allow.socket_af, allow.sysvipc, allow.mount, allow.mount.zfs,
// allow.quotas, allow.set_hostname, allow.chflags, allow.mlock
// (0/1/true/false), enforce_statfs (0..2), securelevel (-1..3),
// children.max (unsigned). Everything else jail(8) understands —
// exec.* host hooks, mount.fstab, devfs_ruleset, ip4.addr, name=,
// path=, vnet — is rejected. Empty is allowed. Called by
// validateCreateJail; exposed for tests. 1.1.86: perUser rejects
// allow.mount / allow.mount.zfs / enforce_statfs=0.
std::string validateJailParameters(const std::string &parameters, bool perUser = false);
// 1.1.139: the largest children.max in create_jail `parameters` (0 when
// none, or none is a number). A process that enters a child jail is held
// by the child's rctl rules only (kern_rctl.c rctl_proc_ucred_changed
// links the rules of its own jail), so a jail capped by crated.conf
// rctl_umbrella has no children.
unsigned long childrenMaxOf(const std::string &parameters);
std::string validateDestroyJail(const DestroyJailReq &r);
std::string validateMountNullfs(const MountNullfsReq &r);
std::string validateUnmountNullfs(const UnmountNullfsReq &r);
std::string validateSetRctl(const SetRctlReq &r);
std::string validateClearRctl(const ClearRctlReq &r);
std::string validateAttachZfs(const AttachZfsReq &r);
std::string validateDetachZfs(const DetachZfsReq &r);
// 1.1.135: `perUser` — an epair half a per-user caller moves into a jail
// is the b half. The a half stays on the host, where the epair quota
// (IfaceOwnerRegistry::pairsOwnedBy) finds the pair: with the a half in a
// jail the registry took the pair for gone and stopped counting it.
std::string validateConfigureIface(const ConfigureIfaceReq &r, bool perUser = false);
std::string validateTeardownIface(const TeardownIfaceReq &r);
std::string validateAddPfRule(const AddPfRuleReq &r);
std::string validateRemovePfRule(const RemovePfRuleReq &r);
std::string validateAddIpfwRule(const AddIpfwRuleReq &r);
std::string validateRemoveIpfwRule(const RemoveIpfwRuleReq &r);
std::string validateSetIfaceUp(const SetIfaceUpReq &r);
std::string validateDisableIfaceOffload(const DisableIfaceOffloadReq &r);
std::string validateBridgeAddMember(const BridgeAddMemberReq &r);
std::string validateBridgeDelMember(const BridgeDelMemberReq &r);
// 1.1.86: perUser requires the point-to-point prefix (/31, or /126 for
// inet6) crate puts on an epair host end — a broad prefix hijacks host
// routing.
std::string validateSetIfaceInetAddr(const SetIfaceInetAddrReq &r, bool perUser = false);
// 1.1.128: "" when `addr` is the address crate numbers epair half
// `ifname` with (RunPure::epairIp4 / epairIp6), else why not.
std::string epairOwnAddressRefusal(const std::string &ifname, const std::string &addr, bool inet6);
std::string validateCreateEpair(const CreateEpairReq &r);
std::string validateEnsureUserRoot(const EnsureUserRootReq &r);
std::string validateSetLoginclassRctl(const SetLoginclassRctlReq &r);
std::string validateClearLoginclassRctl(const ClearLoginclassRctlReq &r);
std::string validateReclaimIfaceFromVnet(const ReclaimIfaceFromVnetReq &r);
std::string validateFlushPfAnchor(const FlushPfAnchorReq &r);
std::string validateQueryJailRctl(const QueryJailRctlReq &r);
std::string validateConfigureIpfwNat(const ConfigureIpfwNatReq &r);
std::string validateSetJailCpuset(const SetJailCpusetReq &r);
// 1.1.140: a cpuset(1) CPU list ("0-3", "0,2,4-7") as the CPU ids it
// names into `out`; "" or why it is not one. Stricter than cpuset(1)'s
// parselist, which takes an empty entry and makes nothing of a range
// that runs down: here each entry is N or N-M with N <= M, and every id
// is below kCpuIdLimit (CPU_SETSIZE on FreeBSD 14). What it takes,
// cpuset(1) reads as the same CPUs.
constexpr unsigned kCpuIdLimit = 1024;
std::string parseCpuList(const std::string &list, std::set<unsigned> &out);
// 1.1.140: `cpus` as a cpuset(1) list, ranges joined ("0-2,5"); "" for none.
std::string formatCpuList(const std::set<unsigned> &cpus);
// 1.1.140: crated.conf rootless.cpuset — "" when every CPU of `asked` is
// in `allowed`, else the refusal of a per-user caller's set_jail_cpuset
// naming the ones that are not.
std::string cpusetRefusal(const std::set<unsigned> &asked, const std::set<unsigned> &allowed);

// --- 1.1.173: rootless.cpuset on a jail that is already there ---
//
// crated set a per-user caller's jail's CPUs at create_jail only: a jail
// made before the list was set, or under another list before a restart,
// kept what it had. crated now goes over such jails when it starts.

// The CPUs a jail on `current` goes to under the list `allowed`: none
// (empty) when it is within the list already — what its owner narrowed it
// to stays — or when there is no list; what it has of the list, when it
// has any; the whole list otherwise.
std::set<unsigned> repinTarget(const std::set<unsigned> &current, const std::set<unsigned> &allowed);

// What the move is made of (crated: cpuset_setaffinity(2) on the jail's
// root set and on a process, the processes whose jail it is). The setters
// answer 0 or an errno.
struct CpuRepinOps {
  std::function<int(const std::set<unsigned> &cpus)> setJail;
  std::function<std::vector<int>()> pids;
  std::function<bool(int pid, std::set<unsigned> &cpus)> procCpus;   // false: the process is gone
  std::function<int(int pid, const std::set<unsigned> &cpus)> setProc;
};
struct CpuRepin {
  std::set<unsigned> target;   // empty: nothing to do
  std::set<unsigned> now;      // the jail's CPUs after it
  bool done = false;           // the jail is on `target`
  unsigned rebound = 0;        // processes bound elsewhere that were put on `target`
  int err = 0;                 // the errno of what refused, when not done
};
// Puts the jail on repinTarget(). The kernel refuses a root set that
// leaves a thread bound to none of its CPUs (EDEADLK, kern_cpuset.c
// cpuset_testupdate) — a process that bound itself, as a jail's root may
// within its jail's CPUs. Then: the root set takes the target's CPUs
// beside its own, each process bound outside the target is bound to the
// target, and the root set is cut to the target; again for a process
// forked meanwhile or one with threads bound apart, kRepinTries times. Not done after that (a cpuset of
// the jail's own making, a child jail): the jail is on `now`, which is
// what it had, with the target's CPUs when the target had others.
constexpr unsigned kRepinTries = 3;
CpuRepin repinJail(const std::set<unsigned> &current, const std::set<unsigned> &allowed, const CpuRepinOps &ops);
// A line of crated's log for it, "" when there was nothing to do; `why`
// is strerror of CpuRepin::err.
std::string repinNote(const std::string &jail, unsigned jid, uint32_t uid, const std::set<unsigned> &current,
                      const std::set<unsigned> &allowed, const CpuRepin &r, const std::string &why);
std::string validateApplyDevfsRuleset(const ApplyDevfsRulesetReq &r);
std::string validateAddDevfsUnhideRule(const AddDevfsUnhideRuleReq &r);
std::string validateSignalJail(const SignalJailReq &r);
std::string validateExecInJail(const ExecInJailReq &r);

// 1.1.101: what the exec_in_jail child writes to the caller's stderr
// when execve(2) fails, as jexec(8) does on root's path — the child used
// to _exit(127) silently, so `crate console web /bin/nosuch` under
// rootless just returned 1. A string literal per errno, so the child
// (forked from the multi-threaded crated) needs no allocation or locale
// to print it; other values give "cannot execute".
const char *execFailureText(int err);
// "crate: <argv0>: " — built by the parent before the fork.
std::string execFailurePrefix(const std::string &argv0);
// 1.1.132: the line the child writes when it cannot enter the jail —
// "crate: cannot enter jail <jid>\n", or with `traceCtl` the reason that
// tracing could not be turned off for it first (procctl answers EBUSY
// while the process is being traced or ktraced: crated itself is).
// Built by the parent before the fork.
std::string enterJailFailure(unsigned jid, bool traceCtl);
// 1.1.133: `perUser` — the privops audit of 1.1.126. if_bridge hands a
// frame addressed to any member's own MAC to that member's host input
// instead of forwarding it, and drops one that comes FROM such a MAC
// ("we sent it"): a tenant's host-side epair half with the router's MAC
// cut the router off for everyone on a shared bridge (another jail's
// MAC, that jail). A per-user caller sets a MAC on its epair a halves
// only, and only one of the shape crate's static-mac gives them
// (RunNet::generateStaticMac: 58:9c:fc:xx:xx:xa). The jail-side half is
// the jail's root's anyway (PRIV_NET_SETLLADDR in a vnet jail).
std::string validateSetIfaceMac(const SetIfaceMacReq &r, bool perUser = false);

// 1.1.133: "aa:bb:cc:dd:ee:ff" in lower case from either separator and
// any case; "" when `mac` is not six hex octets.
std::string normalizeMac(const std::string &mac);

// 1.1.133: a station a bridge has learned: `ifconfig <bridge> addr` gives
// one line per entry, "<mac> Vlan<N> <member> <expire> flags=...".
struct LearnedMac {
  std::string bridge;
  std::string mac;      // normalized
  std::string member;
};
std::vector<LearnedMac> parseBridgeAddrs(const std::string &bridge, const std::string &ifconfigAddrOutput);

// 1.1.133: why `mac` may not go on `ifname` for a per-user caller: it is
// the MAC of another interface of the host (`hostMacs`: name, MAC) or a
// bridge has learned it on another member. "" when it is free.
std::string macInUseRefusal(const std::string &ifname, const std::string &mac,
                            const std::vector<std::pair<std::string, std::string>> &hostMacs,
                            const std::vector<LearnedMac> &learned);
std::string validateDeleteIpfwNat(const DeleteIpfwNatReq &r);
std::string validateCreateBridge(const CreateBridgeReq &r);
std::string validateAcquireFwLease(const AcquireFwLeaseReq &r);
std::string validateReleaseFwLease(const ReleaseFwLeaseReq &r);
std::string validateSetJailFw(const SetJailFwReq &r);   // 1.1.121
std::string validateSetJailPf(const SetJailPfReq &r);   // 1.1.122
// 1.1.122: set_jail_pf's comma lists ("" = none). "" or the error.
std::string splitPfList(const std::string &csv, std::vector<std::string> &out);
std::string parsePfPorts(const std::string &csv, std::vector<unsigned> &out);
std::string validateApplyDevfsRules(const ApplyDevfsRulesReq &r);   // 1.1.62
std::string validateMountTmpfs(const MountTmpfsReq &r);             // 1.1.63
std::string validateMountDevfs(const MountDevfsReq &r);             // 1.1.76

// --- Field-level validators (exposed for tests + reuse) ---
//
// These are the building blocks the per-verb validators compose
// against. Exposed because:
//   1. tests can lock down each rule individually
//   2. future verbs can reuse without copy-paste
//   3. the daemon's wire-parser (0.9.1) will reuse them on the
//      raw JSON fields before constructing request structs

// Jail name: alnum + ._-, <=64 chars, not "." or "..".
std::string validateJailName(const std::string &name);

// 1.1.40: jail-side account name for exec_in_jail: pw(8) charset
// (letter or underscore first, then alnum + ._-), <=32 chars. Empty
// is allowed (= root).
std::string validateJailUserName(const std::string &user);

// 1.1.40: TERM value for exec_in_jail: alnum + ._+-, <=64 chars.
// Empty is allowed (TERM not set in the child).
std::string validateTermName(const std::string &term);

// Hostname: RFC 1123-ish — labels of alnum + hyphen, dots between,
// total <=253 chars. Empty allowed (jail inherits parent host).
std::string validateHostname(const std::string &h);

// Absolute path: starts with /, no `..` segments, no shell metas,
// <=1024 chars.
std::string validateAbsolutePath(const std::string &p);

// ZFS dataset: alnum + ._-/, <=255 chars, no leading or doubled /,
// no shell metas. The pool prefix is operator-supplied so we don't
// hardcode it here; the daemon's per-user pool ACL gates access.
std::string validateZfsDataset(const std::string &ds);

// Interface name: <=15 chars (IFNAMSIZ - 1), alnum + ._-,
// non-empty.
std::string validateIfaceName(const std::string &name);

// MAC address: 6 hex octets separated by `:` or `-`. Empty allowed
// (caller may want kernel-assigned MAC). Multicast bit (0x01) in
// the first octet rejected as a foot-gun.
std::string validateMacAddress(const std::string &mac);

// IPv4 CIDR: dotted quad + /<0..32>. Empty allowed.
std::string validateIpv4Cidr(const std::string &cidr);

// IPv6 CIDR: colon-hex + /<0..128>. Empty allowed.
std::string validateIpv6Cidr(const std::string &cidr);

// Single line of pf or ipfw rule text: no newlines, no shell metas
// dangerous to fragments (`; \` ` $`), <=1024 chars.
std::string validateRuleText(const std::string &text);

// 1.1.72: add_pf_rule's text is a whole anchor — one rule per line, each
// held to validateRuleText; empty lines are fine, at most
// kPfRulesetMaxBytes in all.
constexpr size_t kPfRulesetMaxBytes = 32768;
std::string validatePfRuleset(const std::string &text);

// pf anchor name: alnum + ._-, <=64 chars (matches pool naming).
std::string validateAnchorName(const std::string &name);

// ipfw action keyword: closed set ("allow", "deny", "skipto",
// "nat", "fwd", "count", "check-state", "reset"). Case-sensitive.
std::string validateIpfwAction(const std::string &action);

} // namespace PrivOpsPure
