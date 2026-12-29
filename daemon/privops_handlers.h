// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Privileged-operations handlers for crated (rootless track,
// 0.9.2 onwards). Each release in 0.9.2..0.9.7 adds one verb's
// real handler; the rest fall back to the 501 Not Implemented
// path from PrivOpsWirePure::parseValidateAndDispatch.
//

#include "privops_pure.h"
#include "privops_wire_pure.h"

#include "../lib/privops_nv_pure.h"
#include "../lib/per_user_env_pure.h"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// 1.1.13: full type lives in lib/jid_owner_registry.h; the dispatcher
// only needs a pointer at this header level, so a forward decl avoids
// dragging the registry includes into every TU that #includes us.
class JidOwnerRegistry;
class IfaceOwnerRegistry;   // 1.1.43
class FwLeaseRegistry;      // 1.1.57

namespace Crated {

// Top-level dispatcher used by daemon/routes.cpp's handlePrivOp.
// Parses the body (via PrivOpsWirePure parsers), validates the
// request (via PrivOpsPure validators), then either:
//   - calls the real handler if one is wired for the verb, or
//   - falls back to PrivOpsWirePure::parseValidateAndDispatch
//     which returns 501 Not Implemented.
//
// As verbs land their real handlers, the switch in this dispatcher
// gains a case routing to the handler. Verbs without a handler
// stay on the 501 path until their release.
//
// 0.9.13: optional `operatorUid` parameter. When > 0 AND
// `rootlessPerUser` is on, the dispatcher appends a per-user
// audit line to /var/run/crate/<uid>/audit.log via
// `appendPerUserAuditLine`. The default uid=0 means "don't audit
// per-user" and preserves byte-identical 0.9.12 behaviour. The
// uid plumbing through cpp-httplib lands in 0.9.14 alongside the
// default flip; 0.9.13 wires the contract so test harnesses and
// the control_socket plane can drive it today.
//
// 1.1.143: the steps the libnv transport runs around a verb's handler
// run here too — the devfs ruleset claim of apply_devfs_rules (and its
// refusal of a set another uid's live jail uses), the owner registries,
// the firewall lease of a removed jail. The admin's HTTP path skipped
// them up to 1.1.142.
PrivOpsWirePure::DispatchResult dispatchPrivOp(PrivOpsPure::Verb v,
                                                const std::string &body,
                                                bool rootlessPerUser = false,
                                                uint32_t operatorUid = 0);

// 0.9.14: parallel dispatcher for the libnv transport. The verb
// is read from the FieldMap's "verb" key; per-verb fields come
// from the rest of the map. Same handler set as `dispatchPrivOp`,
// same audit hook, same DispatchResult shape (status + JSON body
// — body is wrapped into nvlist by the listener).
//
// Why a separate function instead of refactoring dispatchPrivOp:
// keeps the HTTP path byte-identical to 0.9.13 (zero risk to
// existing /api/v1/privops/:verb consumers) while adding the
// new transport. A future release can fold both into a single
// std::variant-based dispatch if the duplication becomes a
// real cost. 1.1.143: the steps around the handler are shared
// (privops_handlers.cpp AroundVerb); the per-verb switches are not.
// 1.1.40: the stdio descriptors an exec_in_jail request carried over
// the libnv socket (received by the listener).
// -1 = not supplied. The listener owns and closes them after dispatch;
// the handler only dup2()s them in the pdfork()ed child.
struct ExecIo {
  int stdinFd  = -1;
  int stdoutFd = -1;
  int stderrFd = -1;
};

// `io` / `procDescOut` (1.1.40) are only meaningful for exec_in_jail:
// the handler receives the caller's descriptors through `io` and, on
// 200, stores the pdfork() process descriptor in *procDescOut for the
// listener to move into the response nvlist. Every other verb ignores
// both; a null `io` makes exec_in_jail answer 400 (HTTP transport).
PrivOpsWirePure::DispatchResult dispatchPrivOpFromMap(
    const PrivOpsNvPure::FieldMap &m,
    bool rootlessPerUser = false,
    uint32_t operatorUid = 0,
    const ExecIo *io = nullptr,
    int *procDescOut = nullptr);

// --- Per-verb handlers ---
// Each takes an already-validated request struct and returns a
// DispatchResult{status, body}. The request struct fields are
// trusted by these handlers (the validator gate is upstream),
// but exec(8) failures, "jail not running", and similar runtime
// conditions become 4xx/5xx responses with structured error bodies.

// 0.9.2 — set RCTL limit on a running jail. Equivalent to what
// `crate retune --rctl KEY=VAL` does today, but reachable via the
// privops IPC. The pre-validated `key` is from RetunePure's
// whitelist; `rawValue` is operator-supplied (and validator-
// approved) — the handler passes both to rctl(8) via execv.
PrivOpsWirePure::DispatchResult handleSetRctl(const PrivOpsPure::SetRctlReq &r);

// 0.9.3 — clear an RCTL rule on a running jail.
// `rctl -r jail:<jid>:<key>:deny`. Equivalent to
// `crate retune --clear KEY`.
PrivOpsWirePure::DispatchResult handleClearRctl(const PrivOpsPure::ClearRctlReq &r);

// 0.9.4 — attach / detach a ZFS dataset to a running jail.
// `zfs jail <jid> <dataset>` / `zfs unjail <jid> <dataset>`.
// Reuses the existing ZfsOps::jailDataset / unjailDataset which
// pick libzfs when available and fall back to zfs(8) otherwise.
PrivOpsWirePure::DispatchResult handleAttachZfs(const PrivOpsPure::AttachZfsReq &r);
PrivOpsWirePure::DispatchResult handleDetachZfs(const PrivOpsPure::DetachZfsReq &r);

// 0.9.5 — nullfs mount / unmount. mount(2)/unmount(2) syscalls
// directly (mirroring lib/mount.cpp's nmount(2) iov pattern, but
// without the RAII unmount-on-destruct from the Mount class —
// privops mounts persist across handler returns, lifetime owned
// by the operator via paired unmount_nullfs calls).
// 1.1.126: uid / perUser — a per-user caller's rw share from a nosuid file system only,
// and not the unmount of its own root's nosuid mount
PrivOpsWirePure::DispatchResult handleMountNullfs(const PrivOpsPure::MountNullfsReq &r,
                                                  uint32_t uid = 0, bool perUser = false);
PrivOpsWirePure::DispatchResult handleUnmountNullfs(const PrivOpsPure::UnmountNullfsReq &r,
                                                    uint32_t uid = 0, bool perUser = false);

// 0.9.6 — VNET interface configuration / teardown.
//
// configure_iface assumes the iface (typically epair Nb) already
// exists on the host (operator created the epair pair via a
// separate ifconfig call). The handler:
//   1. moves ifname into the jail's vnet
//   2. inside the jail, sets ipv4/ipv6/mac (those that are non-empty)
//   3. inside the jail, brings the iface up
//   4. on the host side, attaches the pair-A half (computed from
//      the in-jail name when it follows the epair Nb pattern) to
//      the requested bridge
//
// teardown_iface destroys a host-side interface via
// IfconfigOps::destroyInterface. If the interface is still inside
// a jail, the destroy will fail; the operator should issue
// `ifconfig <iface> -vnet <jail>` first or rely on jail teardown
// to release the interface.
// 1.1.123: uid / perUser — a per-user caller's bridge is checked (setBridgeAllowList)
PrivOpsWirePure::DispatchResult handleConfigureIface(const PrivOpsPure::ConfigureIfaceReq &r,
                                                     uint32_t uid = 0, bool perUser = false);
PrivOpsWirePure::DispatchResult handleTeardownIface(const PrivOpsPure::TeardownIfaceReq &r);

// 0.9.7 — pf / ipfw firewall rules + jail lifecycle.
//
// add_pf_rule: load `ruleText` into the named anchor via
// PfctlOps::addRules (atomically replaces the anchor's existing
// rules). 1.1.72: ruleText is the anchor's whole ruleset, one rule
// per line (PrivOpsPure::validatePfRuleset); it was single-line
// before, which refused every ruleset crate(1) sends.
// remove_pf_rule: flushes the anchor entirely (pfctl has no
// per-rule removal primitive). The `ruleText` field is ignored
// but kept in the request for forward compat.
//
// add_ipfw_rule: `ipfw add <number> set <set> <action> <body>`.
// `set` is mandatory in the wire format; default 0 if the operator
// doesn't care about ipfw sets.
// remove_ipfw_rule: `ipfw delete <number>`. The `set` field is
// ignored at this layer (ipfw delete is set-agnostic by rule
// number).
//
// create_jail: `jail -c name=X path=Y host.hostname=H [vnet]
// [params...] persist`. Builds the jail; everything else
// (mount, ZFS attach, iface config) is the operator's
// responsibility via the other privops verbs.
// destroy_jail: `jail -r NAME` (or `jail -R NAME` if force=true).
PrivOpsWirePure::DispatchResult handleAddPfRule(const PrivOpsPure::AddPfRuleReq &r);
PrivOpsWirePure::DispatchResult handleRemovePfRule(const PrivOpsPure::RemovePfRuleReq &r);
PrivOpsWirePure::DispatchResult handleAddIpfwRule(const PrivOpsPure::AddIpfwRuleReq &r);
PrivOpsWirePure::DispatchResult handleRemoveIpfwRule(const PrivOpsPure::RemoveIpfwRuleReq &r);
PrivOpsWirePure::DispatchResult handleCreateJail(const PrivOpsPure::CreateJailReq &r);
PrivOpsWirePure::DispatchResult handleDestroyJail(const PrivOpsPure::DestroyJailReq &r);

// 0.9.23: atomic single-iface ops needed by setupBridgeEpair flow.
// Wrap IfconfigOps::setUp / disableOffload (which themselves use
// libifconfig with shell fallback). Both succeed silently on
// idempotent calls (already up / already disabled).
PrivOpsWirePure::DispatchResult handleSetIfaceUp(const PrivOpsPure::SetIfaceUpReq &r);
PrivOpsWirePure::DispatchResult handleDisableIfaceOffload(const PrivOpsPure::DisableIfaceOffloadReq &r);

// 0.9.24: bridge membership ops. Wraps
// IfconfigOps::bridgeAddMember / bridgeDelMember.
PrivOpsWirePure::DispatchResult handleBridgeAddMember(const PrivOpsPure::BridgeAddMemberReq &r,
                                                      uint32_t uid = 0, bool perUser = false);
PrivOpsWirePure::DispatchResult handleBridgeDelMember(const PrivOpsPure::BridgeDelMemberReq &r, bool perUser = false);   // 1.1.128

// 0.9.25: set host-side IPv4 address. Wraps
// IfconfigOps::setInetAddr (3-arg primitive: iface + addr + prefixLen).
PrivOpsWirePure::DispatchResult handleSetIfaceInetAddr(const PrivOpsPure::SetIfaceInetAddrReq &r);

// 0.9.26: create an epair pair via libifconfig (with shell
// fallback). The kernel assigns the next free unit number;
// the response body carries the assigned A/B iface names.
PrivOpsWirePure::DispatchResult handleCreateEpair(const PrivOpsPure::CreateEpairReq &r,
                                                  uint32_t uid = 0, bool perUser = false);   // 1.1.124

// 1.1.39: ensure_user_root — create + chown /var/run/crate/<uid> for
// the connection's peer uid. Takes the uid, not a request struct, so a
// client cannot ask for another user's root. uid 0 is refused (root
// uses the legacy tree).
PrivOpsWirePure::DispatchResult handleEnsureUserRoot(uint32_t peerUid);

// 0.9.28: per-loginclass RCTL umbrella ops. Wraps
// `rctl -a loginclass:<name>:<key>:deny=<value>` and
// `rctl -r loginclass:<name>:<key>:deny`. The set_rctl
// (0.9.0) verb is jail-scoped; this is the umbrella variant
// that aggregates resource use across all of one operator's
// jails.
PrivOpsWirePure::DispatchResult handleSetLoginclassRctl(const PrivOpsPure::SetLoginclassRctlReq &r);
PrivOpsWirePure::DispatchResult handleClearLoginclassRctl(const PrivOpsPure::ClearLoginclassRctlReq &r);

// 1.0.5: reclaim a host iface from a jail's vnet. Wraps
// IfconfigOps::moveFromVnet.
PrivOpsWirePure::DispatchResult handleReclaimIfaceFromVnet(const PrivOpsPure::ReclaimIfaceFromVnetReq &r);

// 1.1.0: flush a pf anchor. Wraps PfctlOps::flushRules.
PrivOpsWirePure::DispatchResult handleFlushPfAnchor(const PrivOpsPure::FlushPfAnchorReq &r);

// 1.1.1: query `rctl -u jail:<name>` output (1.1.139: by name). Read-side verb;
// response body carries the raw rctl text in the `output` field.
PrivOpsWirePure::DispatchResult handleQueryJailRctl(const PrivOpsPure::QueryJailRctlReq &r);

// 1.1.8: configure an ipfw NAT instance. Wraps
// `ipfw nat <number> config <body>`.
PrivOpsWirePure::DispatchResult handleConfigureIpfwNat(const PrivOpsPure::ConfigureIpfwNatReq &r);

// 1.1.9: bind a jail's processes to a cpuset. Wraps
// `cpuset -l <cpuset> -j <jid>`.
PrivOpsWirePure::DispatchResult handleSetJailCpuset(const PrivOpsPure::SetJailCpusetReq &r);

// 1.1.10: apply a devfs ruleset (set + applyset) to a jail's
// /dev mount. Wraps the paired `devfs -m P ruleset N` +
// `devfs -m P rule applyset` commands.
PrivOpsWirePure::DispatchResult handleApplyDevfsRuleset(const PrivOpsPure::ApplyDevfsRulesetReq &r);

// 1.1.10: add a single `path <pattern> unhide` rule then
// applyset. Used by the GUI auto-unhide path in lib/run.cpp.
PrivOpsWirePure::DispatchResult handleAddDevfsUnhideRule(const PrivOpsPure::AddDevfsUnhideRuleReq &r);

// 1.1.62: fill a private devfs ruleset (delset, add each rule) and
// apply it to the jail's /dev mount (ruleset N + applyset).
PrivOpsWirePure::DispatchResult handleApplyDevfsRules(const PrivOpsPure::ApplyDevfsRulesReq &r);

// 1.1.63: nmount(2) a tmpfs at the target with the given options.
PrivOpsWirePure::DispatchResult handleMountTmpfs(const PrivOpsPure::MountTmpfsReq &r,
                                                 uint32_t uid = 0, bool perUser = false);   // 1.1.129

// 1.1.76: nmount(2) a devfs at the target (a jail's /dev), MNT_IGNORE.
PrivOpsWirePure::DispatchResult handleMountDevfs(const PrivOpsPure::MountDevfsReq &r);

// 1.1.11: send a signal to all processes in a jail. Wraps
// `jexec <jid> /bin/kill -<signal> -1`.
PrivOpsWirePure::DispatchResult handleSignalJail(const PrivOpsPure::SignalJailReq &r);

// 1.1.40: exec_in_jail. pdfork(PD_CLOEXEC) a child that dup2()s the
// caller's descriptors onto 0/1/2, closefrom(3), jail_attach(jid),
// switches to `user` (resolved against the jail's passwd after the
// attach), builds a minimal environment and execve()s argv. The
// parent returns 200 immediately with the process descriptor in
// `procDescOut`; it never waits. The jail must exist and not be
// dying (404 otherwise). FreeBSD-only (501 elsewhere).
PrivOpsWirePure::DispatchResult handleExecInJail(const PrivOpsPure::ExecInJailReq &r,
                                                 const ExecIo &io,
                                                 int &procDescOut);

// 1.1.41: host-side primitives. Wrap IfconfigOps::setMacAddr,
// IpfwOps::deleteNat (`ipfw nat N delete`, run directly so a failure
// is a 500 instead of a swallowed warning) and
// IfconfigOps::createNamedInterface + setUp.
// 1.1.133: `perUser` — the MAC must not be one another interface of the
// host carries or a bridge has learned on another member (409); the
// shape is PrivOpsPure::validateSetIfaceMac's.
PrivOpsWirePure::DispatchResult handleSetIfaceMac(const PrivOpsPure::SetIfaceMacReq &r,
                                                  bool perUser = false);
PrivOpsWirePure::DispatchResult handleDeleteIpfwNat(const PrivOpsPure::DeleteIpfwNatReq &r);
PrivOpsWirePure::DispatchResult handleCreateBridge(const PrivOpsPure::CreateBridgeReq &r,
                                                   uint32_t uid = 0, bool perUser = false);
// 1.1.123 (TODO §1 HIGH): crated.conf rootless.bridges — the host bridges a
// per-user caller may join besides the ones crate made (shared, or its own)
void setBridgeAllowList(const std::vector<std::string> &bridges);
// 1.1.124 (TODO §1 HIGH): crated.conf rootless.quotas — what one per-user
// caller may hold at once (0 = no limit).
void setQuotas(unsigned epairs, unsigned bridges, unsigned fwSlots);
// 1.1.136: and its tmpfs mounts — how many, and how large each (bytes; a
// tmpfs asked for with no size gets that one)
void setTmpfsQuotas(unsigned mounts, uint64_t sizeBytes);
// 1.1.138: and its live jails, nullfs mounts and devfs mounts
void setCountQuotas(unsigned jails, unsigned nullfsMounts, unsigned devfsMounts);
// 1.1.126: crated.conf rootless.devfs_rulesets — what a per-user caller may
// apply or include (PrivOpsPure::devfsRulesetRefusal); 4 by default.
void setDevfsRulesetAllowList(const std::vector<unsigned> &rulesets);

// 1.1.57: shared firewall state for NAT / bridge mode under rootless —
// ipfw slot + forwarding refcount, owned by FwLeaseRegistry. 503 when
// the daemon has no registry.
PrivOpsWirePure::DispatchResult handleAcquireFwLease(const PrivOpsPure::AcquireFwLeaseReq &r,
                                                     uint32_t uid = 0, bool perUser = false);   // 1.1.124
PrivOpsWirePure::DispatchResult handleReleaseFwLease(const PrivOpsPure::ReleaseFwLeaseReq &r);
// 1.1.121: the jail's ipfw rules, composed by crated and kept with its lease.
// perUser: the caller is a per-user tenant (rootless.inbound_ports, its
// block of network_pool).
PrivOpsWirePure::DispatchResult handleSetJailFw(const PrivOpsPure::SetJailFwReq &r, uint32_t uid,
                                                bool perUser);
// 1.1.122: the jail's pf anchor, composed and loaded by crated (set_jail_pf).
PrivOpsWirePure::DispatchResult handleSetJailPf(const PrivOpsPure::SetJailPfReq &r, uint32_t uid,
                                                bool perUser);

// 0.9.29: register the daemon's `rctl_umbrella:` config. Called
// once at daemon startup. Pass an empty vector to disable.
// 1.1.139: each key is a cap on every jail of a per-user caller (libnv
// socket, peer uid > 0), keyed on the jail — it was a rule on loginclass
// crate-<uid>, a class no process of a tenant's was in. "" or an error;
// "warning: ..." when the caps are set and kern.racct.enable is 0 (a
// per-user create_jail is then refused).
std::string setUmbrellaConfig(const std::vector<std::pair<std::string, std::string>> &rules);
// 1.1.140: crated.conf rootless.cpuset — the CPUs each jail of a per-user
// caller (libnv socket, peer uid > 0) runs on: crated pins the jail's root
// set to them before the caller owns it, and refuses a set_jail_cpuset
// outside them. "" (no CPU set) or a note: "warning: ..." when the list
// names a CPU the host's jails cannot take.
std::string setCpusetConfig(const std::string &list);
// 1.1.173: and on the jails of per-user callers that are there now — made
// before the list was set, or under another one. A jail within the list
// is left as it is; one that is not goes to what it has of the list, or
// to the whole list (PrivOpsPure::repinJail). Called once at startup,
// after setCpusetConfig and setJidOwnerRegistry, before the listener.
// The lines for crated's log: what moved, and a "warning: ..." for a
// jail that would not.
std::vector<std::string> repinJails(bool rootlessPerUser);

// 1.1.12: register the per-user namespacing config (zfs master prefix
// etc.) used by dispatchPrivOpFromMap's authorize-before-dispatch gate.
// Called once at daemon startup. Only the libnv transport (real peer
// uid via getpeereid) consults it; the HTTP/admin path is host-wide and
// unaffected. See lib/privops_authz_pure.h and docs/trust-model.md.
void setPerUserAuthzConfig(const PerUserEnvPure::Config &cfg);

// 1.1.13: register the jid->owner registry that drives authorization
// for jid- and name-scoped verbs (signal_jail, set_rctl, clear_rctl,
// set_jail_cpuset, query_jail_rctl, destroy_jail). Called once at
// daemon startup with a long-lived JidOwnerRegistry instance — the
// dispatcher captures it by raw pointer, so the instance must outlive
// the daemon's request loop. Pass nullptr to disable the gate (the
// dispatcher falls back to the 1.1.12 behavior — Allow for these
// verbs).
void setJidOwnerRegistry(::JidOwnerRegistry *registry);

// 1.1.43: register the interface->owner registry (lib/iface_owner_registry.h).
// Fed by create_epair (both halves, peer uid) and teardown_iface (forget
// the pair); consulted by the authz gate for the interface-named verbs
// through OwnerLookup::byIface. nullptr keeps those verbs host-wide.
void setIfaceOwnerRegistry(::IfaceOwnerRegistry *registry);

// 1.1.150: destroy the epair pairs of per-user callers' `crate run`s that
// are gone and that no jail holds: `uid`'s, or everyone's. At startup, and
// before a create_epair counts the caller's pairs. How many went.
size_t destroyEpairsOfGoneRuns(std::optional<uint32_t> uid);

// 1.1.57: register the firewall-lease registry (lib/fw_lease_registry.h).
// Fed by acquire_fw_lease / release_fw_lease and by destroy_jail (a jail
// that goes away gives its lease back). nullptr = the two verbs answer
// 503 and rootless NAT / bridge forwarding is unavailable.
void setFwLeaseRegistry(::FwLeaseRegistry *registry);
// 1.1.121: crated.conf rootless.inbound_ports
void setInboundPortsConfig(const std::vector<std::pair<unsigned, unsigned>> &ranges);

// 1.1.98: load the devfs ruleset claims kept at `path` (the table crated
// keeps of the private sets it filled through apply_devfs_rules, and for
// whom), drop the ones whose jail is gone — deleting those sets — and keep
// writing the table there. Returns how many were dropped. Without it the
// claims lived in memory only: after a crated restart every earlier set
// read as root's until reboot.
size_t loadDevfsClaims(const std::string &path);

// 1.1.42: a `crate run` the daemon spawned as root (control-socket /
// HTTP `start` and `restart`) creates its jail with jail_setv directly,
// so it never passed through create_jail and the jid→owner registry did
// not know it: every tenant's jid-scoped verb got the bootstrap Allow
// on it, and the tenant who asked for the start could not exec into it.
// This watches (detached thread, up to a few minutes) for the jail
// whose kernel name ends in "_pid<crateRunPid>" (RunPure::
// jailXnameHasPid) and records it as owned by `ownerUid` — the
// control-socket peer, or 0 (admin-owned) for the bearer-token HTTP
// path. Stops early when the child exits first (and reaps it). No-op
// without a registry.
// 1.1.65: `statusFd` (>= 0) is the read end of the child's
// `--status-fd` pipe (StatusFd::spawnCrateRun): the jid, name and path
// come from its `jail_created` event the moment the jail exists, and a
// run that fails before that says why in the daemon log. The fd is
// closed here. With statusFd < 0 the jls(8) poll above is used.
void registerSpawnedJailOwner(long crateRunPid, uint32_t ownerUid,
                              const std::string &container, int statusFd = -1);

} // namespace Crated
