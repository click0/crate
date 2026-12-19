// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure decision helpers for auto-creation of bridge interfaces in
// `crate run`. The runtime side (`lib/run.cpp`) checks whether the
// requested bridge actually exists and, if not, decides whether the
// spec opts in to creating it on the fly.
//

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace BridgePure {

// 1.1.82: the description crate gives a bridge it creates
// (`auto_create_bridge`, `mode: auto`). A bridge that carries it is
// removed when its last member leaves; one that does not is the
// operator's and is never touched.
extern const char *const kAutoBridgeDescription;

// 1.1.82: ifconfig(8) arguments that create the bridge `name`:
// {"bridge7", "create"} for a cloner name, {"bridge", "create", "name",
// "crate0"} for any other — `ifconfig crate0 create` is "SIOCIFCREATE2:
// Invalid argument", which is what `mode: auto` ran on a host without
// default_bridge. 1.1.135: what an operator types (createCommandArgs);
// IfconfigOps::createNamedInterface runs the second form in two steps.
std::vector<std::string> createArgv(const std::string &name);
bool isClonerName(const std::string &name);   // bridge<N>

// 1.1.135: the bridge `ifconfig bridge create` printed ("bridge5\n"), or
// "" when its output is not one cloner name
std::string createdName(const std::string &ifconfigCreateOutput);
// createArgv joined with spaces, for a message
std::string createCommandArgs(const std::string &name);

// 1.1.82: from `ifconfig <bridge>` output.
std::vector<std::string> members(const std::string &ifconfigOutput);
bool isAutoCreated(const std::string &ifconfigOutput);

// 1.1.83: a bridge crate made, with no member left besides `ownMember`
// (the caller's epair half, "" when it is out already) — the one to
// remove. Both the root path and crated's bridge_del_member ask this.
bool isUnusedAutoBridge(const std::string &ifconfigOut, const std::string &ownMember = "");
bool hasInet4(const std::string &ifconfigOutput, const std::string &addr);

// What the runtime should do given (existing, autoCreateOptIn) state.
enum class Action {
  // Bridge already up — proceed without touching it. The runtime
  // must NOT clean up a bridge it did not create.
  NoOp,

  // Bridge missing AND the spec opted into `auto_create_bridge:
  // true`. Runtime creates the interface and remembers to destroy
  // it on container teardown.
  Create,

  // Bridge missing AND no opt-in. The runtime should abort with a
  // diagnostic that points the user at the option.
  Error,
};

struct Inputs {
  bool exists;        // result of Util::interfaceExists(bridgeIface)
  bool autoCreate;    // value of spec.options.net.auto_create_bridge
};

Action chooseAction(const Inputs &in);
const char *actionName(Action a);

// Validate a bridge interface name as it appears in a spec. The
// FreeBSD kernel only accepts names matching <driver><N> (e.g.
// "bridge0", "bridge17"). We additionally forbid empty names,
// names longer than IFNAMSIZ-1 (15 chars), and names with
// shell-metacharacters or spaces — defense in depth, since the
// name is eventually fed to ifconfig(8) on the path that does not
// use libifconfig.
//
// Returns "" when the name is acceptable, otherwise a one-line
// reason suitable for the error message.
std::string validateBridgeName(const std::string &name);

// 1.1.123 (TODO §1 HIGH): who a crate-made bridge is for. crated marks
// a bridge it creates for a per-user caller — not the network_pool
// one — with the caller's uid ("crate-auto-bridge-u1002"); the pool
// bridge and the bridges root's crate creates carry the plain mark and
// are shared. An older crate made only the plain mark.
std::string autoBridgeDescription(uint32_t ownerUid);   // 0: the plain mark
enum class AutoMark { None, Shared, Owned };
AutoMark autoMark(const std::string &ifconfigOutput, uint32_t &ownerUid);

// 1.1.123: "" when a per-user caller `uid` may put a member on `bridge`:
// it is in crated.conf's `rootless.bridges`, or crate made it and it is
// shared or the caller's. Otherwise the reason. `ifconfigOutput` is
// `ifconfig <bridge>`; "" when that failed (no such bridge).
std::string joinRefusal(const std::string &bridge, const std::vector<std::string> &allowList,
                        const std::string &ifconfigOutput, uint32_t uid);

// 1.1.125 (TODO §1 HIGH, the data plane): a per-user caller's member is
// `private` on every bridge but its own — the network_pool bridge, a
// listed one — so the jails of different tenants on it do not reach each
// other at layer 2 (a private member talks to the bridge's own address
// and to the members that are not private, such as the uplink).
bool joinsPrivately(const std::string &ifconfigOutput, uint32_t uid);

// 1.1.130 (TODO §1 HIGH, the privops audit): "" when a per-user caller may
// create `name` as a bridge of its own (create_bridge without
// pool_gateway): not the network_pool bridge (`poolBridge`) and not one
// crated.conf lists in rootless.bridges. A tenant that took the pool
// bridge's name first (after a reboot, before any root run) made every
// jail that later joined "crate0" a member of its own, non-private bridge.
std::string ownCreateRefusal(const std::string &name, const std::string &poolBridge,
                             const std::vector<std::string> &allowList);

// 1.1.130: "" when root's `crate run` may put its jail on the existing
// `bridge` (`ifconfigOutput` is `ifconfig <bridge>`); a bridge crated made
// for a per-user caller (its uid mark) is that tenant's: root's jail
// would sit on it as an ordinary, non-private member.
std::string rootJoinRefusal(const std::string &bridge, const std::string &ifconfigOutput);

// 1.1.124: from `ifconfig -a`, how many interfaces carry the mark of
// `uid`'s own bridges (autoBridgeDescription(uid), uid > 0).
// 1.1.135: only those named in `kernelBridges` — the host's interfaces of
// the bridge type (IFT_BRIDGE, from the kernel, not from a name, a group
// or a description). A description is anyone's to write who holds the
// interface: an epair half back from a jail, with another tenant's mark
// set by the jail's root, counted against that tenant's quota.
size_t bridgesMarkedFor(const std::string &ifconfigAll, uint32_t uid,
                        const std::vector<std::string> &kernelBridges);

// 1.1.135: the interfaces of `ifconfig -a` whose own block carries `uid`'s
// mark (uid > 0), in output order
std::vector<std::string> interfacesMarkedFor(const std::string &ifconfigAll, uint32_t uid);

} // namespace BridgePure
