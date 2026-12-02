// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure decision helpers for auto-creation of bridge interfaces in
// `crate run`. The runtime side (`lib/run.cpp`) checks whether the
// requested bridge actually exists and, if not, decides whether the
// spec opts in to creating it on the fly.
//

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
// default_bridge.
std::vector<std::string> createArgv(const std::string &name);
bool isClonerName(const std::string &name);   // bridge<N>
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

} // namespace BridgePure
