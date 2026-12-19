// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "bridge_pure.h"

#include <atf-c++.hpp>

#include <string>
#include <vector>

using BridgePure::Action;
using BridgePure::Inputs;
using BridgePure::chooseAction;
using BridgePure::actionName;
using BridgePure::validateBridgeName;

// --- chooseAction ---

ATF_TEST_CASE_WITHOUT_HEAD(action_existing_is_always_noop);
ATF_TEST_CASE_BODY(action_existing_is_always_noop) {
  // When the bridge already exists the autoCreate flag is irrelevant.
  ATF_REQUIRE(chooseAction({true,  true})  == Action::NoOp);
  ATF_REQUIRE(chooseAction({true,  false}) == Action::NoOp);
}

ATF_TEST_CASE_WITHOUT_HEAD(action_missing_with_optin_creates);
ATF_TEST_CASE_BODY(action_missing_with_optin_creates) {
  ATF_REQUIRE(chooseAction({false, true}) == Action::Create);
}

ATF_TEST_CASE_WITHOUT_HEAD(action_missing_without_optin_errors);
ATF_TEST_CASE_BODY(action_missing_without_optin_errors) {
  ATF_REQUIRE(chooseAction({false, false}) == Action::Error);
}

ATF_TEST_CASE_WITHOUT_HEAD(action_decision_table_is_total);
ATF_TEST_CASE_BODY(action_decision_table_is_total) {
  // Sanity check: every 2x2 input produces a known action.
  for (int e = 0; e < 2; e++) {
    for (int a = 0; a < 2; a++) {
      Action got = chooseAction({(bool)e, (bool)a});
      bool ok = got == Action::NoOp
             || got == Action::Create
             || got == Action::Error;
      ATF_REQUIRE(ok);
    }
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(action_names_are_distinct);
ATF_TEST_CASE_BODY(action_names_are_distinct) {
  std::string n1 = actionName(Action::NoOp);
  std::string n2 = actionName(Action::Create);
  std::string n3 = actionName(Action::Error);
  ATF_REQUIRE(!n1.empty()); ATF_REQUIRE(!n2.empty()); ATF_REQUIRE(!n3.empty());
  ATF_REQUIRE(n1 != n2);
  ATF_REQUIRE(n2 != n3);
  ATF_REQUIRE(n1 != n3);
  ATF_REQUIRE_EQ(n2, std::string("create"));
}

// --- validateBridgeName ---

ATF_TEST_CASE_WITHOUT_HEAD(validateBridge_empty_is_rejected);
ATF_TEST_CASE_BODY(validateBridge_empty_is_rejected) {
  ATF_REQUIRE(!validateBridgeName("").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(validateBridge_too_long_is_rejected);
ATF_TEST_CASE_BODY(validateBridge_too_long_is_rejected) {
  // IFNAMSIZ - 1 == 15; one over should fail, exactly 15 should pass.
  // Use "bridge" + 9 digits = 15 chars at limit.
  ATF_REQUIRE_EQ(validateBridgeName("bridge012345678"), std::string());
  ATF_REQUIRE(!validateBridgeName("bridge0123456789").empty()); // 16 chars
}

ATF_TEST_CASE_WITHOUT_HEAD(validateBridge_rejects_metacharacters);
ATF_TEST_CASE_BODY(validateBridge_rejects_metacharacters) {
  ATF_REQUIRE(!validateBridgeName("bridge0;rm").empty());
  ATF_REQUIRE(!validateBridgeName("bridge 0").empty());
  ATF_REQUIRE(!validateBridgeName("bridge`x`").empty());
  ATF_REQUIRE(!validateBridgeName("bridge$0").empty());
  ATF_REQUIRE(!validateBridgeName("../bridge0").empty());
  ATF_REQUIRE(!validateBridgeName("bridge/0").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(validateBridge_rejects_no_driver_prefix);
ATF_TEST_CASE_BODY(validateBridge_rejects_no_driver_prefix) {
  // Pure digits — no driver prefix.
  ATF_REQUIRE(!validateBridgeName("0").empty());
  ATF_REQUIRE(!validateBridgeName("0123").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(validateBridge_rejects_no_unit_number);
ATF_TEST_CASE_BODY(validateBridge_rejects_no_unit_number) {
  ATF_REQUIRE(!validateBridgeName("bridge").empty());
  ATF_REQUIRE(!validateBridgeName("br").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(validateBridge_accepts_typical_names);
ATF_TEST_CASE_BODY(validateBridge_accepts_typical_names) {
  ATF_REQUIRE_EQ(validateBridgeName("bridge0"), std::string());
  ATF_REQUIRE_EQ(validateBridgeName("bridge42"), std::string());
  ATF_REQUIRE_EQ(validateBridgeName("br0"), std::string());
  ATF_REQUIRE_EQ(validateBridgeName("vmbr0"), std::string());
  // Digits inside the name are allowed as long as alpha + a digit are present.
  ATF_REQUIRE_EQ(validateBridgeName("br0a1"), std::string());
}

// 1.1.82: `mode: auto` on FreeBSD — the bridge's name, its members, its mark
ATF_TEST_CASE_WITHOUT_HEAD(auto_bridge);
ATF_TEST_CASE_BODY(auto_bridge) {
  using namespace BridgePure;
  // a cloner name is created as itself; crate0 (the default of mode:
  // auto) is not one — `ifconfig crate0 create` is EINVAL
  ATF_REQUIRE(isClonerName("bridge0"));
  ATF_REQUIRE(isClonerName("bridge17"));
  ATF_REQUIRE(!isClonerName("bridge"));
  ATF_REQUIRE(!isClonerName("crate0"));
  ATF_REQUIRE(!isClonerName("bridge0a"));
  ATF_REQUIRE(createArgv("bridge7") == (std::vector<std::string>{"bridge7", "create"}));
  ATF_REQUIRE(createArgv("crate0") == (std::vector<std::string>{"bridge", "create", "name", "crate0"}));
  ATF_REQUIRE_EQ(createCommandArgs("crate0"), std::string("bridge create name crate0"));
  // 1.1.135: what `ifconfig bridge create` printed
  ATF_REQUIRE_EQ(createdName("bridge5\n"), std::string("bridge5"));
  ATF_REQUIRE_EQ(createdName("bridge12"), std::string("bridge12"));
  ATF_REQUIRE_EQ(createdName(""), std::string());
  ATF_REQUIRE_EQ(createdName("crate0\n"), std::string());
  ATF_REQUIRE_EQ(createdName("bridge5\nbridge6\n"), std::string());
  ATF_REQUIRE_EQ(createdName("ifconfig: SIOCIFCREATE2: File exists\n"), std::string());

  // `ifconfig bridge0` on 14.5, two jails on a bridge crate made
  const std::string out =
    "bridge0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
    "\tdescription: crate-auto-bridge\n"
    "\toptions=0\n"
    "\tether 58:9c:fc:10:ff:b1\n"
    "\tinet 10.66.0.1 netmask 0xffffff00 broadcast 10.66.0.255\n"
    "\tid 00:00:00:00:00:00 priority 32768 hellotime 2 fwddelay 15\n"
    "\tmember: epair1a flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n"
    "\t        ifmaxaddr 0 port 9 priority 128 path cost 2000\n"
    "\tmember: epair0a flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n"
    "\t        ifmaxaddr 0 port 8 priority 128 path cost 2000\n"
    "\tgroups: bridge\n";
  ATF_REQUIRE(members(out) == (std::vector<std::string>{"epair1a", "epair0a"}));
  ATF_REQUIRE(isAutoCreated(out));
  ATF_REQUIRE(hasInet4(out, "10.66.0.1"));
  ATF_REQUIRE(!hasInet4(out, "10.66.0.2"));
  ATF_REQUIRE(!hasInet4(out, "10.66.0.25"));   // not a prefix match
  ATF_REQUIRE(!hasInet4(out, "10.66.0"));

  // 1.1.83: the bridge to remove — marked, and nobody on it but the caller
  ATF_REQUIRE(!isUnusedAutoBridge(out));                // two members
  ATF_REQUIRE(!isUnusedAutoBridge(out, "epair0a"));     // epair1a is another jail's
  const std::string last =
    "crate0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
    "\tdescription: crate-auto-bridge\n"
    "\tinet 10.66.0.1 netmask 0xffffff00 broadcast 10.66.0.255\n"
    "\tmember: epair0a flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n"
    "\tgroups: bridge\n";
  ATF_REQUIRE(isUnusedAutoBridge(last, "epair0a"));     // root path: its own half is still on it
  ATF_REQUIRE(!isUnusedAutoBridge(last));               // crated, after deletem: one is left
  const std::string empty =
    "crate0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
    "\tdescription: crate-auto-bridge\n"
    "\tgroups: bridge\n";
  ATF_REQUIRE(isUnusedAutoBridge(empty));
  // the operator's bridge with no member is still the operator's
  ATF_REQUIRE(!isUnusedAutoBridge("bridge1: flags=8843<UP> metric 0 mtu 1500\n\tgroups: bridge\n"));
  ATF_REQUIRE(!isUnusedAutoBridge(""));

  // the operator's bridge: no mark, never crate's to remove
  const std::string theirs =
    "bridge1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
    "\tdescription: uplink crate-auto-bridge\n"
    "\tmember: vtnet1 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n";
  ATF_REQUIRE(!isAutoCreated(theirs));
  ATF_REQUIRE(members(theirs) == (std::vector<std::string>{"vtnet1"}));
  ATF_REQUIRE(!isAutoCreated(""));
  ATF_REQUIRE(members("").empty());
  ATF_REQUIRE(std::string(kAutoBridgeDescription).find(' ') == std::string::npos);
}

// 1.1.123: which bridges a per-user caller may join
ATF_TEST_CASE_WITHOUT_HEAD(per_user_bridge_join);
ATF_TEST_CASE_BODY(per_user_bridge_join) {
  using namespace BridgePure;
  auto bridge = [](const std::string &desc) {
    std::string out = "bridge7: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n";
    if (!desc.empty()) out += "\tdescription: " + desc + "\n";
    return out + "\tmember: epair3a flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n";
  };
  ATF_REQUIRE_EQ(autoBridgeDescription(0), std::string(kAutoBridgeDescription));
  ATF_REQUIRE_EQ(autoBridgeDescription(1002), std::string("crate-auto-bridge-u1002"));
  uint32_t uid = 9;
  ATF_REQUIRE(autoMark(bridge("crate-auto-bridge"), uid) == AutoMark::Shared);
  ATF_REQUIRE_EQ(uid, 0u);
  ATF_REQUIRE(autoMark(bridge("crate-auto-bridge-u1002"), uid) == AutoMark::Owned);
  ATF_REQUIRE_EQ(uid, 1002u);
  for (auto d : {"", "uplink", "crate-auto-bridge-u", "crate-auto-bridge-u0", "crate-auto-bridge-ux",
                 "crate-auto-bridge-u99999999999", "crate-auto-bridge-u12 x", "xcrate-auto-bridge"})
    ATF_REQUIRE(autoMark(bridge(d), uid) == AutoMark::None);
  // an owned bridge is crate's too: it goes with its last member
  ATF_REQUIRE(isAutoCreated(bridge("crate-auto-bridge-u1002")));
  ATF_REQUIRE(isUnusedAutoBridge(bridge("crate-auto-bridge-u1002"), "epair3a"));

  const std::vector<std::string> none, listed{"bridge0", "lan1"};
  // the host's bridge (the LAN, a VM bridge): only when listed
  ATF_REQUIRE(!joinRefusal("bridge0", none, bridge(""), 1002).empty());
  ATF_REQUIRE(joinRefusal("bridge0", none, bridge(""), 1002).find("rootless.bridges") != std::string::npos);
  ATF_REQUIRE(joinRefusal("bridge0", listed, bridge(""), 1002).empty());
  ATF_REQUIRE(!joinRefusal("bridge0", none, bridge("uplink"), 1002).empty());
  // the pool bridge, and one an older crate made: shared
  ATF_REQUIRE(joinRefusal("crate0", none, bridge("crate-auto-bridge"), 1002).empty());
  // the caller's own; another operator's
  ATF_REQUIRE(joinRefusal("bridge7", none, bridge("crate-auto-bridge-u1002"), 1002).empty());
  ATF_REQUIRE(!joinRefusal("bridge7", none, bridge("crate-auto-bridge-u1003"), 1002).empty());
  ATF_REQUIRE(joinRefusal("bridge7", {"bridge7"}, bridge("crate-auto-bridge-u1003"), 1002).empty());
  // no such interface (ifconfig failed): refused unless listed
  ATF_REQUIRE(!joinRefusal("bridge9", none, "", 1002).empty());
  ATF_REQUIRE(joinRefusal("lan1", listed, "", 1002).empty());
}

// 1.1.124: an operator's own bridges, for its bridge quota. 1.1.135:
// the host's bridges only (by the kernel's type), one count per block.
ATF_TEST_CASE_WITHOUT_HEAD(bridges_marked_for_owner);
ATF_TEST_CASE_BODY(bridges_marked_for_owner) {
  using namespace BridgePure;
  using V = std::vector<std::string>;
  const std::string all =
    "vtnet0: flags=1008843<UP> metric 0 mtu 1500\n\tdescription: uplink\n"
    "bridge0: flags=8843<UP> metric 0 mtu 1500\n\tdescription: crate-auto-bridge\n"
    "bridge7: flags=8843<UP> metric 0 mtu 1500\n\tdescription: crate-auto-bridge-u1002\n"
    "\tether 58:9c:fc:10:00:01\n"
    "bridge8: flags=8843<UP> metric 0 mtu 1500\n\tdescription: crate-auto-bridge-u1002\n"
    "bridge9: flags=8843<UP> metric 0 mtu 1500\n\tdescription: crate-auto-bridge-u10023\n"
    "crate5: flags=8843<UP> metric 0 mtu 1500\n\tdescription: crate-auto-bridge-u1003\n"
    // marks on what is not a bridge: an epair half back from a jail, a
    // bridge-looking name, a group (the jail's root wrote all three)
    "epair4b: flags=8842<BROADCAST> metric 0 mtu 1500\n\tdescription: crate-auto-bridge-u1003\n"
    "\tgroups: epair bridge\n"
    "bridge44: flags=8842<BROADCAST> metric 0 mtu 1500\n\tdescription: crate-auto-bridge-u1003\n"
    // a mark with something after it is no mark
    "bridge10: flags=8843<UP> metric 0 mtu 1500\n\tdescription: crate-auto-bridge-u1002 x\n";
  const V kernel{"bridge0", "bridge7", "bridge8", "bridge9", "crate5", "bridge10"};
  ATF_REQUIRE(interfacesMarkedFor(all, 1002) == (V{"bridge7", "bridge8"}));
  ATF_REQUIRE(interfacesMarkedFor(all, 1003) == (V{"crate5", "epair4b", "bridge44"}));
  ATF_REQUIRE(interfacesMarkedFor(all, 0).empty());   // the shared ones count for nobody
  ATF_REQUIRE_EQ(bridgesMarkedFor(all, 1002, kernel), 2u);
  ATF_REQUIRE_EQ(bridgesMarkedFor(all, 1003, kernel), 1u);   // not epair4b, not bridge44
  ATF_REQUIRE_EQ(bridgesMarkedFor(all, 10023, kernel), 1u);
  ATF_REQUIRE_EQ(bridgesMarkedFor(all, 0, kernel), 0u);
  ATF_REQUIRE_EQ(bridgesMarkedFor(all, 1002, V{}), 0u);
  ATF_REQUIRE_EQ(bridgesMarkedFor("", 1002, kernel), 0u);
  // a description line outside any block counts for nothing
  ATF_REQUIRE(interfacesMarkedFor("\tdescription: crate-auto-bridge-u1002\n", 1002).empty());
}

// 1.1.125: private on every bridge but the caller's own
ATF_TEST_CASE_WITHOUT_HEAD(private_members_on_shared_bridges);
ATF_TEST_CASE_BODY(private_members_on_shared_bridges) {
  using namespace BridgePure;
  auto bridge = [](const std::string &desc) {
    return "bridge7: flags=8843<UP> metric 0 mtu 1500\n" +
           (desc.empty() ? std::string() : "\tdescription: " + desc + "\n");
  };
  ATF_REQUIRE(joinsPrivately(bridge("crate-auto-bridge"), 1002));          // the pool bridge
  ATF_REQUIRE(joinsPrivately(bridge(""), 1002));                           // a listed host bridge
  ATF_REQUIRE(joinsPrivately(bridge("uplink"), 1002));
  ATF_REQUIRE(!joinsPrivately(bridge("crate-auto-bridge-u1002"), 1002));   // its own
  ATF_REQUIRE(joinsPrivately(bridge("crate-auto-bridge-u1003"), 1002));
  ATF_REQUIRE(joinsPrivately("", 1002));
}

// 1.1.130: a tenant cannot take a bridge name root's runs or the pool rely
// on, and root's jail does not join a tenant's bridge
ATF_TEST_CASE_WITHOUT_HEAD(bridge_names_not_squatted);
ATF_TEST_CASE_BODY(bridge_names_not_squatted) {
  using namespace BridgePure;
  const std::vector<std::string> listed = {"bridge0", "lan0"};
  ATF_REQUIRE(!ownCreateRefusal("crate0", "crate0", listed).empty());
  ATF_REQUIRE(!ownCreateRefusal("crate5", "crate5", {}).empty());   // crated.conf default_bridge
  ATF_REQUIRE(!ownCreateRefusal("bridge0", "crate0", listed).empty());
  ATF_REQUIRE_EQ(ownCreateRefusal("bridge7", "crate0", listed), std::string());
  ATF_REQUIRE_EQ(ownCreateRefusal("crate1", "crate0", listed), std::string());

  const std::string tenants = "bridge7: flags=8843<UP>\n\tdescription: " + autoBridgeDescription(1002) + "\n";
  const std::string shared = "crate0: flags=8843<UP>\n\tdescription: " + autoBridgeDescription(0) + "\n";
  const std::string hosts = "bridge0: flags=8843<UP>\n\tmember: em0 flags=143<LEARNING>\n";
  ATF_REQUIRE(rootJoinRefusal("bridge7", tenants).find("uid 1002") != std::string::npos);
  ATF_REQUIRE_EQ(rootJoinRefusal("crate0", shared), std::string());
  ATF_REQUIRE_EQ(rootJoinRefusal("bridge0", hosts), std::string());
  ATF_REQUIRE_EQ(rootJoinRefusal("bridge9", ""), std::string());
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, bridge_names_not_squatted);   // 1.1.130
  ATF_ADD_TEST_CASE(tcs, private_members_on_shared_bridges);   // 1.1.125
  ATF_ADD_TEST_CASE(tcs, bridges_marked_for_owner);   // 1.1.124
  ATF_ADD_TEST_CASE(tcs, per_user_bridge_join);   // 1.1.123
  ATF_ADD_TEST_CASE(tcs, action_existing_is_always_noop);
  ATF_ADD_TEST_CASE(tcs, action_missing_with_optin_creates);
  ATF_ADD_TEST_CASE(tcs, action_missing_without_optin_errors);
  ATF_ADD_TEST_CASE(tcs, action_decision_table_is_total);
  ATF_ADD_TEST_CASE(tcs, action_names_are_distinct);
  ATF_ADD_TEST_CASE(tcs, validateBridge_empty_is_rejected);
  ATF_ADD_TEST_CASE(tcs, validateBridge_too_long_is_rejected);
  ATF_ADD_TEST_CASE(tcs, validateBridge_rejects_metacharacters);
  ATF_ADD_TEST_CASE(tcs, validateBridge_rejects_no_driver_prefix);
  ATF_ADD_TEST_CASE(tcs, validateBridge_rejects_no_unit_number);
  ATF_ADD_TEST_CASE(tcs, validateBridge_accepts_typical_names);
  ATF_ADD_TEST_CASE(tcs, auto_bridge);
}
