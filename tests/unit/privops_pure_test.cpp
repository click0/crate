// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_pure.h"
#include "run_pure.h"   // 1.1.128

#include <atf-c++.hpp>

#include <cerrno>
#include <map>
#include <set>

#include <string>
#include <vector>

using namespace PrivOpsPure;

// --- Verb name <-> token round-trip ---

ATF_TEST_CASE_WITHOUT_HEAD(verb_token_roundtrips_for_every_verb);
ATF_TEST_CASE_BODY(verb_token_roundtrips_for_every_verb) {
  // Every Verb in the enum must have a name that parses back to itself.
  // If a future verb is added without updating both directions of the
  // mapping, this test catches it.
  Verb verbs[] = {
    Verb::CreateJail, Verb::DestroyJail,
    Verb::MountNullfs, Verb::UnmountNullfs,
    Verb::SetRctl, Verb::ClearRctl,
    Verb::AttachZfs, Verb::DetachZfs,
    Verb::ConfigureIface, Verb::TeardownIface,
    Verb::AddPfRule, Verb::RemovePfRule,
    Verb::AddIpfwRule, Verb::RemoveIpfwRule,
    Verb::SetIfaceUp, Verb::DisableIfaceOffload,
    Verb::BridgeAddMember, Verb::BridgeDelMember,
    Verb::SetIfaceInetAddr, Verb::CreateEpair,
    Verb::SetLoginclassRctl, Verb::ClearLoginclassRctl,
    Verb::EnsureUserRoot,
    Verb::ExecInJail,   // 1.1.40
    Verb::SetIfaceMac, Verb::DeleteIpfwNat, Verb::CreateBridge,   // 1.1.41
    Verb::AcquireFwLease, Verb::ReleaseFwLease,                   // 1.1.57
    Verb::ApplyDevfsRules,                                        // 1.1.62
    Verb::MountTmpfs,                                             // 1.1.63
    Verb::MountDevfs,                                             // 1.1.76
    Verb::SetJailFw,                                              // 1.1.121
    Verb::SetJailPf,                                              // 1.1.122
  };
  for (Verb v : verbs) {
    std::string token = verbName(v);
    ATF_REQUIRE(!token.empty());
    ATF_REQUIRE(token != "unknown");
    ATF_REQUIRE(parseVerb(token) == v);
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(verb_unknown_token_returns_unknown);
ATF_TEST_CASE_BODY(verb_unknown_token_returns_unknown) {
  ATF_REQUIRE(parseVerb("") == Verb::Unknown);
  ATF_REQUIRE(parseVerb("createjail") == Verb::Unknown);     // no underscore
  ATF_REQUIRE(parseVerb("CREATE_JAIL") == Verb::Unknown);    // case
  ATF_REQUIRE(parseVerb("create-jail") == Verb::Unknown);    // dash
  ATF_REQUIRE(parseVerb("rm -rf /") == Verb::Unknown);
}

ATF_TEST_CASE_WITHOUT_HEAD(verb_tokens_are_snake_case_lowercase);
ATF_TEST_CASE_BODY(verb_tokens_are_snake_case_lowercase) {
  // Wire convention is snake_case lowercase. Lock it down so a
  // typo'd uppercase or camelCase token doesn't sneak in.
  Verb verbs[] = {
    Verb::CreateJail, Verb::DestroyJail,
    Verb::MountNullfs, Verb::UnmountNullfs,
    Verb::SetRctl, Verb::AttachZfs,
    Verb::ConfigureIface, Verb::AddPfRule,
  };
  for (Verb v : verbs) {
    std::string t = verbName(v);
    for (char c : t) {
      bool ok = (c >= 'a' && c <= 'z') || c == '_';
      ATF_REQUIRE(ok);
    }
  }
}

// --- validateJailName ---

ATF_TEST_CASE_WITHOUT_HEAD(jailname_accepts_typical);
ATF_TEST_CASE_BODY(jailname_accepts_typical) {
  ATF_REQUIRE_EQ(validateJailName("foo"), std::string());
  ATF_REQUIRE_EQ(validateJailName("foo-bar"), std::string());
  ATF_REQUIRE_EQ(validateJailName("foo_bar"), std::string());
  ATF_REQUIRE_EQ(validateJailName("alpine.dev"), std::string());
  ATF_REQUIRE_EQ(validateJailName("a"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(jailname_rejects_empty_and_reserved);
ATF_TEST_CASE_BODY(jailname_rejects_empty_and_reserved) {
  ATF_REQUIRE(!validateJailName("").empty());
  ATF_REQUIRE(!validateJailName(".").empty());
  ATF_REQUIRE(!validateJailName("..").empty());
  // 1.1.72: an argument of `jail -r` — no option look-alikes
  ATF_REQUIRE(!validateJailName("-r").empty());
  ATF_REQUIRE(!validateJailName("-17").empty());
  ATF_REQUIRE_EQ(validateJailName("a-r"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(jailname_rejects_metas);
ATF_TEST_CASE_BODY(jailname_rejects_metas) {
  ATF_REQUIRE(!validateJailName("foo;rm").empty());
  ATF_REQUIRE(!validateJailName("foo bar").empty());
  ATF_REQUIRE(!validateJailName("foo/bar").empty());
  ATF_REQUIRE(!validateJailName("foo`x`").empty());
  ATF_REQUIRE(!validateJailName("foo$bar").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(jailname_rejects_too_long);
ATF_TEST_CASE_BODY(jailname_rejects_too_long) {
  // 1.1.3: limit raised from 64 to 200 to accommodate the
  // `_pid<getpid()>` suffix that lib/run.cpp appends at runtime.
  std::string s(200, 'a');
  ATF_REQUIRE_EQ(validateJailName(s), std::string());
  s.push_back('a');
  ATF_REQUIRE(!validateJailName(s).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(jailname_accepts_runtime_pid_suffix);
ATF_TEST_CASE_BODY(jailname_accepts_runtime_pid_suffix) {
  // Regression coverage for the 1.1.3 fix: lib/run.cpp builds
  // jailXname = `<spec-name>_pid<getpid()>`. With the old 64-char
  // ceiling, any spec name >55 chars triggered a 400 from the
  // daemon validator. Verify the canonical real-world shape now
  // passes.
  std::string specName(60, 'a');                 // realistic long-ish name
  std::string suffix = "_pid99999";              // 9 chars (max-ish pid)
  ATF_REQUIRE_EQ(validateJailName(specName + suffix), std::string());

  // Even larger: 150-char spec name + pid suffix still fits 200.
  std::string longSpec(150, 'b');
  ATF_REQUIRE_EQ(validateJailName(longSpec + suffix), std::string());
}

// --- validateHostname ---

ATF_TEST_CASE_WITHOUT_HEAD(hostname_empty_is_ok);
ATF_TEST_CASE_BODY(hostname_empty_is_ok) {
  ATF_REQUIRE_EQ(validateHostname(""), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(hostname_accepts_typical);
ATF_TEST_CASE_BODY(hostname_accepts_typical) {
  ATF_REQUIRE_EQ(validateHostname("alpine.local"), std::string());
  ATF_REQUIRE_EQ(validateHostname("dev-01.crate"), std::string());
  ATF_REQUIRE_EQ(validateHostname("h"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(hostname_rejects_label_edge_cases);
ATF_TEST_CASE_BODY(hostname_rejects_label_edge_cases) {
  ATF_REQUIRE(!validateHostname("-leadinghyphen").empty());
  ATF_REQUIRE(!validateHostname("trailinghyphen-").empty());
  ATF_REQUIRE(!validateHostname("foo..bar").empty());            // empty label
  ATF_REQUIRE(!validateHostname(".foo").empty());                 // empty leading label
  ATF_REQUIRE(!validateHostname("foo_bar").empty());              // underscore not allowed
  ATF_REQUIRE(!validateHostname("foo bar").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(hostname_rejects_long_label);
ATF_TEST_CASE_BODY(hostname_rejects_long_label) {
  std::string label(64, 'a'); // 1 over the 63 limit
  ATF_REQUIRE(!validateHostname(label).empty());
}

// --- validateAbsolutePath ---

ATF_TEST_CASE_WITHOUT_HEAD(abspath_accepts_typical);
ATF_TEST_CASE_BODY(abspath_accepts_typical) {
  ATF_REQUIRE_EQ(validateAbsolutePath("/var/run/crate/foo.sock"), std::string());
  ATF_REQUIRE_EQ(validateAbsolutePath("/zroot/jails/alpine"), std::string());
  ATF_REQUIRE_EQ(validateAbsolutePath("/"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(abspath_rejects_relative_and_dotdot);
ATF_TEST_CASE_BODY(abspath_rejects_relative_and_dotdot) {
  ATF_REQUIRE(!validateAbsolutePath("").empty());
  ATF_REQUIRE(!validateAbsolutePath("relative/path").empty());
  ATF_REQUIRE(!validateAbsolutePath("/foo/../etc").empty());
  ATF_REQUIRE(!validateAbsolutePath("/..").empty());
  ATF_REQUIRE(!validateAbsolutePath("/foo/../bar").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(abspath_rejects_metachars);
ATF_TEST_CASE_BODY(abspath_rejects_metachars) {
  ATF_REQUIRE(!validateAbsolutePath("/foo;rm").empty());
  ATF_REQUIRE(!validateAbsolutePath("/foo`x`").empty());
  ATF_REQUIRE(!validateAbsolutePath("/foo$bar").empty());
  ATF_REQUIRE(!validateAbsolutePath("/foo|bar").empty());
  ATF_REQUIRE(!validateAbsolutePath("/foo&bar").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(abspath_dotdot_only_as_segment);
ATF_TEST_CASE_BODY(abspath_dotdot_only_as_segment) {
  // Embedded ".." inside a name is allowed; only `..` as a whole
  // path segment is rejected.
  ATF_REQUIRE_EQ(validateAbsolutePath("/foo..bar/baz"), std::string());
  ATF_REQUIRE_EQ(validateAbsolutePath("/...trihidden"), std::string());
}

// --- validateZfsDataset ---

ATF_TEST_CASE_WITHOUT_HEAD(zfs_dataset_accepts_typical);
ATF_TEST_CASE_BODY(zfs_dataset_accepts_typical) {
  ATF_REQUIRE_EQ(validateZfsDataset("zroot/jails/alpine"), std::string());
  ATF_REQUIRE_EQ(validateZfsDataset("tank/data"), std::string());
  ATF_REQUIRE_EQ(validateZfsDataset("pool/foo-1.2_3"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(zfs_dataset_rejects_edges);
ATF_TEST_CASE_BODY(zfs_dataset_rejects_edges) {
  ATF_REQUIRE(!validateZfsDataset("").empty());
  ATF_REQUIRE(!validateZfsDataset("/zroot/jails").empty());     // leading /
  ATF_REQUIRE(!validateZfsDataset("zroot/jails/").empty());      // trailing /
  ATF_REQUIRE(!validateZfsDataset("zroot//jails").empty());      // doubled /
  ATF_REQUIRE(!validateZfsDataset("zroot/foo bar").empty());     // space
  ATF_REQUIRE(!validateZfsDataset("zroot/foo;rm").empty());      // meta
}

// --- validateIfaceName ---

ATF_TEST_CASE_WITHOUT_HEAD(iface_accepts_typical);
ATF_TEST_CASE_BODY(iface_accepts_typical) {
  ATF_REQUIRE_EQ(validateIfaceName("epair0a"), std::string());
  ATF_REQUIRE_EQ(validateIfaceName("bridge0"), std::string());
  ATF_REQUIRE_EQ(validateIfaceName("igb0"), std::string());
  ATF_REQUIRE_EQ(validateIfaceName("vlan10"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(iface_rejects_edges);
ATF_TEST_CASE_BODY(iface_rejects_edges) {
  ATF_REQUIRE(!validateIfaceName("").empty());
  ATF_REQUIRE(!validateIfaceName("name with space").empty());
  ATF_REQUIRE(!validateIfaceName("name;rm").empty());
  // 16 chars exceeds IFNAMSIZ-1
  ATF_REQUIRE(!validateIfaceName("0123456789abcdef").empty());
  // 15 chars is the limit
  ATF_REQUIRE_EQ(validateIfaceName("0123456789abcde"), std::string());
  // 1.1.142: ifconfig(8) would read these as options
  ATF_REQUIRE(!validateIfaceName("-a").empty());
  ATF_REQUIRE(!validateIfaceName("-j").empty());
  ATF_REQUIRE(!validateIfaceName("-").empty());
  ATF_REQUIRE_EQ(validateIfaceName("lagg0-x"), std::string());   // not leading
  // and so do the verbs that take one
  ConfigureIfaceReq ci;
  ci.ifname = "-j";
  ci.jid = 5;
  ATF_REQUIRE(!validateConfigureIface(ci).empty());
  BridgeAddMemberReq bm;
  bm.bridge = "bridge0";
  bm.member = "-a";
  ATF_REQUIRE(!validateBridgeAddMember(bm).empty());
}

// --- validateMacAddress ---

ATF_TEST_CASE_WITHOUT_HEAD(mac_empty_is_ok);
ATF_TEST_CASE_BODY(mac_empty_is_ok) {
  ATF_REQUIRE_EQ(validateMacAddress(""), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(mac_accepts_unicast_colon_and_dash);
ATF_TEST_CASE_BODY(mac_accepts_unicast_colon_and_dash) {
  ATF_REQUIRE_EQ(validateMacAddress("02:00:11:22:33:44"), std::string());
  ATF_REQUIRE_EQ(validateMacAddress("02-00-11-22-33-44"), std::string());
  ATF_REQUIRE_EQ(validateMacAddress("aa:bb:cc:dd:ee:ff"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(mac_rejects_multicast_bit);
ATF_TEST_CASE_BODY(mac_rejects_multicast_bit) {
  // 01:* has multicast bit set in first octet.
  ATF_REQUIRE(!validateMacAddress("01:00:11:22:33:44").empty());
  ATF_REQUIRE(!validateMacAddress("ff:ff:ff:ff:ff:ff").empty());
  ATF_REQUIRE(!validateMacAddress("33:33:00:00:00:01").empty());   // IPv6 mcast
}

ATF_TEST_CASE_WITHOUT_HEAD(mac_rejects_malformed);
ATF_TEST_CASE_BODY(mac_rejects_malformed) {
  ATF_REQUIRE(!validateMacAddress("02:00:11:22:33").empty());          // 5 octets
  ATF_REQUIRE(!validateMacAddress("02:00:11:22:33:44:55").empty());    // 7 octets
  ATF_REQUIRE(!validateMacAddress("02:00:11:22:33:gg").empty());       // non-hex
  ATF_REQUIRE(!validateMacAddress("02_00_11_22_33_44").empty());       // wrong sep
  ATF_REQUIRE(!validateMacAddress("0200.1122.3344").empty());          // cisco style
}

// --- validateIpv4Cidr ---

ATF_TEST_CASE_WITHOUT_HEAD(ipv4_empty_is_ok);
ATF_TEST_CASE_BODY(ipv4_empty_is_ok) {
  ATF_REQUIRE_EQ(validateIpv4Cidr(""), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(ipv4_accepts_typical);
ATF_TEST_CASE_BODY(ipv4_accepts_typical) {
  ATF_REQUIRE_EQ(validateIpv4Cidr("10.0.0.1/24"), std::string());
  ATF_REQUIRE_EQ(validateIpv4Cidr("192.168.1.100/32"), std::string());
  ATF_REQUIRE_EQ(validateIpv4Cidr("0.0.0.0/0"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(ipv4_rejects_malformed);
ATF_TEST_CASE_BODY(ipv4_rejects_malformed) {
  ATF_REQUIRE(!validateIpv4Cidr("10.0.0.1").empty());            // no prefix
  ATF_REQUIRE(!validateIpv4Cidr("10.0.0.1/33").empty());          // prefix too big
  ATF_REQUIRE(!validateIpv4Cidr("10.0.0.256/24").empty());        // octet
  ATF_REQUIRE(!validateIpv4Cidr("10.0.0/24").empty());            // 3 octets
  ATF_REQUIRE(!validateIpv4Cidr("10.0.0.0.1/24").empty());        // 5 octets
  ATF_REQUIRE(!validateIpv4Cidr("10.0.0.01/24").empty());         // leading zero
}

// --- validateIpv6Cidr ---

ATF_TEST_CASE_WITHOUT_HEAD(ipv6_empty_is_ok);
ATF_TEST_CASE_BODY(ipv6_empty_is_ok) {
  ATF_REQUIRE_EQ(validateIpv6Cidr(""), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(ipv6_accepts_typical);
ATF_TEST_CASE_BODY(ipv6_accepts_typical) {
  ATF_REQUIRE_EQ(validateIpv6Cidr("2001:db8::1/64"), std::string());
  ATF_REQUIRE_EQ(validateIpv6Cidr("fd00::/8"), std::string());
  ATF_REQUIRE_EQ(validateIpv6Cidr("fe80::1/10"), std::string());
  ATF_REQUIRE_EQ(validateIpv6Cidr("2001:db8:0:0:0:0:0:1/128"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(ipv6_rejects_malformed);
ATF_TEST_CASE_BODY(ipv6_rejects_malformed) {
  ATF_REQUIRE(!validateIpv6Cidr("2001:db8::1").empty());                   // no prefix
  ATF_REQUIRE(!validateIpv6Cidr("2001:db8::1/129").empty());               // prefix too big
  ATF_REQUIRE(!validateIpv6Cidr("2001::db8::1/64").empty());               // double ::
  ATF_REQUIRE(!validateIpv6Cidr("ggg::1/64").empty());                     // non-hex
  ATF_REQUIRE(!validateIpv6Cidr("2001:db8:0:0:0:0:0/64").empty());         // 7 groups, no ::
  ATF_REQUIRE(!validateIpv6Cidr("2001:db8:0:0:0:0:0:0:1/64").empty());     // 9 groups
}

// --- validateRuleText / validateAnchorName / validateIpfwAction ---

ATF_TEST_CASE_WITHOUT_HEAD(ruletext_accepts_single_line);
ATF_TEST_CASE_BODY(ruletext_accepts_single_line) {
  ATF_REQUIRE_EQ(validateRuleText("pass on em0 from 10.0.0.0/24"), std::string());
  ATF_REQUIRE_EQ(validateRuleText("block return all"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(ruletext_rejects_metas_and_newlines);
ATF_TEST_CASE_BODY(ruletext_rejects_metas_and_newlines) {
  ATF_REQUIRE(!validateRuleText("").empty());
  ATF_REQUIRE(!validateRuleText("rule\nrule2").empty());
  ATF_REQUIRE(!validateRuleText("rule;rm").empty());
  ATF_REQUIRE(!validateRuleText("rule`x`").empty());
  ATF_REQUIRE(!validateRuleText("rule$x").empty());
  ATF_REQUIRE(!validateRuleText("rule\\$x").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(anchor_accepts_typical_rejects_metas);
ATF_TEST_CASE_BODY(anchor_accepts_typical_rejects_metas) {
  ATF_REQUIRE_EQ(validateAnchorName("crate"), std::string());
  ATF_REQUIRE_EQ(validateAnchorName("crate.dev_pool-1"), std::string());
  // 1.1.2: '/' now allowed for pf's nested anchor convention
  // (canonical "crate/<jail>" form). pf's anchor namespace is
  // internal to the kernel, so there's no filesystem traversal
  // risk.
  ATF_REQUIRE_EQ(validateAnchorName("crate/web"), std::string());
  ATF_REQUIRE_EQ(validateAnchorName("foo/bar/baz"), std::string());
  ATF_REQUIRE(!validateAnchorName("").empty());
  ATF_REQUIRE(!validateAnchorName("foo;rm").empty());
  ATF_REQUIRE(!validateAnchorName("foo bar").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(anchor_accepts_runtime_long_form);
ATF_TEST_CASE_BODY(anchor_accepts_runtime_long_form) {
  // Regression coverage for the 1.1.4 ceiling bump. lib/run.cpp
  // composes per-jail anchors as `crate/<jailXname>` where
  // jailXname can be up to 200 chars (1.1.3 bumped that for
  // `<spec-name>_pid<getpid()>` composition). Worst-case anchor
  // is `crate/` (6) + 200 = 206 chars. The previous 64-char
  // ceiling would have rejected anything beyond a ~58-char
  // jailXname.
  std::string jailXname(200, 'a');
  std::string anchor = "crate/" + jailXname;     // 206 chars
  ATF_REQUIRE_EQ(validateAnchorName(anchor), std::string());

  // Boundary: 256 chars OK, 257 rejected.
  std::string atLimit(256, 'b');
  ATF_REQUIRE_EQ(validateAnchorName(atLimit), std::string());
  atLimit.push_back('b');
  ATF_REQUIRE(!validateAnchorName(atLimit).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_action_closed_set);
ATF_TEST_CASE_BODY(ipfw_action_closed_set) {
  ATF_REQUIRE_EQ(validateIpfwAction("allow"), std::string());
  ATF_REQUIRE_EQ(validateIpfwAction("deny"), std::string());
  ATF_REQUIRE_EQ(validateIpfwAction("nat"), std::string());
  ATF_REQUIRE(!validateIpfwAction("ALLOW").empty());           // case-sensitive
  ATF_REQUIRE(!validateIpfwAction("permit").empty());          // not in set
  ATF_REQUIRE(!validateIpfwAction("").empty());
  ATF_REQUIRE(!validateIpfwAction("allow; rm -rf /").empty());
}

// --- Per-verb validators ---

ATF_TEST_CASE_WITHOUT_HEAD(create_jail_accepts_minimal);
ATF_TEST_CASE_BODY(create_jail_accepts_minimal) {
  CreateJailReq r;
  r.name = "alpine";
  r.path = "/zroot/jails/alpine";
  r.hostname = "alpine.local";
  r.vnet = true;
  ATF_REQUIRE_EQ(validateCreateJail(r), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(create_jail_rejects_bad_name);
ATF_TEST_CASE_BODY(create_jail_rejects_bad_name) {
  CreateJailReq r;
  r.name = "alpine;rm";
  r.path = "/zroot/jails/alpine";
  ATF_REQUIRE(!validateCreateJail(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(create_jail_rejects_bad_path);
ATF_TEST_CASE_BODY(create_jail_rejects_bad_path) {
  CreateJailReq r;
  r.name = "alpine";
  r.path = "/zroot/../etc";
  ATF_REQUIRE(!validateCreateJail(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(create_jail_empty_hostname_ok);
ATF_TEST_CASE_BODY(create_jail_empty_hostname_ok) {
  CreateJailReq r;
  r.name = "alpine";
  r.path = "/zroot/jails/alpine";
  r.hostname = "";
  ATF_REQUIRE_EQ(validateCreateJail(r), std::string());
}

// --- 1.1.35: create_jail `parameters` whitelist ---

// Exactly what lib/run_jail.cpp composes today must pass unchanged.
ATF_TEST_CASE_WITHOUT_HEAD(jail_parameters_accepts_client_string);
ATF_TEST_CASE_BODY(jail_parameters_accepts_client_string) {
  const std::string client =
    "allow.raw_sockets=true allow.socket_af=true allow.sysvipc=false"
    " allow.mount=true allow.mount.zfs=true allow.quotas=false"
    " allow.set_hostname=false allow.chflags=false allow.mlock=true"
    " enforce_statfs=1 securelevel=-1 children.max=0";
  ATF_REQUIRE_EQ(validateJailParameters(client), std::string());
  // 0/1 spelling, extra whitespace, and the empty list are fine too.
  ATF_REQUIRE_EQ(validateJailParameters("allow.raw_sockets=0   enforce_statfs=2"), std::string());
  ATF_REQUIRE_EQ(validateJailParameters("securelevel=3 children.max=16"), std::string());
  ATF_REQUIRE_EQ(validateJailParameters(""), std::string());
  CreateJailReq r;
  r.name = "alpine"; r.path = "/zroot/jails/alpine"; r.parameters = client;
  ATF_REQUIRE_EQ(validateCreateJail(r), std::string());
}

// Everything jail(8) understands that is NOT on the whitelist is
// refused — above all the host-side exec hooks and the fields that
// would override the gated name/path.
ATF_TEST_CASE_WITHOUT_HEAD(jail_parameters_rejects_non_whitelisted_keys);
ATF_TEST_CASE_BODY(jail_parameters_rejects_non_whitelisted_keys) {
  const char *bad[] = {
    "exec.prestart=/tmp/evil",
    "exec.poststart=/tmp/evil",
    "exec.created=/tmp/evil",
    "exec.start=/bin/sh",
    "mount.fstab=/tmp/fstab",
    "mount.devfs=1",
    "devfs_ruleset=4",
    "allow.mount.nullfs=1",
    "allow.mount.procfs=1",
    "ip4.addr=10.0.0.1",
    "ip4=inherit",
    "host.hostname=other",
    "name=other",
    "path=/",
    "vnet",
    "persist",
    "allow.raw_sockets=1 exec.prestart=/tmp/evil",   // one bad token taints the lot
  };
  for (const char *p : bad) {
    if (validateJailParameters(p).empty())
      ATF_FAIL(std::string("accepted: ") + p);
    CreateJailReq r;
    r.name = "alpine"; r.path = "/zroot/jails/alpine"; r.parameters = p;
    if (validateCreateJail(r).empty())
      ATF_FAIL(std::string("create_jail accepted: ") + p);
  }
}

// A whitelisted key with an out-of-shape value is refused too.
ATF_TEST_CASE_WITHOUT_HEAD(jail_parameters_rejects_bad_values);
ATF_TEST_CASE_BODY(jail_parameters_rejects_bad_values) {
  const char *bad[] = {
    "allow.raw_sockets=maybe",
    "allow.raw_sockets=",
    "=1",
    "allow.mount",
    "enforce_statfs=3",
    "enforce_statfs=-1",
    "securelevel=4",
    "securelevel=-2",
    "securelevel=abc",
    "children.max=-1",
    "children.max=1e3",
    "children.max=99999999999",
    // 1.1.67: privacy/hostid
    "host.hostuuid=not-a-uuid",
    "host.hostuuid=123e4567-e89b-12d3-a456-42661417400",
    "host.hostuuid=123e4567-e89b-12d3-a456-42661417400g",
    "host.hostid=4294967296",
    "host.hostid=-1",
    "host.hostid=0x3b32b2dc",
    "host.hostname=evil",   // the hostname travels in its own validated field, never here
  };
  for (const char *p : bad)
    if (validateJailParameters(p).empty())
      ATF_FAIL(std::string("accepted: ") + p);
  // 1.1.67: what PrivacyPure::jailParams composes is accepted
  ATF_REQUIRE_EQ(validateJailParameters("host.hostuuid=123e4567-e89b-12d3-a456-426614174000 host.hostid=993178332"), std::string());
  ATF_REQUIRE_EQ(validateJailParameters("host.hostid=4294967295 host.hostuuid=00000000-0000-4000-8000-000000000000"), std::string());
  // The pre-1.1.35 line/metachar rules still apply on top.
  ATF_REQUIRE(!validateJailParameters("allow.raw_sockets=1\nexec.prestart=/x").empty());
  ATF_REQUIRE(!validateJailParameters("allow.raw_sockets=$(id)").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(jail_parameters_per_user_rejects_enforce_statfs0);
ATF_TEST_CASE_BODY(jail_parameters_per_user_rejects_enforce_statfs0) {
  // 1.1.86: a per-user caller may not set enforce_statfs=0; a root
  // caller still can.
  ATF_REQUIRE(!validateJailParameters("enforce_statfs=0", /*perUser=*/true).empty());
  ATF_REQUIRE_EQ(validateJailParameters("enforce_statfs=0"), std::string());     // root ok
  ATF_REQUIRE_EQ(validateJailParameters("enforce_statfs=2", true), std::string());
  // allow.mount* is NOT refused — crate sends it (true for ZFS jails)
  // on every create_jail, so the common rootless path keeps working.
  ATF_REQUIRE_EQ(validateJailParameters("allow.mount=false allow.mount.zfs=false", true), std::string());
  ATF_REQUIRE_EQ(validateJailParameters("allow.mount=true allow.mount.zfs=true", true), std::string());
  ATF_REQUIRE_EQ(validateJailParameters("allow.raw_sockets=1 children.max=8", true), std::string());
  // threaded through validateCreateJail
  CreateJailReq r;
  r.name = "web"; r.path = "/var/run/crate/1000/web"; r.hostname = "web";
  r.parameters = "enforce_statfs=0";
  ATF_REQUIRE(!validateCreateJail(r, /*perUser=*/true).empty());
  ATF_REQUIRE_EQ(validateCreateJail(r, /*perUser=*/false), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(apply_devfs_rules_restricts_glob_vocabulary);
ATF_TEST_CASE_BODY(apply_devfs_rules_restricts_glob_vocabulary) {
  // 1.1.86: apply_devfs_rules accepts only the globs crate emits.
  ApplyDevfsRulesReq r;
  r.mountPath = "/var/run/crate/1000/web/dev";
  r.ruleset = 12345;
  r.rules = {"hide", "path null unhide", "path bpf* unhide",
             "path dri unhide", "path dri/* unhide", "include 4"};
  ATF_REQUIRE_EQ(validateApplyDevfsRules(r), std::string());   // all legitimate
  for (const char *bad : {"path kmem unhide", "path * unhide",
                          "path ada0 unhide", "path mem unhide"}) {
    ApplyDevfsRulesReq b = r;
    b.rules = {"hide", bad};
    ATF_REQUIRE(!validateApplyDevfsRules(b).empty());
  }
  // The shape-only form (root path) still takes any well-formed glob.
  ATF_REQUIRE_EQ(validateDevfsRuleSpec("path kmem unhide"), std::string());
  ATF_REQUIRE(!validateDevfsRuleSpec("path kmem unhide", /*classVocabularyOnly=*/true).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(mount_nullfs_validates_both_paths);
ATF_TEST_CASE_BODY(mount_nullfs_validates_both_paths) {
  MountNullfsReq r;
  r.source = "/host/data";
  r.target = "/zroot/jails/alpine/data";
  ATF_REQUIRE_EQ(validateMountNullfs(r), std::string());
  r.target = "../etc";
  ATF_REQUIRE(!validateMountNullfs(r).empty());
  r.target = "/zroot/jails/alpine/data";
  r.source = "";
  ATF_REQUIRE(!validateMountNullfs(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(set_rctl_uses_retune_validators);
ATF_TEST_CASE_BODY(set_rctl_uses_retune_validators) {
  SetRctlReq r;
  r.jid = 5;
  r.key = "pcpu";
  r.rawValue = "20";
  ATF_REQUIRE_EQ(validateSetRctl(r), std::string());

  r.key = "totally-fake-key";
  ATF_REQUIRE(!validateSetRctl(r).empty());

  r.key = "pcpu";
  r.rawValue = "200000"; // 1.1.102: pcpu range 0..kMaxPcpu (100 per core)
  ATF_REQUIRE(!validateSetRctl(r).empty());

  r.rawValue = "20";
  r.jid = 0;
  ATF_REQUIRE(!validateSetRctl(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(attach_zfs_requires_jid_and_dataset);
ATF_TEST_CASE_BODY(attach_zfs_requires_jid_and_dataset) {
  AttachZfsReq r;
  r.jid = 5;
  r.dataset = "zroot/jails/alpine/data";
  ATF_REQUIRE_EQ(validateAttachZfs(r), std::string());

  r.jid = -1;
  ATF_REQUIRE(!validateAttachZfs(r).empty());

  r.jid = 5;
  r.dataset = "/zroot/jails/alpine/data"; // leading slash
  ATF_REQUIRE(!validateAttachZfs(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(configure_iface_requires_at_least_one_addr);
ATF_TEST_CASE_BODY(configure_iface_requires_at_least_one_addr) {
  ConfigureIfaceReq r;
  r.jid = 7;
  r.ifname = "epair0b";
  r.bridge = "bridge0";
  r.ipv4Cidr = "10.66.1.5/24";
  ATF_REQUIRE_EQ(validateConfigureIface(r), std::string());

  // 1.1.43: both empty is the "move-only" request run_net.cpp sends for
  // every epair / passthrough move under rootless (the handler moves
  // the iface and leaves it down). It was rejected with 400 until
  // 1.1.43, which broke every rootless network setup at the move.
  r.ipv4Cidr.clear();
  ATF_REQUIRE_EQ(validateConfigureIface(r), std::string());
  r.bridge.clear();
  r.macAddr.clear();
  ATF_REQUIRE_EQ(validateConfigureIface(r), std::string());

  // ipv6 only is fine
  r.ipv6Cidr = "fd00::5/64";
  ATF_REQUIRE_EQ(validateConfigureIface(r), std::string());
}

// 1.1.135: a per-user caller moves the b half of its epair; the a half
// stays on the host, where its epair quota counts the pair
ATF_TEST_CASE_WITHOUT_HEAD(configure_iface_per_user_moves_the_b_half);
ATF_TEST_CASE_BODY(configure_iface_per_user_moves_the_b_half) {
  ConfigureIfaceReq r;
  r.jid = 7;
  r.ifname = "epair3b";
  ATF_REQUIRE_EQ(validateConfigureIface(r, true), std::string());
  r.bridge = "bridge7";
  ATF_REQUIRE_EQ(validateConfigureIface(r, true), std::string());
  r.ifname = "epair3a";
  ATF_REQUIRE(validateConfigureIface(r, true).find("b half") != std::string::npos);
  ATF_REQUIRE_EQ(validateConfigureIface(r), std::string());   // root / the HTTP path
  r.bridge.clear();
  ATF_REQUIRE(!validateConfigureIface(r, true).empty());
  ATF_REQUIRE_EQ(validateConfigureIface(r), std::string());
  // not an epair: authz decides (a per-user caller owns epairs only)
  r.ifname = "vtnet1";
  ATF_REQUIRE_EQ(validateConfigureIface(r, true), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(configure_iface_validates_mac);
ATF_TEST_CASE_BODY(configure_iface_validates_mac) {
  ConfigureIfaceReq r;
  r.jid = 7;
  r.ifname = "epair0b";
  r.ipv4Cidr = "10.66.1.5/24";
  r.macAddr = "01:23:45:67:89:ab"; // multicast bit
  ATF_REQUIRE(!validateConfigureIface(r).empty());

  r.macAddr = "02:23:45:67:89:ab"; // unicast
  ATF_REQUIRE_EQ(validateConfigureIface(r), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(add_pf_rule_requires_anchor_and_text);
ATF_TEST_CASE_BODY(add_pf_rule_requires_anchor_and_text) {
  AddPfRuleReq r;
  r.anchor = "crate";
  r.ruleText = "pass on em0 from 10.0.0.0/24";
  ATF_REQUIRE_EQ(validateAddPfRule(r), std::string());

  // 1.1.72: an anchor's text is one rule per line — what crate sends
  r.ruleText = "rule1\nrule2";
  ATF_REQUIRE_EQ(validateAddPfRule(r), std::string());
  r.ruleText = "rule1\nrule2;rm";
  ATF_REQUIRE(!validateAddPfRule(r).empty());

  r.ruleText = "pass";
  r.anchor = "crate;rm";
  ATF_REQUIRE(!validateAddPfRule(r).empty());
}

// 1.1.72: the rulesets PfctlOps / AutoFwPure build (newline-terminated)
ATF_TEST_CASE_WITHOUT_HEAD(pf_ruleset_multi_line);
ATF_TEST_CASE_BODY(pf_ruleset_multi_line) {
  const std::string policy =
    "block drop quick from 10.66.0.2 to 192.0.2.0/24\n"
    "pass out quick proto tcp from 10.66.0.2 to any port 443\n"
    "pass out quick proto udp from 10.66.0.2 to any port 53\n"
    "block drop all\n";
  ATF_REQUIRE_EQ(validatePfRuleset(policy), std::string());
  ATF_REQUIRE_EQ(validatePfRuleset("nat on em0 from 10.66.0.2 to any -> (em0)\n"
                                   "rdr pass on em0 proto tcp from any to (em0) port 8080 -> 10.66.0.2 port 80\n"),
                 std::string());
  ATF_REQUIRE_EQ(validatePfRuleset("one rule, no newline"), std::string());
  ATF_REQUIRE_EQ(validatePfRuleset("a\n\nb\n"), std::string());          // blank line
  ATF_REQUIRE(!validatePfRuleset("").empty());
  ATF_REQUIRE(!validatePfRuleset("\n\n").empty());                          // no rules
  ATF_REQUIRE(validatePfRuleset("pass\nblock $x\n").find("line 2") != std::string::npos);
  ATF_REQUIRE(!validatePfRuleset("pass\r\nblock\n").empty());              // CR
  ATF_REQUIRE(!validatePfRuleset(std::string("pass\n\0block", 11)).empty());// NUL
  ATF_REQUIRE(!validatePfRuleset(std::string(kPfRulesetMaxBytes + 1, 'a')).empty());
  // a single line keeps the single-rule limit
  ATF_REQUIRE(!validatePfRuleset(std::string(2000, 'a')).empty());
  // add_ipfw_rule & co. stay single-line
  ATF_REQUIRE(!validateRuleText("rule1\nrule2").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(add_ipfw_rule_validates_set_number_action);
ATF_TEST_CASE_BODY(add_ipfw_rule_validates_set_number_action) {
  AddIpfwRuleReq r;
  r.set = 0;
  r.number = 100;
  r.action = "allow";
  r.body = "ip from any to any";
  ATF_REQUIRE_EQ(validateAddIpfwRule(r), std::string());

  r.set = 32;
  ATF_REQUIRE(!validateAddIpfwRule(r).empty());

  r.set = 0;
  r.number = 0;
  ATF_REQUIRE(!validateAddIpfwRule(r).empty());

  r.number = 100;
  r.action = "permit";
  ATF_REQUIRE(!validateAddIpfwRule(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(destroy_jail_minimal);
ATF_TEST_CASE_BODY(destroy_jail_minimal) {
  DestroyJailReq r;
  r.name = "alpine";
  ATF_REQUIRE_EQ(validateDestroyJail(r), std::string());
  r.name = "../etc";
  ATF_REQUIRE(!validateDestroyJail(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(teardown_iface_minimal);
ATF_TEST_CASE_BODY(teardown_iface_minimal) {
  TeardownIfaceReq r;
  r.ifname = "epair0a";
  ATF_REQUIRE_EQ(validateTeardownIface(r), std::string());
  r.ifname = "name with space";
  ATF_REQUIRE(!validateTeardownIface(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(set_iface_up_minimal);
ATF_TEST_CASE_BODY(set_iface_up_minimal) {
  SetIfaceUpReq r;
  r.ifname = "epair0a";
  ATF_REQUIRE_EQ(validateSetIfaceUp(r), std::string());
  r.ifname = ""; // empty -> reject
  ATF_REQUIRE(!validateSetIfaceUp(r).empty());
  r.ifname = "name with space";
  ATF_REQUIRE(!validateSetIfaceUp(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(disable_iface_offload_minimal);
ATF_TEST_CASE_BODY(disable_iface_offload_minimal) {
  DisableIfaceOffloadReq r;
  r.ifname = "epair0a";
  ATF_REQUIRE_EQ(validateDisableIfaceOffload(r), std::string());
  r.ifname = "name;rm";
  ATF_REQUIRE(!validateDisableIfaceOffload(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(bridge_add_member_minimal);
ATF_TEST_CASE_BODY(bridge_add_member_minimal) {
  BridgeAddMemberReq r;
  r.bridge = "bridge0";
  r.member = "epair0a";
  ATF_REQUIRE_EQ(validateBridgeAddMember(r), std::string());
  // Empty member -> error
  r.member = "";
  std::string e = validateBridgeAddMember(r);
  ATF_REQUIRE(!e.empty());
  ATF_REQUIRE(e.find("member") != std::string::npos);
  // Empty bridge -> error
  r.bridge = "";
  r.member = "epair0a";
  e = validateBridgeAddMember(r);
  ATF_REQUIRE(!e.empty());
  ATF_REQUIRE(e.find("bridge") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(bridge_del_member_minimal);
ATF_TEST_CASE_BODY(bridge_del_member_minimal) {
  BridgeDelMemberReq r;
  r.bridge = "bridge0";
  r.member = "epair0a";
  ATF_REQUIRE_EQ(validateBridgeDelMember(r), std::string());
  r.bridge = "name with space";
  ATF_REQUIRE(!validateBridgeDelMember(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(create_epair_no_fields_required);
ATF_TEST_CASE_BODY(create_epair_no_fields_required) {
  CreateEpairReq r;
  ATF_REQUIRE_EQ(validateCreateEpair(r), std::string());
  // 1.1.150: the run's pid, when sent
  r.runPid = 99999;
  ATF_REQUIRE_EQ(validateCreateEpair(r), std::string());
  r.runPid = 100000;
  ATF_REQUIRE(!validateCreateEpair(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(set_loginclass_rctl_validates);
ATF_TEST_CASE_BODY(set_loginclass_rctl_validates) {
  SetLoginclassRctlReq r;
  r.loginclass = "crate-1000";
  r.key = "memoryuse";
  r.rawValue = "4G";
  ATF_REQUIRE_EQ(validateSetLoginclassRctl(r), std::string());

  // Bad loginclass (no crate- prefix)
  r.loginclass = "ops";
  ATF_REQUIRE(!validateSetLoginclassRctl(r).empty());

  // Bad key (not in RCTL whitelist)
  r.loginclass = "crate-1000";
  r.key = "totally-fake-key";
  ATF_REQUIRE(!validateSetLoginclassRctl(r).empty());

  // pcpu out of range (1.1.102: 200 is two cores, valid)
  r.key = "pcpu";
  r.rawValue = "200000";
  ATF_REQUIRE(!validateSetLoginclassRctl(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(clear_loginclass_rctl_validates);
ATF_TEST_CASE_BODY(clear_loginclass_rctl_validates) {
  ClearLoginclassRctlReq r;
  r.loginclass = "crate-1000";
  r.key = "memoryuse";
  ATF_REQUIRE_EQ(validateClearLoginclassRctl(r), std::string());

  // No value field on clear — but still validates loginclass + key
  r.loginclass = "Bad-LoginClass";
  ATF_REQUIRE(!validateClearLoginclassRctl(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(set_iface_inet_addr_minimal);
ATF_TEST_CASE_BODY(set_iface_inet_addr_minimal) {
  SetIfaceInetAddrReq r;
  r.ifname = "epair0a";
  r.addr = "10.0.0.1";
  r.prefixLen = 31;
  ATF_REQUIRE_EQ(validateSetIfaceInetAddr(r), std::string());

  // Bad iface
  r.ifname = "name;rm";
  ATF_REQUIRE(!validateSetIfaceInetAddr(r).empty());

  // Bad addr
  r.ifname = "epair0a";
  r.addr = "999.999.999.999";
  ATF_REQUIRE(!validateSetIfaceInetAddr(r).empty());

  // Out-of-range prefix
  r.addr = "10.0.0.1";
  r.prefixLen = 33;
  ATF_REQUIRE(!validateSetIfaceInetAddr(r).empty());

  // 1.1.128: a per-user caller sets only the epair half's own address
  r.prefixLen = 31;
  r.addr = "10.0.0.100";   // epair0a: RunPure::epairIp4(0, 0)
  ATF_REQUIRE_EQ(validateSetIfaceInetAddr(r, true), std::string());
  r.addr = "10.0.0.101";   // the jail half's
  ATF_REQUIRE(!validateSetIfaceInetAddr(r, true).empty());
  r.addr = "10.0.2.3";     // the host's resolver, say
  ATF_REQUIRE(!validateSetIfaceInetAddr(r, true).empty());
  ATF_REQUIRE_EQ(validateSetIfaceInetAddr(r), std::string());   // root / trusted: as before
  r.ifname = "epair0b";
  r.addr = "10.0.0.101";
  ATF_REQUIRE_EQ(validateSetIfaceInetAddr(r, true), std::string());
  r.ifname = "bridge0";
  ATF_REQUIRE(!validateSetIfaceInetAddr(r, true).empty());
  SetIfaceInetAddrReq v6;
  v6.inet6 = true;
  v6.ifname = "epair3a";
  v6.prefixLen = 126;
  v6.addr = RunPure::epairIp6(3, 0);
  ATF_REQUIRE_EQ(validateSetIfaceInetAddr(v6, true), std::string());
  v6.addr = RunPure::epairIp6(3, 1);
  ATF_REQUIRE(!validateSetIfaceInetAddr(v6, true).empty());
  ATF_REQUIRE(epairOwnAddressRefusal("epair3a", "10.0.0.106", false).empty());
  ATF_REQUIRE(!epairOwnAddressRefusal("em0", "10.0.0.106", false).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(reclaim_iface_from_vnet_minimal);
ATF_TEST_CASE_BODY(reclaim_iface_from_vnet_minimal) {
  ReclaimIfaceFromVnetReq r;
  r.ifname = "em0";
  r.jailName = "web";
  ATF_REQUIRE_EQ(validateReclaimIfaceFromVnet(r), std::string());

  // Bad ifname (shell metachar)
  r.ifname = "em0; rm -rf /";
  ATF_REQUIRE(!validateReclaimIfaceFromVnet(r).empty());

  // Bad jail name
  r.ifname = "em0";
  r.jailName = "../etc/passwd";
  ATF_REQUIRE(!validateReclaimIfaceFromVnet(r).empty());

  // Empty ifname
  r.ifname = "";
  r.jailName = "web";
  ATF_REQUIRE(!validateReclaimIfaceFromVnet(r).empty());

  // Empty jail name
  r.ifname = "em0";
  r.jailName = "";
  ATF_REQUIRE(!validateReclaimIfaceFromVnet(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(flush_pf_anchor_minimal);
ATF_TEST_CASE_BODY(flush_pf_anchor_minimal) {
  FlushPfAnchorReq r;

  // Canonical "crate/<jail>" nested anchor form — the real-world
  // shape produced by lib/run.cpp's per-container firewall and
  // auto-fw paths. Requires the 1.1.2 validateAnchorName fix.
  r.anchor = "crate/web";
  ATF_REQUIRE_EQ(validateFlushPfAnchor(r), std::string());

  // Plain anchor name (no slash) also valid.
  r.anchor = "crate";
  ATF_REQUIRE_EQ(validateFlushPfAnchor(r), std::string());

  // Empty anchor.
  r.anchor = "";
  ATF_REQUIRE(!validateFlushPfAnchor(r).empty());

  // Shell metachar still rejected — '/' allowance does NOT relax
  // the character whitelist for ';', space, '`', etc.
  r.anchor = "crate; pfctl -F all";
  ATF_REQUIRE(!validateFlushPfAnchor(r).empty());

  r.anchor = "crate web";
  ATF_REQUIRE(!validateFlushPfAnchor(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(query_jail_rctl_minimal);
ATF_TEST_CASE_BODY(query_jail_rctl_minimal) {
  QueryJailRctlReq r;
  r.jid = 42;
  ATF_REQUIRE_EQ(validateQueryJailRctl(r), std::string());

  // jid=1 (lowest valid jid)
  r.jid = 1;
  ATF_REQUIRE_EQ(validateQueryJailRctl(r), std::string());

  // 1.1.100: jids go to JAIL_MAX (999999), not to 65535
  r.jid = 65535;
  ATF_REQUIRE_EQ(validateQueryJailRctl(r), std::string());
  r.jid = 70000;
  ATF_REQUIRE_EQ(validateQueryJailRctl(r), std::string());
  r.jid = 999999;   // highest valid
  ATF_REQUIRE_EQ(validateQueryJailRctl(r), std::string());

  // 1.1.175: exact is of the rules; the usage has one form
  r.limits = true;
  r.exact = true;
  ATF_REQUIRE_EQ(validateQueryJailRctl(r), std::string());
  r.limits = false;
  ATF_REQUIRE_EQ(validateQueryJailRctl(r), std::string("exact: only with limits"));
  r.exact = false;

  // jid=0 — invalid (jail(8) starts at jid=1)
  r.jid = 0;
  ATF_REQUIRE(!validateQueryJailRctl(r).empty());

  // jid out of range
  r.jid = 1000000;
  ATF_REQUIRE(!validateQueryJailRctl(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(signal_jail_minimal);
ATF_TEST_CASE_BODY(signal_jail_minimal) {
  SignalJailReq r;
  r.jid = 42;
  r.signal = "TERM";
  ATF_REQUIRE_EQ(validateSignalJail(r), std::string());

  // All whitelisted signals.
  for (const char *sig : {"TERM", "KILL", "HUP", "INT"}) {
    r.signal = sig;
    ATF_REQUIRE_EQ(validateSignalJail(r), std::string());
  }

  // 1.1.80: their numbers, for the handler's kill(2)
  ATF_REQUIRE_EQ(PrivOpsPure::signalNumber("TERM"), 15);
  ATF_REQUIRE_EQ(PrivOpsPure::signalNumber("KILL"), 9);
  ATF_REQUIRE_EQ(PrivOpsPure::signalNumber("HUP"), 1);
  ATF_REQUIRE_EQ(PrivOpsPure::signalNumber("INT"), 2);
  for (const char *bad : {"", "STOP", "9", "term", "SIGTERM", "USR1"})
    ATF_REQUIRE_EQ(PrivOpsPure::signalNumber(bad), 0);

  // jid=0 — invalid.
  r.jid = 0;
  r.signal = "TERM";
  ATF_REQUIRE(!validateSignalJail(r).empty());
  // 1.1.100: up to JAIL_MAX
  r.jid = 999999;  ATF_REQUIRE_EQ(validateSignalJail(r), std::string());
  r.jid = 1000000; ATF_REQUIRE(!validateSignalJail(r).empty());
  ATF_REQUIRE_EQ(PrivOpsPure::validateJid(1), std::string());
  ATF_REQUIRE_EQ(PrivOpsPure::validateJid(PrivOpsPure::kMaxJid), std::string());
  ATF_REQUIRE_EQ(PrivOpsPure::validateJid(0), "jid: out of range (1..999999)");

  // Non-whitelisted signal (STOP could wedge a jail).
  r.jid = 42;
  r.signal = "STOP";
  ATF_REQUIRE(!validateSignalJail(r).empty());

  // Signal number rejected — name only.
  r.signal = "9";
  ATF_REQUIRE(!validateSignalJail(r).empty());

  // "SIG"-prefixed rejected.
  r.signal = "SIGTERM";
  ATF_REQUIRE(!validateSignalJail(r).empty());

  // Empty signal.
  r.signal = "";
  ATF_REQUIRE(!validateSignalJail(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(add_devfs_unhide_rule_minimal);
ATF_TEST_CASE_BODY(add_devfs_unhide_rule_minimal) {
  AddDevfsUnhideRuleReq r;
  r.mountPath = "/var/run/crate/web/dev";
  r.pathPattern = "dri";
  ATF_REQUIRE_EQ(validateAddDevfsUnhideRule(r), std::string());

  // Glob form — common for GPU unhide.
  r.pathPattern = "dri/*";
  ATF_REQUIRE_EQ(validateAddDevfsUnhideRule(r), std::string());

  // Nested glob.
  r.pathPattern = "snd/by-name/*";
  ATF_REQUIRE_EQ(validateAddDevfsUnhideRule(r), std::string());

  // Empty path pattern.
  r.pathPattern = "";
  ATF_REQUIRE(!validateAddDevfsUnhideRule(r).empty());

  // Leading slash — rejected (devfs paths are relative to the mount).
  r.pathPattern = "/dri";
  ATF_REQUIRE(!validateAddDevfsUnhideRule(r).empty());

  // Shell metachar — rejected.
  r.pathPattern = "dri; rm -rf /";
  ATF_REQUIRE(!validateAddDevfsUnhideRule(r).empty());

  // Backtick — rejected.
  r.pathPattern = "dri/`whoami`";
  ATF_REQUIRE(!validateAddDevfsUnhideRule(r).empty());

  // Bad mount path.
  r.pathPattern = "dri";
  r.mountPath = "not-absolute";
  ATF_REQUIRE(!validateAddDevfsUnhideRule(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(apply_devfs_ruleset_minimal);
ATF_TEST_CASE_BODY(apply_devfs_ruleset_minimal) {
  ApplyDevfsRulesetReq r;
  r.mountPath = "/var/run/crate/web/dev";
  r.ruleset = 4;
  ATF_REQUIRE_EQ(validateApplyDevfsRuleset(r), std::string());

  // Boundary: ruleset=1 (lowest) + ruleset=65535 (highest).
  r.ruleset = 1;
  ATF_REQUIRE_EQ(validateApplyDevfsRuleset(r), std::string());
  r.ruleset = 65535;
  ATF_REQUIRE_EQ(validateApplyDevfsRuleset(r), std::string());

  // ruleset=0 — invalid (devfs ruleset 0 is the "no rules"
  // default; explicit value required).
  r.ruleset = 0;
  ATF_REQUIRE(!validateApplyDevfsRuleset(r).empty());

  // Empty mount path.
  r.ruleset = 4;
  r.mountPath = "";
  ATF_REQUIRE(!validateApplyDevfsRuleset(r).empty());

  // Relative mount path — rejected by validateAbsolutePath.
  r.mountPath = "var/run/crate/web/dev";
  ATF_REQUIRE(!validateApplyDevfsRuleset(r).empty());

  // Shell metachar in path.
  r.mountPath = "/var/run/crate/web/dev; rm -rf /";
  ATF_REQUIRE(!validateApplyDevfsRuleset(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(set_jail_cpuset_minimal);
ATF_TEST_CASE_BODY(set_jail_cpuset_minimal) {
  SetJailCpusetReq r;
  r.jid = 42;
  r.cpuset = "0-3";
  ATF_REQUIRE_EQ(validateSetJailCpuset(r), std::string());

  // Comma-separated list.
  r.cpuset = "0,2,4,6";
  ATF_REQUIRE_EQ(validateSetJailCpuset(r), std::string());

  // Mixed range + list.
  r.cpuset = "0-3,8,12-15";
  ATF_REQUIRE_EQ(validateSetJailCpuset(r), std::string());

  // jid=0 — invalid.
  r.jid = 0;
  ATF_REQUIRE(!validateSetJailCpuset(r).empty());

  // jid out of range (1.1.100: past JAIL_MAX).
  r.jid = 1000000;
  ATF_REQUIRE(!validateSetJailCpuset(r).empty());
  r.jid = 70000;
  r.cpuset = "0-3";
  ATF_REQUIRE_EQ(validateSetJailCpuset(r), std::string());

  // Empty cpuset.
  r.jid = 42;
  r.cpuset = "";
  ATF_REQUIRE(!validateSetJailCpuset(r).empty());

  // Shell metachar in cpuset — rejected.
  r.cpuset = "0; rm -rf /";
  ATF_REQUIRE(!validateSetJailCpuset(r).empty());

  // Letter in cpuset — rejected.
  r.cpuset = "0-3,foo";
  ATF_REQUIRE(!validateSetJailCpuset(r).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(configure_ipfw_nat_minimal);
ATF_TEST_CASE_BODY(configure_ipfw_nat_minimal) {
  ConfigureIpfwNatReq r;
  r.number = 100;
  r.config = "ip 192.168.1.1";
  ATF_REQUIRE_EQ(validateConfigureIpfwNat(r), std::string());

  // Real-world body — redirect_port for inbound NAT.
  r.config = "redirect_port tcp 10.0.0.1:80 192.168.1.1:80";
  ATF_REQUIRE_EQ(validateConfigureIpfwNat(r), std::string());

  // number=0 — invalid.
  r.number = 0;
  ATF_REQUIRE(!validateConfigureIpfwNat(r).empty());

  // number out of range.
  r.number = 70000;
  ATF_REQUIRE(!validateConfigureIpfwNat(r).empty());

  // Shell metachar in config — rejected by validateRuleText.
  r.number = 1;
  r.config = "ip 192.168.1.1; pfctl -F all";
  ATF_REQUIRE(!validateConfigureIpfwNat(r).empty());

  // Newline in config — rejected.
  r.config = "ip 192.168.1.1\nip 10.0.0.1";
  ATF_REQUIRE(!validateConfigureIpfwNat(r).empty());

  // Empty config — rejected.
  r.config = "";
  ATF_REQUIRE(!validateConfigureIpfwNat(r).empty());
}

// --- exec_in_jail (1.1.40) ---

ATF_TEST_CASE_WITHOUT_HEAD(exec_in_jail_validation);
ATF_TEST_CASE_BODY(exec_in_jail_validation) {
  ExecInJailReq r;
  r.jid  = 42;
  r.argv = {"/bin/sh", "-c", "echo hi"};
  ATF_REQUIRE_EQ(validateExecInJail(r), std::string());

  // root (empty or explicit) and a regular user both pass.
  r.user = "root";  ATF_REQUIRE_EQ(validateExecInJail(r), std::string());
  r.user = "alice"; ATF_REQUIRE_EQ(validateExecInJail(r), std::string());
  r.term = "xterm-256color"; ATF_REQUIRE_EQ(validateExecInJail(r), std::string());

  // jid range.
  r.jid = 0;     ATF_REQUIRE(!validateExecInJail(r).empty());
  r.jid = 1000000; ATF_REQUIRE(!validateExecInJail(r).empty());   // 1.1.100: past JAIL_MAX
  r.jid = 70000;   ATF_REQUIRE_EQ(validateExecInJail(r), std::string());
  r.jid = 42;

  // argv must be non-empty and argv[0] absolute — the daemon execve()s
  // it after jail_attach, no PATH search, no shell.
  r.argv = {};                 ATF_REQUIRE(!validateExecInJail(r).empty());
  r.argv = {"sh"};             ATF_REQUIRE(!validateExecInJail(r).empty());
  r.argv = {""};               ATF_REQUIRE(!validateExecInJail(r).empty());
  r.argv = {"/bin/sh"};        ATF_REQUIRE_EQ(validateExecInJail(r), std::string());

  // Bounds: argument count and total bytes.
  r.argv.assign(kExecInJailMaxArgs + 1, "x");
  r.argv[0] = "/bin/echo";
  ATF_REQUIRE(validateExecInJail(r).find("arguments") != std::string::npos);
  r.argv = {"/bin/echo", std::string(kExecInJailMaxArgvBytes, 'a')};
  ATF_REQUIRE(validateExecInJail(r).find("total size") != std::string::npos);

  // Embedded NUL cannot be a C string.
  r.argv = {"/bin/echo", std::string("a\0b", 3)};
  ATF_REQUIRE(validateExecInJail(r).find("NUL") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(exec_in_jail_user_and_term_charsets);
ATF_TEST_CASE_BODY(exec_in_jail_user_and_term_charsets) {
  ATF_REQUIRE_EQ(validateJailUserName(""), std::string());
  ATF_REQUIRE_EQ(validateJailUserName("root"), std::string());
  ATF_REQUIRE_EQ(validateJailUserName("_svc-user.1"), std::string());
  ATF_REQUIRE(!validateJailUserName("1abc").empty());          // leading digit
  ATF_REQUIRE(!validateJailUserName("-abc").empty());          // leading dash
  ATF_REQUIRE(!validateJailUserName("al ice").empty());        // space
  ATF_REQUIRE(!validateJailUserName("alice;id").empty());      // shell meta
  ATF_REQUIRE(!validateJailUserName(std::string(33, 'a')).empty());

  ATF_REQUIRE_EQ(validateTermName(""), std::string());
  ATF_REQUIRE_EQ(validateTermName("xterm-256color"), std::string());
  ATF_REQUIRE_EQ(validateTermName("screen.xterm+kitty"), std::string());
  ATF_REQUIRE(!validateTermName("xterm;rm -rf /").empty());
  ATF_REQUIRE(!validateTermName("a=b").empty());
  ATF_REQUIRE(!validateTermName(std::string(65, 'x')).empty());
}

// --- 1.1.41: host-side primitives ---

ATF_TEST_CASE_WITHOUT_HEAD(host_primitives_1141_validation);
ATF_TEST_CASE_BODY(host_primitives_1141_validation) {
  SetIfaceMacReq m;
  m.ifname = "epair0a"; m.mac = "02:00:11:22:33:44";
  ATF_REQUIRE_EQ(validateSetIfaceMac(m), std::string());
  m.mac = "";                      ATF_REQUIRE(!validateSetIfaceMac(m).empty());   // explicit set needs a MAC
  m.mac = "02:00:11:22:33";        ATF_REQUIRE(!validateSetIfaceMac(m).empty());
  m.mac = "02:00:11:22:33:44"; m.ifname = "epair0a; rm";
  ATF_REQUIRE(!validateSetIfaceMac(m).empty());

  DeleteIpfwNatReq n;
  n.number = 1;     ATF_REQUIRE_EQ(validateDeleteIpfwNat(n), std::string());
  n.number = 65534; ATF_REQUIRE_EQ(validateDeleteIpfwNat(n), std::string());
  n.number = 0;     ATF_REQUIRE(!validateDeleteIpfwNat(n).empty());
  n.number = 65535; ATF_REQUIRE(!validateDeleteIpfwNat(n).empty());

  CreateBridgeReq b;
  b.name = "bridge0";   ATF_REQUIRE_EQ(validateCreateBridge(b), std::string());
  b.name = "bridge123"; ATF_REQUIRE_EQ(validateCreateBridge(b), std::string());
  // cloner names only — the daemon runs `ifconfig <name> create`
  // 1.1.82: and crate<N>, the default bridge of `mode: auto`
  b.name = "crate0";    ATF_REQUIRE_EQ(validateCreateBridge(b), std::string());
  b.name = "crate12";   ATF_REQUIRE_EQ(validateCreateBridge(b), std::string());
  b.name = "crate";     ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "crate0x";   ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "crated0";   ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "vtnet0";    ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "bridge";    ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "br0";       ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "bridge0a";  ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "epair0a";   ATF_REQUIRE(!validateCreateBridge(b).empty());
  b.name = "";          ATF_REQUIRE(!validateCreateBridge(b).empty());
}

// 1.1.62: apply_devfs_rules — the closed rulespec grammar.
ATF_TEST_CASE_WITHOUT_HEAD(apply_devfs_rules_validation);
ATF_TEST_CASE_BODY(apply_devfs_rules_validation) {
  ATF_REQUIRE_EQ(verbName(Verb::ApplyDevfsRules), std::string("apply_devfs_rules"));
  ATF_REQUIRE(parseVerb("apply_devfs_rules") == Verb::ApplyDevfsRules);

  // rulespecs
  ATF_REQUIRE_EQ(validateDevfsRuleSpec("hide"), std::string());
  ATF_REQUIRE_EQ(validateDevfsRuleSpec("include 4"), std::string());
  ATF_REQUIRE_EQ(validateDevfsRuleSpec("include 65535"), std::string());
  ATF_REQUIRE_EQ(validateDevfsRuleSpec("path null unhide"), std::string());
  ATF_REQUIRE_EQ(validateDevfsRuleSpec("path dri/* unhide"), std::string());
  ATF_REQUIRE_EQ(validateDevfsRuleSpec("path ugen0.2 unhide"), std::string());
  ATF_REQUIRE(!validateDevfsRuleSpec("").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("unhide").empty());                 // hide-all's inverse is not a rule
  ATF_REQUIRE(!validateDevfsRuleSpec("path dri/* hide").empty());        // only unhide
  ATF_REQUIRE(!validateDevfsRuleSpec("path /dri/* unhide").empty());     // relative to the mount
  ATF_REQUIRE(!validateDevfsRuleSpec("path dri/* unhide extra").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("path  dri unhide").empty());       // double space
  ATF_REQUIRE(!validateDevfsRuleSpec("path dri unhide ").empty());       // trailing space
  ATF_REQUIRE(!validateDevfsRuleSpec("path\tdri unhide").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("path 'dri' unhide").empty());      // no quoting, devfs gets argv
  ATF_REQUIRE(!validateDevfsRuleSpec("path dri;id unhide").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("include 0").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("include 65536").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("include 4 5").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("include x").empty());
  ATF_REQUIRE(!validateDevfsRuleSpec("path mem mode 0666").empty());     // mode/user/group are not offered
  ATF_REQUIRE(!validateDevfsRuleSpec("hide path null").empty());

  // the request
  ApplyDevfsRulesReq r;
  r.mountPath = "/jails/web/dev"; r.ruleset = 10042;
  r.rules = {"hide", "path null unhide", "path dri/* unhide"};
  ATF_REQUIRE_EQ(validateApplyDevfsRules(r), std::string());
  r.ruleset = 0;      ATF_REQUIRE(!validateApplyDevfsRules(r).empty());
  r.ruleset = 65536;  ATF_REQUIRE(!validateApplyDevfsRules(r).empty());
  r.ruleset = 10042;
  r.rules.clear();    ATF_REQUIRE(!validateApplyDevfsRules(r).empty());
  r.rules.assign(kApplyDevfsRulesMaxRules + 1, "hide");
  ATF_REQUIRE(!validateApplyDevfsRules(r).empty());
  r.rules = {"hide", "path dri/* hide"};
  ATF_REQUIRE(validateApplyDevfsRules(r).find("rule1") != std::string::npos);
  r.rules = {"hide"}; r.mountPath = "jails/web/dev";
  ATF_REQUIRE(!validateApplyDevfsRules(r).empty());
}

// 1.1.63: mount_tmpfs.
ATF_TEST_CASE_WITHOUT_HEAD(mount_tmpfs_validation);
ATF_TEST_CASE_BODY(mount_tmpfs_validation) {
  ATF_REQUIRE_EQ(verbName(Verb::MountTmpfs), std::string("mount_tmpfs"));
  ATF_REQUIRE(parseVerb("mount_tmpfs") == Verb::MountTmpfs);
  MountTmpfsReq r;
  r.target = "/jails/web/tmp";
  ATF_REQUIRE_EQ(validateMountTmpfs(r), std::string());
  r.size = "512m"; r.uid = "1001"; r.gid = "1001"; r.mode = "0700";
  ATF_REQUIRE_EQ(validateMountTmpfs(r), std::string());
  r.mode = "01777";                       ATF_REQUIRE_EQ(validateMountTmpfs(r), std::string());
  r.mode = "0778";                        ATF_REQUIRE(!validateMountTmpfs(r).empty());
  r.mode = "";
  r.gid = "";                             ATF_REQUIRE(!validateMountTmpfs(r).empty());   // uid without gid
  r.gid = "wheel";                        ATF_REQUIRE(!validateMountTmpfs(r).empty());
  r.gid = "0";
  r.size = "lots";                        ATF_REQUIRE(!validateMountTmpfs(r).empty());
  r.size = "0";                           ATF_REQUIRE(!validateMountTmpfs(r).empty());
  r.size = "";
  r.target = "jails/web/tmp";             ATF_REQUIRE(!validateMountTmpfs(r).empty());
  r.target = "/jails/web/../../tmp";      ATF_REQUIRE(!validateMountTmpfs(r).empty());
}

// 1.1.76: mount_devfs — only at a jail's /dev.
ATF_TEST_CASE_WITHOUT_HEAD(mount_devfs_validation);
ATF_TEST_CASE_BODY(mount_devfs_validation) {
  ATF_REQUIRE_EQ(verbName(Verb::MountDevfs), std::string("mount_devfs"));
  ATF_REQUIRE(parseVerb("mount_devfs") == Verb::MountDevfs);
  MountDevfsReq r;
  r.target = "/var/run/crate/1001/jail-web-1/dev";  ATF_REQUIRE_EQ(validateMountDevfs(r), std::string());
  r.target = "/j/dev";                               ATF_REQUIRE_EQ(validateMountDevfs(r), std::string());
  r.target = "/dev";                                 ATF_REQUIRE(!validateMountDevfs(r).empty());   // the host's own
  r.target = "/j/devices";                           ATF_REQUIRE(!validateMountDevfs(r).empty());
  r.target = "/j/foodev";                            ATF_REQUIRE(!validateMountDevfs(r).empty());
  r.target = "/j/dev/";                              ATF_REQUIRE(!validateMountDevfs(r).empty());
  r.target = "/j/tmp";                               ATF_REQUIRE(!validateMountDevfs(r).empty());
  r.target = "j/dev";                                ATF_REQUIRE(!validateMountDevfs(r).empty());
  r.target = "/j/../dev";                            ATF_REQUIRE(!validateMountDevfs(r).empty());
  r.target = "";                                     ATF_REQUIRE(!validateMountDevfs(r).empty());
}

// 1.1.57: acquire/release_fw_lease + set_iface_inet_addr inet6.
ATF_TEST_CASE_WITHOUT_HEAD(fw_lease_and_inet6_validation);
ATF_TEST_CASE_BODY(fw_lease_and_inet6_validation) {
  ATF_REQUIRE_EQ(verbName(Verb::AcquireFwLease), std::string("acquire_fw_lease"));
  ATF_REQUIRE(parseVerb("release_fw_lease") == Verb::ReleaseFwLease);

  AcquireFwLeaseReq a;
  a.jid = 7; a.slot = true;              ATF_REQUIRE_EQ(validateAcquireFwLease(a), std::string());
  a.slot = false; a.fwd4 = true;         ATF_REQUIRE_EQ(validateAcquireFwLease(a), std::string());
  a.fwd4 = false; a.fwd6 = true;         ATF_REQUIRE_EQ(validateAcquireFwLease(a), std::string());
  a.fwd6 = false;                        ATF_REQUIRE(!validateAcquireFwLease(a).empty());   // nothing asked
  a.bridgePfil = true;                   ATF_REQUIRE_EQ(validateAcquireFwLease(a), std::string());   // 1.1.85: asked alone
  a.bridgePfil = false;
  a.slot = true; a.jid = 0;              ATF_REQUIRE(!validateAcquireFwLease(a).empty());
  a.jid = 65536;                         ATF_REQUIRE_EQ(validateAcquireFwLease(a), std::string());   // 1.1.100
  a.jid = 1000000;                       ATF_REQUIRE(!validateAcquireFwLease(a).empty());

  ReleaseFwLeaseReq r;
  r.jid = 1;      ATF_REQUIRE_EQ(validateReleaseFwLease(r), std::string());
  r.jid = 65535;  ATF_REQUIRE_EQ(validateReleaseFwLease(r), std::string());
  r.jid = 999999; ATF_REQUIRE_EQ(validateReleaseFwLease(r), std::string());   // 1.1.100
  r.jid = 1000000; ATF_REQUIRE(!validateReleaseFwLease(r).empty());
  r.jid = 0;      ATF_REQUIRE(!validateReleaseFwLease(r).empty());

  SetIfaceInetAddrReq i;
  i.ifname = "epair3a"; i.addr = "fd00::1"; i.prefixLen = 126; i.inet6 = true;
  ATF_REQUIRE_EQ(validateSetIfaceInetAddr(i), std::string());
  i.prefixLen = 128;  ATF_REQUIRE_EQ(validateSetIfaceInetAddr(i), std::string());
  i.prefixLen = 129;  ATF_REQUIRE(!validateSetIfaceInetAddr(i).empty());
  i.prefixLen = 64; i.addr = "10.0.0.1";      ATF_REQUIRE(!validateSetIfaceInetAddr(i).empty());   // v4 with inet6
  i.inet6 = false; i.addr = "fd00::1"; i.prefixLen = 24;
  ATF_REQUIRE(!validateSetIfaceInetAddr(i).empty());   // v6 without inet6
  i.addr = "10.0.0.1"; ATF_REQUIRE_EQ(validateSetIfaceInetAddr(i), std::string());
}

// 1.1.101: the exec_in_jail child's message when execve(2) fails
ATF_TEST_CASE_WITHOUT_HEAD(exec_failure_text);
ATF_TEST_CASE_BODY(exec_failure_text) {
  ATF_REQUIRE_EQ(std::string(PrivOpsPure::execFailureText(ENOENT)), "No such file or directory");
  ATF_REQUIRE_EQ(std::string(PrivOpsPure::execFailureText(EACCES)), "Permission denied");
  ATF_REQUIRE_EQ(std::string(PrivOpsPure::execFailureText(ENOEXEC)), "Exec format error");
  ATF_REQUIRE_EQ(std::string(PrivOpsPure::execFailureText(0)), "cannot execute");
  ATF_REQUIRE_EQ(std::string(PrivOpsPure::execFailureText(-1)), "cannot execute");
  ATF_REQUIRE_EQ(PrivOpsPure::execFailurePrefix("/bin/nosuch"), "crate: /bin/nosuch: ");
}

// 1.1.132: the child's line when it cannot enter the jail — plain, or
// saying that tracing could not be turned off for it first
ATF_TEST_CASE_WITHOUT_HEAD(enter_jail_failure);
ATF_TEST_CASE_BODY(enter_jail_failure) {
  ATF_REQUIRE_EQ(PrivOpsPure::enterJailFailure(7, false), "crate: cannot enter jail 7\n");
  const auto t = PrivOpsPure::enterJailFailure(7, true);
  ATF_REQUIRE(t.rfind("crate: cannot enter jail 7: ", 0) == 0);
  ATF_REQUIRE(t.find("tracing") != std::string::npos);
  ATF_REQUIRE_EQ(t.back(), '\n');
  ATF_REQUIRE_EQ(t.find('\n'), t.size() - 1);   // one line
}

// 1.1.133: a per-user caller sets a static-mac-shaped MAC on an epair
// a half only; the admin (HTTP) path is unchanged
ATF_TEST_CASE_WITHOUT_HEAD(set_iface_mac_per_user);
ATF_TEST_CASE_BODY(set_iface_mac_per_user) {
  SetIfaceMacReq m;
  m.ifname = "epair12a"; m.mac = "58:9c:fc:3e:07:5a";
  ATF_REQUIRE_EQ(validateSetIfaceMac(m, true), std::string());
  m.mac = "58-9C-FC-3E-07-5A";             ATF_REQUIRE_EQ(validateSetIfaceMac(m, true), std::string());
  // the router's (or any other) MAC: fine for the admin, not per-user
  m.mac = "02:00:11:22:33:44";
  ATF_REQUIRE_EQ(validateSetIfaceMac(m), std::string());
  ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());
  m.mac = "58:9c:fc:3e:07:5b";             ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());   // the b shape
  m.mac = "58:9c:fd:3e:07:5a";             ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());
  m.mac = "58:9c:fc:3e:07:5a";
  m.ifname = "epair12b";                   ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());
  m.ifname = "bridge0";                    ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());
  m.ifname = "vtnet0";                     ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());
  ATF_REQUIRE_EQ(validateSetIfaceMac(m), std::string());
  m.ifname = "epaira";                     ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());
  // the generic checks still come first
  m.ifname = "epair1a"; m.mac = "";        ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());
  m.mac = "59:9c:fc:3e:07:5a";             ATF_REQUIRE(!validateSetIfaceMac(m, true).empty());   // multicast
}

ATF_TEST_CASE_WITHOUT_HEAD(normalize_mac);
ATF_TEST_CASE_BODY(normalize_mac) {
  ATF_REQUIRE_EQ(normalizeMac("58:9C:fc:0a:Bb:01"), "58:9c:fc:0a:bb:01");
  ATF_REQUIRE_EQ(normalizeMac("58-9c-fc-0a-bb-01"), "58:9c:fc:0a:bb:01");
  ATF_REQUIRE_EQ(normalizeMac("58:9c:fc:a:bb:1"), std::string());
  ATF_REQUIRE_EQ(normalizeMac("58:9c:fc:0a:bb:0g"), std::string());
  ATF_REQUIRE_EQ(normalizeMac("58.9c.fc.0a.bb.01"), std::string());
  ATF_REQUIRE_EQ(normalizeMac("58:9c:fc:0a:bb:01:"), std::string());
  ATF_REQUIRE_EQ(normalizeMac(""), std::string());
}

// 1.1.133: `ifconfig <bridge> addr`
ATF_TEST_CASE_WITHOUT_HEAD(parse_bridge_addrs);
ATF_TEST_CASE_BODY(parse_bridge_addrs) {
  const std::string out =
    "58:9c:fc:3e:07:5b Vlan1 epair3a 1187 flags=0<>\n"
    "00:a0:98:12:34:56 Vlan1 vtnet0 0 flags=1<STATIC>\n"
    "\n"
    "garbage\n"
    "zz:9c:fc:3e:07:5b Vlan1 epair4a 10 flags=0<>\n"
    "02:00:00:00:00:01 Vlan1 bad;name 10 flags=0<>\n"
    "02:00:00:00:00:02 epair5a 10 flags=0<>\n";   // before Vlan<N>
  const auto l = parseBridgeAddrs("bridge0", out);
  ATF_REQUIRE_EQ(l.size(), 3u);
  ATF_REQUIRE_EQ(l[0].bridge, "bridge0");
  ATF_REQUIRE_EQ(l[0].mac, "58:9c:fc:3e:07:5b");
  ATF_REQUIRE_EQ(l[0].member, "epair3a");
  ATF_REQUIRE_EQ(l[1].mac, "00:a0:98:12:34:56");
  ATF_REQUIRE_EQ(l[1].member, "vtnet0");
  ATF_REQUIRE_EQ(l[2].mac, "02:00:00:00:00:02");
  ATF_REQUIRE_EQ(l[2].member, "epair5a");
  ATF_REQUIRE(parseBridgeAddrs("bridge0", "").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(mac_in_use_refusal);
ATF_TEST_CASE_BODY(mac_in_use_refusal) {
  const std::vector<std::pair<std::string, std::string>> host = {
    {"vtnet0", "00:A0:98:12:34:56"}, {"bridge0", "58:9c:fc:00:00:01"}, {"epair3a", "58:9c:fc:3e:07:5a"}};
  const std::vector<LearnedMac> learned = {
    {"bridge0", "02:00:00:00:00:fe", "vtnet0"},       // the router
    {"bridge0", "58:9c:fc:3e:07:5b", "epair3a"},      // a jail behind epair3a
    {"bridge0", "58:9c:fc:77:77:7b", "epair9a"}};
  // free
  ATF_REQUIRE_EQ(macInUseRefusal("epair9a", "58:9c:fc:11:22:3a", host, learned), std::string());
  // its own current MAC, and a station on its own port, are not "another's"
  ATF_REQUIRE_EQ(macInUseRefusal("epair3a", "58:9c:fc:3e:07:5a", host, learned), std::string());
  ATF_REQUIRE_EQ(macInUseRefusal("epair3a", "58:9c:fc:3e:07:5b", host, learned), std::string());
  // another interface of the host, in any case or separator
  auto w = macInUseRefusal("epair9a", "00-a0-98-12-34-56", host, learned);
  ATF_REQUIRE(w.find("vtnet0") != std::string::npos);
  w = macInUseRefusal("epair9a", "58:9c:fc:3e:07:5a", host, learned);
  ATF_REQUIRE(w.find("epair3a") != std::string::npos);
  // a station learned on another port: the router, another jail
  w = macInUseRefusal("epair9a", "02:00:00:00:00:FE", host, learned);
  ATF_REQUIRE(w.find("bridge0") != std::string::npos);
  ATF_REQUIRE(w.find("vtnet0") != std::string::npos);
  ATF_REQUIRE(!macInUseRefusal("epair9a", "58:9c:fc:3e:07:5b", host, learned).empty());
  ATF_REQUIRE(!macInUseRefusal("epair3a", "58:9c:fc:77:77:7b", host, learned).empty());
  ATF_REQUIRE(!macInUseRefusal("epair9a", "nonsense", host, learned).empty());
}

// 1.1.121: set_jail_fw — the request's shape; crated composes the rules
ATF_TEST_CASE_WITHOUT_HEAD(set_jail_fw_validation);
ATF_TEST_CASE_BODY(set_jail_fw_validation) {
  ATF_REQUIRE_EQ(verbName(Verb::SetJailFw), std::string("set_jail_fw"));
  ATF_REQUIRE(parseVerb("set_jail_fw") == Verb::SetJailFw);
  SetJailFwReq n;
  n.jid = 7; n.kind = "nat"; n.epair = "epair3a"; n.outbound = n.outDns = true;
  ATF_REQUIRE_EQ(validateSetJailFw(n), std::string());
  n.inbound = "tcp/8080/80";               ATF_REQUIRE_EQ(validateSetJailFw(n), std::string());
  n.outbound = n.outDns = false;           ATF_REQUIRE_EQ(validateSetJailFw(n), std::string());   // inbound only
  n.inbound = "";                          ATF_REQUIRE(!validateSetJailFw(n).empty());           // nothing
  n.outbound = true;
  for (auto bad : {"epair3b", "em0", "epair3a; rm", "epair", ""}) {
    auto b = n; b.epair = bad;             ATF_REQUIRE(!validateSetJailFw(b).empty());
  }
  auto b = n; b.jailIp = "10.0.0.7";       ATF_REQUIRE(!validateSetJailFw(b).empty());   // nat: never the caller's address
  b = n; b.inbound = "tcp/22";             ATF_REQUIRE(!validateSetJailFw(b).empty());
  b = n; b.outbound = false; b.outHost = true; b.inbound = "tcp/1/1";
                                           ATF_REQUIRE(!validateSetJailFw(b).empty());
  // 1.1.149
  b = n; b.noWan = true;                   ATF_REQUIRE_EQ(validateSetJailFw(b), std::string());
  b.outbound = false; b.inbound = "tcp/1/1";
                                           ATF_REQUIRE(!validateSetJailFw(b).empty());
  b = n; b.jid = 0;                        ATF_REQUIRE(!validateSetJailFw(b).empty());
  b = n; b.kind = "pf";                    ATF_REQUIRE(!validateSetJailFw(b).empty());
  SetJailFwReq br;
  br.jid = 7; br.kind = "bridge"; br.jailIp = "10.66.0.12";
  ATF_REQUIRE_EQ(validateSetJailFw(br), std::string());
  b = br; b.jailIp = "any";                ATF_REQUIRE(!validateSetJailFw(b).empty());
  b = br; b.noWan = true;                  ATF_REQUIRE(!validateSetJailFw(b).empty());
  b = br; b.epair = "epair3a";             ATF_REQUIRE(!validateSetJailFw(b).empty());
  b = br; b.inbound = "tcp/80/80";         ATF_REQUIRE(!validateSetJailFw(b).empty());
}

// 1.1.122: set_jail_pf — values only; crated composes the anchor
ATF_TEST_CASE_WITHOUT_HEAD(set_jail_pf_validation);
ATF_TEST_CASE_BODY(set_jail_pf_validation) {
  ATF_REQUIRE_EQ(verbName(Verb::SetJailPf), std::string("set_jail_pf"));
  ATF_REQUIRE(parseVerb("set_jail_pf") == Verb::SetJailPf);
  SetJailPfReq r;
  r.jid = 7;
  ATF_REQUIRE(!validateSetJailPf(r).empty());                          // nothing to load
  r.snatIp = "10.66.0.12";                ATF_REQUIRE_EQ(validateSetJailPf(r), std::string());
  for (auto bad : {"10.66.0.0/24", "any", "fd00::1", "10.66.0.12 -> (em0)", "host.example"}) {
    auto b = r; b.snatIp = bad;           ATF_REQUIRE(!validateSetJailPf(b).empty());
  }
  // NAT66
  SetJailPfReq n;
  n.jid = 7; n.nat66Epair = "epair3a"; n.nat66Out = true;
  ATF_REQUIRE_EQ(validateSetJailPf(n), std::string());
  n.rdr6 = "tcp/8080/80 udp/5000-5010/5000-5010";
  ATF_REQUIRE_EQ(validateSetJailPf(n), std::string());
  auto b = n; b.nat66Out = false; b.rdr6 = "";   ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = n; b.nat66Epair = "epair3b";        ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = n; b.nat66Epair = "em0";            ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = n; b.rdr6 = "tcp/22";               ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = n; b.nat66Epair = "";               ATF_REQUIRE(!validateSetJailPf(b).empty());   // out / rdr6 alone
  // 1.1.177: where the nat line goes
  b = n; b.nat66To = "lan";               ATF_REQUIRE_EQ(validateSetJailPf(b), std::string());
  b = n; b.nat66To = "wan";               ATF_REQUIRE_EQ(validateSetJailPf(b), std::string());
  b = n; b.nat66To = "any";               ATF_REQUIRE(validateSetJailPf(b).find("nat66_to must be lan or wan") != std::string::npos);
  b = n; b.nat66To = "2001:db8::/64";     ATF_REQUIRE(!validateSetJailPf(b).empty());   // the network is crated's to find
  b = n; b.nat66To = "lan"; b.nat66Out = false;
  ATF_REQUIRE(validateSetJailPf(b).find("nat66_to without nat66_out") != std::string::npos);
  { SetJailPfReq s; s.jid = 7; s.snatIp = "10.66.0.7"; s.nat66To = "lan";
    ATF_REQUIRE(validateSetJailPf(s).find("without nat66_epair") != std::string::npos); }
  // the policy
  SetJailPfReq p;
  p.jid = 7; p.policyDefault = "block"; p.ifaces = "epair3a,epair5a";
  p.blockIp = "10.0.0.0/8,fd00::/8"; p.allowTcp = "80,443"; p.allowUdp = "53"; p.dhcp = true;
  ATF_REQUIRE_EQ(validateSetJailPf(p), std::string());
  b = p; b.policyDefault = "pass";        ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = p; b.policyDefault = "";            ATF_REQUIRE(!validateSetJailPf(b).empty());   // fields without default
  b = p; b.ifaces = "";                   ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = p; b.ifaces = "epair3a,em0";        ATF_REQUIRE(!validateSetJailPf(b).empty());   // host NIC
  b = p; b.ifaces = "epair3a,";           ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = p; b.ifaces = "epair3a,epair3b";    ATF_REQUIRE(!validateSetJailPf(b).empty());   // jail side
  b = p; b.blockIp = "10.0.0.0/8,evil.example";
                                          ATF_REQUIRE(!validateSetJailPf(b).empty());   // no hostnames
  b = p; b.blockIp = "any";               ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = p; b.allowTcp = "80,0";             ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = p; b.allowTcp = "65536";            ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = p; b.allowUdp = "53 quick";         ATF_REQUIRE(!validateSetJailPf(b).empty());
  b = p; b.jid = 0;                       ATF_REQUIRE(!validateSetJailPf(b).empty());
  std::string many;
  for (int i = 1; i <= 65; i++) many += (i > 1 ? "," : "") + std::to_string(i);
  b = p; b.allowTcp = many;               ATF_REQUIRE(!validateSetJailPf(b).empty());   // a policy, not a table
  // all three together (a NAT jail with ipv6 and a policy)
  SetJailPfReq all = n;
  all.policyDefault = "allow"; all.ifaces = "epair3a";
  ATF_REQUIRE_EQ(validateSetJailPf(all), std::string());
  // the list helpers
  std::vector<std::string> items;
  ATF_REQUIRE_EQ(splitPfList("", items), std::string()); ATF_REQUIRE(items.empty());
  ATF_REQUIRE_EQ(splitPfList("a,b", items), std::string()); ATF_REQUIRE_EQ(items.size(), 2u);
  std::vector<unsigned> ports;
  ATF_REQUIRE_EQ(parsePfPorts("22,65535", ports), std::string());
  ATF_REQUIRE_EQ(ports.size(), 2u); ATF_REQUIRE_EQ(ports[1], 65535u);
  ATF_REQUIRE(!parsePfPorts("-1", ports).empty());
}

// 1.1.126 (the privops audit): what a per-user caller's create_jail may
// no longer carry, and the devfs rulesets it may use
ATF_TEST_CASE_WITHOUT_HEAD(per_user_create_jail_narrowed);
ATF_TEST_CASE_BODY(per_user_create_jail_narrowed) {
  CreateJailReq r;
  r.name = "web_pid42";
  r.path = "/var/run/crate/1002/jail-web";
  ATF_REQUIRE_EQ(validateCreateJail(r, true), std::string());
  for (auto bad : {"77", "3", "web.x", "a.b.c"}) {
    auto b = r; b.name = bad;
    ATF_REQUIRE(!validateCreateJail(b, true).empty());
    if (std::string(bad).find('.') == std::string::npos)
      ATF_REQUIRE_EQ(validateCreateJail(b, false), std::string());   // root: as before
  }
  for (auto p : {"allow.sysvipc=1", "allow.sysvipc=true", "allow.quotas=1", "allow.mlock=true",
                 "children.max=17", "children.max=999999999"}) {
    ATF_REQUIRE(!validateJailParameters(p, true).empty());
    ATF_REQUIRE_EQ(validateJailParameters(p, false), std::string());
  }
  for (auto ok : {"allow.sysvipc=0", "allow.mlock=false", "children.max=16", "children.max=0",
                  "allow.raw_sockets=1 enforce_statfs=2"})
    ATF_REQUIRE_EQ(validateJailParameters(ok, true), std::string());

  const std::vector<unsigned> four{4};
  ATF_REQUIRE_EQ(devfsRulesetRefusal(4, four), std::string());
  ATF_REQUIRE(!devfsRulesetRefusal(5, four).empty());
  ATF_REQUIRE(!devfsRulesetRefusal(4, {}).empty());
  ATF_REQUIRE(devfsRulesetRefusal(5, four).find("rootless.devfs_rulesets") != std::string::npos);
  ATF_REQUIRE_EQ(devfsIncludesRefusal({"hide", "include 4", "path null unhide"}, four), std::string());
  ATF_REQUIRE(!devfsIncludesRefusal({"hide", "include 2"}, four).empty());
  ATF_REQUIRE(!devfsIncludesRefusal({"include 65535"}, four).empty());
  ATF_REQUIRE_EQ(devfsIncludesRefusal({"include 100"}, {4, 100}), std::string());
}

// 1.1.139: children.max in create_jail parameters — a capped jail has none
ATF_TEST_CASE_WITHOUT_HEAD(children_max_of_parameters);
ATF_TEST_CASE_BODY(children_max_of_parameters) {
  ATF_REQUIRE_EQ(childrenMaxOf(""), 0ul);
  ATF_REQUIRE_EQ(childrenMaxOf("allow.raw_sockets=1 enforce_statfs=2"), 0ul);
  ATF_REQUIRE_EQ(childrenMaxOf("children.max=0"), 0ul);
  ATF_REQUIRE_EQ(childrenMaxOf("allow.raw_sockets=1 children.max=3"), 3ul);
  // jail(8) takes the last; the largest is what is asked of it at worst
  ATF_REQUIRE_EQ(childrenMaxOf("children.max=5 children.max=0"), 5ul);
  ATF_REQUIRE_EQ(childrenMaxOf("children.max=0 children.max=16"), 16ul);
  // not a number: many
  ATF_REQUIRE(childrenMaxOf("children.max=x") > 0);
  ATF_REQUIRE(childrenMaxOf("children.max=9999999999") > 0);
  ATF_REQUIRE(childrenMaxOf("children.max=") > 0);
  // another key that begins the same is not it
  ATF_REQUIRE_EQ(childrenMaxOf("children.maxx=4 children.cur=2"), 0ul);
}

// 1.1.140: crated.conf rootless.cpuset — the CPU lists it reads and holds to
ATF_TEST_CASE_WITHOUT_HEAD(cpu_list_parse_and_refusal);
ATF_TEST_CASE_BODY(cpu_list_parse_and_refusal) {
  std::set<unsigned> s;
  ATF_REQUIRE_EQ(parseCpuList("1-2", s), std::string());
  ATF_REQUIRE(s == (std::set<unsigned>{1, 2}));
  ATF_REQUIRE_EQ(parseCpuList("0,2,4-7", s), std::string());
  ATF_REQUIRE(s == (std::set<unsigned>{0, 2, 4, 5, 6, 7}));
  ATF_REQUIRE_EQ(parseCpuList("3", s), std::string());
  ATF_REQUIRE(s == (std::set<unsigned>{3}));
  ATF_REQUIRE_EQ(parseCpuList("5-5,1-3,2", s), std::string());
  ATF_REQUIRE(s == (std::set<unsigned>{1, 2, 3, 5}));
  ATF_REQUIRE_EQ(parseCpuList("01", s), std::string());   // cpuset(1) reads 1 too
  ATF_REQUIRE(s == (std::set<unsigned>{1}));
  ATF_REQUIRE_EQ(parseCpuList("1023", s), std::string());
  // what cpuset(1) takes and makes something else of, or nothing
  for (const std::string bad : {"", ",", "1,", ",1", "1,,2", "3-1", "-1", "1-", "1-2-3",
                                "1024", "0-1024", "00000", "all", "1 2", "1;2", "a",
                                "18446744073709551617"}) {
    ATF_REQUIRE(!parseCpuList(bad, s).empty());
    ATF_REQUIRE(s.empty());
  }
  ATF_REQUIRE(!parseCpuList(std::string(257, '1'), s).empty());

  ATF_REQUIRE_EQ(formatCpuList({}), std::string());
  ATF_REQUIRE_EQ(formatCpuList({2}), std::string("2"));
  ATF_REQUIRE_EQ(formatCpuList({0, 1, 2, 5, 7, 8}), std::string("0-2,5,7-8"));
  ATF_REQUIRE_EQ(formatCpuList({1, 3}), std::string("1,3"));

  const std::set<unsigned> allowed{1, 2};
  ATF_REQUIRE_EQ(cpusetRefusal({1}, allowed), std::string());
  ATF_REQUIRE_EQ(cpusetRefusal({1, 2}, allowed), std::string());
  ATF_REQUIRE_EQ(cpusetRefusal({}, allowed), std::string());
  const auto one = cpusetRefusal({0, 2}, allowed);
  ATF_REQUIRE(one.find("CPU 0 is outside") == 0);
  ATF_REQUIRE(one.find("rootless.cpuset: 1-2") != std::string::npos);
  const auto many = cpusetRefusal({0, 1, 3, 4}, allowed);
  ATF_REQUIRE(many.find("CPUs 0,3-4 are outside") == 0);
}

// 1.1.173: rootless.cpuset on a jail that is already there. The kernel
// here is what kern_cpuset.c does with a root set: it refuses one that
// leaves something bound to none of its CPUs (EDEADLK), cuts what is
// bound to what is left, and binds a process only within the root set.
namespace {

struct FakeJailCpus {
  std::set<unsigned> root;
  std::map<int, std::set<unsigned>> bound;   // a process's own binding
  std::vector<int> unbound;                  // processes that follow the root set
  std::set<unsigned> ownSet;                 // a cpuset of the jail's making: no process's
  std::set<unsigned> absent;                 // CPUs the host does not have
  std::set<int> apart;                       // of `bound`: another thread of it is on the rest of the root set
  std::vector<int> forks;                    // bound to forkTo after the first list of pids
  std::set<unsigned> forkTo;
  int failSet = 0;                           // setJail answers this, once
  unsigned jailSets = 0, procSets = 0, lists = 0;

  static bool meets(const std::set<unsigned> &a, const std::set<unsigned> &b) {
    for (unsigned c : a) if (b.count(c)) return true;
    return false;
  }
  static bool in(const std::set<unsigned> &a, const std::set<unsigned> &b) {
    for (unsigned c : a) if (!b.count(c)) return false;
    return true;
  }
  static void cut(std::set<unsigned> &a, const std::set<unsigned> &to) {
    for (auto it = a.begin(); it != a.end();) it = to.count(*it) ? std::next(it) : a.erase(it);
  }
  int setJail(const std::set<unsigned> &cpus) {
    jailSets++;
    if (failSet) { int e = failSet; failSet = 0; return e; }
    if (cpus.empty() || meets(cpus, absent)) return EINVAL;
    for (const auto &b : bound) if (!meets(b.second, cpus)) return EDEADLK;
    if (!ownSet.empty() && !meets(ownSet, cpus)) return EDEADLK;
    root = cpus;
    for (auto &b : bound) cut(b.second, cpus);
    if (!ownSet.empty()) cut(ownSet, cpus);
    return 0;
  }
  PrivOpsPure::CpuRepinOps ops() {
    PrivOpsPure::CpuRepinOps o;
    o.setJail = [this](const std::set<unsigned> &c) { return setJail(c); };
    o.pids = [this]() {
      std::vector<int> out = unbound;
      for (const auto &b : bound) out.push_back(b.first);
      out.push_back(4242);   // gone by the time it is asked about
      if (lists++ == 0)
        for (int f : forks) bound[f] = forkTo;
      return out;
    };
    o.procCpus = [this](int pid, std::set<unsigned> &c) {
      if (pid == 4242) return false;
      auto b = bound.find(pid);
      c = b == bound.end() || apart.count(pid) ? root : b->second;
      return true;
    };
    o.setProc = [this](int pid, const std::set<unsigned> &c) {
      procSets++;
      if (!in(c, root)) return EDEADLK;
      bound[pid] = c;
      apart.erase(pid);
      return 0;
    };
    return o;
  }
};

} // namespace

ATF_TEST_CASE_WITHOUT_HEAD(cpuset_on_a_jail_that_is_there);
ATF_TEST_CASE_BODY(cpuset_on_a_jail_that_is_there) {
  using S = std::set<unsigned>;
  // where a jail goes: nowhere when it is within the list (what its owner
  // narrowed it to stays), to what it has of the list, else to the list
  ATF_REQUIRE(repinTarget({1, 2}, {1, 2}).empty());
  ATF_REQUIRE(repinTarget({2}, {1, 2}).empty());
  ATF_REQUIRE(repinTarget({0, 1, 2, 3}, {}).empty());       // no list
  ATF_REQUIRE(repinTarget({}, {1, 2}).empty());             // nothing read
  ATF_REQUIRE(repinTarget({1, 2}, {0, 1}) == S({1}));
  ATF_REQUIRE(repinTarget({0, 1, 2, 3}, {2, 3}) == S({2, 3}));
  ATF_REQUIRE(repinTarget({2}, {0, 1}) == S({0, 1}));

  { // within the list: the kernel is not asked
    FakeJailCpus k; k.root = {2}; k.unbound = {10};
    auto r = repinJail({2}, {1, 2}, k.ops());
    ATF_REQUIRE(r.done && r.target.empty() && r.now == S({2}) && r.err == 0);
    ATF_REQUIRE_EQ(k.jailSets, 0u);
    ATF_REQUIRE_EQ(repinNote("a", 7, 1001, {2}, {1, 2}, r, ""), std::string());
  }
  { // nothing bound: one call, whether it has CPUs of the list or none
    FakeJailCpus k; k.root = {0, 1, 2, 3}; k.unbound = {10, 11};
    auto r = repinJail({0, 1, 2, 3}, {2, 3}, k.ops());
    ATF_REQUIRE(r.done && r.now == S({2, 3}) && r.rebound == 0);
    ATF_REQUIRE(k.root == S({2, 3}));
    ATF_REQUIRE_EQ(k.jailSets, 1u);
    ATF_REQUIRE_EQ(k.lists, 0u);
    ATF_REQUIRE_EQ(repinNote("web_pid5", 7, 1001, {0, 1, 2, 3}, {2, 3}, r, ""),
                   std::string("jail web_pid5 (jid 7, uid 1001) was on CPUs 0-3 and is on 2-3 now (rootless.cpuset 2-3)"));
    FakeJailCpus d; d.root = {2}; d.unbound = {10};
    r = repinJail({2}, {0, 1}, d.ops());
    ATF_REQUIRE(r.done && r.now == S({0, 1}) && d.root == S({0, 1}));
    ATF_REQUIRE_EQ(d.jailSets, 1u);
  }
  { // a process bound to a CPU that goes: it is put on the target; one
    // bound within the target is left where it is
    FakeJailCpus k; k.root = {1, 2}; k.unbound = {10}; k.bound[11] = {2}; k.bound[12] = {1};
    auto r = repinJail({1, 2}, {0, 1}, k.ops());
    ATF_REQUIRE(r.done && r.now == S({1}));
    ATF_REQUIRE_EQ(r.rebound, 1u);
    ATF_REQUIRE(k.root == S({1}) && k.bound[11] == S({1}) && k.bound[12] == S({1}));
    ATF_REQUIRE_EQ(k.procSets, 1u);
    ATF_REQUIRE_EQ(k.jailSets, 2u);    // the target has no CPU the jail lacked: nothing to widen
    ATF_REQUIRE_EQ(repinNote("a", 7, 1001, {1, 2}, {0, 1}, r, ""),
                   std::string("jail a (jid 7, uid 1001) was on CPUs 1-2 and is on 1 now (rootless.cpuset 0-1); "
                               "1 process bound to other CPUs went with it"));
  }
  { // the same with no CPU of the list: the root set takes the list's
    // CPUs first — a process is bound only within its jail's
    FakeJailCpus k; k.root = {2}; k.bound[11] = {2}; k.bound[12] = {2};
    auto r = repinJail({2}, {0, 1}, k.ops());
    ATF_REQUIRE(r.done && r.now == S({0, 1}));
    ATF_REQUIRE_EQ(r.rebound, 2u);
    ATF_REQUIRE(k.root == S({0, 1}) && k.bound[11] == S({0, 1}) && k.bound[12] == S({0, 1}));
    ATF_REQUIRE_EQ(k.jailSets, 3u);
    ATF_REQUIRE(repinNote("a", 7, 1001, {2}, {0, 1}, r, "").find("2 processes bound to other CPUs went with it")
                != std::string::npos);
  }
  { // a process forked meanwhile, bound as its parent was: once more
    FakeJailCpus k; k.root = {1, 2}; k.bound[11] = {2}; k.forks = {13}; k.forkTo = {2};
    auto r = repinJail({1, 2}, {0, 1}, k.ops());
    ATF_REQUIRE(r.done && r.now == S({1}));
    ATF_REQUIRE_EQ(r.rebound, 2u);
    ATF_REQUIRE_EQ(k.lists, 2u);
    ATF_REQUIRE(k.bound[13] == S({1}));
  }
  { // a process with one thread on CPU 1 and one on CPU 2 reads as one on
    // all of the jail's: it is found at the second try
    FakeJailCpus k; k.root = {1, 2}; k.unbound = {10}; k.bound[11] = {2}; k.apart = {11};
    auto r = repinJail({1, 2}, {0, 1}, k.ops());
    ATF_REQUIRE(r.done && r.now == S({1}));
    ATF_REQUIRE_EQ(r.rebound, 2u);     // and the one that followed the root set with it
    ATF_REQUIRE_EQ(k.jailSets, 3u);
    ATF_REQUIRE(k.bound[11] == S({1}));
  }
  { // a cpuset of the jail's own making is no process's: the jail stays,
    // after kRepinTries
    FakeJailCpus k; k.root = {1, 2}; k.unbound = {10}; k.ownSet = {2};
    auto r = repinJail({1, 2}, {0, 1}, k.ops());
    ATF_REQUIRE(!r.done && r.err == EDEADLK && r.now == S({1, 2}) && r.target == S({1}));
    ATF_REQUIRE(k.root == S({1, 2}));
    ATF_REQUIRE_EQ(k.jailSets, 1u + kRepinTries);
    ATF_REQUIRE_EQ(repinNote("a", 7, 1001, {1, 2}, {0, 1}, r, "Resource deadlock avoided"),
                   std::string("warning: jail a (jid 7, uid 1001) stays on CPUs 1-2, outside rootless.cpuset 0-1: "
                               "Resource deadlock avoided (something in it is bound to other CPUs: a cpuset of its "
                               "own making, a child jail); it is held to the list once it is started again"));
    // with no CPU of the list it has the list's beside its own by then
    FakeJailCpus d; d.root = {2}; d.ownSet = {2};
    r = repinJail({2}, {0, 1}, d.ops());
    ATF_REQUIRE(!r.done && r.err == EDEADLK && r.now == S({0, 1, 2}));
    ATF_REQUIRE(d.root == S({0, 1, 2}));
    ATF_REQUIRE(repinNote("a", 7, 1001, {2}, {0, 1}, r, "x").find("stays on CPUs 0-2, outside") != std::string::npos);
  }
  { // a CPU of the list the host does not have (crated has warned of the
    // list): no second try, nothing widened
    FakeJailCpus k; k.root = {1, 2}; k.absent = {8}; k.bound[11] = {2};
    auto r = repinJail({1, 2}, {8, 9}, k.ops());
    ATF_REQUIRE(!r.done && r.err == EINVAL && r.now == S({1, 2}));
    ATF_REQUIRE_EQ(k.jailSets, 1u);
    ATF_REQUIRE_EQ(k.procSets, 0u);
    ATF_REQUIRE_EQ(repinNote("a", 7, 1001, {1, 2}, {8, 9}, r, "Invalid argument"),
                   std::string("warning: jail a (jid 7, uid 1001) stays on CPUs 1-2, outside rootless.cpuset 8-9: "
                               "Invalid argument; it is held to the list once it is started again"));
  }
  { // the jail went meanwhile
    FakeJailCpus k; k.root = {1, 2}; k.failSet = ESRCH;
    auto r = repinJail({1, 2}, {0, 1}, k.ops());
    ATF_REQUIRE(!r.done && r.err == ESRCH);
    ATF_REQUIRE_EQ(k.jailSets, 1u);
  }
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, cpu_list_parse_and_refusal);   // 1.1.140
  ATF_ADD_TEST_CASE(tcs, children_max_of_parameters);   // 1.1.139
  ATF_ADD_TEST_CASE(tcs, per_user_create_jail_narrowed);   // 1.1.126
  ATF_ADD_TEST_CASE(tcs, set_jail_fw_validation);   // 1.1.121
  ATF_ADD_TEST_CASE(tcs, set_jail_pf_validation);   // 1.1.122
  ATF_ADD_TEST_CASE(tcs, exec_failure_text);
  ATF_ADD_TEST_CASE(tcs, enter_jail_failure);
  ATF_ADD_TEST_CASE(tcs, set_iface_mac_per_user);   // 1.1.133
  ATF_ADD_TEST_CASE(tcs, normalize_mac);
  ATF_ADD_TEST_CASE(tcs, parse_bridge_addrs);
  ATF_ADD_TEST_CASE(tcs, mac_in_use_refusal);
  ATF_ADD_TEST_CASE(tcs, apply_devfs_rules_validation);
  ATF_ADD_TEST_CASE(tcs, mount_tmpfs_validation);
  ATF_ADD_TEST_CASE(tcs, mount_devfs_validation);
  ATF_ADD_TEST_CASE(tcs, fw_lease_and_inet6_validation);
  ATF_ADD_TEST_CASE(tcs, verb_token_roundtrips_for_every_verb);
  ATF_ADD_TEST_CASE(tcs, verb_unknown_token_returns_unknown);
  ATF_ADD_TEST_CASE(tcs, verb_tokens_are_snake_case_lowercase);

  ATF_ADD_TEST_CASE(tcs, jailname_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, jailname_rejects_empty_and_reserved);
  ATF_ADD_TEST_CASE(tcs, jailname_rejects_metas);
  ATF_ADD_TEST_CASE(tcs, jailname_rejects_too_long);
  ATF_ADD_TEST_CASE(tcs, jailname_accepts_runtime_pid_suffix);
  ATF_ADD_TEST_CASE(tcs, anchor_accepts_runtime_long_form);

  ATF_ADD_TEST_CASE(tcs, hostname_empty_is_ok);
  ATF_ADD_TEST_CASE(tcs, hostname_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, hostname_rejects_label_edge_cases);
  ATF_ADD_TEST_CASE(tcs, hostname_rejects_long_label);

  ATF_ADD_TEST_CASE(tcs, abspath_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, abspath_rejects_relative_and_dotdot);
  ATF_ADD_TEST_CASE(tcs, abspath_rejects_metachars);
  ATF_ADD_TEST_CASE(tcs, abspath_dotdot_only_as_segment);

  ATF_ADD_TEST_CASE(tcs, zfs_dataset_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, zfs_dataset_rejects_edges);

  ATF_ADD_TEST_CASE(tcs, iface_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, iface_rejects_edges);

  ATF_ADD_TEST_CASE(tcs, mac_empty_is_ok);
  ATF_ADD_TEST_CASE(tcs, mac_accepts_unicast_colon_and_dash);
  ATF_ADD_TEST_CASE(tcs, mac_rejects_multicast_bit);
  ATF_ADD_TEST_CASE(tcs, mac_rejects_malformed);

  ATF_ADD_TEST_CASE(tcs, ipv4_empty_is_ok);
  ATF_ADD_TEST_CASE(tcs, ipv4_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, ipv4_rejects_malformed);

  ATF_ADD_TEST_CASE(tcs, ipv6_empty_is_ok);
  ATF_ADD_TEST_CASE(tcs, ipv6_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, ipv6_rejects_malformed);

  ATF_ADD_TEST_CASE(tcs, ruletext_accepts_single_line);
  ATF_ADD_TEST_CASE(tcs, ruletext_rejects_metas_and_newlines);
  ATF_ADD_TEST_CASE(tcs, anchor_accepts_typical_rejects_metas);
  ATF_ADD_TEST_CASE(tcs, ipfw_action_closed_set);

  ATF_ADD_TEST_CASE(tcs, create_jail_accepts_minimal);
  ATF_ADD_TEST_CASE(tcs, create_jail_rejects_bad_name);
  ATF_ADD_TEST_CASE(tcs, create_jail_rejects_bad_path);
  ATF_ADD_TEST_CASE(tcs, create_jail_empty_hostname_ok);
  ATF_ADD_TEST_CASE(tcs, jail_parameters_accepts_client_string);
  ATF_ADD_TEST_CASE(tcs, jail_parameters_rejects_non_whitelisted_keys);
  ATF_ADD_TEST_CASE(tcs, jail_parameters_rejects_bad_values);
  ATF_ADD_TEST_CASE(tcs, jail_parameters_per_user_rejects_enforce_statfs0);
  ATF_ADD_TEST_CASE(tcs, apply_devfs_rules_restricts_glob_vocabulary);
  ATF_ADD_TEST_CASE(tcs, mount_nullfs_validates_both_paths);
  ATF_ADD_TEST_CASE(tcs, set_rctl_uses_retune_validators);
  ATF_ADD_TEST_CASE(tcs, attach_zfs_requires_jid_and_dataset);
  ATF_ADD_TEST_CASE(tcs, configure_iface_requires_at_least_one_addr);
  ATF_ADD_TEST_CASE(tcs, configure_iface_validates_mac);
  ATF_ADD_TEST_CASE(tcs, configure_iface_per_user_moves_the_b_half);   // 1.1.135
  ATF_ADD_TEST_CASE(tcs, add_pf_rule_requires_anchor_and_text);
  ATF_ADD_TEST_CASE(tcs, pf_ruleset_multi_line);
  ATF_ADD_TEST_CASE(tcs, add_ipfw_rule_validates_set_number_action);
  ATF_ADD_TEST_CASE(tcs, destroy_jail_minimal);
  ATF_ADD_TEST_CASE(tcs, teardown_iface_minimal);
  ATF_ADD_TEST_CASE(tcs, set_iface_up_minimal);
  ATF_ADD_TEST_CASE(tcs, disable_iface_offload_minimal);
  ATF_ADD_TEST_CASE(tcs, bridge_add_member_minimal);
  ATF_ADD_TEST_CASE(tcs, bridge_del_member_minimal);
  ATF_ADD_TEST_CASE(tcs, set_iface_inet_addr_minimal);
  ATF_ADD_TEST_CASE(tcs, create_epair_no_fields_required);
  ATF_ADD_TEST_CASE(tcs, set_loginclass_rctl_validates);
  ATF_ADD_TEST_CASE(tcs, clear_loginclass_rctl_validates);
  ATF_ADD_TEST_CASE(tcs, reclaim_iface_from_vnet_minimal);
  ATF_ADD_TEST_CASE(tcs, flush_pf_anchor_minimal);
  ATF_ADD_TEST_CASE(tcs, query_jail_rctl_minimal);
  ATF_ADD_TEST_CASE(tcs, configure_ipfw_nat_minimal);
  ATF_ADD_TEST_CASE(tcs, set_jail_cpuset_minimal);
  ATF_ADD_TEST_CASE(tcs, apply_devfs_ruleset_minimal);
  ATF_ADD_TEST_CASE(tcs, add_devfs_unhide_rule_minimal);
  ATF_ADD_TEST_CASE(tcs, signal_jail_minimal);
  ATF_ADD_TEST_CASE(tcs, exec_in_jail_validation);
  ATF_ADD_TEST_CASE(tcs, exec_in_jail_user_and_term_charsets);
  ATF_ADD_TEST_CASE(tcs, host_primitives_1141_validation);
  ATF_ADD_TEST_CASE(tcs, cpuset_on_a_jail_that_is_there);   // 1.1.173
}
