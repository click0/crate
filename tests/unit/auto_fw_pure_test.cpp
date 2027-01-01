// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "auto_fw_pure.h"
#include "run_pure.h"   // 1.1.128

#include <atf-c++.hpp>

#include <set>
#include <sstream>
#include <string>

using AutoFwPure::RedirPort;
using AutoFwPure::buildIpfwNatConfigArgv;
using AutoFwPure::buildIpfwNatConfigWithRedirsArgv;
using AutoFwPure::buildIpfwNatDeleteArgv;
using AutoFwPure::buildIpfwNatRuleArgv;
using AutoFwPure::buildIpfwRuleDeleteArgv;
using AutoFwPure::formatRdrAnchorLine;
using AutoFwPure::formatRdrRule;
using AutoFwPure::formatSnatAnchorLine;
using AutoFwPure::formatSnatRule;
using AutoFwPure::natIdForJail;
using AutoFwPure::ruleIdForJail;
using AutoFwPure::validateExternalIface;
using AutoFwPure::validateIpfwNatId;
using AutoFwPure::validatePort;
using AutoFwPure::validateProto;
using AutoFwPure::validateRuleAddress;

// ----------------------------------------------------------------------
// Iface validator
// ----------------------------------------------------------------------

ATF_TEST_CASE_WITHOUT_HEAD(iface_typical_accepted);
ATF_TEST_CASE_BODY(iface_typical_accepted) {
  ATF_REQUIRE_EQ(validateExternalIface("em0"),       std::string());
  ATF_REQUIRE_EQ(validateExternalIface("igb0"),      std::string());
  ATF_REQUIRE_EQ(validateExternalIface("vlan0.100"), std::string());
  ATF_REQUIRE_EQ(validateExternalIface("bridge0"),   std::string());
  ATF_REQUIRE_EQ(validateExternalIface("vtnet1"),    std::string());
  ATF_REQUIRE_EQ(validateExternalIface("a"),         std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(iface_invalid_rejected);
ATF_TEST_CASE_BODY(iface_invalid_rejected) {
  ATF_REQUIRE(!validateExternalIface("").empty());
  ATF_REQUIRE(!validateExternalIface(std::string(16, 'a')).empty());  // > IFNAMSIZ-1
  ATF_REQUIRE(!validateExternalIface("em 0").empty());                 // space
  ATF_REQUIRE(!validateExternalIface("em0;rm").empty());               // semicolon
  ATF_REQUIRE(!validateExternalIface("em0`pwd`").empty());             // backtick
  ATF_REQUIRE(!validateExternalIface("em0/em1").empty());              // slash
  ATF_REQUIRE(!validateExternalIface("em\n0").empty());                // newline
}

// ----------------------------------------------------------------------
// Address validator
// ----------------------------------------------------------------------

ATF_TEST_CASE_WITHOUT_HEAD(address_typical_accepted);
ATF_TEST_CASE_BODY(address_typical_accepted) {
  ATF_REQUIRE_EQ(validateRuleAddress("10.66.0.5"),       std::string());
  ATF_REQUIRE_EQ(validateRuleAddress("10.66.0.0/24"),    std::string());
  ATF_REQUIRE_EQ(validateRuleAddress("192.168.1.1"),     std::string());
  ATF_REQUIRE_EQ(validateRuleAddress("172.16.0.0/12"),   std::string());
  ATF_REQUIRE_EQ(validateRuleAddress("0.0.0.0/0"),       std::string());  // catch-all
}

ATF_TEST_CASE_WITHOUT_HEAD(address_invalid_rejected);
ATF_TEST_CASE_BODY(address_invalid_rejected) {
  ATF_REQUIRE(!validateRuleAddress("").empty());
  // Shell-injection attempts.
  ATF_REQUIRE(!validateRuleAddress("10.66.0.5; rm -rf /").empty());
  ATF_REQUIRE(!validateRuleAddress("10.66.0.5`pwd`").empty());
  ATF_REQUIRE(!validateRuleAddress("$(id)").empty());
  // Non-numeric chars.
  ATF_REQUIRE(!validateRuleAddress("ten.dot.zero.five").empty());
  // Multiple slashes.
  ATF_REQUIRE(!validateRuleAddress("10.66.0.0/24/8").empty());
  // Way too long.
  ATF_REQUIRE(!validateRuleAddress(std::string(50, '1')).empty());
}

// ----------------------------------------------------------------------
// formatSnatRule
// ----------------------------------------------------------------------

ATF_TEST_CASE_WITHOUT_HEAD(snat_rule_shape_single_ip);
ATF_TEST_CASE_BODY(snat_rule_shape_single_ip) {
  // Single-IP form (used per-jail with the allocator).
  ATF_REQUIRE_EQ(formatSnatRule("em0", "10.66.0.5"),
                 std::string("nat on em0 inet from 10.66.0.5 to ! 10.66.0.5 -> (em0)"));
}

ATF_TEST_CASE_WITHOUT_HEAD(snat_rule_shape_cidr);
ATF_TEST_CASE_BODY(snat_rule_shape_cidr) {
  // Pool-wide form (could be used for one rule covering the whole
  // pool rather than per-jail; we keep it formatable but don't use
  // it in the runtime today).
  ATF_REQUIRE_EQ(formatSnatRule("igb0", "10.66.0.0/24"),
                 std::string("nat on igb0 inet from 10.66.0.0/24 to ! 10.66.0.0/24 -> (igb0)"));
}

ATF_TEST_CASE_WITHOUT_HEAD(snat_rule_inet_token_present);
ATF_TEST_CASE_BODY(snat_rule_inet_token_present) {
  // "inet" qualifier ensures the rule is IPv4-only — without it,
  // pf would also try to match IPv6 and complain (pre-13 behaviour).
  // Pin the token so a future re-format doesn't accidentally drop it.
  auto r = formatSnatRule("em0", "10.66.0.5");
  ATF_REQUIRE(r.find(" inet from ") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(snat_rule_excludes_intra_pool_traffic);
ATF_TEST_CASE_BODY(snat_rule_excludes_intra_pool_traffic) {
  // The "to ! <jailAddr>" segment prevents intra-jail traffic from
  // being NAT'd. A typo here would silently break jail-to-jail
  // routing on the same bridge — pin the format.
  auto r = formatSnatRule("em0", "10.66.0.5");
  ATF_REQUIRE(r.find(" to ! 10.66.0.5 ") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(snat_rule_uses_iface_token);
ATF_TEST_CASE_BODY(snat_rule_uses_iface_token) {
  // "(<iface>)" with parens means "translate to whatever address
  // is currently on <iface>" — robust against DHCP lease changes.
  // Without parens, pf would lock the rule to the IP at the time
  // the rule was added.
  auto r = formatSnatRule("em0", "10.66.0.5");
  ATF_REQUIRE(r.find("-> (em0)") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(anchor_line_has_trailing_newline);
ATF_TEST_CASE_BODY(anchor_line_has_trailing_newline) {
  // formatSnatAnchorLine adds a trailing \n so multiple lines
  // concatenate cleanly when caller builds the rules text.
  auto line = formatSnatAnchorLine("em0", "10.66.0.5");
  ATF_REQUIRE_EQ(line.back(), '\n');
}

ATF_TEST_CASE_WITHOUT_HEAD(anchor_line_starts_with_rule);
ATF_TEST_CASE_BODY(anchor_line_starts_with_rule) {
  auto line = formatSnatAnchorLine("em0", "10.66.0.5");
  ATF_REQUIRE(line.find("nat on em0 inet from 10.66.0.5") == 0u);
}

// ----------------------------------------------------------------------
// Proto + port validators (0.8.1 — port-forward)
// ----------------------------------------------------------------------

ATF_TEST_CASE_WITHOUT_HEAD(proto_typical);
ATF_TEST_CASE_BODY(proto_typical) {
  ATF_REQUIRE_EQ(validateProto("tcp"), std::string());
  ATF_REQUIRE_EQ(validateProto("udp"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(proto_invalid);
ATF_TEST_CASE_BODY(proto_invalid) {
  ATF_REQUIRE(!validateProto("").empty());
  ATF_REQUIRE(!validateProto("TCP").empty());     // case-sensitive — pf lowercase
  ATF_REQUIRE(!validateProto("icmp").empty());    // not supported in v1
  ATF_REQUIRE(!validateProto("tcp;rm").empty());  // injection
}

ATF_TEST_CASE_WITHOUT_HEAD(port_typical);
ATF_TEST_CASE_BODY(port_typical) {
  ATF_REQUIRE_EQ(validatePort(80),    std::string());
  ATF_REQUIRE_EQ(validatePort(443),   std::string());
  ATF_REQUIRE_EQ(validatePort(8080),  std::string());
  ATF_REQUIRE_EQ(validatePort(65535), std::string());
  ATF_REQUIRE_EQ(validatePort(1),     std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(port_invalid);
ATF_TEST_CASE_BODY(port_invalid) {
  ATF_REQUIRE(!validatePort(0).empty());           // port 0 reserved
  ATF_REQUIRE(!validatePort(65536).empty());       // > 16-bit
  ATF_REQUIRE(!validatePort(100000).empty());
}

// ----------------------------------------------------------------------
// formatRdrRule — single port and range forms
// ----------------------------------------------------------------------

ATF_TEST_CASE_WITHOUT_HEAD(rdr_single_port_shape);
ATF_TEST_CASE_BODY(rdr_single_port_shape) {
  // Single port both sides — emit "port 8080" not "port 8080:8080".
  ATF_REQUIRE_EQ(formatRdrRule("em0", "tcp", 8080, 8080,
                               "10.66.0.5", 80, 80),
                 std::string("rdr on em0 inet proto tcp from any to (em0) "
                             "port 8080 -> 10.66.0.5 port 80"));
}

ATF_TEST_CASE_WITHOUT_HEAD(rdr_range_both_sides);
ATF_TEST_CASE_BODY(rdr_range_both_sides) {
  ATF_REQUIRE_EQ(formatRdrRule("em0", "udp", 5000, 5099,
                               "10.66.0.7", 5000, 5099),
                 std::string("rdr on em0 inet proto udp from any to (em0) "
                             "port 5000:5099 -> 10.66.0.7 port 5000:5099"));
}

ATF_TEST_CASE_WITHOUT_HEAD(rdr_range_host_single_jail);
ATF_TEST_CASE_BODY(rdr_range_host_single_jail) {
  // Asymmetric: host range -> single jail port. pf accepts both
  // forms; the rule still parses.
  auto r = formatRdrRule("em0", "tcp", 8000, 8010,
                         "10.66.0.5", 80, 80);
  ATF_REQUIRE(r.find("port 8000:8010 ->") != std::string::npos);
  ATF_REQUIRE(r.find("port 80")           != std::string::npos);
  ATF_REQUIRE(r.find("port 80:80")        == std::string::npos);  // collapsed
}

ATF_TEST_CASE_WITHOUT_HEAD(rdr_uses_iface_token_for_dest);
ATF_TEST_CASE_BODY(rdr_uses_iface_token_for_dest) {
  // "(em0)" with parens — match whatever address is currently on
  // em0. Robust against DHCP lease changes.
  auto r = formatRdrRule("em0", "tcp", 8080, 8080,
                         "10.66.0.5", 80, 80);
  ATF_REQUIRE(r.find("to (em0) port") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(rdr_inet_qualifier_present);
ATF_TEST_CASE_BODY(rdr_inet_qualifier_present) {
  // Same IPv4-only invariant as SNAT.
  auto r = formatRdrRule("em0", "tcp", 8080, 8080,
                         "10.66.0.5", 80, 80);
  ATF_REQUIRE(r.find(" inet proto tcp ") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(rdr_anchor_line_has_trailing_newline);
ATF_TEST_CASE_BODY(rdr_anchor_line_has_trailing_newline) {
  auto line = formatRdrAnchorLine("em0", "tcp", 8080, 8080,
                                   "10.66.0.5", 80, 80);
  ATF_REQUIRE_EQ(line.back(), '\n');
  ATF_REQUIRE(line.find("rdr on em0") == 0u);
}

// ----------------------------------------------------------------------
// ipfw backend (0.8.2)
// ----------------------------------------------------------------------

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_ids_deterministic_per_jid);
ATF_TEST_CASE_BODY(ipfw_ids_deterministic_per_jid) {
  // Two calls with the same JID return the same IDs — required for
  // idempotent re-runs (and for cleanup to find the right rule).
  ATF_REQUIRE_EQ(natIdForJail(5),  natIdForJail(5));
  ATF_REQUIRE_EQ(ruleIdForJail(5), ruleIdForJail(5));
  // Different JIDs map to different IDs.
  ATF_REQUIRE(natIdForJail(5)  != natIdForJail(6));
  ATF_REQUIRE(ruleIdForJail(5) != ruleIdForJail(6));
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_ids_in_reserved_ranges);
ATF_TEST_CASE_BODY(ipfw_ids_in_reserved_ranges) {
  // NAT base 30000, rule base 40000 — leaves low IDs for operator
  // rules. Throttle (0.7.7) uses 10000+pipe / 20000+rule, so our
  // 30000+/40000+ don't collide.
  ATF_REQUIRE_EQ(natIdForJail(0),  30000u);
  ATF_REQUIRE_EQ(ruleIdForJail(0), 40000u);
  ATF_REQUIRE_EQ(natIdForJail(42),  30042u);
  // 1.1.38 layout: main 40000+2*jid, loopback 40001+2*jid.
  ATF_REQUIRE_EQ(ruleIdForJail(42), 40084u);
  ATF_REQUIRE_EQ(AutoFwPure::loopbackRuleIdForJail(42), 40085u);
  ATF_REQUIRE_EQ(ruleIdForJail(9999), 59998u);
  ATF_REQUIRE_EQ(AutoFwPure::loopbackRuleIdForJail(9999), 59999u);
}

// 1.1.38: the old 40000+jid / 41000+jid layout collided at jid 1000
// (main of 1000 == loopback of 0); every id must now be unique across
// the whole supported jid range, for both roles.
ATF_TEST_CASE_WITHOUT_HEAD(ipfw_ids_unique_across_jids);
ATF_TEST_CASE_BODY(ipfw_ids_unique_across_jids) {
  std::set<unsigned> seen;
  for (int jid = 1; jid <= 9999; jid++) {
    ATF_REQUIRE(seen.insert(ruleIdForJail(jid)).second);
    ATF_REQUIRE(seen.insert(AutoFwPure::loopbackRuleIdForJail(jid)).second);
    ATF_REQUIRE(natIdForJail(jid) < 40000u);
    ATF_REQUIRE(AutoFwPure::loopbackRuleIdForJail(jid) < 60000u);
  }
  // the specific collision that motivated the change
  ATF_REQUIRE(ruleIdForJail(1000) != AutoFwPure::loopbackRuleIdForJail(0));
}

ATF_TEST_CASE_WITHOUT_HEAD(validate_ipfw_ids_for_jid);
ATF_TEST_CASE_BODY(validate_ipfw_ids_for_jid) {
  ATF_REQUIRE_EQ(AutoFwPure::validateIpfwIdsForJid(1), std::string());
  ATF_REQUIRE_EQ(AutoFwPure::validateIpfwIdsForJid(1000), std::string());
  ATF_REQUIRE_EQ(AutoFwPure::validateIpfwIdsForJid(9999), std::string());
  ATF_REQUIRE(!AutoFwPure::validateIpfwIdsForJid(10000).empty());
  ATF_REQUIRE(!AutoFwPure::validateIpfwIdsForJid(0).empty());
  ATF_REQUIRE(!AutoFwPure::validateIpfwIdsForJid(-1).empty());
}

// --- 1.1.38: pf introspection parsers ---

ATF_TEST_CASE_WITHOUT_HEAD(parse_crate_anchor_names);
ATF_TEST_CASE_BODY(parse_crate_anchor_names) {
  std::string out =
    "  crate/web_pid123\n"
    "crate/db_pid77\r\n"
    "  crate\n"                    // root anchor: not a jail
    "  crate/x/inner\n"            // deeper nesting: not ours
    "  other/thing\n"
    "\n";
  auto names = AutoFwPure::parseCrateAnchorJailNames(out);
  ATF_REQUIRE_EQ(names.size(), (size_t)2);
  ATF_REQUIRE_EQ(names[0], std::string("web_pid123"));
  ATF_REQUIRE_EQ(names[1], std::string("db_pid77"));
  ATF_REQUIRE(AutoFwPure::parseCrateAnchorJailNames("").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_rdr_host_ports);
ATF_TEST_CASE_BODY(parse_rdr_host_ports) {
  std::string out =
    "nat on em0 inet from 10.66.0.5 to any -> (em0)\n"
    "rdr on em0 inet proto tcp from any to (em0) port = 80 -> 10.66.0.5 port 80\n"
    "rdr on em0 inet proto udp from any to (em0) port 5000:5010 -> 10.66.0.5 port 5000:5010\n"
    "rdr pass on em0 inet proto tcp from any to (em0) port = 443 -> 10.66.0.6 port 8443\r\n"
    "garbage line without arrow\n"
    "rdr on em0 inet proto tcp from any to (em0) port = 99999 -> 10.66.0.7 port 1\n";  // out of range
  auto ports = AutoFwPure::parseRdrHostPorts(out);
  ATF_REQUIRE_EQ(ports.size(), (size_t)3);
  ATF_REQUIRE_EQ(ports[0].proto, std::string("tcp"));
  ATF_REQUIRE_EQ(ports[0].lo, 80u);  ATF_REQUIRE_EQ(ports[0].hi, 80u);
  ATF_REQUIRE_EQ(ports[1].proto, std::string("udp"));
  ATF_REQUIRE_EQ(ports[1].lo, 5000u); ATF_REQUIRE_EQ(ports[1].hi, 5010u);
  ATF_REQUIRE_EQ(ports[2].lo, 443u);
  // overlap checks
  ATF_REQUIRE(AutoFwPure::rdrHostPortTaken(ports, "tcp", 80, 80));
  ATF_REQUIRE(AutoFwPure::rdrHostPortTaken(ports, "udp", 5005, 5005));
  ATF_REQUIRE(AutoFwPure::rdrHostPortTaken(ports, "udp", 4990, 5000));   // touches range start
  ATF_REQUIRE(!AutoFwPure::rdrHostPortTaken(ports, "udp", 80, 80));      // other proto
  ATF_REQUIRE(!AutoFwPure::rdrHostPortTaken(ports, "tcp", 81, 442));
  ATF_REQUIRE(!AutoFwPure::rdrHostPortTaken({}, "tcp", 80, 80));
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_validate_id_range);
ATF_TEST_CASE_BODY(ipfw_validate_id_range) {
  // Belt: cap at 16-bit.
  ATF_REQUIRE_EQ(validateIpfwNatId(30000), std::string());
  ATF_REQUIRE_EQ(validateIpfwNatId(40000), std::string());
  ATF_REQUIRE(!validateIpfwNatId(0).empty());        // below base
  ATF_REQUIRE(!validateIpfwNatId(29999).empty());    // below base
  ATF_REQUIRE(!validateIpfwNatId(70000).empty());    // > 16-bit
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_config_argv_shape);
ATF_TEST_CASE_BODY(ipfw_nat_config_argv_shape) {
  // ipfw nat <id> config if <iface>
  auto v = buildIpfwNatConfigArgv(30005, "em0");
  ATF_REQUIRE_EQ(v.size(), (size_t)6);
  ATF_REQUIRE_EQ(v[0], std::string("/sbin/ipfw"));
  ATF_REQUIRE_EQ(v[1], std::string("nat"));
  ATF_REQUIRE_EQ(v[2], std::string("30005"));
  ATF_REQUIRE_EQ(v[3], std::string("config"));
  ATF_REQUIRE_EQ(v[4], std::string("if"));
  ATF_REQUIRE_EQ(v[5], std::string("em0"));
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_rule_argv_shape);
ATF_TEST_CASE_BODY(ipfw_nat_rule_argv_shape) {
  // ipfw add <ruleId> nat <natId> ip from <jailAddr> to any out via <iface>
  auto v = buildIpfwNatRuleArgv(40005, 30005, "10.66.0.5", "em0");
  ATF_REQUIRE_EQ(v[0], std::string("/sbin/ipfw"));
  ATF_REQUIRE_EQ(v[1], std::string("add"));
  ATF_REQUIRE_EQ(v[2], std::string("40005"));
  ATF_REQUIRE_EQ(v[3], std::string("nat"));
  ATF_REQUIRE_EQ(v[4], std::string("30005"));
  // Pin the from/to/out/via tokens — operator-readable & ipfw-strict.
  bool sawFrom = false, sawTo = false, sawOut = false, sawVia = false;
  for (const auto &a : v) {
    if (a == "from") sawFrom = true;
    if (a == "to")   sawTo   = true;
    if (a == "out")  sawOut  = true;
    if (a == "via")  sawVia  = true;
  }
  ATF_REQUIRE(sawFrom);
  ATF_REQUIRE(sawTo);
  ATF_REQUIRE(sawOut);
  ATF_REQUIRE(sawVia);
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_delete_argvs);
ATF_TEST_CASE_BODY(ipfw_delete_argvs) {
  // ipfw delete <ruleId>
  auto rd = buildIpfwRuleDeleteArgv(40005);
  ATF_REQUIRE_EQ(rd.size(), (size_t)3);
  ATF_REQUIRE_EQ(rd[0], std::string("/sbin/ipfw"));
  ATF_REQUIRE_EQ(rd[1], std::string("delete"));
  ATF_REQUIRE_EQ(rd[2], std::string("40005"));

  // ipfw nat <natId> delete  (note: "delete" is LAST, mirrors
  // the throttle-pipe-delete word-order quirk we documented in 0.7.7).
  auto nd = buildIpfwNatDeleteArgv(30005);
  ATF_REQUIRE_EQ(nd.size(), (size_t)4);
  ATF_REQUIRE_EQ(nd[0], std::string("/sbin/ipfw"));
  ATF_REQUIRE_EQ(nd[1], std::string("nat"));
  ATF_REQUIRE_EQ(nd[2], std::string("30005"));
  ATF_REQUIRE_EQ(nd[3], std::string("delete"));
}

// ----------------------------------------------------------------------
// ipfw redir_port (0.8.3) — closes the pf/ipfw symmetry gap from 0.8.2
// ----------------------------------------------------------------------

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_with_no_redirs_equivalent_to_basic);
ATF_TEST_CASE_BODY(ipfw_nat_with_no_redirs_equivalent_to_basic) {
  // Empty redirs must produce the same argv as the basic SNAT-only
  // form; otherwise 0.8.3 would silently change 0.8.2 behaviour.
  // (Element-wise compare because ATF_REQUIRE_EQ on vector tries to
  // operator<< the vector for the failure message.)
  auto basic = buildIpfwNatConfigArgv(30005, "em0");
  auto empty = buildIpfwNatConfigWithRedirsArgv(30005, "em0", {});
  ATF_REQUIRE_EQ(basic.size(), empty.size());
  for (std::size_t i = 0; i < basic.size(); i++)
    ATF_REQUIRE_EQ(basic[i], empty[i]);
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_redir_single_port);
ATF_TEST_CASE_BODY(ipfw_nat_redir_single_port) {
  std::vector<RedirPort> redirs = {
    {"tcp", 8080, 8080, "10.66.0.5", 80, 80},
  };
  auto v = buildIpfwNatConfigWithRedirsArgv(30005, "em0", redirs);
  // ipfw nat 30005 config if em0 redir_port tcp 10.66.0.5:80 8080
  ATF_REQUIRE_EQ(v.size(), (size_t)10);
  ATF_REQUIRE_EQ(v[6], std::string("redir_port"));
  ATF_REQUIRE_EQ(v[7], std::string("tcp"));
  ATF_REQUIRE_EQ(v[8], std::string("10.66.0.5:80"));
  ATF_REQUIRE_EQ(v[9], std::string("8080"));
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_redir_range);
ATF_TEST_CASE_BODY(ipfw_nat_redir_range) {
  std::vector<RedirPort> redirs = {
    {"udp", 5000, 5099, "10.66.0.7", 5000, 5099},
  };
  auto v = buildIpfwNatConfigWithRedirsArgv(30005, "em0", redirs);
  ATF_REQUIRE_EQ(v[7], std::string("udp"));
  ATF_REQUIRE_EQ(v[8], std::string("10.66.0.7:5000-5099"));
  ATF_REQUIRE_EQ(v[9], std::string("5000-5099"));
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_redir_asymmetric_range);
ATF_TEST_CASE_BODY(ipfw_nat_redir_asymmetric_range) {
  // Host range -> single jail port. Jail side collapses; host side
  // stays as range. Same shape as the pf rdr asymmetric case.
  std::vector<RedirPort> redirs = {
    {"tcp", 8000, 8010, "10.66.0.5", 80, 80},
  };
  auto v = buildIpfwNatConfigWithRedirsArgv(30005, "em0", redirs);
  ATF_REQUIRE_EQ(v[8], std::string("10.66.0.5:80"));     // jail collapsed
  ATF_REQUIRE_EQ(v[9], std::string("8000-8010"));         // host range
}

ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_redir_multiple);
ATF_TEST_CASE_BODY(ipfw_nat_redir_multiple) {
  // Multiple redirects on one config command — chains of
  // redir_port clauses go on the same `ipfw nat ... config` line.
  std::vector<RedirPort> redirs = {
    {"tcp", 8080, 8080, "10.66.0.5", 80,    80},
    {"udp", 53,   53,   "10.66.0.5", 53,    53},
    {"tcp", 5000, 5099, "10.66.0.5", 5000,  5099},
  };
  auto v = buildIpfwNatConfigWithRedirsArgv(30005, "em0", redirs);
  // Each redir_port adds 4 tokens; check totals + count of clauses.
  // 6 base tokens + 3 redirs * 4 tokens = 18.
  ATF_REQUIRE_EQ(v.size(), (size_t)18);
  unsigned redirPortCount = 0;
  for (const auto &t : v)
    if (t == "redir_port") redirPortCount++;
  ATF_REQUIRE_EQ(redirPortCount, 3u);
}

// --- 0.8.37: orphan-rule scan tests ---

ATF_TEST_CASE_WITHOUT_HEAD(orphan_rules_picks_non_running);
ATF_TEST_CASE_BODY(orphan_rules_picks_non_running) {
  // jids 5 and 7 are running; rules at 40005 + 40007 valid,
  // 40009 + 40012 are orphans.
  // 1.1.38 layout: rule 40000+2*jid. jids 5,7 running -> 40010, 40014
  // valid; 40018 (jid 9) and 40024 (jid 12) are orphans.
  std::set<int> running{5, 7};
  std::string out =
    "40010 nat 30005 ip from 10.66.0.5 to any out via em0\n"
    "40014 nat 30007 ip from 10.66.0.7 to any out via em0\n"
    "40018 nat 30009 ip from 10.66.0.9 to any out via em0\n"
    "40024 nat 30012 ip from 10.66.0.12 to any out via em0\n";
  auto orphans = AutoFwPure::pickOrphanIpfwRulesByJid(out, running);
  ATF_REQUIRE_EQ(orphans.size(), (size_t)2);
  ATF_REQUIRE_EQ(orphans[0], 40018u);
  ATF_REQUIRE_EQ(orphans[1], 40024u);
}

ATF_TEST_CASE_WITHOUT_HEAD(orphan_rules_skips_out_of_range);
ATF_TEST_CASE_BODY(orphan_rules_skips_out_of_range) {
  // 1.1.38: the crate rule range is [40000, 60000): main 40000+2*jid,
  // loopback 40001+2*jid. Anything outside is operator-managed and
  // left alone. 1.1.128: [40000, 50000) — 50000 up is the slot layout's
  // OUT range (the shared NAT rule, every live NAT jail's outbound rules),
  // which `crate clean` deleted.
  std::set<int> running;   // none running
  std::string out =
    "100 allow ip from any to any\n"
    "39999 allow ip from any to any\n"   // below crate range
    "40000 nat 30000 ip from 10.66.0.1 to any out via em0\n"   // jid 0 main = orphan
    // 1.1.148: a stack's network_policy, and an operator's own NAT
    "40001 allow tcp from 10.99.0.2 to 10.99.0.3 5432 via bridge99\n"
    "40002 deny ip from 10.99.0.2 to any via bridge99\n"
    "40003 nat 5 ip from any to any\n"
    "40004 nat tablearg ip from any to any\n"
    "40011 nat 30005 tcp from me to me\n"   // jid 5 loopback = orphan
    "49999 nat 34999 tcp from me to me\n"   // jid 4999 loopback = orphan
    "50000 nat 50000 ip from any to 10.0.2.15 in recv vtnet0\n"     // the shared NAT
    "50001 nat 50000 ip from 10.0.0.101 to any out xmit vtnet0\n"   // slot 0 OUT
    "59999 allow ip from any to any\n"
    "60000 allow ip from any to any\n"   // above crate range
    "65000 allow ip from any to any\n";
  auto orphans = AutoFwPure::pickOrphanIpfwRulesByJid(out, running);
  ATF_REQUIRE_EQ(orphans.size(), (size_t)3);
  ATF_REQUIRE_EQ(orphans[0], 40000u);
  ATF_REQUIRE_EQ(orphans[1], 40011u);
  ATF_REQUIRE_EQ(orphans[2], 49999u);
}

ATF_TEST_CASE_WITHOUT_HEAD(orphan_rules_handles_crlf_blanks);
ATF_TEST_CASE_BODY(orphan_rules_handles_crlf_blanks) {
  std::set<int> running;
  std::string out =
    "\r\n"
    "40001 nat 30001 ip from 10.66.0.1 to any out via em0\r\n"
    "\n"
    "header without rule num\r\n"
    "40002 nat 30002 ip from 10.66.0.2 to any out via em0\r\n";
  auto orphans = AutoFwPure::pickOrphanIpfwRulesByJid(out, running);
  ATF_REQUIRE_EQ(orphans.size(), (size_t)2);
  ATF_REQUIRE_EQ(orphans[0], 40001u);
  ATF_REQUIRE_EQ(orphans[1], 40002u);
}

ATF_TEST_CASE_WITHOUT_HEAD(orphan_nat_ids_basic);
ATF_TEST_CASE_BODY(orphan_nat_ids_basic) {
  std::set<int> running{5};   // jid 5 running -> 30005 valid
  std::string out =
    "ipfw nat 30005 config if em0\n"
    "ipfw nat 30009 config if em0\n"   // jid 9 orphan
    "ipfw nat 30012 config if em0 redir_port tcp 10.66.0.12:80 8080\n";
  auto orphans = AutoFwPure::pickOrphanIpfwNatIds(out, running);
  ATF_REQUIRE_EQ(orphans.size(), (size_t)2);
  ATF_REQUIRE_EQ(orphans[0], 30009u);
  ATF_REQUIRE_EQ(orphans[1], 30012u);
}

// --- 0.8.39: bug#239590 host-loopback hairpin ---

ATF_TEST_CASE_WITHOUT_HEAD(loopback_rule_id_distinct_from_main);
ATF_TEST_CASE_BODY(loopback_rule_id_distinct_from_main) {
  // Same jid -> different rule IDs in different sub-ranges.
  for (int jid = 1; jid <= 100; jid++) {
    auto main = AutoFwPure::ruleIdForJail(jid);
    auto loop = AutoFwPure::loopbackRuleIdForJail(jid);
    ATF_REQUIRE(main != loop);
    ATF_REQUIRE(loop > main);
    ATF_REQUIRE(loop - main == 1);   // 1.1.38: adjacent pair
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(loopback_argv_shape);
ATF_TEST_CASE_BODY(loopback_argv_shape) {
  auto argv = AutoFwPure::buildIpfwHostLoopbackNatArgv(41005, 30005);
  ATF_REQUIRE_EQ(argv.size(), (size_t)10);
  ATF_REQUIRE_EQ(argv[0], std::string("/sbin/ipfw"));
  ATF_REQUIRE_EQ(argv[1], std::string("add"));
  ATF_REQUIRE_EQ(argv[2], std::string("41005"));
  ATF_REQUIRE_EQ(argv[3], std::string("nat"));
  ATF_REQUIRE_EQ(argv[4], std::string("30005"));
  ATF_REQUIRE_EQ(argv[5], std::string("tcp"));
  ATF_REQUIRE_EQ(argv[6], std::string("from"));
  ATF_REQUIRE_EQ(argv[7], std::string("me"));
  ATF_REQUIRE_EQ(argv[8], std::string("to"));
  ATF_REQUIRE_EQ(argv[9], std::string("me"));
}

ATF_TEST_CASE_WITHOUT_HEAD(orphan_scan_recognises_loopback_range);
ATF_TEST_CASE_BODY(orphan_scan_recognises_loopback_range) {
  // jid 5 running -> 40010 (main) + 40011 (loopback) both valid.
  // jid 9 not running -> 40018 + 40019 both orphans.
  std::set<int> running{5};
  std::string out =
    "40010 nat 30005 ip from 10.66.0.5 to any out via em0\n"
    "40011 nat 30005 tcp from me to me\n"
    "40018 nat 30009 ip from 10.66.0.9 to any out via em0\n"
    "40019 nat 30009 tcp from me to me\n";
  auto orphans = AutoFwPure::pickOrphanIpfwRulesByJid(out, running);
  ATF_REQUIRE_EQ(orphans.size(), (size_t)2);
  ATF_REQUIRE_EQ(orphans[0], 40018u);
  ATF_REQUIRE_EQ(orphans[1], 40019u);
}

ATF_TEST_CASE_WITHOUT_HEAD(orphan_nat_ids_skips_non_nat_lines);
ATF_TEST_CASE_BODY(orphan_nat_ids_skips_non_nat_lines) {
  std::set<int> running;
  std::string out =
    "header line\n"
    "ipfw nat 30001 config if em0\n"
    "ipfw add 100 allow ip from any to any\n"   // not a nat line
    "ipfw nat abc config if em0\n"               // non-numeric
    "ipfw nat 29999 config if em0\n"             // below range
    "ipfw nat 40000 config if em0\n";            // above range
  auto orphans = AutoFwPure::pickOrphanIpfwNatIds(out, running);
  ATF_REQUIRE_EQ(orphans.size(), (size_t)1);
  ATF_REQUIRE_EQ(orphans[0], 30001u);
}

// 1.1.74 scoped the firewall policy to the jail's own address; 1.1.84
// scopes it on the jail's host-side interfaces — an address is the
// jail's to change.
ATF_TEST_CASE_WITHOUT_HEAD(firewall_policy_scoped_to_jail);
ATF_TEST_CASE_BODY(firewall_policy_scoped_to_jail) {
  std::string err;
  auto block = AutoFwPure::composeFirewallPolicyRules(
      {"192.0.2.0/24", "2001:db8::/32"}, {443}, {53}, "block", {"epair0a"}, false, err);
  ATF_REQUIRE_EQ(err, std::string());
  ATF_REQUIRE_EQ(block, std::string(
      "block drop in quick on epair0a inet from any to 192.0.2.0/24\n"
      "block drop in quick on epair0a inet6 from any to 2001:db8::/32\n"
      "pass in quick on epair0a proto tcp from any to any port 443\n"
      "pass in quick on epair0a proto udp from any to any port 53\n"
      "pass in quick on epair0a inet6 proto ipv6-icmp all icmp6-type neighbrsol no state\n"
      "pass in quick on epair0a inet6 proto ipv6-icmp all icmp6-type neighbradv no state\n"
      "pass in quick on epair0a inet6 proto ipv6-icmp all icmp6-type routersol no state\n"
      "block drop in quick on epair0a all\n"));
  // every rule names the interface and the direction: nothing here can
  // match a packet of the host's, or one of another jail
  std::istringstream lines(block);
  for (std::string l; std::getline(lines, l);)
    ATF_REQUIRE(l.find(" in quick on epair0a ") != std::string::npos);
  // no rule depends on an address of the jail
  ATF_REQUIRE(block.find("from 10.") == std::string::npos);
  ATF_REQUIRE(block.find("from any") != std::string::npos);
  // default allow adds no rule of its own: the host's ruleset decides
  ATF_REQUIRE_EQ(AutoFwPure::composeFirewallPolicyRules({}, {}, {}, "allow", {"epair0a"}, false, err), std::string());
  auto allow = AutoFwPure::composeFirewallPolicyRules({"192.0.2.1"}, {80}, {}, "allow", {"epair0a"}, true, err);
  ATF_REQUIRE_EQ(allow, std::string(
      "block drop in quick on epair0a inet from any to 192.0.2.1\n"
      "pass in quick on epair0a proto tcp from any to any port 80\n"));
  // a jail that renews a DHCP lease keeps doing so under default: block
  auto dhcp = AutoFwPure::composeFirewallPolicyRules({}, {}, {}, "block", {"epair0a"}, true, err);
  ATF_REQUIRE(dhcp.find("pass in quick on epair0a inet proto udp from any port 68 to any port 67\n") != std::string::npos);
  ATF_REQUIRE(dhcp.find("port 67") < dhcp.find("block drop in quick on epair0a all"));
  ATF_REQUIRE(block.find("port 67") == std::string::npos);
  // every interface of the jail gets the whole policy: an `extra:` one is no way around it
  auto two = AutoFwPure::composeFirewallPolicyRules({}, {443}, {}, "block", {"epair0a", "epair3a"}, false, err);
  ATF_REQUIRE(two.find("pass in quick on epair0a proto tcp from any to any port 443\n") != std::string::npos);
  ATF_REQUIRE(two.find("pass in quick on epair3a proto tcp from any to any port 443\n") != std::string::npos);
  ATF_REQUIRE(two.find("block drop in quick on epair0a all\n") != std::string::npos);
  ATF_REQUIRE(two.find("block drop in quick on epair3a all\n") != std::string::npos);
  // errors, not pf text: a bad CIDR, a bad port, a bad interface name, no interface
  for (auto bad : {std::string("10.0.0.0/33"), std::string("any\npass all")}) {
    ATF_REQUIRE_EQ(AutoFwPure::composeFirewallPolicyRules({bad}, {}, {}, "block", {"epair0a"}, false, err), std::string());
    ATF_REQUIRE(!err.empty());
  }
  ATF_REQUIRE_EQ(AutoFwPure::composeFirewallPolicyRules({}, {0}, {}, "block", {"epair0a"}, false, err), std::string());
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE_EQ(AutoFwPure::composeFirewallPolicyRules({}, {}, {70000}, "block", {"epair0a"}, false, err), std::string());
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE_EQ(AutoFwPure::composeFirewallPolicyRules({}, {}, {}, "block", {"epair0a all\npass"}, false, err), std::string());
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE_EQ(AutoFwPure::composeFirewallPolicyRules({}, {}, {}, "block", {"epair0a", ""}, false, err), std::string());
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE_EQ(AutoFwPure::composeFirewallPolicyRules({}, {}, {}, "block", {}, false, err), std::string());
  ATF_REQUIRE(!err.empty());

  // pf sees a bridge member's packets on the member with both sysctls only
  ATF_REQUIRE_EQ(AutoFwPure::bridgePolicyMissingSysctls(1, 1), std::string());
  ATF_REQUIRE_EQ(AutoFwPure::bridgePolicyMissingSysctls(0, 1), std::string("net.link.bridge.pfil_member=1"));
  ATF_REQUIRE_EQ(AutoFwPure::bridgePolicyMissingSysctls(1, 0), std::string("net.link.bridge.pfil_local_phys=1"));
  ATF_REQUIRE_EQ(AutoFwPure::bridgePolicyMissingSysctls(0, 0),
                 std::string("net.link.bridge.pfil_member=1 net.link.bridge.pfil_local_phys=1"));
}

ATF_TEST_CASE_WITHOUT_HEAD(policy_cidr_validation);
ATF_TEST_CASE_BODY(policy_cidr_validation) {
  for (const char *ok : {"10.0.0.0/8", "192.0.2.1", "2001:db8::/32", "::1", "0.0.0.0/0"})
    ATF_REQUIRE_EQ(AutoFwPure::validatePolicyCidr(ok), std::string());
  for (const char *bad : {"", "10.0.0.0/", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/8 port 22",
                          "any", "10.0.0.0/8\npass all", "300.0.0.1", "10.0.0.0/-1"})
    ATF_REQUIRE(!AutoFwPure::validatePolicyCidr(bad).empty());
}

// 1.1.82: which of the three pf.conf lines the main ruleset lacks
ATF_TEST_CASE_WITHOUT_HEAD(missing_crate_anchor_lines);
ATF_TEST_CASE_BODY(missing_crate_anchor_lines) {
  using AutoFwPure::missingCrateAnchorLines;
  // `pfctl -sr` / `pfctl -sn` of a pf.conf that has all three (14.5)
  const std::string sr = "anchor \"crate/*\" all\npass all flags S/SA keep state\n";
  const std::string sn = "nat-anchor \"crate/*\" all\nrdr-anchor \"crate/*\" all\n";
  ATF_REQUIRE(missingCrateAnchorLines(sr, sn).empty());

  // the pf.conf the old warning asked for: the filter anchor alone — no SNAT
  auto m = missingCrateAnchorLines(sr, "");
  ATF_REQUIRE_EQ(m.size(), (size_t)2);
  ATF_REQUIRE_EQ(m[0], std::string("nat-anchor \"crate/*\""));
  ATF_REQUIRE_EQ(m[1], std::string("rdr-anchor \"crate/*\""));

  // nothing at all, in pf.conf order: translation before filter
  m = missingCrateAnchorLines("pass all flags S/SA keep state\n", "");
  ATF_REQUIRE_EQ(m.size(), (size_t)3);
  ATF_REQUIRE_EQ(m[2], std::string("anchor \"crate/*\""));

  // another anchor, or "crate/*" inside some other rule, is not it
  ATF_REQUIRE_EQ(missingCrateAnchorLines("anchor \"other/*\" all\n", sn).size(), (size_t)1);
  ATF_REQUIRE_EQ(missingCrateAnchorLines("pass in label \"anchor \\\"crate/*\\\"\"\n", sn).size(), (size_t)1);
  // nat-anchor does not count as the filter anchor
  ATF_REQUIRE_EQ(missingCrateAnchorLines(sn, sn).size(), (size_t)1);
  // leading blanks, restricted to an interface
  ATF_REQUIRE(missingCrateAnchorLines("  anchor \"crate/*\" on bridge0 all\n", sn).empty());
}

// 1.1.83: NAT-mode `ipv6: true` — the pf lines of the jail's anchor
ATF_TEST_CASE_WITHOUT_HEAD(nat66_anchor_lines);
ATF_TEST_CASE_BODY(nat66_anchor_lines) {
  using namespace AutoFwPure;
  ATF_REQUIRE_EQ(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15"),
                 std::string("nat on vtnet0 inet6 from fd00:c7a7:e::102 to any -> 2001:db8::15\n"));
  ATF_REQUIRE_EQ(formatRdr6AnchorLine("tcp", "2001:db8::15", 8080, 8080, "fd00:c7a7:e::102", 80, 80),
                 std::string("rdr inet6 proto tcp from any to 2001:db8::15 port 8080 -> fd00:c7a7:e::102 port 80\n"));
  ATF_REQUIRE_EQ(formatRdr6AnchorLine("udp", "2001:db8::15", 5000, 5010, "fd00:c7a7:e::102", 6000, 6010),
                 std::string("rdr inet6 proto udp from any to 2001:db8::15 port 5000:5010 -> fd00:c7a7:e::102 port 6000:6010\n"));
  // nothing is formatted from what is not an IPv6 address, interface, proto or port
  ATF_REQUIRE(formatSnat6AnchorLine("vtnet0", "10.0.0.101", "2001:db8::15").empty());
  ATF_REQUIRE(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "").empty());
  ATF_REQUIRE(formatSnat6AnchorLine("vtnet0", "fd00:cra7:e::102", "2001:db8::15").empty());   // the old prefix
  ATF_REQUIRE(formatSnat6AnchorLine("vt net0", "fd00:c7a7:e::102", "2001:db8::15").empty());
  ATF_REQUIRE(formatSnat6AnchorLine("", "fd00:c7a7:e::102", "2001:db8::15").empty());
  ATF_REQUIRE(formatRdr6AnchorLine("icmp", "2001:db8::15", 80, 80, "fd00:c7a7:e::102", 80, 80).empty());

  // 1.1.177: translated for where `outbound:` lets the jail go
  ATF_REQUIRE_EQ(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15", "lan", "2001:db8::15/64"),
                 std::string("nat on vtnet0 inet6 from fd00:c7a7:e::102 to 2001:db8::15/64 -> 2001:db8::15\n"));
  ATF_REQUIRE_EQ(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15", "wan", "2001:db8::15/64"),
                 std::string("nat on vtnet0 inet6 from fd00:c7a7:e::102 to ! 2001:db8::15/64 -> 2001:db8::15\n"));
  // anywhere: the network is not looked at
  ATF_REQUIRE_EQ(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15", "", "junk"),
                 formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15"));
  for (const char *net : {"", "2001:db8::15", "2001:db8::15/", "2001:db8::15/129", "2001:db8::15/6x",
                          "192.0.2.0/24", "2001:db8::/64 pass all", "any"}) {
    ATF_REQUIRE(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15", "lan", net).empty());
    ATF_REQUIRE(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15", "wan", net).empty());
  }
  ATF_REQUIRE(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15", "any", "2001:db8::/64").empty());
  ATF_REQUIRE(formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15", "host", "2001:db8::/64").empty());
  // from the list
  std::string to = "x";
  ATF_REQUIRE(nat66Dest(true, true, to));   ATF_REQUIRE_EQ(to, std::string());
  ATF_REQUIRE(nat66Dest(true, false, to));  ATF_REQUIRE_EQ(to, std::string("wan"));
  ATF_REQUIRE(nat66Dest(false, true, to));  ATF_REQUIRE_EQ(to, std::string("lan"));
  ATF_REQUIRE(!nat66Dest(false, false, to));   // host, dns, none: nothing leaves the host
  ATF_REQUIRE(formatRdr6AnchorLine("tcp", "2001:db8::15", 0, 80, "fd00:c7a7:e::102", 80, 80).empty());
  ATF_REQUIRE(formatRdr6AnchorLine("tcp", "2001:db8::15", 80, 70000, "fd00:c7a7:e::102", 80, 80).empty());
  ATF_REQUIRE(formatRdr6AnchorLine("tcp", "2001:db8::15", 90, 80, "fd00:c7a7:e::102", 80, 80).empty());
  ATF_REQUIRE(formatRdr6AnchorLine("tcp", "2001:db8::15\npass all", 80, 80, "fd00:c7a7:e::102", 80, 80).empty());
  ATF_REQUIRE(formatRdr6AnchorLine("tcp", "2001:db8::15", 80, 80, "10.0.0.101", 80, 80).empty());
}

// 1.1.122: the whole anchor from values — what crated loads for
// set_jail_pf: translation first, then the policy
ATF_TEST_CASE_WITHOUT_HEAD(jail_anchor_from_values);
ATF_TEST_CASE_BODY(jail_anchor_from_values) {
  using namespace AutoFwPure;
  std::string err;
  JailAnchor b;
  b.extIface = "vtnet0"; b.snatIp = "10.66.0.12";
  ATF_REQUIRE_EQ(composeJailAnchor(b, err), formatSnatAnchorLine("vtnet0", "10.66.0.12"));
  ATF_REQUIRE(err.empty());
  // the SNAT line and a block policy: the same text crate(1) loaded itself
  b.policy = true; b.ifaces = {"epair3a"}; b.policyDefault = "block"; b.allowTcp = {443};
  std::string perr;
  const auto policy = composeFirewallPolicyRules({}, {443}, {}, "block", {"epair3a"}, false, perr);
  ATF_REQUIRE_EQ(composeJailAnchor(b, err), formatSnatAnchorLine("vtnet0", "10.66.0.12") + policy);
  // NAT66 + rdr6 with a policy
  JailAnchor n;
  n.ext6 = "vtnet0"; n.host6 = "2001:db8::15"; n.jail6 = "fd00:c7a7:e::102"; n.out6 = true;
  n.rdr6 = {{"tcp", 8080, 8080, 80, 80}, {"udp", 5000, 5010, 5000, 5010}};
  auto text = composeJailAnchor(n, err);
  ATF_REQUIRE(err.empty());
  ATF_REQUIRE_EQ(text, formatSnat6AnchorLine("vtnet0", "fd00:c7a7:e::102", "2001:db8::15")
                     + formatRdr6AnchorLine("tcp", "2001:db8::15", 8080, 8080, "fd00:c7a7:e::102", 80, 80)
                     + formatRdr6AnchorLine("udp", "2001:db8::15", 5000, 5010, "fd00:c7a7:e::102", 5000, 5010));
  n.out6 = false;   // rdr6 only (inbound without outbound wan)
  ATF_REQUIRE(composeJailAnchor(n, err).find("nat on") == std::string::npos);
  ATF_REQUIRE(err.empty());
  // 1.1.177: the nat line of `outbound: [lan]`, and of wan without lan
  n.out6 = true; n.out6To = "lan"; n.lan6 = "2001:db8::15/64";
  text = composeJailAnchor(n, err);
  ATF_REQUIRE(err.empty());
  ATF_REQUIRE(text.find("nat on vtnet0 inet6 from fd00:c7a7:e::102 to 2001:db8::15/64 -> 2001:db8::15\n") == 0);
  n.out6To = "wan";
  ATF_REQUIRE(composeJailAnchor(n, err).find("to ! 2001:db8::15/64 -> ") != std::string::npos);
  n.lan6 = "";
  ATF_REQUIRE(composeJailAnchor(n, err).empty());
  ATF_REQUIRE(err.find("destination 'wan'") != std::string::npos);
  n.out6To = "everywhere"; n.lan6 = "2001:db8::15/64";
  ATF_REQUIRE(composeJailAnchor(n, err).empty());
  ATF_REQUIRE(!err.empty());
  // nothing passes through unchecked
  auto bad = b; bad.extIface = "em0 all pass";   ATF_REQUIRE(composeJailAnchor(bad, err).empty()); ATF_REQUIRE(!err.empty());
  bad = b; bad.snatIp = "any";                   ATF_REQUIRE(composeJailAnchor(bad, err).empty()); ATF_REQUIRE(!err.empty());
  bad = b; bad.ifaces = {};                      ATF_REQUIRE(composeJailAnchor(bad, err).empty()); ATF_REQUIRE(!err.empty());
  bad = b; bad.blockIp = {"evil.example"};       ATF_REQUIRE(composeJailAnchor(bad, err).empty()); ATF_REQUIRE(!err.empty());
  auto bn = n; bn.host6 = "";                    ATF_REQUIRE(composeJailAnchor(bn, err).empty()); ATF_REQUIRE(!err.empty());
  bn = n; bn.rdr6 = {{"tcp", 0, 80, 80, 80}};    ATF_REQUIRE(composeJailAnchor(bn, err).empty()); ATF_REQUIRE(!err.empty());
  bn = n; bn.jail6 = "";                         ATF_REQUIRE(composeJailAnchor(bn, err).empty()); ATF_REQUIRE(!err.empty());
  JailAnchor none;
  ATF_REQUIRE(composeJailAnchor(none, err).empty()); ATF_REQUIRE(!err.empty());
  // a policy of `default: allow` with nothing in it loads nothing
  JailAnchor allow;
  allow.policy = true; allow.ifaces = {"epair3a"}; allow.policyDefault = "allow";
  ATF_REQUIRE(composeJailAnchor(allow, err).empty()); ATF_REQUIRE(!err.empty());
}

// 1.1.128: crated's isolation anchors, crate/-iso-<iface>
ATF_TEST_CASE_WITHOUT_HEAD(isolation_anchors);
ATF_TEST_CASE_BODY(isolation_anchors) {
  ATF_REQUIRE_EQ(AutoFwPure::isolationAnchor("epair2a"), std::string("crate/-iso-epair2a"));
  ATF_REQUIRE_EQ(AutoFwPure::isolationAnchorIface("-iso-epair2a"), std::string("epair2a"));
  ATF_REQUIRE_EQ(AutoFwPure::isolationAnchorIface("-iso-crate1"), std::string("crate1"));
  for (auto other : {"web_pid12", "web_pid12_u1002", "-iso-", "-iso-Epair", "-iso-a b", "iso-epair2a", ""})
    ATF_REQUIRE_EQ(AutoFwPure::isolationAnchorIface(other), std::string());
  // what `pfctl -a crate -s Anchors` lists comes back as the name
  auto names = AutoFwPure::parseCrateAnchorJailNames("  crate/-iso-epair2a\n  crate/web_pid1\n");
  ATF_REQUIRE_EQ(names.size(), 2u);
  ATF_REQUIRE_EQ(AutoFwPure::isolationAnchorIface(names[0]), std::string("epair2a"));

  std::string err;
  auto text = AutoFwPure::composeEpairIsolation("epair2a", err);
  ATF_REQUIRE_EQ(err, std::string());
  const std::string ip6 = RunPure::epairIp6(2, 1);
  ATF_REQUIRE_EQ(text,
    "match in on epair2a inet6 from fe80::/10 to any tag CRATE_ISO6\n"
    "match in on epair2a inet6 from ::/128 to any tag CRATE_ISO6\n"
    "match in on epair2a inet6 from " + ip6 + " to any tag CRATE_ISO6\n"
    "block drop in quick on epair2a inet from ! 10.0.0.105 to any\n"
    "block drop in quick on epair2a inet6 all ! tagged CRATE_ISO6\n"
    "block drop out quick on epair inet from 10.0.0.105 to any\n"
    "block drop out quick on epair inet6 from " + ip6 + " to any\n");
  ATF_REQUIRE(text.find("table") == std::string::npos);   // a flushed anchor with a table stays listed
  text = AutoFwPure::composeEpairIsolation("epair2b", err);
  ATF_REQUIRE(text.find("from ! 10.0.0.104 to any") != std::string::npos);
  for (auto bad : {"em0", "epair2", "epair2a\npass all", "bridge0", ""}) {
    ATF_REQUIRE_EQ(AutoFwPure::composeEpairIsolation(bad, err), std::string());
    ATF_REQUIRE(!err.empty());
  }
  ATF_REQUIRE_EQ(AutoFwPure::composeBridgeIsolation("bridge7", err), std::string("block drop in quick on bridge7 all\n"));
  ATF_REQUIRE_EQ(AutoFwPure::composeBridgeIsolation("bridge7 all\npass", err), std::string());
  ATF_REQUIRE(!err.empty());
}

// 1.1.147: the pf side of the pool's isolation
ATF_TEST_CASE_WITHOUT_HEAD(pool_isolation_anchors);
ATF_TEST_CASE_BODY(pool_isolation_anchors) {
  std::string err;
  const auto plain = AutoFwPure::composeEpairIsolation("epair2a", err);
  const auto text = AutoFwPure::composeEpairIsolation("epair2a", err, "crate0");
  ATF_REQUIRE_EQ(err, std::string());
  const std::string ip6 = RunPure::epairIp6(2, 1);
  ATF_REQUIRE_EQ(text, plain +
    "block drop out quick on crate0 inet from 10.0.0.105 to any\n"
    "block drop out quick on crate0 inet6 from " + ip6 + " to any\n"
    "block drop in quick on crate0 inet from any to 10.0.0.105\n"
    "block drop in quick on crate0 inet6 from any to " + ip6 + "\n");
  ATF_REQUIRE_EQ(AutoFwPure::composeEpairIsolation("epair2a", err, "crate0 all\npass"), std::string());
  ATF_REQUIRE(!err.empty());

  ATF_REQUIRE_EQ(AutoFwPure::composePoolIsolation("crate0", "10.66.0.0/16", "", err),
    std::string("match in on crate0 all tag CRATE_POOL\n"
                "block drop out quick on crate0 inet from any to 10.66.0.0/16 tagged CRATE_POOL\n"));
  ATF_REQUIRE_EQ(err, std::string());
  ATF_REQUIRE_EQ(AutoFwPure::composePoolIsolation("crate0", "10.66.0.0/16", "fd00:66::/64", err),
    std::string("match in on crate0 all tag CRATE_POOL\n"
                "block drop out quick on crate0 inet from any to 10.66.0.0/16 tagged CRATE_POOL\n"
                "block drop out quick on crate0 inet6 from any to fd00:66::/64 tagged CRATE_POOL\n"));
  // a name isolationAnchorIface would not give back names no anchor
  ATF_REQUIRE_EQ(AutoFwPure::composePoolIsolation("lan_0", "10.66.0.0/16", "", err), std::string());
  ATF_REQUIRE(!err.empty());
  for (auto bad : {"", "10.66.0.0", "10.66.0.0/33", "10.66.0.0/16 port 1", "any"}) {
    ATF_REQUIRE_EQ(AutoFwPure::composePoolIsolation("crate0", bad, "", err), std::string());
    ATF_REQUIRE(!err.empty());
  }
  ATF_REQUIRE_EQ(AutoFwPure::composePoolIsolation("crate0", "10.66.0.0/16", "10.67.0.0/16", err), std::string());
  ATF_REQUIRE(!err.empty());
}

// 1.1.181: whose states go with an anchor, and how
ATF_TEST_CASE_WITHOUT_HEAD(states_of_an_anchor);
ATF_TEST_CASE_BODY(states_of_an_anchor) {
  using V = std::vector<std::string>;
  auto h = AutoFwPure::parseTranslatedHosts(
    "nat on smokewan0 inet6 from fd00:c7a7:e::106 to ! 2001:db8:1::/64 -> 2001:db8:1::2\n"
    "rdr inet6 proto tcp from any to 2001:db8:1::2 port = 8081 -> fd00:c7a7:e::106 port 8080\n"
    "rdr inet6 proto udp from any to 2001:db8:1::2 port = 8082 -> fd00:c7a7:e::106 port 8083\n"
    "nat on em0 inet from 10.66.0.5 to any -> (em0) round-robin\n"
    "rdr on em0 inet proto tcp from any to (em0) port = 80 -> 10.66.0.6 port 80\n");
  ATF_REQUIRE(h.sources == V({"fd00:c7a7:e::106", "10.66.0.5"}));
  ATF_REQUIRE(h.targets == V({"fd00:c7a7:e::106", "10.66.0.6"}));
  ATF_REQUIRE(h.all() == V({"fd00:c7a7:e::106", "10.66.0.5", "10.66.0.6"}));
  // nothing is killed by a guess: networks, any, tables, interfaces,
  // negations; and the address a nat translates TO is the host's
  h = AutoFwPure::parseTranslatedHosts(
    "nat on em0 inet from 10.66.0.0/24 to any -> 192.0.2.1\n"
    "nat on em0 inet from any to any -> (em0)\n"
    "nat on em0 inet from <jails> to any -> (em0)\n"
    "nat on em0 inet from (epair0a:network) to any -> (em0)\n"
    "nat on em0 inet from ! 10.66.0.5 to any -> (em0)\n"
    "rdr on em0 inet proto tcp from any to any port = 80 -> <pool> port 80\n"
    "rdr on em0 inet proto tcp from any to any port = 80 -> 10.66.0.0/24 port 80\n"
    "rdr-anchor \"crate/*\" all\n"
    "no nat on em0 inet from 10.66.0.9 to any\n"
    "pass in quick on epair0a inet from 10.66.0.8 to any flags S/SA keep state\n"
    "\n");
  ATF_REQUIRE(h.all().empty());
  ATF_REQUIRE(AutoFwPure::parseTranslatedHosts("").all().empty());
  // as `pfctl -a 'crate/*' -sn` shows them: indented
  h = AutoFwPure::parseTranslatedHosts("  nat on em0 inet from 10.66.0.5 to any -> (em0)\r\n");
  ATF_REQUIRE(h.sources == V({"10.66.0.5"}));

  using A = std::vector<std::vector<std::string>>;
  ATF_REQUIRE(AutoFwPure::stateKillArgs("10.66.0.5") ==
              A({{"-k", "10.66.0.5"}, {"-k", "0.0.0.0/0", "-k", "10.66.0.5"}, {"-k", "nat", "-k", "10.66.0.5"}}));
  ATF_REQUIRE(AutoFwPure::stateKillArgs("fd00:c7a7:e::106") ==
              A({{"-k", "fd00:c7a7:e::106"}, {"-k", "::/0", "-k", "fd00:c7a7:e::106"},
                 {"-k", "nat", "-k", "fd00:c7a7:e::106"}}));
  // an argument of pfctl -k is a host NAME too: only addresses get there
  for (const char *bad : {"", "nat", "id", "label", "gateway", "10.66.0.0/24", "-F", "host.example", "any", "0.0.0.0/0"})
    ATF_REQUIRE(AutoFwPure::stateKillArgs(bad).empty());

  const std::string states =
    "all udp 2001:db8:1::2[8082] (fd00:c7a7:e::106[8083]) <- 2001:db8:1::1[40000]       NO_TRAFFIC:SINGLE\n"
    "   age 00:00:01, expires in 00:00:59, 1:0 pkts, 63:0 bytes, rule 0\n"
    "   id: 000000006594d7a1 creatorid: 6f3c2a10\n"
    "all tcp 2001:db8:1::2[51000] (fd00:c7a7:e::106[40001]) -> 2001:db8:2::1[7001]       FIN_WAIT_2:FIN_WAIT_2\n"
    "   [1 + 65535] wscale 6  [1 + 65535] wscale 6\n"
    "   age 00:00:09, expires in 00:01:21, 5:4 pkts, 300:200 bytes, rule 1\n"
    "   id: 000000006594d7a2 creatorid: 6f3c2a10 gateway: ::\n"
    "   origif: smokewan0\n"
    // another jail's: the address is longer, or a prefix of it
    "all udp 2001:db8:1::2[8082] (fd00:c7a7:e::1066[8083]) <- 2001:db8:1::1[40001]       NO_TRAFFIC:SINGLE\n"
    "   id: 00000000000000b1 creatorid: 6f3c2a10\n"
    "all udp fd00:c7a7:e::10[8083] -> fd00:c7a7:e::106a[53]       SINGLE:NO_TRAFFIC\n"
    "   id: 00000000000000b2 creatorid: 6f3c2a10\n"
    "all tcp 10.0.0.103:8080 <- 192.0.2.1:50000       ESTABLISHED:ESTABLISHED\n"
    "   id: 00000000000000c1 creatorid: 6f3c2a10\n"
    "all tcp 10.0.0.10:22 <- 10.0.0.1030:50000       ESTABLISHED:ESTABLISHED\n"
    "   id: 00000000000000c2 creatorid: 6f3c2a10\n"
    "all icmp 192.0.2.2:5 (10.0.0.103:5) -> 192.0.2.1:5       0:0\n"
    "   id: 00000000000000c3 creatorid: 6f3c2a10\n"
    // a state without an id line, one with a strange one
    "all udp fd00:c7a7:e::106[1] -> 2001:db8:2::1[2]       SINGLE:NO_TRAFFIC\n"
    "   age 00:00:01\n"
    "all udp fd00:c7a7:e::106[3] -> 2001:db8:2::1[4]       SINGLE:NO_TRAFFIC\n"
    "   id: -k creatorid: 6f3c2a10\n"
    "all udp fd00:c7a7:e::106[5] -> 2001:db8:2::1[6]       SINGLE:NO_TRAFFIC\n"
    "   id: 00000000000000000000000000d1 creatorid: 6f3c2a10\n";
  ATF_REQUIRE(AutoFwPure::stateIdsNaming(states, {"fd00:c7a7:e::106"}) ==
              V({"000000006594d7a1", "000000006594d7a2"}));
  ATF_REQUIRE(AutoFwPure::stateIdsNaming(states, {"10.0.0.103"}) == V({"00000000000000c1", "00000000000000c3"}));
  ATF_REQUIRE(AutoFwPure::stateIdsNaming(states, {"10.0.0.103", "fd00:c7a7:e::106"}).size() == 4);
  ATF_REQUIRE(AutoFwPure::stateIdsNaming(states, {}).empty());
  ATF_REQUIRE(AutoFwPure::stateIdsNaming(states, {"", "all", "udp", "fd00:c7a7:e::/64"}).empty());
  ATF_REQUIRE(AutoFwPure::stateIdsNaming("", {"10.0.0.103"}).empty());
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, states_of_an_anchor);   // 1.1.181
  ATF_ADD_TEST_CASE(tcs, pool_isolation_anchors);   // 1.1.147
  ATF_ADD_TEST_CASE(tcs, isolation_anchors);   // 1.1.128
  ATF_ADD_TEST_CASE(tcs, jail_anchor_from_values);   // 1.1.122
  ATF_ADD_TEST_CASE(tcs, firewall_policy_scoped_to_jail);
  ATF_ADD_TEST_CASE(tcs, policy_cidr_validation);
  ATF_ADD_TEST_CASE(tcs, iface_typical_accepted);
  ATF_ADD_TEST_CASE(tcs, iface_invalid_rejected);
  ATF_ADD_TEST_CASE(tcs, address_typical_accepted);
  ATF_ADD_TEST_CASE(tcs, address_invalid_rejected);
  ATF_ADD_TEST_CASE(tcs, snat_rule_shape_single_ip);
  ATF_ADD_TEST_CASE(tcs, snat_rule_shape_cidr);
  ATF_ADD_TEST_CASE(tcs, snat_rule_inet_token_present);
  ATF_ADD_TEST_CASE(tcs, snat_rule_excludes_intra_pool_traffic);
  ATF_ADD_TEST_CASE(tcs, snat_rule_uses_iface_token);
  ATF_ADD_TEST_CASE(tcs, anchor_line_has_trailing_newline);
  ATF_ADD_TEST_CASE(tcs, anchor_line_starts_with_rule);
  ATF_ADD_TEST_CASE(tcs, proto_typical);
  ATF_ADD_TEST_CASE(tcs, proto_invalid);
  ATF_ADD_TEST_CASE(tcs, port_typical);
  ATF_ADD_TEST_CASE(tcs, port_invalid);
  ATF_ADD_TEST_CASE(tcs, rdr_single_port_shape);
  ATF_ADD_TEST_CASE(tcs, rdr_range_both_sides);
  ATF_ADD_TEST_CASE(tcs, rdr_range_host_single_jail);
  ATF_ADD_TEST_CASE(tcs, rdr_uses_iface_token_for_dest);
  ATF_ADD_TEST_CASE(tcs, rdr_inet_qualifier_present);
  ATF_ADD_TEST_CASE(tcs, rdr_anchor_line_has_trailing_newline);
  ATF_ADD_TEST_CASE(tcs, ipfw_ids_deterministic_per_jid);
  ATF_ADD_TEST_CASE(tcs, ipfw_ids_in_reserved_ranges);
  ATF_ADD_TEST_CASE(tcs, ipfw_ids_unique_across_jids);
  ATF_ADD_TEST_CASE(tcs, validate_ipfw_ids_for_jid);
  ATF_ADD_TEST_CASE(tcs, parse_crate_anchor_names);
  ATF_ADD_TEST_CASE(tcs, parse_rdr_host_ports);
  ATF_ADD_TEST_CASE(tcs, ipfw_validate_id_range);
  ATF_ADD_TEST_CASE(tcs, ipfw_nat_config_argv_shape);
  ATF_ADD_TEST_CASE(tcs, ipfw_nat_rule_argv_shape);
  ATF_ADD_TEST_CASE(tcs, ipfw_delete_argvs);
  ATF_ADD_TEST_CASE(tcs, ipfw_nat_with_no_redirs_equivalent_to_basic);
  ATF_ADD_TEST_CASE(tcs, ipfw_nat_redir_single_port);
  ATF_ADD_TEST_CASE(tcs, ipfw_nat_redir_range);
  ATF_ADD_TEST_CASE(tcs, ipfw_nat_redir_asymmetric_range);
  ATF_ADD_TEST_CASE(tcs, ipfw_nat_redir_multiple);
  ATF_ADD_TEST_CASE(tcs, orphan_rules_picks_non_running);
  ATF_ADD_TEST_CASE(tcs, orphan_rules_skips_out_of_range);
  ATF_ADD_TEST_CASE(tcs, orphan_rules_handles_crlf_blanks);
  ATF_ADD_TEST_CASE(tcs, orphan_nat_ids_basic);
  ATF_ADD_TEST_CASE(tcs, orphan_nat_ids_skips_non_nat_lines);
  ATF_ADD_TEST_CASE(tcs, loopback_rule_id_distinct_from_main);
  ATF_ADD_TEST_CASE(tcs, loopback_argv_shape);
  ATF_ADD_TEST_CASE(tcs, orphan_scan_recognises_loopback_range);
  ATF_ADD_TEST_CASE(tcs, missing_crate_anchor_lines);
  ATF_ADD_TEST_CASE(tcs, nat66_anchor_lines);
}
