// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "throttle_pure.h"

#include <atf-c++.hpp>

#include <string>
#include <vector>

using ThrottlePure::ThrottleSpec;
using ThrottlePure::buildBindArgv;
using ThrottlePure::buildPipeConfigArgv;
using ThrottlePure::buildPipeDeleteArgv;
using ThrottlePure::buildPipeShowArgv;
using ThrottlePure::buildRuleDeleteArgv;
using ThrottlePure::hasAnyThrottle;
using ThrottlePure::pipeIdForJail;
using ThrottlePure::ruleIdForJail;
using ThrottlePure::validateBurst;
using ThrottlePure::validateIp;
using ThrottlePure::validateQueue;
using ThrottlePure::validateRate;
using ThrottlePure::validateSpec;

// --- validateRate ---

ATF_TEST_CASE_WITHOUT_HEAD(rate_typical_units);
ATF_TEST_CASE_BODY(rate_typical_units) {
  ATF_REQUIRE_EQ(validateRate("10Mbit/s"),  std::string());
  ATF_REQUIRE_EQ(validateRate("100Kbit/s"), std::string());
  ATF_REQUIRE_EQ(validateRate("1Gbit/s"),   std::string());
  ATF_REQUIRE_EQ(validateRate("10MB/s"),    std::string());
  ATF_REQUIRE_EQ(validateRate("100KB/s"),   std::string());
  ATF_REQUIRE_EQ(validateRate("10000"),     std::string());
  // Decimal numbers in body are accepted.
  ATF_REQUIRE_EQ(validateRate("1.5Mbit/s"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(rate_invalid_rejected);
ATF_TEST_CASE_BODY(rate_invalid_rejected) {
  ATF_REQUIRE(!validateRate("").empty());
  // Bare "10M" is intentionally REJECTED: ipfw accepts it but it
  // confuses bit/s and byte/s. We force the operator to spell it out.
  ATF_REQUIRE(!validateRate("10M").empty());
  ATF_REQUIRE(!validateRate("10mbit/s").empty());   // lowercase b — reject; ipfw is finicky
  ATF_REQUIRE(!validateRate("Mbit/s").empty());     // suffix only
  ATF_REQUIRE(!validateRate("ten Mbit/s").empty());
  ATF_REQUIRE(!validateRate("10Mbps").empty());     // wrong abbreviation
}

// --- validateBurst ---

ATF_TEST_CASE_WITHOUT_HEAD(burst_typical_or_empty);
ATF_TEST_CASE_BODY(burst_typical_or_empty) {
  ATF_REQUIRE_EQ(validateBurst(""),       std::string());   // empty = no burst
  ATF_REQUIRE_EQ(validateBurst("1MB"),    std::string());
  ATF_REQUIRE_EQ(validateBurst("100KB"),  std::string());
  ATF_REQUIRE_EQ(validateBurst("100000"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(burst_invalid_rejected);
ATF_TEST_CASE_BODY(burst_invalid_rejected) {
  ATF_REQUIRE(!validateBurst("KB").empty());
  ATF_REQUIRE(!validateBurst("1MB/s").empty());     // burst is bytes, not bytes/s
  ATF_REQUIRE(!validateBurst("1mb").empty());       // wrong case
  ATF_REQUIRE(!validateBurst("abc").empty());
}

// --- validateQueue ---

ATF_TEST_CASE_WITHOUT_HEAD(queue_typical);
ATF_TEST_CASE_BODY(queue_typical) {
  ATF_REQUIRE_EQ(validateQueue(""),       std::string());
  ATF_REQUIRE_EQ(validateQueue("50"),     std::string());
  ATF_REQUIRE_EQ(validateQueue("1000"),   std::string());
  ATF_REQUIRE_EQ(validateQueue("100KB"),  std::string());
  ATF_REQUIRE_EQ(validateQueue("1MB"),    std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(queue_out_of_range);
ATF_TEST_CASE_BODY(queue_out_of_range) {
  // Slot count bounds: dummynet ipfw documents 100 default; we
  // cap at 1000 to avoid operators turning it into an unbounded
  // memory sink.
  ATF_REQUIRE(!validateQueue("0").empty());
  ATF_REQUIRE(!validateQueue("10000").empty());
  ATF_REQUIRE(!validateQueue("abc").empty());
}

// --- validateIp ---

ATF_TEST_CASE_WITHOUT_HEAD(ip_typical);
ATF_TEST_CASE_BODY(ip_typical) {
  ATF_REQUIRE_EQ(validateIp("10.0.0.5"),       std::string());
  ATF_REQUIRE_EQ(validateIp("192.168.1.100"),  std::string());
  ATF_REQUIRE_EQ(validateIp("0.0.0.0"),        std::string());
  ATF_REQUIRE_EQ(validateIp("255.255.255.255"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(ip_invalid);
ATF_TEST_CASE_BODY(ip_invalid) {
  ATF_REQUIRE(!validateIp("").empty());
  ATF_REQUIRE(!validateIp("256.0.0.1").empty());
  ATF_REQUIRE(!validateIp("10.0.0").empty());
  ATF_REQUIRE(!validateIp("10.0.0.1.5").empty());
  ATF_REQUIRE(!validateIp("10.0.0.").empty());
}

// --- pipeIdForJail / ruleIdForJail ---

ATF_TEST_CASE_WITHOUT_HEAD(pipe_id_deterministic_per_jail);
ATF_TEST_CASE_BODY(pipe_id_deterministic_per_jail) {
  // Same JID + direction → same pipe ID across calls. Critical
  // so a teardown after a daemon restart can find the right pipe.
  ATF_REQUIRE_EQ(pipeIdForJail(7, false), pipeIdForJail(7, false));
  ATF_REQUIRE_EQ(pipeIdForJail(7, true),  pipeIdForJail(7, true));
  // Ingress and egress get distinct IDs.
  ATF_REQUIRE(pipeIdForJail(7, false) != pipeIdForJail(7, true));
  // Different jails get different pipe IDs.
  ATF_REQUIRE(pipeIdForJail(7, false) != pipeIdForJail(8, false));
}

ATF_TEST_CASE_WITHOUT_HEAD(pipe_and_rule_ids_in_disjoint_ranges);
ATF_TEST_CASE_BODY(pipe_and_rule_ids_in_disjoint_ranges) {
  // kPipeBase = 10000, kRuleBase = 20000 — no overlap so an
  // operator listing rules sees the correspondence at a glance.
  ATF_REQUIRE(pipeIdForJail(7, false) >= ThrottlePure::kPipeBase);
  ATF_REQUIRE(pipeIdForJail(7, false) <  ThrottlePure::kRuleBase);
  ATF_REQUIRE(ruleIdForJail(7, false) >= ThrottlePure::kRuleBase);
}

// --- validateSpec ---

ATF_TEST_CASE_WITHOUT_HEAD(spec_typical_full);
ATF_TEST_CASE_BODY(spec_typical_full) {
  ThrottleSpec s;
  s.ingressRate = "10Mbit/s"; s.ingressBurst = "1MB";
  s.egressRate  = "5Mbit/s";  s.egressBurst  = "500KB";
  s.queue = "100";
  ATF_REQUIRE_EQ(validateSpec(s), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(spec_one_direction_only);
ATF_TEST_CASE_BODY(spec_one_direction_only) {
  // Throttling only egress is a common pattern (download is fine,
  // upload is the one fighting your IDE).
  ThrottleSpec s;
  s.egressRate = "1Mbit/s";
  ATF_REQUIRE_EQ(validateSpec(s), std::string());
  ATF_REQUIRE(hasAnyThrottle(s));
}

ATF_TEST_CASE_WITHOUT_HEAD(spec_burst_without_rate_is_an_error);
ATF_TEST_CASE_BODY(spec_burst_without_rate_is_an_error) {
  // Operator typo — burst alone has no effect; we surface this
  // instead of silently accepting it.
  ThrottleSpec s;
  s.ingressBurst = "1MB";
  auto err = validateSpec(s);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err.find("burst") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(has_any_throttle_predicate);
ATF_TEST_CASE_BODY(has_any_throttle_predicate) {
  ThrottleSpec s;
  ATF_REQUIRE(!hasAnyThrottle(s));
  s.ingressRate = "10Mbit/s";
  ATF_REQUIRE(hasAnyThrottle(s));
}

// --- argv builders ---

ATF_TEST_CASE_WITHOUT_HEAD(pipe_config_full_argv);
ATF_TEST_CASE_BODY(pipe_config_full_argv) {
  auto v = buildPipeConfigArgv(10001, "10Mbit/s", "1MB", "100");
  // ipfw pipe 10001 config bw 10Mbit/s burst 1MB queue 100
  ATF_REQUIRE_EQ(v[0], std::string("/sbin/ipfw"));
  ATF_REQUIRE_EQ(v[1], std::string("pipe"));
  ATF_REQUIRE_EQ(v[2], std::string("10001"));
  ATF_REQUIRE_EQ(v[3], std::string("config"));
  ATF_REQUIRE_EQ(v[4], std::string("bw"));
  ATF_REQUIRE_EQ(v[5], std::string("10Mbit/s"));
  ATF_REQUIRE_EQ(v[6], std::string("burst"));
  ATF_REQUIRE_EQ(v[7], std::string("1MB"));
  ATF_REQUIRE_EQ(v[8], std::string("queue"));
  ATF_REQUIRE_EQ(v[9], std::string("100"));
}

ATF_TEST_CASE_WITHOUT_HEAD(pipe_config_omits_optional_burst_and_queue);
ATF_TEST_CASE_BODY(pipe_config_omits_optional_burst_and_queue) {
  auto v = buildPipeConfigArgv(10001, "10Mbit/s", "", "");
  ATF_REQUIRE_EQ(v.size(), (size_t)6);   // ipfw pipe N config bw RATE
  // No "burst" or "queue" tokens.
  for (auto &s : v) {
    ATF_REQUIRE(s != "burst");
    ATF_REQUIRE(s != "queue");
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(bind_egress_uses_from_ip_to_any);
ATF_TEST_CASE_BODY(bind_egress_uses_from_ip_to_any) {
  auto v = buildBindArgv(20001, 10001, "10.0.0.5", /*egress*/true);
  // ipfw add 20001 pipe 10001 ip from 10.0.0.5 to any out
  ATF_REQUIRE_EQ(v[2], std::string("20001"));
  ATF_REQUIRE_EQ(v[3], std::string("pipe"));
  ATF_REQUIRE_EQ(v[4], std::string("10001"));
  // The from/to ordering is what makes egress vs. ingress work.
  bool sawFromIp = false;
  for (size_t i = 0; i + 1 < v.size(); i++)
    if (v[i] == "from" && v[i + 1] == "10.0.0.5") sawFromIp = true;
  ATF_REQUIRE(sawFromIp);
  ATF_REQUIRE_EQ(v.back(), std::string("out"));
}

ATF_TEST_CASE_WITHOUT_HEAD(bind_ingress_uses_from_any_to_ip);
ATF_TEST_CASE_BODY(bind_ingress_uses_from_any_to_ip) {
  auto v = buildBindArgv(20000, 10000, "10.0.0.5", /*egress*/false);
  bool sawToIp = false;
  for (size_t i = 0; i + 1 < v.size(); i++)
    if (v[i] == "to" && v[i + 1] == "10.0.0.5") sawToIp = true;
  ATF_REQUIRE(sawToIp);
  ATF_REQUIRE_EQ(v.back(), std::string("in"));
}

ATF_TEST_CASE_WITHOUT_HEAD(rule_and_pipe_delete_argv);
ATF_TEST_CASE_BODY(rule_and_pipe_delete_argv) {
  auto rd = buildRuleDeleteArgv(20001);
  ATF_REQUIRE_EQ(rd.size(), (size_t)3);
  ATF_REQUIRE_EQ(rd[1], std::string("delete"));
  ATF_REQUIRE_EQ(rd[2], std::string("20001"));
  auto pd = buildPipeDeleteArgv(10001);
  // ipfw pipe N delete (note: word order — delete is LAST for pipes).
  ATF_REQUIRE_EQ(pd[1], std::string("pipe"));
  ATF_REQUIRE_EQ(pd[2], std::string("10001"));
  ATF_REQUIRE_EQ(pd[3], std::string("delete"));
}

ATF_TEST_CASE_WITHOUT_HEAD(pipe_show_argv);
ATF_TEST_CASE_BODY(pipe_show_argv) {
  auto v = buildPipeShowArgv(10001);
  ATF_REQUIRE_EQ(v[1], std::string("pipe"));
  ATF_REQUIRE_EQ(v[2], std::string("show"));
  ATF_REQUIRE_EQ(v[3], std::string("10001"));
}

// 1.1.54 (TODO §13): the jid bound that keeps throttle rule ids below the
// auto-fw NAT block at 30000.
ATF_TEST_CASE_WITHOUT_HEAD(jid_bounds_for_ids);
ATF_TEST_CASE_BODY(jid_bounds_for_ids) {
  ATF_REQUIRE(!ThrottlePure::validateJidForIds(0).empty());
  ATF_REQUIRE(!ThrottlePure::validateJidForIds(-7).empty());
  ATF_REQUIRE(ThrottlePure::validateJidForIds(1).empty());
  ATF_REQUIRE(ThrottlePure::validateJidForIds(4999).empty());
  ATF_REQUIRE(!ThrottlePure::validateJidForIds(5000).empty());
  // at the accepted maximum every id stays under the NAT range
  for (bool egress : {false, true}) {
    ATF_REQUIRE(ThrottlePure::ruleIdForJail(4999, egress) < 30000u);
    ATF_REQUIRE(ThrottlePure::pipeIdForJail(4999, egress) < 30000u);
  }
}

// 1.1.105: a vnet jail (every networked crate jail) is shaped on the host
// half of its epair — its jls ip4 is empty.
ATF_TEST_CASE_WITHOUT_HEAD(vnet_jail_binds_on_host_epair);
ATF_TEST_CASE_BODY(vnet_jail_binds_on_host_epair) {
  using V = std::vector<std::string>;
  ATF_REQUIRE(ThrottlePure::hostEpairsFromJailIfaces("lo0 epair3b\n") == (V{"epair3a"}));
  ATF_REQUIRE(ThrottlePure::hostEpairsFromJailIfaces("lo0 epair3b epair12b epair3b") == (V{"epair3a", "epair12a"}));
  // not epairs, a host half, a renamed one, junk
  ATF_REQUIRE(ThrottlePure::hostEpairsFromJailIfaces("lo0 epair3a vlan0 epairb epairxb wg0 ngeth0").empty());
  ATF_REQUIRE(ThrottlePure::hostEpairsFromJailIfaces("").empty());
  // egress arrives on the host half, ingress leaves through it
  ATF_REQUIRE(ThrottlePure::buildBindIfaceArgv(20007, 10007, "epair3a", true)
              == (V{"/sbin/ipfw", "add", "20007", "pipe", "10007", "ip", "from", "any", "to", "any",
                    "in", "recv", "epair3a"}));
  ATF_REQUIRE(ThrottlePure::buildBindIfaceArgv(20006, 10006, "epair3a", false)
              == (V{"/sbin/ipfw", "add", "20006", "pipe", "10006", "ip", "from", "any", "to", "any",
                    "out", "xmit", "epair3a"}));
}

// 1.1.160: everything is checked before anything is changed
ATF_TEST_CASE_WITHOUT_HEAD(plan_for_a_request);
ATF_TEST_CASE_BODY(plan_for_a_request) {
  using ThrottlePure::Plan;
  using ThrottlePure::planFor;
  using ThrottlePure::ThrottleSpec;
  ThrottleSpec none, in, both, bad;
  in.ingressRate = "10Mbit/s";
  both.ingressRate = "10Mbit/s"; both.egressRate = "5Mbit/s"; both.queue = "100";
  bad.ingressRate = "10Xbit/s";
  Plan p;
  // --clear --show: cleared, then shown (it cleared and then failed)
  ATF_REQUIRE_EQ(planFor(none, true, true, p), std::string());
  ATF_REQUIRE(p.clear && p.show && !p.ingress && !p.egress && p.changes());
  // --show alone changes nothing
  ATF_REQUIRE_EQ(planFor(none, false, true, p), std::string());
  ATF_REQUIRE(!p.clear && p.show && !p.changes());
  ATF_REQUIRE_EQ(planFor(none, true, false, p), std::string());
  ATF_REQUIRE(p.clear && !p.show);
  // --clear --ingress R: cleared, then that one set (the rate was dropped)
  ATF_REQUIRE_EQ(planFor(in, true, false, p), std::string());
  ATF_REQUIRE(p.clear && p.ingress && !p.egress);
  ATF_REQUIRE_EQ(planFor(both, false, true, p), std::string());
  ATF_REQUIRE(!p.clear && p.ingress && p.egress && p.show);
  // refused, with or without --clear, and the plan is left alone
  p = Plan();
  ATF_REQUIRE(!planFor(bad, true, true, p).empty());
  ATF_REQUIRE(!planFor(bad, false, false, p).empty());
  ATF_REQUIRE(!p.changes() && !p.show);
  ATF_REQUIRE(planFor(none, false, false, p).find("at least one of") != std::string::npos);
  ThrottleSpec q;
  q.queue = "100";
  ATF_REQUIRE(planFor(q, true, false, p).find("queue given without") != std::string::npos);
  ThrottleSpec b;
  b.egressBurst = "1MB";
  ATF_REQUIRE(planFor(b, true, false, p).find("egress burst given without") != std::string::npos);
}

// 1.1.160: what ipfw(8) is handed (seen on FreeBSD 14.4: `bw 1.5Mbit/s`
// is 1 bit/s, a bare number is bit/s, `burst 1.5MB` is refused, `queue
// 1MB` is 1 slot)
ATF_TEST_CASE_WITHOUT_HEAD(values_as_ipfw_reads_them);
ATF_TEST_CASE_BODY(values_as_ipfw_reads_them) {
  using namespace ThrottlePure;
  // rates: thousands
  ATF_REQUIRE_EQ(ipfwRate("1.5Mbit/s"), std::string("1500000bit/s"));
  ATF_REQUIRE_EQ(ipfwRate("1.25Kbit/s"), std::string("1250bit/s"));
  ATF_REQUIRE_EQ(ipfwRate("0.5Gbit/s"), std::string("500000000bit/s"));
  ATF_REQUIRE_EQ(ipfwRate("1.5MB/s"), std::string("1500000B/s"));
  ATF_REQUIRE_EQ(ipfwRate("2.0KB/s"), std::string("2000B/s"));
  for (const char *r : {"10Mbit/s", "100Kbit/s", "1Gbit/s", "10MB/s", "100KB/s"})
    ATF_REQUIRE_EQ(ipfwRate(r), std::string(r));
  // a bare number is bytes/s
  ATF_REQUIRE_EQ(ipfwRate("12000"), std::string("12000B/s"));
  // bursts: 1024-based, as ipfw counts "1MB"
  ATF_REQUIRE_EQ(ipfwBurst("1.5MB"), std::string("1572864"));
  ATF_REQUIRE_EQ(ipfwBurst("0.5KB"), std::string("512"));
  for (const char *b : {"1MB", "100KB", "100000", ""})
    ATF_REQUIRE_EQ(ipfwBurst(b), std::string(b));
  // queues: bytes, or slots
  ATF_REQUIRE_EQ(ipfwQueue("1MB"), std::string("1048576B"));
  ATF_REQUIRE_EQ(ipfwQueue("100KB"), std::string("102400B"));
  ATF_REQUIRE_EQ(ipfwQueue("0.5MB"), std::string("524288B"));
  ATF_REQUIRE_EQ(ipfwQueue("100"), std::string("100"));
  ATF_REQUIRE_EQ(ipfwQueue(""), std::string(""));

  auto v = buildPipeConfigArgv(10001, "1.5Mbit/s", "1.5MB", "1MB");
  ATF_REQUIRE_EQ(v[5], std::string("1500000bit/s"));
  ATF_REQUIRE_EQ(v[7], std::string("1572864"));
  ATF_REQUIRE_EQ(v[9], std::string("1048576B"));
  v = buildPipeConfigArgv(10001, "125000", "", "");
  ATF_REQUIRE_EQ(v[5], std::string("125000B/s"));
}

ATF_TEST_CASE_WITHOUT_HEAD(values_that_are_no_whole_number);
ATF_TEST_CASE_BODY(values_that_are_no_whole_number) {
  using namespace ThrottlePure;
  ATF_REQUIRE_EQ(validateRate("1.5Mbit/s"), std::string());
  ATF_REQUIRE_EQ(validateRate("1.234Kbit/s"), std::string());
  ATF_REQUIRE(validateRate("1.2345Kbit/s").find("not a whole number of bit/s") != std::string::npos);
  ATF_REQUIRE(validateRate("0.0001KB/s").find("not a whole number of bytes/s") != std::string::npos);
  ATF_REQUIRE(!validateRate("99999999999999999999999Gbit/s").empty());
  ATF_REQUIRE_EQ(validateBurst("1.5MB"), std::string());
  ATF_REQUIRE(validateBurst("0.0001KB").find("not a whole number of bytes") != std::string::npos);
  ATF_REQUIRE(!validateBurst("99999999999999999999999GB").empty());
  ATF_REQUIRE_EQ(validateQueue("0.5MB"), std::string());
  ATF_REQUIRE(!validateQueue("0.0001KB").empty());
  ATF_REQUIRE(!validateQueue("0KB").empty());
  ATF_REQUIRE(!validateQueue("1GB").empty());
}

// 1.1.161: what jails that are gone left. 1.1.162: the binds share one
// rule number; those of the layout before are still told.
ATF_TEST_CASE_WITHOUT_HEAD(leftovers_of_jails_that_are_gone);
ATF_TEST_CASE_BODY(leftovers_of_jails_that_are_gone) {
  using namespace ThrottlePure;
  const unsigned B = 64999;
  const std::string rules =
    "00100 allow ip from any to any via lo0\n"
    // the layout before 1.1.162
    "20020 pipe 10020 ip from any to any out xmit epair1a\n"   // jid 10
    "20021 pipe 10021 ip from any to any in recv epair1a\r\n"
    // 1.1.128: firewall slot 1000's IN rule has a throttle's old number
    "20001 nat 20001 tcp from any to 10.0.2.15 8080 in recv vtnet0\n"
    // not crate's: another pipe at an old bind's number, a bind's pipe elsewhere
    "20030 pipe 7 ip from any to any out xmit em0\n"
    "00500 pipe 10041 ip from any to any out xmit em1\n"
    "00600 prob 0.5 pipe 10050 ip from any to any\n"
    "64991 deny ip from 10.0.0.2 to any out xmit em0\n"
    // the binds
    "64999 pipe 10010 ip from any to any out xmit epair0a\n"   // jid 5
    "64999 pipe 10011 ip from any to any in recv epair0a\n"
    "64999 count ip from any to any via em9\n"                 // the operator's
    "64999 pipe 10060 ip from any to any out xmit epair3a\n"   // jid 30
    "64999 pipe 10061 ip from 10.0.0.9 to any out\n"
    "64999 pipe 7 ip from any to any out xmit em0\n"           // no pipe of crate's
    "65535 deny ip from any to any\n";
  const std::string pipes =
    "10010:  10.000 Mbit/s    0 ms burst 0 \n"
    "q141082  50 sl. 0 flows (1 buckets) sched 75546 weight 0 lmax 0 pri 0 droptail\n"
    " sched 75546 type FIFO flags 0x0 0 buckets 0 active\n"
    "10011:   5.000 Mbit/s    0 ms burst 0 \n"
    "10020:   1.000 Mbit/s    0 ms burst 0 \n"
    "10021:   1.000 Mbit/s    0 ms burst 0 \n"
    "10040:   1.000 Mbit/s    0 ms burst 0 \n"    // jid 20: no bind left
    "10041:   1.000 Mbit/s    0 ms burst 0 \n"    // jid 20: rule 500 uses it
    "10050:   1.000 Mbit/s    0 ms burst 0 \n"    // jid 25: rule 600 uses it
    "10060:   1.000 Mbit/s    0 ms burst 0 \n"
    "10061:   1.000 Mbit/s    0 ms burst 0 \n"
    "00007:   1.000 Mbit/s    0 ms burst 0 \n"    // below the range
    "20000:   1.000 Mbit/s    0 ms burst 0 \n";   // above it
  // jid 5 runs
  auto left = leftoversBut(rules, pipes, {5}, B);
  ATF_REQUIRE_EQ(left.rules.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.rules[0], 20020u);
  ATF_REQUIRE_EQ(left.rules[1], 20021u);
  ATF_REQUIRE_EQ(left.binds.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.binds[0], std::string("pipe 10060 ip from any to any out xmit epair3a"));
  ATF_REQUIRE_EQ(left.binds[1], std::string("pipe 10061 ip from 10.0.0.9 to any out"));
  // what else has the number is put back, in its order
  ATF_REQUIRE_EQ(left.others.size(), (size_t)4);
  ATF_REQUIRE_EQ(left.others[0], std::string("pipe 10010 ip from any to any out xmit epair0a"));
  ATF_REQUIRE_EQ(left.others[1], std::string("pipe 10011 ip from any to any in recv epair0a"));
  ATF_REQUIRE_EQ(left.others[2], std::string("count ip from any to any via em9"));
  ATF_REQUIRE_EQ(left.others[3], std::string("pipe 7 ip from any to any out xmit em0"));
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)5);
  ATF_REQUIRE_EQ(left.pipes[0], 10020u);
  ATF_REQUIRE_EQ(left.pipes[1], 10021u);
  ATF_REQUIRE_EQ(left.pipes[2], 10040u);
  ATF_REQUIRE_EQ(left.pipes[3], 10060u);
  ATF_REQUIRE_EQ(left.pipes[4], 10061u);
  ATF_REQUIRE_EQ(left.kept.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.kept[0], 10041u);
  ATF_REQUIRE_EQ(left.kept[1], 10050u);
  ATF_REQUIRE(!left.empty());
  // every jail runs: nothing goes, and nothing at the number is touched
  left = leftoversBut(rules, pipes, {5, 10, 20, 25, 30}, B);
  ATF_REQUIRE(left.empty() && left.kept.empty() && left.others.empty());
  // one jail
  left = leftoversOfJail(rules, pipes, 5, B);
  ATF_REQUIRE(left.rules.empty());
  ATF_REQUIRE_EQ(left.binds.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.others.size(), (size_t)4);
  ATF_REQUIRE_EQ(left.others[1], std::string("pipe 10060 ip from any to any out xmit epair3a"));
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.pipes[1], 10011u);
  left = leftoversOfJail(rules, pipes, 10, B);   // of the layout before
  ATF_REQUIRE_EQ(left.rules.size(), (size_t)2);
  ATF_REQUIRE(left.binds.empty() && left.others.empty());
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)2);
  left = leftoversOfJail(rules, pipes, 20, B);
  ATF_REQUIRE(left.rules.empty() && left.binds.empty());
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)1);
  ATF_REQUIRE_EQ(left.kept.size(), (size_t)1);
  // jid 0 is firewall slot 1000's number: nothing of it is a bind; jid 15
  // has another pipe at its old number
  ATF_REQUIRE(leftoversOfJail(rules, pipes, 0, B).empty());
  ATF_REQUIRE(leftoversOfJail(rules, pipes, 15, B).empty());
  ATF_REQUIRE(leftoversOfJail("", "", 5, B).empty());
  ATF_REQUIRE(leftoversBut("", "", {}, B).empty());
  // no dummynet (no pipes text): the binds still go
  ATF_REQUIRE_EQ(leftoversOfJail(rules, "", 10, B).rules.size(), (size_t)2);
  ATF_REQUIRE_EQ(leftoversOfJail(rules, "", 30, B).binds.size(), (size_t)2);
  // a layout with no number for them: only the old binds are told
  left = leftoversBut(rules, pipes, {}, 0);
  ATF_REQUIRE_EQ(left.rules.size(), (size_t)2);
  ATF_REQUIRE(left.binds.empty() && left.others.empty());

  // one pipe's binds: a direction that is bound again
  left = bindsOfPipe(rules, 10010, B);
  ATF_REQUIRE_EQ(left.binds.size(), (size_t)1);
  ATF_REQUIRE_EQ(left.binds[0], std::string("pipe 10010 ip from any to any out xmit epair0a"));
  ATF_REQUIRE_EQ(left.others.size(), (size_t)5);
  ATF_REQUIRE(left.pipes.empty() && left.rules.empty());
  left = bindsOfPipe(rules, 10021, B);
  ATF_REQUIRE_EQ(left.rules.size(), (size_t)1);
  ATF_REQUIRE_EQ(left.rules[0], 20021u);
  ATF_REQUIRE(bindsOfPipe(rules, 10012, B).empty());
  ATF_REQUIRE(bindsOfPipe(rules, 7, B).empty());      // not a pipe of crate's
  // what a builder asks for is what ipfw lists
  ATF_REQUIRE_EQ(bindText(buildBindIfaceArgv(B, 10010, "epair0a", false)),
                 std::string("pipe 10010 ip from any to any out xmit epair0a"));
  ATF_REQUIRE_EQ(bindText(buildBindIfaceArgv(B, 10011, "epair0a", true)),
                 std::string("pipe 10011 ip from any to any in recv epair0a"));
  ATF_REQUIRE_EQ(bindText(buildBindArgv(B, 10061, "10.0.0.9", true)),
                 std::string("pipe 10061 ip from 10.0.0.9 to any out"));
  ATF_REQUIRE_EQ(buildBindIfaceArgv(B, 10010, "epair0a", false)[2], std::string("64999"));
  ATF_REQUIRE_EQ(buildPipeShowAllArgv().size(), (size_t)3);
}

// 1.1.163: the binds that name an interface (one that was just created:
// they are of a jail whose interface had the name before), and a pipe a
// queue of the operator's is on
ATF_TEST_CASE_WITHOUT_HEAD(leftovers_of_an_interface_and_pipes_under_queues);
ATF_TEST_CASE_BODY(leftovers_of_an_interface_and_pipes_under_queues) {
  using namespace ThrottlePure;
  const unsigned B = 64999;
  const std::string rules =
    "20020 pipe 10020 ip from any to any out xmit epair0a\n"   // jid 10, the layout before
    "20021 pipe 10021 ip from any to any in recv epair0a\n"
    "00700 pipe 10031 ip from any to any via epair0a\n"        // not a bind: stays
    "64999 pipe 10010 ip from any to any out xmit epair0a\n"   // jid 5
    "64999 pipe 10011 ip from any to any in recv epair0a\n"
    "64999 pipe 10010 ip from any to any out xmit epair7a\n"   // jid 5's second interface
    "64999 pipe 10030 ip from any to any out xmit epair0a\n"   // jid 15; its other pipe is rule 700's
    "64999 pipe 10031 ip from any to any in recv epair0a\n"
    "64999 count ip from any to any via epair0a\n"             // the operator's
    "64999 pipe 10060 ip from any to any out xmit epair10a\n"  // jid 30: epair10a is not epair0a
    "64999 pipe 10061 ip from 10.0.0.9 to any out\n"
    "65535 deny ip from any to any\n";
  const std::string pipes =
    "10010:  10.000 Mbit/s    0 ms burst 0 \n"
    "q141082  50 sl. 0 flows (1 buckets) sched 75546 weight 0 lmax 0 pri 0 droptail\n"
    " sched 75546 type FIFO flags 0x0 0 buckets 0 active\n"
    "10011:   5.000 Mbit/s    0 ms burst 0 \n"
    "10020:   1.000 Mbit/s    0 ms burst 0 \n"
    "10021:   1.000 Mbit/s    0 ms burst 0 \n"
    "10030:   1.000 Mbit/s    0 ms burst 0 \n"
    "10031:   1.000 Mbit/s    0 ms burst 0 \n"
    "10060:   1.000 Mbit/s    0 ms burst 0 \n"
    "10061:   1.000 Mbit/s    0 ms burst 0 \n";
  auto left = leftoversOfIface(rules, pipes, "epair0a", B);
  ATF_REQUIRE_EQ(left.rules.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.rules[0], 20020u);
  ATF_REQUIRE_EQ(left.rules[1], 20021u);
  ATF_REQUIRE_EQ(left.binds.size(), (size_t)4);
  ATF_REQUIRE_EQ(left.binds[0], std::string("pipe 10010 ip from any to any out xmit epair0a"));
  ATF_REQUIRE_EQ(left.binds[3], std::string("pipe 10031 ip from any to any in recv epair0a"));
  // what stays at the number: the other interface's bind, the operator's
  // rule, another jail's binds
  ATF_REQUIRE_EQ(left.others.size(), (size_t)4);
  ATF_REQUIRE_EQ(left.others[0], std::string("pipe 10010 ip from any to any out xmit epair7a"));
  ATF_REQUIRE_EQ(left.others[1], std::string("count ip from any to any via epair0a"));
  ATF_REQUIRE_EQ(left.others[2], std::string("pipe 10060 ip from any to any out xmit epair10a"));
  // pipe 10010 is still bound to epair7a, 10031 is rule 700's: kept
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)4);
  ATF_REQUIRE_EQ(left.pipes[0], 10011u);
  ATF_REQUIRE_EQ(left.pipes[1], 10020u);
  ATF_REQUIRE_EQ(left.pipes[2], 10021u);
  ATF_REQUIRE_EQ(left.pipes[3], 10030u);
  ATF_REQUIRE_EQ(left.kept.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.kept[0], 10010u);
  ATF_REQUIRE_EQ(left.kept[1], 10031u);
  // an interface no bind names, a name that is only the start of one, none
  ATF_REQUIRE(leftoversOfIface(rules, pipes, "epair3a", B).empty());
  ATF_REQUIRE(leftoversOfIface(rules, pipes, "epair1", B).empty());
  ATF_REQUIRE(leftoversOfIface(rules, pipes, "epair", B).empty());
  ATF_REQUIRE(leftoversOfIface(rules, pipes, "", B).empty());
  ATF_REQUIRE(leftoversOfIface(rules, pipes, "any", B).empty());
  left = leftoversOfIface(rules, pipes, "epair10a", B);
  ATF_REQUIRE_EQ(left.binds.size(), (size_t)1);
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)1);
  ATF_REQUIRE_EQ(left.pipes[0], 10060u);   // 10061 is bound by address: not this interface's
  ATF_REQUIRE(left.kept.empty());

  // a queue on a pipe of crate's range: `ipfw queue show` after the pipes
  const std::string queues =
    "q00005  50 sl. 0 flows (1 buckets) sched 10020 weight 1 lmax 0 pri 0 droptail\n"
    "q00006  50 sl. 0 flows (1 buckets) sched 7 weight 1 lmax 0 pri 0 droptail\n"
    "q00007  50 sl. 0 flows (1 buckets) sched 10061 weight 3 lmax 0 pri 0 droptail\n"
    "quux sched 10021\n";                                       // no queue's line
  left = leftoversOfJail(rules, pipes + "\n" + queues, 10, B);
  ATF_REQUIRE_EQ(left.rules.size(), (size_t)2);                 // the binds go all the same
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)1);
  ATF_REQUIRE_EQ(left.pipes[0], 10021u);
  ATF_REQUIRE_EQ(left.kept.size(), (size_t)1);
  ATF_REQUIRE_EQ(left.kept[0], 10020u);
  left = leftoversBut(rules, pipes + "\n" + queues, {5, 15}, B);
  ATF_REQUIRE_EQ(left.kept.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.kept[0], 10020u);
  ATF_REQUIRE_EQ(left.kept[1], 10061u);
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)2);
  ATF_REQUIRE_EQ(left.pipes[0], 10021u);
  ATF_REQUIRE_EQ(left.pipes[1], 10060u);
  // a pipe's own queue line (its scheduler is the pipe's number + 65536) is no use of it
  left = leftoversOfJail(rules, pipes, 5, B);
  ATF_REQUIRE_EQ(left.pipes.size(), (size_t)2);
  ATF_REQUIRE(left.kept.empty());
  ATF_REQUIRE_EQ(buildQueueShowAllArgv().size(), (size_t)3);
  ATF_REQUIRE_EQ(buildQueueShowAllArgv()[1], std::string("queue"));
}

// 1.1.164: the queue against what the host's dummynet takes — checked
// before anything is cleared (ipfw(8) refused it after)
ATF_TEST_CASE_WITHOUT_HEAD(queue_against_the_hosts_limits);
ATF_TEST_CASE_BODY(queue_against_the_hosts_limits) {
  using ThrottlePure::queueWithinLimits;
  const long S = 100, B = 1048576;
  ATF_REQUIRE(queueWithinLimits("", S, B).empty());
  ATF_REQUIRE(queueWithinLimits("1", S, B).empty());
  ATF_REQUIRE(queueWithinLimits("100", S, B).empty());
  ATF_REQUIRE(!queueWithinLimits("101", S, B).empty());
  ATF_REQUIRE(!queueWithinLimits("1000", S, B).empty());
  ATF_REQUIRE(queueWithinLimits("1000", 1000, B).empty());    // the operator raised it
  ATF_REQUIRE(queueWithinLimits("256KB", S, B).empty());
  ATF_REQUIRE(queueWithinLimits("1024KB", S, B).empty());     // ipfw(8): refused when above, not at
  ATF_REQUIRE(queueWithinLimits("1MB", S, B).empty());
  ATF_REQUIRE(!queueWithinLimits("1025KB", S, B).empty());
  ATF_REQUIRE(!queueWithinLimits("2MB", S, B).empty());
  ATF_REQUIRE(queueWithinLimits("0.5MB", S, B).empty());
  ATF_REQUIRE(!queueWithinLimits("1.5MB", S, B).empty());
  ATF_REQUIRE(queueWithinLimits("2MB", S, 4 * B).empty());
  // which limit, and its value, are named
  ATF_REQUIRE(queueWithinLimits("101", S, B).find("pipe_slot_limit is 100") != std::string::npos);
  ATF_REQUIRE(queueWithinLimits("2MB", S, B).find("pipe_byte_limit is 1048576") != std::string::npos);
  ATF_REQUIRE(queueWithinLimits("2MB", S, B).find("2097152 bytes") != std::string::npos);
  // a limit that is not known is not checked; what validateQueue refuses is its to say
  ATF_REQUIRE(queueWithinLimits("900", 0, B).empty());
  ATF_REQUIRE(queueWithinLimits("900MB", S, -1).empty());
  ATF_REQUIRE(queueWithinLimits("lots", S, B).empty());
  ATF_REQUIRE(!queueWithinLimits("99999999999999999999999", S, B).empty());
}

// 1.1.169: binds that stay are copied to the number before while the
// binds' own number is deleted, marked; and what a crate killed in between
// left is put back
ATF_TEST_CASE_WITHOUT_HEAD(moving_binds_aside_and_settling);
ATF_TEST_CASE_BODY(moving_binds_aside_and_settling) {
  using namespace ThrottlePure;
  // the number before the binds': free in a slot of four or more
  ATF_REQUIRE_EQ(scratchRuleFor(64999, 10), 64998u);
  ATF_REQUIRE_EQ(scratchRuleFor(64999, 4), 64998u);
  ATF_REQUIRE_EQ(scratchRuleFor(64999, 3), 0u);     // the slot's +2 is there
  ATF_REQUIRE_EQ(scratchRuleFor(1, 10), 0u);
  ATF_REQUIRE_EQ(scratchRuleFor(0, 10), 0u);

  const std::string a = "pipe 10098 ip from any to any out xmit epair0a";
  ATF_REQUIRE_EQ(withMark(a), a + " // crate-throttle:moving");
  ATF_REQUIRE(hasMark(withMark(a)));
  ATF_REQUIRE(!hasMark(a));
  ATF_REQUIRE_EQ(withoutMark(withMark(a)), a);
  ATF_REQUIRE_EQ(withoutMark(a), a);
  // a rule with a comment of its own keeps it
  const std::string c = "count ip from any to any // the operator's";
  ATF_REQUIRE_EQ(withMark(c), c + " crate-throttle:moving");
  ATF_REQUIRE(hasMark(withMark(c)));
  ATF_REQUIRE_EQ(withoutMark(withMark(c)), c);
  // the words alone are no mark: they have to be the comment's last
  ATF_REQUIRE(!hasMark("count ip from any to any crate-throttle:moving"));
  ATF_REQUIRE(!hasMark("count ip from any to any // crate-throttle:moving and more"));

  const std::string rules =
    "00100 allow ip from any to any via lo0\n"
    "64998 pipe 10098 ip from any to any out xmit epair0a // crate-throttle:moving\n"
    "64998   pipe 10099 ip from any to any in recv epair0a  // crate-throttle:moving\n"
    "64998 count ip from any to any // the operator's crate-throttle:moving\n"
    "64998 count ip from any to any via lo0\n"
    "64999 pipe 10098 ip from any to any out xmit epair0a\n"
    "65000 allow ip from any to any\n"
    "65535 deny ip from any to any\n";
  auto at = linesAt(rules, 64998);
  ATF_REQUIRE_EQ(at.size(), (size_t)4);
  ATF_REQUIRE_EQ(at[1], std::string("pipe 10099 ip from any to any in recv epair0a // crate-throttle:moving"));
  ATF_REQUIRE_EQ(linesAt(rules, 64999).size(), (size_t)1);
  ATF_REQUIRE(linesAt(rules, 64997).empty());
  ATF_REQUIRE_EQ(linesAt(rules, 100).size(), (size_t)1);      // "00100"
  ATF_REQUIRE(linesAt("", 64998).empty());

  // killed after the number was deleted and one rule was back: the other
  // two are put back, in their order; what else is at the number stays
  auto s = settleOf(rules, 64999, 64998);
  ATF_REQUIRE(s.needed);
  ATF_REQUIRE_EQ(s.putBack.size(), (size_t)2);
  ATF_REQUIRE_EQ(s.putBack[0], std::string("pipe 10099 ip from any to any in recv epair0a"));
  ATF_REQUIRE_EQ(s.putBack[1], c);
  ATF_REQUIRE_EQ(s.keep.size(), (size_t)1);
  ATF_REQUIRE_EQ(s.keep[0], std::string("count ip from any to any via lo0"));
  // killed before the number was deleted: everything is there, only the copies go
  s = settleOf("64998 " + withMark(a) + "\n64999 " + a + "\n64999 pipe 10100 ip from any to any out xmit epair1a\n",
               64999, 64998);
  ATF_REQUIRE(s.needed);
  ATF_REQUIRE(s.putBack.empty());
  ATF_REQUIRE(s.keep.empty());
  // killed with nothing back yet, and two copies of one rule: put back once
  s = settleOf("64998 " + withMark(a) + "\n64998 " + withMark(a) + "\n", 64999, 64998);
  ATF_REQUIRE_EQ(s.putBack.size(), (size_t)1);
  // no copies: nothing to do, whatever else is at that number
  s = settleOf("64998 count ip from any to any via lo0\n64999 " + a + "\n", 64999, 64998);
  ATF_REQUIRE(!s.needed);
  ATF_REQUIRE(s.putBack.empty());
  ATF_REQUIRE(s.keep.empty());
  ATF_REQUIRE(!settleOf(rules, 64999, 0).needed);   // a layout with no such number

  // 1.1.170: what `crate doctor` and `crate clean -n` say of them
  s = settleOf(rules, 64999, 64998);
  ATF_REQUIRE_EQ(s.copies, 3u);
  ATF_REQUIRE_EQ(leftAsideNote(s, 64999, 64998), std::string(
    "ipfw rule 64998 has 3 copies of throttle binds (crate-throttle:moving) that a change which did not "
    "finish left; 2 of them are not at 64999. The limits hold. `crate clean` or the next change of a limit "
    "puts them back"));
  ATF_REQUIRE_EQ(wouldSettleNote(s, 64999, 64998), std::string(
    "would put back 2 throttle binds at ipfw rule 64999 and delete 3 copies at 64998 "
    "(crate-throttle:moving: a change that did not finish)"));
  s = settleOf("64998 " + withMark(a) + "\n64999 " + a + "\n", 64999, 64998);
  ATF_REQUIRE_EQ(s.copies, 1u);
  ATF_REQUIRE(leftAsideNote(s, 64999, 64998).find("has 1 copy of throttle binds") != std::string::npos);
  ATF_REQUIRE(leftAsideNote(s, 64999, 64998).find("; all are at 64999 too.") != std::string::npos);
  ATF_REQUIRE_EQ(wouldSettleNote(s, 64999, 64998).rfind("would put back 0 throttle binds at ipfw rule 64999 "
                                                        "and delete 1 copy at 64998", 0), (size_t)0);
  s = settleOf("64998 " + withMark(a) + "\n", 64999, 64998);
  ATF_REQUIRE(leftAsideNote(s, 64999, 64998).find("; 1 of them is not at 64999.") != std::string::npos);
  ATF_REQUIRE_EQ(wouldSettleNote(s, 64999, 64998).rfind("would put back 1 throttle bind at", 0), (size_t)0);
  // none: nothing is said
  s = settleOf("64998 count ip from any to any via lo0\n64999 " + a + "\n", 64999, 64998);
  ATF_REQUIRE_EQ(s.copies, 0u);
  ATF_REQUIRE(leftAsideNote(s, 64999, 64998).empty());
  ATF_REQUIRE(wouldSettleNote(s, 64999, 64998).empty());
}

// 1.1.165: what --show tells — a pipe out of `ipfw pipe N show`, its
// binds with counters out of `ipfw -a list`, and the JSON of both
ATF_TEST_CASE_WITHOUT_HEAD(show_reads_a_pipe_and_its_binds);
ATF_TEST_CASE_BODY(show_reads_a_pipe_and_its_binds) {
  using namespace ThrottlePure;
  // as FreeBSD 14.4 printed it
  const std::string pipe =
    "10098:  10.000 Mbit/s    0 ms burst 0 \n"
    "q141170  50 sl. 0 flows (1 buckets) sched 75634 weight 0 lmax 0 pri 0 droptail\n"
    " sched 75634 type FIFO flags 0x0 0 buckets 1 active\n"
    "BKT Prot ___Source IP/port____ ____Dest. IP/port____ Tot_pkt/bytes Pkt/Byte Drp\n"
    "  0 ip           0.0.0.0/0             0.0.0.0/0        1      116  0    0   0\n";
  auto st = parsePipeShow(pipe, 10098);
  ATF_REQUIRE(st.configured);
  ATF_REQUIRE_EQ(st.rate, std::string("10.000 Mbit/s"));
  ATF_REQUIRE_EQ(st.rateBps, 10000000ll);
  ATF_REQUIRE_EQ(st.delayMs, 0l);
  ATF_REQUIRE_EQ(st.burst, std::string("0"));
  ATF_REQUIRE_EQ(st.queue, std::string("50 sl."));
  ATF_REQUIRE_EQ(st.flows, 1u);
  ATF_REQUIRE_EQ(st.packets, 1ull);
  ATF_REQUIRE_EQ(st.bytes, 116ull);
  ATF_REQUIRE_EQ(st.queuedPackets, 0ull);
  ATF_REQUIRE_EQ(st.drops, 0ull);
  // another pipe's lines are not this one's; nothing: not configured
  ATF_REQUIRE(!parsePipeShow(pipe, 10099).configured);
  ATF_REQUIRE(!parsePipeShow("", 10098).configured);
  ATF_REQUIRE(!parsePipeShow("\n \n", 10098).configured);

  // several pipes in one listing, other units, a queue in bytes, two flows
  const std::string many =
    "10010: 500.000 Kbit/s   20 ms burst 1024 K\r\n"
    "q141082 1024 KB 0 flows (1 buckets) sched 75546 weight 0 lmax 0 pri 0 droptail\n"
    " sched 75546 type FIFO flags 0x0 0 buckets 2 active\n"
    "BKT Prot ___Source IP/port____ ____Dest. IP/port____ Tot_pkt/bytes Pkt/Byte Drp\n"
    "  0 ip           0.0.0.0/0             0.0.0.0/0      100    64000  3 1500   7\n"
    "  1 ip           0.0.0.0/0             0.0.0.0/0       20     8000  0    0   1\n"
    "10011: 300.000 bit/s     0 ms burst 0 \n"
    "q141083  50 sl. 0 flows (1 buckets) sched 75547 weight 0 lmax 0 pri 0 droptail\n"
    "10012: unlimited         0 ms burst 0 \n"
    "10013:   1.500 Mbit/s    0 ms burst 0 \n"
    "10014: 12.5 furlongs     0 ms burst 0 \n";
  st = parsePipeShow(many, 10010);
  ATF_REQUIRE_EQ(st.rate, std::string("500.000 Kbit/s"));
  ATF_REQUIRE_EQ(st.rateBps, 500000ll);
  ATF_REQUIRE_EQ(st.delayMs, 20l);
  ATF_REQUIRE_EQ(st.burst, std::string("1024 K"));
  ATF_REQUIRE_EQ(st.queue, std::string("1024 KB"));
  ATF_REQUIRE_EQ(st.flows, 2u);
  ATF_REQUIRE_EQ(st.packets, 120ull);
  ATF_REQUIRE_EQ(st.bytes, 72000ull);
  ATF_REQUIRE_EQ(st.queuedPackets, 3ull);
  ATF_REQUIRE_EQ(st.queuedBytes, 1500ull);
  ATF_REQUIRE_EQ(st.drops, 8ull);
  st = parsePipeShow(many, 10011);
  ATF_REQUIRE_EQ(st.rateBps, 300ll);
  ATF_REQUIRE_EQ(st.flows, 0u);             // pipe 10010's flows are not counted here
  ATF_REQUIRE_EQ(st.queue, std::string("50 sl."));
  st = parsePipeShow(many, 10012);
  ATF_REQUIRE_EQ(st.rate, std::string("unlimited"));
  ATF_REQUIRE_EQ(st.rateBps, 0ll);
  ATF_REQUIRE_EQ(st.delayMs, 0l);
  ATF_REQUIRE_EQ(parsePipeShow(many, 10013).rateBps, 1500000ll);
  st = parsePipeShow(many, 10014);          // a unit that is not known: told as printed
  ATF_REQUIRE(st.configured);
  ATF_REQUIRE_EQ(st.rate, std::string("12.5 furlongs"));
  ATF_REQUIRE_EQ(st.rateBps, -1ll);

  // the binds, with what went through them
  const std::string rules =
    "00100     0        0 allow ip from any to any via lo0\n"
    "20020     7      700 pipe 10020 ip from any to any out xmit epair1a\n"   // the layout before 1.1.162
    "00500     1       40 pipe 10098 ip from any to any out xmit em1\n"       // not crate's bind
    "64999   536   539888 pipe 10098 ip from any to any out xmit epair0a\n"
    "64999     2      120 pipe 10098 ip from any to any out xmit epair7a\n"
    "64999   537   539984 pipe 10099 ip from any to any in recv epair0a\n"
    "64999     0        0 count ip from any to any via epair0a\n"
    "64999     3       90 pipe 7 ip from any to any out xmit em0\n"
    "65535 12345 67890123 allow ip from any to any\n";
  auto binds = bindsWithCounters(rules, 10098, 64999);
  ATF_REQUIRE_EQ(binds.size(), (size_t)2);
  ATF_REQUIRE_EQ(binds[0].rule, 64999u);
  ATF_REQUIRE_EQ(binds[0].match, std::string("ip from any to any out xmit epair0a"));
  ATF_REQUIRE_EQ(binds[0].packets, 536ull);
  ATF_REQUIRE_EQ(binds[0].bytes, 539888ull);
  ATF_REQUIRE_EQ(binds[1].match, std::string("ip from any to any out xmit epair7a"));
  binds = bindsWithCounters(rules, 10020, 64999);
  ATF_REQUIRE_EQ(binds.size(), (size_t)1);
  ATF_REQUIRE_EQ(binds[0].rule, 20020u);
  ATF_REQUIRE_EQ(binds[0].packets, 7ull);
  ATF_REQUIRE(bindsWithCounters(rules, 10097, 64999).empty());
  ATF_REQUIRE(bindsWithCounters(rules, 7, 64999).empty());        // no pipe of crate's
  ATF_REQUIRE(bindsWithCounters("", 10098, 64999).empty());
  // `ipfw list` without -a has no counters: nothing is taken for one
  ATF_REQUIRE(bindsWithCounters("64999 pipe 10098 ip from any to any out xmit epair0a\n", 10098, 64999).empty());
  ATF_REQUIRE_EQ(buildRuleCountersArgv().size(), (size_t)3);
  ATF_REQUIRE_EQ(buildRuleCountersArgv()[1], std::string("-a"));

  // the JSON: one line; a direction that is not set has its pipe id and no more
  DirectionState in, out;
  in.pipe = 10098;
  in.state = parsePipeShow(pipe, 10098);
  in.binds = bindsWithCounters(rules, 10098, 64999);
  out.pipe = 10099;
  const std::string js = showJson("web_pid\"7", 49, in, out);
  ATF_REQUIRE_EQ(js, std::string(
    "{\"jail\":\"web_pid\\\"7\",\"jid\":49,"
    "\"ingress\":{\"pipe\":10098,\"configured\":true,\"rate\":\"10.000 Mbit/s\",\"rate_bps\":10000000,"
    "\"delay_ms\":0,\"burst\":\"0\",\"queue\":\"50 sl.\","
    "\"flows\":{\"active\":1,\"packets\":1,\"bytes\":116,\"queued_packets\":0,\"queued_bytes\":0,\"drops\":0},"
    "\"binds\":[{\"rule\":64999,\"match\":\"ip from any to any out xmit epair0a\",\"packets\":536,\"bytes\":539888},"
    "{\"rule\":64999,\"match\":\"ip from any to any out xmit epair7a\",\"packets\":2,\"bytes\":120}]},"
    "\"egress\":{\"pipe\":10099,\"configured\":false,\"binds\":[]}}"));
  ATF_REQUIRE(js.find('\n') == std::string::npos);
  // a rate that was not understood has no rate_bps
  out.state = parsePipeShow(many, 10014);
  ATF_REQUIRE(showJson("j", 1, in, out).find("\"rate\":\"12.5 furlongs\",\"delay_ms\":0") != std::string::npos);
}

// 1.1.162: the one number the binds have — after every slot's OUT rules
ATF_TEST_CASE_WITHOUT_HEAD(bind_rule_is_the_last_of_the_out_range);
ATF_TEST_CASE_BODY(bind_rule_is_the_last_of_the_out_range) {
  using ThrottlePure::bindRuleFor;
  ATF_REQUIRE_EQ(bindRuleFor(50000, 10, 1500), 64999u);
  // past the last slot's rules (outBase + slot*slotSize + 1, + 2)
  ATF_REQUIRE(bindRuleFor(50000, 10, 1500) > 50000u + 1499u * 10u + 2u);
  ATF_REQUIRE_EQ(bindRuleFor(40000, 10, 1500), 54999u);
  // no room below ipfw's default rule
  ATF_REQUIRE_EQ(bindRuleFor(50536, 10, 1500), 0u);
  ATF_REQUIRE_EQ(bindRuleFor(60000, 10, 1500), 0u);
  ATF_REQUIRE_EQ(bindRuleFor(50535, 10, 1500), 65534u);
  ATF_REQUIRE_EQ(bindRuleFor(50000, 2, 1500), 0u);    // a slot's own rules take +1 and +2
  ATF_REQUIRE_EQ(bindRuleFor(50000, 10, 0), 0u);
  ATF_REQUIRE_EQ(bindRuleFor(4294967295u, 10, 1500), 0u);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, leftovers_of_jails_that_are_gone);
  ATF_ADD_TEST_CASE(tcs, leftovers_of_an_interface_and_pipes_under_queues);
  ATF_ADD_TEST_CASE(tcs, queue_against_the_hosts_limits);
  ATF_ADD_TEST_CASE(tcs, moving_binds_aside_and_settling);
  ATF_ADD_TEST_CASE(tcs, show_reads_a_pipe_and_its_binds);
  ATF_ADD_TEST_CASE(tcs, bind_rule_is_the_last_of_the_out_range);
  ATF_ADD_TEST_CASE(tcs, values_as_ipfw_reads_them);
  ATF_ADD_TEST_CASE(tcs, values_that_are_no_whole_number);
  ATF_ADD_TEST_CASE(tcs, plan_for_a_request);
  ATF_ADD_TEST_CASE(tcs, vnet_jail_binds_on_host_epair);
  ATF_ADD_TEST_CASE(tcs, rate_typical_units);
  ATF_ADD_TEST_CASE(tcs, rate_invalid_rejected);
  ATF_ADD_TEST_CASE(tcs, burst_typical_or_empty);
  ATF_ADD_TEST_CASE(tcs, burst_invalid_rejected);
  ATF_ADD_TEST_CASE(tcs, queue_typical);
  ATF_ADD_TEST_CASE(tcs, queue_out_of_range);
  ATF_ADD_TEST_CASE(tcs, ip_typical);
  ATF_ADD_TEST_CASE(tcs, ip_invalid);
  ATF_ADD_TEST_CASE(tcs, pipe_id_deterministic_per_jail);
  ATF_ADD_TEST_CASE(tcs, pipe_and_rule_ids_in_disjoint_ranges);
  ATF_ADD_TEST_CASE(tcs, spec_typical_full);
  ATF_ADD_TEST_CASE(tcs, spec_one_direction_only);
  ATF_ADD_TEST_CASE(tcs, spec_burst_without_rate_is_an_error);
  ATF_ADD_TEST_CASE(tcs, has_any_throttle_predicate);
  ATF_ADD_TEST_CASE(tcs, pipe_config_full_argv);
  ATF_ADD_TEST_CASE(tcs, pipe_config_omits_optional_burst_and_queue);
  ATF_ADD_TEST_CASE(tcs, bind_egress_uses_from_ip_to_any);
  ATF_ADD_TEST_CASE(tcs, bind_ingress_uses_from_any_to_ip);
  ATF_ADD_TEST_CASE(tcs, rule_and_pipe_delete_argv);
  ATF_ADD_TEST_CASE(tcs, pipe_show_argv);
  ATF_ADD_TEST_CASE(tcs, jid_bounds_for_ids);
}
