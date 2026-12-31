// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "ipfw_jail_pure.h"
#include "run_pure.h"   // 1.1.128

#include <atf-c++.hpp>
#include <algorithm>

#include <string>
#include <vector>

using namespace IpfwJailPure;

namespace {

Host host() {
  Host h;
  h.iface = "em0";
  h.ip = "192.168.1.10";
  h.lan = "192.168.1.0/24";
  h.nameserver = "192.168.1.1";
  return h;
}

std::string join(const std::vector<std::string> &v) {
  std::string s;
  for (auto &x : v) s += (s.empty() ? "" : " ") + x;
  return s;
}

std::vector<std::string> lines(const Plan &p) {
  std::vector<std::string> out;
  for (auto &c : p.cmds) out.push_back(join(c));
  return out;
}

}

// 1.1.121: the rules of a NAT-mode jail — slot 3, one tcp and one udp
// forward, `outbound: [wan, dns]`: no host, no LAN, but the answers to both
// (1.1.149)
ATF_TEST_CASE_WITHOUT_HEAD(nat_mode_rules);
ATF_TEST_CASE_BODY(nat_mode_rules)
{
  NatJail j;
  j.slot = 3;
  j.ip = "10.0.0.107";
  j.inbound = {{"tcp", 8080, 8080, 80, 80}, {"udp", 5000, 5010, 6000, 6010}};
  j.outbound = j.outWan = j.outDns = true;
  Plan p;
  ATF_REQUIRE_EQ(natMode(Layout(), host(), j, p), std::string());
  const std::vector<std::string> want = {
    "nat 10031 config redirect_port tcp 10.0.0.107:80 192.168.1.10:8080 "
      "redirect_port udp 10.0.0.107:6000-6010 192.168.1.10:5000-5010",
    "add 10031 nat 10031 tcp from any to 192.168.1.10 8080 in recv em0",
    "add 10031 nat 10031 tcp from 10.0.0.107 80 to any out xmit em0 established",
    "add 10031 nat 10031 udp from any to 192.168.1.10 5000-5010 in recv em0",
    "add 10031 nat 10031 udp from 10.0.0.107 6000-6010 to any out xmit em0",
    "add 50031 nat 50000 udp from 10.0.0.107 to 192.168.1.1 53 out xmit em0",
    "add 50031 allow udp from 10.0.0.107 to 192.168.1.1 53",
    "add 50031 nat 50000 tcp from 10.0.0.107 to 192.168.1.1 53 out xmit em0",
    "add 50031 allow tcp from 10.0.0.107 to 192.168.1.1 53",
    "add 50031 deny udp from 10.0.0.107 to any 53",
    "add 50031 allow tcp from 10.0.0.107 to me established",
    "add 50031 deny ip from 10.0.0.107 to me",
    "add 50031 deny ip from 10.0.0.107 to 192.168.1.0/24 out",
    "add 50031 nat 50000 all from 10.0.0.107 to any out xmit em0",
    "add 50031 deny ip from 10.0.0.107 to any out",   // 1.1.178: through no other interface
  };
  ATF_REQUIRE(lines(p) == want);
  ATF_REQUIRE(p.rules == std::vector<unsigned>({10031, 50031}));
  ATF_REQUIRE(p.nats == std::vector<unsigned>({10031}));
  ATF_REQUIRE(p.sharedNat);
}

ATF_TEST_CASE_WITHOUT_HEAD(nat_mode_ipv6_and_flags);
ATF_TEST_CASE_BODY(nat_mode_ipv6_and_flags)
{
  NatJail j;
  j.slot = 0;
  j.ip = "10.0.0.101";
  j.ip6 = "fd00:c7a7:e::102";
  j.outbound = j.outWan = j.outHost = j.outLan = true;
  Host h = host();
  h.iface6 = "em1";
  h.lan6 = "2001:db8::5/64";
  Plan p;
  ATF_REQUIRE_EQ(natMode(Layout(), h, j, p), std::string());
  const std::vector<std::string> want = {
    "add 50001 deny udp from 10.0.0.101 to any 53",
    "add 50001 nat 50000 all from 10.0.0.101 to any out xmit em0",
    "add 50002 deny udp from fd00:c7a7:e::102 to any 53",
    "add 50002 allow ip6 from fd00:c7a7:e::102 to any out xmit em1",
    "add 50002 allow ip6 from any to fd00:c7a7:e::102 in recv em1",
  };
  ATF_REQUIRE(lines(p) == want);
  ATF_REQUIRE(p.rules == std::vector<unsigned>({50001, 50002}));
  ATF_REQUIRE(p.nats.empty());

  // inbound only: no shared NAT; 1.1.149: and nothing out but the answers
  NatJail in;
  in.slot = 1;
  in.ip = "10.0.0.103";
  in.inbound = {{"tcp", 2222, 2222, 22, 22}};
  ATF_REQUIRE_EQ(natMode(Layout(), host(), in, p), std::string());
  ATF_REQUIRE(!p.sharedNat);
  ATF_REQUIRE(p.rules == std::vector<unsigned>({10011, 50011}));
  ATF_REQUIRE(lines(p) == std::vector<std::string>({
    "nat 10011 config redirect_port tcp 10.0.0.103:22 192.168.1.10:2222",
    "add 10011 nat 10011 tcp from any to 192.168.1.10 2222 in recv em0",
    "add 10011 nat 10011 tcp from 10.0.0.103 22 to any out xmit em0 established",
    "add 50011 deny udp from 10.0.0.103 to any 53",
    "add 50011 allow tcp from 10.0.0.103 to me established",
    "add 50011 deny ip from 10.0.0.103 to me",
    "add 50011 deny ip from 10.0.0.103 to any out",
  }));
  // the flags of a list that is not there do not count
  in.outWan = in.outDns = in.outHost = in.outLan = true;
  Plan q;
  ATF_REQUIRE_EQ(natMode(Layout(), host(), in, q), std::string());
  ATF_REQUIRE(lines(q) == lines(p));
}

// 1.1.149: `outbound:` is the list of what the jail reaches. Every list
// ended in a NAT rule to anywhere
ATF_TEST_CASE_WITHOUT_HEAD(outbound_is_the_list);
ATF_TEST_CASE_BODY(outbound_is_the_list)
{
  NatJail j;
  j.ip = "10.0.0.101";
  j.ip6 = "fd00:c7a7:e::102";
  j.outbound = true;
  Host h = host();
  h.iface6 = "em1";
  h.lan6 = "2001:db8::5/64";
  Plan p;

  auto dns = j;
  dns.outDns = true;
  dns.inbound = {{"tcp", 8080, 8080, 80, 80}, {"udp", 53, 53, 5353, 5353}};
  ATF_REQUIRE_EQ(natMode(Layout(), h, dns, p), std::string());
  auto x = lines(p);
  x.erase(x.begin(), x.begin() + 5);   // the IN instance and its rules
  ATF_REQUIRE(x == std::vector<std::string>({
    "add 50001 nat 50000 udp from 10.0.0.101 to 192.168.1.1 53 out xmit em0",
    "add 50001 allow udp from 10.0.0.101 to 192.168.1.1 53",
    "add 50001 nat 50000 tcp from 10.0.0.101 to 192.168.1.1 53 out xmit em0",
    "add 50001 allow tcp from 10.0.0.101 to 192.168.1.1 53",
    "add 50001 deny udp from 10.0.0.101 to any 53",
    "add 50001 allow tcp from 10.0.0.101 to me established",
    "add 50001 deny ip from 10.0.0.101 to me",
    "add 50001 deny ip from 10.0.0.101 to any out",
    "add 50002 allow tcp from fd00:c7a7:e::102 80 to any established",
    "add 50002 allow udp from fd00:c7a7:e::102 5353 to any",
    // 1.1.177: no "allow udp from <jail6> to any 53" for dns — the
    // resolver is an IPv4 address, and that line was port 53 of anywhere
    "add 50002 deny udp from fd00:c7a7:e::102 to any 53",
    "add 50002 allow tcp from fd00:c7a7:e::102 to me6 established",
    "add 50002 allow ipv6-icmp from fd00:c7a7:e::102 to me6 icmp6types 135,136",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to me6",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to any out",
    "add 50002 allow ip6 from any to fd00:c7a7:e::102 in recv em1",
  }));
  ATF_REQUIRE(p.sharedNat);

  auto lan = j;
  lan.outLan = true;
  ATF_REQUIRE_EQ(natMode(Layout(), h, lan, p), std::string());
  ATF_REQUIRE(lines(p) == std::vector<std::string>({
    "add 50001 deny udp from 10.0.0.101 to any 53",
    "add 50001 allow tcp from 10.0.0.101 to me established",
    "add 50001 deny ip from 10.0.0.101 to me",
    "add 50001 nat 50000 all from 10.0.0.101 to 192.168.1.0/24 out xmit em0",
    "add 50001 deny ip from 10.0.0.101 to any out",
    "add 50002 deny udp from fd00:c7a7:e::102 to any 53",
    "add 50002 allow tcp from fd00:c7a7:e::102 to me6 established",
    "add 50002 allow ipv6-icmp from fd00:c7a7:e::102 to me6 icmp6types 135,136",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to me6",
    "add 50002 allow ip6 from fd00:c7a7:e::102 to 2001:db8::5/64 out xmit em1",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to any out",
    "add 50002 allow ip6 from any to fd00:c7a7:e::102 in recv em1",
  }));

  // the host: no ban of it, and no NAT to hold up
  auto toHost = j;
  toHost.ip6 = "";
  toHost.outHost = true;
  ATF_REQUIRE_EQ(natMode(Layout(), h, toHost, p), std::string());
  ATF_REQUIRE(lines(p) == std::vector<std::string>({
    "add 50001 deny udp from 10.0.0.101 to any 53",
    "add 50001 deny ip from 10.0.0.101 to any out",
  }));
  ATF_REQUIRE(!p.sharedNat);

  // 1.1.178: the last ban names no interface, so the list holds on a
  // VPN's or a second NIC's as well. wan without lan: after the NAT and
  // the IPv6 allow of the default route's interface
  auto wanOnly = j;
  wanOnly.outWan = true;
  ATF_REQUIRE_EQ(natMode(Layout(), h, wanOnly, p), std::string());
  ATF_REQUIRE(lines(p) == std::vector<std::string>({
    "add 50001 deny udp from 10.0.0.101 to any 53",
    "add 50001 allow tcp from 10.0.0.101 to me established",
    "add 50001 deny ip from 10.0.0.101 to me",
    "add 50001 deny ip from 10.0.0.101 to 192.168.1.0/24 out",
    "add 50001 nat 50000 all from 10.0.0.101 to any out xmit em0",
    "add 50001 deny ip from 10.0.0.101 to any out",
    "add 50002 deny udp from fd00:c7a7:e::102 to any 53",
    "add 50002 allow tcp from fd00:c7a7:e::102 to me6 established",
    "add 50002 allow ipv6-icmp from fd00:c7a7:e::102 to me6 icmp6types 135,136",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to me6",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to 2001:db8::5/64 out",
    "add 50002 allow ip6 from fd00:c7a7:e::102 to any out xmit em1",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to any out",
    "add 50002 allow ip6 from any to fd00:c7a7:e::102 in recv em1",
  }));
  // wan and lan both: the jail is not held on the other interfaces
  auto both = j;
  both.outWan = both.outLan = true;
  ATF_REQUIRE_EQ(natMode(Layout(), h, both, p), std::string());
  ATF_REQUIRE(lines(p) == std::vector<std::string>({
    "add 50001 deny udp from 10.0.0.101 to any 53",
    "add 50001 allow tcp from 10.0.0.101 to me established",
    "add 50001 deny ip from 10.0.0.101 to me",
    "add 50001 nat 50000 all from 10.0.0.101 to any out xmit em0",
    "add 50002 deny udp from fd00:c7a7:e::102 to any 53",
    "add 50002 allow tcp from fd00:c7a7:e::102 to me6 established",
    "add 50002 allow ipv6-icmp from fd00:c7a7:e::102 to me6 icmp6types 135,136",
    "add 50002 deny ip6 from fd00:c7a7:e::102 to me6",
    "add 50002 allow ip6 from fd00:c7a7:e::102 to any out xmit em1",
    "add 50002 allow ip6 from any to fd00:c7a7:e::102 in recv em1",
  }));
  // every other list ends in the ban without an interface
  for (int m = 0; m < 16; m++) {
    auto x = j;
    x.outWan = m & 1; x.outLan = m & 2; x.outHost = m & 4; x.outDns = m & 8;
    ATF_REQUIRE_EQ(natMode(Layout(), h, x, p), std::string());
    const auto all = lines(p);
    const bool held4 = std::find(all.begin(), all.end(), "add 50001 deny ip from 10.0.0.101 to any out") != all.end();
    const bool held6 = std::find(all.begin(), all.end(), "add 50002 deny ip6 from fd00:c7a7:e::102 to any out") != all.end();
    ATF_REQUIRE_EQ(held4, !(x.outWan && x.outLan));
    ATF_REQUIRE_EQ(held6, held4);
    for (const auto &line : all)   // and no ban is of one interface alone
      ATF_REQUIRE(line.find(" deny ") == std::string::npos || line.find(" xmit ") == std::string::npos);
  }
}

// 1.1.179: the rules name the jail's address; its link-local one and any
// its root takes are held as well
ATF_TEST_CASE_WITHOUT_HEAD(nat_mode_holds_the_jail_to_its_address);
ATF_TEST_CASE_BODY(nat_mode_holds_the_jail_to_its_address)
{
  NatJail j;
  j.ip = "10.0.0.103";
  j.ip6 = "fd00:c7a7:e::106";
  j.outbound = true;
  j.hostHalf = "epair1a";
  j.pinAddress = true;
  Host h = host();
  h.lan6 = "2001:db8::5/64";
  Plan p;
  ATF_REQUIRE_EQ(natMode(Layout(), h, j, p), std::string());
  // the pin is epairIsolation's, at the epair's own number, first
  const unsigned pin = epairIsolationRule(Layout(), 1);
  ATF_REQUIRE(pin > 0 && pin < Layout().outBase);
  const auto n = std::to_string(pin);
  ATF_REQUIRE(lines(p) == std::vector<std::string>({
    "add " + n + " deny ip4 from not 10.0.0.103 to any in recv epair1a",
    "add " + n + " deny ip6 from not fd00:c7a7:e::106,fe80::/10,::/128 to any in recv epair1a",
    "add 50001 deny udp from 10.0.0.103 to any 53",
    "add 50001 allow tcp from 10.0.0.103 to me established",
    "add 50001 deny ip from 10.0.0.103 to me",
    "add 50001 deny ip from 10.0.0.103 to any out",
    // link-local: neighbour discovery and the answers to the host, no more
    "add 50002 allow ipv6-icmp from fe80::/10 to any icmp6types 133,135,136 in recv epair1a",
    "add 50002 allow tcp from fe80::/10 to any established in recv epair1a",
    "add 50002 deny ip6 from fe80::/10 to any in recv epair1a",
    "add 50002 deny udp from fd00:c7a7:e::106 to any 53",
    "add 50002 allow tcp from fd00:c7a7:e::106 to me6 established",
    "add 50002 allow ipv6-icmp from fd00:c7a7:e::106 to me6 icmp6types 135,136",
    "add 50002 deny ip6 from fd00:c7a7:e::106 to me6",
    "add 50002 deny ip6 from fd00:c7a7:e::106 to any out",
    "add 50002 allow ip6 from any to fd00:c7a7:e::106 in recv em0",
  }));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({pin, 50001, 50002}));
  // crated knows both lines for its own (reconcile drops them with the epair)
  ATF_REQUIRE(isEpairIsolationLine("30002 deny ip4 from not 10.0.0.103 to any in recv epair1a", 1));
  unsigned unit = 99;
  ATF_REQUIRE(isolationRuleUnit(Layout(), pin, unit));
  ATF_REQUIRE_EQ(unit, 1u);

  // the same two rules as a per-user epair's isolation has
  Plan iso;
  ATF_REQUIRE_EQ(epairIsolation(Layout(), "epair1a", iso), std::string());
  ATF_REQUIRE_EQ(lines(iso)[0], lines(p)[0]);
  ATF_REQUIRE_EQ(lines(iso)[1], lines(p)[1]);

  // a jail without ipv6: the link-local rules all the same, and no
  // other IPv6 source
  auto v4 = j;
  v4.ip6 = "";
  ATF_REQUIRE_EQ(natMode(Layout(), h, v4, p), std::string());
  auto x = lines(p);
  ATF_REQUIRE_EQ(x[1], "add " + n + " deny ip6 from not fe80::/10,::/128 to any in recv epair1a");
  ATF_REQUIRE_EQ(x.back(), std::string("add 50002 deny ip6 from fe80::/10 to any in recv epair1a"));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({pin, 50001, 50002}));

  // with host in the list the link-local address is as free as the other
  auto toHost = j;
  toHost.outHost = true;
  ATF_REQUIRE_EQ(natMode(Layout(), h, toHost, p), std::string());
  for (const auto &line : lines(p))
    ATF_REQUIRE(line.find(" fe80::/10 to any") == std::string::npos);
  ATF_REQUIRE(lines(p)[0].find(" deny ip4 from not 10.0.0.103 ") != std::string::npos);   // the pin stays

  // a per-user caller's jail: crated's isolation has the pin
  auto tenant = j;
  tenant.pinAddress = false;
  ATF_REQUIRE_EQ(natMode(Layout(), h, tenant, p), std::string());
  ATF_REQUIRE(p.rules == std::vector<unsigned>({50001, 50002}));
  ATF_REQUIRE_EQ(lines(p)[4], std::string("add 50002 allow ipv6-icmp from fe80::/10 to any icmp6types 133,135,136 in recv epair1a"));

  // the other half on the host
  auto b = j;
  b.hostHalf = "epair1b";
  ATF_REQUIRE_EQ(natMode(Layout(), h, b, p), std::string());
  ATF_REQUIRE(lines(p)[0].find("in recv epair1b") != std::string::npos);

  // no epair named: as before 1.1.179
  NatJail old;
  old.ip = "10.0.0.103";
  old.ip6 = "fd00:c7a7:e::106";
  old.outbound = true;
  ATF_REQUIRE_EQ(natMode(Layout(), h, old, p), std::string());
  for (const auto &line : lines(p))
    ATF_REQUIRE(line.find("epair") == std::string::npos);

  // refusals: nothing is composed
  auto bad = j;
  bad.hostHalf = "em0";
  ATF_REQUIRE(!natMode(Layout(), h, bad, p).empty());
  ATF_REQUIRE(p.cmds.empty());
  bad.hostHalf = "epair1a to any; add 1 allow ip from any to any";
  ATF_REQUIRE(!natMode(Layout(), h, bad, p).empty());
  bad.hostHalf = "epair1";
  ATF_REQUIRE(!natMode(Layout(), h, bad, p).empty());
  bad.hostHalf = "";
  ATF_REQUIRE(natMode(Layout(), h, bad, p).find("not named") != std::string::npos);
  bad.hostHalf = "epair99999a";   // past the numbers of the pin
  ATF_REQUIRE(!natMode(Layout(), h, bad, p).empty());
  bad.pinAddress = false;         // the link-local rules need no number of their own
  ATF_REQUIRE_EQ(natMode(Layout(), h, bad, p), std::string());
}

// 1.1.180: what a forwarded UDP port sends is an answer (a state says
// so) or goes where the list lets the jail go
ATF_TEST_CASE_WITHOUT_HEAD(forwarded_udp_answers);
ATF_TEST_CASE_BODY(forwarded_udp_answers)
{
  NatJail j;
  j.slot = 3;
  j.ip = "10.0.0.107";
  j.inbound = {{"tcp", 8080, 8080, 80, 80}, {"udp", 5000, 5010, 6000, 6010}, {"udp", 53, 53, 5353, 5353}};
  j.outbound = true;
  j.hostHalf = "epair3a";
  Plan p;
  ATF_REQUIRE_EQ(natMode(Layout(), host(), j, p), std::string());
  auto x = lines(p);
  const std::vector<std::string> in = {
    "nat 10031 config redirect_port tcp 10.0.0.107:80 192.168.1.10:8080 "
      "redirect_port udp 10.0.0.107:6000-6010 192.168.1.10:5000-5010 "
      "redirect_port udp 10.0.0.107:5353 192.168.1.10:53",
    "add 10031 nat 10031 tcp from any to 192.168.1.10 8080 in recv em0",
    "add 10031 nat 10031 tcp from 10.0.0.107 80 to any out xmit em0 established",
    "add 10031 nat 10031 udp from any to 192.168.1.10 5000-5010 in recv em0",
    // the datagram that reaches the port, behind the NAT, leaves the state
    "add 10031 skipto 10033 udp from any to 10.0.0.107 6000-6010 out xmit epair3a keep-state :crate-inbound",
    "add 10031 nat 10031 udp from any to 192.168.1.10 53 in recv em0",
    "add 10031 skipto 10033 udp from any to 10.0.0.107 5353 out xmit epair3a keep-state :crate-inbound",
    // no list: what is no answer goes past the NAT rule, to the bans
    "add 10032 skipto 10034 udp from 10.0.0.107 6000-6010 to any",
    "add 10032 skipto 10034 udp from 10.0.0.107 5353 to any",
    "add 10033 nat 10031 udp from 10.0.0.107 6000-6010 to any out xmit em0",
    "add 10033 nat 10031 udp from 10.0.0.107 5353 to any out xmit em0",
  };
  ATF_REQUIRE(x.size() > in.size());
  ATF_REQUIRE(std::vector<std::string>(x.begin(), x.begin() + in.size()) == in);
  ATF_REQUIRE_EQ(x[in.size()], std::string("add 50031 deny udp from 10.0.0.107 to any 53"));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({10031, 10032, 10033, 50031, 50032}));
  ATF_REQUIRE(p.nats == std::vector<unsigned>({10031}));
  // no stateless rule lets the port's datagrams to the NAT
  for (const auto &line : x)
    ATF_REQUIRE(line.find("nat 10031 udp from 10.0.0.107") == std::string::npos || line.find("add 10033 ") == 0);

  auto own = [&](NatJail v) {
    Plan q;
    ATF_REQUIRE_EQ(natMode(Layout(), host(), v, q), std::string());
    std::vector<std::string> r;
    for (const auto &line : lines(q))
      if (line.find("add 10032 ") == 0 || line.find("add 10033 ") == 0) r.push_back(line);
    return r;
  };
  j.inbound = {{"udp", 5000, 5000, 6000, 6000}};
  // wan: the port's own datagrams keep the host's port to the WAN, not to the LAN
  auto w = j;
  w.outWan = true;
  ATF_REQUIRE(own(w) == std::vector<std::string>({
    "add 10032 skipto 10033 udp from 10.0.0.107 6000 to not 192.168.1.0/24 out xmit em0",
    "add 10032 skipto 10034 udp from 10.0.0.107 6000 to any",
    "add 10033 nat 10031 udp from 10.0.0.107 6000 to any out xmit em0",
  }));
  // lan: to the LAN alone
  auto la = j;
  la.outLan = true;
  ATF_REQUIRE(own(la) == std::vector<std::string>({
    "add 10032 skipto 10033 udp from 10.0.0.107 6000 to 192.168.1.0/24 out xmit em0",
    "add 10032 skipto 10034 udp from 10.0.0.107 6000 to any",
    "add 10033 nat 10031 udp from 10.0.0.107 6000 to any out xmit em0",
  }));
  // host and dns open nothing for the port
  auto hd = j;
  hd.outHost = hd.outDns = true;
  ATF_REQUIRE(own(hd) == std::vector<std::string>({
    "add 10032 skipto 10034 udp from 10.0.0.107 6000 to any",
    "add 10033 nat 10031 udp from 10.0.0.107 6000 to any out xmit em0",
  }));

  // wan and lan both: nowhere the jail may not send — the rule of before
  auto all = j;
  all.outWan = all.outLan = true;
  ATF_REQUIRE_EQ(natMode(Layout(), host(), all, p), std::string());
  ATF_REQUIRE(lines(p)[2] == "add 10031 nat 10031 udp from 10.0.0.107 6000 to any out xmit em0");
  ATF_REQUIRE(p.rules == std::vector<unsigned>({10031, 50031, 50032}));   // 50032: the link-local rules
  for (const auto &line : lines(p)) ATF_REQUIRE(line.find("keep-state") == std::string::npos);
  // and without the epair's name
  auto anon = j;
  anon.hostHalf = "";
  ATF_REQUIRE_EQ(natMode(Layout(), host(), anon, p), std::string());
  ATF_REQUIRE(lines(p)[2] == "add 10031 nat 10031 udp from 10.0.0.107 6000 to any out xmit em0");
  for (const auto &line : lines(p)) ATF_REQUIRE(line.find("keep-state") == std::string::npos);

  // IPv6 (pf forwards, no NAT here): the answers by state whatever the
  // list, TCP as before
  auto v6 = all;
  v6.ip6 = "fd00:c7a7:e::10e";
  v6.inbound = {{"tcp", 8080, 8080, 80, 80}, {"udp", 5000, 5010, 6000, 6010}};
  ATF_REQUIRE_EQ(natMode(Layout(), host(), v6, p), std::string());
  x = lines(p);
  auto at = std::find(x.begin(), x.end(), "add 50032 allow tcp from fd00:c7a7:e::10e 80 to any established");
  ATF_REQUIRE(at != x.end());
  ATF_REQUIRE_EQ(*(at + 1), std::string("add 50032 allow udp from any to fd00:c7a7:e::10e 6000-6010 out xmit epair3a keep-state :crate-inbound"));
  for (const auto &line : x)
    ATF_REQUIRE(line.find("allow udp from fd00:c7a7:e::10e 6000-6010 to any") == std::string::npos);
  v6.hostHalf = "";
  ATF_REQUIRE_EQ(natMode(Layout(), host(), v6, p), std::string());
  x = lines(p);
  ATF_REQUIRE(std::find(x.begin(), x.end(), "add 50032 allow udp from fd00:c7a7:e::10e 6000-6010 to any") != x.end());

  // the last slot's three IN rules stay below the OUT range
  Layout tight;
  tight.inBase = 49000;
  NatJail last = j;
  last.slot = 99;   // 49991 .. 49993
  ATF_REQUIRE_EQ(natMode(tight, host(), last, p), std::string());
  last.slot = 100;  // 50001: the OUT range
  ATF_REQUIRE(!natMode(tight, host(), last, p).empty());
}

// what crated refuses to compose: the request's own fields are checked,
// and the host side too (it is never the caller's)
ATF_TEST_CASE_WITHOUT_HEAD(nat_mode_refusals);
ATF_TEST_CASE_BODY(nat_mode_refusals)
{
  Plan p;
  NatJail j;
  j.ip = "10.0.0.101";
  j.outbound = true;
  NatJail bad = j;
  bad.ip = "10.0.0.101 to any; ipfw add 1 deny ip from any to any";
  ATF_REQUIRE(!natMode(Layout(), host(), bad, p).empty());
  ATF_REQUIRE(p.cmds.empty());
  bad = j;
  bad.ip6 = "any";
  ATF_REQUIRE(!natMode(Layout(), host(), bad, p).empty());
  bad = j;
  bad.slot = 1500;   // OUT rules would pass 65534
  ATF_REQUIRE(!natMode(Layout(), host(), bad, p).empty());
  bad = j;
  bad.inbound = {{"icmp", 1, 1, 1, 1}};
  ATF_REQUIRE(!natMode(Layout(), host(), bad, p).empty());
  bad.inbound = {{"tcp", 80, 90, 80, 85}};   // widths differ
  ATF_REQUIRE(!natMode(Layout(), host(), bad, p).empty());
  Host h = host();
  h.iface = "em0 me";
  ATF_REQUIRE(!natMode(Layout(), h, j, p).empty());
  h = host();
  h.lan = "any";
  ATF_REQUIRE(!natMode(Layout(), h, j, p).empty());
  h = host();
  h.nameserver = "me";
  ATF_REQUIRE(!natMode(Layout(), h, j, p).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(bridge_and_shared);
ATF_TEST_CASE_BODY(bridge_and_shared)
{
  Plan p;
  ATF_REQUIRE_EQ(bridgeOutbound(Layout(), host(), 7, "10.66.0.12", p), std::string());
  ATF_REQUIRE(lines(p) == std::vector<std::string>(
                {"add 50071 nat 50000 all from 10.66.0.12 to any out xmit em0"}));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({50071}));
  ATF_REQUIRE(p.sharedNat);
  ATF_REQUIRE(!bridgeOutbound(Layout(), host(), 7, "any", p).empty());

  ATF_REQUIRE_EQ(sharedNatUp(Layout(), host(), p), std::string());
  ATF_REQUIRE(lines(p) == std::vector<std::string>(
                {"nat 50000 config ip 192.168.1.10",
                 "add 50000 nat 50000 all from any to 192.168.1.10 in recv em0"}));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({50000}));
  ATF_REQUIRE(p.nats == std::vector<unsigned>({50000}));

  auto t = teardown({10031, 50031}, {10031});
  std::vector<std::string> tl;
  for (auto &c : t) tl.push_back(join(c));
  ATF_REQUIRE(tl == std::vector<std::string>({"delete 10031", "delete 50031", "nat 10031 delete"}));
}

ATF_TEST_CASE_WITHOUT_HEAD(port_maps);
ATF_TEST_CASE_BODY(port_maps)
{
  std::vector<PortMap> m;
  ATF_REQUIRE_EQ(parsePortMaps("tcp/80/8080 udp/5000-5010/6000-6010", m), std::string());
  ATF_REQUIRE_EQ(m.size(), 2u);
  ATF_REQUIRE(m[0] == (PortMap{"tcp", 80, 80, 8080, 8080}));
  ATF_REQUIRE(m[1] == (PortMap{"udp", 5000, 5010, 6000, 6010}));
  ATF_REQUIRE_EQ(formatPortMaps(m), std::string("tcp/80/8080 udp/5000-5010/6000-6010"));
  ATF_REQUIRE_EQ(parsePortMaps("", m), std::string());
  ATF_REQUIRE(m.empty());
  for (auto bad : {"tcp/80", "tcp/80/80/80", "sctp/80/80", "tcp/0/80", "tcp/80/65536",
                   "tcp/90-80/90-80", "tcp/80-90/80-85", "tcp/80,22/80", "tcp/ 80/80"})
    ATF_REQUIRE(!parsePortMaps(bad, m).empty());

  ATF_REQUIRE(hostPortsOverlap({"tcp", 80, 90, 1, 11}, {"tcp", 90, 95, 1, 6}));
  ATF_REQUIRE(!hostPortsOverlap({"tcp", 80, 90, 1, 11}, {"udp", 80, 90, 1, 11}));
  ATF_REQUIRE(!hostPortsOverlap({"tcp", 80, 89, 1, 10}, {"tcp", 90, 95, 1, 6}));

  std::pair<unsigned, unsigned> r;
  ATF_REQUIRE_EQ(parsePortRange("8000-8999", r), std::string());
  ATF_REQUIRE(r == std::make_pair(8000u, 8999u));
  ATF_REQUIRE_EQ(parsePortRange("443", r), std::string());
  ATF_REQUIRE(!parsePortRange("22-", r).empty());
  std::vector<std::pair<unsigned, unsigned>> allowed = {{8000, 8999}, {443, 443}};
  ATF_REQUIRE(hostPortsAllowed({"tcp", 8080, 8090, 80, 90}, allowed));
  ATF_REQUIRE(hostPortsAllowed({"tcp", 443, 443, 8443, 8443}, allowed));
  ATF_REQUIRE(!hostPortsAllowed({"tcp", 22, 22, 22, 22}, allowed));
  ATF_REQUIRE(!hostPortsAllowed({"tcp", 8990, 9010, 1, 21}, allowed));   // runs past the range
  ATF_REQUIRE(!hostPortsAllowed({"tcp", 8080, 8080, 80, 80}, {}));
}

// 1.1.128: crated isolates every per-user epair itself: one rule number
// per unit in 30000..39999, the jail's addresses the other half's
ATF_TEST_CASE_WITHOUT_HEAD(epair_isolation);
ATF_TEST_CASE_BODY(epair_isolation)
{
  const Layout l;
  ATF_REQUIRE_EQ(isolationBase(l), 30000u);
  ATF_REQUIRE_EQ(epairIsolationRule(l, 0), 30001u);
  ATF_REQUIRE_EQ(epairIsolationRule(l, 9997), 39998u);
  ATF_REQUIRE_EQ(epairIsolationRule(l, 9998), 0u);     // 1.1.147: 39999 is the pool bridge's
  ATF_REQUIRE_EQ(epairIsolationRule(l, 9999), 0u);     // 40000 up is clean's legacy sweep
  unsigned unit = 0;
  ATF_REQUIRE(isolationRuleUnit(l, 30003, unit));
  ATF_REQUIRE_EQ(unit, 2u);
  for (unsigned n : {30000u, 29999u, 39999u, 40000u, 50001u, 10021u})
    ATF_REQUIRE(!isolationRuleUnit(l, n, unit));

  Plan p;
  ATF_REQUIRE_EQ(epairIsolation(l, "epair2a", p), std::string());
  auto x = lines(p);
  ATF_REQUIRE_EQ(x.size(), 3u);
  ATF_REQUIRE_EQ(x[0], std::string("add 30003 deny ip4 from not 10.0.0.105 to any in recv epair2a"));
  ATF_REQUIRE_EQ(x[1], "add 30003 deny ip6 from not " + RunPure::epairIp6(2, 1)
                       + ",fe80::/10,::/128 to any in recv epair2a");
  ATF_REQUIRE_EQ(x[2], std::string("add 30003 deny ip from any to any out recv epair2a xmit epair*"));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({30003}));
  // the b half on the host: the jail is the a half
  ATF_REQUIRE_EQ(epairIsolation(l, "epair2b", p), std::string());
  ATF_REQUIRE_EQ(lines(p)[0], std::string("add 30003 deny ip4 from not 10.0.0.104 to any in recv epair2b"));
  for (auto bad : {"em0", "epair2", "epair2c", "epair2a xmit any", "bridge0", ""})
    ATF_REQUIRE(!epairIsolation(l, bad, p).empty());
  ATF_REQUIRE(!epairIsolation(l, "epair9999a", p).empty());   // past the range

  // a layout that leaves no room between the IN and the OUT range
  Layout tight;
  tight.outBase = 20000;
  ATF_REQUIRE_EQ(isolationBase(tight), 0u);
  ATF_REQUIRE(!epairIsolation(tight, "epair2a", p).empty());
  ownBridgesUp(tight, p);
  ATF_REQUIRE(p.cmds.empty());

  // a tenant's own bridges: one table, one rule
  ownBridgesUp(l, p);
  x = lines(p);
  ATF_REQUIRE_EQ(x.size(), 2u);
  ATF_REQUIRE_EQ(x[0], std::string("table crate_own_bridges create type iface missing"));
  ATF_REQUIRE_EQ(x[1], std::string("add 30000 deny ip from any to any in recv table(crate_own_bridges)"));

  // set_jail_fw's NAT rules carry no isolation of their own any more
  NatJail j;
  j.slot = 2;
  j.ip = "10.0.0.105";
  j.outbound = j.outWan = true;
  ATF_REQUIRE_EQ(natMode(l, host(), j, p), std::string());
  for (const auto &y : lines(p)) ATF_REQUIRE(y.find("epair") == std::string::npos);
}

// 1.1.147: nothing between a routed epair and the network_pool bridge,
// nor from one jail on that bridge to another through the host
ATF_TEST_CASE_WITHOUT_HEAD(pool_isolation);
ATF_TEST_CASE_BODY(pool_isolation)
{
  const Layout l;
  Plan p;
  ATF_REQUIRE_EQ(epairIsolation(l, "epair2a", p, "crate0"), std::string());
  auto x = lines(p);
  ATF_REQUIRE_EQ(x.size(), 5u);
  ATF_REQUIRE_EQ(x[2], std::string("add 30003 deny ip from any to any out recv epair2a xmit epair*"));
  ATF_REQUIRE_EQ(x[3], std::string("add 30003 deny ip from any to any out recv epair2a xmit crate0"));
  ATF_REQUIRE_EQ(x[4], std::string("add 30003 deny ip from any to any out recv crate0 xmit epair2a"));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({30003}));
  ATF_REQUIRE(!epairIsolation(l, "epair2a", p, "crate0 or any").empty());
  ATF_REQUIRE(p.cmds.empty());

  ATF_REQUIRE_EQ(poolIsolationRule(l), 39999u);
  ATF_REQUIRE_EQ(poolIsolation(l, "crate0", "10.66.0.0/16", "", p), std::string());
  x = lines(p);
  ATF_REQUIRE_EQ(x.size(), 1u);
  ATF_REQUIRE_EQ(x[0], std::string("add 39999 deny ip4 from any to 10.66.0.0/16 out recv crate0 xmit crate0"));
  ATF_REQUIRE(p.rules == std::vector<unsigned>({39999}));
  ATF_REQUIRE_EQ(poolIsolation(l, "lan_0", "10.66.0.0/16", "fd00:66::/64", p), std::string());
  x = lines(p);
  ATF_REQUIRE_EQ(x.size(), 2u);
  ATF_REQUIRE_EQ(x[1], std::string("add 39999 deny ip6 from any to fd00:66::/64 out recv lan_0 xmit lan_0"));

  ATF_REQUIRE(!poolIsolation(l, "", "10.66.0.0/16", "", p).empty());
  ATF_REQUIRE(!poolIsolation(l, "crate0 ", "10.66.0.0/16", "", p).empty());
  ATF_REQUIRE(!poolIsolation(l, "crate0", "", "", p).empty());
  ATF_REQUIRE(!poolIsolation(l, "crate0", "10.66.0.0/33", "", p).empty());
  ATF_REQUIRE(!poolIsolation(l, "crate0", "10.66.0.0/16", "10.67.0.0/16", p).empty());
  ATF_REQUIRE(p.cmds.empty());
  Layout tight;
  tight.outBase = 20000;
  ATF_REQUIRE_EQ(poolIsolationRule(tight), 0u);
  ATF_REQUIRE(!poolIsolation(tight, "crate0", "10.66.0.0/16", "", p).empty());
}

// 1.1.148: a rule number says nothing of whose the rule is
ATF_TEST_CASE_WITHOUT_HEAD(whose_rule);
ATF_TEST_CASE_BODY(whose_rule)
{
  const std::string listing =
    "00100 allow ip from any to any via lo0\n"
    "30000 deny ip from 10.90.1.0/24 to any via bridge90\n"
    "30000 deny ip from any to any in recv table(crate_own_bridges)\n"
    "30001 deny ip from 10.90.2.0/24 to any via bridge90\n"
    "30002 deny ip4 from not 10.0.0.103 to any in recv epair1a\n"
    "30002 deny ip from any to any out recv epair1a xmit epair*\n"
    "30002 deny ip from 10.90.3.0/24 to any via bridge90\n"
    "30002 deny ip from any to any out recv crate0 xmit epair1a\n"
    "30012 deny ip4 from not 10.0.0.123 to any in recv epair11a\n"
    "39999 deny ip4 from any to 10.66.0.0/16 out recv crate0 xmit crate0\n"
    "65535 deny ip from any to any\n";
  auto unit = [](unsigned u) {
    return [u](const std::string &l) { return isEpairIsolationLine(l, u); };
  };
  // a stack's rule at the number of epair0's: not crated's to delete
  auto r = ruleLines(listing, 30001, unit(0));
  ATF_REQUIRE(!r.mine);
  ATF_REQUIRE_EQ(r.others.size(), 1u);
  // shared: what is not crated's comes back as ipfw takes it
  r = ruleLines(listing, 30002, unit(1));
  ATF_REQUIRE(r.mine);
  ATF_REQUIRE_EQ(r.others.size(), 1u);
  ATF_REQUIRE_EQ(r.others[0], std::string("deny ip from 10.90.3.0/24 to any via bridge90"));
  ATF_REQUIRE(!ruleLines(listing, 30012, unit(1)).mine);    // epair11a is not epair1a
  ATF_REQUIRE(ruleLines(listing, 30012, unit(11)).mine);
  ATF_REQUIRE(ruleLines(listing, 30000, isOwnBridgesLine).mine);
  ATF_REQUIRE(!ruleLines("30000 deny ip from 10.90.1.0/24 to any via bridge90\n", 30000, isOwnBridgesLine).mine);
  ATF_REQUIRE(ruleLines(listing, 39999, isPoolIsolationLine).mine);
  ATF_REQUIRE(!isPoolIsolationLine("30002 deny ip from any to any out recv crate0 xmit epair1a"));
  r = ruleLines("", 30000, isOwnBridgesLine);
  ATF_REQUIRE(!r.mine && r.others.empty());

  // every line the isolation makes is known for its own
  const Layout l;
  Plan p;
  ATF_REQUIRE_EQ(epairIsolation(l, "epair2a", p, "crate0"), std::string());
  for (const auto &x : lines(p)) ATF_REQUIRE(isEpairIsolationLine(x.substr(4), 2));
  ownBridgesUp(l, p);
  ATF_REQUIRE(isOwnBridgesLine(lines(p)[1].substr(4)));
  ATF_REQUIRE_EQ(poolIsolation(l, "crate0", "10.66.0.0/16", "fd00:66::/64", p), std::string());
  for (const auto &x : lines(p)) ATF_REQUIRE(isPoolIsolationLine(x.substr(4)));
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, whose_rule);   // 1.1.148
  ATF_ADD_TEST_CASE(tcs, outbound_is_the_list);   // 1.1.149
  ATF_ADD_TEST_CASE(tcs, pool_isolation);   // 1.1.147
  ATF_ADD_TEST_CASE(tcs, epair_isolation);   // 1.1.128
  ATF_ADD_TEST_CASE(tcs, nat_mode_rules);
  ATF_ADD_TEST_CASE(tcs, nat_mode_ipv6_and_flags);
  ATF_ADD_TEST_CASE(tcs, nat_mode_holds_the_jail_to_its_address);
  ATF_ADD_TEST_CASE(tcs, forwarded_udp_answers);
  ATF_ADD_TEST_CASE(tcs, nat_mode_refusals);
  ATF_ADD_TEST_CASE(tcs, bridge_and_shared);
  ATF_ADD_TEST_CASE(tcs, port_maps);
}
