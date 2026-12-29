// ATF unit tests for RunPure helpers (lib/run_pure.cpp).

#include <csignal>
#include <sys/wait.h>
#include <atf-c++.hpp>
#include <cstdlib>
#include <string>

#include "run_pure.h"
#include "pathnames.h"   // 1.1.142: CRATE_PATH_JAIL

ATF_TEST_CASE_WITHOUT_HEAD(argsToString_empty);
ATF_TEST_CASE_BODY(argsToString_empty)
{
	ATF_REQUIRE_EQ(RunPure::argsToString(0, nullptr), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(argsToString_basic);
ATF_TEST_CASE_BODY(argsToString_basic)
{
	char a[] = "crate";
	char b[] = "run";
	char c[] = "/tmp/foo.crate";
	char *argv[] = {a, b, c};
	auto out = RunPure::argsToString(3, argv);
	// Each arg single-quoted with leading space.
	ATF_REQUIRE_EQ(out, " 'crate' 'run' '/tmp/foo.crate'");
}

ATF_TEST_CASE_WITHOUT_HEAD(argsToString_quotes_special);
ATF_TEST_CASE_BODY(argsToString_quotes_special)
{
	char a[] = "echo";
	char b[] = "$(rm -rf /)";
	char *argv[] = {a, b};
	auto out = RunPure::argsToString(2, argv);
	// shellQuote wraps the second arg without expanding.
	ATF_REQUIRE_EQ(out, " 'echo' '$(rm -rf /)'");
}

ATF_TEST_CASE_WITHOUT_HEAD(envOrDefault_unset_returns_default);
ATF_TEST_CASE_BODY(envOrDefault_unset_returns_default)
{
	::unsetenv("CRATE_TEST_ENV_NOPE");
	ATF_REQUIRE_EQ(RunPure::envOrDefault("CRATE_TEST_ENV_NOPE", 42u), 42u);
}

ATF_TEST_CASE_WITHOUT_HEAD(envOrDefault_set_valid);
ATF_TEST_CASE_BODY(envOrDefault_set_valid)
{
	::setenv("CRATE_TEST_ENV_VAL", "1234", 1);
	ATF_REQUIRE_EQ(RunPure::envOrDefault("CRATE_TEST_ENV_VAL", 0u), 1234u);
	::unsetenv("CRATE_TEST_ENV_VAL");
}

ATF_TEST_CASE_WITHOUT_HEAD(envOrDefault_set_garbage_returns_default);
ATF_TEST_CASE_BODY(envOrDefault_set_garbage_returns_default)
{
	::setenv("CRATE_TEST_ENV_BAD", "not-a-number", 1);
	ATF_REQUIRE_EQ(RunPure::envOrDefault("CRATE_TEST_ENV_BAD", 99u), 99u);
	::unsetenv("CRATE_TEST_ENV_BAD");
}

ATF_TEST_CASE_WITHOUT_HEAD(envOrDefault_set_empty_returns_default);
ATF_TEST_CASE_BODY(envOrDefault_set_empty_returns_default)
{
	::setenv("CRATE_TEST_ENV_EMPTY", "", 1);
	// "" → toUInt throws "invalid numeric string" → catch returns def
	ATF_REQUIRE_EQ(RunPure::envOrDefault("CRATE_TEST_ENV_EMPTY", 7u), 7u);
	::unsetenv("CRATE_TEST_ENV_EMPTY");
}

ATF_TEST_CASE_WITHOUT_HEAD(envOrDefault_overflow_returns_default);
ATF_TEST_CASE_BODY(envOrDefault_overflow_returns_default)
{
	// >UINT_MAX — 0.4.5's toUInt rejects this, so envOrDefault falls back.
	::setenv("CRATE_TEST_ENV_BIG", "99999999999", 1);
	ATF_REQUIRE_EQ(RunPure::envOrDefault("CRATE_TEST_ENV_BIG", 5u), 5u);
	::unsetenv("CRATE_TEST_ENV_BIG");
}

// --- 1.1.22: validateCronUser ---

ATF_TEST_CASE_WITHOUT_HEAD(cron_user_typical_accepted);
ATF_TEST_CASE_BODY(cron_user_typical_accepted)
{
	ATF_REQUIRE_EQ(RunPure::validateCronUser("root"), "");
	ATF_REQUIRE_EQ(RunPure::validateCronUser("www-data"), "");
	ATF_REQUIRE_EQ(RunPure::validateCronUser("user_1"), "");
	// 1.1.27: '.' is legal in FreeBSD login names (pw(8)); 1.1.22 wrongly
	// rejected first.last-style users.
	ATF_REQUIRE_EQ(RunPure::validateCronUser("john.doe"), "");
	ATF_REQUIRE_EQ(RunPure::validateCronUser("svc.backup-2"), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(cron_user_injection_rejected);
ATF_TEST_CASE_BODY(cron_user_injection_rejected)
{
	// Path traversal into the host crontab dir.
	ATF_REQUIRE(!RunPure::validateCronUser("../../etc/cron.d/pwn").empty());
	ATF_REQUIRE(!RunPure::validateCronUser("a/b").empty());
	ATF_REQUIRE(!RunPure::validateCronUser("..").empty());   // reserved
	ATF_REQUIRE(!RunPure::validateCronUser(".").empty());    // reserved
	// 1.1.27: empty is rejected by the validator; run.cpp maps an empty
	// spec value to the documented default "root" BEFORE validating.
	ATF_REQUIRE(!RunPure::validateCronUser("").empty());
	// Shell metacharacters (the value also lands in a `sh -c` string).
	ATF_REQUIRE(!RunPure::validateCronUser("x; rm -rf /").empty());
	ATF_REQUIRE(!RunPure::validateCronUser("x`id`").empty());
	ATF_REQUIRE(!RunPure::validateCronUser("x$(id)").empty());
	ATF_REQUIRE(!RunPure::validateCronUser("x y").empty());
	ATF_REQUIRE(!RunPure::validateCronUser("-rf").empty());  // leading dash
	ATF_REQUIRE(!RunPure::validateCronUser(std::string(33, 'a')).empty());
}

// 1.1.33: `crate run -f x.crate` names the jail after the file stem;
// it must obey the --name rule or the jail dir / lease key / kernel name
// break downstream (an invalid stem used to wreck the lease file).
ATF_TEST_CASE_WITHOUT_HEAD(crate_file_jail_name_valid);
ATF_TEST_CASE_BODY(crate_file_jail_name_valid)
{
	ATF_REQUIRE_EQ(RunPure::validateCrateFileJailName("web.crate"), "");
	ATF_REQUIRE_EQ(RunPure::validateCrateFileJailName("/srv/images/db-01_v2.crate"), "");
	ATF_REQUIRE_EQ(RunPure::validateCrateFileJailName("./" + std::string(128, 'a') + ".crate"), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(crate_file_jail_name_rejected);
ATF_TEST_CASE_BODY(crate_file_jail_name_rejected)
{
	ATF_REQUIRE(!RunPure::validateCrateFileJailName("my app.crate").empty());     // space
	ATF_REQUIRE(!RunPure::validateCrateFileJailName("a+b.crate").empty());
	ATF_REQUIRE(!RunPure::validateCrateFileJailName("user@host.crate").empty());
	ATF_REQUIRE(!RunPure::validateCrateFileJailName("\xd0\x9a\xd0\xb8.crate").empty()); // UTF-8
	ATF_REQUIRE(!RunPure::validateCrateFileJailName(std::string(129, 'a') + ".crate").empty());
	ATF_REQUIRE(!RunPure::validateCrateFileJailName(".crate").empty());         // empty stem
	// The message names the derived jail name and tells the operator what to do.
	auto e = RunPure::validateCrateFileJailName("/tmp/my app.crate");
	ATF_REQUIRE(e.find("'my app'") != std::string::npos);
	ATF_REQUIRE(e.find("rename the file") != std::string::npos);
}

// --- 1.1.42: jail xname pid suffix (shared by crate run and crated) ---

ATF_TEST_CASE_WITHOUT_HEAD(jail_xname_pid_suffix);
ATF_TEST_CASE_BODY(jail_xname_pid_suffix) {
	ATF_REQUIRE_EQ(RunPure::jailXnamePidSuffix(4242), std::string("_pid4242"));
	// 1.1.154: a '.' in a jail's name would make it another jail's child
	ATF_REQUIRE_EQ(RunPure::jailXname("web", 4242), std::string("web_pid4242"));
	ATF_REQUIRE_EQ(RunPure::jailXname("my.app-2.x", 7), std::string("my_app-2_x_pid7"));
	ATF_REQUIRE(RunPure::jailXnameHasPid(RunPure::jailXname("my.app", 7), 7));
	ATF_REQUIRE(RunPure::jailXnameHasPid("web_pid4242", 4242));
	ATF_REQUIRE(RunPure::jailXnameHasPid("my.app-2_pid1", 1));
	// a different pid, a pid that is only a prefix of the real one, no
	// <name> part at all, or the suffix in the middle -> no match
	ATF_REQUIRE(!RunPure::jailXnameHasPid("web_pid4242", 424));
	ATF_REQUIRE(!RunPure::jailXnameHasPid("web_pid42420", 4242));
	ATF_REQUIRE(!RunPure::jailXnameHasPid("_pid4242", 4242));
	ATF_REQUIRE(!RunPure::jailXnameHasPid("web_pid4242_x", 4242));
	ATF_REQUIRE(!RunPure::jailXnameHasPid("", 4242));
}

// --- 1.1.70: container name of a kernel jail name ---

ATF_TEST_CASE_WITHOUT_HEAD(container_name_of_jail_name);
ATF_TEST_CASE_BODY(container_name_of_jail_name) {
	ATF_REQUIRE_EQ(RunPure::containerNameOf("web_pid4242"), std::string("web"));
	ATF_REQUIRE_EQ(RunPure::containerNameOf("my.app-2_pid1"), std::string("my.app-2"));
	// only the LAST well-formed suffix goes
	ATF_REQUIRE_EQ(RunPure::containerNameOf("a_pid1_pid2"), std::string("a_pid1"));
	// no suffix, a malformed one, or nothing in front of it -> unchanged
	ATF_REQUIRE_EQ(RunPure::containerNameOf("web"), std::string("web"));
	ATF_REQUIRE_EQ(RunPure::containerNameOf("web_pid"), std::string("web_pid"));
	ATF_REQUIRE_EQ(RunPure::containerNameOf("web_pid42x"), std::string("web_pid42x"));
	ATF_REQUIRE_EQ(RunPure::containerNameOf("web_pid4242_x"), std::string("web_pid4242_x"));
	ATF_REQUIRE_EQ(RunPure::containerNameOf("_pid4242"), std::string("_pid4242"));
	ATF_REQUIRE_EQ(RunPure::containerNameOf(""), std::string(""));
	// the inverse of the suffix crate run appends
	for (const char *n : {"web", "my.app-2", "x"})
		ATF_REQUIRE_EQ(RunPure::containerNameOf(std::string(n) + RunPure::jailXnamePidSuffix(77)),
		               std::string(n));
}

// 1.1.70: a root-path jail is named by the kernel after its jid; its
// directory still says which container it is.
ATF_TEST_CASE_WITHOUT_HEAD(container_name_of_running_jail);
ATF_TEST_CASE_BODY(container_name_of_running_jail) {
	using RunPure::containerNameOfJail;
	// privops path: the kernel name decides
	ATF_REQUIRE_EQ(containerNameOfJail("web_pid4242", "/var/run/crate/jail-web-0a1b2c3d"), std::string("web"));
	// root path: jid as the name, the directory names the container
	ATF_REQUIRE_EQ(containerNameOfJail("12", "/var/run/crate/jail-web-0a1b2c3d"), std::string("web"));
	ATF_REQUIRE_EQ(containerNameOfJail("12", "/var/run/crate/1001/jail-my.app-2-deadbeef"), std::string("my.app-2"));
	ATF_REQUIRE_EQ(containerNameOfJail("13", "/var/run/crate/jail-a-b-c-00ff00ff"), std::string("a-b-c"));
	// nothing to go by: the kernel name as it is
	// 1.1.154: a name with a '.' is in the directory; the kernel name says '_'
	ATF_REQUIRE_EQ(containerNameOfJail("my_app-2_pid7", "/var/run/crate/0/jail-my.app-2-deadbeef"), std::string("my.app-2"));
	ATF_REQUIRE_EQ(containerNameOfJail("my_app_pid7", "/var/run/crate/0/jail-my_app-deadbeef"), std::string("my_app"));
	// ... and a directory of another name does not rename a named jail
	ATF_REQUIRE_EQ(containerNameOfJail("web_pid7", "/var/run/crate/1001/jail-db-deadbeef"), std::string("web"));
	ATF_REQUIRE_EQ(containerNameOfJail("web_pid7", ""), std::string("web"));
	ATF_REQUIRE_EQ(containerNameOfJail("12", "/usr/jails/www"), std::string("12"));
	ATF_REQUIRE_EQ(containerNameOfJail("12", "/var/run/crate/jail-web-xyz"), std::string("12"));
	ATF_REQUIRE_EQ(containerNameOfJail("12", "/var/run/crate/jail--0a1b2c3d"), std::string("12"));
	ATF_REQUIRE_EQ(containerNameOfJail("12", ""), std::string("12"));
}

// --- 1.1.44: epair unit parsing + IPv6 pair addresses ---

ATF_TEST_CASE_WITHOUT_HEAD(epair_unit_and_ip6);
ATF_TEST_CASE_BODY(epair_unit_and_ip6) {
	unsigned u = 99;
	ATF_REQUIRE(RunPure::epairUnit("epair0a", u));   ATF_REQUIRE_EQ(u, 0u);
	ATF_REQUIRE(RunPure::epairUnit("epair12b", u));  ATF_REQUIRE_EQ(u, 12u);
	ATF_REQUIRE(!RunPure::epairUnit("epair", u));
	ATF_REQUIRE(!RunPure::epairUnit("epaira", u));
	ATF_REQUIRE(!RunPure::epairUnit("epair1", u));
	ATF_REQUIRE(!RunPure::epairUnit("epair1c", u));
	ATF_REQUIRE(!RunPure::epairUnit("em0", u));
	ATF_REQUIRE(!RunPure::epairUnit("", u));
	ATF_REQUIRE(!RunPure::epairUnit("epair1234567890a", u));   // too many digits

	// one /126 per pair: pair 0 -> 0x101/0x102, pair 1 -> 0x105/0x106 (never
	// shares a /126 block with pair 0: 0x100..0x103 vs 0x104..0x107)
	ATF_REQUIRE_EQ(RunPure::epairIp6(0, 0), std::string("fd00:c7a7:e::101"));
	ATF_REQUIRE_EQ(RunPure::epairIp6(0, 1), std::string("fd00:c7a7:e::102"));
	ATF_REQUIRE_EQ(RunPure::epairIp6(1, 0), std::string("fd00:c7a7:e::105"));
	ATF_REQUIRE_EQ(RunPure::epairIp6(1, 1), std::string("fd00:c7a7:e::106"));
	// past 0xffff the offset spreads over two hextets instead of printing
	// an invalid 5-digit group
	ATF_REQUIRE_EQ(RunPure::epairIp6(0x4000, 0), std::string("fd00:c7a7:e::1:101"));
	ATF_REQUIRE_EQ(RunPure::epairIp6(0x4000, 1), std::string("fd00:c7a7:e::1:102"));

	// 1.1.83: the prefix was "fd00:cra7:e" — every character of an address
	// has to be one ifconfig takes
	for (unsigned n : {0u, 1u, 77u, 0x4000u, 0xfffffu})
		for (unsigned idx : {0u, 1u}) {
			auto a = RunPure::epairIp6(n, idx);
			ATF_REQUIRE(a.find_first_not_of("0123456789abcdef:") == std::string::npos);
			ATF_REQUIRE_EQ(a.rfind(std::string(RunPure::kNatUlaPrefix) + "::", 0), 0u);
			ATF_REQUIRE_EQ(a.substr(0, 2), std::string("fd"));   // unique-local
		}

	// 1.1.83: a host on local_unbound
	ATF_REQUIRE(RunPure::isLoopbackResolver("127.0.0.1"));
	ATF_REQUIRE(RunPure::isLoopbackResolver("127.0.0.53"));
	ATF_REQUIRE(RunPure::isLoopbackResolver("::1"));
	ATF_REQUIRE(!RunPure::isLoopbackResolver("10.0.2.3"));
	ATF_REQUIRE(!RunPure::isLoopbackResolver("12.7.0.1"));
	const std::string fwd =
	    "# This file was generated by local-unbound-setup.\n"
	    "forward-zone:\n\tname: .\n"
	    "\tforward-addr: 127.0.0.1\n"
	    "\tforward-addr: fec0::3\n"
	    "\tforward-addr: 10.0.2.3\n"
	    "\tforward-addr: 9.9.9.9@853#dns.quad9.net\n"
	    "\tforward-addr: 1.2.3\n"
	    "\tforward-addr: 1.2.3.4;deny\n";
	ATF_REQUIRE(RunPure::unboundForwarders(fwd) == (std::vector<std::string>{"10.0.2.3", "9.9.9.9"}));
	ATF_REQUIRE(RunPure::unboundForwarders("").empty());

	// 1.1.83: the address of the newest DHCP lease
	const std::string leases =
	    "lease {\n  interface \"epair0b\";\n  fixed-address 10.0.3.15;\n  option routers 10.0.3.2;\n"
	    "  renew 3 2026/12/2 21:00:00;\n}\n"
	    "lease {\n  interface \"epair0b\";\n  fixed-address 10.0.3.16;\n  option subnet-mask 255.255.255.0;\n}\n";
	ATF_REQUIRE_EQ(RunPure::dhclientLeaseAddress(leases), std::string("10.0.3.16"));
	ATF_REQUIRE_EQ(RunPure::dhclientLeaseAddress(""), std::string());
	ATF_REQUIRE_EQ(RunPure::dhclientLeaseAddress("lease {\n  fixed-address 10.0.3.15\n}\n"), std::string());   // no ';'
	ATF_REQUIRE_EQ(RunPure::dhclientLeaseAddress("  fixed-address 10.0.3.15; pass all;\n"), std::string());
	ATF_REQUIRE_EQ(RunPure::dhclientLeaseAddress("  fixed-address any;\n"), std::string());   // digits and dots only: it goes into pf text

	// 1.1.83: the MAC of a passed-through NIC, to put back after static-mac
	const std::string nic =
	    "vtnet2: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
	    "\toptions=880028<VLAN_MTU,JUMBO_MTU,LINKSTATE,HWSTATS>\n"
	    "\tether 58:9c:fc:1b:54:2b\n"
	    "\thwaddr 52:54:00:aa:00:02\n"
	    "\tinet6 fe80::5054:ff:feaa:2%vtnet2 prefixlen 64 scopeid 0x3\n"
	    "\tnd6 options=23<PERFORMNUD,ACCEPT_RTADV,AUTO_LINKLOCAL>\n";
	ATF_REQUIRE_EQ(RunPure::ifconfigEther(nic), std::string("58:9c:fc:1b:54:2b"));   // not the hwaddr line
	ATF_REQUIRE_EQ(RunPure::ifconfigEther("lo0: flags=8049<UP,LOOPBACK> metric 0 mtu 16384\n"), std::string());
	ATF_REQUIRE_EQ(RunPure::ifconfigEther(""), std::string());

	// 1.1.83: the firewall of a bridge jail on a pool
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("", true, true, true), std::string("pf"));      // pf first
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("", false, true, false), std::string("ipfw"));
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("", false, false, true), std::string("ipfw"));  // root loads it
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("", false, false, false), std::string(""));     // rootless cannot
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("ipfw", true, false, false), std::string("ipfw"));   // crate.yml wins
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("pf", false, true, true), std::string("pf"));
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("none", true, true, true), std::string("none"));
	ATF_REQUIRE_EQ(RunPure::autoFwBackend("bogus", false, true, true), std::string("ipfw"));

	// 1.1.83: who needs the host to route IPv4
	ATF_REQUIRE(RunPure::needsIp4Forwarding(true, false, false));    // NAT mode
	ATF_REQUIRE(RunPure::needsIp4Forwarding(true, false, true));
	ATF_REQUIRE(RunPure::needsIp4Forwarding(false, true, true));     // bridge on a pool
	ATF_REQUIRE(!RunPure::needsIp4Forwarding(false, true, false));   // ip: auto, no pool = DHCP
	ATF_REQUIRE(!RunPure::needsIp4Forwarding(false, false, true));   // bridged to a LAN, passthrough, netgraph
	ATF_REQUIRE(!RunPure::needsIp4Forwarding(false, false, false));
}

// 1.1.64: run/user resolution
// 1.1.71: under a root `crate run` the X cookie sits in the jail's /root;
// a dedicated or named run/user gets it in its own home.
// 1.1.72: crate clean keeps crate/<name>_pid<N> while pid N runs
ATF_TEST_CASE_WITHOUT_HEAD(jail_xname_pid);
ATF_TEST_CASE_BODY(jail_xname_pid)
{
	long pid = 0;
	ATF_REQUIRE(RunPure::jailXnamePid("web_pid4242", pid));
	ATF_REQUIRE_EQ(pid, 4242);
	ATF_REQUIRE(RunPure::jailXnamePid("my_pid_app_pid17", pid));
	ATF_REQUIRE_EQ(pid, 17);
	ATF_REQUIRE(!RunPure::jailXnamePid("web", pid));
	ATF_REQUIRE(!RunPure::jailXnamePid("17", pid));            // a jid-named jail
	ATF_REQUIRE(!RunPure::jailXnamePid("web_pid", pid));
	ATF_REQUIRE(!RunPure::jailXnamePid("web_pid12x", pid));
	ATF_REQUIRE(!RunPure::jailXnamePid("_pid12", pid));         // no name before it
	ATF_REQUIRE(!RunPure::jailXnamePid("web_pid0", pid));
	ATF_REQUIRE(!RunPure::jailXnamePid("web_pid12345678901", pid));
}

// 1.1.74: netgraph mode's node name and the eiface name from ngctl show
ATF_TEST_CASE_WITHOUT_HEAD(netgraph_names);
ATF_TEST_CASE_BODY(netgraph_names)
{
	const auto n = RunPure::netgraphBridgeNodeName(2147483647, 4294967295u);
	ATF_REQUIRE(n.size() <= 31);                                // NG_NODESIZ - 1
	ATF_REQUIRE(n.find_first_of(".:[]") == std::string::npos);  // not allowed in netgraph names
	ATF_REQUIRE(RunPure::netgraphBridgeNodeName(12, 0) != RunPure::netgraphBridgeNodeName(12, 1));
	ATF_REQUIRE_EQ(RunPure::netgraphBridgeNodeName(12, 0), std::string("crate_br_12_0"));
	ATF_REQUIRE_EQ(RunPure::ngctlShowName(
		"  Name: ngeth0          Type: eiface          ID: 0000000a   Num hooks: 1\n"), std::string("ngeth0"));
	ATF_REQUIRE_EQ(RunPure::ngctlShowName("Name: ngeth12\tType: eiface"), std::string("ngeth12"));
	ATF_REQUIRE_EQ(RunPure::ngctlShowName(""), std::string());
	ATF_REQUIRE_EQ(RunPure::ngctlShowName("ngctl: send msg: No such file or directory"), std::string());
	ATF_REQUIRE_EQ(RunPure::ngctlShowName("  Name: <unnamed>  Type: eiface"), std::string());
	ATF_REQUIRE_EQ(RunPure::ngctlShowName("  Name: ng;rm  Type: eiface"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(run_user_cookie_home);
ATF_TEST_CASE_BODY(run_user_cookie_home)
{
	auto dedicated = RunPure::effectiveRunUser("", "root", 0);
	ATF_REQUIRE_EQ(RunPure::runUserCookieHome(dedicated, "/home/crate"), "/home/crate");
	ATF_REQUIRE_EQ(RunPure::runUserCookieHome(dedicated, "/home/crate/"), "/home/crate");
	auto named = RunPure::effectiveRunUser("www", "root", 0);
	ATF_REQUIRE_EQ(RunPure::runUserCookieHome(named, "/usr/local/www"), "/usr/local/www");
	// stays: root itself, the mirrored operator, homes that are not one
	ATF_REQUIRE_EQ(RunPure::runUserCookieHome(RunPure::effectiveRunUser("root", "root", 0), "/root"), "");
	ATF_REQUIRE_EQ(RunPure::runUserCookieHome(RunPure::effectiveRunUser("", "alice", 1001), "/home/alice"), "");
	for (const char *h : {"", "/", "/root", "/root/", "relative", "/home/../root", "/home/x/.."})
		ATF_REQUIRE_EQ(RunPure::runUserCookieHome(dedicated, h), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(run_user_effective);
ATF_TEST_CASE_BODY(run_user_effective)
{
	// default: the operator mirrored
	auto a = RunPure::effectiveRunUser("", "alice", 1001);
	ATF_REQUIRE_EQ(a.name, std::string("alice"));
	ATF_REQUIRE(a.mirrored && !a.root && !a.dedicated);
	ATF_REQUIRE(!RunPure::runUserNeedsAccount(a));
	// root operator: the dedicated account
	auto r = RunPure::effectiveRunUser("", "root", 0);
	ATF_REQUIRE_EQ(r.name, std::string(RunPure::kDedicatedRunUser));
	ATF_REQUIRE(r.dedicated && !r.root && !r.mirrored);
	ATF_REQUIRE(RunPure::runUserNeedsAccount(r));
	// uid 0 under another name is still root
	ATF_REQUIRE(RunPure::effectiveRunUser("", "toor", 0).dedicated);
	// explicit root
	auto x = RunPure::effectiveRunUser("root", "alice", 1001);
	ATF_REQUIRE(x.root && x.name == "root" && !RunPure::runUserNeedsAccount(x));
	// a jail account
	auto w = RunPure::effectiveRunUser("www", "alice", 1001);
	ATF_REQUIRE_EQ(w.name, std::string("www"));
	ATF_REQUIRE(!w.root && !w.mirrored && !w.dedicated);
	ATF_REQUIRE(RunPure::runUserNeedsAccount(w));
	// naming the operator explicitly is the mirror
	auto m = RunPure::effectiveRunUser("alice", "alice", 1001);
	ATF_REQUIRE(m.mirrored && !RunPure::runUserNeedsAccount(m));
	// naming "root"'s operator name with uid 0 does not make a mirror
	ATF_REQUIRE(!RunPure::effectiveRunUser("root", "root", 0).mirrored);

	for (const char *ok : {"", "root", "www", "_tor", "john.doe", "app-1", "A"})
		ATF_REQUIRE_EQ(RunPure::validateRunUser(ok), std::string());
	for (const char *bad : {"1www", "-x", ".hidden", "a b", "www;id", "a/b", "ü"})
		ATF_REQUIRE(!RunPure::validateRunUser(bad).empty());
	ATF_REQUIRE(!RunPure::validateRunUser(std::string(33, 'a')).empty());
	ATF_REQUIRE_EQ(RunPure::validateRunUser(std::string(32, 'a')), std::string());
}

// 1.1.77: findContainer's choice.
ATF_TEST_CASE_WITHOUT_HEAD(choose_container);
ATF_TEST_CASE_BODY(choose_container) {
	using RunPure::chooseContainer;
	using RunPure::JailRef;
	const std::vector<JailRef> jails = {
		{3,  "web_pid100",  "/var/run/crate/0/jail-web-0a1b2c3d",     false},   // 0: root's web
		{4,  "web_pid200",  "/var/run/crate/1001/jail-web-1a1b2c3d",  false},   // 1: tenant 1001's web
		{5,  "web",         "/usr/local/bastille/jails/web/root",     false},   // 2: not a crate jail
		{6,  "db_pid300",   "/var/run/crate/1001/jail-db-2a1b2c3d",   false},   // 3: tenant's db
		{7,  "3_pid400",    "/var/run/crate/0/jail-3-3a1b2c3d",       false},   // 4: root's container "3"
		{8,  "12",          "/var/run/crate/jail-app-4a1b2c3d",       false},   // 5: legacy root path, kernel name = jid
		{9,  "old_pid500",  "/var/run/crate/0/jail-old-5a1b2c3d",     true},    // 6: dying
	};
	// root: its own web; the tenant's is not chosen by container name
	auto c = chooseContainer(jails, "web", 0);
	ATF_REQUIRE_EQ(c.index, 0);
	ATF_REQUIRE_EQ(c.matches, 1u);
	// tenant 1001: its own web
	c = chooseContainer(jails, "web", 1001);
	ATF_REQUIRE_EQ(c.index, 1);
	// root asking for the tenant's db by container name: not found ...
	c = chooseContainer(jails, "db", 0);
	ATF_REQUIRE_EQ(c.index, -1);
	ATF_REQUIRE_EQ(c.matches, 0u);
	// ... by kernel name or jid: found
	ATF_REQUIRE_EQ(chooseContainer(jails, "db_pid300", 0).index, 3);
	ATF_REQUIRE_EQ(chooseContainer(jails, "6", 0).index, 3);
	// the bastille jail is never a container, not even by kernel name or jid
	ATF_REQUIRE_EQ(chooseContainer(jails, "5", 0).index, -1);
	// "web" as an exact kernel name of a non-crate jail does not shadow root's web
	ATF_REQUIRE_EQ(chooseContainer(jails, "web", 0).index, 0);
	// "3": jid 3 is root's web, container "3" is another jail: ambiguous
	c = chooseContainer(jails, "3", 0);
	ATF_REQUIRE_EQ(c.index, -1);
	ATF_REQUIRE_EQ(c.matches, 2u);
	// "7": the jid of container "3" itself — one jail
	ATF_REQUIRE_EQ(chooseContainer(jails, "7", 0).index, 4);
	// a legacy root jail named by its jid: by kernel name / jid, and as root's "app"
	ATF_REQUIRE_EQ(chooseContainer(jails, "12", 0).index, 5);
	ATF_REQUIRE_EQ(chooseContainer(jails, "app", 0).index, 5);
	ATF_REQUIRE_EQ(chooseContainer(jails, "app", 1001).index, -1);
	// dying jails are not found by container name
	ATF_REQUIRE_EQ(chooseContainer(jails, "old", 0).index, -1);
	// two of root's own: ambiguous
	auto two = jails;
	two.push_back({10, "web_pid600", "/var/run/crate/0/jail-web-6a1b2c3d", false});
	c = chooseContainer(two, "web", 0);
	ATF_REQUIRE_EQ(c.index, -1);
	ATF_REQUIRE_EQ(c.matches, 2u);
	ATF_REQUIRE_EQ(chooseContainer(jails, "", 0).index, -1);
	// anyOwner (crated, which is root but answers for its peers): the
	// tenant's db is found by container name; two tenants' web are
	// ambiguous; non-crate and dying jails stay out
	c = chooseContainer(jails, "db", 0, true);
	ATF_REQUIRE_EQ(c.index, 3);
	ATF_REQUIRE_EQ(c.matches, 1u);
	c = chooseContainer(jails, "web", 0, true);
	ATF_REQUIRE_EQ(c.index, -1);
	ATF_REQUIRE_EQ(c.matches, 2u);
	ATF_REQUIRE_EQ(chooseContainer(jails, "old", 0, true).index, -1);
	ATF_REQUIRE_EQ(chooseContainer(jails, "web_pid200", 0, true).index, 1);
}

// 1.1.80: the jls(8) fallback reads `jls -n jid name path …`
ATF_TEST_CASE_WITHOUT_HEAD(jls_field);
ATF_TEST_CASE_BODY(jls_field)
{
	using RunPure::jlsField;
	const std::string named =
	    "jid=11 name=vnc_pid12987 path=/var/run/crate/1002/jail-vnc-5306927b host.hostname=cratevm ip4.addr=";
	ATF_REQUIRE_EQ(jlsField(named, "jid"), "11");
	ATF_REQUIRE_EQ(jlsField(named, "name"), "vnc_pid12987");
	ATF_REQUIRE_EQ(jlsField(named, "path"), "/var/run/crate/1002/jail-vnc-5306927b");
	ATF_REQUIRE_EQ(jlsField(named, "host.hostname"), "cratevm");
	ATF_REQUIRE_EQ(jlsField(named, "ip4.addr"), "");
	ATF_REQUIRE_EQ(jlsField(named, "nosuch"), "");
	// an unnamed jail: the name is its jid
	ATF_REQUIRE_EQ(jlsField("jid=5 name=5 path=/var/run/crate/0/jail-gh-2d247edb", "name"), "5");
	// a quoted value, an empty one, a key that is a prefix of another
	const std::string odd = "jid=7 name=web path=\"/jails/my web\" host.hostname=\"\" ip4.addr=10.0.0.2,10.0.0.3";
	ATF_REQUIRE_EQ(jlsField(odd, "path"), "/jails/my web");
	ATF_REQUIRE_EQ(jlsField(odd, "host.hostname"), "");
	ATF_REQUIRE_EQ(jlsField(odd, "ip4.addr"), "10.0.0.2,10.0.0.3");
	ATF_REQUIRE_EQ(jlsField(odd, "host"), "");
	ATF_REQUIRE_EQ(jlsField("", "jid"), "");
	ATF_REQUIRE_EQ(jlsField("garbage without equals", "jid"), "");
}

// 1.1.82: what the first run of bridge/netgraph modes on FreeBSD needed
ATF_TEST_CASE_WITHOUT_HEAD(net_mode_names);
ATF_TEST_CASE_BODY(net_mode_names)
{
	// the eiface is the peer on the bridge's link2 hook; a path that ends
	// in a hook has no ':' after it ("ngctl: send msg: Invalid argument")
	ATF_REQUIRE_EQ(RunPure::netgraphEifacePath("crate_br_5_0"), std::string("crate_br_5_0:link2"));
	ATF_REQUIRE(RunPure::netgraphEifacePath("crate_br_5_0").back() != ':');
	// the real `ngctl show` of that path on 14.5
	ATF_REQUIRE_EQ(RunPure::ngctlShowName(
		"  Name: ngeth0          Type: eiface          ID: 00000010   Num hooks: 1\n"
		"  Local hook      Peer name       Peer type    Peer ID         Peer hook      \n"
		"  ----------      ---------       ---------    -------         ---------      \n"
		"  ether           tbr             bridge       0000000c        link2          \n"), std::string("ngeth0"));

	// the interface's name is asked of the eiface: the reply to getifname
	ATF_REQUIRE_EQ(RunPure::ngctlIfName(
		"Rec'd response \"getifname\" (1) from \"[51]:\":\nArgs:\t\"ngeth0\"\n"), std::string("ngeth0"));
	ATF_REQUIRE_EQ(RunPure::ngctlIfName("Args:\t\"ngeth12\""), std::string("ngeth12"));
	ATF_REQUIRE_EQ(RunPure::ngctlIfName(""), std::string());
	ATF_REQUIRE_EQ(RunPure::ngctlIfName("ngctl: send msg: No such file or directory"), std::string());
	ATF_REQUIRE_EQ(RunPure::ngctlIfName("Args:\t\"ng;rm -rf\""), std::string());
	ATF_REQUIRE_EQ(RunPure::ngctlIfName("Args:\t\"\""), std::string());
	ATF_REQUIRE_EQ(RunPure::ngctlIfName("Args:\t\"ngeth0"), std::string());
	// the node of an eiface whose name was taken is <unnamed>: no name there
	ATF_REQUIRE_EQ(RunPure::ngctlShowName(
		"  Name: <unnamed>       Type: eiface          ID: 00000051   Num hooks: 1\n"), std::string());

	// static-mac: the key does not hold the epair's number
	ATF_REQUIRE_EQ(RunPure::staticMacKey("bridge", -1), std::string("epair0a"));
	ATF_REQUIRE_EQ(RunPure::staticMacKey("netgraph", -1), std::string("ngeth0"));
	ATF_REQUIRE_EQ(RunPure::staticMacKey("bridge", 0), std::string("extra0"));
	ATF_REQUIRE(RunPure::staticMacKey("bridge", 0) != RunPure::staticMacKey("bridge", 1));
	ATF_REQUIRE(RunPure::staticMacKey("bridge", 0) != RunPure::staticMacKey("bridge", -1));

	// the VLAN interface: per parent, so two interfaces may carry one id
	ATF_REQUIRE_EQ(RunPure::vlanIfaceName("epair0b", 10), std::string("epair0b.10"));
	ATF_REQUIRE(RunPure::vlanIfaceName("epair0b", 10) != RunPure::vlanIfaceName("epair1b", 10));
	ATF_REQUIRE_EQ(RunPure::vlanIfaceName("ngeth3", 4094), std::string("ngeth3.4094"));
	ATF_REQUIRE_EQ(RunPure::vlanIfaceName("epair1000b", 4094).size(), (size_t)15);   // IFNAMSIZ - 1
	ATF_REQUIRE_EQ(RunPure::vlanIfaceName("epair10000b", 4094), std::string("vlan4094"));

	// rc.conf(5): ifconfig_<name> is a shell variable
	ATF_REQUIRE_EQ(RunPure::rcConfIfaceName("epair0b"), std::string("epair0b"));
	ATF_REQUIRE_EQ(RunPure::rcConfIfaceName("epair0b.10"), std::string("epair0b_10"));
	ATF_REQUIRE_EQ(RunPure::rcConfIfaceName("a-b:c"), std::string("a_b_c"));

	// the DHCP lease check: sh built-ins and ifconfig(8), the interface as "$1"
	const auto sc = RunPure::ifaceHasInet4Script();
	ATF_REQUIRE(sc.find("/sbin/ifconfig \"$1\" inet") != std::string::npos);
	ATF_REQUIRE(sc.find("grep") == std::string::npos);
	ATF_REQUIRE(sc.find("awk") == std::string::npos);
	ATF_REQUIRE(sc.find("exit 1") != std::string::npos);
}

// 1.1.100: crate.yml's securelevel / children_max reach the jail on the
// privops path too — one resolution, one parameter list for both paths.
ATF_TEST_CASE_WITHOUT_HEAD(jail_limits);
ATF_TEST_CASE_BODY(jail_limits)
{
	// the spec wins, also over a stricter crate.yml
	ATF_REQUIRE_EQ(RunPure::effectiveJailLimit(1, 3), 1);
	ATF_REQUIRE_EQ(RunPure::effectiveJailLimit(0, 2), 0);
	// spec auto (-1): crate.yml's value
	ATF_REQUIRE_EQ(RunPure::effectiveJailLimit(-1, 2), 2);
	ATF_REQUIRE_EQ(RunPure::effectiveJailLimit(-1, 0), 0);
	// both unset: the kernel's default
	ATF_REQUIRE_EQ(RunPure::effectiveJailLimit(-1, -1), -1);
	ATF_REQUIRE_EQ(RunPure::effectiveJailLimit(-1, -7), -1);

	using V = std::vector<std::string>;
	ATF_REQUIRE(RunPure::jailLimitParams(-1, -1).empty());
	ATF_REQUIRE(RunPure::jailLimitParams(2, 0) == (V{"securelevel=2", "children.max=0"}));
	ATF_REQUIRE(RunPure::jailLimitParams(3, -1) == (V{"securelevel=3"}));
	ATF_REQUIRE(RunPure::jailLimitParams(-1, 5) == (V{"children.max=5"}));
}

// 1.1.101: `crate console NAME cmd arg...` — one argv element per word;
// the words were joined with spaces into one, which jexec(8) and
// exec_in_jail took as a single program path.
ATF_TEST_CASE_WITHOUT_HEAD(console_argv);
ATF_TEST_CASE_BODY(console_argv)
{
	using V = std::vector<std::string>;
	// no command: a login shell of the user
	ATF_REQUIRE(RunPure::consoleArgv({}, {}, "alice") == (V{"/usr/bin/login", "-f", "alice"}));
	// a command with its arguments
	ATF_REQUIRE(RunPure::consoleArgv({"/bin/ls", "/etc"}, {}, "alice") == (V{"/bin/ls", "/etc"}));
	// a word with a space stays one word
	ATF_REQUIRE(RunPure::consoleArgv({"/bin/echo", "a b"}, {}, "root") == (V{"/bin/echo", "a b"}));
	// after `--`: appended verbatim, dashes included
	ATF_REQUIRE(RunPure::consoleArgv({"/sbin/sysctl"}, {"-n", "kern.securelevel"}, "root")
	            == (V{"/sbin/sysctl", "-n", "kern.securelevel"}));
	// a command given only after `--` is the command, not login's arguments
	ATF_REQUIRE(RunPure::consoleArgv({}, {"/sbin/sysctl", "-n", "kern.hostname"}, "root")
	            == (V{"/sbin/sysctl", "-n", "kern.hostname"}));
}

// 1.1.103: how `crate stack` finds its members — by owner and container
// name, the jail directory included (a jail named by its jid).
ATF_TEST_CASE_WITHOUT_HEAD(jail_is_container);
ATF_TEST_CASE_BODY(jail_is_container)
{
	using RunPure::JailRef;
	using RunPure::jailIsContainer;
	const JailRef byName  {3, "db_pid100",  "/var/run/crate/0/jail-db-0a1b2c3d",    false};
	const JailRef byJid   {17, "17",        "/var/run/crate/0/jail-db-1a1b2c3d",    false};
	const JailRef tenant  {4, "db_pid200",  "/var/run/crate/1001/jail-db-2a1b2c3d", false};
	const JailRef mydb    {5, "mydb_pid300", "/var/run/crate/0/jail-mydb-3a1b2c3d", false};
	const JailRef foreign {6, "db",         "/usr/local/bastille/jails/db/root",    false};
	ATF_REQUIRE(jailIsContainer(byName, "db", 0));
	ATF_REQUIRE(jailIsContainer(byJid, "db", 0));        // root without crated
	ATF_REQUIRE(!jailIsContainer(tenant, "db", 0));      // another user's db
	ATF_REQUIRE(jailIsContainer(tenant, "db", 1001));
	ATF_REQUIRE(!jailIsContainer(mydb, "db", 0));        // not a substring
	ATF_REQUIRE(!jailIsContainer(foreign, "db", 0));     // not a crate jail
	ATF_REQUIRE(!jailIsContainer(byName, "", 0));
}

// 1.1.106: one healthcheck probe and the verdict rule shared by the
// start-up wait and the background monitor.
ATF_TEST_CASE_WITHOUT_HEAD(healthcheck_probe_and_verdict);
ATF_TEST_CASE_BODY(healthcheck_probe_and_verdict)
{
  using V = std::vector<std::string>;
  ATF_REQUIRE(RunPure::healthcheckArgv("pgrep -q nginx", 0) == (V{"/bin/sh", "-c", "pgrep -q nginx"}));
  // with -k: a probe that ignores TERM is killed 10 s later
  ATF_REQUIRE(RunPure::healthcheckArgv("fetch -qo /dev/null http://127.0.0.1/", 5)
              == (V{"/usr/bin/timeout", "-k", "10", "5", "/bin/sh", "-c", "fetch -qo /dev/null http://127.0.0.1/"}));
  // `retries` failures in a row are the verdict; 0 means the first failure
  ATF_REQUIRE_EQ(RunPure::healthcheckFailureLimit(3), 3u);
  ATF_REQUIRE_EQ(RunPure::healthcheckFailureLimit(1), 1u);
  ATF_REQUIRE_EQ(RunPure::healthcheckFailureLimit(0), 1u);
}

// 1.1.142: jail(8) -r reads /etc/jail.conf unless told another file; a
// jail named like an entry there was stopped as that entry
ATF_TEST_CASE_WITHOUT_HEAD(jail_remove_reads_no_jail_conf);
ATF_TEST_CASE_BODY(jail_remove_reads_no_jail_conf) {
	auto v = RunPure::jailRemoveArgv("smoke_pid42", false);
	ATF_REQUIRE_EQ(v.size(), (size_t)5);
	ATF_REQUIRE_EQ(v[0], std::string(CRATE_PATH_JAIL));
	ATF_REQUIRE_EQ(v[1], std::string("-f"));
	ATF_REQUIRE_EQ(v[2], std::string("/dev/null"));
	ATF_REQUIRE_EQ(v[3], std::string("-r"));
	ATF_REQUIRE_EQ(v[4], std::string("smoke_pid42"));
	auto f = RunPure::jailRemoveArgv("7", true);
	ATF_REQUIRE_EQ(f[1], std::string("-f"));
	ATF_REQUIRE_EQ(f[2], std::string("/dev/null"));
	ATF_REQUIRE_EQ(f[3], std::string("-R"));
	ATF_REQUIRE_EQ(f[4], std::string("7"));
}

// 1.1.174: why the command ended — what can be shown, and no more. A
// wait(2) status is made here as FreeBSD and Linux both keep it: the
// signal in the low 7 bits, the exit code in the next 8.
ATF_TEST_CASE_WITHOUT_HEAD(exit_reason_is_what_can_be_shown);
ATF_TEST_CASE_BODY(exit_reason_is_what_can_be_shown) {
  using namespace RunPure;
  auto exited = [](int code) { return code << 8; };
  auto signaled = [](int sig) { return sig; };
  ATF_REQUIRE(WIFEXITED(exited(3)) && WEXITSTATUS(exited(3)) == 3);
  ATF_REQUIRE(WIFSIGNALED(signaled(SIGKILL)) && WTERMSIG(signaled(SIGKILL)) == SIGKILL);

  ATF_REQUIRE_EQ(signalName(SIGKILL), std::string("SIGKILL"));
  ATF_REQUIRE_EQ(signalName(SIGSEGV), std::string("SIGSEGV"));
  ATF_REQUIRE_EQ(signalName(0), std::string());
  ATF_REQUIRE_EQ(signalName(127), std::string());

  const ExitEvidence none;
  ATF_REQUIRE_EQ(exitReasonOf(exited(0), none), std::string("exited normally"));
  ATF_REQUIRE_EQ(exitReasonOf(exited(126), none), std::string("exited with code 126"));
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGTERM), none), std::string("killed by SIGTERM"));
  ATF_REQUIRE_EQ(exitReasonOf(signaled(33), none), std::string("killed by signal 33"));
  // a SIGKILL with nothing to show for it is a SIGKILL: no "possible OOM"
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGKILL), none), std::string("killed by SIGKILL"));
  ATF_REQUIRE_EQ(exitReasonOf(exited(137), none), std::string("exited with code 137"));

  ATF_REQUIRE(exitWantsEvidence(signaled(SIGKILL)));
  ATF_REQUIRE(exitWantsEvidence(exited(137)));      // sh(1) and timeout(1) after a command of theirs was killed
  ATF_REQUIRE(!exitWantsEvidence(signaled(SIGTERM)));
  ATF_REQUIRE(!exitWantsEvidence(exited(0)));
  ATF_REQUIRE(!exitWantsEvidence(exited(1)));

  // the kernel's lines, as kern.msgbuf has them
  const std::string msgbuf =
    "<6>pid 900 (sh), jid 6, uid 0: exited on signal 11 (core dumped)\n"
    "<3>pid 1234 (stress), jid 7, uid 0, was killed: failed to reclaim memory\n"
    "pid 1300 (python3.11), jid 7, uid 1001, was killed: out of swap space\r\n"
    "[1234.5678] pid 1400 (sh), jid 70, uid 0, was killed: exceeded maximum CPU limit\n"
    "pid 1500 (x), jid 9), jid 7, uid 0, was killed: a thread waited too long to allocate a page\n"
    "pid 1600 (sh), jid 7, uid 0, was killed: \n"                     // no reason
    "pid 1700 (sh), jid 7, uid 0 was killed: x\n"                     // not the kernel's shape
    "pid abc (sh), jid 7, uid 0, was killed: x\n"
    "something of jid 7, uid 0, was killed: x\n"
    "em0: link state changed to UP\n";
  auto kills = kernelKillsOf(msgbuf, 7);
  ATF_REQUIRE_EQ(kills.size(), (size_t)3);
  ATF_REQUIRE_EQ(kills[0].pid, 1234u);
  ATF_REQUIRE_EQ(kills[0].comm, std::string("stress"));
  ATF_REQUIRE_EQ(kills[0].why, std::string("failed to reclaim memory"));
  ATF_REQUIRE_EQ(kills[1].pid, 1300u);
  ATF_REQUIRE_EQ(kills[1].comm, std::string("python3.11"));
  ATF_REQUIRE_EQ(kills[1].why, std::string("out of swap space"));
  // a process names itself: what it wrote of another jail is its name
  ATF_REQUIRE_EQ(kills[2].comm, std::string("x), jid 9"));
  ATF_REQUIRE(kernelKillsOf(msgbuf, 9).empty());
  auto other = kernelKillsOf(msgbuf, 70);
  ATF_REQUIRE_EQ(other.size(), (size_t)1);
  ATF_REQUIRE_EQ(other[0].why, std::string("exceeded maximum CPU limit"));
  ATF_REQUIRE(kernelKillsOf(msgbuf, 0).empty());
  ATF_REQUIRE(kernelKillsOf(msgbuf, -1).empty());
  ATF_REQUIRE(kernelKillsOf("", 7).empty());

  ExitEvidence ev;
  ev.kernelKills = {kills[0]};
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGKILL), ev),
                 std::string("killed by SIGKILL; the kernel killed pid 1234 (stress): failed to reclaim memory"));
  ATF_REQUIRE_EQ(exitReasonOf(exited(137), ev),
                 std::string("exited with code 137; the kernel killed pid 1234 (stress): failed to reclaim memory"));
  ev.kernelKills = kills;
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGKILL), ev),
                 std::string("killed by SIGKILL; the kernel killed pid 1234 (stress) and 2 more of the jail's: "
                             "failed to reclaim memory"));
  // of another end it says nothing
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGTERM), ev), std::string("killed by SIGTERM"));
  ATF_REQUIRE_EQ(exitReasonOf(exited(1), ev), std::string("exited with code 1"));

  // a sigkill rule that is reached; a deny rule kills nothing, and
  // memoryuse is in every answer of rctl -u
  const std::string rules =
    "jail:web_pid5:memoryuse:deny=536870912\n"
    "jail:web_pid5:cputime:sigkill=2\n"
    "jail:web_pid5:wallclock:sigkill=3600/jail\n";
  const std::string used = "cputime=3\ndatasize=0\nmemoryuse=536870912\nwallclock=12\nmaxproc=1\n";
  ATF_REQUIRE_EQ(sigkillRuleReached(rules, used), std::string("cputime:sigkill=2 is reached (it has used 3)"));
  ATF_REQUIRE_EQ(sigkillRuleReached(rules, "cputime=2\nmemoryuse=536870912\n"),
                 std::string("cputime:sigkill=2 is reached (it has used 2)"));
  ATF_REQUIRE_EQ(sigkillRuleReached(rules, "cputime=1\nmemoryuse=999999999999\nwallclock=12\n"), std::string());
  ATF_REQUIRE_EQ(sigkillRuleReached(rules, "wallclock=3600\ncputime=0\n"),
                 std::string("wallclock:sigkill=3600 is reached (it has used 3600)"));
  ATF_REQUIRE_EQ(sigkillRuleReached("jail:web_pid5:memoryuse:deny=1\n", used), std::string());
  ATF_REQUIRE_EQ(sigkillRuleReached(rules, ""), std::string());
  ATF_REQUIRE_EQ(sigkillRuleReached("", used), std::string());
  ATF_REQUIRE_EQ(sigkillRuleReached("jail:a:cputime:sigkill=\njail:a:cputime:sigkill=x\n:sigkill=1\nsigkill=1\n", used),
                 std::string());
  // as crated gives the rules (rctl -h)
  ATF_REQUIRE_EQ(sigkillRuleReached("jail:a:memoryuse:deny=512M\njail:a:readbps:sigkill=1M\n", "readbps=2097152\n"),
                 std::string("readbps:sigkill=1M is reached (it has used 2097152)"));

  ev = ExitEvidence();
  ev.rctlRules = rules;
  ev.rctlUsage = used;
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGKILL), ev),
                 std::string("killed by SIGKILL; the jail's rctl rule cputime:sigkill=2 is reached (it has used 3)"));
  ev.rctlUsage = "cputime=1\nmemoryuse=536870912\n";
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGKILL), ev), std::string("killed by SIGKILL"));
  // the kernel's own line comes first
  ev.rctlUsage = used;
  ev.kernelKills = {kills[1]};
  ATF_REQUIRE_EQ(exitReasonOf(signaled(SIGKILL), ev),
                 std::string("killed by SIGKILL; the kernel killed pid 1300 (python3.11): out of swap space"));
}

ATF_INIT_TEST_CASES(tcs)
{
	ATF_ADD_TEST_CASE(tcs, jail_remove_reads_no_jail_conf);   // 1.1.142
  ATF_ADD_TEST_CASE(tcs, healthcheck_probe_and_verdict);
	ATF_ADD_TEST_CASE(tcs, jail_is_container);
	ATF_ADD_TEST_CASE(tcs, console_argv);
	ATF_ADD_TEST_CASE(tcs, jail_limits);
	ATF_ADD_TEST_CASE(tcs, argsToString_empty);
	ATF_ADD_TEST_CASE(tcs, argsToString_basic);
	ATF_ADD_TEST_CASE(tcs, argsToString_quotes_special);
	ATF_ADD_TEST_CASE(tcs, envOrDefault_unset_returns_default);
	ATF_ADD_TEST_CASE(tcs, envOrDefault_set_valid);
	ATF_ADD_TEST_CASE(tcs, envOrDefault_set_garbage_returns_default);
	ATF_ADD_TEST_CASE(tcs, envOrDefault_set_empty_returns_default);
	ATF_ADD_TEST_CASE(tcs, envOrDefault_overflow_returns_default);
	ATF_ADD_TEST_CASE(tcs, cron_user_typical_accepted);
	ATF_ADD_TEST_CASE(tcs, cron_user_injection_rejected);
	ATF_ADD_TEST_CASE(tcs, crate_file_jail_name_valid);
	ATF_ADD_TEST_CASE(tcs, crate_file_jail_name_rejected);
	ATF_ADD_TEST_CASE(tcs, jail_xname_pid_suffix);
	ATF_ADD_TEST_CASE(tcs, container_name_of_jail_name);   // 1.1.70
	ATF_ADD_TEST_CASE(tcs, container_name_of_running_jail); // 1.1.70
	ATF_ADD_TEST_CASE(tcs, epair_unit_and_ip6);
	ATF_ADD_TEST_CASE(tcs, run_user_effective);
	ATF_ADD_TEST_CASE(tcs, run_user_cookie_home);
	ATF_ADD_TEST_CASE(tcs, netgraph_names);
	ATF_ADD_TEST_CASE(tcs, jail_xname_pid);
	ATF_ADD_TEST_CASE(tcs, choose_container);
	ATF_ADD_TEST_CASE(tcs, jls_field);
	ATF_ADD_TEST_CASE(tcs, net_mode_names);
  ATF_ADD_TEST_CASE(tcs, exit_reason_is_what_can_be_shown);   // 1.1.174
}
