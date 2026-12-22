// ATF unit tests for pure helpers from lib/stack.cpp.
//
// Uses real StackPure:: symbols from lib/stack_pure.cpp.

#include <atf-c++.hpp>
#include <map>
#include <string>
#include <vector>

#include "stack_pure.h"
#include "err.h"

using StackPure::ipFromCidr;
using StackPure::buildHostsEntries;
using StackPure::topoSort;
using StackPure::validateStackName;
using StackPure::validateStackIp;
using StackEntry = StackPure::StackEntry;

static int indexOf(const std::vector<StackEntry> &v, const std::string &name) {
	for (size_t i = 0; i < v.size(); i++)
		if (v[i].name == name) return (int)i;
	return -1;
}

ATF_TEST_CASE_WITHOUT_HEAD(ipFromCidr_with_prefix);
ATF_TEST_CASE_BODY(ipFromCidr_with_prefix)
{
	ATF_REQUIRE_EQ(ipFromCidr("192.168.1.50/24"), "192.168.1.50");
	ATF_REQUIRE_EQ(ipFromCidr("10.0.0.1/8"), "10.0.0.1");
}

ATF_TEST_CASE_WITHOUT_HEAD(ipFromCidr_without_prefix);
ATF_TEST_CASE_BODY(ipFromCidr_without_prefix)
{
	ATF_REQUIRE_EQ(ipFromCidr("192.168.1.50"), "192.168.1.50");
}

ATF_TEST_CASE_WITHOUT_HEAD(ipFromCidr_empty);
ATF_TEST_CASE_BODY(ipFromCidr_empty)
{
	ATF_REQUIRE_EQ(ipFromCidr(""), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(ipFromCidr_ipv6);
ATF_TEST_CASE_BODY(ipFromCidr_ipv6)
{
	ATF_REQUIRE_EQ(ipFromCidr("fd00::1/64"), "fd00::1");
}

ATF_TEST_CASE_WITHOUT_HEAD(buildHosts_empty);
ATF_TEST_CASE_BODY(buildHosts_empty)
{
	ATF_REQUIRE_EQ(buildHostsEntries({}), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(buildHosts_single);
ATF_TEST_CASE_BODY(buildHosts_single)
{
	ATF_REQUIRE_EQ(buildHostsEntries({{"web", "10.0.0.10"}}), "10.0.0.10 web\n");
}

ATF_TEST_CASE_WITHOUT_HEAD(buildHosts_sorted_by_name);
ATF_TEST_CASE_BODY(buildHosts_sorted_by_name)
{
	std::map<std::string, std::string> m = {
		{"web", "10.0.0.30"},
		{"db",  "10.0.0.20"},
		{"app", "10.0.0.10"},
	};
	auto out = buildHostsEntries(m);
	ATF_REQUIRE_EQ(out,
		"10.0.0.10 app\n"
		"10.0.0.20 db\n"
		"10.0.0.30 web\n");
}

// ===================================================================
// 1.1.25: validateStackName / validateStackIp — the fields that reach a
// root-run `sh -c` fragment (hosts/resolv.conf injection) and the
// `dns-<network>` root-managed config dir.
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(validateStackName_typical_accepted);
ATF_TEST_CASE_BODY(validateStackName_typical_accepted)
{
	ATF_REQUIRE_EQ(validateStackName("web"), "");
	ATF_REQUIRE_EQ(validateStackName("db-primary"), "");
	ATF_REQUIRE_EQ(validateStackName("app.internal_1"), "");
	ATF_REQUIRE_EQ(validateStackName("a..b"), "");   // one component, no '/'
}

ATF_TEST_CASE_WITHOUT_HEAD(validateStackName_injection_rejected);
ATF_TEST_CASE_BODY(validateStackName_injection_rejected)
{
	// Closes the single-quoted printf and runs a command as root.
	ATF_REQUIRE(!validateStackName("x';touch /tmp/pwned;'").empty());
	ATF_REQUIRE(!validateStackName("x\"y").empty());
	ATF_REQUIRE(!validateStackName("x`id`").empty());
	ATF_REQUIRE(!validateStackName("x$(id)").empty());
	ATF_REQUIRE(!validateStackName("x\\y").empty());
	ATF_REQUIRE(!validateStackName("x\ny").empty());
	ATF_REQUIRE(!validateStackName("x y").empty());
	// Path traversal out of the dns-<name> config dir.
	ATF_REQUIRE(!validateStackName("../../../etc/cron.d").empty());
	ATF_REQUIRE(!validateStackName("a/b").empty());
	ATF_REQUIRE(!validateStackName("..").empty());
	ATF_REQUIRE(!validateStackName(".").empty());
	ATF_REQUIRE(!validateStackName("").empty());
	ATF_REQUIRE(!validateStackName("-leading").empty());
	ATF_REQUIRE(!validateStackName(std::string(129, 'a')).empty());   // 1.1.45: cap is NameLimits::kJailName
}

ATF_TEST_CASE_WITHOUT_HEAD(validateStackIp_typical_accepted);
ATF_TEST_CASE_BODY(validateStackIp_typical_accepted)
{
	ATF_REQUIRE_EQ(validateStackIp("10.0.0.5"), "");
	ATF_REQUIRE_EQ(validateStackIp("10.0.0.5/24"), "");      // CIDR tolerated
	ATF_REQUIRE_EQ(validateStackIp("fd00::1"), "");
	ATF_REQUIRE_EQ(validateStackIp("fd00::1/64"), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(validateStackIp_injection_rejected);
ATF_TEST_CASE_BODY(validateStackIp_injection_rejected)
{
	ATF_REQUIRE(!validateStackIp("1.1.1.1'; reboot;'").empty());
	ATF_REQUIRE(!validateStackIp("1.1.1.1\n").empty());
	ATF_REQUIRE(!validateStackIp("1.1.1.1 evil").empty());
	ATF_REQUIRE(!validateStackIp("256.0.0.1").empty());   // charset ok, inet_pton fails
	ATF_REQUIRE(!validateStackIp("not-an-ip").empty());
	ATF_REQUIRE(!validateStackIp("").empty());
	// 1.1.27: the CIDR suffix is validated too — 1.1.25 only checked the
	// address part, so these all passed (shell-inert, but garbage for
	// /etc/hosts).
	ATF_REQUIRE(!validateStackIp("10.0.0.5/999").empty());
	ATF_REQUIRE(!validateStackIp("10.0.0.5/33").empty());
	ATF_REQUIRE(!validateStackIp("10.0.0.5/abc").empty());
	ATF_REQUIRE(!validateStackIp("10.0.0.5/").empty());
	ATF_REQUIRE(!validateStackIp("fd00::1/129").empty());
	ATF_REQUIRE_EQ(validateStackIp("10.0.0.5/32"), "");
	ATF_REQUIRE_EQ(validateStackIp("10.0.0.5/0"), "");
	ATF_REQUIRE_EQ(validateStackIp("fd00::1/128"), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_empty);
ATF_TEST_CASE_BODY(topoSort_empty)
{
	auto out = topoSort<StackEntry>({});
	ATF_REQUIRE_EQ(out.size(), 0u);
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_no_deps);
ATF_TEST_CASE_BODY(topoSort_no_deps)
{
	std::vector<StackEntry> in = { {"a", {}}, {"b", {}}, {"c", {}} };
	auto out = topoSort(in);
	ATF_REQUIRE_EQ(out.size(), 3u);
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_linear_chain);
ATF_TEST_CASE_BODY(topoSort_linear_chain)
{
	std::vector<StackEntry> in = {
		{"web", {"app"}},
		{"app", {"db"}},
		{"db",  {}},
	};
	auto out = topoSort(in);
	ATF_REQUIRE_EQ(out.size(), 3u);
	ATF_REQUIRE(indexOf(out, "db")  < indexOf(out, "app"));
	ATF_REQUIRE(indexOf(out, "app") < indexOf(out, "web"));
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_diamond);
ATF_TEST_CASE_BODY(topoSort_diamond)
{
	std::vector<StackEntry> in = {
		{"web",   {"app", "cache"}},
		{"app",   {"db"}},
		{"cache", {"db"}},
		{"db",    {}},
	};
	auto out = topoSort(in);
	ATF_REQUIRE_EQ(out.size(), 4u);
	int db = indexOf(out, "db");
	int app = indexOf(out, "app");
	int cache = indexOf(out, "cache");
	int web = indexOf(out, "web");
	ATF_REQUIRE(db < app);
	ATF_REQUIRE(db < cache);
	ATF_REQUIRE(app < web);
	ATF_REQUIRE(cache < web);
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_cycle_throws);
ATF_TEST_CASE_BODY(topoSort_cycle_throws)
{
	std::vector<StackEntry> in = {
		{"a", {"b"}},
		{"b", {"a"}},
	};
	ATF_REQUIRE_THROW(Exception, topoSort(in));
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_self_cycle_throws);
ATF_TEST_CASE_BODY(topoSort_self_cycle_throws)
{
	std::vector<StackEntry> in = {{"a", {"a"}}};
	ATF_REQUIRE_THROW(Exception, topoSort(in));
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_unknown_dep_throws);
ATF_TEST_CASE_BODY(topoSort_unknown_dep_throws)
{
	std::vector<StackEntry> in = {{"a", {"ghost"}}};
	ATF_REQUIRE_THROW(Exception, topoSort(in));
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_duplicate_name_throws);
ATF_TEST_CASE_BODY(topoSort_duplicate_name_throws)
{
	std::vector<StackEntry> in = { {"a", {}}, {"a", {}} };
	ATF_REQUIRE_THROW(Exception, topoSort(in));
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_three_node_cycle_throws);
ATF_TEST_CASE_BODY(topoSort_three_node_cycle_throws)
{
	std::vector<StackEntry> in = {
		{"a", {"c"}},
		{"b", {"a"}},
		{"c", {"b"}},
	};
	ATF_REQUIRE_THROW(Exception, topoSort(in));
}

ATF_TEST_CASE_WITHOUT_HEAD(topoSort_disconnected_components);
ATF_TEST_CASE_BODY(topoSort_disconnected_components)
{
	std::vector<StackEntry> in = {
		{"a", {"b"}},
		{"b", {}},
		{"x", {"y"}},
		{"y", {}},
	};
	auto out = topoSort(in);
	ATF_REQUIRE_EQ(out.size(), 4u);
	ATF_REQUIRE(indexOf(out, "b") < indexOf(out, "a"));
	ATF_REQUIRE(indexOf(out, "y") < indexOf(out, "x"));
}

// --- 1.1.45: exact jail matching + network_policy rule numbering ---

ATF_TEST_CASE_WITHOUT_HEAD(jail_name_matches_container_exactly);
ATF_TEST_CASE_BODY(jail_name_matches_container_exactly) {
	ATF_REQUIRE(StackPure::jailNameMatchesContainer("db_pid4242", "db"));
	ATF_REQUIRE(StackPure::jailNameMatchesContainer("my.app-2_pid1", "my.app-2"));
	// the substring bug: container "db" must NOT match jail "mydb_pid…"
	ATF_REQUIRE(!StackPure::jailNameMatchesContainer("mydb_pid4242", "db"));
	ATF_REQUIRE(!StackPure::jailNameMatchesContainer("db2_pid4242", "db"));
	ATF_REQUIRE(!StackPure::jailNameMatchesContainer("db_pid", "db"));
	ATF_REQUIRE(!StackPure::jailNameMatchesContainer("db_pid12x", "db"));
	ATF_REQUIRE(!StackPure::jailNameMatchesContainer("db", "db"));
	ATF_REQUIRE(!StackPure::jailNameMatchesContainer("db_pid1", ""));
}

ATF_TEST_CASE_WITHOUT_HEAD(policy_rule_numbers_and_free_slot);
ATF_TEST_CASE_BODY(policy_rule_numbers_and_free_slot) {
	const std::string listing =
	  "00100 allow ip from any to any via lo0\n"
	  "30000 deny tcp from 10.99.0.2 to 10.99.0.3 5432 via bridge99\n"
	  "30001 deny ip from 10.99.0.2 to any via bridge99\n"
	  "40050 deny ip from 10.88.0.5 to any via bridge88\n"
	  "40150 deny ip from 10.99.0.9 to any via bridge99\n"
	  "50002 allow ip from any to any via epair1a\n"
	  "65535 deny ip from any to any\n"
	  "garbage line\n";
	auto nums = StackPure::ipfwRuleNumbers(listing);
	ATF_REQUIRE_EQ(nums.size(), 7u);
	ATF_REQUIRE_EQ(nums[0], 100u);
	ATF_REQUIRE_EQ(nums[1], 30000u);
	ATF_REQUIRE_EQ(nums[6], 65535u);
	// 1.1.148: from 40000, clear of crated's isolation; blocks 40000 and
	// 40100 are taken -> 40200
	ATF_REQUIRE_EQ(StackPure::freePolicySlot(nums), 40200u);
	// empty host -> first block
	ATF_REQUIRE_EQ(StackPure::freePolicySlot({}), 40000u);
	// full range -> 0
	std::vector<unsigned> full;
	for (unsigned b = 40000; b < 50000; b += 100) full.push_back(b + 7);
	ATF_REQUIRE_EQ(StackPure::freePolicySlot(full), 0u);
	// width 0 / inverted range -> 0
	ATF_REQUIRE_EQ(StackPure::freePolicySlot({}, 30000, 39999, 0), 0u);
	ATF_REQUIRE_EQ(StackPure::freePolicySlot({}, 40000, 39999), 0u);
	// 1.1.148: a block as wide as the policy
	ATF_REQUIRE_EQ(StackPure::policyBlockWidth(0), 100u);
	ATF_REQUIRE_EQ(StackPure::policyBlockWidth(100), 100u);
	ATF_REQUIRE_EQ(StackPure::policyBlockWidth(101), 200u);
	ATF_REQUIRE_EQ(StackPure::policyBlockWidth(10000), 10000u);
	ATF_REQUIRE_EQ(StackPure::policyBlockWidth(10001), 0u);
	ATF_REQUIRE_EQ(StackPure::freePolicySlot(nums, 40000, 49999, StackPure::policyBlockWidth(150)), 40200u);
	ATF_REQUIRE_EQ(StackPure::freePolicySlot({}, 40000, 49999, 10000), 40000u);
	// rules for one bridge only, within the policy range (and the one before
	// 1.1.148), whole-token match
	auto br99 = StackPure::policyRulesForBridge(listing, "bridge99");
	ATF_REQUIRE_EQ(br99.size(), 3u);
	ATF_REQUIRE_EQ(br99[0], 30000u);
	ATF_REQUIRE_EQ(br99[1], 30001u);
	ATF_REQUIRE_EQ(br99[2], 40150u);
	ATF_REQUIRE_EQ(StackPure::policyRulesForBridge(listing, "bridge9").size(), 0u);   // not bridge99
	ATF_REQUIRE_EQ(StackPure::policyRulesForBridge(listing, "epair1a").size(), 0u);   // outside 30000..49999
	ATF_REQUIRE_EQ(StackPure::policyRulesForBridge(listing, "").size(), 0u);
}

ATF_TEST_CASE_WITHOUT_HEAD(stack_name_limit_matches_jail_name_limit);
ATF_TEST_CASE_BODY(stack_name_limit_matches_jail_name_limit) {
	ATF_REQUIRE_EQ(StackPure::validateStackName(std::string(128, 'a')), std::string());
	ATF_REQUIRE(!StackPure::validateStackName(std::string(129, 'a')).empty());
}

// ---- 1.1.68: what `stack up` injects into a member spec ----

ATF_TEST_CASE_WITHOUT_HEAD(hosts_command_text_and_guard);
ATF_TEST_CASE_BODY(hosts_command_text_and_guard) {
	std::string err;
	ATF_REQUIRE_EQ(StackPure::hostsCommand({}, err), "");
	ATF_REQUIRE(err.empty());
	auto cmd = StackPure::hostsCommand({{"webapp", "10.99.0.101"}, {"postgres", "10.99.0.100"}}, err);
	ATF_REQUIRE(err.empty());
	// sorted by name (std::map), one printf, appended to /etc/hosts
	ATF_REQUIRE_EQ(cmd, "printf '\\n# crate stack containers\\n10.99.0.100 postgres\\n10.99.0.101 webapp\\n' >> /etc/hosts");
	// the sink-guard: a name or address that could close the quote is refused
	ATF_REQUIRE_EQ(StackPure::hostsCommand({{"a'b", "10.0.0.1"}}, err), "");
	ATF_REQUIRE(err.find("a'b") != std::string::npos);
	ATF_REQUIRE_EQ(StackPure::hostsCommand({{"ok", "10.0.0.1; rm -rf /"}}, err), "");
	ATF_REQUIRE(err.find("address") != std::string::npos);
	// a CIDR is still a valid value for the guard (validateStackIp allows /prefix)
	ATF_REQUIRE(!StackPure::hostsCommand({{"ok", "10.0.0.1/24"}}, err).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(dns_command_text_and_guard);
ATF_TEST_CASE_BODY(dns_command_text_and_guard) {
	std::string err;
	ATF_REQUIRE_EQ(StackPure::dnsCommand("10.99.0.1", err), "printf 'nameserver 10.99.0.1\\n' > /etc/resolv.conf");
	ATF_REQUIRE(err.empty());
	ATF_REQUIRE_EQ(StackPure::dnsCommand("10.99.0.1'; reboot; '", err), "");
	ATF_REQUIRE(!err.empty());
	ATF_REQUIRE_EQ(StackPure::dnsCommand("", err), "");
	ATF_REQUIRE(!err.empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(pool_cidr_prefix_from_first_subnet);
ATF_TEST_CASE_BODY(pool_cidr_prefix_from_first_subnet) {
	ATF_REQUIRE_EQ(StackPure::poolCidr("10.99.0.100", {"10.99.0.0/24"}), "10.99.0.100/24");
	ATF_REQUIRE_EQ(StackPure::poolCidr("10.99.0.100", {"", "10.99.0.0/16", "10.98.0.0/24"}), "10.99.0.100/16");
	ATF_REQUIRE_EQ(StackPure::poolCidr("10.99.0.100", {}), "10.99.0.100/24");          // the historical default
	ATF_REQUIRE_EQ(StackPure::poolCidr("10.99.0.100", {"nonsense"}), "10.99.0.100/24");  // no '/': skipped
	ATF_REQUIRE_EQ(StackPure::poolCidr("10.99.0.100", {"10.0.0.0/"}), "10.99.0.100/24");  // empty prefix: skipped
}

ATF_TEST_CASE_WITHOUT_HEAD(template_candidates_name_and_path);
ATF_TEST_CASE_BODY(template_candidates_name_and_path) {
	// a bare name: the two template directories, then next to the stack file
	auto c = StackPure::templateCandidates("web-base", "/srv/stacks", "/home/alice");
	ATF_REQUIRE_EQ(c.size(), 3u);
	ATF_REQUIRE_EQ(c[0], "/home/alice/.config/crate/templates/web-base.yml");
	ATF_REQUIRE_EQ(c[1], "/usr/local/share/crate/templates/web-base.yml");
	ATF_REQUIRE_EQ(c[2], "/srv/stacks/web-base.yml");
	// no home: the user directory is skipped
	c = StackPure::templateCandidates("web-base", "/srv/stacks/", "");
	ATF_REQUIRE_EQ(c.size(), 2u);
	ATF_REQUIRE_EQ(c[1], "/srv/stacks/web-base.yml");
	// a relative path: relative to the stack file first, then as given (the pre-1.1.68 behaviour)
	c = StackPure::templateCandidates("templates/privacy.yml", "/srv/stacks", "/home/alice");
	ATF_REQUIRE_EQ(c.size(), 2u);
	ATF_REQUIRE_EQ(c[0], "/srv/stacks/templates/privacy.yml");
	ATF_REQUIRE_EQ(c[1], "templates/privacy.yml");
	// a ".yml" name without a slash is a path too
	c = StackPure::templateCandidates("base.yaml", "/srv/stacks", "/home/alice");
	ATF_REQUIRE_EQ(c.size(), 2u);
	ATF_REQUIRE_EQ(c[0], "/srv/stacks/base.yaml");
	// absolute: taken as is
	c = StackPure::templateCandidates("/etc/crate/t.yml", "/srv/stacks", "/home/alice");
	ATF_REQUIRE_EQ(c.size(), 1u);
	ATF_REQUIRE_EQ(c[0], "/etc/crate/t.yml");
	// empty stack dir (stack file in the cwd): the path alone, once
	c = StackPure::templateCandidates("t.yml", "", "/home/alice");
	ATF_REQUIRE_EQ(c.size(), 1u);
	ATF_REQUIRE_EQ(c[0], "t.yml");
	ATF_REQUIRE(StackPure::templateCandidates("", "/srv", "/home/alice").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(pool_only_for_bridge_members_on_the_stack_bridge);
ATF_TEST_CASE_BODY(pool_only_for_bridge_members_on_the_stack_bridge) {
	// 1.1.70: the cases 1.1.68 got wrong — a NAT member was handed an
	// address that Spec::validate then refused, and `stack up` stopped.
	ATF_REQUIRE(!StackPure::poolEligible("nat", "", "bridge10", false));
	ATF_REQUIRE(!StackPure::poolEligible("nat", "bridge10", "bridge10", false));   // a bridge field does not make NAT a bridge member
	ATF_REQUIRE(!StackPure::poolEligible("", "", "bridge10", false));              // no net option at all
	// on the stack's bridge, addressing left to the stack
	ATF_REQUIRE(StackPure::poolEligible("bridge", "bridge10", "bridge10", false));
	ATF_REQUIRE(StackPure::poolEligible("auto", "bridge10", "bridge10", false));
	// another bridge, or none named (auto falls back to the host default bridge)
	ATF_REQUIRE(!StackPure::poolEligible("bridge", "bridge11", "bridge10", false));
	ATF_REQUIRE(!StackPure::poolEligible("auto", "", "bridge10", false));
	ATF_REQUIRE(!StackPure::poolEligible("bridge", "", "", false));
	// the member's own options/net/ip — a static address, dhcp or none — wins
	ATF_REQUIRE(!StackPure::poolEligible("bridge", "bridge10", "bridge10", true));
	// modes whose interface is not on a bridge
	ATF_REQUIRE(!StackPure::poolEligible("passthrough", "bridge10", "bridge10", false));
	ATF_REQUIRE(!StackPure::poolEligible("netgraph", "bridge10", "bridge10", false));
}

// 1.1.104: a stack member's lease name, and back
ATF_TEST_CASE_WITHOUT_HEAD(stack_lease_names);
ATF_TEST_CASE_BODY(stack_lease_names)
{
	ATF_REQUIRE_EQ(StackPure::leasePrefix("0a1b2c3d"), std::string("stack.0a1b2c3d."));
	ATF_REQUIRE_EQ(StackPure::leaseName("0a1b2c3d", "my.db"), std::string("stack.0a1b2c3d.my.db"));
	std::string m;
	ATF_REQUIRE(StackPure::leaseMember("stack.0a1b2c3d.my.db", m));
	ATF_REQUIRE_EQ(m, std::string("my.db"));
	ATF_REQUIRE(!StackPure::leaseMember("jail-db-0a1b2c3d", m));
	ATF_REQUIRE(!StackPure::leaseMember("stack.", m));
	ATF_REQUIRE(!StackPure::leaseMember("stack.0a1b2c3d.", m));
	ATF_REQUIRE(!StackPure::leaseMember("stack..db", m));
	ATF_REQUIRE(!StackPure::leaseMember("stack.xyz.db", m));   // not hex
}

ATF_INIT_TEST_CASES(tcs)
{
	ATF_ADD_TEST_CASE(tcs, stack_lease_names);
	ATF_ADD_TEST_CASE(tcs, pool_only_for_bridge_members_on_the_stack_bridge);
	ATF_ADD_TEST_CASE(tcs, hosts_command_text_and_guard);
	ATF_ADD_TEST_CASE(tcs, dns_command_text_and_guard);
	ATF_ADD_TEST_CASE(tcs, pool_cidr_prefix_from_first_subnet);
	ATF_ADD_TEST_CASE(tcs, template_candidates_name_and_path);
	ATF_ADD_TEST_CASE(tcs, ipFromCidr_with_prefix);
	ATF_ADD_TEST_CASE(tcs, ipFromCidr_without_prefix);
	ATF_ADD_TEST_CASE(tcs, ipFromCidr_empty);
	ATF_ADD_TEST_CASE(tcs, ipFromCidr_ipv6);
	ATF_ADD_TEST_CASE(tcs, buildHosts_empty);
	ATF_ADD_TEST_CASE(tcs, buildHosts_single);
	ATF_ADD_TEST_CASE(tcs, buildHosts_sorted_by_name);
	ATF_ADD_TEST_CASE(tcs, topoSort_empty);
	ATF_ADD_TEST_CASE(tcs, topoSort_no_deps);
	ATF_ADD_TEST_CASE(tcs, topoSort_linear_chain);
	ATF_ADD_TEST_CASE(tcs, topoSort_diamond);
	ATF_ADD_TEST_CASE(tcs, topoSort_cycle_throws);
	ATF_ADD_TEST_CASE(tcs, topoSort_self_cycle_throws);
	ATF_ADD_TEST_CASE(tcs, topoSort_unknown_dep_throws);
	ATF_ADD_TEST_CASE(tcs, topoSort_duplicate_name_throws);
	ATF_ADD_TEST_CASE(tcs, topoSort_three_node_cycle_throws);
	ATF_ADD_TEST_CASE(tcs, topoSort_disconnected_components);
	ATF_ADD_TEST_CASE(tcs, validateStackName_typical_accepted);
	ATF_ADD_TEST_CASE(tcs, validateStackName_injection_rejected);
	ATF_ADD_TEST_CASE(tcs, validateStackIp_typical_accepted);
	ATF_ADD_TEST_CASE(tcs, validateStackIp_injection_rejected);
	ATF_ADD_TEST_CASE(tcs, jail_name_matches_container_exactly);
	ATF_ADD_TEST_CASE(tcs, policy_rule_numbers_and_free_slot);
	ATF_ADD_TEST_CASE(tcs, stack_name_limit_matches_jail_name_limit);
}
