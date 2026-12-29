// ATF unit tests for humanBytes from lib/lifecycle.cpp.
//
// Uses real LifecyclePure::humanBytes from lib/lifecycle_pure.cpp.

#include <atf-c++.hpp>
#include <cstdint>

#include "lifecycle_pure.h"

using LifecyclePure::humanBytes;

ATF_TEST_CASE_WITHOUT_HEAD(humanBytes_zero);
ATF_TEST_CASE_BODY(humanBytes_zero)
{
	ATF_REQUIRE_EQ(humanBytes(0), "0B");
}

ATF_TEST_CASE_WITHOUT_HEAD(humanBytes_bytes);
ATF_TEST_CASE_BODY(humanBytes_bytes)
{
	ATF_REQUIRE_EQ(humanBytes(1), "1B");
	ATF_REQUIRE_EQ(humanBytes(512), "512B");
	ATF_REQUIRE_EQ(humanBytes(1023), "1023B");
}

ATF_TEST_CASE_WITHOUT_HEAD(humanBytes_kilobytes);
ATF_TEST_CASE_BODY(humanBytes_kilobytes)
{
	ATF_REQUIRE_EQ(humanBytes(1024), "1.0K");
	ATF_REQUIRE_EQ(humanBytes(1536), "1.5K");
	ATF_REQUIRE_EQ(humanBytes(10240), "10.0K");
}

ATF_TEST_CASE_WITHOUT_HEAD(humanBytes_megabytes);
ATF_TEST_CASE_BODY(humanBytes_megabytes)
{
	ATF_REQUIRE_EQ(humanBytes(1048576), "1.0M");
	ATF_REQUIRE_EQ(humanBytes(1572864), "1.5M");
	ATF_REQUIRE_EQ(humanBytes(536870912), "512.0M");
}

ATF_TEST_CASE_WITHOUT_HEAD(humanBytes_gigabytes);
ATF_TEST_CASE_BODY(humanBytes_gigabytes)
{
	ATF_REQUIRE_EQ(humanBytes(1073741824ULL), "1.0G");
	ATF_REQUIRE_EQ(humanBytes(1610612736ULL), "1.5G");
	ATF_REQUIRE_EQ(humanBytes(4294967296ULL), "4.0G");
	ATF_REQUIRE_EQ(humanBytes(17179869184ULL), "16.0G");
}

ATF_TEST_CASE_WITHOUT_HEAD(humanBytes_boundary);
ATF_TEST_CASE_BODY(humanBytes_boundary)
{
	ATF_REQUIRE_EQ(humanBytes(1023), "1023B");
	ATF_REQUIRE_EQ(humanBytes(1024), "1.0K");
	ATF_REQUIRE_EQ(humanBytes(1048575), "1024.0K");
	ATF_REQUIRE_EQ(humanBytes(1048576), "1.0M");
	ATF_REQUIRE_EQ(humanBytes(1073741823), "1024.0M");
	ATF_REQUIRE_EQ(humanBytes(1073741824), "1.0G");
}

// --- 1.1.44: netstat --libxo json interface counters ---

ATF_TEST_CASE_WITHOUT_HEAD(netstat_json_iface_bytes);
ATF_TEST_CASE_BODY(netstat_json_iface_bytes) {
	const std::string doc =
	  R"({"__version":"2","statistics":{"interface":[)"
	  R"({"name":"epair3a","flags":"0x8843","mtu":1500,"network":"<Link#5>","address":"02:00:00:00:00:0a",)"
	  R"("received-packets":10,"received-errors":0,"dropped-packets":0,"received-bytes":1536,)"
	  R"("sent-packets":7,"send-errors":0,"sent-bytes":4096,"collisions":0},)"
	  R"({"name":"epair3a","network":"10.0.0.100/31","address":"10.0.0.100",)"
	  R"("received-packets":9,"received-errors":0,"dropped-packets":0,"received-bytes":1200,)"
	  R"("sent-packets":6,"send-errors":0,"sent-bytes":3000,"collisions":0}]}})";
	uint64_t in = 0, out = 0;
	// first (link-level) object wins — that is the one with the interface totals
	ATF_REQUIRE(LifecyclePure::parseNetstatIfaceBytesJson(doc, "epair3a", in, out));
	ATF_REQUIRE_EQ(in, 1536u);
	ATF_REQUIRE_EQ(out, 4096u);
	// absent interface, non-JSON, empty, truncated object -> false
	ATF_REQUIRE(!LifecyclePure::parseNetstatIfaceBytesJson(doc, "epair9a", in, out));
	ATF_REQUIRE(!LifecyclePure::parseNetstatIfaceBytesJson("Name Mtu Network", "epair3a", in, out));
	ATF_REQUIRE(!LifecyclePure::parseNetstatIfaceBytesJson("", "epair3a", in, out));
	ATF_REQUIRE(!LifecyclePure::parseNetstatIfaceBytesJson(R"({"statistics":{"interface":[{"name":"epair3a","received-bytes":5}]}})", "epair3a", in, out));
	// large counters survive
	ATF_REQUIRE(LifecyclePure::parseNetstatIfaceBytesJson(
	  R"({"statistics":{"interface":[{"name":"epair0a","received-bytes": 18446744073709551615,"sent-bytes":1}]}})",
	  "epair0a", in, out));
	ATF_REQUIRE_EQ(in, 18446744073709551615ull);
}

// 1.1.171: what rctl(8) printed, as `crate stats` reads it — root's own
// `rctl -u` / `rctl <subject>`, and crated's answer for a rootless caller,
// whose rules come as `rctl -h` prints them
ATF_TEST_CASE_WITHOUT_HEAD(rctl_output_read_for_stats);
ATF_TEST_CASE_BODY(rctl_output_read_for_stats)
{
	using namespace LifecyclePure;
	auto u = rctlUsageOf("cputime=3\nmemoryuse=268435456\nmaxproc=7\npcpu=12\r\n\nnot a line\n=5\n");
	ATF_REQUIRE_EQ(u.size(), (size_t)4);
	ATF_REQUIRE_EQ(u["memoryuse"], std::string("268435456"));
	ATF_REQUIRE_EQ(u["pcpu"], std::string("12"));
	ATF_REQUIRE(rctlUsageOf("").empty());

	auto l = rctlLimitsOf("jail:web_pid12:memoryuse:deny=536870912\n"
	                      "jail:web_pid12:maxproc:deny=100\n"
	                      "jail:web_pid12:pcpu:deny=50/jail\n"
	                      "junk\njail:web_pid12:openfiles\n");
	ATF_REQUIRE_EQ(l.size(), (size_t)3);
	ATF_REQUIRE_EQ(l["memoryuse"], std::string("536870912"));
	ATF_REQUIRE_EQ(l["pcpu"], std::string("50"));          // without "/jail"
	// as `rctl -h` prints them
	l = rctlLimitsOf("jail:web_pid12:memoryuse:deny=512M\njail:web_pid12:maxproc:deny=100\n");
	ATF_REQUIRE_EQ(l["memoryuse"], std::string("512M"));
	// several rules on one resource: the deny rule is the limit, wherever it is
	l = rctlLimitsOf("jail:a:memoryuse:log=1G\njail:a:memoryuse:deny=2G\njail:a:memoryuse:devctl=3G\n");
	ATF_REQUIRE_EQ(l["memoryuse"], std::string("2G"));
	l = rctlLimitsOf("jail:a:memoryuse:log=1G\njail:a:memoryuse:devctl=3G\n");
	ATF_REQUIRE_EQ(l["memoryuse"], std::string("3G"));     // none denies: the last

	uint64_t n = 0;
	ATF_REQUIRE(rctlAmount("0", n) && n == 0);
	ATF_REQUIRE(rctlAmount("536870912", n) && n == 536870912ULL);
	ATF_REQUIRE(rctlAmount("512M", n) && n == 536870912ULL);
	ATF_REQUIRE(rctlAmount("977K", n) && n == 977ULL * 1024);
	ATF_REQUIRE(rctlAmount("1.5G", n) && n == 1610612736ULL);
	ATF_REQUIRE(rctlAmount("2g", n) && n == 2ULL << 30);
	ATF_REQUIRE(rctlAmount("1T", n) && n == 1ULL << 40);
	ATF_REQUIRE(rctlAmount("15E", n) && n == 15ULL << 60);
	ATF_REQUIRE(rctlAmount("18446744073709551615", n) && n == UINT64_MAX);
	for (const char *bad : {"", "M", "-1", "1.5", "1.G", ".5G", "1 G", "12MB", "1e3", "0x10",
	                        "16E", "18446744073709551616", "99999999999999999999G", "512M\n"}) {
		n = 7;
		ATF_REQUIRE(!rctlAmount(bad, n));
		ATF_REQUIRE_EQ(n, (uint64_t)7);        // left as it was
	}

	ATF_REQUIRE_EQ(rctlPercent("268435456", "536870912"), 50);
	ATF_REQUIRE_EQ(rctlPercent("268435456", "512M"), 50);
	ATF_REQUIRE_EQ(rctlPercent("7", "100"), 7);
	ATF_REQUIRE_EQ(rctlPercent("0", "100"), 0);
	ATF_REQUIRE_EQ(rctlPercent("150", "100"), 150);        // over: said as it is
	ATF_REQUIRE_EQ(rctlPercent("7", "0"), -1);
	ATF_REQUIRE_EQ(rctlPercent("", "100"), -1);
	ATF_REQUIRE_EQ(rctlPercent("7", "lots"), -1);
	ATF_REQUIRE_EQ(rctlPercent("18446744073709551615", "1"), 1000000);   // capped, no overflow

	// 1.1.175: the percentage is of the limit, not of what rctl -h makes
	// of it: 1127000000 is "1.0G" there, and 1100000000 of it read as 102%
	ATF_REQUIRE_EQ(rctlPercent("1100000000", "1127000000"), 97);
	ATF_REQUIRE_EQ(rctlPercent("1100000000", "1.0G"), 102);
	// and a limit in a column reads as the use beside it does, whichever
	// way it came
	ATF_REQUIRE_EQ(limitBytes("536870912"), std::string("512.0M"));
	ATF_REQUIRE_EQ(limitBytes("512M"), std::string("512.0M"));
	ATF_REQUIRE_EQ(limitBytes("1127000000"), std::string("1.0G"));
	ATF_REQUIRE_EQ(limitBytes("17179869184"), std::string("16.0G"));
	ATF_REQUIRE_EQ(limitBytes("100"), std::string("100B"));
	ATF_REQUIRE_EQ(limitBytes("lots"), std::string("lots"));
	ATF_REQUIRE_EQ(limitBytes(""), std::string());
}

// 1.1.172: the table of `netstat -I <iface> -b -n`, by the header's columns
ATF_TEST_CASE_WITHOUT_HEAD(netstat_table_iface_bytes);
ATF_TEST_CASE_BODY(netstat_table_iface_bytes)
{
	using LifecyclePure::parseNetstatIfaceBytesTable;
	uint64_t in = 7, out = 7;
	// FreeBSD: Idrop is between Ierrs and Ibytes
	ATF_REQUIRE(parseNetstatIfaceBytesTable(
	    "Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll\n"
	    "epair0a 1500 <Link#5>     02:c3:7e:11:22:0a      120     0     3      45210     7400     0   10590617     0\n"
	    "epair0a    - 10.0.0.0/30  10.0.0.1                 0     -     -          0        0     -          0     -\n",
	    in, out));
	ATF_REQUIRE_EQ(in, (uint64_t)45210);
	ATF_REQUIRE_EQ(out, (uint64_t)10590617);
	// a table without Idrop: by the header all the same
	ATF_REQUIRE(parseNetstatIfaceBytesTable(
	    "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\n"
	    "em0 1500 <Link#1> 00:11:22:33:44:55 10 0 1000 20 0 2000 0\n", in, out));
	ATF_REQUIRE_EQ(in, (uint64_t)1000);
	ATF_REQUIRE_EQ(out, (uint64_t)2000);
	in = out = 7;
	// no header, no line, a line short of a column, a counter that is no number
	ATF_REQUIRE(!parseNetstatIfaceBytesTable("", in, out));
	ATF_REQUIRE(!parseNetstatIfaceBytesTable("netstat: interface epair9a not found\n", in, out));
	ATF_REQUIRE(!parseNetstatIfaceBytesTable(
	    "Name Mtu Network Address Ipkts Ierrs Idrop Ibytes Opkts Oerrs Obytes Coll\n", in, out));
	ATF_REQUIRE(!parseNetstatIfaceBytesTable(
	    "Name Mtu Network Address Ipkts Ierrs Idrop Ibytes Opkts Oerrs Obytes Coll\n"
	    "epair0a 1500 <Link#5> 120 0 3 45210 7400 0 10590617 0\n", in, out));
	ATF_REQUIRE(!parseNetstatIfaceBytesTable(
	    "Name Mtu Network Address Ipkts Ierrs Idrop Ibytes Opkts Oerrs Obytes Coll\n"
	    "epair0a 1500 <Link#5> 02:c3:7e:11:22:0a 120 0 3 - 7400 0 10590617 0\n", in, out));
	ATF_REQUIRE_EQ(in, (uint64_t)7);
	ATF_REQUIRE_EQ(out, (uint64_t)7);
}

ATF_INIT_TEST_CASES(tcs)
{
	ATF_ADD_TEST_CASE(tcs, humanBytes_zero);
	ATF_ADD_TEST_CASE(tcs, humanBytes_bytes);
	ATF_ADD_TEST_CASE(tcs, humanBytes_kilobytes);
	ATF_ADD_TEST_CASE(tcs, humanBytes_megabytes);
	ATF_ADD_TEST_CASE(tcs, humanBytes_gigabytes);
	ATF_ADD_TEST_CASE(tcs, humanBytes_boundary);
	ATF_ADD_TEST_CASE(tcs, netstat_json_iface_bytes);
	ATF_ADD_TEST_CASE(tcs, rctl_output_read_for_stats);
	ATF_ADD_TEST_CASE(tcs, netstat_table_iface_bytes);
}
