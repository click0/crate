// ATF unit tests for lib/util.cpp pure helpers.
//
// Uses real Util:: symbols from lib/util_pure.cpp.
//
// Build (one command, wrapped — no trailing backslashes, -Wcomment):
//   c++ -std=c++17 -Ilib -o tests/unit/util_test
//       tests/unit/util_test.cpp lib/util_pure.cpp lib/err.cpp
//       -L/usr/local/lib -latf-c++ -latf-c
//
// Run:
//   cd tests && kyua test

#include <atf-c++.hpp>
#include <cstdint>
#include <string>
#include <vector>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <cstdio>
#include <cstring>
#include <unistd.h>

#include "util.h"

// ===================================================================
// Tests: Util::filePathToBareName
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(filePathToBareName_full_path);
ATF_TEST_CASE_BODY(filePathToBareName_full_path)
{
	ATF_REQUIRE_EQ(Util::filePathToBareName("/usr/local/etc/crate/foo.yml"), "foo");
}

ATF_TEST_CASE_WITHOUT_HEAD(filePathToBareName_no_dir);
ATF_TEST_CASE_BODY(filePathToBareName_no_dir)
{
	ATF_REQUIRE_EQ(Util::filePathToBareName("bar.conf"), "bar");
}

ATF_TEST_CASE_WITHOUT_HEAD(filePathToBareName_no_ext);
ATF_TEST_CASE_BODY(filePathToBareName_no_ext)
{
	ATF_REQUIRE_EQ(Util::filePathToBareName("/tmp/noext"), "noext");
}

ATF_TEST_CASE_WITHOUT_HEAD(filePathToBareName_dotfile);
ATF_TEST_CASE_BODY(filePathToBareName_dotfile)
{
	ATF_REQUIRE_EQ(Util::filePathToBareName("/home/user/.hidden"), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(filePathToBareName_multiple_dots);
ATF_TEST_CASE_BODY(filePathToBareName_multiple_dots)
{
	ATF_REQUIRE_EQ(Util::filePathToBareName("/tmp/archive.tar.gz"), "archive");
}

// ===================================================================
// Tests: Util::filePathToFileName
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(filePathToFileName_basic);
ATF_TEST_CASE_BODY(filePathToFileName_basic)
{
	ATF_REQUIRE_EQ(Util::filePathToFileName("/etc/rc.conf"), "rc.conf");
	ATF_REQUIRE_EQ(Util::filePathToFileName("simple"), "simple");
}

ATF_TEST_CASE_WITHOUT_HEAD(filePathToFileName_trailing_slash);
ATF_TEST_CASE_BODY(filePathToFileName_trailing_slash)
{
	ATF_REQUIRE_EQ(Util::filePathToFileName("/usr/local/"), "");
}

// ===================================================================
// Tests: Util::stripTrailingSpace
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(stripTrailingSpace_basic);
ATF_TEST_CASE_BODY(stripTrailingSpace_basic)
{
	ATF_REQUIRE_EQ(Util::stripTrailingSpace("hello   "), "hello");
	ATF_REQUIRE_EQ(Util::stripTrailingSpace("hello"), "hello");
	ATF_REQUIRE_EQ(Util::stripTrailingSpace(""), "");
	ATF_REQUIRE_EQ(Util::stripTrailingSpace("  \t\n"), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(stripTrailingSpace_preserves_leading);
ATF_TEST_CASE_BODY(stripTrailingSpace_preserves_leading)
{
	ATF_REQUIRE_EQ(Util::stripTrailingSpace("  hello  "), "  hello");
}

// ===================================================================
// Tests: Util::isUrl
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(isUrl_http);
ATF_TEST_CASE_BODY(isUrl_http)
{
	ATF_REQUIRE(Util::isUrl("http://example.com/file.yml"));
	ATF_REQUIRE(Util::isUrl("https://example.com/file.yml"));
}

ATF_TEST_CASE_WITHOUT_HEAD(isUrl_not_url);
ATF_TEST_CASE_BODY(isUrl_not_url)
{
	ATF_REQUIRE(!Util::isUrl("/usr/local/etc/crate/foo.yml"));
	ATF_REQUIRE(!Util::isUrl(""));
	ATF_REQUIRE(!Util::isUrl("ftp://example.com"));
	ATF_REQUIRE(!Util::isUrl("http://"));  // too short
}

// ===================================================================
// Tests: Util::splitString
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(splitString_comma);
ATF_TEST_CASE_BODY(splitString_comma)
{
	auto v = Util::splitString("a,b,c", ",");
	ATF_REQUIRE_EQ(v.size(), 3u);
	ATF_REQUIRE_EQ(v[0], "a");
	ATF_REQUIRE_EQ(v[1], "b");
	ATF_REQUIRE_EQ(v[2], "c");
}

ATF_TEST_CASE_WITHOUT_HEAD(splitString_no_delim);
ATF_TEST_CASE_BODY(splitString_no_delim)
{
	auto v = Util::splitString("single", ",");
	ATF_REQUIRE_EQ(v.size(), 1u);
	ATF_REQUIRE_EQ(v[0], "single");
}

ATF_TEST_CASE_WITHOUT_HEAD(splitString_empty);
ATF_TEST_CASE_BODY(splitString_empty)
{
	auto v = Util::splitString("", ",");
	ATF_REQUIRE_EQ(v.size(), 0u);
}

ATF_TEST_CASE_WITHOUT_HEAD(splitString_consecutive_delimiters);
ATF_TEST_CASE_BODY(splitString_consecutive_delimiters)
{
	auto v = Util::splitString("a,,b", ",");
	ATF_REQUIRE_EQ(v.size(), 2u);
	ATF_REQUIRE_EQ(v[0], "a");
	ATF_REQUIRE_EQ(v[1], "b");
}

ATF_TEST_CASE_WITHOUT_HEAD(splitString_multi_char_delim);
ATF_TEST_CASE_BODY(splitString_multi_char_delim)
{
	auto v = Util::splitString("one::two::three", "::");
	ATF_REQUIRE_EQ(v.size(), 3u);
	ATF_REQUIRE_EQ(v[0], "one");
	ATF_REQUIRE_EQ(v[1], "two");
	ATF_REQUIRE_EQ(v[2], "three");
}

// ===================================================================
// Tests: Util::reverseVector
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(reverseVector_basic);
ATF_TEST_CASE_BODY(reverseVector_basic)
{
	std::vector<std::string> v = {"a", "b", "c"};
	auto r = Util::reverseVector(v);
	ATF_REQUIRE_EQ(r.size(), 3u);
	ATF_REQUIRE_EQ(r[0], "c");
	ATF_REQUIRE_EQ(r[1], "b");
	ATF_REQUIRE_EQ(r[2], "a");
}

ATF_TEST_CASE_WITHOUT_HEAD(reverseVector_empty);
ATF_TEST_CASE_BODY(reverseVector_empty)
{
	std::vector<std::string> v;
	ATF_REQUIRE_EQ(Util::reverseVector(v).size(), 0u);
}

// ===================================================================
// Tests: Util::shellQuote
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(shellQuote_simple);
ATF_TEST_CASE_BODY(shellQuote_simple)
{
	ATF_REQUIRE_EQ(Util::shellQuote("hello"), "'hello'");
}

ATF_TEST_CASE_WITHOUT_HEAD(shellQuote_with_spaces);
ATF_TEST_CASE_BODY(shellQuote_with_spaces)
{
	ATF_REQUIRE_EQ(Util::shellQuote("hello world"), "'hello world'");
}

ATF_TEST_CASE_WITHOUT_HEAD(shellQuote_with_single_quote);
ATF_TEST_CASE_BODY(shellQuote_with_single_quote)
{
	ATF_REQUIRE_EQ(Util::shellQuote("it's"), "'it'\\''s'");
}

ATF_TEST_CASE_WITHOUT_HEAD(shellQuote_empty);
ATF_TEST_CASE_BODY(shellQuote_empty)
{
	ATF_REQUIRE_EQ(Util::shellQuote(""), "''");
}

ATF_TEST_CASE_WITHOUT_HEAD(shellQuote_special_chars);
ATF_TEST_CASE_BODY(shellQuote_special_chars)
{
	ATF_REQUIRE_EQ(Util::shellQuote("$(rm -rf /)"), "'$(rm -rf /)'");
	ATF_REQUIRE_EQ(Util::shellQuote("a;b&c|d"), "'a;b&c|d'");
}

// ===================================================================
// Tests: Util::Fs::hasExtension
// ===================================================================

ATF_TEST_CASE_WITHOUT_HEAD(hasExtension_match);
ATF_TEST_CASE_BODY(hasExtension_match)
{
	ATF_REQUIRE(Util::Fs::hasExtension("foo.yml", ".yml"));
	ATF_REQUIRE(Util::Fs::hasExtension("/etc/crate/jail.conf", ".conf"));
}

ATF_TEST_CASE_WITHOUT_HEAD(hasExtension_no_match);
ATF_TEST_CASE_BODY(hasExtension_no_match)
{
	ATF_REQUIRE(!Util::Fs::hasExtension("foo.yml", ".conf"));
	ATF_REQUIRE(!Util::Fs::hasExtension("noext", ".yml"));
}

ATF_TEST_CASE_WITHOUT_HEAD(hasExtension_partial);
ATF_TEST_CASE_BODY(hasExtension_partial)
{
	ATF_REQUIRE(Util::Fs::hasExtension("archive.tar.gz", ".gz"));
	ATF_REQUIRE(!Util::Fs::hasExtension("archive.tar.gz", ".tar.gz"));
}

// 1.1.54 (TODO §13): a UNIX socket has both S_IFREG and S_IFDIR bits set
// in st_mode; before 1.1.46 fileExists/dirExists tested the bits and said
// "yes" to a socket for both questions.
ATF_TEST_CASE_WITHOUT_HEAD(fileExists_dirExists_reject_socket);
ATF_TEST_CASE_BODY(fileExists_dirExists_reject_socket)
{
	// kyua runs each case in a private scratch directory.
	const char *sockPath = "probe.sock";
	int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(fd >= 0);
	struct sockaddr_un sa;
	::memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	::strncpy(sa.sun_path, sockPath, sizeof(sa.sun_path) - 1);
	ATF_REQUIRE_EQ(::bind(fd, (struct sockaddr *)&sa, sizeof sa), 0);
	ATF_REQUIRE(!Util::Fs::fileExists(sockPath));
	ATF_REQUIRE(!Util::Fs::dirExists(sockPath));
	// 1.1.80: and the question the GUI code meant to ask. It kept calling
	// fileExists() for the host's Wayland / PipeWire / PulseAudio / seatd
	// sockets, which says "no" to every one of them since 1.1.46.
	ATF_REQUIRE(Util::Fs::socketExists(sockPath));
	::close(fd);
	::unlink(sockPath);
	ATF_REQUIRE(!Util::Fs::socketExists(sockPath));

	// and the plain cases keep working
	ATF_REQUIRE_EQ(::mkdir("adir", 0700), 0);
	ATF_REQUIRE(Util::Fs::dirExists("adir"));
	ATF_REQUIRE(!Util::Fs::fileExists("adir"));
	FILE *f = ::fopen("afile", "w");
	ATF_REQUIRE(f != nullptr);
	::fclose(f);
	ATF_REQUIRE(Util::Fs::fileExists("afile"));
	ATF_REQUIRE(!Util::Fs::dirExists("afile"));
	ATF_REQUIRE(!Util::Fs::fileExists("missing"));
	ATF_REQUIRE(!Util::Fs::dirExists("missing"));
	ATF_REQUIRE(!Util::Fs::socketExists("adir"));
	ATF_REQUIRE(!Util::Fs::socketExists("afile"));
	ATF_REQUIRE(!Util::Fs::socketExists("missing"));
}

// 1.1.81: a bare `kldload ipfw_nat` on a host without ipfw is a lockout
ATF_TEST_CASE_WITHOUT_HEAD(ipfw_nat_load_advice);
ATF_TEST_CASE_BODY(ipfw_nat_load_advice)
{
	const auto with = Util::ipfwNatLoadAdvice(true);
	ATF_REQUIRE(with.find("kldload ipfw_nat") != std::string::npos);
	ATF_REQUIRE(with.find("default_to_accept") == std::string::npos);
	const auto without = Util::ipfwNatLoadAdvice(false);
	ATF_REQUIRE(without.find("deny-all") != std::string::npos);
	ATF_REQUIRE(without.find("kenv net.inet.ip.fw.default_to_accept=1 && kldload ipfw_nat") != std::string::npos);
	ATF_REQUIRE(without.find("firewall_enable") != std::string::npos);
}

// 1.1.164: the same for dummynet, which `crate throttle` loads
ATF_TEST_CASE_WITHOUT_HEAD(ipfw_module_load_advice);
ATF_TEST_CASE_BODY(ipfw_module_load_advice)
{
	ATF_REQUIRE_EQ(Util::ipfwModuleLoadAdvice("ipfw_nat", true), Util::ipfwNatLoadAdvice(true));
	ATF_REQUIRE_EQ(Util::ipfwModuleLoadAdvice("ipfw_nat", false), Util::ipfwNatLoadAdvice(false));
	const auto with = Util::ipfwModuleLoadAdvice("dummynet", true);
	ATF_REQUIRE(with.find("kldload dummynet") != std::string::npos);
	ATF_REQUIRE(with.find("default_to_accept") == std::string::npos);
	// dummynet.ko does not bring ipfw.ko: both are named, and it is the
	// bare `kldload ipfw` that cuts the host off
	const auto without = Util::ipfwModuleLoadAdvice("dummynet", false);
	ATF_REQUIRE(without.find("kenv net.inet.ip.fw.default_to_accept=1 && kldload ipfw dummynet") != std::string::npos);
	ATF_REQUIRE(without.find("a bare `kldload ipfw`") != std::string::npos);
	ATF_REQUIRE(without.find("ipfw_nat") == std::string::npos);
}

// 1.1.102: Fs::elfLinkage — a static ELF (no PT_DYNAMIC) gets no ldd(1),
// which refuses it and used to fail `crate create` (pkg-static).
static std::string elfHead(bool is64, bool le, std::vector<uint32_t> phTypes, size_t keep = 0)
{
	const size_t ehsize = is64 ? 64 : 52, phentsize = is64 ? 56 : 32;
	std::string h(ehsize + phTypes.size() * phentsize, '\0');
	auto put = [&h, le](size_t off, uint64_t v, size_t n) {
		for (size_t i = 0; i < n; i++)
			h[off + (le ? i : n - 1 - i)] = (char)((v >> (8 * i)) & 0xff);
	};
	h[0] = 0x7f; h[1] = 'E'; h[2] = 'L'; h[3] = 'F';
	h[4] = is64 ? 2 : 1; h[5] = le ? 1 : 2; h[6] = 1;
	if (is64) { put(0x20, ehsize, 8); put(0x36, phentsize, 2); put(0x38, phTypes.size(), 2); }
	else      { put(0x1C, ehsize, 4); put(0x2A, phentsize, 2); put(0x2C, phTypes.size(), 2); }
	for (size_t i = 0; i < phTypes.size(); i++)
		put(ehsize + i * phentsize, phTypes[i], 4);
	if (keep) h.resize(keep);
	return h;
}

ATF_TEST_CASE_WITHOUT_HEAD(elf_linkage);
ATF_TEST_CASE_BODY(elf_linkage)
{
	using Util::Fs::elfLinkage;
	// PT_PHDR, PT_INTERP, PT_LOAD, PT_DYNAMIC: a dynamic executable
	ATF_REQUIRE_EQ(elfLinkage(elfHead(true, true, {6, 3, 1, 2})), 'D');
	// a shared object: PT_LOAD, PT_DYNAMIC, no interpreter
	ATF_REQUIRE_EQ(elfLinkage(elfHead(true, true, {1, 1, 2})), 'D');
	// static: PT_LOAD, PT_NOTE, PT_GNU_STACK
	ATF_REQUIRE_EQ(elfLinkage(elfHead(true, true, {1, 4, 0x6474e551u})), 'S');
	// 32-bit big-endian, both ways
	ATF_REQUIRE_EQ(elfLinkage(elfHead(false, false, {1, 2})), 'D');
	ATF_REQUIRE_EQ(elfLinkage(elfHead(false, false, {1})), 'S');
	// the table runs past what was read, not an ELF, too short
	ATF_REQUIRE_EQ(elfLinkage(elfHead(true, true, {1, 1, 2}, 64 + 56 + 2)), '?');
	ATF_REQUIRE_EQ(elfLinkage(std::string(200, 'x')), '?');
	ATF_REQUIRE_EQ(elfLinkage(std::string("\x7f" "ELF", 4)), '?');
	// a real dynamic executable of this host
	if (::access("/bin/sh", R_OK) == 0)
		ATF_REQUIRE_EQ(Util::Fs::elfLinkageOfFile("/bin/sh"), 'D');
	ATF_REQUIRE_EQ(Util::Fs::elfLinkageOfFile("/nonexistent/x"), '?');
}

// 1.1.106: the target of a kept link, inside the jail tree.
ATF_TEST_CASE_WITHOUT_HEAD(link_target_in_tree);
ATF_TEST_CASE_BODY(link_target_in_tree)
{
	using Util::Fs::linkTargetInTree;
	ATF_REQUIRE_EQ(linkTargetInTree("/usr/bin/timeout", "../../bin/timeout"), std::string("/bin/timeout"));
	ATF_REQUIRE_EQ(linkTargetInTree("/usr/bin/x", "y"), std::string("/usr/bin/y"));
	ATF_REQUIRE_EQ(linkTargetInTree("/usr/bin/x", "./sub/../y"), std::string("/usr/bin/y"));
	ATF_REQUIRE_EQ(linkTargetInTree("/lib/libz.so", "/usr/lib//libz.so.6"), std::string("/usr/lib/libz.so.6"));
	// ".." stops at the tree's root: never a path outside it
	ATF_REQUIRE_EQ(linkTargetInTree("/usr/bin/x", "../../../../etc/passwd"), std::string("/etc/passwd"));
	ATF_REQUIRE_EQ(linkTargetInTree("/x", ".."), std::string("/"));
	ATF_REQUIRE_EQ(linkTargetInTree("/usr/bin/x", "/"), std::string("/"));
}

ATF_INIT_TEST_CASES(tcs)
{
	ATF_ADD_TEST_CASE(tcs, elf_linkage);
	ATF_ADD_TEST_CASE(tcs, link_target_in_tree);
	ATF_ADD_TEST_CASE(tcs, fileExists_dirExists_reject_socket);
	ATF_ADD_TEST_CASE(tcs, ipfw_nat_load_advice);
	ATF_ADD_TEST_CASE(tcs, ipfw_module_load_advice);
	ATF_ADD_TEST_CASE(tcs, filePathToBareName_full_path);
	ATF_ADD_TEST_CASE(tcs, filePathToBareName_no_dir);
	ATF_ADD_TEST_CASE(tcs, filePathToBareName_no_ext);
	ATF_ADD_TEST_CASE(tcs, filePathToBareName_dotfile);
	ATF_ADD_TEST_CASE(tcs, filePathToBareName_multiple_dots);
	ATF_ADD_TEST_CASE(tcs, filePathToFileName_basic);
	ATF_ADD_TEST_CASE(tcs, filePathToFileName_trailing_slash);
	ATF_ADD_TEST_CASE(tcs, stripTrailingSpace_basic);
	ATF_ADD_TEST_CASE(tcs, stripTrailingSpace_preserves_leading);
	ATF_ADD_TEST_CASE(tcs, isUrl_http);
	ATF_ADD_TEST_CASE(tcs, isUrl_not_url);
	ATF_ADD_TEST_CASE(tcs, splitString_comma);
	ATF_ADD_TEST_CASE(tcs, splitString_no_delim);
	ATF_ADD_TEST_CASE(tcs, splitString_empty);
	ATF_ADD_TEST_CASE(tcs, splitString_consecutive_delimiters);
	ATF_ADD_TEST_CASE(tcs, splitString_multi_char_delim);
	ATF_ADD_TEST_CASE(tcs, reverseVector_basic);
	ATF_ADD_TEST_CASE(tcs, reverseVector_empty);
	ATF_ADD_TEST_CASE(tcs, shellQuote_simple);
	ATF_ADD_TEST_CASE(tcs, shellQuote_with_spaces);
	ATF_ADD_TEST_CASE(tcs, shellQuote_with_single_quote);
	ATF_ADD_TEST_CASE(tcs, shellQuote_empty);
	ATF_ADD_TEST_CASE(tcs, shellQuote_special_chars);
	ATF_ADD_TEST_CASE(tcs, hasExtension_match);
	ATF_ADD_TEST_CASE(tcs, hasExtension_no_match);
	ATF_ADD_TEST_CASE(tcs, hasExtension_partial);
}
