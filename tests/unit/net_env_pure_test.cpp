// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "net_env_pure.h"

#include <atf-c++.hpp>

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

using namespace NetEnvPure;

namespace {
bool listed(const std::string &name) {
  const auto &n = names();
  return std::find(n.begin(), n.end(), name) != n.end();
}
}

// 1.1.116: what fetch(3) reads for the way to the server — the proxy, TLS,
// the source address — and nothing the jail or the server would use
ATF_TEST_CASE_WITHOUT_HEAD(names_are_fetch3s);
ATF_TEST_CASE_BODY(names_are_fetch3s)
{
  for (auto n : {"HTTP_PROXY", "http_proxy", "HTTP_PROXY_AUTH", "NO_PROXY", "no_proxy",
                 "SOCKS5_PROXY", "FETCH_BIND_ADDRESS", "SSL_CA_CERT_FILE", "SSL_CA_CERT_PATH",
                 "SSL_CLIENT_CERT_FILE", "SSL_CLIENT_KEY_FILE", "SSL_CRL_FILE",
                 "SSL_NO_VERIFY_PEER", "SSL_NO_VERIFY_HOSTNAME", "SSL_NO_TLS1_3"})
    ATF_REQUIRE(listed(n));
  // fetch(3) takes the proxy of https:// from HTTP_PROXY: HTTPS_PROXY is
  // read by neither fetch(1) nor pkg(8). The others are not about the way
  // to the server, and PATH, HOME, LD_* are crate's own business.
  for (auto n : {"HTTPS_PROXY", "https_proxy", "HTTP_AUTH", "NETRC", "HTTP_USER_AGENT",
                 "PATH", "HOME", "LD_PRELOAD", "LD_LIBRARY_PATH", "DISPLAY", ""})
    ATF_REQUIRE(!listed(n));
}

ATF_TEST_CASE_WITHOUT_HEAD(kinds);
ATF_TEST_CASE_BODY(kinds)
{
  ATF_REQUIRE(kindOf("SSL_CA_CERT_FILE") == Kind::File);
  ATF_REQUIRE(kindOf("SSL_CLIENT_CERT_FILE") == Kind::File);
  ATF_REQUIRE(kindOf("SSL_CLIENT_KEY_FILE") == Kind::File);
  ATF_REQUIRE(kindOf("SSL_CRL_FILE") == Kind::File);
  ATF_REQUIRE(kindOf("SSL_CA_CERT_PATH") == Kind::Dir);
  ATF_REQUIRE(kindOf("HTTP_PROXY") == Kind::Value);
  ATF_REQUIRE(kindOf("SSL_NO_VERIFY_PEER") == Kind::Value);
  ATF_REQUIRE(kindOf("PATH") == Kind::Value);
}

ATF_TEST_CASE_WITHOUT_HEAD(pick_from_environ);
ATF_TEST_CASE_BODY(pick_from_environ)
{
  const std::vector<std::string> env = {
    "PATH=/sbin:/bin",
    "HTTP_PROXY=http://user:secret@proxy.example:3128",
    "HTTPS_PROXY=http://other:3128",
    "LD_PRELOAD=/tmp/evil.so",
    "SSL_CA_CERT_FILE=/usr/local/etc/ssl/corp.pem",
    "SSL_NO_VERIFY_HOSTNAME=",            // a flag: set with no value still counts
    "HTTP_PROXY=http://second:3128",      // getenv(3) returns the first
    "no_proxy=localhost,.example",
    "NO_PROXY",                           // no '=': not an entry
    "=x",
  };
  const std::vector<std::string> want = {
    "HTTP_PROXY=http://user:secret@proxy.example:3128",
    "SSL_CA_CERT_FILE=/usr/local/etc/ssl/corp.pem",
    "SSL_NO_VERIFY_HOSTNAME=",
    "no_proxy=localhost,.example",
  };
  ATF_REQUIRE(pick(env) == want);
  ATF_REQUIRE(pick({}).empty());
  ATF_REQUIRE(pick({"PATH=/bin", "TERM=xterm"}).empty());
}

// the files and directories are host paths: in the chroot they are
// copies in a directory of crate's, the plain values go as they are
ATF_TEST_CASE_WITHOUT_HEAD(for_chroot);
ATF_TEST_CASE_BODY(for_chroot)
{
  const std::vector<std::string> picked = {
    "HTTP_PROXY=http://proxy:3128",
    "SSL_CA_CERT_FILE=/usr/local/etc/ssl/corp.pem",
    "SSL_CA_CERT_PATH=/etc/ssl/certs",
    "SSL_CLIENT_KEY_FILE=key.pem",        // relative: to crate's working directory
    "SSL_CRL_FILE=",                      // no path: left out
    "SSL_NO_VERIFY_PEER=1",
  };
  auto p = forChroot(picked, "/tmp/.crate-net-ab12");
  const std::vector<std::string> env = {
    "HTTP_PROXY=http://proxy:3128",
    "SSL_CA_CERT_FILE=/tmp/.crate-net-ab12/SSL_CA_CERT_FILE",
    "SSL_CA_CERT_PATH=/tmp/.crate-net-ab12/SSL_CA_CERT_PATH",
    "SSL_CLIENT_KEY_FILE=/tmp/.crate-net-ab12/SSL_CLIENT_KEY_FILE",
    "SSL_NO_VERIFY_PEER=1",
  };
  ATF_REQUIRE(p.env == env);
  const std::vector<std::pair<std::string, std::string>> copies = {
    {"/usr/local/etc/ssl/corp.pem", "/tmp/.crate-net-ab12/SSL_CA_CERT_FILE"},
    {"/etc/ssl/certs", "/tmp/.crate-net-ab12/SSL_CA_CERT_PATH"},
    {"key.pem", "/tmp/.crate-net-ab12/SSL_CLIENT_KEY_FILE"},
  };
  ATF_REQUIRE(p.copies == copies);

  // nothing to copy: the same values, no copies
  auto q = forChroot({"HTTP_PROXY=http://proxy:3128", "NO_PROXY=.lan"}, "/tmp/x");
  ATF_REQUIRE(q.copies.empty());
  ATF_REQUIRE(q.env == std::vector<std::string>({"HTTP_PROXY=http://proxy:3128", "NO_PROXY=.lan"}));
  ATF_REQUIRE(forChroot({}, "/tmp/x").env.empty());
}

// a log line names the variables, never their values (a proxy URL can
// carry a password)
ATF_TEST_CASE_WITHOUT_HEAD(names_of);
ATF_TEST_CASE_BODY(names_of)
{
  ATF_REQUIRE_EQ(namesOf({"HTTP_PROXY=http://user:secret@proxy:3128", "SSL_CA_CERT_FILE=/x.pem"}),
                 std::string("HTTP_PROXY SSL_CA_CERT_FILE"));
  ATF_REQUIRE_EQ(namesOf({}), std::string(""));
  ATF_REQUIRE(namesOf({"HTTP_PROXY=http://user:secret@proxy:3128"}).find("secret") == std::string::npos);
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, names_are_fetch3s);
  ATF_ADD_TEST_CASE(tcs, kinds);
  ATF_ADD_TEST_CASE(tcs, pick_from_environ);
  ATF_ADD_TEST_CASE(tcs, for_chroot);
  ATF_ADD_TEST_CASE(tcs, names_of);
}
