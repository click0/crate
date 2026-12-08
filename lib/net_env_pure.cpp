// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "net_env_pure.h"

#include <algorithm>
#include <set>

namespace NetEnvPure {

namespace {

struct Var { const char *name; Kind kind; };

// fetch(3), ENVIRONMENT — what it reads for the connection itself (the
// proxy, TLS, the source address); not HTTP_USER_AGENT / HTTP_REFERER /
// HTTP_ACCEPT, nor HTTP_AUTH and NETRC (credentials for the server, not
// the way to it).
const Var kVars[] = {
  {"HTTP_PROXY",             Kind::Value},
  {"http_proxy",             Kind::Value},
  {"HTTP_PROXY_AUTH",        Kind::Value},
  {"NO_PROXY",               Kind::Value},
  {"no_proxy",               Kind::Value},
  {"SOCKS5_PROXY",           Kind::Value},
  {"FETCH_BIND_ADDRESS",     Kind::Value},
  {"SSL_CA_CERT_FILE",       Kind::File},
  {"SSL_CA_CERT_PATH",       Kind::Dir},
  {"SSL_CLIENT_CERT_FILE",   Kind::File},
  {"SSL_CLIENT_KEY_FILE",    Kind::File},
  {"SSL_CRL_FILE",           Kind::File},
  {"SSL_NO_TLS1",            Kind::Value},
  {"SSL_NO_TLS1_1",          Kind::Value},
  {"SSL_NO_TLS1_2",          Kind::Value},
  {"SSL_NO_TLS1_3",          Kind::Value},
  {"SSL_NO_VERIFY_HOSTNAME", Kind::Value},
  {"SSL_NO_VERIFY_PEER",     Kind::Value},
};

std::string nameOf(const std::string &entry) {
  auto eq = entry.find('=');
  return eq == std::string::npos ? std::string() : entry.substr(0, eq);
}

}

const std::vector<std::string> &names() {
  static const std::vector<std::string> n = [] {
    std::vector<std::string> v;
    for (const auto &x : kVars)
      v.push_back(x.name);
    return v;
  }();
  return n;
}

Kind kindOf(const std::string &name) {
  for (const auto &x : kVars)
    if (name == x.name)
      return x.kind;
  return Kind::Value;
}

std::vector<std::string> pick(const std::vector<std::string> &env) {
  const auto &known = names();
  std::vector<std::string> out;
  std::set<std::string> seen;
  for (const auto &e : env) {
    auto n = nameOf(e);
    if (n.empty() || std::find(known.begin(), known.end(), n) == known.end())
      continue;
    if (!seen.insert(n).second)
      continue;
    out.push_back(e);
  }
  return out;
}

ChrootPlan forChroot(const std::vector<std::string> &picked, const std::string &dirInChroot) {
  ChrootPlan p;
  for (const auto &e : picked) {
    auto n = nameOf(e);
    if (n.empty())
      continue;
    if (kindOf(n) == Kind::Value) {
      p.env.push_back(e);
      continue;
    }
    auto value = e.substr(n.size() + 1);
    if (value.empty())                  // no path: nothing to copy, nothing to pass
      continue;
    auto inside = dirInChroot + "/" + n;
    p.env.push_back(n + "=" + inside);
    p.copies.emplace_back(value, inside);
  }
  return p;
}

std::string namesOf(const std::vector<std::string> &entries) {
  std::string s;
  for (const auto &e : entries) {
    if (!s.empty())
      s += " ";
    s += nameOf(e);
  }
  return s;
}

}
