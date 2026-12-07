// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "dns_filter_pure.h"

#include <sys/socket.h>   // AF_INET (FreeBSD does not pull it in through arpa/inet.h)
#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>

namespace DnsFilterPure {

std::string validatePattern(const std::string &pattern) {
  std::string d = pattern;
  if (d.compare(0, 2, "*.") == 0)
    d = d.substr(2);
  if (d.empty())
    return "empty domain in '" + pattern + "'";
  if (d.size() > 253)
    return "domain longer than 253 characters";
  size_t label = 0;
  for (size_t i = 0; i < d.size(); i++) {
    const char c = d[i];
    if (c == '.') {
      if (label == 0)
        return "empty label in '" + pattern + "'";
      label = 0;
      continue;
    }
    if (!(std::isalnum((unsigned char)c) || c == '-' || c == '_'))
      return "invalid character '" + std::string(1, c) + "' in '" + pattern
             + "' (a domain, or *.domain)";
    if (++label > 63)
      return "label longer than 63 characters in '" + pattern + "'";
  }
  if (label == 0)
    return "empty label in '" + pattern + "'";
  return "";
}

std::string zoneOf(const std::string &pattern) {
  std::string d = pattern.compare(0, 2, "*.") == 0 ? pattern.substr(2) : pattern;
  std::transform(d.begin(), d.end(), d.begin(), [](unsigned char c) { return (char)std::tolower(c); });
  return d;
}

namespace {

bool isIpv4(const std::string &s) {
  struct in_addr a;
  return inet_pton(AF_INET, s.c_str(), &a) == 1;
}

bool isIpv6(const std::string &s) {
  struct in6_addr a;
  return inet_pton(AF_INET6, s.c_str(), &a) == 1;
}

bool isLoopback(const std::string &s) {
  struct in_addr a;
  if (inet_pton(AF_INET, s.c_str(), &a) == 1)
    return (ntohl(a.s_addr) >> 24) == 127;
  struct in6_addr a6;
  if (inet_pton(AF_INET6, s.c_str(), &a6) == 1)
    return IN6_IS_ADDR_LOOPBACK(&a6);
  return false;
}

}

std::string validateRedirect(const std::string &redirect) {
  if (redirect.empty() || redirect == "nxdomain" || isIpv4(redirect) || isIpv6(redirect))
    return "";
  return "'" + redirect + "' is neither \"nxdomain\" nor an IPv4 / IPv6 address";
}

std::vector<std::string> resolvConfNameservers(const std::string &resolvConf) {
  std::vector<std::string> out;
  std::istringstream in(resolvConf);
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream ls(line);
    std::string key, value;
    if (!(ls >> key >> value) || key != "nameserver")
      continue;
    out.push_back(value);
  }
  return out;
}

std::vector<std::string> forwarders(const std::vector<std::string> &nameservers) {
  std::vector<std::string> out;
  for (const auto &n : nameservers)
    if ((isIpv4(n) || isIpv6(n)) && !isLoopback(n)
        && std::find(out.begin(), out.end(), n) == out.end())
      out.push_back(n);
  return out;
}

std::string unboundConf(const std::vector<std::string> &allow,
                        const std::vector<std::string> &block,
                        const std::string &redirect,
                        const std::vector<std::string> &fwd) {
  std::ostringstream conf;
  conf << "# written by crate (dns_filter) — rewritten on every start\n"
       << "server:\n"
       << "  interface: 127.0.0.1\n"
       << "  port: 53\n"
       << "  access-control: 127.0.0.0/8 allow\n"
       << "  hide-identity: yes\n"
       << "  hide-version: yes\n"
       // the system's socket buffers: unbound asks for 4 MB and warns on
       // every start in a jail, where it is not granted
       << "  so-rcvbuf: 0\n"
       << "  so-sndbuf: 0\n";
  std::set<std::string> allowed;
  for (const auto &p : allow) {
    auto z = zoneOf(p);
    if (allowed.insert(z).second)
      conf << "  local-zone: \"" << z << "\" transparent\n";
  }
  const bool nxdomain = redirect.empty() || redirect == "nxdomain";
  const char *rrType = isIpv6(redirect) ? "AAAA" : "A";
  std::set<std::string> blocked;
  for (const auto &p : block) {
    auto z = zoneOf(p);
    if (allowed.count(z) || !blocked.insert(z).second)
      continue;   // an allow of this very zone wins; each zone is written once
    if (nxdomain) {
      conf << "  local-zone: \"" << z << "\" always_nxdomain\n";
    } else {
      conf << "  local-zone: \"" << z << "\" redirect\n"
           << "  local-data: \"" << z << " " << rrType << " " << redirect << "\"\n";
    }
  }
  if (!fwd.empty()) {
    conf << "forward-zone:\n"
         << "  name: \".\"\n";
    for (const auto &f : fwd)
      conf << "  forward-addr: " << f << "\n";
  }
  return conf.str();
}

bool specInstallsUnbound(const std::vector<std::string> &pkgInstall,
                         const std::vector<std::string> &pkgAdd) {
  for (const auto &p : pkgInstall)
    if (p == "unbound" || p == "dns/unbound")
      return true;
  for (const auto &p : pkgAdd) {
    auto slash = p.rfind('/');
    auto base = slash == std::string::npos ? p : p.substr(slash + 1);
    if (base.compare(0, 8, "unbound-") == 0 && base.size() > 8 && std::isdigit((unsigned char)base[8]))
      return true;
  }
  return false;
}

}
