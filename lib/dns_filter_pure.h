// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.108: dns_filter (§4) — what the unbound inside the jail is given.
// `dns_filter` used to write unbound.conf and point resolv.conf at
// 127.0.0.1 without unbound being installed or started: the jail had no
// DNS at all, and `allow` was parsed and never used. Pure: no I/O.

#pragma once

#include <string>
#include <vector>

namespace DnsFilterPure {

// "" when `pattern` is a domain ("example.com") or a wildcard of one
// ("*.example.com"): labels of [A-Za-z0-9_-], 1..63 characters, joined by
// single dots, 253 characters at most; no other '*', no quotes, spaces or
// newlines (it goes into unbound.conf between quotes).
std::string validatePattern(const std::string &pattern);

// The unbound zone of a pattern: "*." stripped, lower-cased.
std::string zoneOf(const std::string &pattern);

// "" when `redirect` is empty, "nxdomain", or an IPv4 / IPv6 address.
std::string validateRedirect(const std::string &redirect);

// The `nameserver` addresses of a resolv.conf, in order.
std::vector<std::string> resolvConfNameservers(const std::string &resolvConf);

// The resolvers unbound forwards to: `nameservers` without the loopback
// ones (127.0.0.0/8, ::1 — that would be unbound itself, or the host's
// own resolver, which the jail cannot reach), without duplicates.
std::vector<std::string> forwarders(const std::vector<std::string> &nameservers);

// unbound.conf for the jail: listen on 127.0.0.1:53 for the jail alone;
// every `block` zone answers NXDOMAIN, or `redirect` (an A or AAAA
// record) when one is given; every `allow` zone is `transparent`, which
// lets a name under a blocked zone through (unbound takes the most
// specific zone) — an allow of the very zone a block names wins over it;
// forward everything to `forwarders` (none: unbound resolves from the
// root servers itself). Patterns are expected to have passed
// validatePattern.
std::string unboundConf(const std::vector<std::string> &allow,
                        const std::vector<std::string> &block,
                        const std::string &redirect,
                        const std::vector<std::string> &forwarders);

// Where crate writes it, and starts it from.
constexpr const char *kUnboundConf = "/usr/local/etc/unbound/unbound.conf";
constexpr const char *kUnboundDir = "/usr/local/etc/unbound";
constexpr const char *kUnboundBin = "/usr/local/sbin/unbound";

// Whether the spec installs unbound itself — `pkg/install: unbound` or a
// `pkg/add` file "…/unbound-<version>.pkg" — so preprocessing does not
// add the package a second time (an offline build adds the file).
bool specInstallsUnbound(const std::vector<std::string> &pkgInstall,
                         const std::vector<std::string> &pkgAdd);

}
