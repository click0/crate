// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// PF firewall operations using libpfctl (FreeBSD 14+) with pfctl(8) fallback.

#pragma once

#include "spec.h"

#include <string>
#include <vector>

namespace PfctlOps {

bool available();
// 1.1.82: pf is in this kernel (module or compiled in): /dev/pf exists.
bool present();
// 1.1.82: once per process, as root: warn when the main ruleset lacks
// the nat-anchor / rdr-anchor / anchor "crate/*" lines that make pf
// evaluate crate's per-jail anchors.
void warnIfCrateAnchorsMissing();

// Manage PF anchors for crate containers.
// Each jail gets its own anchor: crate/<jailname>
void addRules(const std::string &anchor, const std::vector<std::string> &rules);
void addRules(const std::string &anchor, const std::string &rulesText);
void flushRules(const std::string &anchor);

// The pf text of a container's FirewallPolicy and the anchor it goes
// into, crate/<jailXname>; the caller loads it (addRules, or the
// add_pf_rule verb under rootless). An empty anchor when the spec has no
// policy.
// 1.1.84: `hostIfaces` are the host-side interfaces of the jail (the
// "a" half of every epair) and `dhcp` says whether it renews a lease
// through them — AutoFwPure::composeFirewallPolicyRules. It took the
// jail's addresses, which the jail can change. loadContainerPolicy, the
// root-only entry point nothing called since 1.1.0, is gone.
struct ComposedPolicy {
  std::string anchor;     // "crate/<jailXname>" or empty if no policy
  std::string rulesText;  // pf rule body (multi-line), unbound
};
ComposedPolicy composeContainerPolicy(const Spec &spec,
                                      const std::string &jailXname,
                                      const std::vector<std::string> &hostIfaces,
                                      bool dhcp);

}
