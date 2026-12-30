// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// MAC framework operations: mac_bsdextended rules through ugidfw(8),
// mac_portacl via sysctl.

#pragma once

#include <string>
#include <vector>

namespace MacOps {

// mac_bsdextended rules, through ugidfw(8).
//
// 1.1.176: a rule of a spec is held to the container's jail and is found
// by it again (MacPure::ugidfwRuleForJail, ugidfwSlotsOfJail). The rule
// went in as written, before the jail existed, and the removal took a
// line's place in `ugidfw list` for the rule's number. The scaffolding of
// a native path over /dev/ugidfw is gone: there is no such device (the
// rules are the sysctl nodes of security.mac.bsdextended, which ugidfw(8)
// writes), and its two functions returned false.

// Adds `rule` (one MacPure::checkUgidfwRule passed) for jail `jid`.
// Throws when the rule is not there afterwards: ugidfw(8) exits with 0
// whether it added the rule or refused it.
void addUgidfwRuleForJail(const std::string &rule, int jid);
// Removes the rules whose subject is jail `jid`; how many there were.
// Throws when one of them is still there afterwards.
unsigned removeUgidfwRules(int jailJid);

// mac_portacl via sysctl
struct PortaclRule {
  int uid;
  std::string proto;     // "tcp" or "udp"
  int port;
};

// Overwrites security.mac.portacl.rules with exactly `rules`. Kept for
// callers that own the whole list; `crate run` uses the two below.
void setPortaclRules(const std::vector<PortaclRule> &rules);

// 1.1.44: merge `rules` into the CURRENT sysctl value (other
// containers' and the operator's rules stay) / remove exactly `rules`
// from it. Both read the live value first (MacPure does the list
// arithmetic) and write it back the same way setPortaclRules does.
void addPortaclRules(const std::vector<PortaclRule> &rules);
void removePortaclRules(const std::vector<PortaclRule> &rules);

}
