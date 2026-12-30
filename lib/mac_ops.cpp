// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// MAC framework: mac_bsdextended rules through ugidfw(8), portacl via sysctl.

#include "mac_ops.h"
#include "mac_pure.h"     // 1.1.44: portacl list merge/remove
#include "pathnames.h"
#include "util.h"
#include "err.h"

#include <sys/types.h>
#include <sys/sysctl.h>

#include <sstream>

#define ERR(msg...) ERR2("mac", msg)

namespace MacOps {

// --- mac_bsdextended rules, through ugidfw(8) ---

// The slots of the rules that have jail `jid` for their subject.
static std::vector<int> slotsOfJail(int jid) {
  return MacPure::ugidfwSlotsOfJail(
    Util::execCommandGetOutput({CRATE_PATH_UGIDFW, "list"}, "list mac_bsdextended rules"), jid);
}

void addUgidfwRuleForJail(const std::string &rule, int jid) {
  // 1.1.44: ugidfw(8) parses per argv — one token per word.
  // 1.1.176: with `jailid <jid>` in the subject. And ugidfw(8) exits
  // with 0 whatever it did — a rule it would not read, or was not let
  // write, is a line on stderr — so the rule is looked for: the
  // container ran without it.
  const size_t before = slotsOfJail(jid).size();
  std::vector<std::string> argv{CRATE_PATH_UGIDFW, "add"};
  for (const auto &word : MacPure::ugidfwRuleForJail(rule, jid))
    argv.push_back(word);
  Util::execCommand(argv, STR("add the mac_bsdextended rule '" << rule << "' for jail " << jid));
  if (slotsOfJail(jid).size() != before + 1)
    ERR("ugidfw(8) did not take the mac_bsdextended rule '" << rule << "' for jail " << jid
        << " (its own message is above)")
}

unsigned removeUgidfwRules(int jailJid) {
  // 1.1.176: by the slots ugidfw(8) names, of the rules that have this
  // jail for their subject. A slot stays with its rule, so a rule added
  // meanwhile moves nothing. ugidfw(8)'s exit status says nothing (see
  // above): what is left is looked for.
  const auto slots = slotsOfJail(jailJid);
  if (slots.empty()) return 0;
  for (int slot : slots) {
    try {
      Util::execCommand({CRATE_PATH_UGIDFW, "remove", std::to_string(slot)},
        "remove a mac_bsdextended rule");
    } catch (const std::exception &) {
    }
  }
  if (const auto left = slotsOfJail(jailJid); !left.empty())
    ERR(left.size() << " of the " << slots.size() << " mac_bsdextended rule(s) of jail "
        << jailJid << " would not be removed")
  return (unsigned)slots.size();
}

static std::vector<std::string> portaclTokens(const std::vector<PortaclRule> &rules) {
  std::vector<std::string> out;
  for (const auto &r : rules)
    out.push_back(MacPure::formatPortaclRule(r.uid, r.proto, r.port));
  return out;
}

static void writePortaclRules(const std::string &rulesStr) {
  Util::setSysctlInt("security.mac.portacl.suser_exempt", 1);
  if (::sysctlbyname("security.mac.portacl.rules", nullptr, nullptr,
                      rulesStr.c_str(), rulesStr.size()) != 0) {
    // Fallback: sysctl command
    Util::execCommand({CRATE_PATH_SYSCTL, STR("security.mac.portacl.rules=" << rulesStr)},
      "set portacl rules");
  }
}

void setPortaclRules(const std::vector<PortaclRule> &rules) {
  std::string joined;
  for (const auto &t : portaclTokens(rules)) {
    if (!joined.empty()) joined += ',';
    joined += t;
  }
  writePortaclRules(joined);
}

void addPortaclRules(const std::vector<PortaclRule> &rules) {
  std::string current;
  try { current = Util::getSysctlString("security.mac.portacl.rules"); } catch (...) {}
  writePortaclRules(MacPure::mergePortaclRules(current, portaclTokens(rules)));
}

void removePortaclRules(const std::vector<PortaclRule> &rules) {
  std::string current;
  try { current = Util::getSysctlString("security.mac.portacl.rules"); } catch (...) {}
  writePortaclRules(MacPure::removePortaclRules(current, portaclTokens(rules)));
}

}
