// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "mac_pure.h"

#include <algorithm>
#include <sstream>

namespace MacPure {

std::string formatPortaclRule(int uid, const std::string &proto, int port) {
  std::ostringstream ss;
  ss << "uid:" << uid << ":" << proto << ":" << port;
  return ss.str();
}

std::vector<std::string> splitPortaclRules(const std::string &value) {
  std::vector<std::string> out;
  std::string cur;
  auto flush = [&]() {
    size_t b = cur.find_first_not_of(" \t\n");
    size_t e = cur.find_last_not_of(" \t\n");
    if (b != std::string::npos) out.push_back(cur.substr(b, e - b + 1));
    cur.clear();
  };
  for (char c : value) {
    if (c == ',') flush();
    else cur.push_back(c);
  }
  flush();
  return out;
}

static std::string join(const std::vector<std::string> &rules) {
  std::string out;
  for (const auto &r : rules) {
    if (!out.empty()) out += ',';
    out += r;
  }
  return out;
}

std::string mergePortaclRules(const std::string &current,
                              const std::vector<std::string> &ours) {
  auto rules = splitPortaclRules(current);
  for (const auto &r : ours) {
    if (r.empty()) continue;
    if (std::find(rules.begin(), rules.end(), r) == rules.end())
      rules.push_back(r);
  }
  return join(rules);
}

std::string removePortaclRules(const std::string &current,
                               const std::vector<std::string> &ours) {
  auto rules = splitPortaclRules(current);
  std::vector<std::string> kept;
  for (const auto &r : rules)
    if (std::find(ours.begin(), ours.end(), r) == ours.end())
      kept.push_back(r);
  return join(kept);
}

// --- 1.1.176: mac_bsdextended (ugidfw) rules ---

static std::vector<std::string> words(const std::string &s) {
  std::vector<std::string> out;
  std::istringstream is(s);
  std::string w;
  while (is >> w) out.push_back(w);
  return out;
}

std::string checkUgidfwRule(const std::string &rule) {
  const auto w = words(rule);
  if (w.empty()) return "the rule is empty";
  if (w[0] != "subject")
    return "the rule starts with 'subject' (subject [uid U] [gid G] object ... mode M)";
  size_t object = 0;
  for (size_t i = 1; i < w.size(); i++)
    if (w[i] == "object") {
      if (object) return "the rule has 'object' twice";
      object = i;
    }
  if (!object) return "the rule has no 'object' clause";
  if (std::find(w.begin() + object, w.end(), "mode") == w.end())
    return "the rule has no 'mode'";
  for (size_t i = 1; i < object; i++)
    if (w[i] == "jailid")
      return "'jailid' is crate's to set: the rule is held to the container's own jail";
  if (object > 1 && w[1] == "not")
    return "'subject not' would negate the container's jail too; "
           "write '!' before the condition it is for (subject ! uid 0 ...)";
  if (w[object - 1] == "!")
    return "'!' before 'object' negates nothing";
  return "";
}

std::vector<std::string> ugidfwRuleForJail(const std::string &rule, int jid) {
  auto w = words(rule);
  auto object = std::find(w.begin(), w.end(), "object");
  object = w.insert(object, std::to_string(jid));
  w.insert(object, "jailid");
  return w;
}

std::vector<int> ugidfwSlotsOfJail(const std::string &listOutput, int jid) {
  std::vector<int> slots;
  const std::string want = std::to_string(jid);
  std::istringstream is(listOutput);
  std::string line;
  while (std::getline(is, line)) {
    const auto w = words(line);
    // "<slot> subject ..."; the first line, "N slots, M rules", is not one
    if (w.size() < 3 || w[1] != "subject") continue;
    if (w[0].empty() || w[0].size() > 6 ||
        w[0].find_first_not_of("0123456789") != std::string::npos) continue;
    if (w[2] == "not") continue;   // the whole subject negated, the jail with it
    for (size_t i = 2; i + 1 < w.size() && w[i] != "object"; i++)
      if (w[i] == "jailid" && w[i + 1] == want && w[i - 1] != "!") {
        slots.push_back(std::stoi(w[0]));
        break;
      }
  }
  return slots;
}

} // namespace MacPure
