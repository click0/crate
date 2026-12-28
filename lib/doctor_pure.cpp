// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "doctor_pure.h"
#include "json_pure.h"

#include <algorithm>
#include <iomanip>
#include <sstream>

namespace DoctorPure {

const char *severityLabel(Severity s) {
  switch (s) {
  case Severity::Pass: return "PASS";
  case Severity::Warn: return "WARN";
  case Severity::Fail: return "FAIL";
  }
  return "?";
}

Counts tally(const Report &r) {
  Counts c;
  for (const auto &ch : r.checks) {
    switch (ch.severity) {
    case Severity::Pass: c.pass++; break;
    case Severity::Warn: c.warn++; break;
    case Severity::Fail: c.fail++; break;
    }
  }
  return c;
}

Check passCheck(const std::string &category, const std::string &name,
                const std::string &detail) {
  return Check{category, name, Severity::Pass, detail};
}

Check warnCheck(const std::string &category, const std::string &name,
                const std::string &detail) {
  return Check{category, name, Severity::Warn, detail};
}

Check failCheck(const std::string &category, const std::string &name,
                const std::string &detail) {
  return Check{category, name, Severity::Fail, detail};
}

namespace {

// 1.1.29: delegates to the shared escaper (was a private copy).
std::string jsonEscape(const std::string &s) { return JsonPure::escape(s); }

// Stable category order so `crate doctor` output diffs cleanly across
// runs. Categories not in this list sort alphabetically after the
// known ones — operators can add their own without us caring.
int categoryRank(const std::string &c) {
  if (c == "kernel")     return 0;
  if (c == "command")    return 1;
  if (c == "filesystem") return 2;
  if (c == "zfs")        return 3;
  if (c == "config")     return 4;
  if (c == "jails")      return 5;
  if (c == "audit")      return 6;
  if (c == "auto-fw")    return 7;  // 0.8.9
  if (c == "network")    return 8;  // 0.8.14
  if (c == "gui")        return 9;  // 0.8.23
  if (c == "native-api") return 10; // 0.8.26
  // 1.1.61: `crate audit` (view from inside a jail) shares the renderer.
  if (c == "probe")        return 11;
  if (c == "jail")         return 12;
  if (c == "mounts")       return 13;
  if (c == "devfs")        return 14;
  if (c == "interfaces")   return 15;
  if (c == "sockets")      return 16;
  if (c == "processes")    return 17;
  if (c == "connectivity") return 18;
  return 100;  // unknown -> after known
}

// ANSI 16-colour codes (matching rang::fg).
const char *colourFor(Severity s, bool noColor) {
  if (noColor) return "";
  switch (s) {
  case Severity::Pass: return "\x1b[32m";  // green
  case Severity::Warn: return "\x1b[33m";  // yellow
  case Severity::Fail: return "\x1b[31m";  // red
  }
  return "";
}
const char *resetColour(bool noColor) {
  return noColor ? "" : "\x1b[0m";
}

} // anon

std::string renderText(const Report &rIn, bool noColor) {
  // Sort checks: by category-rank, then by category name (for unknowns
  // that share rank 100), then by name.
  auto checks = rIn.checks;
  std::stable_sort(checks.begin(), checks.end(),
    [](const Check &a, const Check &b) {
      auto ra = categoryRank(a.category);
      auto rb = categoryRank(b.category);
      if (ra != rb) return ra < rb;
      if (a.category != b.category) return a.category < b.category;
      return a.name < b.name;
    });

  // Compute column widths so output is aligned.
  std::size_t nameW = 0;
  for (const auto &ch : checks)
    if (ch.name.size() > nameW) nameW = ch.name.size();
  if (nameW > 40) nameW = 40;  // hard cap so a pathological name
                               // doesn't blow up the whole layout

  std::ostringstream o;
  std::string lastCategory;
  for (const auto &ch : checks) {
    if (ch.category != lastCategory) {
      if (!lastCategory.empty()) o << "\n";
      o << ch.category << ":\n";
      lastCategory = ch.category;
    }
    o << "  ["
      << colourFor(ch.severity, noColor)
      << severityLabel(ch.severity)
      << resetColour(noColor)
      << "] "
      << std::left << std::setw((int)nameW) << ch.name;
    if (!ch.detail.empty())
      o << "  " << ch.detail;
    o << "\n";
  }
  // Summary
  auto c = tally(rIn);
  o << "\nSummary: "
    << colourFor(Severity::Pass, noColor) << c.pass << " PASS" << resetColour(noColor) << ", "
    << colourFor(Severity::Warn, noColor) << c.warn << " WARN" << resetColour(noColor) << ", "
    << colourFor(Severity::Fail, noColor) << c.fail << " FAIL" << resetColour(noColor) << "\n";
  return o.str();
}

std::string renderJson(const Report &r) {
  std::ostringstream o;
  o << "{\"schema\":" << kJsonSchema << ",\"checks\":[";
  for (std::size_t i = 0; i < r.checks.size(); i++) {
    if (i > 0) o << ",";
    const auto &ch = r.checks[i];
    o << "{\"category\":\""  << jsonEscape(ch.category) << "\","
      << "\"name\":\""        << jsonEscape(ch.name)     << "\","
      << "\"severity\":\""    << severityLabel(ch.severity) << "\","
      << "\"detail\":\""      << jsonEscape(ch.detail)   << "\"}";
  }
  auto c = tally(r);
  o << "],\"summary\":{"
    << "\"pass\":" << c.pass << ","
    << "\"warn\":" << c.warn << ","
    << "\"fail\":" << c.fail << "}}";
  return o.str();
}

Check zpoolCheck(const std::string &statusX) {
  if (statusX.find("all pools are healthy") != std::string::npos)
    return passCheck("zfs", "zpool", "all pools healthy");
  // the first line that has something on it says what is wrong
  std::string first;
  {
    std::istringstream is(statusX);
    for (std::string line; first.empty() && std::getline(is, line);)
      if (line.find_first_not_of(" \t\r") != std::string::npos) first = line;
  }
  if (first.empty() || statusX.find("no pools available") != std::string::npos)
    return warnCheck("zfs", "zpool", "no ZFS pools imported — most crate features need ZFS");
  return failCheck("zfs", "zpool", first);
}

int exitCodeFor(const Report &r) {
  auto c = tally(r);
  if (c.fail > 0) return 2;
  if (c.warn > 0) return 1;
  return 0;
}

} // namespace DoctorPure
