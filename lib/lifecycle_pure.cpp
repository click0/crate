// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "lifecycle_pure.h"

#include <cctype>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <vector>

namespace LifecyclePure {

namespace {

// Decimal number right after `key":` (optional whitespace) at or after
// `from`, bounded by `to`. False when absent or not a plain number.
bool numberAfterKey(const std::string &s, size_t from, size_t to,
                    const std::string &key, uint64_t &out) {
  const std::string needle = "\"" + key + "\":";
  size_t p = s.find(needle, from);
  if (p == std::string::npos || p >= to) return false;
  p += needle.size();
  while (p < to && (s[p] == ' ' || s[p] == '\t')) p++;
  if (p >= to || !std::isdigit((unsigned char)s[p])) return false;
  uint64_t v = 0;
  size_t digits = 0;
  while (p < to && std::isdigit((unsigned char)s[p])) {
    const uint64_t d = (uint64_t)(s[p] - '0');
    if (++digits > 20 || v > (UINT64_MAX - d) / 10) return false;   // overflow
    v = v * 10 + d;
    p++;
  }
  out = v;
  return true;
}

} // namespace

bool parseNetstatIfaceBytesJson(const std::string &json, const std::string &iface,
                                uint64_t &ibytes, uint64_t &obytes) {
  if (iface.empty() || json.empty() || json[0] != '{') return false;
  const std::string nameField = "\"name\":\"" + iface + "\"";
  size_t at = json.find(nameField);
  if (at == std::string::npos) return false;
  // The interface object runs from the '{' before "name" to the
  // matching '}' — libxo emits flat objects here, so the next '}' is it.
  size_t objStart = json.rfind('{', at);
  size_t objEnd   = json.find('}', at);
  if (objStart == std::string::npos || objEnd == std::string::npos) return false;
  uint64_t in = 0, out = 0;
  if (!numberAfterKey(json, objStart, objEnd, "received-bytes", in)) return false;
  if (!numberAfterKey(json, objStart, objEnd, "sent-bytes", out)) return false;
  ibytes = in;
  obytes = out;
  return true;
}

} // namespace LifecyclePure

namespace LifecyclePure {

#define LP_STR(x) static_cast<std::ostringstream&&>(std::ostringstream() << x).str()

// 1.1.172
bool parseNetstatIfaceBytesTable(const std::string &table, uint64_t &ibytes, uint64_t &obytes) {
  auto words = [](const std::string &line) {
    std::vector<std::string> w;
    std::istringstream is(line);
    for (std::string s; is >> s;) w.push_back(s);
    return w;
  };
  auto number = [](const std::string &s, uint64_t &out) {
    if (s.empty() || s.size() > 20) return false;
    uint64_t v = 0;
    for (char c : s) {
      if (c < '0' || c > '9') return false;
      const uint64_t d = (uint64_t)(c - '0');
      if (v > (UINT64_MAX - d) / 10) return false;
      v = v * 10 + d;
    }
    out = v;
    return true;
  };
  std::istringstream is(table);
  size_t in = 0, out = 0, columns = 0;
  for (std::string line; std::getline(is, line);) {
    const auto w = words(line);
    if (w.empty()) continue;
    if (columns == 0) {
      for (size_t i = 0; i < w.size(); i++) {
        if (w[i] == "Ibytes") in = i + 1;
        if (w[i] == "Obytes") out = i + 1;
      }
      if (in == 0 || out == 0) { in = out = 0; continue; }   // not the header yet
      columns = w.size();
      continue;
    }
    // a line that has every column (one without an address has fewer)
    uint64_t i = 0, o = 0;
    if (w.size() != columns || !number(w[in - 1], i) || !number(w[out - 1], o)) return false;
    ibytes = i;
    obytes = o;
    return true;
  }
  return false;
}

// --- 1.1.171: what rctl(8) printed ---

std::map<std::string, std::string> rctlUsageOf(const std::string &text) {
  std::map<std::string, std::string> usage;
  std::istringstream is(text);
  for (std::string line; std::getline(is, line);) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
    const auto eq = line.find('=');
    if (eq == std::string::npos || eq == 0) continue;
    usage[line.substr(0, eq)] = line.substr(eq + 1);
  }
  return usage;
}

std::map<std::string, std::string> rctlLimitsOf(const std::string &text) {
  std::map<std::string, std::string> limits;
  std::map<std::string, bool> denied;   // the resource's amount is a deny rule's
  std::istringstream is(text);
  for (std::string line; std::getline(is, line);) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
    // subject:id:resource:action=amount[/per] — no ':' in a jail's name
    const auto c1 = line.find(':');
    if (c1 == std::string::npos) continue;
    const auto c2 = line.find(':', c1 + 1);
    if (c2 == std::string::npos) continue;
    const auto c3 = line.find(':', c2 + 1);
    if (c3 == std::string::npos) continue;
    const auto eq = line.find('=', c3 + 1);
    if (eq == std::string::npos) continue;
    const std::string resource = line.substr(c2 + 1, c3 - c2 - 1);
    const std::string action = line.substr(c3 + 1, eq - c3 - 1);
    std::string amount = line.substr(eq + 1);
    if (const auto per = amount.find('/'); per != std::string::npos) amount.erase(per);
    if (resource.empty() || amount.empty()) continue;
    const bool deny = action == "deny";
    if (limits.count(resource) && denied[resource] && !deny) continue;
    limits[resource] = amount;
    denied[resource] = deny;
  }
  return limits;
}

bool rctlAmount(const std::string &s, uint64_t &out) {
  size_t i = 0;
  uint64_t whole = 0;
  for (; i < s.size() && std::isdigit((unsigned char)s[i]); i++) {
    const uint64_t d = (uint64_t)(s[i] - '0');
    if (whole > (UINT64_MAX - d) / 10) return false;
    whole = whole * 10 + d;
  }
  if (i == 0) return false;
  // one or more digits of a fraction, as humanize_number(3) prints "1.5G"
  uint64_t frac = 0, fracDiv = 1;
  if (i < s.size() && s[i] == '.') {
    const size_t from = ++i;
    for (; i < s.size() && std::isdigit((unsigned char)s[i]); i++) {
      if (fracDiv > 100000) continue;   // past what a suffix can carry
      frac = frac * 10 + (uint64_t)(s[i] - '0');
      fracDiv *= 10;
    }
    if (i == from) return false;
  }
  unsigned shift = 0;
  if (i < s.size()) {
    switch (s[i]) {
    case 'K': case 'k': shift = 10; break;
    case 'M': case 'm': shift = 20; break;
    case 'G': case 'g': shift = 30; break;
    case 'T': case 't': shift = 40; break;
    case 'P': case 'p': shift = 50; break;
    case 'E': case 'e': shift = 60; break;
    default: return false;
    }
    i++;
  }
  if (i != s.size()) return false;
  if (shift == 0 && fracDiv != 1) return false;   // "1.5" of nothing
  if (shift != 0 && whole > (UINT64_MAX >> shift)) return false;
  const uint64_t unit = (uint64_t)1 << shift;
  const uint64_t base = whole * unit;
  const uint64_t part = fracDiv == 1 ? 0 : (uint64_t)((long double)unit * (long double)frac / (long double)fracDiv);
  if (base > UINT64_MAX - part) return false;
  out = base + part;
  return true;
}

int rctlPercent(const std::string &usage, const std::string &limit) {
  uint64_t u = 0, l = 0;
  if (!rctlAmount(usage, u) || !rctlAmount(limit, l) || l == 0) return -1;
  const long double pct = (long double)u * 100 / (long double)l;
  return pct > 1000000 ? 1000000 : (int)pct;
}

std::string limitBytes(const std::string &limit) {
  uint64_t amount = 0;
  return rctlAmount(limit, amount) ? humanBytes(amount) : limit;
}

std::string humanBytes(uint64_t bytes) {
  if (bytes >= (1ULL << 30))
    return LP_STR(std::fixed << std::setprecision(1)
                  << (double)bytes / (1ULL << 30) << "G");
  if (bytes >= (1ULL << 20))
    return LP_STR(std::fixed << std::setprecision(1)
                  << (double)bytes / (1ULL << 20) << "M");
  if (bytes >= (1ULL << 10))
    return LP_STR(std::fixed << std::setprecision(1)
                  << (double)bytes / (1ULL << 10) << "K");
  return LP_STR(bytes << "B");
}

}
