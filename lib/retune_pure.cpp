// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "retune_pure.h"
#include "pathnames.h"   // 1.1.139: CRATE_PATH_RCTL

#include <cstdio>
#include <set>
#include <sstream>

namespace RetunePure {

namespace {

// Keys that take a percentage value (of one core, 0..kMaxPcpu, no suffix).
const std::set<std::string> &percentKeys() {
  static const std::set<std::string> k = {"pcpu"};
  return k;
}

// Keys that take a byte rate or absolute byte count (K/M/G/T allowed).
// 1.1.102: + coredumpsize, msgqsize.
const std::set<std::string> &byteKeys() {
  static const std::set<std::string> k = {
    "memoryuse", "vmemoryuse",
    "readbps", "writebps",
    "swapuse", "stacksize", "datasize", "memorylocked",
    "shmsize", "coredumpsize", "msgqsize",
  };
  return k;
}

// Keys that take a plain integer (operations / counts, and the two
// times in seconds, no suffix). 1.1.102: + pseudoterminals, the SysV IPC
// counts and cputime / wallclock — the spec's `limits` took all 25 of
// rctl(8)'s resources, this list 15, so the other ten passed `crate
// validate` and were refused by set_rctl at run time. "cpuset" is gone:
// it is no rctl resource (rctl -a refused it), cpuset(1) is the spec's
// security/cpuset.
const std::set<std::string> &intKeys() {
  static const std::set<std::string> k = {
    "readiops", "writeiops",
    "maxproc", "openfiles", "nthr", "pseudoterminals",
    "msgqqueued", "nmsgq", "nsem", "nsemop", "nshm",
    "cputime", "wallclock",
  };
  return k;
}

bool isAllDigits(const std::string &s) {
  if (s.empty()) return false;
  for (char c : s) if (c < '0' || c > '9') return false;
  return true;
}

bool isPcpu(const std::string &s) {
  if (!isAllDigits(s) || s.size() > 7) return false;
  long n = 0;
  for (char c : s) n = n * 10 + (c - '0');
  return n <= kMaxPcpu;
}

bool isHumanSize(const std::string &s) {
  // <integer-or-decimal>[KkMmGgTt]?
  if (s.empty()) return false;
  size_t end = s.size();
  char suf = s.back();
  if (suf == 'K' || suf == 'k' || suf == 'M' || suf == 'm'
   || suf == 'G' || suf == 'g' || suf == 'T' || suf == 't')
    end--;
  if (end == 0) return false;          // suffix only, no digits
  bool sawDot = false, sawDigit = false;
  for (size_t i = 0; i < end; i++) {
    char c = s[i];
    if (c >= '0' && c <= '9') { sawDigit = true; continue; }
    if (c == '.' && !sawDot)  { sawDot = true; continue; }
    return false;
  }
  return sawDigit;
}

} // anon

const std::vector<std::string> &rctlResources() {
  static const std::vector<std::string> all = [] {
    std::set<std::string> s(percentKeys());
    s.insert(byteKeys().begin(), byteKeys().end());
    s.insert(intKeys().begin(), intKeys().end());
    return std::vector<std::string>(s.begin(), s.end());
  }();
  return all;
}

std::string validateRctlKey(const std::string &key) {
  if (key.empty()) return "rctl key is empty";
  if (percentKeys().count(key) || byteKeys().count(key) || intKeys().count(key))
    return "";
  // Build a help message that points the operator at the supported
  // set instead of just shrugging (1.1.102: the whole set, generated).
  std::ostringstream os;
  os << "unknown rctl key '" << key << "'; supported:";
  const char *sep = " ";
  for (auto &r : rctlResources()) { os << sep << r; sep = ", "; }
  return os.str();
}

std::string validateRctlValue(const std::string &key,
                              const std::string &rawValue) {
  if (rawValue.empty())
    return "value for '" + key + "' is empty";
  if (rawValue.size() > 32)
    return "value for '" + key + "' is unreasonably long";
  if (percentKeys().count(key)) {
    if (!isPcpu(rawValue))
      return "value for '" + key + "' must be an integer 0.." + std::to_string(kMaxPcpu)
             + " (percent of one core, 100 per core), got '" + rawValue + "'";
    return "";
  }
  if (byteKeys().count(key)) {
    if (!isHumanSize(rawValue))
      return "value for '" + key
           + "' must be a number with optional K/M/G/T suffix, got '"
           + rawValue + "'";
    return "";
  }
  if (intKeys().count(key)) {
    if (!isAllDigits(rawValue))
      return "value for '" + key + "' must be a non-negative integer, got '" + rawValue + "'";
    return "";
  }
  // Should not reach (validateRctlKey would have caught it).
  return "value validation: unknown key class for '" + key + "'";
}

std::string validatePairs(const std::vector<RctlPair> &pairs) {
  if (pairs.empty())
    return "at least one --rctl KEY=VALUE pair is required";
  for (size_t i = 0; i < pairs.size(); i++) {
    auto &p = pairs[i];
    if (auto e = validateRctlKey(p.key); !e.empty())
      return "rctl[" + std::to_string(i) + "]: " + e;
    if (auto e = validateRctlValue(p.key, p.rawValue); !e.empty())
      return "rctl[" + std::to_string(i) + "]: " + e;
  }
  return "";
}

long parseHumanSize(const std::string &s) {
  if (s.empty()) return -1;
  long mult = 1;
  std::string body = s;
  switch (body.back()) {
    case 'K': case 'k': mult = 1024L;                          body.pop_back(); break;
    case 'M': case 'm': mult = 1024L * 1024L;                  body.pop_back(); break;
    case 'G': case 'g': mult = 1024L * 1024L * 1024L;          body.pop_back(); break;
    case 'T': case 't': mult = 1024L * 1024L * 1024L * 1024L;  body.pop_back(); break;
    default: break;
  }
  if (body.empty()) return -1;
  // Decimal-point support: "1.5M" → 1.5 * 1048576 = 1572864.
  bool sawDot = false;
  long whole = 0, frac = 0, fracDigits = 0;
  for (char c : body) {
    if (c == '.') {
      if (sawDot) return -1;
      sawDot = true;
      continue;
    }
    if (c < '0' || c > '9') return -1;
    if (!sawDot) {
      whole = whole * 10 + (c - '0');
    } else {
      frac = frac * 10 + (c - '0');
      fracDigits++;
      if (fracDigits > 9) return -1;        // sanity
    }
  }
  long fracDenom = 1;
  for (long i = 0; i < fracDigits; i++) fracDenom *= 10;
  // total = (whole + frac/fracDenom) * mult
  long whole_part = whole * mult;
  long frac_part  = (frac * mult) / fracDenom;
  return whole_part + frac_part;
}

const char *rctlAction(const std::string &key) {
  if (key == "readbps" || key == "writebps" || key == "readiops" || key == "writeiops")
    return "throttle";
  if (key == "cputime" || key == "wallclock")
    return "sigkill";
  return "deny";
}

std::string rctlRule(const std::string &subject, const std::string &key,
                     const std::string &value) {
  return rctlRuleFilter(subject, key) + "=" + value;
}

std::string rctlRuleFilter(const std::string &subject, const std::string &key) {
  return subject + ":" + key + ":" + rctlAction(key);
}

std::vector<std::string> buildSetArgv(int jid, const RctlPair &p) {
  return {CRATE_PATH_RCTL, "-a", rctlRule("jail:" + std::to_string(jid), p.key, p.rawValue)};
}

std::vector<std::string> buildClearArgv(int jid, const std::string &key) {
  return {CRATE_PATH_RCTL, "-r", rctlRuleFilter("jail:" + std::to_string(jid), key)};
}

std::vector<std::string> buildShowArgv(int jid) {
  return {CRATE_PATH_RCTL, "-u", "jail:" + std::to_string(jid)};
}

std::vector<std::string> buildShowArgv(const std::string &subject) {
  return {CRATE_PATH_RCTL, "-u", subject};
}

// --- 1.1.139 ---

std::string jailSubject(const std::string &kernelName) {
  if (kernelName.empty() || kernelName.size() >= 256) return "";   // MAXHOSTNAMELEN
  for (unsigned char c : kernelName)
    if (c <= ' ' || c == 0x7f || c == ':' || c == '/' || c == '=' || c == ',')
      return "";
  return "jail:" + kernelName;
}

std::string jailSubjectOf(const std::string &kernelName, int jid) {
  std::string s = jailSubject(kernelName);
  return s.empty() ? "jail:" + std::to_string(jid) : s;
}

std::vector<std::string> buildSetArgv(const std::string &subject, const RctlPair &p) {
  return {CRATE_PATH_RCTL, "-a", rctlRule(subject, p.key, p.rawValue)};
}

std::vector<std::string> buildClearArgv(const std::string &subject, const std::string &key) {
  return {CRATE_PATH_RCTL, "-r", rctlRuleFilter(subject, key)};
}

std::vector<std::string> buildListArgv(const std::string &subject, const std::string &key) {
  return {CRATE_PATH_RCTL, "-n", rctlRuleFilter(subject, key)};
}

bool rctlAmount(const std::string &raw, unsigned long long &out) {
  if (raw.empty() || raw.size() > 32) return false;
  unsigned long long mult = 1;
  std::string body = raw;
  switch (body.back()) {
    case 'K': case 'k': mult = 1ull << 10; body.pop_back(); break;
    case 'M': case 'm': mult = 1ull << 20; body.pop_back(); break;
    case 'G': case 'g': mult = 1ull << 30; body.pop_back(); break;
    case 'T': case 't': mult = 1ull << 40; body.pop_back(); break;
    default: break;
  }
  const unsigned long long kMax = 0x7fffffffffffffffull;   // the kernel's int64
  unsigned long long whole = 0, frac = 0, den = 1;
  bool dot = false, digit = false;
  for (char c : body) {
    if (c == '.') {
      if (dot) return false;
      dot = true;
      continue;
    }
    if (c < '0' || c > '9') return false;
    digit = true;
    unsigned d = (unsigned)(c - '0');
    if (!dot) {
      if (whole > (kMax - d) / 10) return false;
      whole = whole * 10 + d;
    } else {
      if (den == 1000000000ull) return false;   // 9 digits, as parseHumanSize
      frac = frac * 10 + d;
      den *= 10;
    }
  }
  if (!digit || whole > kMax / mult) return false;
  // frac < den: frac * mult / den < mult; the product alone needs 70 bits
  unsigned long long part = (unsigned long long)((unsigned __int128)frac * mult / den);
  if (whole * mult > kMax - part) return false;
  out = whole * mult + part;
  return true;
}

std::string composeCaps(const std::vector<std::pair<std::string, std::string>> &pairs,
                        std::vector<Cap> &out) {
  std::vector<Cap> caps;
  for (const auto &kv : pairs) {
    if (auto e = validateRctlKey(kv.first); !e.empty()) return "rctl_umbrella." + kv.first + ": " + e;
    if (auto e = validateRctlValue(kv.first, kv.second); !e.empty())
      return "rctl_umbrella." + kv.first + ": " + e;
    if (findCap(caps, kv.first)) return "rctl_umbrella." + kv.first + " is given twice";
    Cap c{kv.first, kv.second, 0};
    if (!rctlAmount(kv.second, c.amount))
      return "rctl_umbrella." + kv.first + ": '" + kv.second + "' is more than rctl(8) holds";
    caps.push_back(c);
  }
  out = caps;
  return "";
}

const Cap *findCap(const std::vector<Cap> &caps, const std::string &key) {
  for (const auto &c : caps)
    if (c.key == key) return &c;
  return nullptr;
}

std::string capRefusal(const std::vector<Cap> &caps, const std::string &key,
                       const std::string &rawValue) {
  const Cap *c = findCap(caps, key);
  if (!c) return "";
  unsigned long long v = 0;
  if (!rctlAmount(rawValue, v) || v > c->amount)
    return key + "=" + rawValue + " is above the cap on each jail of a per-user caller "
           "(crated.conf rctl_umbrella." + key + ": " + c->raw + ")";
  return "";
}

std::string capRule(const std::string &subject, const Cap &c) {
  return rctlRule(subject, c.key, std::to_string(c.amount));
}

std::vector<std::string> rulesBesideCap(const std::string &listing,
                                        const std::string &subject, const Cap &c) {
  const std::string prefix = rctlRuleFilter(subject, c.key) + "=";
  const std::string amount = std::to_string(c.amount);
  std::vector<std::string> out;
  std::istringstream in(listing);
  std::string line;
  while (std::getline(in, line)) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
    if (line.size() <= prefix.size() || line.compare(0, prefix.size(), prefix) != 0) continue;
    std::string rest = line.substr(prefix.size());
    if (!isAllDigits(rest) || rest == amount) continue;   // "/<per>" is not all digits
    out.push_back(line);
  }
  return out;
}

} // namespace RetunePure
