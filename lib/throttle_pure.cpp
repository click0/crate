// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "throttle_pure.h"
#include "netaddr_pure.h"
#include "json_pure.h"     // 1.1.165: showJson

#include <algorithm>
#include <sstream>

namespace ThrottlePure {

namespace {

// 1.1.30: shared, verified-identical predicates (lib/netaddr_pure.h).
using NetAddrPure::isV4Octet;

bool isAllDigits(const std::string &s) {
  if (s.empty()) return false;
  for (char c : s) if (c < '0' || c > '9') return false;
  return true;
}

bool endsWith(const std::string &s, const std::string &suf) {
  if (s.size() < suf.size()) return false;
  return s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

bool numericPrefixOk(const std::string &s, size_t bodyLen) {
  // Accept integer or decimal: "10", "1.5". Body must be ≥1 char.
  if (bodyLen == 0) return false;
  bool sawDot = false, sawDigit = false;
  for (size_t i = 0; i < bodyLen; i++) {
    char c = s[i];
    if (c >= '0' && c <= '9') { sawDigit = true; continue; }
    if (c == '.' && !sawDot)  { sawDot = true; continue; }
    return false;
  }
  return sawDigit;
}

// "<digits>[.<digits>]" times `mult`, when that is a whole number an int64
// holds (up to 9 digits after the point)
bool scaled(const std::string &num, unsigned long long mult, unsigned long long &out) {
  unsigned __int128 v = 0, den = 1;
  bool dot = false, digit = false;
  for (char c : num) {
    if (c == '.') {
      if (dot) return false;
      dot = true;
      continue;
    }
    if (c < '0' || c > '9') return false;
    digit = true;
    if (dot) {
      if (den >= 1000000000ull) return false;
      den *= 10;
    }
    v = v * 10 + (unsigned)(c - '0');
    if (v > ((unsigned __int128)1 << 90)) return false;
  }
  if (!digit) return false;
  v *= mult;
  if (v % den != 0) return false;
  v /= den;
  if (v > 0x7fffffffffffffffull) return false;
  out = (unsigned long long)v;
  return true;
}

// A rate's unit: ipfw(8) counts them in thousands
struct RateUnit { const char *suffix; unsigned long long mult; bool bytes; };
const RateUnit kRateUnits[] = {
  {"Kbit/s", 1000ull, false}, {"Mbit/s", 1000000ull, false}, {"Gbit/s", 1000000000ull, false},
  {"KB/s", 1000ull, true}, {"MB/s", 1000000ull, true}, {"GB/s", 1000000000ull, true},
};
// A size's: 1024-based, as ipfw(8) reads `burst` and `queue`
struct SizeUnit { const char *suffix; unsigned long long mult; };
const SizeUnit kSizeUnits[] = {{"KB", 1ull << 10}, {"MB", 1ull << 20}, {"GB", 1ull << 30}};

} // anon

std::string validateRate(const std::string &rate) {
  if (rate.empty()) return "rate is empty";
  if (rate.size() > 32) return "rate is unreasonably long";
  // bit/s and byte/s suffixes (uppercase B is mandatory)
  for (const auto &u : kRateUnits)
    if (endsWith(rate, u.suffix)) {
      auto bodyLen = rate.size() - std::string(u.suffix).size();
      if (!numericPrefixOk(rate, bodyLen))
        return "rate body must be a number, got '" + rate + "'";
      // 1.1.160: what ipfw(8) gets is a whole number (ipfwRate)
      unsigned long long n = 0;
      if (!scaled(rate.substr(0, bodyLen), u.mult, n))
        return "rate '" + rate + "' is not a whole number of " + (u.bytes ? "bytes/s" : "bit/s")
               + ", or is more than ipfw(8) holds";
      return "";
    }
  // Plain bytes/s (integer only — no decimal for raw bytes).
  if (isAllDigits(rate)) return "";
  return "rate must be 'NK?bit/s', 'NK?B/s', or a plain integer (bytes/s); got '" + rate + "'";
}

std::string validateBurst(const std::string &burst) {
  if (burst.empty()) return "";          // empty = no burst
  if (burst.size() > 32) return "burst is unreasonably long";
  for (const auto &u : kSizeUnits)
    if (endsWith(burst, u.suffix)) {
      auto bodyLen = burst.size() - std::string(u.suffix).size();
      if (!numericPrefixOk(burst, bodyLen))
        return "burst body must be a number, got '" + burst + "'";
      unsigned long long n = 0;
      if (!scaled(burst.substr(0, bodyLen), u.mult, n))   // 1.1.160
        return "burst '" + burst + "' is not a whole number of bytes, or is more than ipfw(8) holds";
      return "";
    }
  if (isAllDigits(burst)) return "";
  return "burst must be 'NK?B' or a plain integer (bytes); got '" + burst + "'";
}

std::string validateQueue(const std::string &queue) {
  if (queue.empty()) return "";          // empty = dummynet default
  if (queue.size() > 32) return "queue is unreasonably long";
  // Slot count: plain integer 1..1000.
  if (isAllDigits(queue)) {
    long n = 0;
    for (char c : queue) n = n * 10 + (c - '0');
    if (n < 1 || n > 1000)
      return "queue (slot count) must be 1..1000";
    return "";
  }
  // Or byte size: "100KB", "1MB"
  for (const auto &u : kSizeUnits) {
    if (u.mult > (1ull << 20)) break;   // no GB: dummynet's own limit is 1 MB by default
    if (endsWith(queue, u.suffix)) {
      auto bodyLen = queue.size() - std::string(u.suffix).size();
      if (!numericPrefixOk(queue, bodyLen))
        return "queue body must be a number, got '" + queue + "'";
      unsigned long long n = 0;
      if (!scaled(queue.substr(0, bodyLen), u.mult, n) || n == 0)   // 1.1.160
        return "queue '" + queue + "' is not a whole number of bytes above 0";
      return "";
    }
  }
  return "queue must be a slot count (1..1000) or 'NK?B'; got '" + queue + "'";
}

std::string ipfwRate(const std::string &rate) {
  if (isAllDigits(rate)) return rate + "B/s";
  if (rate.find('.') == std::string::npos) return rate;
  for (const auto &u : kRateUnits)
    if (endsWith(rate, u.suffix)) {
      unsigned long long n = 0;
      if (scaled(rate.substr(0, rate.size() - std::string(u.suffix).size()), u.mult, n))
        return std::to_string(n) + (u.bytes ? "B/s" : "bit/s");
    }
  return rate;
}

std::string ipfwBurst(const std::string &burst) {
  if (burst.find('.') == std::string::npos) return burst;
  for (const auto &u : kSizeUnits)
    if (endsWith(burst, u.suffix)) {
      unsigned long long n = 0;
      if (scaled(burst.substr(0, burst.size() - std::string(u.suffix).size()), u.mult, n))
        return std::to_string(n);
    }
  return burst;
}

std::string queueWithinLimits(const std::string &queue, long slotLimit, long byteLimit) {
  if (queue.empty()) return "";
  const std::string q = ipfwQueue(queue);   // "<slots>", or "<bytes>B"
  const bool bytes = !q.empty() && q.back() == 'B';
  unsigned long long n = 0;
  for (size_t i = 0; i + (bytes ? 1 : 0) < q.size(); i++) {
    if (q[i] < '0' || q[i] > '9') return "";   // validateQueue's to say
    if (n > (~0ull - 9) / 10) { n = ~0ull; break; }
    n = n * 10 + (unsigned)(q[i] - '0');
  }
  const long limit = bytes ? byteLimit : slotLimit;
  if (limit <= 0 || n <= (unsigned long long)limit) return "";
  if (bytes)
    return "queue " + queue + " (" + std::to_string(n) + " bytes) is more than this host's dummynet takes: "
           "net.inet.ip.dummynet.pipe_byte_limit is " + std::to_string(limit);
  return "queue " + queue + " (slots) is more than this host's dummynet takes: "
         "net.inet.ip.dummynet.pipe_slot_limit is " + std::to_string(limit)
         + " — raise the sysctl, or give the queue in bytes (256KB)";
}

std::string ipfwQueue(const std::string &queue) {
  for (const auto &u : kSizeUnits)
    if (endsWith(queue, u.suffix)) {
      unsigned long long n = 0;
      if (scaled(queue.substr(0, queue.size() - std::string(u.suffix).size()), u.mult, n))
        return std::to_string(n) + "B";
    }
  return queue;
}

std::string validateIp(const std::string &ip) {
  if (ip.empty()) return "jail IP is empty";
  if (ip.size() > 15) return "jail IP longer than 15 chars";
  size_t pos = 0;
  for (int i = 0; i < 4; i++) {
    auto dot = ip.find('.', pos);
    auto end = (i == 3) ? ip.size() : dot;
    if (i < 3 && dot == std::string::npos) return "jail IP missing octet";
    if (!isV4Octet(ip.substr(pos, end - pos)))
      return "jail IP has invalid octet";
    pos = (i == 3) ? ip.size() : (dot + 1);
  }
  if (pos != ip.size()) return "jail IP has trailing data";
  return "";
}

unsigned pipeIdForJail(int jid, bool egress) {
  // Two pipes per jail; allocations stable across daemon restarts.
  // jid * 2 + (egress ? 1 : 0), offset by kPipeBase.
  return kPipeBase + (unsigned)(jid * 2) + (egress ? 1u : 0u);
}

unsigned ruleIdForJail(int jid, bool egress) {
  return kRuleBase + (unsigned)(jid * 2) + (egress ? 1u : 0u);
}

std::string validateJidForIds(int jid) {
  if (jid < 1) return "jid must be >= 1";
  if (jid > 4999)
    return "jid " + std::to_string(jid) + " exceeds the throttle id space (max jid 4999): "
           "its pipes would be past crate's range (10000..19999)";
  return "";
}

std::string validateSpec(const ThrottleSpec &s) {
  if (!s.ingressRate.empty())
    if (auto e = validateRate(s.ingressRate); !e.empty())
      return "ingress rate: " + e;
  if (!s.egressRate.empty())
    if (auto e = validateRate(s.egressRate); !e.empty())
      return "egress rate: " + e;
  if (auto e = validateBurst(s.ingressBurst); !e.empty())
    return "ingress burst: " + e;
  if (auto e = validateBurst(s.egressBurst); !e.empty())
    return "egress burst: " + e;
  if (auto e = validateQueue(s.queue); !e.empty())
    return "queue: " + e;
  // Burst without rate is a no-op — flag it so the operator
  // notices the typo instead of seeing zero effect.
  if (!s.ingressBurst.empty() && s.ingressRate.empty())
    return "ingress burst given without ingress rate";
  if (!s.egressBurst.empty() && s.egressRate.empty())
    return "egress burst given without egress rate";
  return "";
}

bool hasAnyThrottle(const ThrottleSpec &s) {
  return !s.ingressRate.empty() || !s.egressRate.empty();
}

std::string planFor(const ThrottleSpec &s, bool clear, bool show, Plan &out) {
  if (auto e = validateSpec(s); !e.empty()) return e;
  if (!s.queue.empty() && !hasAnyThrottle(s))
    return "queue given without --ingress or --egress";
  if (!clear && !show && !hasAnyThrottle(s))
    return "at least one of --ingress, --egress, --clear, or --show is required";
  out = Plan();
  out.clear = clear;
  out.ingress = !s.ingressRate.empty();
  out.egress = !s.egressRate.empty();
  out.show = show;
  return "";
}

std::vector<std::string> buildQueueShowAllArgv() {
  return {"/sbin/ipfw", "queue", "show"};
}

std::vector<std::string> buildPipeShowAllArgv() {
  return {"/sbin/ipfw", "pipe", "show"};
}

// --- 1.1.161: leftovers ---

namespace {

// The number a line starts with, or -1
long leadingNumber(const std::string &line, size_t *end = nullptr) {
  size_t i = 0;
  long n = 0;
  while (i < line.size() && line[i] >= '0' && line[i] <= '9') {
    n = n * 10 + (line[i] - '0');
    if (n > 99999999) return -1;
    i++;
  }
  if (i == 0) return -1;
  if (end) *end = i;
  return n;
}

// "<digits>" as a number, or -1
long wholeNumber(const std::string &s) {
  size_t end = 0;
  long n = leadingNumber(s, &end);
  return (n >= 0 && end == s.size()) ? n : -1;
}

struct Rule {
  long number = -1;
  std::string text;           // the line after its number
  long bindPipe = -1;         // crate's bind of that pipe
  std::vector<long> pipes;    // the pipes it hands packets to
};

bool cratePipe(long p) { return p >= (long)kPipeBase && p < (long)kPipeBase + 10000; }

std::vector<Rule> rulesOf(const std::string &ipfwList, unsigned bindRule) {
  std::vector<Rule> rules;
  std::istringstream is(ipfwList);
  std::string line;
  while (std::getline(is, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::istringstream ws(line);
    std::vector<std::string> words;
    for (std::string w; ws >> w;) words.push_back(w);
    if (words.empty()) continue;
    Rule r;
    r.number = wholeNumber(words[0]);
    if (r.number < 0) continue;
    for (size_t i = 1; i < words.size(); i++)
      r.text += (i > 1 ? " " : "") + words[i];
    for (size_t i = 1; i + 1 < words.size(); i++)
      if (words[i] == "pipe")
        if (long p = wholeNumber(words[i + 1]); p >= 0) r.pipes.push_back(p);
    if (words.size() > 2 && words[1] == "pipe") {
      const long p = wholeNumber(words[2]);
      if (cratePipe(p) && (r.number == (long)bindRule
                           || r.number == p + ((long)kRuleBase - (long)kPipeBase)))
        r.bindPipe = p;
    }
    rules.push_back(r);
  }
  return rules;
}

// 1.1.163: the pipes a queue is on — `ipfw queue show` has a line a
// queue, "q00005  50 sl. 0 flows (1 buckets) sched 19994 weight 1 ...":
// the scheduler's number is the pipe's. (`ipfw pipe show` has such lines
// too, of each pipe's own queue: their scheduler is the pipe's number
// plus 65536, no pipe of crate's.)
std::set<long> pipesUnderQueues(const std::string &dummynet) {
  std::set<long> pipes;
  std::istringstream is(dummynet);
  std::string line;
  while (std::getline(is, line)) {
    if (line.size() < 2 || line[0] != 'q' || line[1] < '0' || line[1] > '9') continue;
    std::istringstream ws(line);
    std::string w, prev;
    while (ws >> w) {
      if (prev == "sched")
        if (long p = wholeNumber(w); cratePipe(p)) pipes.insert(p);
      prev = w;
    }
  }
  return pipes;
}

// bindGoes(rule): is that bind one of those that go; pipeGoes(pipe): is
// that pipe one to delete, unless something else uses it
template<class BindGoes, class PipeGoes>
Leftovers leftovers(const std::string &ipfwList, const std::string &pipeShow, unsigned bindRule,
                    BindGoes bindGoes, PipeGoes pipeGoes) {
  Leftovers left;
  const auto rules = rulesOf(ipfwList, bindRule);
  std::vector<bool> going(rules.size(), false);
  for (size_t i = 0; i < rules.size(); i++) {
    const auto &r = rules[i];
    going[i] = r.bindPipe >= 0 && bindGoes(r);
    if (r.number == (long)bindRule)
      (going[i] ? left.binds : left.others).push_back(r.text);
    else if (going[i])
      left.rules.push_back((unsigned)r.number);
  }
  if (left.binds.empty()) left.others.clear();   // nothing at that number is touched
  const auto queued = pipesUnderQueues(pipeShow);
  std::istringstream is(pipeShow);
  std::string line;
  std::set<long> seen;
  while (std::getline(is, line)) {
    // "10098:  10.000 Mbit/s    0 ms burst 0"
    size_t end = 0;
    long p = leadingNumber(line, &end);
    if (!cratePipe(p)) continue;
    if (end >= line.size() || line[end] != ':') continue;
    if (!pipeGoes(p) || !seen.insert(p).second) continue;
    // 1.1.163: used by any rule that stays (a bind of another interface
    // too), or by a queue
    bool used = queued.count(p) != 0;
    for (size_t i = 0; i < rules.size() && !used; i++)
      if (!going[i])
        for (long q : rules[i].pipes)
          if (q == p) used = true;
    (used ? left.kept : left.pipes).push_back((unsigned)p);
  }
  return left;
}

int jidOfPipe(long p) { return (int)((p - (long)kPipeBase) / 2); }

// Does the rule name that interface (`xmit epair0a`, `recv epair0a`, `via epair0a`)
bool namesIface(const std::string &text, const std::string &iface) {
  std::istringstream ws(text);
  std::string w, prev;
  while (ws >> w) {
    if ((prev == "xmit" || prev == "recv" || prev == "via") && w == iface) return true;
    prev = w;
  }
  return false;
}

} // anon

Leftovers leftoversOfJail(const std::string &ipfwList, const std::string &pipeShow, int jid,
                          unsigned bindRule) {
  auto mine = [jid](long p) { return jidOfPipe(p) == jid; };
  return leftovers(ipfwList, pipeShow, bindRule, [&](const Rule &r) { return mine(r.bindPipe); }, mine);
}

Leftovers leftoversBut(const std::string &ipfwList, const std::string &pipeShow,
                       const std::set<int> &running, unsigned bindRule) {
  auto gone = [&running](long p) { return running.count(jidOfPipe(p)) == 0; };
  return leftovers(ipfwList, pipeShow, bindRule, [&](const Rule &r) { return gone(r.bindPipe); }, gone);
}

Leftovers bindsOfPipe(const std::string &ipfwList, unsigned pipeId, unsigned bindRule) {
  return leftovers(ipfwList, "", bindRule,
                   [pipeId](const Rule &r) { return r.bindPipe == (long)pipeId; },
                   [](long) { return false; });
}

Leftovers leftoversOfIface(const std::string &ipfwList, const std::string &pipeShow,
                           const std::string &iface, unsigned bindRule) {
  if (iface.empty()) return Leftovers();
  std::set<long> pipes;
  for (const auto &r : rulesOf(ipfwList, bindRule))
    if (r.bindPipe >= 0 && namesIface(r.text, iface)) pipes.insert(r.bindPipe);
  return leftovers(ipfwList, pipeShow, bindRule,
                   [&iface](const Rule &r) { return namesIface(r.text, iface); },
                   [&pipes](long p) { return pipes.count(p) != 0; });
}

std::string bindText(const std::vector<std::string> &bindArgv) {
  std::string text;
  for (size_t i = 3; i < bindArgv.size(); i++)
    text += (i > 3 ? " " : "") + bindArgv[i];
  return text;
}

unsigned bindRuleFor(unsigned outBase, unsigned slotSize, unsigned slots) {
  const unsigned long long n = (unsigned long long)outBase + (unsigned long long)slots * slotSize;
  if (slotSize < 3 || slots == 0 || n == 0 || n - 1 > 65534ull) return 0;
  return (unsigned)(n - 1);
}

std::vector<std::string> buildPipeConfigArgv(unsigned pipeId,
                                              const std::string &rate,
                                              const std::string &burst,
                                              const std::string &queue) {
  // 1.1.160: in the forms ipfw(8) reads right (ipfwRate, ipfwBurst, ipfwQueue)
  std::vector<std::string> a = {
    "/sbin/ipfw", "pipe", std::to_string(pipeId), "config",
    "bw", ipfwRate(rate),
  };
  if (!burst.empty()) {
    a.push_back("burst");
    a.push_back(ipfwBurst(burst));
  }
  if (!queue.empty()) {
    a.push_back("queue");
    a.push_back(ipfwQueue(queue));
  }
  return a;
}

std::vector<std::string> buildBindArgv(unsigned ruleId,
                                        unsigned pipeId,
                                        const std::string &jailIp,
                                        bool egress) {
  // Egress: traffic FROM the jail's IP TO any destination.
  // Ingress: traffic FROM any source TO the jail's IP.
  if (egress) {
    return {"/sbin/ipfw", "add", std::to_string(ruleId),
            "pipe", std::to_string(pipeId),
            "ip", "from", jailIp, "to", "any", "out"};
  }
  return {"/sbin/ipfw", "add", std::to_string(ruleId),
          "pipe", std::to_string(pipeId),
          "ip", "from", "any", "to", jailIp, "in"};
}

std::vector<std::string> buildBindIfaceArgv(unsigned ruleId,
                                            unsigned pipeId,
                                            const std::string &hostIface,
                                            bool egress) {
  return {"/sbin/ipfw", "add", std::to_string(ruleId),
          "pipe", std::to_string(pipeId),
          "ip", "from", "any", "to", "any",
          egress ? "in" : "out", egress ? "recv" : "xmit", hostIface};
}

std::vector<std::string> hostEpairsFromJailIfaces(const std::string &ifconfigL) {
  std::vector<std::string> out;
  std::istringstream is(ifconfigL);
  std::string name;
  while (is >> name) {
    if (name.size() < 7 || name.compare(0, 5, "epair") != 0 || name.back() != 'b') continue;
    const std::string digits = name.substr(5, name.size() - 6);
    if (digits.empty() || digits.size() > 9
        || digits.find_first_not_of("0123456789") != std::string::npos) continue;
    std::string host = name;
    host.back() = 'a';
    if (std::find(out.begin(), out.end(), host) == out.end()) out.push_back(host);
  }
  return out;
}

std::vector<std::string> buildRuleDeleteArgv(unsigned ruleId) {
  return {"/sbin/ipfw", "delete", std::to_string(ruleId)};
}

std::vector<std::string> buildPipeDeleteArgv(unsigned pipeId) {
  return {"/sbin/ipfw", "pipe", std::to_string(pipeId), "delete"};
}

// --- 1.1.169: binds that go, beside binds that stay ---

const char *const kMovingMark = "crate-throttle:moving";

unsigned scratchRuleFor(unsigned bindRule, unsigned slotSize) {
  // a slot's rules are at +1 and +2 of its ten; the binds at its last
  if (bindRule < 2 || slotSize < 4) return 0;
  return bindRule - 1;
}

std::vector<std::string> linesAt(const std::string &ipfwList, unsigned number) {
  std::vector<std::string> lines;
  std::istringstream is(ipfwList);
  std::string line;
  while (std::getline(is, line)) {
    size_t end = 0;
    if (leadingNumber(line, &end) != (long)number) continue;
    // the words, one space between them: as `ipfw add` takes them again
    std::istringstream ws(line.substr(end));
    std::string text;
    for (std::string w; ws >> w;) text += (text.empty() ? "" : " ") + w;
    if (!text.empty()) lines.push_back(text);
  }
  return lines;
}

namespace {
bool hasComment(const std::string &text) {
  return text.rfind("// ", 0) == 0 || text.find(" // ") != std::string::npos;
}
}

std::string withMark(const std::string &ruleText) {
  return ruleText + (hasComment(ruleText) ? " " : " // ") + kMovingMark;
}

bool hasMark(const std::string &ruleText) {
  return hasComment(ruleText) && endsWith(ruleText, std::string(" ") + kMovingMark);
}

std::string withoutMark(const std::string &ruleText) {
  if (!hasMark(ruleText)) return ruleText;
  std::string t = ruleText.substr(0, ruleText.size() - std::string(kMovingMark).size() - 1);
  if (endsWith(t, " //")) t.resize(t.size() - 3);
  return t;
}

Settle settleOf(const std::string &ipfwList, unsigned bindRule, unsigned scratch) {
  Settle s;
  if (scratch == 0) return s;
  const auto there = linesAt(ipfwList, bindRule);
  for (const auto &l : linesAt(ipfwList, scratch)) {
    if (!hasMark(l)) { s.keep.push_back(l); continue; }
    s.needed = true;
    s.copies++;
    const auto text = withoutMark(l);
    if (std::find(there.begin(), there.end(), text) == there.end() &&
        std::find(s.putBack.begin(), s.putBack.end(), text) == s.putBack.end())
      s.putBack.push_back(text);
  }
  if (!s.needed) s.keep.clear();
  return s;
}

std::string leftAsideNote(const Settle &s, unsigned bindRule, unsigned scratch) {
  if (!s.needed) return "";
  std::ostringstream o;
  o << "ipfw rule " << scratch << " has " << s.copies << " cop" << (s.copies == 1 ? "y" : "ies")
    << " of throttle binds (" << kMovingMark << ") that a change which did not finish left";
  if (s.putBack.empty())
    o << "; all are at " << bindRule << " too";
  else
    o << "; " << s.putBack.size() << " of them " << (s.putBack.size() == 1 ? "is" : "are")
      << " not at " << bindRule;
  o << ". The limits hold. `crate clean` or the next change of a limit puts them back";
  return o.str();
}

std::string wouldSettleNote(const Settle &s, unsigned bindRule, unsigned scratch) {
  if (!s.needed) return "";
  std::ostringstream o;
  o << "would put back " << s.putBack.size() << " throttle bind" << (s.putBack.size() == 1 ? "" : "s")
    << " at ipfw rule " << bindRule << " and delete " << s.copies << " cop" << (s.copies == 1 ? "y" : "ies")
    << " at " << scratch << " (" << kMovingMark << ": a change that did not finish)";
  return o.str();
}

// --- 1.1.165: what `--show` tells ---

namespace {

std::vector<std::string> wordsOf(const std::string &line) {
  std::istringstream ws(line);
  std::vector<std::string> words;
  for (std::string w; ws >> w;) words.push_back(w);
  return words;
}

// "<digits>" as a number; false when it is anything else or does not fit
bool counter(const std::string &s, unsigned long long &n) {
  if (s.empty() || s.size() > 19) return false;
  n = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    n = n * 10 + (unsigned)(c - '0');
  }
  return true;
}

// "10.000" of a unit as a whole number of bits per second, or -1
long long rateOf(const std::string &value, unsigned long long unit) {
  unsigned long long whole = 0, frac = 0, scale = 1;
  size_t i = 0;
  if (value.empty()) return -1;
  for (; i < value.size() && value[i] != '.'; i++) {
    if (value[i] < '0' || value[i] > '9' || whole > 1000000000000ull) return -1;
    whole = whole * 10 + (unsigned)(value[i] - '0');
  }
  if (i < value.size())
    for (i++; i < value.size(); i++) {
      if (value[i] < '0' || value[i] > '9') return -1;
      if (scale < 1000000) { frac = frac * 10 + (unsigned)(value[i] - '0'); scale *= 10; }
    }
  return (long long)(whole * unit + (frac * unit + scale / 2) / scale);
}

} // anon

PipeState parsePipeShow(const std::string &pipeShow, unsigned pipeId) {
  PipeState st;
  std::istringstream is(pipeShow);
  std::string line;
  bool mine = false, flowLines = false;
  while (std::getline(is, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    size_t end = 0;
    const long head = leadingNumber(line, &end);
    if (head >= 0 && end < line.size() && line[end] == ':') {   // a pipe's first line
      mine = head == (long)pipeId;
      flowLines = false;
      if (!mine) continue;
      st.configured = true;
      const auto w = wordsOf(line.substr(end + 1));
      size_t i = 0;
      if (i < w.size() && w[i] == "unlimited") {
        st.rate = w[i];
        st.rateBps = 0;
        i++;
      } else if (i + 1 < w.size()) {
        st.rate = w[i] + " " + w[i + 1];
        const unsigned long long unit = w[i + 1] == "Mbit/s" ? 1000000ull : w[i + 1] == "Kbit/s" ? 1000ull
                                      : w[i + 1] == "bit/s" ? 1ull : 0ull;
        st.rateBps = unit ? rateOf(w[i], unit) : -1;
        i += 2;
      }
      if (i + 1 < w.size() && w[i + 1] == "ms") {
        unsigned long long d = 0;
        if (counter(w[i], d)) st.delayMs = (long)d;
        i += 2;
      }
      if (i < w.size() && w[i] == "burst")
        for (i++; i < w.size(); i++) st.burst += (st.burst.empty() ? "" : " ") + w[i];
      continue;
    }
    if (!mine) continue;
    const auto w = wordsOf(line);
    if (w.empty()) continue;
    if (w[0] == "BKT") { flowLines = true; continue; }
    if (st.queue.empty() && w.size() > 2 && w[0].size() > 1 && w[0][0] == 'q' && w[0][1] >= '0' && w[0][1] <= '9') {
      st.queue = w[1] + " " + w[2];
      continue;
    }
    if (flowLines && w.size() >= 9) {
      // bucket, protocol, source, destination, then five counters
      unsigned long long c[5];
      bool ok = true;
      for (size_t k = 0; k < 5; k++) ok = ok && counter(w[w.size() - 5 + k], c[k]);
      if (!ok) continue;
      st.flows++;
      st.packets += c[0]; st.bytes += c[1]; st.queuedPackets += c[2]; st.queuedBytes += c[3]; st.drops += c[4];
    }
  }
  return st;
}

std::vector<BindState> bindsWithCounters(const std::string &ipfwAList, unsigned pipeId, unsigned bindRule) {
  std::vector<BindState> binds;
  std::istringstream is(ipfwAList);
  std::string line;
  while (std::getline(is, line)) {
    const auto w = wordsOf(line);
    // number, packets, bytes, "pipe", P, the match
    if (w.size() < 6 || w[3] != "pipe") continue;
    unsigned long long number = 0, pipe = 0;
    BindState b;
    if (!counter(w[0], number) || !counter(w[1], b.packets) || !counter(w[2], b.bytes) || !counter(w[4], pipe))
      continue;
    if (pipe != pipeId || !cratePipe((long)pipe)) continue;
    if (number != bindRule && number != pipe + (kRuleBase - kPipeBase)) continue;   // not a bind of crate's
    b.rule = (unsigned)number;
    for (size_t i = 5; i < w.size(); i++) b.match += (i > 5 ? " " : "") + w[i];
    binds.push_back(b);
  }
  return binds;
}

std::string showJson(const std::string &jailName, int jid,
                     const DirectionState &ingress, const DirectionState &egress) {
  auto dir = [](const DirectionState &d) {
    std::ostringstream o;
    o << "{\"pipe\":" << d.pipe << ",\"configured\":" << (d.state.configured ? "true" : "false");
    if (d.state.configured) {
      o << ",\"rate\":" << JsonPure::quote(d.state.rate);
      if (d.state.rateBps >= 0) o << ",\"rate_bps\":" << d.state.rateBps;
      if (d.state.delayMs >= 0) o << ",\"delay_ms\":" << d.state.delayMs;
      o << ",\"burst\":" << JsonPure::quote(d.state.burst)
        << ",\"queue\":" << JsonPure::quote(d.state.queue)
        << ",\"flows\":{\"active\":" << d.state.flows << ",\"packets\":" << d.state.packets
        << ",\"bytes\":" << d.state.bytes << ",\"queued_packets\":" << d.state.queuedPackets
        << ",\"queued_bytes\":" << d.state.queuedBytes << ",\"drops\":" << d.state.drops << "}";
    }
    o << ",\"binds\":[";
    for (size_t i = 0; i < d.binds.size(); i++)
      o << (i ? "," : "") << "{\"rule\":" << d.binds[i].rule << ",\"match\":" << JsonPure::quote(d.binds[i].match)
        << ",\"packets\":" << d.binds[i].packets << ",\"bytes\":" << d.binds[i].bytes << "}";
    o << "]}";
    return o.str();
  };
  std::ostringstream o;
  o << "{\"jail\":" << JsonPure::quote(jailName) << ",\"jid\":" << jid
    << ",\"ingress\":" << dir(ingress) << ",\"egress\":" << dir(egress) << "}";
  return o.str();
}

std::vector<std::string> buildRuleCountersArgv() {
  return {"/sbin/ipfw", "-a", "list"};
}

std::vector<std::string> buildPipeShowArgv(unsigned pipeId) {
  return {"/sbin/ipfw", "pipe", "show", std::to_string(pipeId)};
}

} // namespace ThrottlePure
