// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_pure.h"
#include "runtime_paths_pure.h"   // 1.1.70: containerNameOfJail
#include "util.h"   // Util::shellQuote, Util::toUInt, Util::filePathToBareName
#include "name_limits.h"
#include "warm_pure.h"
#include "pathnames.h"   // 1.1.142: CRATE_PATH_JAIL (jailRemoveArgv)
#include "lifecycle_pure.h"   // 1.1.174: rctlUsageOf, rctlAmount

#include <paths.h>       // 1.1.142: _PATH_DEVNULL
#include <sys/wait.h>    // 1.1.158: exitCodeOfWait

#include <cctype>
#include <csignal>    // 1.1.174: signalName
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>

namespace RunPure {

std::string argsToString(int argc, char **argv) {
  std::ostringstream ss;
  for (int i = 0; i < argc; i++)
    ss << " " << Util::shellQuote(argv[i]);
  return ss.str();
}

unsigned envOrDefault(const char *name, unsigned def) {
  auto *val = ::getenv(name);
  if (!val) return def;
  try { return Util::toUInt(val); } catch (...) { return def; }
}

std::string validateCronUser(const std::string &user) {
  // 1.1.27: empty is now rejected here — the 1.1.22 version waved it
  // through claiming "caller's default handling", but no such handling
  // existed: the "root" default lives in the Spec struct initializer,
  // so an explicit `user: ""` reached `/var/cron/tabs/` (a directory).
  // run.cpp now maps empty → "root" BEFORE validating.
  if (user.empty()) return "cron user is empty";
  if (user.size() > 32) return "cron user is longer than 32 chars";
  if (user.front() == '-') return "cron user must not start with '-'";
  if (user == "." || user == "..") return "cron user is reserved";
  for (char c : user) {
    // 1.1.27: '.' is allowed — FreeBSD pw(8) accepts it in login names
    // (`john.doe` is common on first.last hosts) and 1.1.22 wrongly
    // rejected such specs. It is shell-inert and, with '/' excluded and
    // "."/".." reserved above, cannot traverse.
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
           || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
    if (!ok)
      return "cron user contains an invalid character "
             "(allowed: [A-Za-z0-9._-])";
  }
  return "";
}

std::string validateCrateFileJailName(const std::string &crateFile) {
  auto name = Util::filePathToBareName(crateFile);
  if (auto e = WarmPure::validateJailName(name); !e.empty())
    return "the jail is named after the .crate file name '" + name + "': "
           + e + " — rename the file to use only [A-Za-z0-9._-] (max "
           + std::to_string(NameLimits::kJailName) + " chars) before the "
           "first '.', or run it with --warm-base/--name";
  return "";
}

std::vector<std::string> jailRemoveArgv(const std::string &target, bool force) {
  return {CRATE_PATH_JAIL, "-f", _PATH_DEVNULL, force ? "-R" : "-r", target};
}

std::string jailXnamePidSuffix(long pid) {
  return "_pid" + std::to_string(pid);
}

std::string jailXname(const std::string &name, long pid) {
  std::string n = name;
  for (char &c : n)
    if (c == '.') c = '_';
  return n + jailXnamePidSuffix(pid);
}

bool jailXnameHasPid(const std::string &jailName, long pid) {
  const std::string suffix = jailXnamePidSuffix(pid);
  if (jailName.size() <= suffix.size()) return false;   // needs a non-empty <name>
  return jailName.compare(jailName.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string ifaceHasInet4Script() {
  return "case \"$(/sbin/ifconfig \"$1\" inet 2>/dev/null)\" in *'inet '*) exit 0;; esac; exit 1";
}

std::string jlsField(const std::string &line, const std::string &key) {
  size_t i = 0;
  const size_t n = line.size();
  while (i < n) {
    while (i < n && (line[i] == ' ' || line[i] == '\t')) i++;
    const size_t ks = i;
    while (i < n && line[i] != '=' && line[i] != ' ' && line[i] != '\t') i++;
    const std::string k = line.substr(ks, i - ks);
    std::string v;
    if (i < n && line[i] == '=') {
      i++;
      if (i < n && line[i] == '"') {
        i++;
        while (i < n && line[i] != '"') {
          if (line[i] == '\\' && i + 1 < n) i++;
          v += line[i++];
        }
        if (i < n) i++;
      } else {
        const size_t vs = i;
        while (i < n && line[i] != ' ' && line[i] != '\t') i++;
        v = line.substr(vs, i - vs);
      }
    }
    if (k == key) return v;
  }
  return "";
}

std::string containerNameOf(const std::string &jailName) {
  static const std::string kTag = "_pid";
  const size_t at = jailName.rfind(kTag);
  if (at == std::string::npos || at == 0) return jailName;
  const size_t digits = at + kTag.size();
  if (digits >= jailName.size()) return jailName;
  for (size_t i = digits; i < jailName.size(); i++)
    if (jailName[i] < '0' || jailName[i] > '9') return jailName;
  return jailName.substr(0, at);
}

bool jailXnamePid(const std::string &jailName, long &pidOut) {
  const std::string base = containerNameOf(jailName);
  if (base == jailName) return false;   // no well-formed _pid<digits>
  const std::string digits = jailName.substr(base.size() + 4);
  if (digits.empty() || digits.size() > 9) return false;
  pidOut = std::stol(digits);
  return pidOut > 0;
}

std::string netgraphBridgeNodeName(int jid, unsigned seq) {
  return "crate_br_" + std::to_string(jid < 0 ? 0 : jid) + "_" + std::to_string(seq);
}

std::string staticMacKey(const std::string &mode, int extraIndex) {
  if (extraIndex >= 0) return "extra" + std::to_string(extraIndex);
  return mode == "netgraph" ? "ngeth0" : "epair0a";
}

std::string vlanIfaceName(const std::string &parentIface, int vlanId) {
  const std::string dotted = parentIface + "." + std::to_string(vlanId);
  // IFNAMSIZ is 16 with the NUL
  return dotted.size() <= 15 ? dotted : "vlan" + std::to_string(vlanId);
}

std::string rcConfIfaceName(const std::string &iface) {
  std::string s = iface;
  for (char &c : s)
    if (!std::isalnum((unsigned char)c)) c = '_';
  return s;
}

std::string ngctlIfName(const std::string &reply) {
  const auto a = reply.find("Args:");
  if (a == std::string::npos) return "";
  const auto b = reply.find('"', a);
  if (b == std::string::npos) return "";
  const auto e = reply.find('"', b + 1);
  if (e == std::string::npos) return "";
  const std::string name = reply.substr(b + 1, e - b - 1);
  if (name.empty() || name.size() > 15) return "";
  for (char c : name)
    if (!std::isalnum((unsigned char)c) && c != '_' && c != '-') return "";
  return name;
}

std::string netgraphEifacePath(const std::string &bridgeNode) {
  return bridgeNode + ":link2";
}

std::string ngctlShowName(const std::string &out) {
  const auto pos = out.find("Name: ");
  if (pos == std::string::npos) return "";
  size_t b = pos + 6;
  while (b < out.size() && out[b] == ' ') b++;
  size_t e = b;
  while (e < out.size() && !std::isspace((unsigned char)out[e])) e++;
  const std::string name = out.substr(b, e - b);
  if (name.empty() || name == "<unnamed>") return "";
  for (char c : name)
    if (!std::isalnum((unsigned char)c) && c != '_' && c != '-') return "";
  return name;
}

std::string containerNameOfJail(const std::string &jailName, const std::string &jailPath) {
  const std::string byName = containerNameOf(jailName);
  // "jail-<name>-<hex>": `crate run` appends Util::randomHex(4), 8 hex digits
  const std::string dir = RuntimePathsPure::crateJailDirName(jailPath);
  const size_t kHex = 8;
  if (dir.size() > 5 + 1 + kHex && dir[dir.size() - kHex - 1] == '-') {
    bool hex = true;
    for (size_t i = dir.size() - kHex; i < dir.size(); i++)
      if (!std::isxdigit((unsigned char)dir[i])) { hex = false; break; }
    if (hex) {
      const std::string byDir = dir.substr(5, dir.size() - 5 - kHex - 1);
      if (byName == jailName) return byDir;
      // 1.1.154: "my_app_pid42" in jail-my.app-<hex> is my.app's
      if (jailXname(byDir, 0) == byName + jailXnamePidSuffix(0)) return byDir;
    }
  }
  return byName;
}

bool jailIsContainer(const JailRef &j, const std::string &name, uint32_t ownerUid) {
  if (name.empty() || !RuntimePathsPure::isCrateJailPath(j.path)) return false;
  if (RuntimePathsPure::crateJailOwnerUid(j.path) != (int64_t)ownerUid) return false;
  return containerNameOfJail(j.name, j.path) == name;
}

ContainerChoice chooseContainer(const std::vector<JailRef> &jails, const std::string &target,
                                uint32_t callerUid, bool anyOwner) {
  ContainerChoice c;
  if (target.empty()) return c;
  // 1. the exact kernel name
  for (size_t i = 0; i < jails.size(); i++) {
    const auto &j = jails[i];
    if (j.name == target && RuntimePathsPure::isCrateJailPath(j.path)) {
      c.index = (int)i;
      c.matches = 1;
      return c;
    }
  }
  // 2. the container name, among the caller's own running jails (every
  //    tenant's with anyOwner)
  std::vector<size_t> byName;
  for (size_t i = 0; i < jails.size(); i++) {
    const auto &j = jails[i];
    if (j.dying || !RuntimePathsPure::isCrateJailPath(j.path)) continue;
    if (!anyOwner && RuntimePathsPure::crateJailOwnerUid(j.path) != (int64_t)callerUid) continue;
    if (containerNameOfJail(j.name, j.path) == target) byName.push_back(i);
  }
  // 3. the jid
  int byJid = -1;
  if (target.size() <= 9 && target.find_first_not_of("0123456789") == std::string::npos) {
    const int jid = std::stoi(target);
    for (size_t i = 0; i < jails.size(); i++)
      if (jails[i].jid == jid && RuntimePathsPure::isCrateJailPath(jails[i].path)) {
        byJid = (int)i;
        break;
      }
  }
  if (byJid >= 0) {
    if (byName.empty() || (byName.size() == 1 && (int)byName[0] == byJid)) {
      c.index = byJid;
      c.matches = 1;
      return c;
    }
    c.matches = (unsigned)byName.size() + 1;   // "3": jid 3 and container "3"
    return c;
  }
  c.matches = (unsigned)byName.size();
  if (byName.size() == 1) c.index = (int)byName[0];
  return c;
}

bool epairUnit(const std::string &ifname, unsigned &unitOut) {
  static const std::string kPrefix = "epair";
  if (ifname.size() < kPrefix.size() + 2) return false;
  if (ifname.compare(0, kPrefix.size(), kPrefix) != 0) return false;
  const char half = ifname.back();
  if (half != 'a' && half != 'b') return false;
  const std::string digits = ifname.substr(kPrefix.size(), ifname.size() - kPrefix.size() - 1);
  if (digits.empty() || digits.size() > 9) return false;
  unsigned v = 0;
  for (char c : digits) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + (unsigned)(c - '0');
  }
  unitOut = v;
  return true;
}

RunUser effectiveRunUser(const std::string &specUser, const std::string &operatorName,
                         unsigned operatorUid) {
  RunUser u;
  if (specUser == "root") { u.name = "root"; u.root = true; return u; }
  if (!specUser.empty()) {
    u.name = specUser;
    if (specUser == operatorName && operatorUid != 0) u.mirrored = true;
    return u;
  }
  if (operatorUid == 0 || operatorName == "root" || operatorName.empty()) {
    u.name = kDedicatedRunUser;
    u.dedicated = true;
    return u;
  }
  u.name = operatorName;
  u.mirrored = true;
  return u;
}

bool runUserNeedsAccount(const RunUser &u) {
  return !u.root && !u.mirrored;
}

std::string runUserCookieHome(const RunUser &u, const std::string &pwHome) {
  if (u.root || u.mirrored) return "";
  std::string h = pwHome;
  while (h.size() > 1 && h.back() == '/') h.pop_back();
  if (h.empty() || h[0] != '/' || h == "/" || h == "/root") return "";
  if (h.find("/../") != std::string::npos
      || (h.size() >= 3 && h.compare(h.size() - 3, 3, "/..") == 0))
    return "";
  return h;
}

std::string validateRunUser(const std::string &user) {
  if (user.empty() || user == "root") return "";
  if (user.size() > 32) return "run/user: name longer than 32 chars";
  char c0 = user[0];
  bool alpha0 = (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_';
  if (!alpha0) return "run/user: name must start with a letter or '_'";
  for (char c : user) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
           || c == '.' || c == '_' || c == '-';
    if (!ok) return std::string("run/user: invalid character '") + c + "' in name (allowed: [A-Za-z0-9._-])";
  }
  return "";
}

namespace {
// the lines of `ifconfig` output, each split on blanks
std::vector<std::vector<std::string>> ifconfigWords(const std::string &out) {
  std::vector<std::vector<std::string>> lines;
  std::istringstream is(out);
  std::string line;
  while (std::getline(is, line)) {
    std::istringstream ls(line);
    std::vector<std::string> w;
    for (std::string t; ls >> t;) w.push_back(t);
    if (!w.empty()) lines.push_back(w);
  }
  return lines;
}
}

bool isLoopbackResolver(const std::string &nameserver) {
  return nameserver.rfind("127.", 0) == 0 || nameserver == "::1";
}

std::vector<std::string> unboundForwarders(const std::string &forwardConf) {
  std::vector<std::string> out;
  for (auto &w : ifconfigWords(forwardConf)) {
    if (w.size() < 2 || w[0] != "forward-addr:") continue;
    std::string a = w[1].substr(0, w[1].find('@'));
    // dotted quad only: it goes into ipfw rules and the jail's resolv.conf
    int dots = 0; bool ok = !a.empty() && a.size() <= 15;
    for (char c : a) { if (c == '.') dots++; else if (c < '0' || c > '9') ok = false; }
    if (!ok || dots != 3 || isLoopbackResolver(a)) continue;
    out.push_back(a);
  }
  return out;
}

std::string dhclientLeaseAddress(const std::string &leasesText) {
  std::string addr;
  for (auto &w : ifconfigWords(leasesText)) {
    if (w.size() != 2 || w[0] != "fixed-address") continue;
    std::string a = w[1];
    if (a.empty() || a.back() != ';') continue;
    a.pop_back();
    if (a.empty() || a.size() > 15 || a.find_first_not_of("0123456789.") != std::string::npos) continue;
    addr = a;   // the last block is the newest lease
  }
  return addr;
}

std::string ifconfigEther(const std::string &ifconfigOut) {
  for (auto &w : ifconfigWords(ifconfigOut))
    if (w.size() >= 2 && w[0] == "ether") return w[1];
  return "";
}

std::string autoFwBackend(const std::string &configured, bool pfPresent, bool ipfwPresent,
                          bool mayLoadIpfw) {
  if (configured == "pf" || configured == "ipfw" || configured == "none") return configured;
  if (pfPresent) return "pf";
  if (ipfwPresent) return "ipfw";
  return mayLoadIpfw ? "ipfw" : "";
}

bool needsIp4Forwarding(bool natMode, bool bridgeIpAuto, bool poolConfigured) {
  return natMode || (bridgeIpAuto && poolConfigured);
}

std::string epairIp6(unsigned num, unsigned idx) {
  // 4 addresses per pair: [base+0 .. base+3] is one /126; host gets
  // +1, jail +2 (+0 is the network address, +3 stays free).
  const unsigned long long offset = 0x100ull + 4ull * num + 1ull + (idx ? 1ull : 0ull);
  std::ostringstream ss;
  // 1.1.83: was "fd00:cra7:e::" — 'r' is not a hex digit, so no address
  // of NAT `ipv6: true` was ever accepted by ifconfig.
  ss << kNatUlaPrefix << "::";
  if (offset > 0xffffull)
    ss << std::hex << (offset >> 16) << ":" << std::hex << (offset & 0xffffull);
  else
    ss << std::hex << offset;
  return ss.str();
}

std::string epairIp4(unsigned num, unsigned idx) {
  const unsigned long long ip = 100ull + 2ull * num + (idx ? 1ull : 0ull);
  if (ip >= (1ull << 24)) return "";
  std::ostringstream ss;
  ss << "10." << ((ip >> 16) & 0xff) << "." << ((ip >> 8) & 0xff) << "." << (ip & 0xff);
  return ss.str();
}

std::string parseRunTimeout(const std::string &text, unsigned &secondsOut) {
  if (text.empty()) return "run/timeout: empty value (omit the key for no timeout)";
  size_t n = 0;
  while (n < text.size() && text[n] >= '0' && text[n] <= '9') n++;
  if (n == 0) return "run/timeout: '" + text + "' must be a number of seconds, optionally with s/m/h";
  if (n > 9) return "run/timeout: '" + text + "' is out of range";
  unsigned long long v = std::strtoull(text.substr(0, n).c_str(), nullptr, 10);
  std::string unit = text.substr(n);
  unsigned long long mult = 1;
  if (unit.empty() || unit == "s") mult = 1;
  else if (unit == "m") mult = 60;
  else if (unit == "h") mult = 3600;
  else return "run/timeout: unknown unit '" + unit + "' in '" + text + "' (s, m or h)";
  v *= mult;
  if (v == 0) return "run/timeout: 0 means no timeout — omit the key instead";
  if (v > kRunTimeoutMax) return "run/timeout: '" + text + "' exceeds the 30-day maximum";
  secondsOut = (unsigned)v;
  return "";
}

std::vector<std::string> runTimeoutPrefix(unsigned seconds) {
  if (seconds == 0) return {};
  return {"/usr/bin/timeout", "-k", std::to_string(kRunTimeoutKillAfter), std::to_string(seconds)};
}

bool runTimedOut(unsigned seconds, int exitCode, double tookSeconds) {
  return seconds > 0 && exitCode == kRunTimeoutExitCode && tookSeconds >= seconds;
}

int exitCodeOfWait(int waitStatus) {
  if (WIFEXITED(waitStatus)) return WEXITSTATUS(waitStatus);
  if (WIFSIGNALED(waitStatus)) return 128 + WTERMSIG(waitStatus);
  return 1;
}

// --- 1.1.174: why the command ended ---

std::string signalName(int sig) {
  switch (sig) {
  case SIGHUP:  return "SIGHUP";
  case SIGINT:  return "SIGINT";
  case SIGQUIT: return "SIGQUIT";
  case SIGILL:  return "SIGILL";
  case SIGTRAP: return "SIGTRAP";
  case SIGABRT: return "SIGABRT";
  case SIGFPE:  return "SIGFPE";
  case SIGKILL: return "SIGKILL";
  case SIGBUS:  return "SIGBUS";
  case SIGSEGV: return "SIGSEGV";
  case SIGSYS:  return "SIGSYS";
  case SIGPIPE: return "SIGPIPE";
  case SIGALRM: return "SIGALRM";
  case SIGTERM: return "SIGTERM";
  case SIGXCPU: return "SIGXCPU";
  case SIGXFSZ: return "SIGXFSZ";
  case SIGUSR1: return "SIGUSR1";
  case SIGUSR2: return "SIGUSR2";
  default:      return "";
  }
}

namespace {

// the decimal at s[i], digits only; i moves past it
bool decimalAt(const std::string &s, size_t &i, unsigned long long &out) {
  const size_t from = i;
  out = 0;
  for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; i++) {
    if (out > 100000000000ULL) return false;
    out = out * 10 + (unsigned)(s[i] - '0');
  }
  return i > from;
}

bool literalAt(const std::string &s, size_t &i, const char *lit) {
  const size_t n = ::strlen(lit);
  if (s.compare(i, n, lit) != 0) return false;
  i += n;
  return true;
}

} // namespace

std::vector<KernelKill> kernelKillsOf(const std::string &msgbuf, int jid) {
  std::vector<KernelKill> out;
  std::istringstream is(msgbuf);
  for (std::string line; std::getline(is, line);) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
    // a process's name is its own to choose (19 characters of it): the
    // line is read from its end, where the kernel's words are
    static const char *const kKilled = ", was killed: ";
    const auto killed = line.rfind(kKilled);
    if (killed == std::string::npos) continue;
    const auto tail = line.rfind("), jid ", killed);
    if (tail == std::string::npos) continue;
    size_t i = tail + 1;   // past the ")"
    unsigned long long j = 0, uid = 0, pid = 0;
    if (!literalAt(line, i, ", jid ") || !decimalAt(line, i, j) || !literalAt(line, i, ", uid ")
        || !decimalAt(line, i, uid) || i != killed)
      continue;
    if (jid < 0 || j != (unsigned long long)jid) continue;
    const auto head = line.find("pid ");
    if (head == std::string::npos || head > tail) continue;
    i = head + 4;
    if (!decimalAt(line, i, pid) || !literalAt(line, i, " (") || i > tail) continue;
    KernelKill k;
    k.pid = (unsigned)pid;
    k.comm = line.substr(i, tail - i);
    k.why = line.substr(killed + ::strlen(kKilled));
    if (k.why.empty()) continue;
    out.push_back(k);
  }
  return out;
}

std::string sigkillRuleReached(const std::string &rules, const std::string &usage) {
  const auto used = LifecyclePure::rctlUsageOf(usage);
  std::istringstream is(rules);
  for (std::string line; std::getline(is, line);) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
    // subject:id:resource:action=amount[/per]
    const auto eq = line.rfind('=');
    if (eq == std::string::npos) continue;
    const auto actionAt = line.rfind(':', eq);
    if (actionAt == std::string::npos || actionAt == 0) continue;
    const auto resourceAt = line.rfind(':', actionAt - 1);
    if (resourceAt == std::string::npos) continue;
    if (line.substr(actionAt + 1, eq - actionAt - 1) != "sigkill") continue;
    const std::string resource = line.substr(resourceAt + 1, actionAt - resourceAt - 1);
    std::string amount = line.substr(eq + 1);
    if (const auto per = amount.find('/'); per != std::string::npos) amount.resize(per);
    const auto u = used.find(resource);
    uint64_t limit = 0, use = 0;
    if (u == used.end() || !LifecyclePure::rctlAmount(amount, limit) || !LifecyclePure::rctlAmount(u->second, use))
      continue;
    if (use >= limit)
      return resource + ":sigkill=" + amount + " is reached (it has used " + u->second + ")";
  }
  return "";
}

bool exitWantsEvidence(int waitStatus) {
  if (WIFSIGNALED(waitStatus)) return WTERMSIG(waitStatus) == SIGKILL;
  return WIFEXITED(waitStatus) && WEXITSTATUS(waitStatus) == 128 + SIGKILL;
}

std::string exitReasonOf(int waitStatus, const ExitEvidence &ev) {
  std::string reason;
  if (WIFSIGNALED(waitStatus)) {
    const int sig = WTERMSIG(waitStatus);
    const std::string name = signalName(sig);
    reason = name.empty() ? "killed by signal " + std::to_string(sig) : "killed by " + name;
  } else if (WIFEXITED(waitStatus)) {
    if (WEXITSTATUS(waitStatus) == 0) return "exited normally";
    reason = "exited with code " + std::to_string(WEXITSTATUS(waitStatus));
  } else {
    return "ended (wait status " + std::to_string(waitStatus) + ")";
  }
  if (!exitWantsEvidence(waitStatus)) return reason;
  if (!ev.kernelKills.empty()) {
    const auto &k = ev.kernelKills.front();
    reason += "; the kernel killed pid " + std::to_string(k.pid) + " (" + k.comm + ")";
    if (ev.kernelKills.size() > 1)
      reason += " and " + std::to_string(ev.kernelKills.size() - 1) + " more of the jail's";
    return reason + ": " + k.why;
  }
  if (const auto rule = sigkillRuleReached(ev.rctlRules, ev.rctlUsage); !rule.empty())
    return reason + "; the jail's rctl rule " + rule;
  return reason;
}

std::vector<std::string> healthcheckArgv(const std::string &test, unsigned timeoutSec) {
  auto argv = runTimeoutPrefix(timeoutSec);
  argv.insert(argv.end(), {"/bin/sh", "-c", test});
  return argv;
}

unsigned healthcheckFailureLimit(unsigned retries) {
  return retries > 0 ? retries : 1;
}

int effectiveJailLimit(int specValue, int configValue) {
  if (specValue >= 0) return specValue;
  return configValue >= 0 ? configValue : -1;
}

std::vector<std::string> consoleArgv(const std::vector<std::string> &cmd,
                                     const std::vector<std::string> &rest,
                                     const std::string &user) {
  std::vector<std::string> out(cmd);
  out.insert(out.end(), rest.begin(), rest.end());
  if (out.empty())
    out = {"/usr/bin/login", "-f", user};
  return out;
}

std::vector<std::string> jailLimitParams(int securelevel, int childrenMax) {
  std::vector<std::string> out;
  if (securelevel >= 0) out.push_back("securelevel=" + std::to_string(securelevel));
  if (childrenMax >= 0) out.push_back("children.max=" + std::to_string(childrenMax));
  return out;
}

}
