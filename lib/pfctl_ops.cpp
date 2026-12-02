// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// PF firewall operations using libpfctl with pfctl(8) fallback.

#include "pfctl_ops.h"
#include "auto_fw_pure.h"   // 1.1.74: composeFirewallPolicyRules
#include "net.h"
#include "pathnames.h"
#include "util.h"
#include "err.h"
#include "runtime_paths_pure.h"   // 1.1.56: per-user pfctl.lock
#include <rang.hpp>
#include <iostream>

#ifdef HAVE_LIBPFCTL
#include <libpfctl.h>
#endif

#include <fcntl.h>
#include <unistd.h>
#include <string.h>

#include <sstream>

#define ERR(msg...) ERR2("pfctl", msg)

// RAII exclusive lock to serialize concurrent pfctl operations across
// multiple crate processes.  Uses O_EXLOCK (FreeBSD atomic open+lock).
class PfLock {
public:
  PfLock() : fd_(::open(lockPath().c_str(), O_RDWR | O_CREAT | O_EXLOCK, 0600)) {
    // 1.1.56: the lock used to live only in root-owned /var/run/crate, so
    // an unprivileged crate could never take it and nobody checked held()
    // — concurrent pfctl calls were unserialised. Per-user path under
    // rootless; a failure to lock is reported once rather than ignored.
    if (fd_ < 0) {
      static bool warned = false;
      if (!warned) {
        warned = true;
        std::cerr << rang::fg::yellow << "crate: pfctl: cannot take " << lockPath()
                  << " (" << ::strerror(errno) << "); concurrent pf changes are not serialised"
                  << rang::style::reset << std::endl;
      }
    }
  }
  ~PfLock() { if (fd_ >= 0) ::close(fd_); }
  bool held() const { return fd_ >= 0; }
  static std::string lockPath() {
    uid_t uid = ::geteuid();
    return uid == 0 ? std::string("/var/run/crate/pfctl.lock")
                    : RuntimePathsPure::perUserRoot((uint32_t)uid) + "/pfctl.lock";
  }
private:
  int fd_;
};

namespace PfctlOps {

#ifdef HAVE_LIBPFCTL
static int openPfDev() {
  static int fd = -1;
  if (fd < 0) {
    fd = ::open("/dev/pf", O_RDWR);
    if (fd >= 0) {
      static struct Cleanup {
        ~Cleanup() { if (fd >= 0) { ::close(fd); fd = -1; } }
      } cleanup;
    }
  }
  return fd;
}
#endif

bool available() {
#ifdef HAVE_LIBPFCTL
  return openPfDev() >= 0;
#else
  return false;
#endif
}

void addRules(const std::string &anchor, const std::vector<std::string> &rules) {
  PfLock lock;
#ifdef HAVE_LIBPFCTL
  int fd = openPfDev();
  if (fd >= 0) {
    // Build rules string
    std::ostringstream ss;
    for (auto &r : rules)
      ss << r << "\n";
    auto rulesStr = ss.str();

    struct pfctl_handle *ph = pfctl_open(fd);
    if (ph) {
      // Load rules into anchor
      int err = pfctl_add_rules(ph, rulesStr.c_str(), rulesStr.size(),
                                anchor.c_str(), PF_RULESET_FILTER);
      pfctl_close(ph);
      if (err == 0) return;
    }
  }
#endif
  // Fallback: rules | pfctl -a <anchor> -f -
  std::ostringstream ss;
  for (auto &r : rules)
    ss << r << "\n";
  addRules(anchor, ss.str());
}

void addRules(const std::string &anchor, const std::string &rulesText) {
  PfLock lock;
  // 1.1.37: feed the rules over a pipe (`-f -`). Until now they went
  // through /tmp/crate-pf-<pid>.rules — a predictable path in a
  // world-writable directory, written by crated as root (pid public).
  // A local user who pre-created a regular file there could rewrite
  // it between our write and pfctl's read and have their own rules
  // loaded as root. No file, no race.
  Util::execCommandWithInput({CRATE_PATH_PFCTL, "-a", anchor, "-f", "-"}, rulesText,
    STR("load PF rules into anchor " << anchor));
}

void flushRules(const std::string &anchor) {
  PfLock lock;
#ifdef HAVE_LIBPFCTL
  int fd = openPfDev();
  if (fd >= 0) {
    struct pfctl_handle *ph = pfctl_open(fd);
    if (ph) {
      pfctl_clear_rules(ph, anchor.c_str(), PF_RULESET_FILTER);
      pfctl_clear_rules(ph, anchor.c_str(), PF_RULESET_NAT);
      pfctl_close(ph);
      return;
    }
  }
#endif
  try {
    Util::execCommand({CRATE_PATH_PFCTL, "-a", anchor, "-F", "all"},
      STR("flush PF anchor " << anchor));
  } catch (const std::exception &e) {
    WARN("failed to flush pf anchor '" << anchor << "': " << e.what())
  } catch (...) {
    WARN("failed to flush pf anchor '" << anchor << "'")
  }
}

static bool g_anchorChecked = false;

bool present() {
  return ::access("/dev/pf", F_OK) == 0;
}

void warnIfCrateAnchorsMissing() {
  if (g_anchorChecked)
    return;
  g_anchorChecked = true;
  // /dev/pf is root's: under rootless the daemon loads the rules and
  // this process cannot look.
  if (::geteuid() != 0)
    return;
  // 1.1.82: the main ruleset is read (`pfctl -sr`, `pfctl -sn`). It was
  // `pfctl -s Anchors`, which lists anchors that HOLD rules: the first
  // crate jail of a boot got "anchor "crate" is not present" from a
  // pf.conf that had the line, and a pf.conf without nat-anchor (so no
  // SNAT at all) was never mentioned.
  try {
    auto filter = Util::execCommandGetOutput({CRATE_PATH_PFCTL, "-sr"}, "list pf rules");
    auto nat    = Util::execCommandGetOutput({CRATE_PATH_PFCTL, "-sn"}, "list pf translation rules");
    auto missing = AutoFwPure::missingCrateAnchorLines(filter, nat);
    if (!missing.empty()) {
      std::string lines;
      for (const auto &l : missing) lines += "    " + l + "\n";
      WARN("pf's main ruleset does not evaluate crate's per-jail anchors.\n"
           "  Missing in /etc/pf.conf (translation lines before filter lines):\n"
           << lines <<
           "  then reload: pfctl -f /etc/pf.conf")
    }
  } catch (...) {
    WARN("could not read pf's main ruleset (pfctl -sr / -sn failed)")
  }
}

ComposedPolicy composeContainerPolicy(const Spec &spec,
                                      const std::string &jailXname,
                                      const std::string &ipv4,
                                      const std::string &ipv6) {
  ComposedPolicy out;
  if (!spec.firewallPolicy)
    return out;

  warnIfCrateAnchorsMissing();

  out.anchor = STR("crate/" << jailXname);
  // 1.1.74: scoped to the jail (AutoFwPure::composeFirewallPolicyRules)
  std::string err;
  out.rulesText = AutoFwPure::composeFirewallPolicyRules(
      spec.firewallPolicy->blockIp, spec.firewallPolicy->allowTcp, spec.firewallPolicy->allowUdp,
      spec.firewallPolicy->defaultPolicy, ipv4, ipv6, err);
  if (!err.empty())
    ERR2("firewall", err)
  return out;
}

std::string loadContainerPolicy(const Spec &spec,
                                const std::string &jailXname,
                                const std::string &ipv4,
                                const std::string &ipv6) {
  // Legacy entry point — composes the policy via the pure helper
  // and then calls the bare addRules() locally. New callers should
  // prefer composeContainerPolicy + a privops-routed addRules so
  // rootless `crate(1)` doesn't need to open /dev/pf.
  auto composed = composeContainerPolicy(spec, jailXname, ipv4, ipv6);
  if (composed.anchor.empty())
    return {};
  addRules(composed.anchor, composed.rulesText);
  return composed.anchor;
}

}
