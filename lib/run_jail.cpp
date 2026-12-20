// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_jail.h"
#include "retune_pure.h"   // 1.1.102: rctlRule / rctlAction
#include "run_pure.h"   // 1.1.64: kDedicatedRunUser
#include "privacy_pure.h"   // 1.1.67: host.hostuuid / host.hostid
#include "jail_query.h"
#include "privops_client.h"
#include "spec.h"
#include "zfs_ops.h"
#include "pathnames.h"
#include "util.h"
#include "err.h"
#include "fs_beneath.h"   // 1.1.76

#include <sstream>

#include <rang.hpp>

// sys/jail.h isn't C++-safe: https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=238928
#include <sys/param.h>
extern "C" {
#include <sys/jail.h>
}
#include <jail.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>

#include <iostream>
#include <string>
#include <vector>
#include <filesystem>
#include <limits>
#include <sstream>

#define ERR(msg...) ERR2("jail", msg)
#define WARN(msg...) \
  std::cerr << rang::fg::yellow << msg << rang::style::reset << std::endl;

namespace RunJail {

JailInfo createJail(const Spec &spec, const std::string &jailPath, const std::string &jailName, bool logProgress,
                    const JailIdentity &identity, const JailLimits &limits) {
  // 1.1.67: privacy — the hostname the jail presents and, when set, its
  // own host UUID / hostid (otherwise the kernel hands out the host's).
  const std::string hostname = identity.hostname.empty() ? Util::gethostname() : identity.hostname;
  const std::string hostuuid = identity.hostuuid;
  const std::string hostidDec = hostuuid.empty() ? std::string()
                                : std::to_string(PrivacyPure::hostidFromUuid(hostuuid));
  const char *optNet = spec.optionExists("net") ? "true" : "false";
  const char *optRawSockets = spec.ipcRawSocketsOverride
    ? (spec.ipcRawSocketsValue ? "true" : "false")
    : optNet;
  const char *optSysvipc = spec.allowSysvipc ? "true" : "false";
  const bool hasZfsDatasets = !spec.zfsDatasets.empty();
  const char *optZfsMount = hasZfsDatasets ? "true" : "false";

  const char *optEnforceStatfs;
  if (spec.enforceStatfs >= 0)
    optEnforceStatfs = spec.enforceStatfs == 0 ? "0" : (spec.enforceStatfs == 1 ? "1" : "2");
  else
    optEnforceStatfs = hasZfsDatasets ? "1" : "2";

  const char *optAllowQuotas = spec.allowQuotas ? "true" : "false";
  const char *optSetHostname = spec.allowSetHostname ? "true" : "false";
  const char *optAllowChflags = spec.allowChflags ? "true" : "false";
  const char *optAllowMlock = spec.allowMlock ? "true" : "false";

  // 1.1.5: securelevel + children.max go into the privops `parameters`
  // block when set. Legacy setuid path (jail_setv below) doesn't carry
  // them; lib/run.cpp's post-create `jail -m` still applies them in that
  // case, gated on the privops socket NOT being present. 1.1.100: the
  // values are the effective ones run.cpp resolved (`limits`), not
  // spec.* — crate.yml's defaults were lost on this path.
  const auto limitParams = RunPure::jailLimitParams(limits.securelevel, limits.childrenMax);

  JailInfo info = {-1, -1};
  int res;

  // 0.9.22: privops route. When crated's libnv socket is detected,
  // pack the spec-derived flags into the verb's `parameters`
  // string and send create_jail. The daemon-side handler runs
  // `jail -c name=<jailName> path=<jailPath> [vnet] [params...] persist`.
  // The kernel returns success but the verb gives us only status —
  // we resolve the jid via JailQuery::getJailByName(jailName).
  // Trade-off: small race window between create + query (jail
  // could be destroyed between), accepted for 0.9.22 mini-PR scope;
  // future work moves jid into the verb response.
  // FreeBSD 15's JAIL_OWN_DESC fd-based teardown is NOT available
  // on the privops path (the verb doesn't return the descriptor);
  // removeJail (0.9.21) handles either jid or fd, so this is fine.
  std::string privopsSocket = PrivOpsClient::detectSocketPath();
  if (!privopsSocket.empty()) {
    std::ostringstream params;
    params << "allow.raw_sockets=" << optRawSockets
           << " allow.socket_af=" << optNet
           << " allow.sysvipc=" << optSysvipc
           << " allow.mount=" << optZfsMount
           << " allow.mount.zfs=" << optZfsMount
           << " allow.quotas=" << optAllowQuotas
           << " allow.set_hostname=" << optSetHostname
           << " allow.chflags=" << optAllowChflags
           << " allow.mlock=" << optAllowMlock
           << " enforce_statfs=" << optEnforceStatfs;
    for (auto &p : limitParams)
      params << " " << p;
    for (auto &p : PrivacyPure::jailParams(hostuuid))
      params << " " << p;
    auto resp = PrivOpsClient::sendRequest(privopsSocket,
        PrivOpsClient::buildCreateJail(jailName, jailPath,
                                        hostname,
                                        /*vnet=*/true,
                                        params.str()));
    if (!resp.transportError.empty())
      ERR("privops create_jail transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR("privops create_jail failed (status " << resp.status << "): " << resp.body)
    auto jail = JailQuery::getJailByName(jailName);
    if (!jail)
      ERR("privops create_jail returned ok but JailQuery::getJailByName('" << jailName << "') found no jail (race?)")
    info.jid = jail->jid;
    if (logProgress)
      std::cerr << rang::fg::gray << "jail created via privops, jid=" << info.jid << rang::style::reset << std::endl;
    return info;
  }

  // Root path: libjail. jail_setv() is variadic, so the call with the
  // host UUID / hostid pair (privacy/hostid) and the one without it are
  // spelled out; a spec without `privacy:` gets exactly the pre-1.1.67
  // jail, whose host=new copies kern.hostuuid/kern.hostid from the host.
  const char *hostUuidC = hostuuid.empty() ? nullptr : hostuuid.c_str();
  const char *hostIdC = hostidDec.empty() ? nullptr : hostidDec.c_str();

#ifdef JAIL_OWN_DESC
  if (Util::getFreeBSDMajorVersion() >= 15) {
    char descBuf[32] = {0};
    res = hostUuidC
      ? ::jail_setv(JAIL_CREATE | JAIL_OWN_DESC,
          "path", jailPath.c_str(),
          "host.hostname", hostname.c_str(),
          "host.hostuuid", hostUuidC,
          "host.hostid", hostIdC,
          "persist", nullptr,
          "allow.raw_sockets", optRawSockets,
          "allow.socket_af", optNet,
          "allow.sysvipc", optSysvipc,
          "allow.mount", optZfsMount,
          "allow.mount.zfs", optZfsMount,
          "allow.quotas", optAllowQuotas,
          "allow.set_hostname", optSetHostname,
          "allow.chflags", optAllowChflags,
          "allow.mlock", optAllowMlock,
          "enforce_statfs", optEnforceStatfs,
          "vnet", nullptr,
          "desc", descBuf,
          nullptr)
      : ::jail_setv(JAIL_CREATE | JAIL_OWN_DESC,
          "path", jailPath.c_str(),
          "host.hostname", hostname.c_str(),
          "persist", nullptr,
          "allow.raw_sockets", optRawSockets,
          "allow.socket_af", optNet,
          "allow.sysvipc", optSysvipc,
          "allow.mount", optZfsMount,
          "allow.mount.zfs", optZfsMount,
          "allow.quotas", optAllowQuotas,
          "allow.set_hostname", optSetHostname,
          "allow.chflags", optAllowChflags,
          "allow.mlock", optAllowMlock,
          "enforce_statfs", optEnforceStatfs,
          "vnet", nullptr,
          "desc", descBuf,
          nullptr);
    if (res == -1)
      ERR("failed to create jail: " << jail_errmsg)
    info.jid = res;
    info.jailFd = std::atoi(descBuf);
    if (logProgress)
      std::cerr << rang::fg::gray << "jail descriptor fd=" << info.jailFd << rang::style::reset << std::endl;
  } else
#endif
  {
    res = hostUuidC
      ? ::jail_setv(JAIL_CREATE,
          "path", jailPath.c_str(),
          "host.hostname", hostname.c_str(),
          "host.hostuuid", hostUuidC,
          "host.hostid", hostIdC,
          "persist", nullptr,
          "allow.raw_sockets", optRawSockets,
          "allow.socket_af", optNet,
          "allow.sysvipc", optSysvipc,
          "allow.mount", optZfsMount,
          "allow.mount.zfs", optZfsMount,
          "allow.quotas", optAllowQuotas,
          "allow.set_hostname", optSetHostname,
          "allow.chflags", optAllowChflags,
          "allow.mlock", optAllowMlock,
          "enforce_statfs", optEnforceStatfs,
          "vnet", nullptr,
          nullptr)
      : ::jail_setv(JAIL_CREATE,
          "path", jailPath.c_str(),
          "host.hostname", hostname.c_str(),
          "persist", nullptr,
          "allow.raw_sockets", optRawSockets,
          "allow.socket_af", optNet,
          "allow.sysvipc", optSysvipc,
          "allow.mount", optZfsMount,
          "allow.mount.zfs", optZfsMount,
          "allow.quotas", optAllowQuotas,
          "allow.set_hostname", optSetHostname,
          "allow.chflags", optAllowChflags,
          "allow.mlock", optAllowMlock,
          "enforce_statfs", optEnforceStatfs,
          "vnet", nullptr,
          nullptr);
    if (res == -1)
      ERR("failed to create jail: " << jail_errmsg)
    info.jid = res;
  }
  if (logProgress && !hostuuid.empty())
    std::cerr << rang::fg::gray << "privacy: host.hostuuid=" << hostuuid << " host.hostid=" << hostidDec
              << rang::style::reset << std::endl;

  return info;
}

void removeJail(const JailInfo &info) {
  // 0.9.21: prefer privops `destroy_jail` verb when crated's
  // unix-socket listener is detected. Pass `std::to_string(jid)`
  // as the name — for kernel-auto-named jails (no explicit
  // `name=` in jail_setv() above), the FreeBSD kernel uses the
  // jid as the name, so `jail -r <jid-as-string>` works.
  // Falls back to libjail jail_remove_jd / jail_remove on any
  // missing socket / privops error / non-FreeBSD test build.
  std::string privopsSocket = PrivOpsClient::detectSocketPath();
  if (!privopsSocket.empty()) {
    auto resp = PrivOpsClient::sendRequest(privopsSocket,
        PrivOpsClient::buildDestroyJail(std::to_string(info.jid),
                                        /*force=*/false));
    if (resp.transportError.empty() && resp.status < 400) {
#ifdef JAIL_OWN_DESC
      if (info.jailFd >= 0) ::close(info.jailFd);
#endif
      return;
    }
    // Fall through to libjail on any privops error — better to
    // try the legacy path than leak a jail registration.
    std::cerr << rang::fg::yellow
              << "run_jail: privops destroy_jail failed, "
                 "falling back to jail_remove: "
              << (resp.transportError.empty()
                    ? std::to_string(resp.status) + ": " + resp.body
                    : resp.transportError)
              << rang::style::reset << std::endl;
  }

  // 1.1.80: a jail that is already gone is removed. `crate stop` (or
  // `jail -r`) from another terminal takes it away under a foreground
  // `crate run`, whose teardown then failed here with "failed to remove
  // jail: Invalid argument" — thrown from a cleanup, so it also printed
  // "EXCEPTION while another error is in progress".
  auto gone = [&info]() { return !JailQuery::getJailByJid(info.jid); };
#ifdef JAIL_OWN_DESC
  if (info.jailFd >= 0) {
    if (::jail_remove_jd(info.jailFd) == -1) {
      const int e = errno;
      if (!gone())
        ERR("failed to remove jail: " << strerror(e))
    }
    ::close(info.jailFd);
    return;
  }
#endif
  if (::jail_remove(info.jid) == -1) {
    const int e = errno;
    if (!gone())
      ERR("failed to remove jail: " << strerror(e))
  }
}

RunAtEnd applyRctlLimits(const Spec &spec, int jid, bool logProgress) {
  if (spec.limits.empty())
    return RunAtEnd();

  // 1.1.6: route rctl apply + cleanup through SetRctl / ClearRctl
  // privops when the socket is detected. Pre-1.1.6 this shelled out
  // to `rctl -a <rule>` and `rctl -r jail:<jid>` directly, which
  // EACCES'd for non-root operators under 1.0.0+ rootless mode and
  // silently dropped every limit in spec.limits. The verification
  // diagnostic (`rctl -l`) is suppressed when privops is active —
  // a failed SetRctl call now surfaces as a real error from the
  // daemon rather than a post-hoc warning.
  std::string privopsSocket = PrivOpsClient::detectSocketPath();
  bool privopsActive = !privopsSocket.empty();

  // 1.1.141: the jail's name, the key of its rules in the kernel (on the
  // direct path crate(1) left the jail named by its jid; through privops
  // it has a name, and crated keys on it since 1.1.139)
  const std::string subject = JailQuery::rctlSubjectOfJid(jid);
  for (auto &lim : spec.limits) {
    if (logProgress) {
      auto rule = RetunePure::rctlRule(subject, lim.first, lim.second);   // 1.1.102
      std::cerr << rang::fg::gray << "applying RCTL rule: " << rule << rang::style::reset << std::endl;
    }
    if (privopsActive) {
      auto resp = PrivOpsClient::sendRequest(privopsSocket,
          PrivOpsClient::buildSetRctl((long)jid, lim.first, lim.second));
      if (!resp.transportError.empty())
        ERR("privops set_rctl '" << lim.first << "' transport error: "
            << resp.transportError)
      if (resp.status >= 400)
        ERR("privops set_rctl '" << lim.first << "' failed (status "
            << resp.status << "): " << resp.body)
    } else {
      auto rule = RetunePure::rctlRule(subject, lim.first, lim.second);   // 1.1.102
      Util::execCommand({CRATE_PATH_RCTL, "-a", rule},
                        CSTR("apply RCTL rule " << lim.first));
    }
  }

  // Verify that RCTL rules were actually applied. Skipped under
  // privops mode — non-root callers can't read the rules, and a
  // successful SetRctl response already confirms apply success.
  // 1.1.102: `rctl <filter>` lists the rules; `rctl -l` takes process
  // subjects only — for jail:<jid> FreeBSD says "Operation not
  // supported", so this, wasKilledByRctl, the usage percentage,
  // lifecycle's limits and doctor's rule count always failed.
  if (!privopsActive) {
    try {
      auto listing = Util::execCommandGetOutput(
        {CRATE_PATH_RCTL, /* 1.1.102: no -l (process subjects only) */ subject}, "verify RCTL rules");
      for (auto &lim : spec.limits) {
        if (listing.find(lim.first) == std::string::npos)
          WARN("RCTL limit '" << lim.first << "' may not be enforced — "
               "check that kern.racct.enable=1 is set in /boot/loader.conf")
      }
    } catch (...) {
      WARN("cannot verify RCTL rules — check kern.racct.enable=1 in /boot/loader.conf")
    }
  }

  // Capture spec.limits keys for per-key teardown so the cleanup
  // path can route through ClearRctl (per-key) instead of the
  // bulk `rctl -r jail:<jid>` form which has no privops verb.
  std::vector<std::string> keys;
  keys.reserve(spec.limits.size());
  for (auto &lim : spec.limits) keys.push_back(lim.first);

  return RunAtEnd([jid, keys, privopsSocket, logProgress, subject]() {
    auto jidStr = std::to_string(jid);
    if (logProgress)
      std::cerr << rang::fg::gray << "removing RCTL rules for jail " << jidStr << rang::style::reset << std::endl;
    if (!privopsSocket.empty()) {
      for (auto &k : keys) {
        auto resp = PrivOpsClient::sendRequest(privopsSocket,
            PrivOpsClient::buildClearRctl((long)jid, k));
        if (!resp.transportError.empty() || resp.status >= 400) {
          // Soft-fail: jail is being torn down; logging is enough.
          std::cerr << rang::fg::yellow
                    << "run_jail: privops clear_rctl '" << k << "' ignored: "
                    << (resp.transportError.empty() ? resp.body
                                                    : resp.transportError)
                    << rang::style::reset << std::endl;
        }
      }
    } else {
      // Legacy bulk removal — single rctl call clears every rule
      // for this jail subject in one shot.
      Util::execCommand({CRATE_PATH_RCTL, "-r", subject},   // 1.1.141: as applied
                        "remove RCTL rules");
    }
  });
}

// ---------------------------------------------------------------------------
// Future: devd integration for real-time OOM notifications
// ---------------------------------------------------------------------------
// The current OOM / RCTL detection in diagnoseExitReason(), isOomKill(), and
// wasKilledByRctl() is *post-mortem*: we inspect exit status and RCTL usage
// after the process has already died.
//
// FreeBSD's devd(8) can deliver real-time RCTL notifications.  A rule like:
//
//   notify 100 {
//       match "system"   "RCTL";
//       match "subsystem" "rule";
//       match "type"      "matched";
//       action "/usr/local/libexec/crate-rctl-handler $jail $rule";
//   };
//
// would let crated react *before* the kernel sends SIGKILL, e.g. to:
//   - log a warning when usage crosses a soft threshold
//   - trigger a graceful shutdown instead of an abrupt kill
//   - emit a container event on the metrics / event bus
//
// Implementation steps (not yet done):
//   1. Ship a devd.conf(5) snippet in /usr/local/etc/devd/crate-rctl.conf
//   2. Write a small helper (crate-rctl-handler) that notifies crated via
//      its Unix-domain socket or writes to a shared event queue.
//   3. crated watches the queue and maps RCTL events to container names.
//
// Until then, all detection is post-mortem only.
// ---------------------------------------------------------------------------

// Diagnose the cause of container death based on exit status and RCTL state.
// Returns a human-readable reason string.
std::string diagnoseExitReason(int jid, int exitStatus) {

  // SIGKILL (signal 9) with exit status 137 typically indicates OOM
  if (WIFSIGNALED(exitStatus) && WTERMSIG(exitStatus) == SIGKILL) {
    // Check RCTL usage to determine if it was memory-related
    try {
      auto usage = Util::execCommandGetOutput(
        {CRATE_PATH_RCTL, "-u", JailQuery::rctlSubjectOfJid(jid)}, "check RCTL usage");   // 1.1.141: by name

      // Look for memory limits that were hit
      for (auto &resource : {"memoryuse", "vmemoryuse", "swapuse"}) {
        auto pos = usage.find(resource);
        if (pos != std::string::npos) {
          auto valueStart = usage.find('=', pos);
          if (valueStart != std::string::npos) {
            auto valueEnd = usage.find('\n', valueStart);
            auto value = usage.substr(valueStart + 1,
                                       valueEnd - valueStart - 1);
            return STR("OOM: killed by RCTL (" << resource << "=" << value << ")");
          }
        }
      }
    } catch (...) {}

    return "killed by signal SIGKILL (possible OOM)";
  }

  if (WIFSIGNALED(exitStatus))
    return STR("killed by signal " << WTERMSIG(exitStatus));

  if (WIFEXITED(exitStatus) && WEXITSTATUS(exitStatus) != 0)
    return STR("exited with code " << WEXITSTATUS(exitStatus));

  return "exited normally";
}

// Check whether the container was killed due to an out-of-memory condition.
// This is used by restart policies to decide whether a restart is appropriate
// (e.g. an OOM kill may warrant a restart while a clean exit does not).
bool isOomKill(int exitStatus) {
  // OOM manifests as SIGKILL.  We cannot distinguish a user-sent SIGKILL from
  // a kernel/RCTL OOM kill based on the signal alone, but SIGKILL + exit
  // status 137 (128 + 9) is the conventional OOM indicator on FreeBSD/Linux.
  if (WIFSIGNALED(exitStatus) && WTERMSIG(exitStatus) == SIGKILL)
    return true;
  if (WIFEXITED(exitStatus) && WEXITSTATUS(exitStatus) == 137)
    return true;
  return false;
}

// Check whether the container was killed by an RCTL resource limit.
// Combines the SIGKILL signal check with an RCTL usage query to confirm that
// a resource limit was in effect at the time of death.
bool wasKilledByRctl(int jid, int exitStatus) {
  // Must have been killed by SIGKILL to be an RCTL-enforced kill
  if (!(WIFSIGNALED(exitStatus) && WTERMSIG(exitStatus) == SIGKILL))
    return false;

  // Query RCTL to see if any deny rules exist for this jail
  // (1.1.141: by its name, the key of its rules)
  try {
    auto listing = Util::execCommandGetOutput(
      {CRATE_PATH_RCTL, /* 1.1.102: no -l (process subjects only) */ JailQuery::rctlSubjectOfJid(jid)},
      "check RCTL rules");
    // If there are deny rules, RCTL likely caused the kill. 1.1.102:
    // cputime / wallclock limits are sigkill rules, and kill outright.
    return listing.find(":deny=") != std::string::npos
        || listing.find(":sigkill=") != std::string::npos;
  } catch (...) {
    return false;
  }
}

// Return current RCTL usage of |resource| for jail |jid| as a percentage
// (0–100) of the configured limit.  Returns -1 if no limit is set for the
// given resource.  This enables memory-pressure monitoring in higher layers.
int getRctlUsagePercent(int jid, const std::string &resource,
                        const std::map<std::string, std::string> *prefetchedUsage,
                        const std::map<std::string, std::string> *prefetchedLimits) {
  // 1.1.141: the jail's rules and usage are keyed on its name
  const std::string subject = JailQuery::rctlSubjectOfJid(jid);

  // 0.8.33: defensive numeric parser. rctl(8)'s `-u` output is
  // raw integer bytes/counts on stock FreeBSD, but operators
  // sometimes pipe it through humanize_number-aware tooling
  // before re-feeding into a map. std::stoll silently truncates
  // partial input ("1G" -> 1), so we explicitly require the whole
  // string to be digits before accepting.
  auto parseAllDigits = [](const std::string &s) -> long long {
    if (s.empty()) return -1;
    for (char c : s)
      if (c < '0' || c > '9') return -1;
    try { return std::stoll(s); } catch (...) { return -1; }
  };

  // 0.8.33: usage lookup — prefer prefetched map (zero fork+exec)
  // when caller has already fetched `rctl -u`, fall back to a
  // fresh shell call otherwise.
  long long usage = -1;
  if (prefetchedUsage != nullptr) {
    auto it = prefetchedUsage->find(resource);
    if (it != prefetchedUsage->end())
      usage = parseAllDigits(it->second);
  } else {
    try {
      auto usageOutput = Util::execCommandGetOutput(
        {CRATE_PATH_RCTL, "-u", subject}, "query RCTL usage");
      std::istringstream is(usageOutput);
      std::string line;
      while (std::getline(is, line)) {
        auto eqPos = line.find('=');
        if (eqPos == std::string::npos) continue;
        if (line.substr(0, eqPos) == resource) {
          usage = std::stoll(line.substr(eqPos + 1));
          break;
        }
      }
    } catch (...) {
      return -1;
    }
  }

  if (usage < 0)
    return -1;

  // 0.8.33: same prefetch shortcut for limits. Caller's map (from
  // `rctl -l`) keys by resource name only — strip "jail:<jid>:"
  // prefix isn't needed because lifecycle.cpp's stats path
  // already keys by bare resource name.
  long long limit = -1;
  if (prefetchedLimits != nullptr) {
    auto it = prefetchedLimits->find(resource);
    if (it != prefetchedLimits->end())
      limit = parseAllDigits(it->second);
  } else {
    try {
      auto listing = Util::execCommandGetOutput(
        {CRATE_PATH_RCTL, /* 1.1.102: no -l (process subjects only) */ subject}, "query RCTL limits");
      std::istringstream is(listing);
      std::string line;
      while (std::getline(is, line)) {
        // Format: jail:<name>:<resource>:<action>=<value> (1.1.102: the
        // action is RetunePure::rctlAction's, not always deny)
        if (line.find(":" + resource + ":" + RetunePure::rctlAction(resource) + "=") != std::string::npos) {
          auto eqPos = line.rfind('=');
          if (eqPos != std::string::npos)
            limit = std::stoll(line.substr(eqPos + 1));
          break;
        }
      }
    } catch (...) {
      return -1;
    }
  }

  if (limit <= 0)
    return -1;

  return static_cast<int>((usage * 100) / limit);
}

// Apply ZFS disk quota (refquota) to the container's dataset
void applyDiskQuota(const Spec &spec, const std::string &jailPath, bool logProgress) {
  if (spec.diskQuota.empty())
    return;

  // Determine the ZFS dataset for the jail path
  if (!Util::Fs::isOnZfs(jailPath)) {
    WARN("disk_quota specified but jail path is not on ZFS — ignoring")
    return;
  }

  // 1.1.109: the jail's OWN dataset. getZfsDataset named the one the jail
  // directory lies in — the host's root on a default install — and the
  // refquota stayed on it after the run.
  auto dataset = Util::Fs::getZfsDatasetMountedAt(jailPath);
  if (dataset.empty()) {
    WARN("disk_quota specified but the jail has no ZFS dataset of its own (" << jailPath << " is a directory in "
         << Util::Fs::getZfsDataset(jailPath) << ": zfs_enable is false in crate.yml, the run is rootless, "
         "or `zfs create` failed) — ignoring")
    return;
  }

  if (logProgress)
    std::cerr << rang::fg::gray << "setting ZFS refquota " << spec.diskQuota
              << " on " << dataset << rang::style::reset << std::endl;

  ZfsOps::setRefquota(dataset, spec.diskQuota);
}

RunAtEnd attachZfsDatasets(const Spec &spec, int jid, bool logProgress) {
  if (spec.zfsDatasets.empty())
    return RunAtEnd();

  // 0.9.18: prefer the privops `attach_zfs` verb when crated's
  // unix-socket listener is available; fall back to direct
  // ZfsOps call (legacy setuid mode). The teardown path
  // (RunAtEnd lambda) mirrors the same fork.
  std::string privopsSocket = PrivOpsClient::detectSocketPath();

  for (auto &dataset : spec.zfsDatasets) {
    if (logProgress)
      std::cerr << rang::fg::gray << "attaching ZFS dataset " << dataset << " to jail " << jid << rang::style::reset << std::endl;
    if (!privopsSocket.empty()) {
      auto resp = PrivOpsClient::sendRequest(privopsSocket,
          PrivOpsClient::buildAttachZfs(jid, dataset));
      if (!resp.transportError.empty())
        ERR2("run_jail", "privops attach_zfs: " << resp.transportError)
      if (resp.status >= 400)
        ERR2("run_jail", "privops attach_zfs failed (status "
             << resp.status << "): " << resp.body)
    } else {
      ZfsOps::jailDataset(jid, dataset);
    }
  }

  return RunAtEnd([&spec, jid, logProgress, privopsSocket]() {
    for (auto &dataset : Util::reverseVector(spec.zfsDatasets)) {
      if (logProgress)
        std::cerr << rang::fg::gray << "detaching ZFS dataset " << dataset << " from jail " << jid << rang::style::reset << std::endl;
      if (!privopsSocket.empty()) {
        // Teardown is best-effort — the jail may already be gone
        // by the time RunAtEnd fires. Soft-log non-200 (matches
        // the existing ZfsOps::unjailDataset try-flavour: any
        // exception bubbles up as a warning, not a hard error).
        auto resp = PrivOpsClient::sendRequest(privopsSocket,
            PrivOpsClient::buildDetachZfs(jid, dataset));
        if (!resp.transportError.empty() || resp.status >= 400) {
          std::cerr << rang::fg::yellow
                    << "run_jail: privops detach_zfs " << dataset
                    << " ignored: "
                    << (resp.transportError.empty()
                          ? std::to_string(resp.status) + ": " + resp.body
                          : resp.transportError)
                    << rang::style::reset << std::endl;
        }
      } else {
        ZfsOps::unjailDataset(jid, dataset);
      }
    }
  });
}

void createUserInJail(const Spec &spec, const std::string &jailPath, int jid,
                      const std::string &user, const std::string &homeDir,
                      uid_t uid, gid_t gid,
                      const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                      const std::function<void(const char*)> &runScript,
                      bool logProgress) {
  // 1.1.64: a root operator has no account to mirror — `pw groupadd root`
  // would fail on the existing group and root's home is there already.
  // The command runs as the dedicated `crate` account instead (run.cpp).
  if (uid == 0) {
    if (logProgress)
      std::cerr << rang::fg::gray << "operator is root: no mirrored account; the command runs as "
                << RunPure::kDedicatedRunUser << rang::style::reset << std::endl;
    runScript("run:before-create-users");
    runScript("run:after-create-users");
    return;
  }

  if (logProgress)
    std::cerr << rang::fg::gray << "create user's home directory " << homeDir << ", uid=" << uid << " gid=" << gid << rang::style::reset << std::endl;

  // 1.1.76: FsBeneath — a /home -> / that the tree holds no longer puts
  // the user's home (owned by the user) into the host's root; an existing
  // /home (a --warm-base clone) is fine, mkdir(2) refused it with EEXIST.
  FsBeneath::mkdirs(jailPath, homeDir, 0755);
  FsBeneath::chown(jailPath, homeDir, uid, gid);

  runScript("run:before-create-users");

  if (logProgress)
    std::cerr << rang::fg::gray << "add group " << user << " in jail" << rang::style::reset << std::endl;
  execInJail({"/usr/sbin/pw", "groupadd", user, "-g", std::to_string(gid)}, "add the group in jail");

  if (logProgress)
    std::cerr << rang::fg::gray << "add user " << user << " in jail" << rang::style::reset << std::endl;
  execInJail({"/usr/sbin/pw", "useradd", user, "-u", std::to_string(uid), "-g", std::to_string(gid),
              "-s", "/bin/sh", "-d", homeDir}, "add the user in jail");
  execInJail({"/usr/sbin/pw", "usermod", user, "-G", "wheel"}, "add the group to the user");

  if (logProgress)
    std::cerr << rang::fg::gray << "verify user " << user << " group membership" << rang::style::reset << std::endl;
  // 1.1.80: with pw(8), which `crate create` keeps in every crate for
  // the lines above. This ran /usr/bin/id, which it does not keep: in a
  // crate whose spec did not list it the check itself failed (status
  // 127) and stopped every run of a non-root operator.
  // (through sh for the redirect: usershow prints the passwd line)
  execInJail({CRATE_PATH_SH, "-c", "/usr/sbin/pw usershow \"$1\" >/dev/null", "sh", user},
             "verify user group membership");

  // "video" option (or the 1.1.62 `devices/video` class) requires the
  // corresponding user/group
  if (spec.optionExists("video") || spec.devices.video) {
    static const char *devName = "/dev/video";
    static unsigned devNameLen = ::strlen(devName);
    uid_t videoUid = std::numeric_limits<uid_t>::max();
    gid_t videoGid = std::numeric_limits<gid_t>::max();
    for (const auto &entry : std::filesystem::directory_iterator("/dev")) {
      auto cpath = entry.path().native();
      if (cpath.size() >= devNameLen+1 && cpath.substr(0, devNameLen) == devName && ::isdigit(cpath[devNameLen])) {
        struct stat sb;
        if (::stat(cpath.c_str(), &sb) != 0)
          ERR("can't stat the video device '" << cpath << "'");
        if (videoUid == std::numeric_limits<uid_t>::max()) {
          videoUid = sb.st_uid;
          videoGid = sb.st_gid;
        } else if (sb.st_uid != videoUid || sb.st_gid != videoGid) {
          WARN("video devices have different uid/gid combinations")
        }
      }
    }

    if (videoUid != std::numeric_limits<uid_t>::max()) {
      execInJail({"/usr/sbin/pw", "groupadd", "videoops", "-g", std::to_string(videoGid)}, "add the videoops group");
      execInJail({"/usr/sbin/pw", "groupmod", "videoops", "-m", user}, "add the main user to the videoops group");
      execInJail({"/usr/sbin/pw", "useradd", "video", "-u", std::to_string(videoUid),
                  "-g", std::to_string(videoGid)}, "add the video user in jail");
    } else {
      WARN("the app expects video, but no video devices are present")
    }
  }

  runScript("run:after-create-users");
}

}
