// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "args.h"
#include "spec.h"
#include "locs.h"
#include "cmd.h"
#include "mount.h"
#include "net.h"
#include "run_pure.h"
#include "share_pure.h"
#include "bridge_pure.h"
#include "wireguard_runtime_pure.h"
#include "ipsec_runtime_pure.h"
#include "warm_pure.h"
#include "config.h"
#include "ip_alloc_pure.h"
#include "network_lease.h"
#include "ip6_alloc_pure.h"
#include "network_lease6.h"
#include "ipfw_ops.h"
#include "spec_registry.h"
#include "auto_fw_pure.h"
#include "net_detect.h"
#include "ifconfig_ops.h"
#include "scripts.h"
#include "scripts_pure.h"     // 1.1.75: where a hook runs
#include "warm_trust.h"       // 1.1.75: a warm template's trusted spec
#include "warm_run.h"         // 1.1.106: the run clone's teardown
#include "run_dataset_pure.h"  // 1.1.109: a plain run's own ZFS dataset
#include "cow.h"               // 1.1.110: cow: and base_container:
#include "console_log.h"       // 1.1.111: the console log
#include "console_log_pure.h"
#include "cow_pure.h"
#include "ctx.h"
#include "jail_query.h"
#include "zfs_ops.h"
#include "mac_ops.h"
#include "pathnames.h"
#include "util.h"
#include "err.h"
#include "commands.h"
#include "run_net.h"
#include "run_jail.h"
#include "run_gui.h"
#include "compositor_pure.h"
#include "run_services.h"
#include "pfctl_ops.h"
#include "privops_client.h"
#include "privops_wire_pure.h"
#include "per_user_net_pure.h"
#include "runtime_paths_pure.h"
#include "thin_jail_pure.h"   // 1.1.58: base/mode: host-ro
#include "mounts_pure.h"      // 1.1.63: tmpfs
#include "passwd_pure.h"      // 1.1.64: run/user account lookup
#include "status_fd.h"        // 1.1.65: --status-fd lifecycle stream
#include "dir_lock.h"         // 1.1.69: the jail directory is locked against `crate clean`
#include "restart.h"          // 1.1.159: the mark of a run with a restart policy
#include "privacy_pure.h"     // 1.1.67: privacy/hostid, privacy/hostname
#include "status_pure.h"
#include "fs_beneath.h"       // 1.1.76: writes into the tree never follow its symlinks

#include <rang.hpp>

#include <unistd.h>
#include <errno.h>    // 1.1.109
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/wait.h>
// sys/jail.h isn't C++-safe: https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=238928
// Still unfixed as of FreeBSD 15.0 — uses struct in_addr/in6_addr without includes
extern "C" {
#include <sys/jail.h>
}
#include <sys/uio.h>
#include <jail.h>
#include <pwd.h>
#include <signal.h>

#include <string>
#include <list>
#include <iostream>
#include <fstream>    // 1.1.58: +CRATE.THIN
#include <sstream>
#include <memory>
#include <optional>   // 1.1.110
#include <limits>
#include <filesystem>
#include <thread>
#include <atomic>
#include <chrono>

#define ERR(msg...) ERR2("running a crate container", msg)

#define LOG(msg...) \
  { \
    if (args.logProgress) \
      std::cerr << rang::fg::gray << Util::tmSecMs() << ": " << msg << rang::style::reset << std::endl; \
  }


static uid_t myuid = ::getuid();
static gid_t mygid = ::getgid();

// Use getpwuid(getuid()) for authoritative identity — immune to USER env spoofing.
// Critical in the legacy setuid `crate.x` build (euid 0 with a caller-controlled
// environment); kept everywhere so identity never depends on $USER. crate(1)
// itself has been unprivileged (mode 0755) since 1.0.0.
struct UserInfo {
  std::string name;
  std::string homeDir;
  bool valid;
};

static UserInfo userInfo = []() -> UserInfo {
  struct passwd *pw = ::getpwuid(::getuid());
  if (pw == nullptr || pw->pw_name == nullptr || pw->pw_name[0] == '\0')
    return {"", "", false};
  return {pw->pw_name, pw->pw_dir, true};
}();

// options
static bool optionInitializeRc = false; // this pulls a lot of dependencies, and starts a lot of things that we don't need in crate
// ipfw rule number bases (§18): dynamically assigned via FwSlots to eliminate conflicts.
// ipfw rule numbering is now managed by setupFirewallRules() in run_net.cpp.
// IPv6 outbound is also handled there (Phase C9 consolidation).

// hosts's default gateway network parameters
static std::string gwIface;
static std::string hostIP;
static std::string hostLAN;
// IPv6 gateway info (populated when net.ipv6 is enabled)
static std::string gwIface6;
static std::string hostIP6;
static unsigned    hostIP6Prefix = 0;

// Signal handling: catch SIGINT/SIGTERM (1.1.105: and SIGHUP) so RunAtEnd destructors fire for clean shutdown
static volatile sig_atomic_t g_signalReceived = 0;
// 1.1.41: under rootless the in-jail command is crated's child (pdfork
// behind exec_in_jail), not ours, so a terminal SIGINT never reaches it
// and nothing in the jail would notice Ctrl-C. Forward the signal
// through the process descriptors JailExec is currently waiting on
// (pdkill is a plain syscall — async-signal-safe). In the root path
// the children are in our process group and get the signal directly.
static void signalHandler(int sig) {
  g_signalReceived = sig;
  JailExec::forwardSignalToPrivopsChildren(sig);
}

//
// helpers
//
// argsToString moved to lib/run_pure.cpp (RunPure::argsToString).
static inline std::string argsToString(int argc, char** argv) {
  return RunPure::argsToString(argc, argv);
}

// 1.1.0: pfctl privops-routing wrappers. Same shape as the
// IfconfigOps wrappers in lib/run_net.cpp. Without these, the
// non-root `crate(1)` from 1.0.0+ fails to open /dev/pf when
// composing the per-jail anchor. Falls back to the bare PfctlOps
// primitive when no socket is available (legacy setuid builds).
static void addPfRulePrivopsOrLocal(const std::string &anchor,
                                    const std::string &rulesText) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildAddPfRule(anchor, rulesText));
    if (!resp.transportError.empty())
      ERR2("run", "privops add_pf_rule '" << anchor
           << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run", "privops add_pf_rule '" << anchor
           << "' failed (status " << resp.status << "): " << resp.body)
    return;
  }
  PfctlOps::addRules(anchor, rulesText);
}

// 1.1.38: before loading our rdr rules, look at what the other crate
// anchors already forward. pf evaluates rdr first-match across the
// nested anchors, so a second jail claiming an already-forwarded host
// port silently never receives traffic — and until 1.1.38 every
// bridge/auto run left its anchor behind, so the "other" anchor is
// often a dead one. Listing needs /dev/pf; when that fails (rootless
// crate(1)) the check is skipped, not failed.
static void warnOnRdrHostPortCollision(const Spec::NetOptDetails *optionNet,
                                       const std::string &ownAnchor) {
  if (optionNet->inboundPortsTcp.empty() && optionNet->inboundPortsUdp.empty())
    return;
  std::string out;
  try {
    out = Util::execCommandGetOutput({CRATE_PATH_PFCTL, "-a", "crate/*", "-sn"},
                                     "list crate rdr rules");
  } catch (...) {
    return;
  }
  auto taken = AutoFwPure::parseRdrHostPorts(out);
  auto check = [&](const char *proto, const auto &ports) {
    for (const auto &[host, jail] : ports) {
      (void)jail;
      if (AutoFwPure::rdrHostPortTaken(taken, proto, host.first, host.second)) {
        std::cerr << rang::fg::yellow
                  << "auto-fw[pf]: host " << proto << " port "
                  << host.first << (host.first != host.second ? ":" + std::to_string(host.second) : "")
                  << " is already forwarded by another crate anchor — this jail's rdr "
                     "(anchor " << ownAnchor << ") will not receive that traffic. If the other "
                     "jail is gone, `crate clean` flushes its stale anchor."
                  << rang::style::reset << std::endl;
      }
    }
  };
  check("tcp", optionNet->inboundPortsTcp);
  check("udp", optionNet->inboundPortsUdp);
}

static void flushPfAnchorPrivopsOrLocal(const std::string &anchor) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildFlushPfAnchor(anchor));
    if (!resp.transportError.empty()) {
      // Teardown-path: warn-only. Operator can clean the anchor
      // manually via pfctl(8) if needed.
      WARN("privops flush_pf_anchor '" << anchor
           << "' transport error: " << resp.transportError)
      return;
    }
    if (resp.status >= 400) {
      WARN("privops flush_pf_anchor '" << anchor
           << "' failed (status " << resp.status << "): " << resp.body)
    }
    return;
  }
  PfctlOps::flushRules(anchor);
}

// Healthcheck (§20): run test command inside jail, return true if exit code == 0
static bool runHealthcheckOnce(const std::string &jidStr, const std::string &user,
                               const Spec::Healthcheck &hc, unsigned timeoutSec) {
  try {
    // 1.1.39: through JailExec like every other in-jail command (was a
    // raw jexec argv, and the shell line was passed as ONE argv token).
    // The deadline is enforced by timeout(1) INSIDE the jail (base
    // ships /usr/bin/timeout).
    // 1.1.106: with -k (RunPure::healthcheckArgv) — a probe that ignored
    // TERM held the check, and the start-up, forever.
    int status = JailExec::execInJail(std::stoi(jidStr), RunPure::healthcheckArgv(hc.test, timeoutSec),
                                      user, "healthcheck");
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
  } catch (...) {
    return false;
  }
}

// Wait until healthcheck passes or retries exhausted. Returns true if healthy.
// 1.1.106: `user` is the run user, as in the background monitor (it was
// the operator — root for a root operator — so a probe that needed root
// passed here and failed in the monitor), and `retries` failures in a row
// are the verdict, as there (RunPure::healthcheckFailureLimit; this made
// retries+1 attempts).
static bool waitForHealthy(const std::string &jidStr, const std::string &user,
                           const Spec::Healthcheck &hc, bool logProgress) {
  if (hc.startPeriodSec > 0) {
    if (logProgress)
      std::cerr << rang::fg::gray << "healthcheck: waiting " << hc.startPeriodSec
                << "s start period" << rang::style::reset << std::endl;
    ::sleep(hc.startPeriodSec);
  }

  unsigned failures = 0;
  const unsigned maxAttempts = RunPure::healthcheckFailureLimit(hc.retries);
  for (unsigned attempt = 0; attempt < maxAttempts; attempt++) {
    if (attempt > 0)
      ::sleep(hc.intervalSec);

    bool ok = runHealthcheckOnce(jidStr, user, hc, hc.timeoutSec);
    if (ok) {
      if (logProgress)
        std::cerr << rang::fg::green << "healthcheck: healthy"
                  << rang::style::reset << std::endl;
      return true;
    }
    failures++;
    if (logProgress)
      std::cerr << rang::fg::yellow << "healthcheck: failed (" << failures
                << "/" << maxAttempts << ")" << rang::style::reset << std::endl;
  }

  std::cerr << rang::fg::red << "healthcheck: unhealthy after " << maxAttempts
            << " attempts" << rang::style::reset << std::endl;
  return false;
}

// Background healthcheck monitor thread: periodically runs healthcheck and logs failures
// 1.1.65: `status` gets healthy/unhealthy on every transition (and the
// first verdict).
// 1.1.106: it starts after the start-up wait (waitForHealthy), whose
// verdict `startVerdict` it continues (1 healthy, 0 unhealthy): it no
// longer sleeps start_period a second time nor repeats that verdict on
// the status channel.
static void healthcheckMonitorLoop(const std::string jidStr, const std::string user,
                                   Spec::Healthcheck hc, bool logProgress,
                                   std::atomic<bool> &stopFlag, StatusFd::Writer *status,
                                   int startVerdict) {
  int lastVerdict = startVerdict;   // -1 none yet, 0 unhealthy, 1 healthy
  auto report = [&](bool healthy) {
    int v = healthy ? 1 : 0;
    if (v == lastVerdict || !status) return;
    lastVerdict = v;
    status->emit(healthy ? StatusPure::kHealthy : StatusPure::kUnhealthy);
  };
  const unsigned failureLimit = RunPure::healthcheckFailureLimit(hc.retries);

  unsigned consecutiveFailures = 0;
  while (!stopFlag.load()) {
    for (unsigned i = 0; i < hc.intervalSec && !stopFlag.load(); i++)
      ::sleep(1);
    if (stopFlag.load()) break;

    bool ok = runHealthcheckOnce(jidStr, user, hc, hc.timeoutSec);
    if (ok) {
      if (consecutiveFailures > 0 && logProgress)
        std::cerr << rang::fg::green << "healthcheck: recovered"
                  << rang::style::reset << std::endl;
      consecutiveFailures = 0;
      report(true);
    } else {
      consecutiveFailures++;
      if (logProgress)
        std::cerr << rang::fg::yellow << "healthcheck: failed ("
                  << consecutiveFailures << "/" << failureLimit << ")"
                  << rang::style::reset << std::endl;
      if (consecutiveFailures >= failureLimit) {
        std::cerr << rang::fg::red << "healthcheck: UNHEALTHY — "
                  << consecutiveFailures << " consecutive failures"
                  << rang::style::reset << std::endl;
        consecutiveFailures = 0; // reset and keep monitoring
        report(false);
      }
    }
  }
}

// 1.1.65: the network mode name for the net_ready event
static const char *netModeName(const Spec::NetOptDetails *n) {
  if (!n) return "none";
  switch (n->mode) {
    case Spec::NetOptDetails::Mode::Nat:         return "nat";
    case Spec::NetOptDetails::Mode::Bridge:      return "bridge";
    case Spec::NetOptDetails::Mode::Passthrough: return "passthrough";
    case Spec::NetOptDetails::Mode::Netgraph:    return "netgraph";
    case Spec::NetOptDetails::Mode::Auto:        return "auto";
  }
  return "unknown";
}

//
// interface
//
static bool runCrateInner(const Args &args, int argc, char** argv, int &outReturnCode,
                          StatusFd::Writer &status, Restart::Run *run);

// 1.1.65: the --status-fd stream wraps the whole run: `started` before
// anything, and after runCrateInner returned or threw — i.e. after every
// RunAtEnd has run — `failed` (with the error) and `teardown_done`.
bool runCrate(const Args &args, int argc, char** argv, int &outReturnCode, Restart::Run *run) {
  StatusFd::Writer status(args.runStatusFd);
  if (auto e = status.open(); !e.empty())
    ERR(e)
  status.emit(StatusPure::kStarted, {StatusPure::num("pid", (long long)::getpid())});
  bool ok = false;
  try {
    ok = runCrateInner(args, argc, argv, outReturnCode, status, run);
  } catch (const std::exception &e) {
    status.emit(StatusPure::kFailed, {StatusPure::str("error", e.what())});
    status.emit(StatusPure::kTeardownDone);
    throw;
  }
  status.emit(StatusPure::kTeardownDone);
  return ok;
}

static bool runCrateInner(const Args &args, int argc, char** argv, int &outReturnCode,
                          StatusFd::Writer &status, Restart::Run *run) {
  LOG("'run' command is invoked, " << argc << " arguments are provided")

  // Install signal handlers so SIGINT/SIGTERM don't kill the process immediately.
  // 1.1.105: SIGHUP too — a dropped ssh session killed `crate run` outright,
  // with no RunAtEnd: the jail (persist), its mounts, epair, rules, leases
  // and clones stayed. Unless it came in ignored: `nohup crate run` asks
  // to outlive the terminal, and keeps doing so.
  g_signalReceived = 0;
  struct sigaction sa = {};
  sa.sa_handler = signalHandler;
  sigemptyset(&sa.sa_mask);
  struct sigaction oldSigint, oldSigterm, oldSighup;
  ::sigaction(SIGINT, &sa, &oldSigint);
  ::sigaction(SIGTERM, &sa, &oldSigterm);
  ::sigaction(SIGHUP, nullptr, &oldSighup);
  if (oldSighup.sa_handler != SIG_IGN)
    ::sigaction(SIGHUP, &sa, nullptr);
  RunAtEnd restoreSignals([&oldSigint, &oldSigterm, &oldSighup]() {
    ::sigaction(SIGINT, &oldSigint, nullptr);
    ::sigaction(SIGTERM, &oldSigterm, nullptr);
    ::sigaction(SIGHUP, &oldSighup, nullptr);
  });

  // validate user identity from passwd database (not from env)
  if (!userInfo.valid)
    ERR("failed to determine user identity from getpwuid(getuid())")

  auto &user = userInfo.name;
  auto &homeDir = userInfo.homeDir;

  // ------------------------------------------------------------------
  // Warm-base mode (0.7.9): operator gives `--warm-base <dataset>
  // --name <name>` instead of `-f <file.crate>`. We snapshot+clone the
  // warm dataset (on-disk state captured by `crate template warm`) and
  // let ZFS auto-mount it as the jail directory, skipping the
  // tar-extract entirely. (1.1.75: the spec comes from the template's
  // trusted entry, WarmTrust, not from the +CRATE.SPEC in the clone.)
  // ------------------------------------------------------------------
  const bool warmBase = !args.runWarmBase.empty();
  const std::string runHex = Util::randomHex(4);
  const std::string nameComponent = warmBase
    ? args.runName
    : Util::filePathToBareName(args.runCrateFile);

  // 1.1.33: the name becomes the jail directory, the network-lease key and
  // the kernel jail name, so it must obey one rule on BOTH paths — and be
  // checked before anything below creates a directory or clones a dataset.
  // The cold path used to take the .crate file stem unchecked.
  if (warmBase) {
    if (auto e = WarmPure::validateJailName(args.runName); !e.empty())
      ERR("--name: " << e)
  } else if (auto e = RunPure::validateCrateFileJailName(args.runCrateFile); !e.empty()) {
    ERR(e)
  }

  // 1.1.39: under rootless the jail directory lives in the operator's
  // per-user root (/var/run/crate/<uid>/, RuntimePathsPure) — the same
  // tree the lease file and spec registry already use — not in the
  // root-owned /var/run/crate, where an unprivileged mkdir fails. The
  // daemon creates and chowns that root (ensure_user_root).
  // 1.1.73: root's jail trees live in /var/run/crate/0 (0700), so that
  // /var/run/crate itself can be searchable for the rootless users.
  std::string jailBaseDir = RuntimePathsPure::rootJailsRoot();
  {
    // 1.1.72: root keeps its own tree even with an explicit
    // CRATE_PRIVOPS_SOCKET — crated answers ensure_user_root for peer
    // uid 0 with the same directory (/var/run/crate/0 since 1.1.73).
    std::string sock = ::geteuid() != 0 ? PrivOpsClient::detectSocketPath() : std::string();
    if (!sock.empty()) {
      auto resp = PrivOpsClient::sendRequest(sock, PrivOpsClient::buildEnsureUserRoot());
      if (!resp.transportError.empty())
        ERR("privops ensure_user_root transport error: " << resp.transportError)
      if (resp.status >= 400)
        ERR("privops ensure_user_root failed (status " << resp.status << "): " << resp.body)
      std::string p;
      if (PrivOpsWirePure::extractStringField(resp.body, "path", p) == PrivOpsWirePure::kPresent
          && !p.empty())
        jailBaseDir = p;
      else
        jailBaseDir = RuntimePathsPure::perUserRoot((uint32_t)::getuid());
      LOG("rootless: jail directories under " << jailBaseDir)
    }
  }
  auto jailPath = STR(jailBaseDir << "/jail-" << nameComponent << "-" << runHex);

  // validate the crate archive — no '..' path components (directory
  // traversal) — and extract it into `dir`. 1.1.110: a function, as the
  // tree goes into the jail directory, or into a cow image once.
  auto extractCrateInto = [&args](const std::string &dir) {
    LOG("validating the crate file " << args.runCrateFile)
    {
      auto listing = Util::execPipelineGetOutput(
        {{CRATE_PATH_XZ, Cmd::xzThreadsArg, "--decompress"}, {CRATE_PATH_TAR, "tf", "-"}},
        "list crate archive contents", args.runCrateFile);
      std::istringstream is(listing);
      std::string entry;
      while (std::getline(is, entry)) {
        if (entry.find("..") != std::string::npos)
          ERR("crate archive contains path with '..' component: " << entry << " — refusing to extract (directory traversal)")
      }
    }
    LOG("extracting the crate file " << args.runCrateFile << " into " << dir)
    Util::execPipeline(
      {{CRATE_PATH_XZ, Cmd::xzThreadsArg, "--decompress"}, {CRATE_PATH_TAR, "xf", "-", "-C", dir}},
      "extract the crate file into the jail directory", args.runCrateFile);
  };

  // 1.1.110: the cold path reads +CRATE.SPEC from the archive FIRST, into
  // a private directory (removed right after): `cow:` and `base_container:` decide what the
  // jail's root file system is — an extracted tree, a clone of a cow
  // image, a persistent cow state, a clone of a running jail — so the
  // spec cannot come from that tree. A persistent state or another jail's
  // clone is a tree the jail's root could have written, so its
  // +CRATE.SPEC and +CRATE.THIN are never read (as for a warm template,
  // 1.1.75); the archive is the operator's.
  std::optional<Spec> coldSpec;
  std::optional<std::string> coldThinManifest;
  std::string peekDir;
  RunAtEnd removePeekDir;
  auto peekMember = [&args, &peekDir](const char *member) {
    Util::execCommand(CowPure::peekArgv(args.runCrateFile, peekDir, STR("./" << member)),
                      STR("read " << member << " from the crate file"));
    auto path = STR(peekDir << "/" << member);
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
      ERR("the crate file's " << member << " is not a regular file")
    return path;
  };
  if (!warmBase) {
    peekDir = STR(jailBaseDir << "/.peek-" << nameComponent << "-" << runHex);
    Util::Fs::mkdir(peekDir, S_IRUSR|S_IWUSR|S_IXUSR);
    removePeekDir.reset([peekDir]() { try { Util::Fs::rmdirHier(peekDir); } catch (...) {} });
    coldSpec.emplace(parseSpecWithVars(peekMember("+CRATE.SPEC"), args.vars).preprocess());
    if (coldSpec->baseHostRo) {   // a thin jail's manifest, only when the spec says host-ro
      try {
        std::ifstream f(peekMember(ThinJailPure::kManifestFile), std::ios::binary);
        std::ostringstream ss;
        ss << f.rdbuf();
        coldThinManifest = ss.str();
      } catch (const std::exception &) {}   // refused with the other thin-jail checks
    }
    removePeekDir.doNow();
  }
  const Spec *cs = coldSpec ? &*coldSpec : nullptr;
  const bool cowZfs = cs && cs->cowOptions && cs->cowOptions->backend == "zfs";
  const bool cowUnion = cs && cs->cowOptions && cs->cowOptions->backend == "unionfs";
  const bool cowPersistent = cs && cs->cowOptions && cs->cowOptions->mode == "persistent";
  const bool baseContainer = cs && cs->baseContainer;
  if (baseContainer && cs->cowOptions)
    ERR("base_container and cow: cannot be combined — the root of a base_container run is a clone of "
        "the other jail, discarded at the end")

  // For warm-base we let ZFS create + mount the directory by setting
  // mountpoint inheritance on the clone. For the cold path we mkdir
  // up front so tar can extract into it.
  //
  // 1.1.69: the directory is flock(2)ed for the whole run (DirLock) —
  // `crate clean` removed every jail-* directory that was not a running
  // jail's root, and between this mkdir and jail_set the directory is
  // exactly that: a tree being extracted, with no jail yet. The guard
  // is declared before the RunAtEnds so it outlives the rmdirHier.
  DirLock::Guard jailDirLock;
  // 1.1.109: root's plain run gets a ZFS dataset of its own —
  // <dataset of the jails directory>/jail-<name>-<hex>, the name a
  // --warm-base run gives its clone, mounted on the jail directory — so
  // that backup, replicate, snapshot, `template warm` and disk_quota have
  // the jail's dataset to work on (since 1.1.72 they refused a jail
  // without one; before, they took the host's root). zfs_enable: false in
  // crate.yml, a rootless run or a jails directory off ZFS keep the plain
  // directory; so does a failed `zfs create`, with a warning.
  // 1.1.110: cow/backend: zfs and base_container clone their root instead
  // (CowPure), and cow persistent mounts a state dataset that it keeps.
  std::string runDataset;      // destroyed at the end
  std::string runOriginSnap;   // base_container: the source jail's snapshot, destroyed after the clone
  std::string cowState;        // cow persistent (zfs): unmounted at the end, kept
  bool extractArchive = !warmBase;
  std::unique_ptr<Cow::FileLock> cowStateLock;
  if (!warmBase) {
    const auto parentDs = Util::Fs::isOnZfs(jailBaseDir) ? Util::Fs::getZfsDataset(jailBaseDir) : std::string();
    std::vector<std::string> options;
    try { options = RunDatasetPure::parseZfsOptions(Config::get().zfsOptions); }
    catch (const std::runtime_error &e) { ERR("crate.yml: " << e.what()) }   // before anything is made
    auto log = [&args](const std::string &m) { LOG(m) };
    if (cowUnion && ::geteuid() != 0)
      // 1.1.76: the unionfs overlay is nmount(2) and has no privops verb
      ERR("cow/backend: unionfs mounts a unionfs overlay, which needs root; there is no privops verb for it")
    if (cowZfs || baseContainer) {
      if (auto why = CowPure::whyNoZfsRootfs(cowZfs ? "cow/backend: zfs" : "base_container", false,
                                             Config::get().zfsEnable, ::geteuid() == 0, parentDs); !why.empty())
        ERR(why)
    }
    if (cowZfs) {
      const auto root = CowPure::cowRoot(CowPure::poolOf(parentDs));
      const auto sha = Cow::sha256File(args.runCrateFile);
      if (cowPersistent) {
        // one run of a persistent container at a time: its state is one
        // file system, mounted on one jail directory
        cowStateLock = std::make_unique<Cow::FileLock>(STR(jailBaseDir << "/.cow-" << nameComponent << ".state.lock"), false);
        if (!cowStateLock->held())
          ERR("the persistent state of '" << nameComponent << "' is in use by another run of it")
        const auto state = CowPure::stateDataset(root, nameComponent);
        std::vector<std::string> mp{"-o", "canmount=noauto", "-o", STR("mountpoint=" << jailPath)};
        if (Cow::exists(state)) {
          std::string origin;
          try { origin = Util::execCommandGetOutput(CowPure::originArgv(state), "zfs get origin"); } catch (...) {}
          while (!origin.empty() && (origin.back() == '\n' || origin.back() == ' ')) origin.pop_back();
          if (CowPure::imageShaOfOrigin(origin, root, nameComponent) != sha.substr(0, 16))
            WARN("cow: the persistent state " << state << " was made from another archive than "
                 << args.runCrateFile << " — its files are kept and the new archive's tree is not used "
                 "(its spec is); `zfs destroy -r " << state << "` starts over from this archive")
          Util::execCommand(CowPure::setArgv(state, STR("mountpoint=" << jailPath)), "zfs set mountpoint");
          LOG("cow: the persistent state " << state << " (mounted at " << jailPath << ")")
        } else {
          const auto snap = Cow::ensureImage(root, nameComponent, sha, jailBaseDir, jailPath, options,
                                             extractCrateInto, log);
          mp.insert(mp.end(), options.begin(), options.end());
          Util::execCommand(CowPure::cloneArgv(snap, state, mp), "zfs clone " + state);
          LOG("cow: a new persistent state " << state << " from " << snap)
        }
        Util::execCommand(CowPure::mountArgv(state), "zfs mount " + state);
        cowState = state;
      } else {
        const auto snap = Cow::ensureImage(root, nameComponent, sha, jailBaseDir, jailPath, options,
                                           extractCrateInto, log);
        const auto ds = WarmPure::warmRunCloneName(parentDs, nameComponent, runHex);
        std::vector<std::string> props{"-o", STR("mountpoint=" << jailPath)};
        props.insert(props.end(), options.begin(), options.end());
        Util::execCommand(CowPure::cloneArgv(snap, ds, props), "zfs clone " + ds);
        runDataset = ds;
        LOG("cow: the jail runs from " << ds << ", a clone of " << snap << " (mounted at " << jailPath << ")")
      }
      extractArchive = false;
    } else if (baseContainer) {
      // the source: a running jail by container name, kernel name or jid
      unsigned matches = 0;
      auto src = JailQuery::findContainer(cs->baseContainer->name, &matches);
      if (!src && matches > 1)
        ERR("base_container: '" << cs->baseContainer->name << "' matches " << matches
            << " running jails — name one by its jid or kernel name")
      if (!src || src->dying)
        ERR("base_container: jail '" << cs->baseContainer->name << "' is not running")
      const auto srcDs = Util::Fs::getZfsDatasetMountedAt(src->path);
      if (srcDs.empty())
        ERR("base_container: jail '" << cs->baseContainer->name << "' has no ZFS dataset of its own ("
            << src->path << " is a directory) — its root cannot be cloned")
      if (CowPure::poolOf(srcDs) != CowPure::poolOf(parentDs))
        ERR("base_container: " << srcDs << " is in another pool than the jails directory (" << parentDs
            << "); a clone stays in its snapshot's pool")
      const auto snap = CowPure::baseSnapshot(srcDs, runHex);
      const auto ds = WarmPure::warmRunCloneName(parentDs, nameComponent, runHex);
      LOG("base_container: snapshot " << snap << " of the running jail " << src->name << " (jid " << src->jid << ")")
      Util::execCommand(CowPure::snapshotArgv(snap), "zfs snapshot " + snap);
      std::vector<std::string> props{"-o", STR("mountpoint=" << jailPath)};
      props.insert(props.end(), options.begin(), options.end());
      try {
        Util::execCommand(CowPure::cloneArgv(snap, ds, props), "zfs clone " + ds);
      } catch (...) {
        try { ZfsOps::destroy(snap); } catch (...) {}
        throw;
      }
      runDataset = ds;
      runOriginSnap = snap;
      LOG("base_container: the jail runs from " << ds << " (mounted at " << jailPath << ")")
      extractArchive = false;
    } else {
      const auto why = RunDatasetPure::whyNoDataset(Config::get().zfsEnable, ::geteuid() == 0, parentDs);
      if (why.empty()) {
        const auto ds = WarmPure::warmRunCloneName(parentDs, nameComponent, runHex);
        try {
          Util::execCommand(RunDatasetPure::buildCreateArgv(ds, jailPath, options), "zfs create");
          runDataset = ds;
          LOG("the jail's ZFS dataset " << ds << " (mounted at " << jailPath << ")")
        } catch (const std::exception &e) {
          WARN("could not create the jail's ZFS dataset " << ds << " (" << e.what()
               << ") — the jail runs from a plain directory, which backup, replicate, snapshot, "
                  "`template warm` and disk_quota refuse")
        }
      } else {
        LOG("no ZFS dataset for the jail: " << why)
      }
      if (runDataset.empty())
        Util::Fs::mkdir(jailPath, S_IRUSR|S_IWUSR|S_IXUSR);
      else if (::chmod(jailPath.c_str(), S_IRUSR|S_IWUSR|S_IXUSR) != 0)   // as the mkdir: the tar sets its own
        WARN("chmod " << jailPath << ": " << strerror(errno))
    }
  }

  // The cold path uses Util::Fs::rmdirHier to clean up the extracted
  // tree on teardown. The warm path uses `zfs destroy <clone>` instead
  // (registered below as destroyWarmClone) — recursive rmdir on a
  // mounted clone would either fail or wipe through the mount.
  // 1.1.109: registered right after the directory is made (an ERR before
  // the registration left it), and a run's own dataset is destroyed the
  // way a warm clone is: the lock is dropped first — its descriptor on
  // the dataset's root made the unmount EBUSY (1.1.70) — and a template
  // warmed from the running jail is promoted, so that it outlives it.
  // 1.1.110: a persistent cow state is unmounted, not destroyed.
  RunAtEnd destroyJailDir;
  if (!warmBase && !cowState.empty()) {
    destroyJailDir.reset([cowState, &jailPath, &jailDirLock, &args]() {
      jailDirLock.release();
      LOG("cow: keeping the persistent state " << cowState)
      if (Cow::unmountState(cowState, jailPath, [&args](const std::string &m) { LOG(m) }))
        ::rmdir(jailPath.c_str());
    });
  } else if (!warmBase && runDataset.empty()) {
    destroyJailDir.reset([&jailPath, &args]() {
      LOG("removing the jail directory " << jailPath << " ...")
      Util::Fs::rmdirHier(jailPath);
      LOG("removing the jail directory " << jailPath << " done")
    });
  } else if (!warmBase) {
    destroyJailDir.reset([runDataset, runOriginSnap, &jailPath, &jailDirLock, &args]() {
      jailDirLock.release();
      if (WarmRun::destroyClone(runDataset, runOriginSnap, args.logProgress))
        ::rmdir(jailPath.c_str());   // the mount point, empty now
    });
  }
  if (!warmBase)
    jailDirLock.acquire(jailPath);
  // 1.1.159: what `crate stop` takes away, for the run not to start the
  // container again; it may have done so since the start before
  if (run && !run->mark.set(jailPath)) {
    LOG("`crate stop` came between two starts")
    return true;
  }
  // 1.1.110: the upper layer of an ephemeral unionfs cow goes after the
  // overlay is unmounted — declared before `mounts`, which unmounts it
  // (and after the lock it drops first)
  DirLock::Guard unionUpperLock;
  RunAtEnd removeUnionUpper;

  // Warm-base prep: validate inputs, snapshot the warm template, clone
  // it under the jails parent dataset. 1.1.73: with mountpoint=jailPath
  // set on the clone — inheriting gave <parent's mountpoint>/<clone>,
  // which is jailPath only when the jails directory is itself that
  // dataset's mountpoint (it is not since jails moved to
  // /var/run/crate/0, and on a default install it never was).
  std::string warmCloneName, warmSnapName;
  std::string warmSpecPath, warmThinPath;   // 1.1.75: the template's trusted spec (WarmTrust)
  RunAtEnd destroyWarmClone;
  if (warmBase) {
    if (auto e = WarmPure::validateTemplateDataset(args.runWarmBase); !e.empty())
      ERR("--warm-base: " << e)
    // 1.1.75: the spec and the thin-jail manifest come from the root-only
    // store, not from the clone — refused before anything is cloned when
    // the template has no entry there.
    WarmTrust::storePathsFor(args.runWarmBase, warmSpecPath, warmThinPath);
    // (--name is validated up front, right after nameComponent, since 1.1.33.)

    if (!Util::Fs::isOnZfs(jailBaseDir))
      ERR("--warm-base requires the jails directory to live on ZFS; "
          << jailBaseDir << " is not")
    auto parentDataset = Util::Fs::getZfsDataset(jailBaseDir);
    if (parentDataset.empty())
      ERR("--warm-base: cannot determine ZFS dataset of " << jailBaseDir)

    warmSnapName = WarmPure::fullSnapshotName(
      args.runWarmBase, WarmPure::warmRunSnapshotSuffix(::time(nullptr)));
    warmCloneName = WarmPure::warmRunCloneName(parentDataset, args.runName, runHex);

    LOG("warm-base: snapshot " << warmSnapName)
    ZfsOps::snapshot(warmSnapName);
    LOG("warm-base: clone -> " << warmCloneName << " (auto-mounts at " << jailPath << ")")
    try {
      ZfsOps::clone(warmSnapName, warmCloneName, jailPath);   // 1.1.73: mounted at jailPath
    } catch (...) {
      try { ZfsOps::destroy(warmSnapName); } catch (...) {}   // 1.1.69: no orphan @warm-run-* on failure
      throw;
    }
    // the clone auto-mounted at jailPath: lock it like the cold path does
    try { jailDirLock.acquire(jailPath); }
    catch (const std::exception &ex) { WARN("warm-base: " << ex.what() << " — `crate clean` cannot tell this run is in progress") }

    // Teardown: zfs destroy the clone (auto-unmounts) and then the
    // marker snapshot. Best-effort — we never want a teardown failure
    // to mask the real error from the run.
    //
    // 1.1.70: drop the DirLock first. Its descriptor is open on the
    // clone's root directory, so the unmount inside `zfs destroy` got
    // EBUSY and every warm-base run since 1.1.69 left its clone (and
    // the @warm-run snapshot, which a clone pins) behind. A failure is
    // now reported instead of swallowed.
    //
    // 1.1.106: through WarmRun::destroyClone — a plain `zfs destroy` of
    // the clone failed once it had a snapshot (backup, replicate,
    // snapshot create, template warm of the running jail): it now goes
    // with -r, and a template cloned from it is promoted first.
    destroyWarmClone.reset([warmCloneName, warmSnapName, &jailPath, &jailDirLock, &args]() {
      jailDirLock.release();
      if (WarmRun::destroyClone(warmCloneName, warmSnapName, args.logProgress))
        ::rmdir(jailPath.c_str());   // 1.1.109: the mount point, empty now (it stayed behind)
    });
  }

  // check if jail directory is on encrypted ZFS (opportunistic, pre-spec)
  if (Util::Fs::isOnZfs(jailPath)) {
    auto dataset = Util::Fs::getZfsDataset(jailPath);
    if (!dataset.empty() && Util::Fs::isZfsEncrypted(dataset)) {
      if (!Util::Fs::isZfsKeyLoaded(dataset))
        ERR("ZFS dataset '" << dataset << "' is encrypted but key is not loaded; "
            "run 'zfs load-key " << dataset << "' first")
      LOG("jail directory on encrypted ZFS dataset '" << dataset << "'")
    }
  }

  auto J = [&jailPath](auto subdir) {
    return STR(jailPath << subdir);
  };

  // mounts
  std::list<std::unique_ptr<Mount>> mounts;
  auto mount = [&mounts](Mount *m) {
    mounts.push_front(std::unique_ptr<Mount>(m));
    m->mount();
  };

  // For the cold path, validate + extract the .crate archive. For
  // warm-base, the rootfs is already in place from the ZFS clone.
  // 1.1.110: so it is for a cow (zfs) or base_container run.
  if (!warmBase) {
    if (extractArchive)
      extractCrateInto(jailPath);
    else
      LOG("the root file system is in place — skipping tar extraction; spec from the crate file")
  } else {
    LOG("warm-base: rootfs comes from ZFS clone — skipping tar extraction; spec from " << warmSpecPath)
    // 1.1.75: the clone's own +CRATE.SPEC / +CRATE.THIN are not read: the
    // source jail's root could have rewritten them before `template warm`.
  }

  // 1.1.110: cow/backend: unionfs — the extracted tree is the lower
  // layer, the writes go to an upper one: a directory of this run
  // (ephemeral; flock'ed, so that `crate clean` leaves it while the run
  // lives, removed at the end) or /var/db/crate/cow/<name>, kept for the
  // next run (persistent). Mounted before everything else that goes into
  // the tree (thin-jail directories, devfs, shares), which it would cover.
  // copymode=transparent: a copied-up file keeps its owner and mode.
  if (cowUnion) {
    std::string upper;
    if (cowPersistent) {
      Util::Fs::mkdirIfNotExists("/var/db/crate", 0755);
      Util::Fs::mkdirIfNotExists("/var/db/crate/cow", S_IRUSR|S_IWUSR|S_IXUSR);
      upper = CowPure::unionUpperPersistent(nameComponent);
      Util::Fs::mkdirIfNotExists(upper, S_IRUSR|S_IWUSR|S_IXUSR);
      try { unionUpperLock.acquire(upper); }
      catch (const std::exception &) { ERR("the persistent cow layer " << upper << " is in use by another run of '" << nameComponent << "'") }
      LOG("cow: unionfs, the persistent upper layer " << upper)
    } else {
      upper = CowPure::unionUpperEphemeral(jailPath);
      Util::Fs::mkdir(upper, S_IRUSR|S_IWUSR|S_IXUSR);
      unionUpperLock.acquire(upper);
      removeUnionUpper.reset([upper, &unionUpperLock, &args]() {
        unionUpperLock.release();
        LOG("cow: removing the upper layer " << upper)
        try { Util::Fs::rmdirHier(upper); }
        catch (const std::exception &e) { WARN("cow: " << e.what()) }
      });
      LOG("cow: unionfs, the upper layer " << upper << " (removed at the end)")
    }
    // the union's root directory is the upper layer's: give it the owner
    // and mode of the tree's root (a 0700 root locked the jail's
    // unprivileged user out of "/")
    {
      struct stat lower;
      if (::stat(jailPath.c_str(), &lower) != 0)
        ERR("stat " << jailPath << ": " << strerror(errno))
      if (::chown(upper.c_str(), lower.st_uid, lower.st_gid) != 0
          || ::chmod(upper.c_str(), lower.st_mode & 07777) != 0)
        ERR("cow: " << upper << ": " << strerror(errno))
    }
    auto *m = new Mount("unionfs", jailPath, upper, 0);
    m->addParam("copymode", "transparent");
    mount(m);
  }

  // parse +CRATE.SPEC. 1.1.68: with the run's --var values — `crate create`
  // copies the spec file into the archive with its `${VAR}` placeholders
  // intact (the substituted values are used for the build only), and
  // `crate stack up` passes every member's vars to this run, so a
  // placeholder in a run-time field (scripts, env, a share path) was
  // left as literal text until now.
  // 1.1.110: the cold path's spec was read from the archive before the
  // root file system was made.
  Spec spec = warmBase ? parseSpecWithVars(warmSpecPath, args.vars).preprocess() : std::move(*coldSpec);
  coldSpec.reset();
  if (warmBase && spec.baseContainer)
    ERR("base_container is not for a --warm-base run, whose root is a clone of its template already")
  if (warmBase && spec.cowOptions && (spec.cowOptions->mode == "persistent" || spec.cowOptions->backend == "unionfs"))
    ERR("cow: " << spec.cowOptions->mode << " / " << spec.cowOptions->backend << " is not for a --warm-base run, "
        "whose root is an ephemeral clone of its template already")

  // 1.1.75: the sections that run before the jail exists or after it is
  // gone run in a throw-away jail(8), which needs root (ScriptsPure::
  // hookPlace). Under rootless they failed with EPERM from chroot(8) —
  // run:after-remove-jail in the middle of the teardown; refuse up front.
  if (::geteuid() != 0) {
    std::vector<std::string> sections;
    for (auto &kv : spec.scripts) sections.push_back(kv.first);
    if (auto sec = ScriptsPure::firstThrowAwaySection(sections); !sec.empty())
      ERR("scripts/" << sec << " runs outside the jail (before it is created or after it is "
          "removed), in a throw-away jail(8), which needs root; a rootless run supports the "
          "sections that run inside the jail (run:after-create-jail and later)")
    // (1.1.76's refusal of cow/backend: unionfs comes before the overlay
    // is mounted since 1.1.110.)
  }

  // 1.1.58: thin jail (base/mode: host-ro). The archive holds the
  // writable layer only; mount the host's userland read-only now, before
  // anything chroots into the tree (run:begin scripts) or the jail
  // starts. The list comes from the +CRATE.THIN manifest `crate create`
  // froze, not from the spec, so a hand-edited spec cannot widen it.
  // Same `mount` list as every other nullfs mount: unmounted in reverse
  // order at teardown, routed through crated's mount_nullfs (read_only)
  // under rootless.
  {
    // 1.1.75: a warm template's manifest comes from the trusted store too.
    // 1.1.110: a cold run's from the archive, never from the tree (a
    // persistent state or another jail's clone could list host directories
    // of its choosing), and only when the spec says host-ro.
    const bool haveManifest = warmBase ? (!warmThinPath.empty() && Util::Fs::fileExists(warmThinPath))
                                       : coldThinManifest.has_value();
    if (spec.baseHostRo && !haveManifest)
      ERR("the spec says base/mode: host-ro but the crate has no " << ThinJailPure::kManifestFile
          << " — it was created by an older crate or by hand; re-create it with `crate create`")
    if (haveManifest) {
      std::string content;
      if (warmBase) {
        std::ifstream f(warmThinPath, std::ios::binary);
        std::ostringstream ss;
        ss << f.rdbuf();
        content = ss.str();
      } else {
        content = *coldThinManifest;
      }
      ThinJailPure::Manifest manifest;
      std::string e;
      if (!ThinJailPure::parseManifest(content, manifest, e))
        ERR("thin jail: invalid " << ThinJailPure::kManifestFile << ": " << e)
      if (auto w = ThinJailPure::releaseMismatchWarning(manifest.osrelease,
                                                       Util::getSysctlString("kern.osrelease")); !w.empty())
        std::cerr << rang::fg::yellow << "warning: " << w << rang::style::reset << std::endl;
      LOG("thin jail: writable layer from FreeBSD " << manifest.osrelease << "; mounting "
          << manifest.hostDirs.size() << " host directories read-only")
      // 1.1.121: not a structured binding — ERR's lambda captures `source`
      for (auto &tm : ThinJailPure::mountPlan(jailPath, manifest.hostDirs)) {
        const auto &target = tm.first;
        const auto &source = tm.second;
        if (!Util::Fs::dirExists(source)) {
          if (ThinJailPure::isOptionalHostDir(source)) {
            LOG("thin jail: host directory " << source << " does not exist — skipped")
            continue;
          }
          ERR("thin jail: host directory '" << source << "' does not exist on this host")
        }
        FsBeneath::mkdirs(jailPath, source, 0755);   // 1.1.77: target == jailPath + source
        mount(new Mount("nullfs", target, source, MNT_RDONLY|MNT_IGNORE));
      }
    }
  }

  // WireGuard tunnel: if the spec opts in via options.wireguard.config,
  // bring the tunnel up *before* the jail starts and register a
  // RunAtEnd handler so a teardown (clean exit, exception, signal)
  // tears it down in the reverse order. The actual command is
  // wg-quick(8) — no kernel touchpoints in this binary.
  RunAtEnd wgDownAtEnd;
  if (auto *wg = spec.optionWireguard()) {
    if (WireguardRuntimePure::isEnabled(wg->configPath)) {
      auto upArgv = WireguardRuntimePure::buildUpArgv(wg->configPath);
      LOG("wireguard: bringing tunnel up via " << upArgv[0] << " up " << wg->configPath)
      Util::execCommand(upArgv, "wg-quick up");
      auto downConfig = wg->configPath;
      wgDownAtEnd.reset([downConfig]() {
        try {
          Util::execCommand(WireguardRuntimePure::buildDownArgv(downConfig),
                            "wg-quick down");
        } catch (...) {
          // teardown is best-effort — log but don't propagate.
        }
      });
    }
  }

  // 0.8.4: IPsec / strongSwan tunnel. Same lifecycle pattern as
  // wireguard above, via `ipsec auto --add/--up` before jail start
  // and `--down/--delete` on teardown. Operator preconfigures the
  // strongSwan conn (via ipsec.conf or include); we only toggle it
  // around the jail's lifetime.
  //
  // 0.8.10: optional `conf:` field auto-installs the conn snippet
  // into /usr/local/etc/strongswan.d/crate-<jail>.conf at jail
  // start (then `ipsec reread`) and removes it on teardown.
  RunAtEnd ipsecDownAtEnd;
  RunAtEnd ipsecConfCleanup;
  if (auto *ip = spec.optionIpsec()) {
    if (IpsecRuntimePure::isEnabled(ip->connName)) {
      // 0.8.10: install conf snippet first if provided.
      std::string installedPath;
      if (!ip->confPath.empty()) {
        if (!Util::Fs::fileExists(ip->confPath))
          ERR("options/ipsec/conf: file not found: " << ip->confPath)
        installedPath = "/usr/local/etc/strongswan.d/crate-"
                      + nameComponent + ".conf";
        Util::Fs::copyFile(ip->confPath, installedPath);
        LOG("ipsec: installed conn snippet at " << installedPath)
        try {
          Util::execCommand({"/usr/local/sbin/ipsec", "reread"},
                            "ipsec reread");
        } catch (const std::exception &ex) {
          std::cerr << rang::fg::yellow
                    << "ipsec: reread failed: " << ex.what()
                    << " — strongSwan may not pick up the new conn"
                    << rang::style::reset << std::endl;
        }
        ipsecConfCleanup.reset([installedPath]() {
          try { Util::Fs::unlink(installedPath); } catch (...) {}
          try {
            Util::execCommand({"/usr/local/sbin/ipsec", "reread"},
                              "ipsec reread (cleanup)");
          } catch (...) {}
        });
      }

      LOG("ipsec: adding + bringing up conn '" << ip->connName << "'")
      Util::execCommand(IpsecRuntimePure::buildAddArgv(ip->connName),
                        "ipsec auto --add");
      Util::execCommand(IpsecRuntimePure::buildUpArgv(ip->connName),
                        "ipsec auto --up");
      auto connName = ip->connName;
      ipsecDownAtEnd.reset([connName]() {
        try {
          Util::execCommand(IpsecRuntimePure::buildDownArgv(connName),
                            "ipsec auto --down");
        } catch (...) {}
        try {
          Util::execCommand(IpsecRuntimePure::buildDeleteArgv(connName),
                            "ipsec auto --delete");
        } catch (...) {}
      });
    }
  }

  // (1.1.110: base_container — the jail's root is a clone of the running
  // jail's dataset — is set up with the root file system, above.)

  // enforce encryption requirement from spec (§1)
  if (spec.encrypted) {
    if (!Util::Fs::isOnZfs(jailPath))
      ERR("spec requires encrypted storage but jail directory is not on ZFS; "
          "create a ZFS dataset with: zfs create -o encryption=aes-256-gcm -o keyformat=passphrase <pool>/crate")
    auto dataset = Util::Fs::getZfsDataset(jailPath);
    if (dataset.empty())
      ERR("cannot determine ZFS dataset for jail directory")
    if (!Util::Fs::isZfsEncrypted(dataset))
      ERR("spec requires encryption but ZFS dataset '" << dataset << "' is not encrypted; "
          "create with: zfs create -o encryption=aes-256-gcm -o keyformat=passphrase " << dataset)
    if (!Util::Fs::isZfsKeyLoaded(dataset))
      ERR("ZFS dataset '" << dataset << "' is encrypted but key is not loaded; "
          "run 'zfs load-key " << dataset << "' first")
    LOG("spec-required encryption verified on dataset '" << dataset << "'")
  }

  // (1.1.110: cow: is set up with the root file system, above.)

  // check the pre-conditions for networking
  bool isNatMode = false;
  if (spec.optionExists("net")) {
    // VNET/VIMAGE is a loader tunable: set kern.features.vimage=1 in loader.conf
    // or compile a VIMAGE-enabled kernel. Cannot be toggled at runtime.
    if (Util::getSysctlInt("kern.features.vimage") == 0)
      ERR("the crate needs network access, but the VIMAGE feature isn't available in the kernel (kern.features.vimage==0)")

    auto optNet = spec.optionNet();
    isNatMode = !optNet || optNet->isNatMode();

    // NAT mode needs ipfw_nat; bridge/passthrough/netgraph don't
    // 1.1.81: without turning the host's network off (Util::ensureIpfwNatIsLoaded)
    if (isNatMode)
      Util::ensureIpfwNatIsLoaded();

    // Bridge mode needs if_bridge
    if (optNet && optNet->mode == Spec::NetOptDetails::Mode::Bridge)
      RunNet::ensureBridgeModule();
    // 1.1.85: so does an `extra:` bridge interface — here, not only in
    // the extras loop, because the bridge pfil sysctls are read (and,
    // with firewall_bridge_pfil, set) before that.
    if (optNet)
      for (auto &ex : optNet->extraInterfaces)
        if (ex.mode == Spec::NetOptDetails::Mode::Bridge) { RunNet::ensureBridgeModule(); break; }

    // 1.1.83: net.inet.ip.forwarding is no longer switched on here, for
    // every `net:` jail and before the jail existed. The jails that route
    // through the host take a counted reference once they have a jid
    // (below, next to the rootless lease) and the last one restores it.
    // Detect container-vs-host FreeBSD version mismatch for ipfw compatibility (NAT mode only)
    if (isNatMode) {
      int hostMajor = Util::getFreeBSDMajorVersion();
      int containerMajor = 0;
      auto osverFile = J("/+CRATE.OSVERSION");
      if (Util::Fs::fileExists(osverFile)) {
        int fd = ::open(osverFile.c_str(), O_RDONLY);
        if (fd >= 0) {
          char buf[16] = {0};
          auto n = ::read(fd, buf, sizeof(buf)-1);
          ::close(fd);
          if (n > 0) try { containerMajor = std::stoi(buf); } catch (...) {}
        }
      }
      if (containerMajor > 0 && hostMajor > 0 && containerMajor != hostMajor) {
        std::cerr << rang::fg::yellow
                  << "warning: host is FreeBSD " << hostMajor
                  << " but container base is FreeBSD " << containerMajor << ". ";
        if (hostMajor >= 15 && containerMajor < 15)
          std::cerr << "ipfw inside the container may fail due to removed compatibility code "
                    << "in FreeBSD 15.0 (commit 4a77657cbc01). "
                    << "Rebuild the container with a FreeBSD 15.0+ base.";
        else
          std::cerr << "Cross-version containers may have subtle incompatibilities.";
        std::cerr << rang::style::reset << std::endl;
      }
    }
  }

  // MAC bsdextended rules (§8)
  // 0.8.31: the rules are removed at teardown (before, they were only
  // listed and piled up).
  // 1.1.176: they are added once the jail is there (below, after
  // createJail), with its id in them. They went to ugidfw(8) here, as
  // the spec has them: no jail in them, so they were of every process of
  // the host, and the removal, which looks for the jail's id, found none
  // of them. Here: what can be refused before anything is made, and the
  // removal, which waits for the jid.
  auto macJidShared = std::make_shared<int>(-1);
  RunAtEnd removeMacRules;
  RunAtEnd removePortaclRulesAtEnd;   // 1.1.44
  if (spec.securityAdvanced) {
    if (!spec.securityAdvanced->macRules.empty()) {
      // the rules are sysctl nodes only root writes, and crated has no
      // verb for them. ugidfw(8) said "Operation not permitted" and
      // exited with 0: the container ran without the spec's rules.
      if (::geteuid() != 0)
        ERR("security_advanced/mac_bsdextended needs root: the rules are the host's "
            "(security.mac.bsdextended), and crated has no verb that sets them for a "
            "rootless run")
      LOG("loading MAC bsdextended rules")
      Util::ensureKernelModuleIsLoaded("mac_bsdextended");
      removeMacRules.reset([macJidShared, &args]() {
        if (*macJidShared <= 0) return;   // no jail was made: no rule either
        LOG("removing MAC bsdextended rules for jid " << *macJidShared)
        try {
          MacOps::removeUgidfwRules(*macJidShared);
        } catch (const std::exception &ex) {
          std::cerr << rang::fg::yellow
                    << "MAC bsdextended cleanup failed: " << ex.what()
                    << " — see `ugidfw list`"
                    << rang::style::reset << std::endl;
        }
      });
    }
    if (!spec.securityAdvanced->macAllowPorts.empty()) {
      LOG("loading MAC portacl rules")
      Util::ensureKernelModuleIsLoaded("mac_portacl");
      // 0.8.31: actually install the portacl rules. Pre-0.8.31
      // this loop only LOG'd each port and called
      // ensureKernelModuleIsLoaded but never reached
      // MacOps::setPortaclRules — the operator's allow-list was
      // silently dropped. Bug found by 0.8.30 audit follow-up.
      // Build the rule list with uid=0 (rules apply to anyone
      // running inside the jail by default) for tcp+udp on each
      // configured port; setPortaclRules writes the
      // security.mac.portacl.rules sysctl atomically.
      std::vector<MacOps::PortaclRule> portaclRules;
      for (auto port : spec.securityAdvanced->macAllowPorts) {
        LOG("MAC portacl: allowing port " << port)
        portaclRules.push_back({0, "tcp", (int)port});
        portaclRules.push_back({0, "udp", (int)port});
      }
      // 1.1.44: MERGE into the host-wide list and take our rules back
      // out at exit. setPortaclRules overwrote security.mac.portacl.rules
      // wholesale — every other container's and the operator's rules
      // vanished on each run — and nothing restored them.
      try {
        MacOps::addPortaclRules(portaclRules);
        removePortaclRulesAtEnd.reset([portaclRules]() {
          try { MacOps::removePortaclRules(portaclRules); }
          catch (const std::exception &ex) {
            std::cerr << rang::fg::yellow << "MAC portacl: could not remove this container's rules: "
                      << ex.what() << rang::style::reset << std::endl;
          }
        });
      } catch (const std::exception &ex) {
        std::cerr << rang::fg::yellow
                  << "MAC portacl: addPortaclRules failed: " << ex.what()
                  << " — port restrictions NOT applied; check that "
                  << "mac_portacl is loaded and crate has root."
                  << rang::style::reset << std::endl;
      }
    }
  }

  // helper
  // 1.1.75: a section runs inside the jail while it exists, as its root;
  // before it exists and after it is gone, in a throw-away jail(8) on
  // the tree (ScriptsPure::hookPlace). Every section used to run as
  // `chroot <tree> /bin/sh` as host root — the host's network, no jail
  // limits — and by run:before-execute the jail's root could have
  // replaced /bin/sh, or anything a hook calls, which then ran as host
  // root and could leave the chroot.
  int hookJid = -1;   // set once the jail exists
  bool hookInet6 = false;   // ip6=inherit is an unknown jail(8) parameter without INET6
  try { hookInet6 = Util::getSysctlInt("kern.features.inet6") == 1; } catch (...) {}
  auto runScript = [&jailPath,&spec,&hookJid,hookInet6](const char *section) {
    Scripts::section(section, spec.scripts, [&](const std::string &cmd) {
      const std::string line = STR("ASSUME_ALWAYS_YES=yes " << cmd);
      const std::string what = STR("run script#" << section);
      if (ScriptsPure::hookPlace(section) == ScriptsPure::HookPlace::InJail) {
        if (hookJid <= 0)
          ERR("internal: scripts/" << section << " runs inside the jail, which does not exist yet")
        JailExec::execInJailChecked(hookJid, {CRATE_PATH_SH, "-c", line}, "root", what);
      } else {
        Util::execCommand(ScriptsPure::throwAwayJailArgv(jailPath, line, hookInet6), what);
      }
    });
  };
  runScript("run:begin");

  // mount devfs (MNT_IGNORE hides it from df/mount output)
  mount(new Mount("devfs", J("/dev"), "", MNT_IGNORE));

  // 1.1.97: the root path's private devfs set is deleted at teardown —
  // after the jail is gone (declared before its RunAtEnds, so it runs
  // after them) and before the devfs mounts go. Nobody deleted it before,
  // so sets piled up until reboot and pushed later runs off their number.
  RunAtEnd deleteRootDevfsSet;

  // 1.1.62: the jail's devfs view. The devfs mounted a moment ago came
  // from the host with NO ruleset — every host device visible (the
  // pre-1.1.62 state of every jail without terminal/devfs_ruleset).
  // Build a PRIVATE ruleset for this jail: the operator's
  // terminal/devfs_ruleset (included) or the built-in hide-all + basic
  // nodes, then the device classes the spec enables plus the ones its
  // options imply — `gl` and the gui gpu/auto/compositor modes need
  // /dev/dri, `video` the camera, the compositor's drm backend the
  // evdev nodes. Rootless: one apply_devfs_rules privops round trip;
  // root: devfs(8) directly. `devices: all` keeps the full host view
  // (a custom ruleset is then applied the 1.1.10 way).
  {
    std::string devMount = J("/dev");
    DevicesPure::Devices eff = spec.devices;
    if (spec.optionExists("gl"))    eff.gpu = true;
    if (spec.optionExists("video")) eff.video = true;
    if (spec.guiOptions) {
      const auto &mode = spec.guiOptions->mode;
      if (mode == "gpu" || mode == "auto" || mode == "compositor") eff.gpu = true;
      if (mode == "compositor") {
        CompositorPure::Backend cbk;
        if (!CompositorPure::parseBackend(spec.guiOptions->backend, cbk))
          ERR("gui.backend: unknown backend '" << spec.guiOptions->backend << "'")
        if (cbk == CompositorPure::Backend::Drm) eff.input = true;
      }
    }
    int custom = spec.terminalOptions ? spec.terminalOptions->devfsRuleset : -1;
    std::string sock = PrivOpsClient::detectSocketPath();

    if (eff.all) {
      if (custom >= 0) {
        auto rulesetStr = std::to_string(custom);
        if (!sock.empty()) {
          auto resp = PrivOpsClient::sendRequest(sock,
              PrivOpsClient::buildApplyDevfsRuleset(devMount, (unsigned)custom));
          if (!resp.transportError.empty())
            ERR("privops apply_devfs_ruleset transport error: " << resp.transportError)
          if (resp.status >= 400)
            ERR("privops apply_devfs_ruleset failed (status " << resp.status
                << "): " << resp.body)
        } else {
          Util::execCommand({CRATE_PATH_DEVFS, "-m", devMount, "ruleset", rulesetStr}, "apply terminal devfs ruleset");
          Util::execCommand({CRATE_PATH_DEVFS, "-m", devMount, "rule", "applyset"}, "apply terminal devfs rules");
        }
        LOG("terminal: devfs_ruleset=" << rulesetStr << " (devices: all)")
      } else {
        LOG("devices: all — the host's /dev is visible in the jail")
      }
    } else {
      auto rules = DevicesPure::buildRules(eff, custom, spec.optionExists("net"));
      unsigned rs = DevicesPure::rulesetNumberFor((long)::getpid());
      try {
        if (!sock.empty()) {
          // 1.1.70: crated refuses a number another live jail uses (two
          // pids 50000 apart, a leftover set) — step to the next one.
          PrivOpsClient::Response resp;
          for (unsigned attempt = 0; attempt < 32; attempt++) {
            resp = PrivOpsClient::sendRequest(sock,
                PrivOpsClient::buildApplyDevfsRules(devMount, rs, rules));
            if (resp.transportError.empty() && resp.status == 403 &&
                resp.body.find("devfs ruleset") != std::string::npos) {
              rs = DevicesPure::nextRulesetNumber(rs);
              continue;
            }
            break;
          }
          if (!resp.transportError.empty())
            ERR("privops apply_devfs_rules transport error: " << resp.transportError)
          if (resp.status >= 400)
            ERR("privops apply_devfs_rules failed (status " << resp.status << "): " << resp.body)
        } else {
          // 1.1.97: an EMPTY set only. Another live root run (pid 50000
          // apart) or a leftover holds a non-empty one: step on instead of
          // emptying it. A probe that fails counts as "in use". (Two root
          // runs probing the same free number at the same instant can
          // still both take it — the window is the fill below.)
          rs = DevicesPure::pickEmptyRuleset(rs, 32, [](unsigned n) {
            try {
              auto out = Util::execCommandGetOutput(
                  {CRATE_PATH_DEVFS, "rule", "-s", std::to_string(n), "show"},
                  "devices: probe a devfs ruleset");
              return out.find_first_not_of(" \t\r\n") == std::string::npos;
            } catch (...) {
              return false;
            }
          });
          if (rs == 0)
            ERR("no empty private devfs ruleset among 32 numbers from "
                << DevicesPure::rulesetNumberFor((long)::getpid()))
          std::string rsStr = std::to_string(rs);
          for (const auto &rule : rules) {
            std::vector<std::string> argv = {CRATE_PATH_DEVFS, "rule", "-s", rsStr, "add"};
            for (const auto &tok : Util::splitString(rule, " "))
              if (!tok.empty()) argv.push_back(tok);
            Util::execCommand(argv, "devices: add a devfs rule");
          }
          Util::execCommand({CRATE_PATH_DEVFS, "-m", devMount, "ruleset", rsStr}, "devices: associate the devfs ruleset");
          Util::execCommand({CRATE_PATH_DEVFS, "-m", devMount, "rule", "applyset"}, "devices: apply the devfs ruleset");
          deleteRootDevfsSet.reset([rsStr]() {   // 1.1.97
            try {
              Util::execCommand({CRATE_PATH_DEVFS, "rule", "-s", rsStr, "delset"},
                                "devices: delete the jail's devfs ruleset");
            } catch (...) {}
          });
        }
        LOG("devices: " << DevicesPure::describe(eff) << " (private devfs ruleset " << rs
            << (custom >= 0 ? ", on top of terminal/devfs_ruleset " + std::to_string(custom) : "") << ")")
      } catch (const std::exception &ex) {
        // 1.1.93: fatal. This used to warn and start the jail anyway —
        // with the devfs it had at this point (the host's whole /dev on
        // the root path, or a set exhausted by another tenant's claims),
        // which is exactly what the private ruleset is there to prevent.
        ERR("devices: devfs rules failed: " << ex.what()
            << " — refusing to start the jail with an unfiltered /dev; "
               "`devices: all` in the spec runs it without a private ruleset")
      }
    }
    if (spec.terminalOptions && !spec.terminalOptions->allowRawTty)
      LOG("terminal: raw TTY access denied (default devfs restrictions apply)")
  }

  // (0.8.11's auto-gui /dev/dri unhide and 0.8.45's compositor unhide
  // are part of the device-class block above since 1.1.62.)

  // 1.1.42: suffix via RunPure so crated (which knows our pid after
  // spawning us) can find this jail and record its owner.
  const std::string jailXname = RunPure::jailXname(nameComponent, ::getpid());

  // environment in jail
  // 1.1.78: the value is quoted here (it went onto the `sh -c` line as
  // it came — the operator's DISPLAY among them), and the jail's display
  // variables also go to JailExec, so that services and hooks run with
  // the display the main command gets (they had none).
  std::string jailEnv;
  auto setJailEnv = [&jailEnv](const std::string &var, const std::string &val) {
    if (!jailEnv.empty())
      jailEnv = jailEnv + ' ';
    jailEnv = jailEnv + var + '=' + Util::shellQuote(val);
    JailExec::setJailDisplayVar(var, val);
  };
  setJailEnv("CRATE", "yes");

  // 1.1.63: one `tmpfs:` entry. Inside the user's home the tmpfs belongs
  // to the user (0700), else to root with the sticky 01777 of a shared
  // /tmp. Root: nmount(2); rootless: the mount_tmpfs privops verb,
  // path-gated by the target.
  auto mountSpecTmpfs = [&](const Spec::Tmpfs &t, const std::string &p) {
    Util::safePath(J(p), jailPath, "tmpfs mount point");
    FsBeneath::mkdirs(jailPath, p, 0755);   // 1.1.77: no symlink in the tree followed
    auto *m = new Mount("tmpfs", J(p), "", MNT_IGNORE);
    const bool underHome = !homeDir.empty() && MountsPure::isUnder(p, homeDir);
    for (auto &kv : MountsPure::tmpfsParams(t.size, underHome, (unsigned)myuid, (unsigned)mygid))
      m->addParam(kv.first, kv.second);
    mount(m);
    LOG("tmpfs: " << p << (t.size.empty() ? "" : " (size " + t.size + ")") << (underHome ? " owned by the user" : ""))
  };
  // 1.1.70: a tmpfs at or above the directories the X11 setup below
  // mounts the host's sockets into (/tmp/.X11-unix, /tmp/wayland) goes
  // first. Mounted after the shares like the others, `tmpfs: [/tmp]` of
  // the firefox / chromium profiles landed on top of the X11 socket.
  for (auto &t : spec.tmpfs) {
    const auto p = Util::pathSubstituteVarsInPath(t.path);
    if (MountsPure::tmpfsMountedBeforeGui(p))
      mountSpecTmpfs(t, p);
  }

  // turn options on — X11 with mode support (§11)
  std::string ownXCookieFile;   // 1.1.78: of the X server this run started, if any
  RunAtEnd killXephyrAtEnd = RunGui::setupX11(spec, jailPath, jailXname, mounts, setJailEnv, args.logProgress,
                                              &ownXCookieFile);

  // Clipboard isolation (§12) — log mode
  if (spec.clipboardOptions) {
    auto &cbMode = spec.clipboardOptions->mode;
    std::string x11Mode = spec.x11Options ? spec.x11Options->mode : "shared";
    if (cbMode == "isolated") {
      if (x11Mode == "nested")
        LOG("clipboard isolation: active (via nested X11)")
      else
        LOG("clipboard isolation: requested but x11 is not nested — limited isolation")
    } else if (cbMode == "none") {
      LOG("clipboard disabled")
    }
  }

  // create jail
  runScript("run:before-create-jail");
  LOG("creating jail " << jailXname)

  // 1.1.67: privacy — the hostname and host UUID the jail presents.
  // `random` is drawn once per run; a literal value is used as given.
  RunJail::JailIdentity identity;
  {
    PrivacyPure::Mode m; std::string v;
    if (PrivacyPure::parseHostid(spec.privacyHostid, m, v).empty()) {
      if (m == PrivacyPure::Mode::Random) identity.hostuuid = PrivacyPure::uuidFromHex(Util::randomHex(16));
      else if (m == PrivacyPure::Mode::Fixed) identity.hostuuid = v;
    }
    if (PrivacyPure::parseHostname(spec.privacyHostname, m, v).empty()) {
      if (m == PrivacyPure::Mode::Random) identity.hostname = PrivacyPure::randomHostname(Util::randomHex(4));
      else if (m == PrivacyPure::Mode::Fixed) identity.hostname = v;
    }
    if (!identity.hostname.empty())
      LOG("privacy: jail hostname " << identity.hostname)
    if (!identity.hostuuid.empty())
      LOG("privacy: jail host UUID " << identity.hostuuid << " (kern.hostid "
          << PrivacyPure::hostidFromUuid(identity.hostuuid) << ")")
  }

  // securelevel: -1 means inherit host default, 0-3 are explicit values
  // bastille defaults to securelevel=2 for all jails
  // 1.1.46: crate.yml `securelevel` / `children_max` are the defaults
  // for specs that leave these at -1 (auto); unset in crate.yml (-1) keeps
  // the kernel/host default exactly as before. 1.1.100: resolved before
  // the jail is created — the privops create_jail carries them and used
  // to get spec.* only, i.e. no crate.yml default whenever crated's
  // socket exists.
  RunJail::JailLimits jailLimits;
  jailLimits.securelevel = RunPure::effectiveJailLimit(spec.securelevel, Config::get().securelevel);
  jailLimits.childrenMax = RunPure::effectiveJailLimit(spec.childrenMax, Config::get().childrenMax);

  // 1.1.159: stopped while there was no jail yet
  if (run && run->mark.taken()) {
    LOG("`crate stop` came before the jail was made")
    return true;
  }
  auto jailInfo = RunJail::createJail(spec, jailPath, jailXname, args.logProgress, identity, jailLimits);
  int jid = jailInfo.jid;
  hookJid = jid;   // 1.1.75: scripts from here on run inside the jail

  // 0.8.31: publish jid to the MAC bsdextended cleanup handler so
  // it can scope removeUgidfwRules() to this jail. See the
  // RunAtEnd removeMacRules block earlier in this function for
  // the rationale (cleanup needed jid which wasn't yet available
  // when the handler was wired). 1.1.176: the rules are added further
  // down, once destroyJail is armed.
  *macJidShared = jid;

  // 0.8.21: register the {jail-name -> .crate path} pair so the
  // daemon's control-plane PostStart can find the spec on a later
  // `start <name>` request. 1.1.69: a warm-base run registers its
  // dataset instead ("<name> warm-base=<dataset>"), so `crate restart`
  // can replay `--warm-base <dataset> --name <name>` — it used to say
  // "no .crate file found" for such a jail. Best-effort: a registry
  // write failure logs but doesn't abort the jail start.
  if (warmBase || !args.runCrateFile.empty()) {
    try {
      SpecRegistryPure::Entry e;
      e.name = nameComponent;
      if (warmBase) e.warmBase = args.runWarmBase;
      else          e.cratePath = std::filesystem::absolute(args.runCrateFile).string();
      SpecRegistry::upsertEntry(e);
    } catch (const std::exception &ex) {
      WARN("spec-registry: failed to register " << nameComponent << " -> "
           << (warmBase ? args.runWarmBase : args.runCrateFile) << ": " << ex.what())
    }
  }

  // 1.1.51: host-side network teardown handlers are declared BEFORE
  // destroyJail on purpose. On the success path run.cpp calls doNow() in
  // an explicit order (jail -> mounts -> net -> fw slot); on an exception
  // the RunAtEnd destructors fire in reverse declaration order, and
  // these used to be declared after destroyJail — so a failing run tore
  // the network down while the jail still existed and unmounted last.
  // Declared here (empty) and .reset() right after each acquisition.
  // 1.1.121: crated composed and keeps this jail's ipfw rules (set_jail_fw):
  // they and the shared NAT go with the lease, not with this process.
  // 1.1.124: declared ahead of releaseFwLeaseAtEnd, whose teardown reads it
  // — declared after it, it was gone when an exception unwound the run.
  bool     fwByDaemon = false;
  RunAtEnd destroyEpipeAtEnd;
  RunAtEnd destroyBridgeEpairAtEnd;
  RunAtEnd destroyAutoBridgeAtEnd;      // 1.1.51: bridge we auto-created
  // 0.7.17: release the network-pool lease on teardown if we allocated
  // one. 0.8.20: same for the IPv6 pool lease (network_pool6).
  RunAtEnd releaseLeaseAtEnd;
  RunAtEnd releaseLease6AtEnd;
  RunAtEnd destroyFirewallRulesAtEnd;
  RunAtEnd destroyPfAnchor;
  RunAtEnd releaseFwSlot;
  // 1.1.57: rootless — the shared firewall state (ipfw slot, forwarding
  // refcount) lives in crated, keyed by this jid. Acquired here, as soon
  // as the jid exists; released after the rules are gone. destroy_jail
  // also returns it, so a killed `crate run` leaks nothing.
  RunAtEnd releaseFwLeaseAtEnd;
  int      fwLeaseSlot = -1;
  unsigned fwLeaseNatUsers = 0;   // 1.1.83: was the fwd4 count
  RunAtEnd destroyJail([jailInfo,&jailXname,runScript,&args]() {
    // 1.1.75: a failing hook here no longer keeps the jail: the throw
    // skipped removeJail (and, through doNow on the success path, the
    // rest of the teardown). Each hook call stays on a line of its
    // own: the Makefile greps them for the list of section names.
    try {
      runScript("run:before-remove-jail");
    } catch (const std::exception &e) {
      WARN("scripts/run:before-remove-jail: " << e.what())
    }
    LOG("removing jail " << jailXname << " jid=" << jailInfo.jid << " ...")
    RunJail::removeJail(jailInfo);
    try {
      runScript("run:after-remove-jail");
    } catch (const std::exception &e) {
      WARN("scripts/run:after-remove-jail: " << e.what())
    }
    LOG("removing jail " << jailXname << " jid=" << jailInfo.jid << " done")
  });

  // 1.1.176: the spec's mac_bsdextended rules, for this jail. Nothing
  // runs in it yet, and destroyJail is armed: ugidfw(8) refusing a rule
  // ends the run, and the jail goes with it. A rule that already names this jid is of a jail that
  // is gone (a run that was killed): it would be this jail's now.
  if (spec.securityAdvanced && !spec.securityAdvanced->macRules.empty()) {
    if (unsigned stale = MacOps::removeUgidfwRules(jid))
      WARN("removed " << stale << " mac_bsdextended rule(s) an earlier jail with id "
           << jid << " left behind")
    for (auto &rule : spec.securityAdvanced->macRules) {
      LOG("adding MAC rule for jail " << jid << ": " << rule)
      MacOps::addUgidfwRuleForJail(rule, jid);
    }
  }

  // 1.1.124: the lease is asked for once destroyJail is armed — a refused
  // acquire_fw_lease (409, or 429 past rootless.quotas.fw_slots) threw
  // with nothing to remove the jail, and it stayed.
  const bool rootlessNet = spec.optionExists("net") && !PrivOpsClient::detectSocketPath().empty();
  // 1.1.83: who needs the host to route. NAT mode does, and so does a
  // bridge jail addressed from network_pool (the pool's gateway is on the
  // bridge, pf/ipfw translate behind it). A jail bridged to a LAN, a
  // passed-through NIC and a netgraph jail talk on layer 2: 1.1.82 still
  // turned the host into a router for them, and never turned it back.
  bool wantFwd4 = false, wantFwd6 = false;
  // 1.1.83: which firewall translates for a bridge jail on a pool —
  // firewall_backend of crate.yml ("pf", "ipfw", "none"), else what the
  // kernel has, pf first. With neither, root takes ipfw and loads it the
  // way NAT mode does (default-accept, 1.1.81); an unprivileged run gets
  // "" and the warning. Decided here because a jail that translates
  // through ipfw is a user of the shared NAT instance and has to say so
  // when it takes its lease.
  std::string bridgeFwBackend;
  if (spec.optionExists("net")) {
    auto optNet = spec.optionNet();
    const bool bridgeOnPool = optNet && optNet->mode == Spec::NetOptDetails::Mode::Bridge
                              && optNet->ipMode == Spec::NetOptDetails::IpMode::Auto
                              && !Config::get().networkPool.empty();
    wantFwd4 = RunPure::needsIp4Forwarding(isNatMode, bridgeOnPool, true);
    wantFwd6 = isNatMode && optNet && optNet->ipv6;
    if (bridgeOnPool)
      bridgeFwBackend = RunPure::autoFwBackend(Config::get().firewallBackend,
                                               PfctlOps::present(), IpfwOps::present(),
                                               !rootlessNet);
  }
  const bool usesSharedNat = isNatMode || bridgeFwBackend == "ipfw";
  // 1.1.85: a `firewall:` policy on a bridge member needs the two bridge
  // pfil sysctls (requireBridgePfil below). With firewall_bridge_pfil:
  // true in crate.yml crate holds a counted reference on them, like the
  // forwarding ones: on with the first such jail, as they were after the
  // last. Under rootless the reference is asked of crated, which takes
  // it only if its own crate.yml says so.
  bool needsBridgePfil = false;
  if (spec.firewallPolicy && spec.optionExists("net")) {
    auto optNet = spec.optionNet();
    needsBridgePfil = optNet && optNet->mode == Spec::NetOptDetails::Mode::Bridge;
    if (optNet)
      for (auto &ex : optNet->extraInterfaces)
        needsBridgePfil = needsBridgePfil || ex.mode == Spec::NetOptDetails::Mode::Bridge;
  }
  const bool wantPfil = needsBridgePfil && (rootlessNet || Config::get().firewallBridgePfil);
  if (!rootlessNet && (wantFwd4 || wantFwd6 || wantPfil)) {
    auto users = RunNet::acquireForwardingRoot(jid, wantFwd4, wantFwd6, wantPfil);
    LOG("forwarding references: ipv4=" << users.first << " ipv6=" << users.second
        << (wantPfil ? " (and the bridge pfil sysctls)" : ""))
    releaseFwLeaseAtEnd.reset([jid]() { RunNet::releaseForwardingRoot(jid); });
  }
  // 1.1.83: a lease that asks for nothing is refused by the verb
  if (rootlessNet && (usesSharedNat || wantFwd4 || wantFwd6 || wantPfil)) {
    const bool wantSlot = usesSharedNat;
    std::string sock = PrivOpsClient::detectSocketPath();
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildAcquireFwLease((unsigned)jid, wantSlot, wantFwd4, wantFwd6, wantPfil));
    if (!resp.transportError.empty())
      ERR("privops acquire_fw_lease transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR("privops acquire_fw_lease failed (status " << resp.status << "): " << resp.body)
    long slotL = -1, users4 = 0;
    if (PrivOpsWirePure::extractLongField(resp.body, "slot", slotL) != PrivOpsWirePure::kPresent
        || PrivOpsWirePure::extractLongField(resp.body, "fwd4_users", users4) != PrivOpsWirePure::kPresent)
      ERR("privops acquire_fw_lease: malformed response: " << resp.body)
    // 1.1.83: the shared NAT rule follows the NAT-mode jails (nat_users);
    // a crated older than that has fwd4_users only.
    PrivOpsWirePure::extractLongField(resp.body, "nat_users", users4);
    fwLeaseSlot = (int)slotL;
    fwLeaseNatUsers = users4 < 0 ? 0u : (unsigned)users4;
    if (wantSlot && fwLeaseSlot < 0)
      ERR("privops acquire_fw_lease returned no firewall slot")
    LOG("fw lease: slot=" << fwLeaseSlot << " nat_users=" << fwLeaseNatUsers)
    releaseFwLeaseAtEnd.reset([jid, usesSharedNat, &fwByDaemon, &args]() {
      std::string sock = PrivOpsClient::detectSocketPath();
      if (sock.empty()) return;
      auto resp = PrivOpsClient::sendRequest(sock, PrivOpsClient::buildReleaseFwLease((unsigned)jid));
      if (!resp.transportError.empty() || resp.status >= 400) {
        WARN("privops release_fw_lease failed: "
             << (resp.transportError.empty() ? "status " + std::to_string(resp.status) + " " + resp.body
                                             : resp.transportError))
        return;
      }
      long users4 = 1;
      PrivOpsWirePure::extractLongField(resp.body, "fwd4_users", users4);
      PrivOpsWirePure::extractLongField(resp.body, "nat_users", users4);   // 1.1.83
      // 1.1.121: crated's own when it composed the rules (set_jail_fw)
      if (usesSharedNat && users4 == 0 && !fwByDaemon) {
        LOG("fw lease: last NAT user, removing the shared outbound rule")
        try { RunNet::removeCommonOutRule(); }
        catch (const std::exception &e) { WARN("remove shared outbound rule: " << e.what()) }
      }
    });
  }

  runScript("run:after-create-jail");
  LOG("jail " << jailXname << " has been created, jid=" << jid)
  // 1.1.70: the name the kernel actually has: jailXname, or the jid when
  // another jail had that name (RunJail::createJail, 1.1.154).
  std::string kernelName = jailXname;
  if (auto created = JailQuery::getJailByJid(jid); created && !created->name.empty())
    kernelName = created->name;
  status.emit(StatusPure::kJailCreated, {StatusPure::num("jid", jid),
                                         StatusPure::str("name", kernelName),
                                         StatusPure::str("path", jailPath)});

  // 1.1.5: securelevel + children.max are applied at jail creation
  // when the privops path is used (RunJail::createJail packs them
  // into the verb's `parameters` string). Skip the post-create
  // `jail -m` step in that case — under rootless mode it would
  // EACCES anyway, and the values are already in effect.
  bool privopsActive = !PrivOpsClient::detectSocketPath().empty();

  // Apply securelevel (§8; like bastille's securelevel=2 default, it
  // restricts kernel modifications inside the jail) and children.max
  // (how many child jails this container can create, 0 = none) after
  // jail creation on the direct path.
  if (!privopsActive) {
    auto jidS = std::to_string(jid);
    for (auto &p : RunPure::jailLimitParams(jailLimits.securelevel, jailLimits.childrenMax)) {
      Util::execCommand({CRATE_PATH_JAIL, "-m", STR("jid=" << jidS), p}, CSTR("set " << p));
      LOG(p << " set for jail " << jid)
    }
  }

  // Apply CPU set restrictions via cpuset(1) (§8)
  // Pins jail processes to specific CPUs (e.g., "0-3", "0,2,4").
  // No RunAtEnd needed — cpuset is jail-scoped, the kernel drops
  // the binding when the jail dies (which destroyJail handles
  // unconditionally above). Pre-0.8.22 this declared a stray
  // RunAtEnd that was never reset; harmless but misleading.
  //
  // 1.1.9: routes through SetJailCpuset privops verb when the
  // socket is detected; falls back to direct cpuset(8) for legacy
  // setuid mode. Under 1.0.0+ rootless the direct call would
  // EACCES and silently drop the binding (same shape as
  // securelevel/children.max pre-1.1.5).
  if (!spec.cpuset.empty()) {
    auto jidS = std::to_string(jid);
    std::string sock = PrivOpsClient::detectSocketPath();
    if (!sock.empty()) {
      auto resp = PrivOpsClient::sendRequest(sock,
          PrivOpsClient::buildSetJailCpuset((unsigned)jid, spec.cpuset));
      if (!resp.transportError.empty())
        ERR("privops set_jail_cpuset transport error: " << resp.transportError)
      if (resp.status >= 400)
        ERR("privops set_jail_cpuset failed (status " << resp.status
            << "): " << resp.body)
    } else {
      Util::execCommand({CRATE_PATH_CPUSET, "-l", spec.cpuset, "-j", jidS},
                        CSTR("apply cpuset " << spec.cpuset));
    }
    LOG("cpuset applied: CPUs " << spec.cpuset << " for jail " << jid)
  }

  // apply RCTL resource limits (§5)
  RunAtEnd removeRctlRules = RunJail::applyRctlLimits(spec, jid, args.logProgress);

  // 0.8.31: apply ZFS refquota from spec.diskQuota. Pre-0.8.31 the
  // YAML key parsed and validated cleanly (lib/spec.cpp:805) but
  // applyDiskQuota was never invoked — operator's quota was
  // silently dropped. Bug found by 0.8.30 audit follow-up. Set
  // before attachZfsDatasets so a delegated dataset inherits the
  // quota at attach time.
  RunJail::applyDiskQuota(spec, jailPath, args.logProgress);

  // attach ZFS datasets to jail
  RunAtEnd detachZfsDatasets = RunJail::attachZfsDatasets(spec, jid, args.logProgress);

  // helpers for jail access (uses jail_attach with jexec fallback)
  auto jidStr = std::to_string(jid);
  auto execInJail = [&jid](const std::vector<std::string> &argv, const std::string &descr) {
    JailExec::execInJailChecked(jid, argv, "root", descr);
  };
  // 1.1.76: through FsBeneath — a symlinked directory in the tree (/etc
  // -> /etc, which a --warm-base clone's source jail or an archive could
  // hold) sent these writes to the host's own file; O_NOFOLLOW in
  // Util::Fs guarded the last component only.
  auto writeFileInJail = [&jailPath](const std::string &str, const std::string &file) {
    FsBeneath::writeFile(jailPath, file, str);
  };
  auto appendFileInJail = [&jailPath](const std::string &str, const std::string &file) {
    FsBeneath::appendFile(jailPath, file, str);
  };

  // 1.1.67: /etc/hostid inside the jail names the UUID the kernel was
  // given, so rc.d/hostid and anything that reads the file agree with
  // kern.hostuuid.
  if (!identity.hostuuid.empty())
    writeFileInJail(PrivacyPure::hostidFileContent(identity.hostuuid), "/etc/hostid");

  // set up networking
  // 0.8.2: ipfw NAT rule + instance cleanup. Only used on hosts
  // running ipfw (not pf). Declared next to the other auto-fw
  // teardown so the destruction ordering matches.
  RunAtEnd ipfwAutoFwCleanup;
  // 1.1.84: what the `firewall:` policy is scoped on — the host-side
  // half of every epair the jail gets (main and `extra:`), collected by
  // the branches below and loaded once after the last of them. 1.1.74
  // scoped the rules on the jail's address, and root in a vnet jail can
  // give its interface another one.
  std::vector<std::string> policyIfaces;
  bool policyDhcp = false;          // the jail renews a DHCP lease through one of them
  std::string policyTranslation;    // the nat/rdr text already in the anchor: a load replaces it
  // 1.1.122: the same anchor as crated composes it (set_jail_pf): each
  // piece below adds its values once it is in, and every load sends the
  // lot — a load replaces the anchor. Without crated, or with one older
  // than the verb, the text goes as before.
  PrivOpsPure::SetJailPfReq pfReq;
  pfReq.jid = (unsigned)jid;
  // 1.1.127: the anchor crated loaded, once it has (a per-user caller's is
  // crate/<jail>_u<uid>). crated flushes it with the lease; the flush at
  // teardown below is for an anchor this run loaded itself.
  auto cratedPfAnchor = std::make_shared<std::string>();
  auto loadJailAnchor = [&](const std::string &anchor, const std::string &text) {
    if (rootlessNet && RunNet::setJailPfPrivops(pfReq, cratedPfAnchor.get())) {
      if (cratedPfAnchor->empty()) *cratedPfAnchor = anchor;   // a crated before 1.1.127
      return;
    }
    addPfRulePrivopsOrLocal(anchor, text);
  };
  auto flushJailAnchor = [cratedPfAnchor, &args](const std::string &anchor) {
    if (!cratedPfAnchor->empty()) return;   // 1.1.127: crated's, gone with the lease
    LOG("flushing pf anchor '" << anchor << "'")
    flushPfAnchorPrivopsOrLocal(anchor);
  };
  // pf sees a bridge member's packets on the member only with both
  // sysctls on (seen on 14.5: with pfil_member alone a jail on a
  // network_pool still reached its gateway and beyond past a `block in
  // on epair0a`). Both are 0 on FreeBSD 14, and they are the host's to
  // set: pf then filters every bridge of this host.
  auto requireBridgePfil = [](const std::string &bridge) {
    int member = 0, localPhys = 0;   // unreadable counts as off: fail closed
    try { member = Util::getSysctlInt("net.link.bridge.pfil_member"); } catch (...) {}
    try { localPhys = Util::getSysctlInt("net.link.bridge.pfil_local_phys"); } catch (...) {}
    auto missing = AutoFwPure::bridgePolicyMissingSysctls(member, localPhys);
    if (!missing.empty())
      ERR("firewall: pf does not see what a jail sends into " << bridge << " on the jail's own bridge "
          "member — the policy would be loaded and not applied. Set " << missing << " (sysctl.conf; pf "
          "then filters every bridge member of this host), or let crate switch them on while such a jail "
          "runs (firewall_bridge_pfil: true in crate.yml), or use NAT mode (options: [net])")
  };
  RunAtEnd reclaimPassthroughAtEnd;
  // 1.1.82: declared here, after destroyJail, so that it runs BEFORE the
  // jail is removed. Shut down after it, the eiface was on its way back
  // from the dying vnet: the kernel was left with an "ether" node named
  // ngeth<N> without an interface, the next eiface could not take that
  // name, and no netgraph jail started again until a reboot.
  RunAtEnd destroyNetgraphAtEnd;
  std::vector<RunAtEnd> destroyExtraInterfaces;
  auto optionNet = spec.optionNet();
  std::string jailSideIface; // jail-side network interface name (for all modes)
  std::string statusJailIp;  // 1.1.65: the jail's IPv4 when known, for the net_ready event

  if (optionNet && optionNet->mode == Spec::NetOptDetails::Mode::Bridge) {
    //
    // Bridge mode: epair → user's bridge, no NAT, L2 connectivity
    //
    LOG("bridge mode: using bridge " << optionNet->bridgeIface)
    if (spec.firewallPolicy)   // 1.1.84: before anything is created
      requireBridgePfil(optionNet->bridgeIface);

    // Auto-create the bridge if the spec opted in and it's missing.
    bool weCreatedBridge = false;
    {
      auto reason = BridgePure::validateBridgeName(optionNet->bridgeIface);
      if (!reason.empty())
        ERR("bridge mode: " << reason << " (got '" << optionNet->bridgeIface << "')")
      bool exists = Util::interfaceExists(optionNet->bridgeIface);
      // 1.1.130: root's jail never joins a bridge crated made for a tenant
      // (a tenant could create "crate0" or the spec's bridge first)
      if (exists && PrivOpsClient::detectSocketPath().empty()) {
        std::string out;
        try { out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, optionNet->bridgeIface}, "query the bridge"); }
        catch (...) {}
        if (auto e = BridgePure::rootJoinRefusal(optionNet->bridgeIface, out); !e.empty())
          ERR("bridge mode: " << e)
      }
      auto act = BridgePure::chooseAction({exists, optionNet->autoCreateBridge});
      if (act == BridgePure::Action::Error) {
        ERR("bridge mode: bridge '" << optionNet->bridgeIface
            << "' does not exist; create it manually or set 'auto_create_bridge: true' in the spec")
      } else if (act == BridgePure::Action::Create) {
        // 1.1.41: create_bridge verb under rootless (the daemon only
        // accepts cloner names, bridge<N>); root creates it directly.
        std::string sock = PrivOpsClient::detectSocketPath();
        if (!sock.empty()) {
          auto resp = PrivOpsClient::sendRequest(sock,
              PrivOpsClient::buildCreateBridge(optionNet->bridgeIface,
                  // 1.1.82: with a pool the jail's gateway is the bridge
                  optionNet->ipMode == Spec::NetOptDetails::IpMode::Auto
                    && !Config::get().networkPool.empty()));
          if (!resp.transportError.empty())
            ERR("bridge mode: privops create_bridge transport error: " << resp.transportError)
          if (resp.status != 200)
            ERR("bridge mode: privops create_bridge '" << optionNet->bridgeIface
                << "' failed (status " << resp.status << "): " << resp.body
                << " — create it once as root (`ifconfig "
                << BridgePure::createCommandArgs(optionNet->bridgeIface)   // 1.1.82
                << " up`, or cloned_interfaces in rc.conf)")
        } else {
          IfconfigOps::createNamedInterface(optionNet->bridgeIface);
          // 1.1.82: marked as crate's (the daemon marks the one it creates)
          IfconfigOps::setDescription(optionNet->bridgeIface, BridgePure::kAutoBridgeDescription);
          IfconfigOps::setUp(optionNet->bridgeIface);
        }
        weCreatedBridge = true;
        LOG("bridge mode: auto-created bridge " << optionNet->bridgeIface)
      }
    }
    // 1.1.82: a bridge crate created goes when its LAST member leaves,
    // whichever jail that is. The creating jail destroyed it at its own
    // exit (1.1.51): every other jail on it lost its network, and their
    // teardown stopped at `deletem` on a bridge that no longer existed.
    // Armed before the epair exists, so a throw below leaves no bridge.
    auto ownBridgeMember = std::make_shared<std::string>();
    if (optionNet->autoCreateBridge)
      destroyAutoBridgeAtEnd.reset([optionNet, ownBridgeMember]() {
        try { RunNet::destroyAutoBridgeIfUnused(optionNet->bridgeIface, *ownBridgeMember); }
        catch (...) { /* best-effort while possibly unwinding */ }
      });

    auto bridgeInfo = RunNet::createBridgeEpair(jid, jidStr, optionNet->bridgeIface, execInJail);
    *ownBridgeMember = bridgeInfo.ifaceA;
    jailSideIface = bridgeInfo.ifaceB;
    // 1.1.51: epair teardown armed right here, not after MAC/VLAN/IP
    // configuration — any throw in between leaked an epair pair per run.
    destroyBridgeEpairAtEnd.reset([bridgeInfo]() {
      RunNet::destroyBridgeEpair(bridgeInfo);
    });

    // Static MAC address (deterministic based on jail name + interface).
    // 1.1.38: hashed from nameComponent, not jailXname — jailXname is
    // "<name>_pid<pid>" and changed on every run, so the MAC changed on
    // every run and DHCP reservations never matched. crate.5 promised a
    // stable MAC all along.
    if (optionNet->staticMac) {
      // 1.1.82: keyed on the interface's role, not on the epair's name —
      // epair<N> depends on what else runs on the host, so the "stable"
      // MAC changed whenever another jail had taken epair0.
      auto [macA, macB] = RunNet::generateStaticMac(nameComponent, RunPure::staticMacKey("bridge", -1));
      RunNet::setMacAddress(bridgeInfo.ifaceA, macA);
      execInJail({CRATE_PATH_IFCONFIG, bridgeInfo.ifaceB, "ether", macB},
        "set static MAC on jail-side epair");
      LOG("bridge mode: static MAC " << macA << " / " << macB)
    }

    // VLAN interface inside jail
    // 1.1.82: the addresses go on the VLAN interface. They went on the
    // epair itself: vlan<id> was created and left without an address, so
    // nothing the jail sent was tagged.
    std::string bridgeAddrIface = bridgeInfo.ifaceB;
    if (optionNet->vlanId >= 0) {
      bridgeAddrIface = RunNet::createVlanInJail(jid, bridgeInfo.ifaceB, optionNet->vlanId, execInJail);
      jailSideIface = bridgeAddrIface;
      LOG("bridge mode: VLAN " << optionNet->vlanId << " on " << bridgeInfo.ifaceB << " (" << bridgeAddrIface << ")")
    }

    (void)weCreatedBridge;   // 1.1.51: bridge + epair teardown are armed above, at acquisition

    // 1.1.38: the jail's IPv4 address once known (static, pool or, since
    // 1.1.83, the DHCP lease's) — for `crate list`. Until 1.1.84 the
    // firewall policy was scoped on it.
    std::string bridgeJailIp;
    bool bridgeAddressFromDhcp = false;   // 1.1.83
    // 1.1.74: the SNAT/rdr text loaded into crate/<jail> — `pfctl -a X -f -`
    // replaces the whole anchor, so the firewall policy loaded after it
    // used to wipe it; the policy load now carries it along.
    std::string bridgePfTranslation;

    // Configure IP addressing
    if (optionNet->ipMode == Spec::NetOptDetails::IpMode::Dhcp) {
      // DHCP provides its own resolv.conf — don't copy host's
      bridgeJailIp = RunNet::configureDhcp(bridgeAddrIface, jailPath, jid, jidStr, execInJail);   // 1.1.83
      bridgeAddressFromDhcp = true;
      LOG("bridge mode: DHCP lease " << bridgeJailIp << " acquired on " << bridgeInfo.ifaceB)
    } else if (optionNet->ipMode == Spec::NetOptDetails::IpMode::Static) {
      RunNet::configureStaticIp(bridgeAddrIface, optionNet->staticIp, optionNet->gateway, jid, execInJail);
      // Copy resolv.conf for static IP (no DHCP to provide it)
      FsBeneath::copyIn("/etc/resolv.conf", jailPath, "/etc/resolv.conf", 0644);   // 1.1.76
      LOG("bridge mode: static IP " << optionNet->staticIp << " on " << bridgeInfo.ifaceB)
      bridgeJailIp = optionNet->staticIp.substr(0, optionNet->staticIp.find('/'));
    } else if (optionNet->ipMode != Spec::NetOptDetails::IpMode::None) {
      // Auto / unspecified.
      // 0.7.17: if Settings.networkPool is configured, allocate from
      // the pool and configure as a static IP — gives operators
      // bridged jails without running DHCP. Falls back to DHCP if
      // no pool is configured (preserves pre-0.7.17 behaviour).
      const auto &cfg = Config::get();
      if (!cfg.networkPool.empty()) {
        IpAllocPure::Network pool;
        if (auto e = IpAllocPure::parseCidr(cfg.networkPool, pool); !e.empty())
          ERR("network_pool '" << cfg.networkPool << "': " << e)
        // Lease key = jail directory basename ("jail-<name>-<hex>"),
        // unique per jail instance and stable for its lifetime.
        auto leaseName = std::filesystem::path(jailPath).filename().string();
        // 1.1.39: under rootless each operator has its OWN lease file,
        // so two operators allocating from the same host-wide pool got
        // the same address (both start at base+2). Carve a per-uid
        // sub-block (PerUserNetPure::composeIpv4, network_pool_user_bits
        // below the pool prefix) and allocate from it; the address is
        // still configured with the POOL's prefix length and gateway so
        // routing on the shared bridge is unchanged.
        IpAllocPure::Network allocPool = pool;
        if (!PrivOpsClient::detectSocketPath().empty() && cfg.networkPoolUserBits > 0) {
          unsigned sub = pool.prefixLen + cfg.networkPoolUserBits;
          if (sub > 28) {
            std::cerr << rang::fg::yellow
                      << "network_pool " << cfg.networkPool << " is too small to split per user ("
                      << cfg.networkPoolUserBits << " bits -> /" << sub
                      << "); sharing one pool — two operators may receive the same address. "
                         "Use a wider pool or set network_pool_user_bits: 0 to silence."
                      << rang::style::reset << std::endl;
          } else {
            auto r = PerUserNetPure::composeIpv4(cfg.networkPool, sub, (uint32_t)::getuid());
            if (!r.error.empty())
              ERR("network_pool per-user split: " << r.error)
            if (auto e = IpAllocPure::parseCidr(r.cidr, allocPool); !e.empty())
              ERR("network_pool per-user split '" << r.cidr << "': " << e)
            LOG("network_pool: uid " << ::getuid() << " allocates from " << r.cidr)
          }
        }
        uint32_t addr = NetworkLease::allocateFor(leaseName, allocPool);
        // 1.1.51: release armed right after the allocation succeeds —
        // configureStaticIp / copyFile throwing below used to leave the
        // lease row forever.
        releaseLeaseAtEnd.reset([leaseName, &args]() {
          LOG("network: releasing lease for " << leaseName)
          try { NetworkLease::releaseFor(leaseName); } catch (...) {}
        });
        auto ipBare = IpAllocPure::formatIp(addr);
        auto ip = ipBare + "/" + std::to_string(pool.prefixLen);
        auto gw = IpAllocPure::formatIp(IpAllocPure::gatewayFor(pool));
        // 1.1.82: the gateway has to be somewhere — on the bridge crate
        // made, crate puts it there
        if (optionNet->autoCreateBridge) {
          try { RunNet::ensureAutoBridgeGateway(optionNet->bridgeIface, gw, pool.prefixLen); }
          catch (const std::exception &e) { WARN("bridge " << optionNet->bridgeIface << ": " << e.what()) }
        }
        RunNet::configureStaticIp(bridgeAddrIface, ip, gw, jid, execInJail);
        FsBeneath::copyIn("/etc/resolv.conf", jailPath, "/etc/resolv.conf", 0644);   // 1.1.76
        LOG("bridge mode: auto-allocated IP " << ip
            << " (gw " << gw << ") on " << bridgeInfo.ifaceB)
        bridgeJailIp = ipBare;

        // 0.8.20: IPv6 pool allocation. If network_pool6 is
        // configured in crate.yml, allocate a v6 from it and
        // configure as a static address alongside the v4. Same
        // lease-store pattern as v4 but in a separate file
        // (/var/run/crate/network-leases6.txt) so v4-only tooling
        // doesn't choke on v6 lines.
        //
        // No SNAT/NAT66/NPTv6 yet: this release just gets the
        // address onto the jail interface so operators can verify
        // ULA reachability from the jail. Egress translation is
        // tracked for a future release.
        if (!cfg.networkPool6.empty()) {
          Ip6AllocPure::Network6 pool6;
          if (auto e = Ip6AllocPure::parseCidr6(cfg.networkPool6, pool6); !e.empty())
            ERR("network_pool6 '" << cfg.networkPool6 << "': " << e)
          Ip6AllocPure::Network6 allocPool6 = pool6;
          if (!PrivOpsClient::detectSocketPath().empty() && cfg.networkPool6UserBits > 0) {
            unsigned sub6 = pool6.prefixLen + cfg.networkPool6UserBits;
            if (sub6 > 120) {
              std::cerr << rang::fg::yellow
                        << "network_pool6 " << cfg.networkPool6 << " is too small to split per user"
                        << rang::style::reset << std::endl;
            } else {
              auto r6 = PerUserNetPure::composeIpv6(cfg.networkPool6, sub6, (uint32_t)::getuid());
              if (!r6.error.empty())
                ERR("network_pool6 per-user split: " << r6.error)
              if (auto e = Ip6AllocPure::parseCidr6(r6.cidr, allocPool6); !e.empty())
                ERR("network_pool6 per-user split '" << r6.cidr << "': " << e)
              LOG("network_pool6: uid " << ::getuid() << " allocates from " << r6.cidr)
            }
          }
          auto addr6 = NetworkLease6::allocateFor(leaseName, allocPool6);
          releaseLease6AtEnd.reset([leaseName]() {   // 1.1.51: armed at acquisition
            try { NetworkLease6::releaseFor(leaseName); } catch (...) {}
          });
          auto ip6Bare = Ip6AllocPure::formatIp6(addr6);
          auto ip6 = ip6Bare + "/" + std::to_string(pool6.prefixLen);
          RunNet::configureStaticIp6(bridgeAddrIface, ip6, jid, execInJail);
          LOG("bridge mode: auto-allocated IPv6 " << ip6
              << " on " << bridgeInfo.ifaceB)
        }

        // 0.8.0: SNAT auto-rule. Without this, packets from the jail
        // leave the host with a 10.66.0.x source addr that never
        // gets translated and replies can't be routed back.
        // We emit one nat rule per jail (scoped by jail's IP) into
        // the jail's existing pf anchor crate/<jailXname>; the
        // anchor is flushed at teardown by the existing destroyPfAnchor
        // RunAtEnd, so cleanup is automatic.
        //
        // 0.8.6: if network_interface is unset in crate.yml, fall
        // back to NetDetect::defaultIfaceCached() which parses
        // `route -4 get default`. Only auto-detect once per daemon
        // lifetime (cached). Operator can still override by
        // setting network_interface explicitly.
        std::string externalIface = cfg.networkInterface;
        if (externalIface.empty()) {
          externalIface = NetDetect::defaultIfaceCached();
          if (!externalIface.empty()) {
            LOG("auto-fw: network_interface not set in crate.yml; "
                "auto-detected default route via " << externalIface);
          }
        }
        if (!externalIface.empty()) {
          if (auto e = AutoFwPure::validateExternalIface(externalIface); !e.empty())
            ERR("network_interface '" << externalIface << "': " << e)
          if (auto e = AutoFwPure::validateRuleAddress(ipBare); !e.empty())
            ERR("auto-fw: jail IP failed validation: " << e)
          auto rule = AutoFwPure::formatSnatAnchorLine(externalIface, ipBare);

          // 1.1.83: no rdr lines here. 0.8.1 formatted one per
          // inbound-tcp/udp entry, and SpecPure has refused inbound-*
          // outside NAT mode since 1.1.71 — the loops never ran.

          // 0.8.2: detect firewall backend. pf preferred (matches
          // 0.8.0/0.8.1 behaviour). If only ipfw loaded, use the
          // ipfw NAT path. If neither, warn and skip.
          //
          // 0.8.7: operator can override via firewall_backend in
          // crate.yml — "pf"/"ipfw" forces that path, "none" skips
          // auto-fw entirely (operator owns pf/ipfw rules), ""
          // keeps the kldstat-based auto-detect.
          // 1.1.82: asked of the kernel, not of `kldstat -n` (its table
          // and "can't find file ipfw" in every run; a firewall compiled
          // into the kernel was missed).
          // 1.1.83: decided once, before the lease (autoFwBackend).
          const int pfStatus   = bridgeFwBackend == "pf"   ? 0 : 1;
          const int ipfwStatus = bridgeFwBackend == "ipfw" ? 0 : 1;

          if (cfg.firewallBackend == "none") {
            LOG("auto-fw: firewall_backend=none in crate.yml; "
                "skipping SNAT/rdr auto-rules per operator request")
          } else if (pfStatus == 0) {
            auto anchor = std::string("crate/") + jailXname;
            PfctlOps::warnIfCrateAnchorsMissing();   // 1.1.82: nat-anchor too
            try {
              pfReq.snatIp = ipBare;   // 1.1.122
              loadJailAnchor(anchor, rule);
              bridgePfTranslation = rule;   // 1.1.74: see its declaration
              LOG("auto-fw[pf]: rules added to anchor " << (cratedPfAnchor->empty() ? anchor : *cratedPfAnchor)
                  << " (" << ipBare << " -> " << externalIface << ")")
              // 1.1.38: flush the anchor at teardown. The comment above
              // always claimed destroyPfAnchor did this, but it was only
              // ever armed in the NAT branch — every bridge/auto run left
              // its crate/<name>_pid<pid> anchor (SNAT + rdr) behind for
              // good, and once the lease handed the IP to the next jail
              // the stale rdr forwarded the host port into it.
              if (!destroyPfAnchor) {
                destroyPfAnchor.reset([anchor, flushJailAnchor]() { flushJailAnchor(anchor); });
              }
            } catch (const std::exception &ex) {
              pfReq.snatIp.clear();   // 1.1.122: not in the anchor
              std::cerr << rang::fg::yellow
                        << "auto-fw[pf]: SNAT/rdr load failed: " << ex.what()
                        << " — outbound traffic may not work; configure pf manually"
                        << rang::style::reset << std::endl;
            }
          } else if (ipfwStatus == 0) {
            // 1.1.83: the shared NAT of NAT mode. 0.8.2 gave every jail
            // an instance of its own (`nat 30000+jid config if <ext>`)
            // with one rule, for what the jail sends; nothing handed
            // the answers back to it, and a second rule per jail could
            // not — with one_pass the first jail's would take every
            // inbound packet. The instance NAT mode shares has that one
            // inbound rule, counted by users (Ctx::FwUsers, or the
            // lease's nat_users under rootless); the jail adds its
            // outbound rule in a slot, as a NAT-mode jail does. Gone
            // with it: the redirect_port clauses (inbound-* is refused
            // outside NAT mode since 1.1.71) and the `nat … tcp from me
            // to me` hairpin, which sent the host's own loopback TCP
            // through the jail's NAT.
            try {
              Util::ensureIpfwNatIsLoaded();
              auto gw = RunNet::detectGateway();
              if (externalIface != gw.iface)
                std::cerr << rang::fg::yellow
                          << "auto-fw[ipfw]: network_interface is " << externalIface
                          << ", the host's default route leaves through " << gw.iface
                          << " — ipfw translates on " << gw.iface
                          << " (one NAT instance per host); for another interface use pf"
                          << rang::style::reset << std::endl;
              unsigned fwSlot = 0;
              int sharedMode = 0;
              if (rootlessNet) {
                if (fwLeaseSlot < 0)
                  ERR("no firewall slot in the lease")
                fwSlot = (unsigned)fwLeaseSlot;
                sharedMode = fwLeaseNatUsers == 1 ? 1 : 2;
              } else {
                std::unique_ptr<Ctx::FwSlots> fwSlots(Ctx::FwSlots::lock());
                fwSlot = fwSlots->allocate(::getpid(), RunNet::cratedFwSlots());   // 1.1.127
                fwSlots->unlock();
                releaseFwSlot.reset([]() {
                  std::unique_ptr<Ctx::FwSlots> fwSlots(Ctx::FwSlots::lock());
                  fwSlots->release(::getpid());
                  fwSlots->unlock();
                });
              }
              // 1.1.121: crated's set_jail_fw when it has it
              if (rootlessNet) {
                PrivOpsPure::SetJailFwReq fwReq;
                fwReq.jid = (unsigned)jid;
                fwReq.kind = "bridge";
                fwReq.jailIp = ipBare;
                fwByDaemon = RunNet::setJailFwPrivops(fwReq);
              }
              if (!fwByDaemon)
                ipfwAutoFwCleanup = RunNet::setupBridgeIpfwNat(ipBare, gw, fwSlot, sharedMode);
              LOG("auto-fw[ipfw]: " << ipBare << " -> " << gw.hostIP << " on " << gw.iface
                  << " (shared NAT, slot " << fwSlot << ")")
            } catch (const std::exception &ex) {
              // Under rootless this jail is counted among the users of
              // the shared NAT (its lease holds a slot): if it ran on
              // without having made the rule, the next NAT jail would be
              // told it is not the first and skip it too.
              if (rootlessNet)
                ERR("auto-fw[ipfw]: SNAT setup failed: " << ex.what())
              std::cerr << rang::fg::yellow
                        << "auto-fw[ipfw]: SNAT setup failed: " << ex.what()
                        << " — outbound traffic may not work"
                        << rang::style::reset << std::endl;
            }
          } else {
            std::cerr << rang::fg::yellow
                      << "auto-fw: neither pf nor ipfw is loaded (kldload pf, or ipfw_nat); "
                         "skipping the SNAT rules — outbound traffic from "
                      << ipBare << " will require manual firewall config"
                      << rang::style::reset << std::endl;
          }
        } else {
          std::cerr << rang::fg::yellow
                    << "auto-fw: network_interface unset in crate.yml AND "
                       "default-route auto-detection failed (no `route -4 get "
                       "default` interface line); skipping SNAT auto-rule — "
                       "outbound traffic from "
                    << ipBare << " will require operator-written pf/ipfw rules"
                    << rang::style::reset << std::endl;
        }
      } else {
        // No pool configured -- fall back to DHCP (pre-0.7.17 default).
        bridgeJailIp = RunNet::configureDhcp(bridgeAddrIface, jailPath, jid, jidStr, execInJail);   // 1.1.83
        bridgeAddressFromDhcp = true;
        LOG("bridge mode: DHCP (auto) on " << bridgeInfo.ifaceB)
      }
    }

    // IPv6 configuration
    if (optionNet->ip6Mode == Spec::NetOptDetails::Ip6Mode::Slaac) {
      RunNet::configureSlaac(bridgeAddrIface, jailPath, jid, jidStr, execInJail);
      LOG("bridge mode: IPv6 SLAAC on " << bridgeInfo.ifaceB)
    } else if (optionNet->ip6Mode == Spec::NetOptDetails::Ip6Mode::Static) {
      RunNet::configureStaticIp6(bridgeAddrIface, optionNet->staticIp6, jid, execInJail);
      LOG("bridge mode: static IPv6 " << optionNet->staticIp6 << " on " << bridgeInfo.ifaceB)
    }

    statusJailIp = bridgeJailIp;

    // 1.1.84: the `firewall:` policy is loaded below, once every
    // interface of the jail exists (loadFirewallPolicy). This branch
    // names its host-side interface and what the anchor already holds.
    if (spec.firewallPolicy) {
      policyIfaces.push_back(bridgeInfo.ifaceA);
      policyDhcp = policyDhcp || bridgeAddressFromDhcp;
      policyTranslation = bridgePfTranslation;
    }

  } else if (optionNet && optionNet->mode == Spec::NetOptDetails::Mode::Passthrough) {
    //
    // Passthrough mode: physical interface directly into jail
    //
    LOG("passthrough mode: using interface " << optionNet->passthroughIface)

    auto ptInfo = RunNet::passthroughInterface(jid, jidStr, optionNet->passthroughIface, execInJail);
    jailSideIface = ptInfo.iface;

    // CRITICAL: reclaim MUST happen before jail destruction
    // 1.1.82: by jid. The jail need not be named jailXname (a root-path
    // jail was named by its jid), so `ifconfig vtnet1 -vnet pt_pid4586`
    // failed and the exception cut the teardown short.
    // 1.1.83: armed before the MAC and the VLAN are set, not after.
    reclaimPassthroughAtEnd.reset([ptInfo, jidStr]() {
      RunNet::reclaimPassthroughInterface(ptInfo, jidStr);
    });

    // Static MAC
    if (optionNet->staticMac) {
      auto [macA, macB] = RunNet::generateStaticMac(nameComponent, ptInfo.iface);
      // For passthrough, there's only one interface — set MAC inside jail
      execInJail({CRATE_PATH_IFCONFIG, ptInfo.iface, "ether", macB},
        "set static MAC on passthrough interface");
      LOG("passthrough mode: static MAC " << macB)
    }

    // VLAN
    std::string ptAddrIface = ptInfo.iface;   // 1.1.82: the VLAN interface when there is one
    if (optionNet->vlanId >= 0) {
      ptAddrIface = RunNet::createVlanInJail(jid, ptInfo.iface, optionNet->vlanId, execInJail);
      jailSideIface = ptAddrIface;
      LOG("passthrough mode: VLAN " << optionNet->vlanId << " on " << ptInfo.iface << " (" << ptAddrIface << ")")
    }

    // Configure IP addressing
    if (optionNet->ipMode == Spec::NetOptDetails::IpMode::Dhcp) {
      RunNet::configureDhcp(ptAddrIface, jailPath, jid, jidStr, execInJail);
      LOG("passthrough mode: DHCP lease acquired on " << ptInfo.iface)
    } else if (optionNet->ipMode == Spec::NetOptDetails::IpMode::Static) {
      RunNet::configureStaticIp(ptAddrIface, optionNet->staticIp, optionNet->gateway, jid, execInJail);
      FsBeneath::copyIn("/etc/resolv.conf", jailPath, "/etc/resolv.conf", 0644);   // 1.1.76
      LOG("passthrough mode: static IP " << optionNet->staticIp)
    } else if (optionNet->ipMode != Spec::NetOptDetails::IpMode::None) {
      RunNet::configureDhcp(ptAddrIface, jailPath, jid, jidStr, execInJail);
      LOG("passthrough mode: DHCP (auto) on " << ptInfo.iface)
    }

    // IPv6 configuration
    if (optionNet->ip6Mode == Spec::NetOptDetails::Ip6Mode::Slaac) {
      RunNet::configureSlaac(ptAddrIface, jailPath, jid, jidStr, execInJail);
      LOG("passthrough mode: IPv6 SLAAC on " << ptInfo.iface)
    } else if (optionNet->ip6Mode == Spec::NetOptDetails::Ip6Mode::Static) {
      RunNet::configureStaticIp6(ptAddrIface, optionNet->staticIp6, jid, execInJail);
      LOG("passthrough mode: static IPv6 " << optionNet->staticIp6)
    }

  } else if (optionNet && optionNet->mode == Spec::NetOptDetails::Mode::Netgraph) {
    //
    // Netgraph mode: ng_bridge + eiface, alternative to if_bridge
    //
    LOG("netgraph mode: using interface " << optionNet->netgraphIface)
    // 1.1.82: said up front. It used to get as far as "ngctl: can't
    // create node: Operation not permitted".
    if (::geteuid() != 0)
      ERR("netgraph mode needs root: crated has no verb that builds netgraph nodes "
          "— run as root, or use mode: bridge")
    RunNet::ensureNetgraphModules();

    auto ngInfo = RunNet::createNetgraphInterface(jid, jidStr, optionNet->netgraphIface, jailXname, execInJail);
    jailSideIface = ngInfo.ngIface;
    // 1.1.74: armed at once — the static MAC and VLAN steps below can
    // throw, and the ng_bridge on the NIC's lower hook must not outlive us.
    destroyNetgraphAtEnd.reset([ngInfo]() {
      RunNet::destroyNetgraphInterface(ngInfo);
    });

    // Static MAC
    if (optionNet->staticMac) {
      auto [macA, macB] = RunNet::generateStaticMac(nameComponent, RunPure::staticMacKey("netgraph", -1));   // 1.1.82
      execInJail({CRATE_PATH_IFCONFIG, ngInfo.ngIface, "ether", macB},
        "set static MAC on netgraph eiface");
      LOG("netgraph mode: static MAC " << macB)
    }

    // VLAN
    std::string ngAddrIface = ngInfo.ngIface;   // 1.1.82: the VLAN interface when there is one
    if (optionNet->vlanId >= 0) {
      ngAddrIface = RunNet::createVlanInJail(jid, ngInfo.ngIface, optionNet->vlanId, execInJail);
      jailSideIface = ngAddrIface;
      LOG("netgraph mode: VLAN " << optionNet->vlanId << " (" << ngAddrIface << ")")
    }

    // Configure IP addressing
    if (optionNet->ipMode == Spec::NetOptDetails::IpMode::Dhcp) {
      RunNet::configureDhcp(ngAddrIface, jailPath, jid, jidStr, execInJail);
      LOG("netgraph mode: DHCP lease acquired on " << ngInfo.ngIface)
    } else if (optionNet->ipMode == Spec::NetOptDetails::IpMode::Static) {
      RunNet::configureStaticIp(ngAddrIface, optionNet->staticIp, optionNet->gateway, jid, execInJail);
      FsBeneath::copyIn("/etc/resolv.conf", jailPath, "/etc/resolv.conf", 0644);   // 1.1.76
      LOG("netgraph mode: static IP " << optionNet->staticIp)
    } else if (optionNet->ipMode != Spec::NetOptDetails::IpMode::None) {
      RunNet::configureDhcp(ngAddrIface, jailPath, jid, jidStr, execInJail);
      LOG("netgraph mode: DHCP (auto) on " << ngInfo.ngIface)
    }

    // IPv6 configuration
    if (optionNet->ip6Mode == Spec::NetOptDetails::Ip6Mode::Slaac) {
      RunNet::configureSlaac(ngAddrIface, jailPath, jid, jidStr, execInJail);
      LOG("netgraph mode: IPv6 SLAAC on " << ngInfo.ngIface)
    } else if (optionNet->ip6Mode == Spec::NetOptDetails::Ip6Mode::Static) {
      RunNet::configureStaticIp6(ngAddrIface, optionNet->staticIp6, jid, execInJail);
      LOG("netgraph mode: static IPv6 " << optionNet->staticIp6)
    }

  } else if (optionNet && (optionNet->allowOutbound() || optionNet->allowInbound())) {
    //
    // NAT mode (original behavior): epair + ipfw NAT
    //
    // 1.1.39 refused NAT mode under rootless (slots + sysctls lived in
    // root-owned files). 1.1.57: both come from crated through
    // acquire_fw_lease (taken above, right after the jail was created),
    // the host-side IPv6 address goes through set_iface_inet_addr and
    // the shared NAT rule is created by whoever the daemon says is first.
    // detect host's gateway
    auto gw = RunNet::detectGateway();
    gwIface = gw.iface; hostIP = gw.hostIP; hostLAN = gw.hostLAN;

    // IPv6 gateway detection: determine host's IPv6-capable interface
    if (optionNet->ipv6) {
      try {
        auto output6 = Util::execPipelineGetOutput(
          {{CRATE_PATH_NETSTAT, "-rn", "-f", "inet6"}, {CRATE_PATH_GREP, "^default"}, {CRATE_PATH_SED, "s| *| |"}},
          "determine host's IPv6 gateway interface");
        auto elts6 = Util::splitString(output6, " ");
        if (elts6.size() >= 4) {
          gwIface6 = Util::stripTrailingSpace(elts6[3]);
          LOG("IPv6 gateway interface: " << gwIface6)
        }
      } catch (...) {
        gwIface6 = gwIface;
        LOG("no IPv6 default route found, using IPv4 gateway interface: " << gwIface6)
      }
      auto ipv6addrs = Net::getIfaceIp6Addresses(gwIface6.empty() ? gwIface : gwIface6);
      for (auto &addr : ipv6addrs) {
        if (std::get<2>(addr) == "global") {
          hostIP6 = std::get<0>(addr);
          hostIP6Prefix = std::get<1>(addr);
          break;
        }
      }
      if (hostIP6.empty())
        LOG("warning: no global IPv6 address found on " << (gwIface6.empty() ? gwIface : gwIface6) << ", IPv6 pass-through may not work")
      else
        LOG("host IPv6 address: " << hostIP6 << "/" << hostIP6Prefix)
    }
    // 1.1.83: a host on local_unbound resolves through 127.0.0.1. Copied
    // into the jail that address is the jail itself, and the DNS rule
    // below was written for a packet that never leaves: the jail had no
    // DNS. It gets the resolvers unbound forwards to instead.
    // 1.1.121: RunNet::jailNameserver — crated picks the same one for the
    // DNS rule it composes (set_jail_fw)
    bool viaForwarder = false;
    auto nameserverIp = RunNet::jailNameserver(&viaForwarder);
    std::string jailResolvConf;
    if (optionNet->outboundDns && nameserverIp.empty()) {
      std::cerr << rang::fg::yellow
                << "net: this host resolves through " << Net::getNameserverIp() << ", which the jail cannot "
                   "reach, and /var/unbound/forward.conf names no IPv4 forwarder to use instead — the jail "
                   "will have no DNS. Put a reachable `nameserver` first in /etc/resolv.conf."
                << rang::style::reset << std::endl;
    } else if (optionNet->outboundDns && viaForwarder) {
      LOG("host resolver is local_unbound; the jail uses its forwarder " << nameserverIp)
      // the first one only: the rules below let the jail reach one resolver
      jailResolvConf = "nameserver " + nameserverIp + "\n";
    }

    if (optionNet->outboundDns) {
      if (jailResolvConf.empty())
        FsBeneath::copyIn("/etc/resolv.conf", jailPath, "/etc/resolv.conf", 0644);   // 1.1.76
      else
        FsBeneath::writeFile(jailPath, "/etc/resolv.conf", jailResolvConf);
    }

    auto epair = RunNet::createEpair(jid, jidStr, execInJail);
    jailSideIface = epair.ifaceB;
    // 1.1.83: armed here, not after the IPv6 set-up — a failure in it
    // (and every restart-policy retry of it) left the epair pair.
    destroyEpipeAtEnd.reset([ifaceA=epair.ifaceA]() {
      RunNet::destroyEpair(ifaceA);
    });

    // IPv6 pass-through networking
    std::string epipeIp6A, epipeIp6B;
    if (optionNet->ipv6) {
      // 1.1.44: one /126 per pair (RunPure::epairIp6); the old
      // 100+2*num layout shared a /126 between pairs n and n+1.
      epipeIp6A = RunPure::epairIp6(epair.num, 0);
      epipeIp6B = RunPure::epairIp6(epair.num, 1);

      execInJail({CRATE_PATH_IFCONFIG, "lo0", "inet6", "::1", "prefixlen", "128"}, "set up lo0 IPv6 in jail");
      RunNet::setInet6AddrPrivopsOrLocal(epair.ifaceA, epipeIp6A, 126);   // 1.1.57: privops-aware
      execInJail({CRATE_PATH_IFCONFIG, epair.ifaceB, "inet6", epipeIp6B, "prefixlen", "126"},
                 "set up IPv6 on jail-side epair");
      execInJail({CRATE_PATH_ROUTE, "-6", "add", "default", epipeIp6A}, "set IPv6 default route in jail");
      // 1.1.83: net.inet6.ip6.forwarding is a counted reference of the
      // lease taken above (root: RunNet::acquireForwardingRoot). It was
      // set here and put back to 0 at this run's end, under any other
      // IPv6 jail still running.
      LOG("IPv6 networking configured: " << epipeIp6A << " <-> " << epipeIp6B)
    }

    // enable firewall in jail
    appendFileInJail(STR(
        "firewall_enable=\"YES\""             << std::endl <<
        "firewall_type=\"open\""              << std::endl
      ),
      "/etc/rc.conf");

    // allocate firewall slot (§18). 1.1.57: rootless gets it from the
    // daemon's lease (taken above); root keeps the /var/run/crate file.
    unsigned fwSlot = 0;
    int sharedMode = 0;
    if (rootlessNet) {
      fwSlot = (unsigned)fwLeaseSlot;
      sharedMode = fwLeaseNatUsers == 1 ? 1 : 2;
    } else {
      std::unique_ptr<Ctx::FwSlots> fwSlots(Ctx::FwSlots::lock());
      fwSlot = fwSlots->allocate(::getpid(), RunNet::cratedFwSlots());   // 1.1.127
      fwSlots->unlock();
      releaseFwSlot.reset([]() {
        std::unique_ptr<Ctx::FwSlots> fwSlots(Ctx::FwSlots::lock());
        fwSlots->release(::getpid());
        fwSlots->unlock();
      });
    }

    {
      auto v6addr  = (optionNet->ipv6 && !epipeIp6B.empty()) ? epipeIp6B : std::string();
      auto v6iface = (optionNet->ipv6 && !epipeIp6B.empty()) ? (gwIface6.empty() ? gwIface : gwIface6) : std::string();
      // 1.1.83: the host's IPv6 LAN, for `outbound` without `lan`
      auto hostLan6 = (!v6addr.empty() && !hostIP6.empty())
                        ? hostIP6 + "/" + std::to_string(hostIP6Prefix) : std::string();
      // 1.1.121: crated composes the rules from what the run needs and
      // keeps them with the lease; a crated older than set_jail_fw (or
      // root without crated) gets the rules as before
      if (rootlessNet) {
        PrivOpsPure::SetJailFwReq fwReq;
        fwReq.jid = (unsigned)jid;
        fwReq.kind = "nat";
        fwReq.epair = epair.ifaceA;
        fwReq.inbound = IpfwJailPure::formatPortMaps(RunNet::inboundPortMaps(*optionNet));
        fwReq.outbound = optionNet->allowOutbound();
        fwReq.noWan = fwReq.outbound && !optionNet->outboundWan;   // 1.1.149
        fwReq.outDns = fwReq.outbound && optionNet->outboundDns;
        fwReq.outHost = fwReq.outbound && optionNet->outboundHost;
        fwReq.outLan = fwReq.outbound && optionNet->outboundLan;
        fwReq.ipv6 = !v6addr.empty();
        fwByDaemon = RunNet::setJailFwPrivops(fwReq);
        if (fwByDaemon)
          LOG("firewall rules: composed by crated (slot " << fwSlot << ")")
      }
      if (!fwByDaemon)
        destroyFirewallRulesAtEnd = RunNet::setupFirewallRules(spec, epair, gw, fwSlot, nameserverIp,
                                                               v6addr, v6iface, sharedMode, hostLan6);
      if (!v6addr.empty())
        LOG("IPv6 firewall rules configured for " << v6addr)
    }

    // 1.1.83: IPv6 beyond the host. The jail's address is unique-local
    // (RunPure::kNatUlaPrefix): the host answers it, nothing past the
    // host can. ipfw has no NAT66, so the translation is pf's — one nat
    // line and one rdr line per forwarded port in the jail's anchor,
    // next to the `firewall:` policy that is loaded below. Without pf
    // the jail is told what it has.
    std::string natPfTranslation;
    if (optionNet->ipv6 && !epipeIp6B.empty()) {
      const auto ext6 = gwIface6.empty() ? gwIface : gwIface6;
      const auto &backend = Config::get().firewallBackend;
      const std::string ulaNote = "net/ipv6: the jail's address " + epipeIp6B
        + " is unique-local — this host answers it, nothing beyond the host does";
      if (backend == "none") {
        LOG("net/ipv6: firewall_backend=none in crate.yml; no NAT66 for " << epipeIp6B)
      } else if (hostIP6.empty()) {
        std::cerr << rang::fg::yellow << ulaNote << " (no global IPv6 address on " << ext6
                  << " to translate it to)" << rang::style::reset << std::endl;
      } else if (backend == "ipfw" || !PfctlOps::present()) {
        std::cerr << rang::fg::yellow << ulaNote << ". crate translates it through pf: load pf with "
                  << "`nat-anchor \"crate/*\"` and `rdr-anchor \"crate/*\"` in /etc/pf.conf, or route "
                  << RunPure::kNatUlaPrefix << "::/48 to this host on your router"
                  << rang::style::reset << std::endl;
      } else {
        // 1.1.177: translated for where `outbound:` lets the jail go —
        // the WAN, the host's IPv6 LAN, or both. It was to anywhere with
        // `wan` and not at all with `lan` alone.
        std::string nat66To;
        const bool nat66 = AutoFwPure::nat66Dest(optionNet->allowOutbound() && optionNet->outboundWan,
                                                 optionNet->allowOutbound() && optionNet->outboundLan, nat66To);
        if (nat66)
          natPfTranslation += AutoFwPure::formatSnat6AnchorLine(
            ext6, epipeIp6B, hostIP6, nat66To, hostIP6 + "/" + std::to_string(hostIP6Prefix));
        for (const auto &[host, jail] : optionNet->inboundPortsTcp)
          natPfTranslation += AutoFwPure::formatRdr6AnchorLine("tcp", hostIP6, host.first, host.second,
                                                               epipeIp6B, jail.first, jail.second);
        for (const auto &[host, jail] : optionNet->inboundPortsUdp)
          natPfTranslation += AutoFwPure::formatRdr6AnchorLine("udp", hostIP6, host.first, host.second,
                                                               epipeIp6B, jail.first, jail.second);
        if (!natPfTranslation.empty()) {
          auto anchor = std::string("crate/") + jailXname;
          PfctlOps::warnIfCrateAnchorsMissing();
          // 1.1.38: warn when another crate anchor already forwards one
          // of our host ports — pf takes the first match, so the second
          // rdr never fires. Best-effort: listing anchors needs /dev/pf.
          // 1.1.122: under crated it refuses a forwarded port another jail
          // has (409); the listing would only print pfctl's EACCES
          if (!rootlessNet)
            warnOnRdrHostPortCollision(optionNet, anchor);
          try {
            // 1.1.122: crated finds the host's address and interface itself
            pfReq.nat66Epair = epair.ifaceA;
            pfReq.nat66Out = nat66;
            pfReq.nat66To = nat66 ? nat66To : std::string();   // 1.1.177
            pfReq.rdr6 = IpfwJailPure::formatPortMaps(RunNet::inboundPortMaps(*optionNet));
            loadJailAnchor(anchor, natPfTranslation);
            LOG("net/ipv6[pf]: " << epipeIp6B << " translated to " << hostIP6 << " on " << ext6)
            destroyPfAnchor.reset([anchor, flushJailAnchor]() { flushJailAnchor(anchor); });
          } catch (const std::exception &ex) {
            natPfTranslation.clear();
            pfReq.nat66Epair.clear();   // 1.1.122
            pfReq.nat66Out = false;
            pfReq.nat66To.clear();
            pfReq.rdr6.clear();
            std::cerr << rang::fg::yellow << "net/ipv6[pf]: the NAT66/rdr rules could not be loaded: "
                      << ex.what() << " — " << ulaNote << rang::style::reset << std::endl;
          }
        }
      }
    }

    // 1.1.84: the `firewall:` policy is loaded below (loadFirewallPolicy)
    if (spec.firewallPolicy) {
      policyIfaces.push_back(epair.ifaceA);
      policyTranslation = natPfTranslation;
    }
  }

  // Set up extra interfaces (multi-interface containers)
  if (optionNet && !optionNet->extraInterfaces.empty()) {
    for (size_t i = 0; i < optionNet->extraInterfaces.size(); i++) {
      auto &ex = optionNet->extraInterfaces[i];
      std::string extraIface; // jail-side interface for this extra

      if (ex.mode == Spec::NetOptDetails::Mode::Bridge) {
        // 1.1.24: validate the extra-interface bridge name like the
        // primary bridge path (run.cpp ~1081). Without this, ex.bridgeIface
        // flows straight into `ifconfig <bridge> addm <member>` — a
        // leading-'-' value is taken as an ifconfig option (argument
        // injection). The primary path validated; this loop did not.
        if (auto reason = BridgePure::validateBridgeName(ex.bridgeIface);
            !reason.empty())
          ERR("extra[" << i << "] bridge mode: " << reason
              << " (got '" << ex.bridgeIface << "')")
        RunNet::ensureBridgeModule();
        if (spec.firewallPolicy)   // 1.1.84: before the interface exists
          requireBridgePfil(ex.bridgeIface);
        auto bi = RunNet::createBridgeEpair(jid, jidStr, ex.bridgeIface, execInJail);
        extraIface = bi.ifaceB;
        // 1.1.84: an `extra:` interface was a way around the policy
        if (spec.firewallPolicy) {
          policyIfaces.push_back(bi.ifaceA);
          policyDhcp = policyDhcp || ex.ipMode == Spec::NetOptDetails::IpMode::Dhcp
                                  || ex.ipMode == Spec::NetOptDetails::IpMode::Auto;
        }
        if (ex.staticMac) {
          auto [macA, macB] = RunNet::generateStaticMac(nameComponent, RunPure::staticMacKey("bridge", (int)i));   // 1.1.82
          RunNet::setMacAddress(bi.ifaceA, macA);
          execInJail({CRATE_PATH_IFCONFIG, bi.ifaceB, "ether", macB}, "set static MAC on extra bridge epair");
        }
        if (ex.vlanId >= 0)   // 1.1.82: addressed below
          extraIface = RunNet::createVlanInJail(jid, bi.ifaceB, ex.vlanId, execInJail);
        destroyExtraInterfaces.emplace_back([bi]() { RunNet::destroyBridgeEpair(bi); });
        LOG("extra[" << i << "]: bridge " << ex.bridgeIface << " via " << bi.ifaceB)

      } else if (ex.mode == Spec::NetOptDetails::Mode::Passthrough) {
        auto pi = RunNet::passthroughInterface(jid, jidStr, ex.passthroughIface, execInJail);
        extraIface = pi.iface;
        if (ex.staticMac) {
          auto [macA, macB] = RunNet::generateStaticMac(nameComponent, pi.iface);
          execInJail({CRATE_PATH_IFCONFIG, pi.iface, "ether", macB}, "set static MAC on extra passthrough");
        }
        if (ex.vlanId >= 0)   // 1.1.82: addressed below
          extraIface = RunNet::createVlanInJail(jid, pi.iface, ex.vlanId, execInJail);
        destroyExtraInterfaces.emplace_back([pi, jidStr]() { RunNet::reclaimPassthroughInterface(pi, jidStr); });   // 1.1.82: by jid
        LOG("extra[" << i << "]: passthrough " << pi.iface)

      } else if (ex.mode == Spec::NetOptDetails::Mode::Netgraph) {
        if (::geteuid() != 0)   // 1.1.82
          ERR("extra[" << i << "]: netgraph mode needs root — run as root, or use mode: bridge")
        RunNet::ensureNetgraphModules();
        auto ni = RunNet::createNetgraphInterface(jid, jidStr, ex.netgraphIface, jailXname, execInJail);
        extraIface = ni.ngIface;
        destroyExtraInterfaces.emplace_back([ni]() { RunNet::destroyNetgraphInterface(ni); });   // 1.1.74: at once
        if (ex.staticMac) {
          auto [macA, macB] = RunNet::generateStaticMac(nameComponent, RunPure::staticMacKey("netgraph", (int)i));   // 1.1.82
          execInJail({CRATE_PATH_IFCONFIG, ni.ngIface, "ether", macB}, "set static MAC on extra netgraph");
        }
        if (ex.vlanId >= 0)   // 1.1.82: addressed below
          extraIface = RunNet::createVlanInJail(jid, ni.ngIface, ex.vlanId, execInJail);
        LOG("extra[" << i << "]: netgraph via " << ni.ngIface)
      }

      // Configure IPv4
      if (ex.ipMode == Spec::NetOptDetails::IpMode::Dhcp) {
        RunNet::configureDhcp(extraIface, jailPath, jid, jidStr, execInJail);
      } else if (ex.ipMode == Spec::NetOptDetails::IpMode::Static) {
        RunNet::configureStaticIp(extraIface, ex.staticIp, ex.gateway, jid, execInJail);
      } else if (ex.ipMode != Spec::NetOptDetails::IpMode::None) {
        RunNet::configureDhcp(extraIface, jailPath, jid, jidStr, execInJail);
      }

      // Configure IPv6
      if (ex.ip6Mode == Spec::NetOptDetails::Ip6Mode::Slaac) {
        RunNet::configureSlaac(extraIface, jailPath, jid, jidStr, execInJail);
      } else if (ex.ip6Mode == Spec::NetOptDetails::Ip6Mode::Static) {
        RunNet::configureStaticIp6(extraIface, ex.staticIp6, jid, execInJail);
      }
    }
  }

  // 1.1.84: the `firewall:` policy, on every host-side interface the
  // jail has. Nothing of the spec has run in the jail yet. A policy that
  // cannot be loaded stops the run in every mode (1.1.74 did so for NAT
  // mode; a bridge jail went on with a yellow line and no policy).
  if (spec.firewallPolicy && !policyIfaces.empty()) {
    auto composed = PfctlOps::composeContainerPolicy(spec, jailXname, policyIfaces, policyDhcp);
    if (!composed.anchor.empty() && !composed.rulesText.empty()) {
      try {
        // translation first: pf wants nat/rdr before the filter rules,
        // and a load replaces whatever the anchor held (1.1.74)
        // 1.1.122: the policy's values for set_jail_pf
        auto csv = [](const auto &items) {
          std::string out;
          for (const auto &it : items) {
            std::ostringstream one;
            one << it;
            out += (out.empty() ? "" : ",") + one.str();
          }
          return out;
        };
        pfReq.ifaces = csv(policyIfaces);
        pfReq.blockIp = csv(spec.firewallPolicy->blockIp);
        pfReq.allowTcp = csv(spec.firewallPolicy->allowTcp);
        pfReq.allowUdp = csv(spec.firewallPolicy->allowUdp);
        pfReq.policyDefault = spec.firewallPolicy->defaultPolicy;
        pfReq.dhcp = policyDhcp;
        loadJailAnchor(composed.anchor, policyTranslation + composed.rulesText);
      } catch (const std::exception &e) {
        ERR("firewall: the spec's policy needs pf (kldload pf, and `anchor \"crate/*\"` in "
            "pf.conf) and could not be loaded: " << e.what())
      }
      std::string on;
      for (auto &ifn : policyIfaces) on += (on.empty() ? "" : ", ") + ifn;
      LOG("pf anchor '" << (cratedPfAnchor->empty() ? composed.anchor : *cratedPfAnchor) << "': firewall policy on " << on)
      if (!destroyPfAnchor) {
        auto anchorName = composed.anchor;
        destroyPfAnchor.reset([anchorName, flushJailAnchor]() { flushJailAnchor(anchorName); });
      }
    }
  }

  // disable services that normally start by default
  if (optionInitializeRc)
    appendFileInJail(STR(
        "sendmail_enable=\"NO\""         << std::endl <<
        "cron_enable=\"NO\""             << std::endl
      ),
      "/etc/rc.conf");

  // rc-initialization
  if (optionInitializeRc)
    execInJail({"/bin/sh", "/etc/rc"}, "exec.start");
  else if (isNatMode && spec.optionExists("net"))
    execInJail({"/bin/sh", "-c", "service ipfw start > /dev/null 2>&1"}, "start firewall in jail");

  // 1.1.65: every network mode has set the jail up by here (NAT: epair +
  // ipfw; bridge/passthrough/netgraph: the interface, address, pf
  // anchor). The IP is the bridge-family address when one is known.
  {
    if (statusJailIp.empty() && optionNet && !optionNet->staticIp.empty())
      statusJailIp = optionNet->staticIp.substr(0, optionNet->staticIp.find('/'));
    std::vector<StatusPure::Field> f = {StatusPure::str("mode", spec.optionExists("net") ? netModeName(optionNet) : "none")};
    if (!statusJailIp.empty()) f.push_back(StatusPure::str("ip", statusJailIp));
    status.emit(StatusPure::kNetReady, f);
  }

  // add user to jail
  RunJail::createUserInJail(spec, jailPath, jid, user, homeDir, myuid, mygid, execInJail, runScript, args.logProgress);

  // 1.1.64: the account the command runs as (run/user). The mirrored
  // operator is what createUserInJail just made; root is root; any other
  // name must exist in the jail's passwd — a package's account, one
  // `crate create` added, or one made here (warm templates and crates
  // from before 1.1.64 have none).
  const RunPure::RunUser runUser = RunPure::effectiveRunUser(spec.runUser, user, (unsigned)myuid);
  auto readJailPasswd = [&]() {
    std::ifstream f(J("/etc/master.passwd"), std::ios::binary);
    std::ostringstream ss; ss << f.rdbuf();
    return ss.str();
  };
  PasswdPure::User runUserPw;   // 1.1.71: its jail home, for the X cookie
  if (RunPure::runUserNeedsAccount(runUser)) {
    if (!PasswdPure::lookupUser(readJailPasswd(), runUser.name, runUserPw)) {
      LOG("run/user: creating the account '" << runUser.name << "' in the jail")
      // 1.1.77: /home as a real directory first. Without one, pw(8) of
      // FreeBSD 13 and older makes /usr/home and a symlink /home ->
      // usr/home, and the host then refuses every share or tmpfs under
      // the user's home (FsBeneath follows no symlink in the tree).
      if (!FsBeneath::exists(jailPath, "/home"))
        FsBeneath::mkdirs(jailPath, "/home", 0755);
      execInJail({"/usr/sbin/pw", "useradd", runUser.name, "-m", "-s", "/bin/sh", "-c", "crate run/user"},
                 "create the run/user account in jail");
      if (!PasswdPure::lookupUser(readJailPasswd(), runUser.name, runUserPw))
        runUserPw = PasswdPure::User{};
    }
  }
  LOG("run/user: the command runs as '" << runUser.name << "'"
      << (runUser.root ? " (root inside the jail, run/user: root)"
          : runUser.dedicated ? " (operator is root: dedicated unprivileged account)"
          : runUser.mirrored ? " (the operator's mirrored account)" : ""))

  // share directories if requested (1.1.63: `:ro` -> MNT_RDONLY)
  for (auto &dirShare : spec.dirsShare) {
    const auto dirJail = Util::pathSubstituteVarsInPath(dirShare.jail);
    const auto dirHost = Util::pathSubstituteVarsInPath(dirShare.host);
    Util::safePath(J(dirJail), jailPath, "shared directory (jail side)");
    if (!Util::Fs::dirExists(dirHost))
      ERR("shared directory '" << dirHost << "' doesn't exist on the host, can't run the app")
    FsBeneath::mkdirs(jailPath, dirJail, 0755);   // 1.1.77: no symlink in the tree followed
    mount(new Mount("nullfs", J(dirJail), dirHost, MNT_IGNORE | (dirShare.readOnly ? MNT_RDONLY : 0)));
    if (dirShare.readOnly)
      LOG("dirs/share: " << dirHost << " -> " << dirJail << " read-only")
  }

  // share files if requested
  // 1.1.77: the jail's side through FsBeneath. By path, link(2), copy,
  // unlink and touch followed a symlink in the tree: a link at the jail
  // file sent the host's own file (a hard link or a copy) to fileHost,
  // and a symlinked directory put the hard link or the touched mount
  // target into a host directory.
  for (auto &fileShare : spec.filesShare) {
    const auto fileJail = Util::pathSubstituteVarsInPath(fileShare.jail);
    const auto fileHost = Util::pathSubstituteVarsInPath(fileShare.host);
    Util::safePath(J(fileJail), jailPath, "shared file (jail side)");
    SharePure::FileShareInputs inp{
      Util::Fs::fileExists(fileHost),
      FsBeneath::exists(jailPath, fileJail),
      Util::Fs::deviceOfNearestExisting(fileHost) == FsBeneath::parentDevice(jailPath, fileJail),
    };
    switch (SharePure::chooseFileStrategy(inp)) {
      case SharePure::FileStrategy::Error:
        ERR("none of the files in a file-share exists: fileHost=" << fileHost << " fileJail=" << fileJail)
      case SharePure::FileStrategy::HardLinkHostToJail:
        FsBeneath::unlink(jailPath, fileJail);
        FsBeneath::linkIn(fileHost, jailPath, fileJail);
        break;
      case SharePure::FileStrategy::HardLinkHostToJailNew:
        FsBeneath::linkIn(fileHost, jailPath, fileJail);
        break;
      case SharePure::FileStrategy::HardLinkJailToHost:
        FsBeneath::linkOut(jailPath, fileJail, fileHost);
        break;
      case SharePure::FileStrategy::CopyJailToHostThenBind:
        FsBeneath::copyOut(jailPath, fileJail, fileHost);
        // fall through into NullfsBindHostToJail
        [[fallthrough]];
      case SharePure::FileStrategy::NullfsBindHostToJail:
        if (FsBeneath::exists(jailPath, fileJail))
          FsBeneath::unlink(jailPath, fileJail);
        FsBeneath::touch(jailPath, fileJail, 0644);
        mount(new Mount("nullfs", J(fileJail), fileHost, MNT_IGNORE));
        LOG("file-share: cross-device path '" << fileHost << "' bound onto '" << J(fileJail) << "' via nullfs")
        break;
    }
  }

  // 1.1.63: tmpfs mounts (`tmpfs:`), after the shares so a tmpfs listed
  // above a share is what the spec asked for (crate validate warns).
  // (1.1.70: the ones over the GUI socket dirs went in before setupX11.)
  for (auto &t : spec.tmpfs) {
    const auto p = Util::pathSubstituteVarsInPath(t.path);
    if (!MountsPure::tmpfsMountedBeforeGui(p))
      mountSpecTmpfs(t, p);
  }
  status.emit(StatusPure::kMountsReady);

  // 1.1.78: the X server this run started (gui nested / headless / gpu)
  // wants a cookie now; put it in the jail for the user the command runs
  // as. Here: after the tmpfs mounts (one over /var/run would hide it),
  // before the services and hooks that may want the display.
  if (!ownXCookieFile.empty()) {
    const bool chownIt = !runUser.root && (runUser.mirrored || runUserPw.uid != 0);
    const auto inJail = RunGui::installOwnXCookie(
        jailPath, ownXCookieFile,
        chownIt ? (runUser.mirrored ? myuid : (uid_t)runUserPw.uid) : (uid_t)-1,
        chownIt ? (runUser.mirrored ? mygid : (gid_t)runUserPw.gid) : (gid_t)-1);
    setJailEnv("XAUTHORITY", inJail);
    LOG("gui: the X server's cookie is in the jail at " << inJail)
  }
  // 1.1.78: the jail's XDG_RUNTIME_DIR (the shared Wayland / PipeWire
  // flow made /tmp/wayland 0700 as whoever crate runs as) belongs to the
  // user the command runs as — under a root `crate run` the run/user
  // could not enter it. Best effort: a rootless crate cannot give it to
  // a user that is not the operator.
  if (!runUser.root && !runUser.mirrored && runUserPw.uid != 0) {
    try {
      if (FsBeneath::isDirectory(jailPath, "/tmp/wayland"))
        FsBeneath::chown(jailPath, "/tmp/wayland", (uid_t)runUserPw.uid, (gid_t)runUserPw.gid);
    } catch (const std::exception &e) {
      LOG("gui: /tmp/wayland stays with the operator (" << e.what() << ")")
    }
  }

  // Socket proxying (§15)
  RunAtEnd destroySocatProxies = RunServices::setupSocketProxy(spec, jailPath, args.logProgress);
  // Also bring the shared sockets in (setupSocketProxy checked the paths)
  // 1.1.81: as a mounted directory and a symlink
  // (RunGui::bindHostSocketAtSamePath). This mounted the socket over an
  // empty file, which nullfs refuses: a spec with socket_proxy/share
  // never started ("nmount … failed: Invalid argument").
  auto sharedSocketDirs = std::make_shared<std::vector<RunAtEnd>>();
  RunAtEnd removeSharedSocketDirs([sharedSocketDirs]() { sharedSocketDirs->clear(); });
  if (spec.socketProxy) {
    for (auto &sockPath : spec.socketProxy->share)
      sharedSocketDirs->push_back(RunGui::bindHostSocketAtSamePath(jailPath, mounts, sockPath));
  }

  // DNS filtering (§4)
  RunServices::setupDnsFilter(spec, jailPath, execInJail, args.logProgress);   // 1.1.108: starts unbound

  // D-Bus isolation (§13)
  RunGui::setupDbus(spec, jailPath, setJailEnv, args.logProgress);

  // Managed services (§14)
  RunServices::setupManagedServices(spec, jailPath, execInJail, args.logProgress);

  // Cron jobs (§25): generate crontab and enable cron inside the container
  if (!spec.cronJobs.empty()) {
    // 1.1.51: one crontab PER USER. All jobs used to land in the first
    // job's user's crontab and a later `user:` was silently ignored.
    std::map<std::string, std::vector<const Spec::CronJob*>> byUser;
    for (auto &job : spec.cronJobs) {
      // 1.1.27: an explicit `user: ""` in the spec used to reach
      // `/var/cron/tabs/` (a directory) — apply the documented default.
      std::string u = job.user.empty() ? "root" : job.user;
      // 1.1.22: the user is a spec field that flows into a root-run file
      // path AND a `sh -c` string below — validate it as a username.
      if (auto e = RunPure::validateCronUser(u); !e.empty())
        ERR("cron/user rejected: " << e)
      byUser[u].push_back(&job);
    }
    for (auto &kv : byUser) {
      const std::string &cronUser = kv.first;
      std::ostringstream crontab;
      crontab << "# Generated by crate\n";
      crontab << "SHELL=/bin/sh\n";
      crontab << "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin\n";
      for (auto *job : kv.second)
        crontab << job->schedule << "\t" << job->command << std::endl;
      writeFileInJail(crontab.str(), STR("/var/cron/tabs/" << cronUser));
      // Ensure correct ownership and permissions (cron requires 0600).
      // 1.1.75: inside the jail — this was `chroot <tree> /bin/sh` as host
      // root (EPERM under rootless; the jail's own sh and chmod as host root).
      execInJail({CRATE_PATH_CHMOD, "0600", STR("/var/cron/tabs/" << cronUser)}, "set crontab permissions");
    }
    // Enable cron in rc.conf
    appendFileInJail("cron_enable=\"YES\"\n", "/etc/rc.conf");
    LOG("cron: " << spec.cronJobs.size() << " jobs configured for " << byUser.size() << " user(s)")
  }

  // Init scripts (§26): run only on first start, skip on subsequent runs.
  // Uses a marker file to track whether init has already been performed.
  {
    const char *initMarker = "/.crate-initialized";
    if (!spec.scripts.empty() && spec.scripts.count("init") && !FsBeneath::exists(jailPath, initMarker)) {
      LOG("running init scripts (first start)")
      runScript("init");
      writeFileInJail("", initMarker);
      LOG("init scripts completed, marker created")
    }
  }

  // start services
  RunServices::startServices(spec, execInJail, runScript);
  status.emit(StatusPure::kServicesStarted);

  // Healthcheck: wait for container to become healthy after services start (§20)
  // 1.1.106: as the run user, like the monitor below (was `user`, the operator).
  int hcStartVerdict = -1;
  if (spec.healthcheck) {
    LOG("waiting for healthcheck to pass (as '" << runUser.name << "')")
    if (!waitForHealthy(jidStr, runUser.name, *spec.healthcheck, args.logProgress)) {
      std::cerr << rang::fg::red << "container failed healthcheck — proceeding anyway"
                << rang::style::reset << std::endl;
      status.emit(StatusPure::kUnhealthy);
      hcStartVerdict = 0;
    } else {
      status.emit(StatusPure::kHealthy);
      hcStartVerdict = 1;
    }
  }

  // 1.1.65: run/timeout — timeout(1) in front of the command (TERM at the
  // deadline, KILL kRunTimeoutKillAfter seconds later); exit 124 is then
  // "timed out" rather than the program's own code, unless it came before
  // the deadline (1.1.158).
  const auto timeoutPrefix = RunPure::runTimeoutPrefix(spec.runTimeoutSec);
  if (spec.runTimeoutSec)
    LOG("run/timeout: the command is limited to " << spec.runTimeoutSec << " s")

  // copy X11 authentication files into the user's home directory in jail
  RunGui::copyX11Auth(spec, jailPath, homeDir, myuid, mygid);

  // 1.1.71: ... and into the run user's, when that is not who the copies
  // above were made for: under a root `crate run` setupX11's auto flow and
  // copyX11Auth both write the jail's /root (0600 root in a 0700 /root),
  // so a dedicated or named run/user had no cookie. The /root copies are
  // moved; a symlink at the destination is removed, never written through.
  // 1.1.76: both ends through FsBeneath. fileExists / copy_file followed
  // a /root/.Xauthority -> /etc/master.passwd that the jail's root (rc, a
  // service, a saved rootfs) left there and copied the HOST file to the
  // run user; chown / chmod after the copy followed links as well. Now a
  // symlink anywhere on either path stops the move with a warning.
  // 1.1.78: not when this run started its own X server — no host cookie
  // was copied then, and a .Xauthority the image carries in /root must
  // not replace the XAUTHORITY of installOwnXCookie above.
  if (const auto cookieHome = RunPure::runUserCookieHome(runUser, runUserPw.home);
      ownXCookieFile.empty() && !cookieHome.empty()) {
    for (const char *file : {".Xauthority", ".ICEauthority"}) {
      const auto srcRel = STR("/root/" << file);
      const auto inJail = STR(cookieHome << "/" << file);
      try {
        if (!FsBeneath::exists(jailPath, srcRel)) continue;
        if (!FsBeneath::isDirectory(jailPath, cookieHome)) break;
        FsBeneath::copyWithin(jailPath, srcRel, inJail, 0600, runUserPw.uid, runUserPw.gid);
        FsBeneath::unlink(jailPath, srcRel);
      } catch (const std::exception &e) {
        std::cerr << rang::fg::yellow << "run/user: " << file << " not copied into " << cookieHome
                  << " (" << e.what() << ")" << rang::style::reset << std::endl;
        continue;
      }
      if (std::string(file) == ".Xauthority")
        setJailEnv("XAUTHORITY", inJail);   // later wins in env(1); quoted by setJailEnv (1.1.78)
      LOG("run/user: " << file << " moved into " << cookieHome << " for '" << runUser.name << "'")
    }
  }

  // Clipboard proxy daemon (§12)
  RunAtEnd killClipboardProxy = RunGui::setupClipboard(spec, jailXname, jidStr, args.logProgress);

  // gui.mode: compositor — launch a Wayland compositor inside the jail
  // (post-jail: needs jid; runs before the jail command so XDG_RUNTIME_DIR
  // / WAYLAND_DISPLAY are set in jailEnv below and the compositor socket
  // exists when the command connects).
  RunAtEnd killCompositorAtEnd =
    RunGui::setupCompositor(spec, jailPath, jailXname, jidStr, mounts, setJailEnv, args.logProgress);

  // 1.1.111: the console log — <logs>/<container>/console.log (a rootless
  // run: /var/run/crate/<uid>/logs/<container>/console.log). The
  // command's output goes there on its way to the terminal (ConsoleLog::
  // Capture); a detached run's went to /dev/null and nowhere else.
  std::unique_ptr<ConsoleLog::Writer> consoleLog;
  if (ConsoleLogPure::validateContainer(nameComponent).empty()) {
    const auto logPath = ::geteuid() == 0
      ? ConsoleLogPure::containerLogPath(Config::get().logs, nameComponent)
      : ConsoleLogPure::rootlessLogPath((uint32_t)::getuid(), nameComponent);
    consoleLog = std::make_unique<ConsoleLog::Writer>(logPath);
    consoleLog->write(ConsoleLogPure::startMarker(::time(nullptr), nameComponent,
                                                  warmBase ? "--warm-base " + args.runWarmBase : args.runCrateFile,
                                                  jid, (long)::getpid()));
    LOG("console log: " << logPath)
  }
  double commandTook = 0;   // 1.1.158: seconds, for runTimedOut
  auto runInJailLogged = [&](const std::vector<std::string> &argv, const std::string &what) {
    const auto since = std::chrono::steady_clock::now();
    auto took = [&since]() {
      return std::chrono::duration<double>(std::chrono::steady_clock::now() - since).count();
    };
    if (!consoleLog) {
      int st = JailExec::execInJail(jid, argv, runUser.name, what);
      commandTook = took();
      return st;
    }
    ConsoleLog::Capture capture(consoleLog.get());
    int st = JailExec::execInJailStdio(jid, argv, runUser.name, what,
                                       capture.in(), capture.out(), capture.err(), capture.pty());
    commandTook = took();
    capture.finish();
    return st;
  };

  // run the process
  runScript("run:before-execute");
  int returnCode = 0;
  std::string exitReason = "exited normally";
  // 1.1.174: the kernel's lines about processes it killed in this jail
  // so far — none of them is about this command
  const size_t kernelKillsBefore = RunJail::kernelKillsNow(jid);
  bool timedOut = false;
  if (!spec.runCmdExecutable.empty()) {
    LOG("running the command in jail: env=" << jailEnv)
    std::string prefix;
    for (auto &p : timeoutPrefix) prefix += p + " ";
    auto innerCmd = STR(prefix << "/usr/bin/env " << jailEnv
                        << (spec.optionExists("dbg-ktrace") ? " /usr/bin/ktrace" : "")
                        << " " << Util::shellQuote(spec.runCmdExecutable) << spec.runCmdArgs << argsToString(argc, argv));
    status.emit(StatusPure::kExecStarted, {StatusPure::str("user", runUser.name),
                                           StatusPure::str("command", spec.runCmdExecutable)});
    int st = runInJailLogged({"/bin/sh", "-c", innerCmd}, "run command in jail");
    returnCode = RunPure::exitCodeOfWait(st);   // 1.1.158: 128+N after a signal
    timedOut = WIFEXITED(st) && RunPure::runTimedOut(spec.runTimeoutSec, returnCode, commandTook);
    // 0.8.28: say why the command ended, beside its exit code.
    // 1.1.174: as far as it can be shown (RunJail::diagnoseExitReason).
    if (timedOut) {
      exitReason = STR("timed out after " << spec.runTimeoutSec << " s (run/timeout)");
      std::cerr << rang::fg::yellow << "run/timeout: the command was killed after "
                << spec.runTimeoutSec << " s" << rang::style::reset << std::endl;
    } else if (returnCode != 0) {
      exitReason = RunJail::diagnoseExitReason(jid, st, kernelKillsBefore);
      LOG("command has finished in jail: returnCode=" << returnCode << " (" << exitReason << ")")
    } else {
      LOG("command has finished in jail: returnCode=" << returnCode)
    }
  } else {
    LOG("this is a service-only crate, install and run the command that exits on Ctrl-C")
    auto cmdFile = "/run.sh";
    writeFileInJail(STR(
        "#!/bin/sh"                                                 << std::endl <<
        ""                                                          << std::endl <<
        "trap onSIGINT 2"                                           << std::endl <<
        ""                                                          << std::endl <<
        "onSIGINT()"                                                << std::endl <<
        "{"                                                         << std::endl <<
        "  echo \"Caught signal SIGINT ... exiting\""               << std::endl <<
        "  exit 0"                                                  << std::endl <<
        "}"                                                         << std::endl <<
        ""                                                          << std::endl <<
        "echo \"Running the services: " << spec.runServices << "\"" << std::endl <<
        "echo \"Waiting for Ctrl-C to exit ...\""                   << std::endl <<
        "/bin/sleep 1000000000"                                     << std::endl
      ),
      cmdFile
    );
    // 1.1.64: readable by whoever run/user resolved to (root-owned 0555
    // when it is not the mirrored operator)
    if (runUser.mirrored) {
      FsBeneath::chown(jailPath, cmdFile, myuid, mygid);
      FsBeneath::chmod(jailPath, cmdFile, 0500);
    } else {
      FsBeneath::chmod(jailPath, cmdFile, 0555);
    }

    // Start background healthcheck monitor for service-only crates (§20)
    std::atomic<bool> hcStopFlag{false};
    std::thread hcThread;
    // 1.1.51: a joinable std::thread being destroyed on an exception
    // (execInJail can throw) called std::terminate and skipped every
    // RunAtEnd; this guard stops and joins it on any exit path.
    struct HcGuard {
      std::atomic<bool> &flag; std::thread &t;
      ~HcGuard() { flag.store(true); if (t.joinable()) t.join(); }
    } hcGuard{hcStopFlag, hcThread};
    if (spec.healthcheck) {
      LOG("starting background healthcheck monitor")
      hcThread = std::thread(healthcheckMonitorLoop, jidStr, runUser.name, *spec.healthcheck, args.logProgress,
                             std::ref(hcStopFlag), &status, hcStartVerdict);
    }
    {
      std::vector<std::string> cmd = timeoutPrefix;
      cmd.push_back(cmdFile);
      status.emit(StatusPure::kExecStarted, {StatusPure::str("user", runUser.name),
                                             StatusPure::str("command", cmdFile)});
      int st = runInJailLogged(cmd, "run service command in jail");
      returnCode = RunPure::exitCodeOfWait(st);   // 1.1.158: 128+N after a signal
      timedOut = WIFEXITED(st) && RunPure::runTimedOut(spec.runTimeoutSec, returnCode, commandTook);
      // 0.8.28: the same reason as for a command above
      if (timedOut) {
        exitReason = STR("timed out after " << spec.runTimeoutSec << " s (run/timeout)");
        LOG("run/timeout: the service-only container reached its time limit")
      } else if (returnCode != 0) {
        exitReason = RunJail::diagnoseExitReason(jid, st, kernelKillsBefore);
        LOG("service command has finished in jail: returnCode=" << returnCode
            << " (" << exitReason << ")")
      }
    }
    // Stop healthcheck monitor
    if (hcThread.joinable()) {
      hcStopFlag.store(true);
      hcThread.join();
    }
  }

  // Check if interrupted by signal
  if (g_signalReceived != 0) {
    LOG("interrupted by signal " << g_signalReceived << ", skipping post-exec, cleaning up")
    returnCode = 128 + g_signalReceived;
    exitReason = STR("interrupted by signal " << g_signalReceived);
    if (run) run->signal = g_signalReceived;   // 1.1.159
  }
  if (consoleLog)   // 1.1.111
    consoleLog->write(ConsoleLogPure::endMarker(::time(nullptr), nameComponent, returnCode, exitReason));
  status.emit(StatusPure::kExited, {StatusPure::num("code", returnCode),
                                    StatusPure::str("reason", exitReason),
                                    StatusPure::boolean("timed_out", timedOut)});
  if (g_signalReceived == 0) {
    runScript("run:after-execute");

    // stop managed services in reverse order (§14)
    RunServices::stopManagedServices(spec, execInJail, args.logProgress);

    // stop services
    RunServices::stopServices(spec, execInJail);

    if (spec.optionExists("dbg-ktrace"))
      FsBeneath::copyOut(jailPath, STR(homeDir << "/ktrace.out"), "ktrace.out");   // 1.1.76

    if (optionInitializeRc)
      execInJail({"/bin/sh", "/etc/rc.shutdown"}, "exec.stop");

    runScript("run:end");
  }

  // release resources (order matters — reverse of creation)
  killClipboardProxy.doNow();
  // Stop the in-jail compositor (+ wayvnc) and drop its registry entry
  // BEFORE destroyJail/unmounts, so the processes are gone before their
  // jail and the bound seatd socket disappear (mirrors the other GUI
  // helpers, which are explicitly torn down here rather than at scope
  // exit).
  killCompositorAtEnd.doNow();
  if (!spec.limits.empty())
    removeRctlRules.doNow();
  if (!spec.zfsDatasets.empty())
    detachZfsDatasets.doNow();
  // Passthrough: reclaim physical NIC BEFORE jail destruction (or NIC is lost until reboot)
  if (optionNet && optionNet->mode == Spec::NetOptDetails::Mode::Passthrough)
    reclaimPassthroughAtEnd.doNow();
  // Reclaim extra passthrough interfaces before jail destruction (reverse order)
  for (auto it = destroyExtraInterfaces.rbegin(); it != destroyExtraInterfaces.rend(); ++it)
    it->doNow();
  destroyExtraInterfaces.clear();
  destroyJail.doNow();
  killXephyrAtEnd.doNow();
  destroySocatProxies.doNow();
  for (auto &m : mounts)
    m->unmount();
  if (optionNet && optionNet->mode == Spec::NetOptDetails::Mode::Bridge) {
    destroyPfAnchor.doNow();
    destroyBridgeEpairAtEnd.doNow();
    destroyAutoBridgeAtEnd.doNow();   // 1.1.51
  } else if (optionNet && optionNet->mode == Spec::NetOptDetails::Mode::Passthrough) {
    destroyPfAnchor.doNow();
    // reclaimPassthroughAtEnd already done above (before jail destroy)
  } else if (optionNet && optionNet->mode == Spec::NetOptDetails::Mode::Netgraph) {
    destroyPfAnchor.doNow();
    destroyNetgraphAtEnd.doNow();
  } else if (optionNet && (optionNet->allowOutbound() || optionNet->allowInbound())) {
    destroyPfAnchor.doNow();
    destroyFirewallRulesAtEnd.doNow();
    destroyEpipeAtEnd.doNow();
    releaseFwSlot.doNow();
    releaseFwLeaseAtEnd.doNow();   // 1.1.57
  }
  removeMacRules.doNow();
  removeUnionUpper.doNow();   // 1.1.110: after the overlay is unmounted
  destroyJailDir.doNow();

  // done
  outReturnCode = returnCode;
  LOG("'run' command has succeeded")
  return true;
}
