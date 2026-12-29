// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// crated — REST API daemon for remote container management.
// Listens on Unix socket (local) and TCP/TLS (remote).
// Delegates operations to libcrate.

#include "config.h"
#include "server.h"
#include "ws_console.h"
#include "control_socket.h"
#include "privops_handlers.h"
#include "privops_listener.h"

#include "../lib/jid_owner_registry.h"
#include "../lib/iface_owner_registry.h"   // 1.1.43
#include "../lib/fw_lease_registry.h"     // 1.1.57
#include "../lib/ifconfig_ops.h"          // 1.1.146: attachStamp
#include "../lib/jail_query.h"
#include "../lib/pathnames.h"        // 1.1.121: CRATE_PATH_IPFW
#include "../lib/pfctl_ops.h"        // 1.1.122: the lease's pf anchor
#include "../lib/ctx.h"              // 1.1.127: root's shared NAT users
#include "../lib/locs.h"             // 1.1.127: the books' paths
#include "epair_isolation.h"           // 1.1.128

#include "err.h"
#include "version.h"   // 1.1.80: generated from VERSION by the Makefile
#include "misc.h"
#include "util.h"

#include <rang.hpp>

#include <fcntl.h>
#include <paths.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <cerrno>     // 1.1.72: /var/db/crate
#include <cstring>
#include <stdexcept>

#include <iostream>

#include "console_log_pure.h"   // 1.1.111: rotated()

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_reopenLog = 0;   // 1.1.111

static void signalHandler(int sig) {
  (void)sig;
  g_running = 0;
}

// 1.1.111: SIGHUP reopens the log — newsyslog(8) sends it to the pid
// file an entry names. It used to be the default action: crated died.
static void hupHandler(int) {
  g_reopenLog = 1;
}

static int openLogFile(const std::string &logFile) {
  // its directory (/var/log/crate) on the first start
  auto slash = logFile.rfind('/');
  if (slash != std::string::npos && slash > 0) {
    auto dir = logFile.substr(0, slash);
    struct stat st;
    if (::lstat(dir.c_str(), &st) != 0)
      ::mkdir(dir.c_str(), 0755);
  }
  int fd = ::open(logFile.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0640);
  if (fd < 0) return -1;
  struct stat st;
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    errno = EINVAL;
    return -1;
  }
  return fd;
}

// 1.1.111: the log follows a rotation — newsyslog (SIGHUP, or none with
// its N flag) or logrotate (create, copytruncate): on SIGHUP, and once a
// second when the path names another file than stderr or none. The new
// file is opened first; a failure keeps the old descriptor.
static void reopenLogIfRotated(const std::string &logFile) {
  bool force = g_reopenLog;
  g_reopenLog = 0;
  struct stat ps, fs;
  const bool statOk = ::stat(logFile.c_str(), &ps) == 0;
  if (::fstat(STDERR_FILENO, &fs) != 0) return;
  if (!force && !ConsoleLogPure::rotated(statOk, statOk ? ps.st_dev : 0, statOk ? ps.st_ino : 0,
                                         fs.st_dev, fs.st_ino))
    return;
  int fd = openLogFile(logFile);
  if (fd < 0) return;
  ::dup2(fd, STDOUT_FILENO);
  ::dup2(fd, STDERR_FILENO);
  ::close(fd);
  std::cerr << "crated: log reopened (" << (force ? "SIGHUP" : "rotated") << ")" << std::endl;
}

// 1.1.96: stdout/stderr go to `log.file` (default /var/log/crated.log; 1.1.111: /var/log/crate/console.log),
// appended. They went to /dev/null, and log.file was parsed and used
// nowhere: a daemonized crated — the rc.d way — dropped every warning
// it printed (an over-loose socket mode, a registry that failed to
// load, the full text of a privops failure) where nobody could see it.
// /dev/null stays the fallback when the file cannot be opened.
static void daemonize(const std::string &logFile) {
  pid_t pid = ::fork();
  if (pid < 0)
    ERR2("crated", "fork failed: " << strerror(errno))
  if (pid > 0)
    ::_exit(0); // parent exits
  ::setsid();
  int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  int out = -1;
  if (!logFile.empty())
    out = openLogFile(logFile);   // 1.1.111: + its directory, a regular file only
  if (out < 0) {
    if (!logFile.empty())
      std::cerr << "crated: cannot open log.file " << logFile << ": " << strerror(errno)
                << " — diagnostics go to /dev/null" << std::endl;
    out = devnull;
  }
  if (devnull >= 0) ::dup2(devnull, STDIN_FILENO);
  if (out >= 0) {
    ::dup2(out, STDOUT_FILENO);
    ::dup2(out, STDERR_FILENO);
  }
  if (out > 2 && out != devnull) ::close(out);
  if (devnull > 2) ::close(devnull);
}

static void writePidFile(const std::string &path) {
  auto pidStr = std::to_string(::getpid()) + "\n";
  Util::Fs::writeFile(pidStr, path);
}

int main(int argc, char **argv) {
  try {
    bool foreground = false;
    std::string configPath = "/usr/local/etc/crated.conf";

    for (int i = 1; i < argc; i++) {
      std::string arg = argv[i];
      if (arg == "-f" || arg == "--foreground")
        foreground = true;
      else if (arg == "-c" || arg == "--config") {
        if (i + 1 < argc)
          configPath = argv[++i];
      } else if (arg == "-h" || arg == "--help") {
        std::cout << "Usage: crated [-f] [-c config]\n"
                  << "  -f, --foreground  Run in foreground (don't daemonize)\n"
                  << "  -c, --config      Config file (default: /usr/local/etc/crated.conf)\n"
                  << "  -V, --version     Print the version and exit\n";
        return 0;
      } else if (arg == "-V" || arg == "--version") {
        // 1.1.80: there was none, and an argument crated did not know
        // was skipped: `crated --version` — what the validation runbook
        // says to type — started a second daemon, which took the
        // listening sockets over from the running one and removed them
        // when it was stopped.
        std::cout << "crated " << CRATE_VERSION << std::endl;
        return 0;
      } else {
        std::cerr << "crated: unknown argument '" << arg << "' (crated -h)" << std::endl;
        return 2;
      }
    }

    // Must run as root (manages jails)
    if (::geteuid() != 0) {
      std::cerr << "crated must run as root" << std::endl;
      return 1;
    }

    // Load configuration
    Crated::Config config;
    if (Util::Fs::fileExists(configPath))
      config = Crated::Config::load(configPath);

    // Ensure /var/run/crate exists (1.1.73: 0711, root's jail trees in
    // /var/run/crate/0)
    if (auto note = createJailsDirectoryIfNeeded(); !note.empty())
      std::cerr << "crated: " << note << std::endl;

    // Daemonize unless -f
    if (!foreground)
      daemonize(config.logFile);

    // Write PID file
    writePidFile("/var/run/crate/crated.pid");

    // Set up signal handlers
    ::signal(SIGINT, signalHandler);
    ::signal(SIGTERM, signalHandler);
    ::signal(SIGPIPE, SIG_IGN);
    if (!foreground)
      ::signal(SIGHUP, hupHandler);   // 1.1.111: reopen the log

    // Start HTTP server
    Crated::Server server(config);
    server.start();

    // Start WebSocket console listener (opt-in via config.consoleWsPort).
    bool wsStarted = Crated::WsConsole::start(config);

    // Start control sockets (opt-in: empty config.controlSockets = none).
    Crated::ControlSocketsManager controlSockets(config);
    int csStarted = controlSockets.start();

    // 0.9.14: privops listener (opt-in via privops_socket: in config).
    // 0.9.29: register umbrella RCTL rules with the privops
    // dispatcher; consulted post-create_jail when the operator's
    // uid is known via getpeereid (libnv socket path).
    // 1.1.139: caps on each jail of a per-user caller; the log says when
    // they cannot hold (racct off)
    if (auto note = Crated::setUmbrellaConfig(config.rctlUmbrella); !note.empty())
      std::cerr << "crated: rctl_umbrella: " << note << std::endl;
    // 1.1.140: the CPUs each jail of a per-user caller runs on
    if (auto note = Crated::setCpusetConfig(config.rootlessCpuset); !note.empty())
      std::cerr << "crated: rootless.cpuset: " << note << std::endl;

    // 1.1.12: register the per-user namespacing config for the privops
    // authorize-before-dispatch gate. Only zfsMasterPrefix is needed
    // (the gate checks the ZFS prefix and the uid-derived crate-<uid>
    // loginclass); network CIDRs are irrelevant to authorization and
    // left empty to avoid any CIDR parsing in composeForUid.
    // 1.1.15: also pass pathMasterPrefix so authorize() can gate
    // create_jail's brand-new path against env.pathPrefix.
    {
      PerUserEnvPure::Config authzCfg;
      authzCfg.zfsMasterPrefix  = config.zfsMasterPrefix;
      authzCfg.pathMasterPrefix = config.pathMasterPrefix;
      // 1.1.86: host path prefixes a per-user caller may mount_nullfs a
      // source from (beyond its own slice and home) — the GUI/audio
      // sockets. Operator-set; default to the standard X11 socket dirs.
      authzCfg.shareSourcePrefixes = config.shareSourcePrefixes;
      Crated::setPerUserAuthzConfig(authzCfg);
    }

    // 1.1.72: the registries' directory. Nothing created it — not crated,
    // the rc script or the package — so every persist threw: the first
    // HTTP / control-socket start ended in std::terminate (the watcher
    // thread did not catch it) and the registries lived in memory only.
    {
      const char *dbDir = "/var/db/crate";
      if (::mkdir(dbDir, 0700) != 0 && errno != EEXIST)
        throw std::runtime_error(std::string("cannot create ") + dbDir + ": " + std::strerror(errno));
      struct stat st;
      if (::lstat(dbDir, &st) != 0 || !S_ISDIR(st.st_mode))
        throw std::runtime_error(std::string(dbDir) + " is not a directory (a symlink is refused)");
      if (st.st_uid != 0)
        throw std::runtime_error(std::string(dbDir) + " is owned by uid " + std::to_string(st.st_uid)
                                 + ", expected root");
      if ((st.st_mode & 0077) != 0)
        (void)::chmod(dbDir, 0700);
    }

    // 1.1.13: jid->owner registry for the jid- and name-scoped authz
    // gate. Loaded from /var/db/crate/jid_owners.tsv (created on first
    // create_jail). Jails that existed before this release are NOT in
    // the registry — the gate's bootstrap concession allows them
    // through to preserve the upgrade path. Any new jail created via
    // create_jail on the libnv path is recorded with its operator uid;
    // subsequent jid/name-scoped verbs from a different operator are
    // denied 403.
    static JidOwnerRegistry jidOwnerRegistry("/var/db/crate/jid_owners.tsv");
    // 1.1.36: tie the persisted registry to the live kernel state. jids
    // restart at 1 after a reboot and jails die outside destroy_jail
    // (crash, `jail -r`, HTTP DELETE), so a loaded entry can name a jid
    // that now belongs to a different jail — and its recorded owner
    // would pass the jid gate against it. The probe says "alive with
    // the same name"; stale rows are dropped now and on every lookup
    // hit from here on.
    jidOwnerRegistry.setLiveProbe(
      [](unsigned jid, const JidOwnerRegistryPure::Entry &e) {
        auto j = JailQuery::getJailByJid((int)jid);
        return j && !j->dying && j->name == e.name;
      });
    // 1.1.126: the grace list answers only for a jid / name no jail holds
    jidOwnerRegistry.setInUseProbes(
      [](unsigned jid) {
        auto j = JailQuery::getJailByJid((int)jid);
        return j && !j->dying;
      },
      [](const std::string &name) {
        auto j = JailQuery::getJailByName(name);
        return j && !j->dying;
      });
    if (size_t dropped = jidOwnerRegistry.reconcile())
      std::cerr << "crated: jid_owner_registry: dropped " << dropped
                << " stale entr" << (dropped == 1 ? "y" : "ies")
                << " (jail gone or jid reused)" << std::endl;
    Crated::setJidOwnerRegistry(&jidOwnerRegistry);
    // 1.1.173: rootless.cpuset on the jails of per-user callers that are
    // there now (made before the list was set, or under another one)
    for (const auto &note : Crated::repinJails(config.rootlessPerUser))
      std::cerr << "crated: rootless.cpuset: " << note << std::endl;

    // 1.1.43: interface->owner registry for the interface-named privops
    // verbs. Fed by create_epair / teardown_iface; reconciled against the
    // host's live interfaces (the `a` half — the `b` half sits inside a
    // vnet and is invisible here). Pre-1.1.43 epairs are unknown and get
    // the bootstrap Allow; host NICs named by a per-user caller are
    // refused outright.
    static IfaceOwnerRegistry ifaceOwnerRegistry("/var/db/crate/iface_owners.tsv");
    // 1.1.146: by the kernel's stamp on the interface, not its name alone
    ifaceOwnerRegistry.setLiveProbe(
      [](const std::string &ifname) { return IfconfigOps::attachStamp(ifname); });
    if (size_t dropped = ifaceOwnerRegistry.reconcile())
      std::cerr << "crated: iface_owner_registry: dropped " << dropped
                << " stale entr" << (dropped == 1 ? "y" : "ies")
                << " (epair gone)" << std::endl;
    Crated::setIfaceOwnerRegistry(&ifaceOwnerRegistry);

    // 1.1.57: shared firewall state (ipfw slot + forwarding refcount) for
    // NAT / bridge mode under rootless. Keyed by jid; leases of jails that
    // died while the daemon was down are dropped here and the forwarding
    // sysctls restored if that emptied a refcount.
    FwLeaseRegistry::SysctlIo sysctlIo;
    sysctlIo.get = [](const char *n) { return Util::getSysctlInt(n); };
    sysctlIo.set = [](const char *n, int v) { Util::setSysctlInt(n, v); };
    static FwLeaseRegistry fwLeaseRegistry(Locations::cratedFwLeasesFilePath, sysctlIo);   // 1.1.127: shared name
    fwLeaseRegistry.setFirstSlot(FwLeasePure::kCratedFirstSlot);   // 1.1.127: root's are below
    // 1.1.144: and still the jail the lease was taken for — after a
    // reboot (or a jail made with jid=N) the next jail of that number
    // would otherwise inherit its slot, its rules and its pf anchor
    fwLeaseRegistry.setLiveProbe([](unsigned jid, const std::string &jail) {
      auto j = JailQuery::getJailByJid((int)jid);
      return j && !j->dying && FwLeasePure::sameJail(jail, j->name);
    });
    // 1.1.121: the lease's ipfw rules (set_jail_fw) are crated's to add
    // and remove: release, destroy_jail and the reconcile below take them
    // out before a slot is free again
    {
      FwLeaseRegistry::FwIo fwIo;
      fwIo.ipfw = [](const std::vector<std::string> &args) -> std::string {
        std::vector<std::string> argv{CRATE_PATH_IPFW, "-q"};
        argv.insert(argv.end(), args.begin(), args.end());
        try {
          Util::execCommand(argv, "ipfw");
        } catch (const std::exception &e) {
          return e.what();
        }
        return "";
      };
      // 1.1.122: the lease's pf anchor (set_jail_pf), the same way
      fwIo.pfLoad = [](const std::string &anchor, const std::string &text) -> std::string {
        try {
          PfctlOps::addRules(anchor, text);
        } catch (const std::exception &e) {
          return e.what();
        }
        return "";
      };
      fwIo.pfFlush = [](const std::string &anchor) -> std::string {
        try {
          PfctlOps::flushRules(anchor);
        } catch (const std::exception &e) {
          return e.what();
        }
        return "";
      };
      // 1.1.127 (the privops audit): root's `crate run` keeps its own book
      // (its shared NAT users, its forwarding references). Under its two
      // locks, so its own decisions wait for ours.
      fwIo.withRootBook = [](const std::function<void(const FwLeaseRegistry::RootBook &)> &fn) {
        std::unique_ptr<Ctx::FwUsers> users(Ctx::FwUsers::lock());
        try {
          users->garbageCollect();
          FwLeaseRegistry::RootBook rb;
          rb.sharedNat = !users->isEmpty();
          FwLeaseFile::withLocked(Locations::ctxForwardingFilePath, [&](const FwLeasePure::State &book) {
            auto st = book;   // a killed root run's lease does not count
            for (auto it = st.leases.begin(); it != st.leases.end(); ) {
              auto j = JailQuery::getJailByJid((int)it->first);
              it = j && !j->dying ? std::next(it) : st.leases.erase(it);
            }
            auto c = FwLeasePure::counts(st);
            rb.fwd4 = c.fwd4;
            rb.fwd6 = c.fwd6;
            rb.pfil = c.pfil;
            fn(rb);
          });
        } catch (...) {
          users->unlock();
          throw;
        }
        users->unlock();
      };
      fwLeaseRegistry.setFwIo(fwIo);
    }
    Crated::setInboundPortsConfig(config.rootlessInboundPorts);
    Crated::setBridgeAllowList(config.rootlessBridges);   // 1.1.123
    Crated::setQuotas(config.quotaEpairs, config.quotaBridges, config.quotaFwSlots);   // 1.1.124
    Crated::setTmpfsQuotas(config.quotaTmpfsMounts, config.quotaTmpfsBytes);   // 1.1.136
    Crated::setCountQuotas(config.quotaJails, config.quotaNullfsMounts, config.quotaDevfsMounts);   // 1.1.138
    Crated::setDevfsRulesetAllowList(config.rootlessDevfsRulesets);   // 1.1.126
    // 1.1.126 (the privops audit): under a per-user split an operator's
    // hard link to a host file it cannot write (security.bsd.
    // hardlink_check_*=0, the FreeBSD default) let its jail's root write
    // that file — into a shared home, or the tree before its nosuid mount
    // existed. A tenant links only its own files from here on.
    if (config.rootlessPerUser) {
      for (const char *knob : {"security.bsd.hardlink_check_uid", "security.bsd.hardlink_check_gid"}) {
        try {
          if (Util::getSysctlInt(knob) != 1) {
            Util::setSysctlInt(knob, 1);
            std::cerr << "crated: rootless.per_user: " << knob << "=1" << std::endl;
          }
        } catch (const std::exception &e) {
          std::cerr << "crated: rootless.per_user: could not set " << knob << "=1: " << e.what()
                    << " — a tenant can hard-link host files it does not own" << std::endl;
        }
      }
    }
    if (size_t dropped = fwLeaseRegistry.reconcile())
      std::cerr << "crated: fw_lease_registry: dropped " << dropped
                << " lease" << (dropped == 1 ? "" : "s") << " of dead jails" << std::endl;
    Crated::setFwLeaseRegistry(&fwLeaseRegistry);
    // 1.1.128: the isolation of epairs and bridges that went while crated
    // was down (the rules of a live one stay: they are in the kernel)
    EpairIsolation::reconcile(config.rootlessPerUser);
    // 1.1.150: the epair pairs of runs killed while crated was down or
    // before (each is logged)
    Crated::destroyEpairsOfGoneRuns(std::nullopt);

    // 1.1.98: devfs ruleset claims survive a restart; sets of jails that
    // ended meanwhile are deleted here.
    if (size_t dropped = Crated::loadDevfsClaims("/var/db/crate/devfs_claims.tsv"))
      std::cerr << "crated: devfs claims: deleted " << dropped
                << " ruleset" << (dropped == 1 ? "" : "s") << " of ended jails" << std::endl;

    Crated::PrivopsListener privopsListener(config);
    bool privopsStarted = privopsListener.start();

    std::cerr << "crated started";
    if (!config.unixSocket.empty())
      std::cerr << " unix=" << config.unixSocket;
    if (config.tcpPort != 0)
      std::cerr << " tcp=:" << config.tcpPort;
    if (wsStarted)
      std::cerr << " ws-console=[" << config.consoleWsBind
                << "]:" << config.consoleWsPort;
    if (csStarted > 0)
      std::cerr << " control-sockets=" << csStarted;
    if (privopsStarted)
      std::cerr << " privops=" << config.privopsSocketPath;
    std::cerr << std::endl;

    // Main loop — server runs in threads, we just wait for signals
    // (1.1.111: and keep the log on the file at log.file)
    while (g_running) {
      ::sleep(1);
      if (!foreground && !config.logFile.empty())
        reopenLogIfRotated(config.logFile);
    }

    privopsListener.stop();
    controlSockets.stop();
    Crated::WsConsole::stop();
    server.stop();
    ::unlink("/var/run/crate/crated.pid");

    return 0;
  } catch (const Exception &e) {
    std::cerr << "crated: " << e.what() << std::endl;
    return 1;
  } catch (const std::exception &e) {
    std::cerr << "crated: " << e.what() << std::endl;
    return 1;
  }
}
