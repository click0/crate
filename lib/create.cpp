// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "args.h"
#include "spec.h"
#include "config.h"
#include "locs.h"
#include "cmd.h"
#include "mount.h"
#include "scripts.h"
#include "pathnames.h"
#include "runtime_paths_pure.h"   // 1.1.73: rootJailsRoot
#include "log_pure.h"
#include "thin_jail_pure.h"   // 1.1.58: base/mode: host-ro
#include "base_archive_pure.h" // 1.1.115: where base.txz is published
#include "net_env.h"          // 1.1.116: proxy / TLS variables for fetch(1) and pkg(8)
#include "net_env_pure.h"
#include "dir_lock.h"         // 1.1.69: the chroot directory is locked against `crate clean`
#include "passwd_pure.h"      // 1.1.64: run/user account lookup
#include "util.h"
#include "err.h"
#include "commands.h"

#include <rang.hpp>

#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/wait.h>    // 1.1.115: WIFEXITED (the base.txz download)
#include <unistd.h>
#include <limits.h>   // 1.1.106: PATH_MAX
#include <errno.h>
#include <string.h>   // 1.1.71: strerror (etc/keep)
#include <assert.h>

#include <iostream>
#include <fstream>    // 1.1.64: run/user passwd lookup
#include <sstream>
#include <string>
#include <vector>
#include <set>
#include <list>
#include <memory>
#include <functional>
#include <filesystem>
#include <algorithm>

#define ERR(msg...) ERR2("creating a crate", msg)

#define LOG(msg...) \
  { \
    if (args.logProgress) \
      std::cerr << rang::fg::gray << Util::tmSecMs() << ": " << msg << rang::style::reset << std::endl; \
  }

// uid/gid
static uid_t myuid = ::getuid();
static gid_t mygid = ::getgid();

//
// helpers
//

static std::string guessCrateName(const Spec &spec) {
  if (!spec.runCmdExecutable.empty())
    return spec.runCmdExecutable.substr(spec.runCmdExecutable.rfind('/') + 1);
  else {
    std::ostringstream ss;
    ss << *spec.runServices.rbegin();
    for (auto it = spec.runServices.rbegin() + 1; it != spec.runServices.rend(); it++)
      ss << '+' << *it;
    return ss.str();
  }
}

static void notifyUserOfLongProcess(bool begin, const std::string &processName, const std::string &doingWhat) {
  std::cout << rang::fg::blue;
  std::cout << "==" << std::endl;
  if (begin)
    std::cout << "== Running " << processName << " in order to " << doingWhat << std::endl;
  else
    std::cout << "== " << processName << " has finished to " << doingWhat << std::endl;
  std::cout << "==" << rang::fg::reset << std::endl;
}

// exec-based chroot: for pkg commands and similar (argv array, no shell).
// `logFile`, when non-empty, captures BOTH stdout and stderr to that file
// (append). On failure the thrown Exception's message includes the log
// path so operators running crate non-interactively (cron, CI) can
// recover the captured output.
// 1.1.116: `env` — added to the command's environment (the proxy / TLS
// variables of NetEnv::ChrootCopies for pkg(8)); not for the stdoutFile
// form, which runs `pkg info` (nothing to download).
static void runChrootCommand(const std::string &jailPath, const std::vector<std::string> &argv,
                             const char *descr, const std::string &stdoutFile = "",
                             const std::string &logFile = "",
                             const std::vector<std::string> &env = {}) {
  auto fullArgv = std::vector<std::string>{CRATE_PATH_CHROOT, jailPath, CRATE_PATH_ENV, "ASSUME_ALWAYS_YES=yes"};
  fullArgv.insert(fullArgv.end(), argv.begin(), argv.end());
  if (!stdoutFile.empty())
    Util::execPipeline({fullArgv}, descr, "", stdoutFile);
  else if (!logFile.empty())
    Util::execCommandLogged(fullArgv, descr, logFile, env);
  else
    Util::execCommand(fullArgv, descr, env);
}

// exec-based chroot with shell: for user scripts that need /bin/sh -c
static void runChrootScript(const std::string &jailPath, const std::string &cmd, const char *descr) {
  Util::execCommand({CRATE_PATH_CHROOT, jailPath, CRATE_PATH_SH, "-c",
                     STR("ASSUME_ALWAYS_YES=yes " << cmd)}, descr);
}

// Bootstrap jail root using pkgbase (§17): installs FreeBSD base system via pkg packages
// instead of extracting base.txz. This is the forward-looking approach for FreeBSD 16+
// where distribution sets (base.txz) will be replaced entirely by pkgbase.
// Requires the FreeBSD-base pkgbase repository to be configured on the host.
static void bootstrapJailViaPkgbase(const std::string &jailPath, bool logProgress) {
  auto LOG_PKGBASE = [logProgress](auto msg) {
    if (logProgress)
      std::cerr << rang::fg::gray << "pkgbase: " << msg << rang::style::reset << std::endl;
  };

  // Verify that the pkgbase repository is available on the host
  // by checking for the FreeBSD repo in /etc/pkg/ or /usr/local/etc/pkg/repos/
  LOG_PKGBASE("bootstrapping jail root via pkgbase");

  // Create minimal directory structure required by pkg -r
  for (auto dir : {"/var/db/pkg", "/var/cache/pkg", "/etc", "/tmp", "/dev"})
    std::filesystem::create_directories(STR(jailPath << dir));

  // Copy host's resolv.conf so pkg can resolve package repository names
  Util::Fs::copyFile("/etc/resolv.conf", STR(jailPath << "/etc/resolv.conf"));

  // Install FreeBSD-set-base (meta-package that pulls in the entire base system)
  // Using host's pkg with -r flag to install into the jail root
  notifyUserOfLongProcess(true, "pkg (pkgbase)", "install FreeBSD base system via pkgbase");
  // 1.1.116: the host's pkg(8), so the proxy / TLS variables as they are
  Util::execCommand({CRATE_PATH_PKG, "-r", jailPath,
                     "install", "-y", "-r", "FreeBSD-base",
                     "FreeBSD-runtime"},
                    "install FreeBSD base system via pkgbase", NetEnv::forHost());

  // Also install rc, utilities, and other essentials commonly needed in jails
  Util::execCommand({CRATE_PATH_PKG, "-r", jailPath,
                     "install", "-y", "-r", "FreeBSD-base",
                     "FreeBSD-rc", "FreeBSD-utilities", "FreeBSD-jail"},
                    "install additional pkgbase components for jail", NetEnv::forHost());
  notifyUserOfLongProcess(false, "pkg (pkgbase)", "install FreeBSD base system via pkgbase");

  // Remove resolv.conf (will be re-added later if networking is needed)
  Util::Fs::unlink(STR(jailPath << "/etc/resolv.conf"));

  LOG_PKGBASE("pkgbase bootstrap complete");
}

static void installAndAddPackagesInJail(const std::string &jailPath,
                                        const std::vector<std::string> &pkgsInstall,
                                        const std::vector<std::string> &pkgsAdd,
                                        const std::vector<std::pair<std::string, std::string>> &pkgLocalOverride,
                                        const std::vector<std::string> &pkgNuke,
                                        bool keepPkg,
                                        const std::string &logFile = "") {
  // local helpers
  auto J = [&jailPath](auto subdir) {
    return STR(jailPath << subdir);
  };

  // notify
  notifyUserOfLongProcess(true, "pkg", STR("install the required packages: " << (pkgsInstall+pkgsAdd)));

  // 1.1.116: the operator's proxy / TLS variables for pkg(8) — its CA
  // bundle and the like copied into the chroot, removed again below
  // before anything is packed
  NetEnv::ChrootCopies net(jailPath);
  const auto &env = net.env();
  if (!env.empty())
    std::cout << "pkg(8) gets " << NetEnvPure::namesOf(env) << " from the environment" << std::endl;

  // install
  if (!pkgsInstall.empty()) {
    auto argv = std::vector<std::string>{CRATE_PATH_PKG, "install"};
    argv.insert(argv.end(), pkgsInstall.begin(), pkgsInstall.end());
    runChrootCommand(jailPath, argv, "install the requested packages into the jail", "", logFile, env);
  }
  if (!pkgsAdd.empty()) {
    for (auto &p : pkgsAdd) {
      Util::Fs::copyFile(p, STR(J("/tmp/") << Util::filePathToFileName(p)));
      runChrootCommand(jailPath, {CRATE_PATH_PKG, "add", STR("/tmp/" << Util::filePathToFileName(p))},
                       "add the package file in jail", "", logFile, env);
    }
  }

  // override packages with locally available packages
  for (auto lo : pkgLocalOverride) {
    if (!Util::Fs::fileExists(lo.second))
      ERR("package override: failed to find the package file '" << lo.second << "'")
    runChrootCommand(jailPath, {CRATE_PATH_PKG, "delete", lo.first},
                     CSTR("remove the package '" << lo.first << "' for local override in jail"),
                     "", logFile, env);
    Util::Fs::copyFile(lo.second, STR(J("/tmp/") << Util::filePathToFileName(lo.second)));
    runChrootCommand(jailPath, {CRATE_PATH_PKG, "add", STR("/tmp/" << Util::filePathToFileName(lo.second))},
                     CSTR("add the local override package '" << lo.second << "' in jail"),
                     "", logFile, env);
    Util::Fs::unlink(J(STR("/tmp/" << Util::filePathToFileName(lo.second))));
  }

  // nuke packages when requested
  for (auto &n : pkgNuke)
    runChrootCommand(jailPath, {"/usr/local/sbin/pkg-static", "delete", "-y", "-f", n},
                     "nuke the package in the jail", "", logFile);

  // nothing below downloads: the copies go now, and an error removing
  // them stops the create (they must not reach the image)
  net.remove();

  // write the +CRATE.PKGS file (stdout-redirected; not logged)
  runChrootCommand(jailPath, {CRATE_PATH_PKG, "info"}, "write +CRATE.PKGS file", J("/+CRATE.PKGS"));
  // cleanup: delete the pkg package when the operator does not want the
  // image upgradable (1.1.69: kept by default — `crate update --pkg-only`
  // runs pkg INSIDE the jail and needs both the tool and /var/db/pkg),
  // and delete the added package files
  if (!keepPkg)
    runChrootCommand(jailPath, {CRATE_PATH_PKG, "delete", "-f", "pkg"}, "remove the 'pkg' package from jail",
                     "", logFile);
  if (!pkgsAdd.empty())
    for (const auto &entry : std::filesystem::directory_iterator(STR(jailPath << "/tmp")))
      if (!entry.is_directory())
        Util::Fs::unlink(entry.path());
  // notify
  notifyUserOfLongProcess(false, "pkg", STR("install the required packages: " << (pkgsInstall+pkgsAdd)));
}

static std::set<std::string> getElfDependencies(const std::string &elfPath, const std::string &jailPath,
                                                std::function<bool(const std::string&)> filter = [](const std::string &path) {return true;})
{
  std::set<std::string> dset;
  // 1.1.102: a statically linked ELF has no dependencies, and ldd(1) fails
  // on it ("not a dynamic ELF executable") — pkg's pkg-static, kept in the
  // image since 1.1.69, failed every `crate create` with packages here.
  if (Util::Fs::elfLinkageOfFile(jailPath + elfPath) == 'S')
    return dset;
  // Use ldd(1) via exec (no shell) and parse output in C++
  // ldd output format: "  libfoo.so.1 => /usr/lib/libfoo.so.1 (0x...)"
  auto output = Util::execCommandGetOutput(
    {CRATE_PATH_CHROOT, jailPath, "ldd", elfPath}, "get elf dependencies");
  std::istringstream is(output);
  std::string line;
  while (std::getline(is, line)) {
    auto arrow = line.find("=>");
    if (arrow == std::string::npos) continue;
    auto pathStart = line.find_first_not_of(" \t", arrow + 2);
    if (pathStart == std::string::npos) continue;
    auto pathEnd = line.find_first_of(" \t(", pathStart);
    auto path = (pathEnd != std::string::npos) ? line.substr(pathStart, pathEnd - pathStart) : line.substr(pathStart);
    path = Util::stripTrailingSpace(path);
    if (!path.empty() && filter(path))
      dset.insert(path);
  }
  return dset;
}

static void removeRedundantJailParts(const std::string &jailPath, const Spec &spec) {
  namespace Fs = Util::Fs;

  const char *prefix = "/usr/local";
  const char *prefixSlash = "/usr/local/";
  auto prefixSlashSz = ::strlen(prefixSlash);
  auto jailPathSz = jailPath.size();
  
  // local helpers
  auto J = [&jailPath](auto subdir) {
    return STR(jailPath << subdir);
  };
  auto toJailPath = [J](const std::set<std::string> &in, std::set<std::string> &out) {
    for (auto &p : in)
      out.insert(J(p));
  };
  auto fromJailPath = [&jailPath,jailPathSz](const std::string &file) {
    auto fileCstr = file.c_str();
    assert(::strncmp(jailPath.c_str(), fileCstr, jailPathSz) == 0); // really begins with jailPath
    return fileCstr + jailPathSz;
  };
  auto isBasePath = [prefixSlash,prefixSlashSz](const std::string &path) {
    return ::strncmp(path.c_str(), prefixSlash, prefixSlashSz) != 0;
  };

  // form the 'except' set: it should only contain files in basem and they should begin with jailPath
  std::set<std::string> except;
  // 1.1.106: a kept symbolic link keeps what it points to (in the tree,
  // up to 8 hops) — on 14.x /usr/bin/timeout is a link to
  // ../../bin/timeout, and the link alone was left dangling.
  auto keepFile = [&except,&jailPath,J,toJailPath](auto &file) { // any file, not just ELF
    std::string f = file;
    for (int hop = 0; hop < 8; hop++) {
      except.insert(J(f));
      struct stat st;
      if (::lstat(J(f).c_str(), &st) != 0 || !S_ISLNK(st.st_mode))
        break;
      char target[PATH_MAX];
      auto n = ::readlink(J(f).c_str(), target, sizeof(target) - 1);
      if (n <= 0)
        break;
      target[n] = '\0';
      f = Fs::linkTargetInTree(f, target);
    }
    if (Fs::isElfFileOrDir(J(f)) == 'E')
      toJailPath(getElfDependencies(f, jailPath), except);
  };
  if (!spec.runCmdExecutable.empty()) {
    if (isBasePath(spec.runCmdExecutable))
      except.insert(J(spec.runCmdExecutable));
    if (Fs::isElfFileOrDir(J(spec.runCmdExecutable)) == 'E')
      toJailPath(getElfDependencies(spec.runCmdExecutable, jailPath), except);
  }
  for (auto &file : spec.baseKeep)
    keepFile(file);
  for (auto &fileWildcard : spec.baseKeepWildcard)
    for (auto &file : Util::Fs::expandWildcards(fileWildcard, jailPath))
      keepFile(file);
  if (!spec.runServices.empty()) {
    keepFile("/usr/sbin/service");  // needed to run a service
    keepFile("/bin/cat");           // based on ktrace of 'service {name} start'
    keepFile("/bin/chmod");         // --"--
    keepFile("/usr/bin/env");       // --"--
    keepFile("/bin/kenv");          // --"--
    keepFile("/bin/mkdir");         // --"--
    keepFile("/usr/bin/touch");     // --"--
    keepFile("/usr/bin/procstat");  // --"--
    keepFile("/usr/bin/grep");      // ?? needed?
    keepFile("/sbin/sysctl");       // ??
    keepFile("/usr/bin/limits");    // ??
    keepFile("/usr/bin/sed");       // needed for /etc/rc.d/netif restart
    keepFile("/bin/kenv");          // needed for /etc/rc.d/netif restart
    keepFile("/usr/sbin/daemon");   // services are often run with daemon(8)
    if (spec.runCmdExecutable.empty())
      keepFile("/bin/sleep");       // our idle script runs
  }
  //keepFile("/sbin/rcorder");        // needed for /etc/rc
  //keepFile("/usr/sbin/ip6addrctl"); // needed for /etc/rc
  //keepFile("/usr/sbin/syslogd");    // needed for /etc/rc
  //keepFile("/usr/bin/mktemp");      // needed for /etc/rc
  //keepFile("/sbin/mdmfs");          // needed for /etc/rc
  //keepFile("/bin/chmod");           // needed for /etc/rc
  //keepFile("/usr/bin/find");        // needed for /etc/rc
  //keepFile("/bin/mkdir");           // needed for /etc/rc
  //keepFile("/usr/sbin/utx");        // needed for /etc/rc
  //keepFile("/usr/bin/uname");       // needed for /etc/rc
  //keepFile("/usr/bin/cmp");         // needed for /etc/rc
  //keepFile("/bin/cp");              // needed for /etc/rc
  //keepFile("/bin/chmod");           // needed for /etc/rc
  //keepFile("/bin/rm");              // needed for /etc/rc
  //keepFile("/bin/rmdir");           // needed for /etc/rc
  keepFile("/sbin/sysctl");         // needed for /etc/rc.shutdown
  // 1.1.106: timeout(1) — the healthcheck probe runs behind it (its
  // healthcheck/timeout defaults to 5 s), and so does a run/timeout
  // command; it was never kept, so every such check failed.
  if ((spec.healthcheck && spec.healthcheck->timeoutSec > 0) || spec.runTimeoutSec > 0)
    keepFile("/usr/bin/timeout");
  if (spec.optionExists("net")) {
    keepFile("/sbin/ifconfig");       // needed to set up interfaces
    keepFile("/sbin/route");          // needed to set the default route
    keepFile("/sbin/ipfw");           // needed to set firewall rules
    keepFile("/usr/sbin/service");    // ??? needed for "net"-enabled crates to start the service ???
    keepFile("/sbin/kldstat");        // ??? needed for "net"-enabled crates to start the service ???
    keepFile("/sbin/kldload");        // ??? needed for "net"-enabled crates to start the service ???
    // 1.1.82: `ip: dhcp` and `ip6: slaac` run dhclient(8) and rtsol(8)
    // in the jail; neither was kept, so every such crate stopped at
    // "command failed with status 127" unless its spec listed them.
    if (auto optNet = spec.optionNet())
      for (const auto &file : optNet->addressingBaseFiles())
        keepFile(file);
  }
  keepFile("/bin/sleep");           // needed for /etc/rc.shutdown
  keepFile("/bin/date");            // needed for /etc/rc.shutdown
  keepFile("/bin/sh"); // (1) allow to create a user in jail, the user has to have the default shell (2) needed to run scrips when they are specified
  keepFile("/usr/bin/env"); // allow to pass environment to jail
  keepFile("/usr/sbin/pw"); // allow to add users in jail
  keepFile("/usr/sbin/pwd_mkdb"); // allow to add users in jail
  keepFile("/usr/libexec/ld-elf.so.1"); // needed to run elf executables

  if (!spec.pkgInstall.empty() || !spec.pkgAdd.empty()) {
    for (auto &e : Fs::findElfFiles(J(prefix)))
      toJailPath(getElfDependencies(fromJailPath(e), jailPath, [isBasePath](const std::string &path) {return isBasePath(path);}), except);
    if (spec.pkgKeepPkg)
      keepFile("/usr/sbin/pkg");   // 1.1.69: the base bootstrap stub `crate update` execs (it runs /usr/local/sbin/pkg)
  }

  // remove items
  // 1.1.80: only what this base has. The list names directories of the
  // base of some release; the helpers below fail on a path that does not
  // exist, so the first directory a newer base dropped stopped every
  // `crate create` — /usr/share/pc-sysinstall is not in base.txz of
  // FreeBSD 14.5. A pkgbase bootstrap need not have them all either.
  auto absent = [](const std::string &path) {
    struct stat st;
    return ::lstat(path.c_str(), &st) != 0 && errno == ENOENT;
  };
  auto rmTree = [&](const char *sub) { if (auto p = J(sub); !absent(p)) Fs::rmdirHier(p); };
  auto rmTreeExcept = [&](const char *sub) { if (auto p = J(sub); !absent(p)) Fs::rmdirHierExcept(p, except); };
  auto rmFlat = [&](const char *sub) { if (auto p = J(sub); !absent(p)) Fs::rmdirFlat(p); };
  auto rmEmptyDir = [&](const char *sub) { if (auto p = J(sub); !absent(p)) Fs::rmdir(p); };
  if (!absent(J("/bin")))
    Fs::rmdirFlatExcept(J("/bin"), except);
  rmTree("/boot");
  rmTree("/etc/periodic");
  if (!absent(J("/usr/lib/include")))
    Fs::unlink(J("/usr/lib/include"));
  rmTreeExcept("/lib");
  rmTreeExcept("/usr/lib");
  rmTree("/usr/lib32");
  rmTree("/usr/include");
  rmTreeExcept("/sbin");
  rmTreeExcept("/usr/bin");
  rmTreeExcept("/usr/sbin");
  rmTreeExcept("/usr/libexec");
  rmTree("/usr/share/dtrace");
  rmTree("/usr/share/doc");
  rmTree("/usr/share/examples");
  rmTree("/usr/share/bsdconfig");
  rmTree("/usr/share/games");
  rmTree("/usr/share/i18n");
  rmTree("/usr/share/man");
  rmTree("/usr/share/misc");
  rmTree("/usr/share/pc-sysinstall");
  rmTree("/usr/share/openssl");
  rmTree("/usr/tests");
  rmEmptyDir("/usr/src");
  rmEmptyDir("/usr/obj");
  rmTree("/var/db/etcupdate");
  rmFlat("/rescue");
  if (!spec.pkgInstall.empty() || !spec.pkgAdd.empty()) {
    rmFlat("/var/cache/pkg");
    if (!spec.pkgKeepPkg)
      rmFlat("/var/db/pkg");   // 1.1.69: the package database stays with pkg/keep-pkg (default)
  }

  // remove static libs if not requested to keep them
  if (!spec.optionExists("no-rm-static-libs"))
    for (auto &entry : std::filesystem::recursive_directory_iterator(jailPath))
      if (entry.is_regular_file() && entry.path().extension() == ".a")
        Fs::unlink(entry.path());
}

// Clean up old base.txz cache entries.  Keeps at most 'maxEntries' cached
// archives (sorted by mtime, oldest removed first) and warns when the total
// cache size exceeds 5 GB.
static void cleanBaseCache(unsigned maxEntries = 5) {
  namespace fs = std::filesystem;
  const std::string cacheDir = Locations::cacheDirectoryPath;

  if (!fs::is_directory(cacheDir))
    return;

  // Collect all base.txz files across version subdirectories
  // Layout: /var/cache/crate/<version>/base.txz
  struct CacheEntry {
    fs::path path;
    std::filesystem::file_time_type mtime;
    uintmax_t size;
  };
  std::vector<CacheEntry> entries;

  try {
    for (auto &verDir : fs::directory_iterator(cacheDir)) {
      if (!verDir.is_directory())
        continue;
      auto baseTxz = verDir.path() / "base.txz";
      if (fs::exists(baseTxz) && fs::is_regular_file(baseTxz)) {
        entries.push_back({baseTxz, fs::last_write_time(baseTxz), fs::file_size(baseTxz)});
      }
    }
  } catch (const fs::filesystem_error &) {
    return; // cache directory not accessible, skip cleanup
  }

  if (entries.empty())
    return;

  // Sort by modification time, newest first
  std::sort(entries.begin(), entries.end(),
    [](const CacheEntry &a, const CacheEntry &b) {
      return a.mtime > b.mtime;
    });

  // Remove oldest entries exceeding maxEntries
  while (entries.size() > maxEntries) {
    auto &oldest = entries.back();
    try {
      fs::remove(oldest.path);
      // Remove the parent version directory if now empty
      auto parent = oldest.path.parent_path();
      if (fs::is_empty(parent))
        fs::remove(parent);
    } catch (const fs::filesystem_error &) {
      // best-effort removal
    }
    entries.pop_back();
  }

  // Warn if total remaining cache size exceeds 5 GB
  uintmax_t totalSize = 0;
  for (auto &e : entries)
    totalSize += e.size;

  constexpr uintmax_t fiveGB = (uintmax_t)5 * 1024 * 1024 * 1024;
  if (totalSize > fiveGB) {
    std::cerr << "warning: base.txz cache in " << cacheDir
              << " exceeds 5 GB (" << (totalSize / (1024 * 1024)) << " MB)"
              << std::endl;
  }
}

//
// interface
//

bool createCrate(const Args &args, const Spec &spec) {
  int res;

  LOG("'create' command is invoked")

  // output crate file name
  auto crateFileName = !args.createOutput.empty() ? args.createOutput : STR(guessCrateName(spec) << ".crate");

  // create the jail directory
  // 1.1.73: next to root's jail trees in /var/run/crate/0 (0700)
  auto jailPath = STR(RuntimePathsPure::rootJailsRoot() << "/chroot-create-" << Util::filePathToBareName(crateFileName) << "-" << Util::randomHex(4));
  res = mkdir(jailPath.c_str(), S_IRUSR|S_IWUSR|S_IXUSR);
  if (res == -1)
    ERR("failed to create the jail directory '" << jailPath << "': " << strerror(errno))
  // 1.1.69: held until this function returns — `crate clean` now sweeps
  // chroot-create-* directories too and must skip one being populated.
  DirLock::Guard chrootLock(jailPath);

  // log if jail directory is on encrypted ZFS
  if (Util::Fs::isOnZfs(jailPath)) {
    auto dataset = Util::Fs::getZfsDataset(jailPath);
    if (!dataset.empty() && Util::Fs::isZfsEncrypted(dataset))
      LOG("create directory on encrypted ZFS dataset '" << dataset << "'")
  }

  // helper
  auto runScript = [&jailPath,&spec](const char *section) {
    Scripts::section(section, spec.scripts, [&jailPath,section](const std::string &cmd) {
      runChrootScript(jailPath, cmd, CSTR("run script#" << section));
    });
  };

  RunAtEnd destroyJailDir([&jailPath,&args]() {
    // remove the (future) jail directory
    LOG("removing the the jail directory")
    Util::Fs::rmdirHier(jailPath);
  });

  // 1.1.58: thin jail (base/mode: host-ro). The crate carries only the
  // writable layer; the host's userland directories are nullfs-mounted
  // read-only — here for the create-time chroot (scripts, pkg) and again
  // by `crate run`. The list is frozen into the +CRATE.THIN manifest.
  const bool thin = spec.baseHostRo;
  const std::vector<std::string> &hostDirs =
    spec.baseHostDirs.empty() ? ThinJailPure::defaultHostDirs() : spec.baseHostDirs;
  if (thin && args.usePkgbase)
    ERR("base/mode: host-ro and --use-pkgbase are mutually exclusive — a thin jail takes its userland from the host")
  if (thin)
    LOG("thin jail (base/mode: host-ro): " << hostDirs.size() << " host directories will be mounted read-only")

  // Bootstrap jail root: either via pkgbase (§17) or traditional base.txz
  if (args.usePkgbase) {
    LOG("bootstrapping jail root via pkgbase (§17)")
    bootstrapJailViaPkgbase(jailPath, args.logProgress);
  } else {
    // download the base archive with version-specific caching
    // Cache path: /var/cache/crate/<release>/base.txz
    // 1.1.115: <release> without the kernel's patch level (base.txz is
    // published per release), so a patched kernel neither misses the
    // download nor fetches the same archive again
    auto osrelease = Util::getSysctlString("kern.osrelease");
    auto versionedCacheDir = STR(Locations::cacheDirectoryPath << "/" << BaseArchivePure::releaseOf(osrelease));
    auto versionedArchive = versionedCacheDir + "/base.txz";

    // Check version-specific cache first, then legacy path
    std::string archivePath;
    if (Util::Fs::fileExists(versionedArchive)) {
      archivePath = versionedArchive;
    } else if (Util::Fs::fileExists(Locations::baseArchive)) {
      archivePath = Locations::baseArchive;
    } else {
      // Download to version-specific cache directory
      Util::execCommand({"/bin/mkdir", "-p", versionedCacheDir}, "create cache dir");
      // 1.1.115: the URLs in turn (BaseArchivePure::urls — the release's,
      // then archive.freebsd.org's), into a .part file renamed when
      // complete: an interrupted download left a partial base.txz in the
      // cache, which every later create took as the archive
      const auto urls = BaseArchivePure::urls(osrelease, Util::getSysctlString("hw.machine"));
      const auto partial = versionedArchive + ".part";
      bool downloaded = false;
      // 1.1.116: with the operator's proxy / TLS variables (crate's own
      // environment no longer has them — cli/main.cpp, NetEnv)
      const auto &netEnv = NetEnv::forHost();
      if (!netEnv.empty())
        std::cout << "fetch(1) gets " << NetEnvPure::namesOf(netEnv) << " from the environment" << std::endl;
      for (const auto &url : urls) {
        std::cout << "downloading base.txz from " << url << " ..." << std::endl;
        int st = Util::execCommandGetStatus({CRATE_PATH_FETCH, "-o", partial, url}, "download base.txz", netEnv);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 0 && ::rename(partial.c_str(), versionedArchive.c_str()) == 0) {
          downloaded = true;
          break;
        }
        (void)::unlink(partial.c_str());
      }
      if (!downloaded) {
        std::ostringstream tried;
        for (const auto &url : urls)
          tried << " " << url;
        ERR("could not download base.txz of " << BaseArchivePure::releaseOf(osrelease) << " (tried:" << tried.str()
            << "); put one at " << versionedArchive << ", or use --use-pkgbase")
      }
      std::cout << "base.txz has finished downloading (cached at " << versionedArchive << ")" << std::endl;
      archivePath = versionedArchive;
      // Evict old cache entries after storing a new one
      cleanBaseCache();
    }

    if (thin) {
      // Only the writable layer (/etc /var /root /tmp) comes out of
      // base.txz — a pristine /etc of this very release, no host secrets
      // copied. Everything else is a mount point.
      // 1.1.112: by leaving the userland out rather than naming the layer
      // (ThinJailPure::baseArchiveUserlandMembers) — 14.5's /root dot
      // files are hard links to the root's.
      LOG("thin jail: unpacking the writable layer from the base archive")
      Util::execPipeline(
        {{CRATE_PATH_XZ, Cmd::xzThreadsArg, "--decompress"}, ThinJailPure::writableLayerTarArgv(CRATE_PATH_TAR, jailPath)},
        "unpack the writable layer into the jail directory", archivePath);
      for (auto &d : ThinJailPure::directoriesToCreate(hostDirs))
        std::filesystem::create_directories(jailPath + d);
    } else {
      // unpack the base archive
      LOG("unpacking the base archive")
      Util::execPipeline(
        {{CRATE_PATH_XZ, Cmd::xzThreadsArg, "--decompress"}, {CRATE_PATH_TAR, "-xf", "-", "--uname", "", "--gname", "", "-C", jailPath}},
        "unpack the system base into the jail directory", archivePath);
    }
  }

  // Record FreeBSD version used to build this container (for version-mismatch detection at run time)
  Util::Fs::writeFile(STR(Util::getFreeBSDMajorVersion() << "\n"), STR(jailPath << "/+CRATE.OSVERSION"));
  // Record bootstrap method (§17): "pkgbase", "base.txz" or "host-ro" (1.1.58)
  Util::Fs::writeFile(STR((thin ? "host-ro" : args.usePkgbase ? "pkgbase" : "base.txz") << "\n"), STR(jailPath << "/+CRATE.BOOTSTRAP"));

  // 1.1.58: thin jail manifest + the read-only host mounts for the
  // create-time chroot. Unmounted (reverse order) right before the tar
  // pack; the Mount destructors cover the error path.
  std::list<std::unique_ptr<Mount>> hostMounts;
  if (thin) {
    ThinJailPure::Manifest manifest;
    manifest.osrelease = Util::getSysctlString("kern.osrelease");
    manifest.hostDirs = hostDirs;
    Util::Fs::writeFile(ThinJailPure::serializeManifest(manifest), STR(jailPath << "/" << ThinJailPure::kManifestFile));
    for (auto &[target, source] : ThinJailPure::mountPlan(jailPath, hostDirs)) {
      if (!Util::Fs::dirExists(source)) {
        if (ThinJailPure::isOptionalHostDir(source)) {
          LOG("thin jail: host directory " << source << " does not exist — skipped")
          continue;
        }
        ERR("thin jail: host directory '" << source << "' does not exist")
      }
      LOG("thin jail: mount " << source << " -> " << target << " (read-only)")
      hostMounts.push_front(std::make_unique<Mount>("nullfs", target, source, MNT_RDONLY|MNT_IGNORE));
      hostMounts.front()->mount();
    }
  }

  runScript("create:start");

  // copy /etc/resolv.conf into the jail directory such that pkg would be able to resolve addresses
  Util::Fs::copyFile("/etc/resolv.conf", STR(jailPath << "/etc/resolv.conf"));

  // 1.1.63: etc/keep — the named host /etc entries (files or directories)
  // go into the jail's /etc, which is otherwise the pristine one from
  // base.txz. Names were validated by the spec parser (one path
  // component, no "/" or "..").
  //
  // 1.1.71: whatever the jail's /etc already has under that name goes
  // first, files too — copy_file refuses an existing destination, so
  // `etc/keep: [hosts]` (base.txz ships /etc/hosts) and `[resolv.conf]`
  // (copied just above) aborted create. lstat, not stat: a symlink in the
  // jail's /etc points at an absolute path, which here is the HOST's —
  // it is unlinked, never followed or written through.
  auto removeJailEntry = [&](const std::string &dst) {
    struct stat st;
    if (::lstat(dst.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode))
      Util::Fs::rmdirHier(dst);
    else if (::unlink(dst.c_str()) != 0)
      ERR("etc/keep: cannot remove " << dst << " from the jail: " << strerror(errno))
  };
  for (auto &name : spec.etcKeep) {
    const std::string src = "/etc/" + name;
    const std::string dst = STR(jailPath << "/etc/" << name);
    if (Util::Fs::dirExists(src)) {
      removeJailEntry(dst);
      Util::execCommand({CRATE_PATH_CP, "-RpP", src, dst}, CSTR("etc/keep: copy /etc/" << name));
    } else if (Util::Fs::fileExists(src)) {
      removeJailEntry(dst);
      Util::Fs::copyFile(src, dst);
    } else {
      ERR("etc/keep: /etc/" << name << " does not exist on the host")
    }
    LOG("etc/keep: /etc/" << name << " copied into the jail")
  }

  // mount devfs (MNT_IGNORE hides it from df/mount output)
  LOG("mounting devfs in jail")
  Mount mountDevfs("devfs", STR(jailPath << "/dev"), "", MNT_IGNORE);
  mountDevfs.mount();

  // mount the pkg cache
  LOG("mounting pkg cache and as nullfs in jail")
  Util::Fs::mkdir(STR(jailPath << "/var/cache/pkg"), 0755);
  Mount mountPkgCache("nullfs", STR(jailPath << "/var/cache/pkg"), "/var/cache/pkg", MNT_IGNORE);
  mountPkgCache.mount();

  // install packages into the jail, if needed
  if (!spec.pkgInstall.empty() || !spec.pkgAdd.empty()) {
    // Compute the per-jail log path for chroot/pkg output. The log
    // directory comes from system config (default /var/log/crate);
    // pkg stdout+stderr is appended so non-interactive runs (cron,
    // CI) can recover the captured output on failure. The jail's
    // basename is sanitised via LogPure::sanitizeName.
    auto logsDir = Config::get().logs;
    Util::Fs::mkdirIfNotExists(logsDir, 0750);
    auto logFile = LogPure::createLogPath(logsDir, "create",
                                           Util::filePathToBareName(crateFileName));
    LOG("installing packages ... (output -> " << logFile << ")")
    installAndAddPackagesInJail(jailPath, spec.pkgInstall, spec.pkgAdd,
                                spec.pkgLocalOverride, spec.pkgNuke, spec.pkgKeepPkg, logFile);
    LOG("done installing packages")
  }

  // 1.1.64: run/user — make sure the account exists in the image when the
  // spec names one that no package created (pw(8) in the chroot picks the
  // uid; `crate run` repeats the check for older crates and templates).
  if (!spec.runUser.empty() && spec.runUser != "root") {
    std::string passwd;
    {
      std::ifstream f(STR(jailPath << "/etc/master.passwd"), std::ios::binary);
      std::ostringstream ss; ss << f.rdbuf(); passwd = ss.str();
    }
    PasswdPure::User found;
    if (PasswdPure::lookupUser(passwd, spec.runUser, found)) {
      LOG("run/user: account '" << spec.runUser << "' exists in the jail (uid " << found.uid << ")")
    } else {
      LOG("run/user: creating the account '" << spec.runUser << "' in the jail")
      Util::execCommand({CRATE_PATH_CHROOT, jailPath, CRATE_PATH_PW, "useradd", spec.runUser,
                         "-m", "-s", "/bin/sh", "-c", "crate run/user"},
                        CSTR("create the run/user account '" << spec.runUser << "' in jail"));
    }
  }

  // unmount
  LOG("unmounting devfs in jail")
  mountDevfs.unmount();
  LOG("unmounting pkg cache in jail")
  mountPkgCache.unmount();

  // remove parts that aren't needed
  if (thin) {
    LOG("thin jail: base trimming (base/keep, base/remove) skipped — the userland is the host's")
  } else {
    LOG("removing unnecessary parts")
    removeRedundantJailParts(jailPath, spec);
  }

  // remove /etc/resolv.conf in the jail directory (unless etc/keep asked
  // for it; `crate run` writes its own when the spec has networking)
  if (std::find(spec.etcKeep.begin(), spec.etcKeep.end(), "resolv.conf") == spec.etcKeep.end())
    Util::Fs::unlink(STR(jailPath << "/etc/resolv.conf"));

  // write the +CRATE-SPEC file
  LOG("write the +CRATE.SPEC file")
  Util::Fs::copyFile(args.createSpec, STR(jailPath << "/+CRATE.SPEC"));

  // scripts: end-create
  runScript("create:end");

  // 1.1.58: drop the host mounts before packing — the mount points go
  // into the archive as empty directories.
  for (auto &m : hostMounts) {
    LOG("thin jail: unmount host directory")
    m->unmount();
  }
  hostMounts.clear();

  // pack the jail into a .crate file
  LOG("creating the crate file " << crateFileName)
  Util::execPipeline(
    {{CRATE_PATH_TAR, "cf", "-", "-C", jailPath, "."}, {CRATE_PATH_XZ, Cmd::xzThreadsArg, "--extreme"}},
    "compress the jail directory into the crate file", "", crateFileName);
  Util::Fs::chown(crateFileName, myuid, mygid);

  // remove the create directory
  destroyJailDir.doNow();

  // finished
  std::cout << "the crate file '" << crateFileName << "' has been created" << std::endl;
  LOG("'create' command has succeeded")
  return true;
}
