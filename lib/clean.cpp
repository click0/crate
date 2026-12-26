// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "fw_lease_pure.h"   // 1.1.127: tenant anchors
#include <net/if.h>          // 1.1.128: if_nametoindex
#include "args.h"
#include "auto_fw_pure.h"
#include "clean_pure.h"   // 1.1.151: a killed run's jail and socket directories
#include "ctx.h"
#include "epair_run_pure.h"   // 1.1.150: a killed run's epair pair
#include "run_net.h"
#include "ipfw_ops.h"
#include "jail_query.h"
#include "mount_at.h"         // 1.1.152: a killed run's mounts
#include "privops_client.h"   // 1.1.152
#include "locs.h"
#include "network_lease.h"
#include "stack_pure.h"   // 1.1.104: stack member leases
#include "network_lease6.h"
#include "pathnames.h"
#include "pfctl_ops.h"
#include "spec_registry.h"
#include "restart.h"    // 1.1.159: the marks of killed runs
#include "dir_lock.h"   // 1.1.69: skip directories a run/create holds
#include "run_pure.h"   // 1.1.72: jailXnamePid
#include "cow.h"        // 1.1.110: a killed run's persistent cow state
#include "cow_pure.h"
#include "runtime_paths_pure.h"   // 1.1.73: rootJailsRoot
#include "util.h"
#include "throttle.h"   // 1.1.161
#include "warm_pure.h"   // 1.1.106: a killed warm-base run's clone
#include "warm_run.h"
#include "err.h"

#include <rang.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#define ERR(msg...) \
  ERR2("clean", msg)

// Collect paths of all running jail roots (uses libjail API)
static std::set<std::string> getRunningJailPaths() {
  std::set<std::string> paths;
  for (auto &j : JailQuery::getAllJails())
    if (!j.path.empty())
      paths.insert(j.path);
  return paths;
}

// 1.1.151: the jails of runs that are gone. A run removes its jail when it
// ends; one killed with -9 leaves it (persist). A run is gone when nobody
// holds the lock it keeps on the jail directory (DirLock) and the pid in
// the jail's kernel name, when it has one, is no process. With a unionfs
// cow the lock is under the overlay: the run's lock on the upper layer
// says it then.
static void cleanJails(bool dryRun, unsigned &cleaned) {
  std::cout << rang::style::bold << "Scanning for jails of runs that are gone..."
            << rang::style::reset << std::endl;
  const bool root = ::geteuid() == 0;
  for (const auto &j : JailQuery::getAllJails(/*crateOnly=*/true)) {
    if (j.dying) continue;
    const auto owner = RuntimePathsPure::crateJailOwnerUid(j.path);
    if (!root && owner != (int64_t)::geteuid()) continue;
    if (RuntimePathsPure::crateJailDirName(j.path).compare(0, 5, "jail-") != 0) continue;
    CleanPure::JailState s;
    s.callerRoot = root;
    s.dirLocked = DirLock::isLocked(j.path) || DirLock::isLocked(CowPure::unionUpperEphemeral(j.path))
        || DirLock::isLocked(CowPure::unionUpperPersistent(RunPure::containerNameOfJail(j.name, j.path)));
    long pid = 0;
    if (RunPure::jailXnamePid(j.name, pid)) {
      s.pidKnown = true;
      s.pidAlive = ::kill((pid_t)pid, 0) == 0 || errno == EPERM;
    }
    s.processes = JailQuery::processCount(j.jid);
    const auto kids = JailQuery::getJailParam(j.jid, "children.cur");
    s.children = kids == "0" ? 0 : 1;   // not told: not none
    const auto fate = CleanPure::jailFate(s);
    if (fate == CleanPure::JailFate::Live) continue;
    const std::string what = STR("jail " << j.name << " (jid " << j.jid << ", " << j.path << ")");
    if (fate == CleanPure::JailFate::LeftAlone) {
      std::cout << "  the " << what << " runs on without its crate run — `crate stop " << j.jid
                << "` ends it" << std::endl;
    } else if (dryRun) {
      std::cout << "  [dry-run] would remove the empty " << what << ": its crate run is gone" << std::endl;
    } else {
      std::cout << "  removing the empty " << what << ": its crate run is gone" << std::endl;
      try {
        Util::execCommand(RunPure::jailRemoveArgv(std::to_string(j.jid), /*force=*/false), "remove the jail");
        cleaned++;
      } catch (const std::exception &e) {
        std::cerr << rang::fg::yellow << "  warning: " << e.what() << rang::style::reset << std::endl;
      }
    }
  }
}

// 1.1.152: what runs (and creates) that are gone left mounted in their
// jail directories: the jail's /dev, shares, tmpfs and socket directories,
// and the overlay of a unionfs cow (CleanPure::leftMounts). They held the
// directory, and the host's socket directories, until root unmounted them
// by hand, and counted toward a user's rootless.quotas. A directory is
// taken when no jail runs in it and nobody holds its lock, which a run
// keeps until its own unmounts are done. Never by force: a mount in use
// stays, and its directory with it.
// Root unmounts by fsid, so what a user makes of the path (a symlink to
// another jail) does not matter; a user asks crated, for the user's own.
// Dry run: what would go is added to `wouldGo`.
// 1.1.153: `socketDirs` gets the socket directories of the host those
// mounts showed, with the uid whose jail it was. The mount table alone says
// where a run made them: beside a shared socket, that can be anywhere.
static void unmountLeftovers(const std::vector<std::string> &jailDirs, const std::set<std::string> &runningPaths,
                             bool dryRun, std::multiset<std::string> &wouldGo,
                             std::map<std::string, uid_t> &socketDirs) {
  std::vector<Util::Fs::MountEntry> all;
  if (!Util::Fs::listMounts(all)) return;
  const bool root = ::geteuid() == 0;
  std::set<std::string> dirs;
  for (const auto &m : all) {
    const auto dir = RuntimePathsPure::treePathOf(m.on);
    for (const auto &parent : jailDirs) {
      if (dir == parent || !CleanPure::isUnder(dir, parent)) continue;
      const auto name = dir.substr(parent.size() + 1, dir.find('/', parent.size() + 1) - parent.size() - 1);
      if (name.compare(0, 5, "jail-") == 0 || name.compare(0, 14, "chroot-create-") == 0)
        dirs.insert(parent + "/" + name);
    }
  }
  const auto socket = root ? std::string() : PrivOpsClient::detectSocketPath();
  for (const auto &dir : dirs) {
    int64_t owner = 0;
    for (const auto &parent : jailDirs)   // …/<uid>/<name>
      if (dir.compare(0, parent.size() + 1, parent + "/") == 0 && parent != Locations::jailDirectoryPath)
        owner = std::strtoll(CleanPure::leafOf(parent).c_str(), nullptr, 10);
    if (!root && owner != (int64_t)::geteuid()) continue;
    bool used = false;
    for (const auto &p : runningPaths)
      if (CleanPure::isUnder(p, dir)) used = true;
    const auto left = CleanPure::leftMounts(all, dir, owner > 0 ? RuntimePathsPure::viewPathOf((uint32_t)owner, dir)
                                                                : std::string());
    // under a unionfs cow the run's lock on the directory cannot be seen:
    // the one on the upper layer says it
    for (const auto &m : left)
      if (m.fstype == "unionfs")
        used = used || DirLock::isLocked(CowPure::unionUpperEphemeral(dir))
            || DirLock::isLocked(CowPure::unionUpperPersistent(RunPure::containerNameOfJail("", dir)));
    if (used || left.empty() || DirLock::isLocked(dir)) continue;
    std::set<std::string> asked;
    for (const auto &m : left) {
      if (const auto shown = CleanPure::socketDirShown(m); !shown.empty())
        socketDirs.emplace(shown, (uid_t)owner);   // takeSocketDir sees whether it is still mounted
      if (dryRun) {
        std::cout << "  [dry-run] would unmount: " << m.on << " (" << m.fstype << ")" << std::endl;
        wouldGo.insert(m.on);
        continue;
      }
      std::string why;
      if (root) {
        if (MountAt::unmountFs(m.fsid, why) == 0) why.clear();
        else if (why.empty()) why = "unmount failed";
      } else {
        // one request takes the mount in the tree and the one in the view
        const auto target = RuntimePathsPure::treePathOf(m.on);
        if (!asked.insert(target).second) continue;
        if (socket.empty()) {
          why = "needs root, or crated's privops socket";
        } else {
          auto resp = PrivOpsClient::sendRequest(socket, PrivOpsClient::buildUnmountNullfs(target, /*force=*/false));
          if (!resp.transportError.empty()) why = resp.transportError;
          else if (resp.status >= 400) why = STR(resp.status << ": " << resp.body);
        }
      }
      if (why.empty())
        std::cout << "  unmounted: " << m.on << " (" << m.fstype << ")" << std::endl;
      else
        std::cerr << rang::fg::yellow << "  warning: could not unmount " << m.on << " (" << m.fstype << "): "
                  << why << rang::style::reset << std::endl;
    }
  }
}

// When a directory was made. Its mtime says less than that: UFS notes a
// change and takes the time for it at the next stat(2), so a directory
// minutes old was as new as the first look at it.
static time_t madeAt(const struct stat &sb) {
#ifdef __FreeBSD__
  if (sb.st_birthtim.tv_sec > 0) return sb.st_birthtim.tv_sec;   // not every file system has it
#endif
  return sb.st_mtime;
}

// 1.1.151: a directory a run that is gone made for host sockets (Wayland,
// sound, X11, shared ones): `name` in the directory open as `pfd`. Taken:
// one that is `owner`'s, that no process has locked (run_gui.cpp
// holdSocketDir), no nullfs mount shows (a jail may still have it, and a
// crate before 1.1.151 did not lock), and that holds nothing but sockets.
// Those are hard links, or dead with their run: the host's own socket
// stays. By descriptor: no symlink is followed.
// 1.1.152: `wouldGo` are the mount points a dry run would have freed.
static void takeSocketDir(int pfd, const std::string &parent, const std::string &name, std::optional<uid_t> owner,
                          long minAge, bool dryRun, const std::multiset<std::string> &wouldGo, unsigned &cleaned) {
  const std::string path = parent + "/" + name;
  const int fd = ::openat(pfd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return;
  DIR *d = ::fdopendir(fd);   // closes fd, and with it the lock
  if (!d) { ::close(fd); return; }
  struct stat sb;
  std::vector<Util::Fs::MountEntry> mounted;
  bool take = ::fstat(fd, &sb) == 0 && (!owner || sb.st_uid == *owner)
      && ::time(nullptr) - madeAt(sb) >= minAge
      && ::flock(fd, LOCK_EX | LOCK_NB) == 0
      && Util::Fs::listMounts(mounted);
  for (const auto &m : mounted)
    if (m.fstype == "nullfs" && CleanPure::leafOf(m.from) == name && !wouldGo.count(m.on)) take = false;
  std::vector<std::string> socks;
  if (take)
    while (struct dirent *ent = ::readdir(d)) {
      const std::string leaf = ent->d_name;
      if (leaf == "." || leaf == "..") continue;
      if (::fstatat(fd, leaf.c_str(), &sb, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISSOCK(sb.st_mode)) {
        std::cout << "  " << path << " holds more than sockets — left alone" << std::endl;
        take = false;
        break;
      }
      socks.push_back(leaf);
    }
  if (take && dryRun) {
    std::cout << "  [dry-run] would remove: " << path << std::endl;
  } else if (take) {
    std::cout << "  removing: " << path << std::endl;
    for (const auto &leaf : socks) ::unlinkat(fd, leaf.c_str(), 0);
    if (::unlinkat(pfd, name.c_str(), AT_REMOVEDIR) == 0)
      cleaned++;
    else
      std::cerr << rang::fg::yellow << "  warning: " << path << ": " << ::strerror(errno)
                << rang::style::reset << std::endl;
  }
  ::closedir(d);
}

// Every one in `parent` (the caller's; root: anyone's), but those in
// `done`, seen already (1.1.153)
static void cleanSocketDirs(const std::string &parent, const std::set<std::string> &done, bool dryRun,
                            const std::multiset<std::string> &wouldGo, unsigned &cleaned) {
  const int pfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (pfd < 0) return;
  DIR *dir = ::fdopendir(pfd);
  if (!dir) { ::close(pfd); return; }
  std::vector<std::string> names;
  while (struct dirent *ent = ::readdir(dir))
    if (CleanPure::isSocketDirName(ent->d_name) && !done.count(parent + "/" + ent->d_name))
      names.push_back(ent->d_name);
  const auto owner = ::geteuid() == 0 ? std::nullopt : std::optional<uid_t>(::geteuid());
  for (const auto &name : names)
    takeSocketDir(pfd, parent, name, owner, CleanPure::kSocketDirMinAge, dryRun, wouldGo, cleaned);
  ::closedir(dir);
}

// 1.1.153: the ones the mounts of a run that is gone showed, wherever they
// are. A user chooses what a mount of theirs shows: root takes only a
// directory of the user whose jail it was, on a path with no symlink in
// it. (A user's own rights bound what the user takes; the walk without
// symlinks would need every directory on the way to be readable.)
// Their run is known to be gone, so their age does not matter.
// Returns the ones it could look at.
static std::set<std::string> cleanShownSocketDirs(const std::map<std::string, uid_t> &socketDirs, bool dryRun,
                                                  const std::multiset<std::string> &wouldGo, unsigned &cleaned) {
  std::set<std::string> seen;
  for (const auto &[path, owner] : socketDirs) {
    const auto name = CleanPure::leafOf(path);
    const auto parent = path.substr(0, path.size() - name.size() - 1);
    if (parent.empty()) continue;   // in "/": crate makes none there
    if (::geteuid() != 0) {
      const int pfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (pfd < 0) continue;
      takeSocketDir(pfd, parent, name, owner, 0, dryRun, wouldGo, cleaned);
      ::close(pfd);
      seen.insert(path);
      continue;
    }
    try {
      const MountAt::Point at(parent, MountAt::Walk::NoSymlinks);
      if (!at.isDir()) continue;
      takeSocketDir(at.dirFd(), parent, name, owner, 0, dryRun, wouldGo, cleaned);
      seen.insert(path);
    } catch (const std::exception &e) {
      if (::access(path.c_str(), F_OK) == 0)
        std::cerr << rang::fg::yellow << "  warning: " << path << ": " << e.what()
                  << rang::style::reset << std::endl;
    }
  }
  return seen;
}

bool cleanCrates(const Args &args) {
  bool dryRun = args.cleanDryRun;
  unsigned cleaned = 0;

  // 1.1.163: every step below takes what no jail that runs has. When the
  // jails cannot be listed, that is everything: the directories, mounts,
  // firewall rules and pipes of the jails that do run. (The list came
  // back empty, without an error, and was read as "no jail runs".)
  {
    bool listed = true;
    (void)JailQuery::getAllJails(/*crateOnly=*/false, &listed);
    if (!listed)
      ERR("the jails cannot be listed (jail_get(2) and jls(8) both failed): crate clean tells what is left "
          "over by the jails that run, and deleted nothing")
  }

  // 0. 1.1.151: first — what a jail held is free for the steps below
  try {
    cleanJails(dryRun, cleaned);
  } catch (const std::exception &e) {
    std::cerr << rang::fg::yellow << "  skipping the jail scan: " << e.what()
              << rang::style::reset << std::endl;
  }

  auto runningPaths = getRunningJailPaths();

  // 1. Clean orphaned jail directories under /var/run/crate/
  std::cout << rang::style::bold << "Scanning for orphaned jail directories..."
            << rang::style::reset << std::endl;
  // 1.1.39: also sweep the per-user roots /var/run/crate/<uid>/ where
  // rootless `crate run` places its jail directories. 1.1.73: root's are
  // in /var/run/crate/0 (one of them); /var/run/crate itself only holds
  // those of earlier releases.
  std::vector<std::string> jailDirs{std::string(Locations::jailDirectoryPath)};
  if (DIR *top = ::opendir(Locations::jailDirectoryPath)) {
    struct dirent *ent;
    while ((ent = ::readdir(top)) != nullptr) {
      std::string name = ent->d_name;
      if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
      auto p = std::string(Locations::jailDirectoryPath) + "/" + name;
      struct stat sb;
      if (::lstat(p.c_str(), &sb) == 0 && S_ISDIR(sb.st_mode)) jailDirs.push_back(p);
    }
    ::closedir(top);
  }
  // 1.1.152: /var/run/crate may be searched but not listed by a user
  // (runtimeRootMode), who never got to their own directories here
  if (::geteuid() != 0) {
    const auto own = RuntimePathsPure::perUserRoot((uint32_t)::geteuid());
    struct stat sb;
    if (std::find(jailDirs.begin(), jailDirs.end(), own) == jailDirs.end()
        && ::lstat(own.c_str(), &sb) == 0 && S_ISDIR(sb.st_mode))
      jailDirs.push_back(own);
  }
  // 1.1.152: first what is mounted in them. stillMounted: the mount points
  // at or under a path, less what a dry run would have unmounted.
  std::multiset<std::string> wouldGo;
  std::map<std::string, uid_t> socketDirs;   // 1.1.153
  unmountLeftovers(jailDirs, runningPaths, dryRun, wouldGo, socketDirs);
  auto stillMounted = [&wouldGo](const std::string &path) {
    auto gone = wouldGo;
    std::vector<std::string> out;
    for (const auto &m : Util::Fs::mountsUnder(path)) {
      if (auto it = gone.find(m); it != gone.end()) gone.erase(it);
      else out.push_back(m);
    }
    return out;
  };
  for (const auto &jailDir : jailDirs) {
    // 1.1.106: the datasets directly under the one holding this directory,
    // with their origins — where a --warm-base run's clone lives (one quiet
    // `zfs list` per directory, asked only when an orphan needs it).
    // 1.1.109: and their mountpoints; a plain run's own dataset lives there
    // too.
    std::string parentDs;
    std::map<std::string, WarmPure::ChildDataset> children;
    bool childrenRead = false;
    auto childOf = [&](const std::string &ds) -> const WarmPure::ChildDataset * {
      if (!childrenRead) {
        childrenRead = true;
        if (!parentDs.empty())
          try {
            children = WarmPure::parseChildDatasets(Util::execCommandGetOutput(
              WarmPure::buildChildDatasetsArgv(parentDs), "list the datasets of the jails directory"));
          } catch (...) {}
      }
      auto it = children.find(ds);
      return it == children.end() ? nullptr : &it->second;
    };
    if (Util::Fs::isOnZfs(jailDir))
      parentDs = Util::Fs::getZfsDataset(jailDir);
    DIR *dir = ::opendir(jailDir.c_str());
    if (dir) {
      struct dirent *ent;
      while ((ent = ::readdir(dir)) != nullptr) {
        std::string name = ent->d_name;
        if (name == "." || name == "..") continue;
        // 1.1.69: `crate create` works in chroot-create-<name>-<hex>
        // under the same root; a create killed half-way left it
        // forever (nothing swept it).
        if (name.find("jail-") != 0 && name.find("chroot-create-") != 0) continue;
        auto fullPath = jailDir + "/" + name;
        struct stat sb;
        // 1.1.159: the mark of a killed run with a restart policy
        if (Restart::isLeft(fullPath)) {
          if (dryRun) {
            std::cout << "  [dry-run] would remove: " << fullPath << std::endl;
          } else if (::unlink(fullPath.c_str()) == 0) {
            std::cout << "  removing: " << fullPath << std::endl;
            cleaned++;
          }
          continue;
        }
        if (::stat(fullPath.c_str(), &sb) != 0 || !S_ISDIR(sb.st_mode))
          continue;
        // Check if this directory is a running jail root
        if (runningPaths.count(fullPath) > 0)
          continue;
        // 1.1.69: a `crate run` between mkdir and jail_set (extracting,
        // mounting) or a `crate create` in progress holds a flock on the
        // directory. It is not an orphan — it is a container being born.
        if (DirLock::isLocked(fullPath)) {
          std::cout << "  in use (a crate run/create holds it): " << fullPath << " — skipped" << std::endl;
          continue;
        }
        // 1.1.106: a `crate run --warm-base` killed before its teardown
        // left its ZFS clone mounted here. rmdirHier refuses a mount point
        // (1.1.72), so it was reported on every clean and never went:
        // destroy it the way the run's own teardown does. A clone that is
        // no longer mounted there (unmounted by hand) is found by its name,
        // <dataset of the jails directory>/<directory name>.
        // 1.1.109: a plain run's own dataset the same way. Either is
        // recognised by its name and its mountpoint (this directory), no
        // longer by a @warmrun-* origin — so a jail-* directory a rootless
        // user makes in their own root does not name root's run dataset.
        // 1.1.110: an ephemeral unionfs cow's upper layer (<jail dir>.cow)
        // stays while the overlay of a killed run is still mounted on its
        // jail directory — it goes with the next clean, after that one.
        if (name.size() > 4 && name.compare(name.size() - 4, 4, ".cow") == 0) {
          const auto jailOf = fullPath.substr(0, fullPath.size() - 4);
          if (!stillMounted(jailOf).empty()) {
            std::cout << "  " << fullPath << ": the cow layer of " << jailOf
                      << ", which still has file systems mounted — skipped" << std::endl;
            continue;
          }
        }
        std::string ds = Util::Fs::getZfsDatasetMountedAt(fullPath);
        // 1.1.110: a persistent cow state a killed run left mounted is
        // unmounted, never destroyed — it is the container's data
        if (!ds.empty() && CowPure::isStateDataset(ds)) {
          std::vector<std::string> inner;
          for (const auto &m : stillMounted(fullPath))
            if (m != fullPath) inner.push_back(m);
          if (!inner.empty()) {
            std::cerr << rang::fg::yellow << "  warning: the persistent cow state " << ds << " on " << fullPath
                      << " still has file systems mounted under it (" << inner[0] << (inner.size() > 1 ? ", …" : "")
                      << ") — not unmounted; unmount them and run again" << rang::style::reset << std::endl;
          } else if (dryRun) {
            std::cout << "  [dry-run] would unmount the persistent cow state " << ds << " (on " << fullPath << ")" << std::endl;
          } else {
            std::cout << "  unmounting the persistent cow state " << ds << " (on " << fullPath << "; it is kept)" << std::endl;
            if (Cow::unmountState(ds, fullPath, [](const std::string &m) { std::cout << "  " << m << std::endl; })) {
              cleaned++;
              ::rmdir(fullPath.c_str());
            }
          }
          continue;
        }
        if (ds.empty() && !parentDs.empty() && name.compare(0, 5, "jail-") == 0)
          ds = parentDs + "/" + name;
        const WarmPure::ChildDataset *child = ds.empty() ? nullptr : childOf(ds);
        if (child) {
          const std::string origin = child->origin;
          if (WarmPure::isRunDataset(ds, name, child->mountpoint, fullPath)) {
            // what is still mounted inside (in use, or not crate's:
            // unmountLeftovers) keeps it, as for rmdirHier
            std::vector<std::string> inner;
            unsigned atDir = 0;
            for (const auto &m : stillMounted(fullPath))
              if (m != fullPath) inner.push_back(m);
              else if (++atDir > 1) inner.push_back(m);   // 1.1.110: a unionfs cow overlay on top of it
            if (!inner.empty()) {
              std::cerr << rang::fg::yellow << "  warning: the run's dataset " << ds << " on " << fullPath
                        << " still has file systems mounted under it (" << inner[0] << (inner.size() > 1 ? ", …" : "")
                        << ") — not destroyed; unmount them and run again" << rang::style::reset << std::endl;
              continue;
            }
            if (dryRun) {
              std::cout << "  [dry-run] would destroy the run's dataset " << ds << " (on " << fullPath
                        << ")" << std::endl;
            } else {
              std::cout << "  destroying the run's dataset " << ds << " (on " << fullPath << ")" << std::endl;
              if (WarmRun::destroyClone(ds, WarmPure::runOriginSnapshot(origin), true)) {
                cleaned++;
                ::rmdir(fullPath.c_str());   // the mount point, empty now (a non-empty one stays)
              }
            }
            continue;
          }
        }
        // 1.1.129: a per-user jail ran from crated's view of this tree; what
        // is still mounted there (unmountLeftovers) is not under fullPath,
        // and keeps the directory, as for rmdirHier
        if (int64_t owner = RuntimePathsPure::crateJailOwnerUid(fullPath); owner > 0) {
          const auto view = RuntimePathsPure::viewPathOf((uint32_t)owner, fullPath);
          const auto inner = view.empty() ? std::vector<std::string>() : stillMounted(view);
          if (!inner.empty()) {
            std::cerr << rang::fg::yellow << "  warning: " << fullPath << " still has file systems mounted in"
                      << " its view (" << inner[0] << (inner.size() > 1 ? ", …" : "")
                      << ") — not removed; unmount them and run again" << rang::style::reset << std::endl;
            continue;
          }
        }
        // Orphaned directory
        if (const auto inner = dryRun ? stillMounted(fullPath) : std::vector<std::string>(); !inner.empty()) {
          std::cout << "  " << fullPath << " still has file systems mounted under it (" << inner[0]
                    << (inner.size() > 1 ? ", …" : "") << ") — would not be removed" << std::endl;
        } else if (dryRun) {
          std::cout << "  [dry-run] would remove: " << fullPath << std::endl;
        } else {
          std::cout << "  removing: " << fullPath << std::endl;
          try {
            Util::Fs::rmdirHier(fullPath);
            cleaned++;
          } catch (const std::exception &e) {
            std::cerr << rang::fg::yellow << "  warning: failed to remove " << fullPath
                      << ": " << e.what() << rang::style::reset << std::endl;
          }
        }
      }
      ::closedir(dir);
    }
  }

  // 2. Clean stale interface directories
  std::cout << rang::style::bold << "Scanning for stale interface records..."
            << rang::style::reset << std::endl;
  {
    auto ifaceDir = std::string(Locations::jailDirectoryPath) + Locations::jailSubDirectoryIfaces;
    DIR *dir = ::opendir(ifaceDir.c_str());
    if (dir) {
      struct dirent *ent;
      while ((ent = ::readdir(dir)) != nullptr) {
        std::string name = ent->d_name;
        if (name == "." || name == "..") continue;
        auto fullPath = ifaceDir + "/" + name;
        // Check if parent jail still exists
        bool found = false;
        for (auto &p : runningPaths)
          if (p.find(name) != std::string::npos) { found = true; break; }
        if (found) continue;
        if (dryRun) {
          std::cout << "  [dry-run] would remove: " << fullPath << std::endl;
        } else {
          std::cout << "  removing: " << fullPath << std::endl;
          try {
            Util::Fs::rmdirFlat(fullPath);
            cleaned++;
          } catch (...) {
            // Ignore errors on interface cleanup
          }
        }
      }
      ::closedir(dir);
    }
  }

  // 1.1.151: where a run makes them: XDG_RUNTIME_DIR (the caller's), the
  // X servers' directory, and for a shared socket the directory it is in —
  // of those /var/run, where seatd has its own.
  // 1.1.153: first where the mounts just taken say
  std::cout << rang::style::bold << "Scanning for socket directories of runs that are gone..."
            << rang::style::reset << std::endl;
  {
    std::set<std::string> parents{"/tmp/.X11-unix", "/var/run"};
    if (const char *xdg = ::getenv("XDG_RUNTIME_DIR"); xdg && xdg[0] == '/')
      parents.insert(CleanPure::withoutTrailingSlash(xdg));
    const auto seen = cleanShownSocketDirs(socketDirs, dryRun, wouldGo, cleaned);
    for (const auto &p : parents)
      cleanSocketDirs(p, seen, dryRun, wouldGo, cleaned);
  }

  // 1.1.150: the epair pairs of runs that are gone. A run destroys its
  // pair when it ends; one killed with -9 left it on the host for good.
  // Only the pairs a run marked as its own (EpairRunPure), with both
  // halves on the host: while a jail has the other half, the pair is in
  // use. A user's own pairs go through crated; root's go here.
  std::cout << rang::style::bold << "Scanning for epair pairs of runs that are gone..."
            << rang::style::reset << std::endl;
  try {
    const auto left = EpairRunPure::leftBehind(
      Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, "-a"}, "list the host's interfaces"),
      [](unsigned pid) { return ::kill((pid_t)pid, 0) == 0 || errno == EPERM; });
    for (const auto &p : left) {
      if (::geteuid() != 0 && p.uid != (uint32_t)::geteuid()) continue;   // another user's
      const std::string what = STR("epair pair " << p.host << " of a crate run that is gone (pid " << p.pid
                                   << ", uid " << p.uid << ")");
      if (dryRun) {
        std::cout << "  [dry-run] would destroy the " << what << std::endl;
        continue;
      }
      std::cout << "  destroying the " << what << std::endl;
      try {
        if (p.bridge.empty()) {
          RunNet::teardownIface(p.host);
        } else {
          RunNet::BridgeInfo b;
          b.ifaceA = p.host;
          b.bridgeIface = p.bridge;
          RunNet::destroyBridgeEpair(b);
          RunNet::destroyAutoBridgeIfUnused(p.bridge, "");   // the last member out takes a bridge crate made
        }
      } catch (const std::exception &e) {
        std::cerr << rang::fg::yellow << "  warning: " << p.host << ": " << e.what()
                  << rang::style::reset << std::endl;
      }
      if (!Util::interfaceExists(p.host)) cleaned++;
    }
  } catch (const std::exception &e) {
    std::cerr << rang::fg::yellow << "  skipping the epair scan: " << e.what()
              << rang::style::reset << std::endl;
  }

  // 3. Clean stale PID entries in ctx files
  std::cout << rang::style::bold << "Cleaning stale context entries..."
            << rang::style::reset << std::endl;
  {
    // FwUsers: remove dead PIDs
    try {
      auto fwUsers = Ctx::FwUsers::lock();
      // 1.1.27: the old comment claimed "FwUsers internally does garbage
      // collection" — it did not; this block only locked and unlocked,
      // so stale pids from SIGKILLed runs kept the shared NAT rule alive
      // forever. Now an explicit GC (lock() reads lazily, so this is
      // what actually loads, prunes, and marks the file dirty).
      if (!dryRun) {
        fwUsers->garbageCollect();
        fwUsers->unlock();
      } else {
        std::cout << "  [dry-run] would clean stale firewall user entries" << std::endl;
        fwUsers->unlock();
      }
    } catch (...) {
      // Context files may not exist yet — that's fine
    }

    // FwSlots: remove dead PIDs
    try {
      auto fwSlots = Ctx::FwSlots::lock();
      // FwSlots internally does garbage collection on dead PIDs
      if (!dryRun)
        fwSlots->unlock();
      else {
        std::cout << "  [dry-run] would clean stale firewall slot entries" << std::endl;
        fwSlots->unlock();
      }
    } catch (...) {
      // Context files may not exist yet — that's fine
    }
  }

  // 4. Clean stale COW overlay directories
  std::cout << rang::style::bold << "Scanning for stale COW overlays..."
            << rang::style::reset << std::endl;
  // 1.1.73: root's overlays sit next to its jails in /var/run/crate/0;
  // the old place is still swept for those left by earlier releases.
  for (const auto &jailDir : {std::string(Locations::jailDirectoryPath), RuntimePathsPure::rootJailsRoot()}) {
    DIR *dir = ::opendir(jailDir.c_str());
    if (dir) {
      struct dirent *ent;
      while ((ent = ::readdir(dir)) != nullptr) {
        std::string name = ent->d_name;
        if (name.find("-cow-writable") == std::string::npos) continue;
        auto fullPath = jailDir + "/" + name;
        struct stat sb;
        if (::stat(fullPath.c_str(), &sb) != 0 || !S_ISDIR(sb.st_mode))
          continue;
        // The corresponding jail directory would be name without "-cow-writable"
        auto baseName = name.substr(0, name.find("-cow-writable"));
        auto basePath = jailDir + "/" + baseName;
        if (runningPaths.count(basePath) > 0)
          continue;
        if (dryRun) {
          std::cout << "  [dry-run] would remove: " << fullPath << std::endl;
        } else {
          std::cout << "  removing: " << fullPath << std::endl;
          try {
            Util::Fs::rmdirHier(fullPath);
            cleaned++;
          } catch (const std::exception &e) {
            std::cerr << rang::fg::yellow << "  warning: failed to remove " << fullPath
                      << ": " << e.what() << rang::style::reset << std::endl;
          }
        }
      }
      ::closedir(dir);
    }
  }

  // 5. Clean orphan ipfw rules / NAT instances (0.8.37)
  // `crate doctor` (0.8.14) has warned about these for a while;
  // this section actually deletes them. Three reserved ranges:
  //
  //   10000..19999  dummynet PIPES (throttle, kPipeBase; swept since 1.1.161)
  //   20000..29999  throttle RULES up to 1.1.161 (a pair per jail); since
  //                 1.1.162 every bind is at one number, the last of the
  //                 OUT range (ThrottlePure::bindRuleFor)
  //   30000..39999  auto-fw NAT instances (per-jail from 0.8.0)
  //   40000..49999  auto-fw NAT-rule pointers (per-jail from 0.8.0)
  //
  // Each is keyed by jid: orphan when no running jail with that
  // jid exists. Pure parsers in AutoFwPure::pickOrphan*; runtime
  // delete via IpfwOps::deleteRule + IpfwOps::deleteNat.
  std::cout << rang::style::bold << "Scanning for orphan ipfw rules / NAT instances..."
            << rang::style::reset << std::endl;
  if (::access(CRATE_PATH_IPFW, X_OK) != 0) {
    std::cout << "  /sbin/ipfw not present — skipping ipfw orphan sweep" << std::endl;
  } else if (!IpfwOps::present()) {
    // 1.1.82: was "ipfw: retrieving config failed: Protocol not available" twice
    std::cout << "  ipfw is not loaded — nothing to scan" << std::endl;
  } else {
    // 1.1.161: when the jails cannot be listed, every rule here would look
    // like one of a jail that is gone. 1.1.163: getAllJails says so now
    // (it never threw); asked again here, the list may be minutes old.
    std::set<int> runningJids;
    bool jailsKnown = true;
    for (auto &j : JailQuery::getAllJails(/*crateOnly=*/true, &jailsKnown))
      runningJids.insert(j.jid);
    if (!jailsKnown)
      std::cerr << rang::fg::yellow << "  warning: cannot list the jails — the ipfw rules are left alone"
                << rang::style::reset << std::endl;

    // 5a. orphan auto-fw rules (40000-range) + the throttle's binds
    // (20000-range) and pipes (10000-range; 1.1.161 — never swept before).
    if (jailsKnown) try {
      auto out = Util::execCommandGetOutput({CRATE_PATH_IPFW, "-q", "list"},
                                             "ipfw -q list");
      auto autoFw = AutoFwPure::pickOrphanIpfwRulesByJid(out, runningJids);
      for (auto n : autoFw) {
        if (dryRun) {
          std::cout << "  [dry-run] would delete ipfw auto-fw rule " << n << std::endl;
        } else {
          std::cout << "  deleting ipfw auto-fw rule " << n << std::endl;
          try { IpfwOps::deleteRule(n); cleaned++; }
          catch (const std::exception &e) {
            std::cerr << rang::fg::yellow << "  warning: deleteRule "
                      << n << ": " << e.what()
                      << rang::style::reset << std::endl;
          }
        }
      }
      // ThrottlePure::leftoversBut: a bind by its pipe, a pipe that no
      // rule of the operator's uses
      cleaned += Throttle::sweepGone(runningJids, dryRun);
    } catch (const std::exception &e) {
      std::cerr << rang::fg::yellow
                << "  warning: ipfw -q list failed: " << e.what()
                << rang::style::reset << std::endl;
    }

    // 5b. orphan NAT instances (30000-range). Separate ipfw call
    // because `nat list` and `list` are different commands.
    if (jailsKnown) try {
      // 1.1.128: `nat show` alone is "Please specify action" on 14.x
      auto natOut = Util::execCommandGetOutput({CRATE_PATH_IPFW, "nat", "show", "config"},
                                                "ipfw nat show config");
      auto orphanNats = AutoFwPure::pickOrphanIpfwNatIds(natOut, runningJids);
      for (auto n : orphanNats) {
        if (dryRun) {
          std::cout << "  [dry-run] would delete ipfw NAT instance " << n << std::endl;
        } else {
          std::cout << "  deleting ipfw NAT instance " << n << std::endl;
          try { IpfwOps::deleteNat(n); cleaned++; }
          catch (const std::exception &e) {
            std::cerr << rang::fg::yellow << "  warning: deleteNat "
                      << n << ": " << e.what()
                      << rang::style::reset << std::endl;
          }
        }
      }
    } catch (...) {
      // ipfw nat show fails on hosts without ipfw_nat.ko loaded —
      // that's fine, no NAT instances to clean either way.
    }
  }

  // 6. Clean orphan spec-registry entries (0.8.34)
  // The registry maps {jail-name -> abs-path-of-.crate-file} and
  // is populated by `crate run -f` (since 0.8.21). Entries
  // intentionally persist past stop/restart so the daemon's
  // control-plane PostStart can find the path again. But when
  // the operator deletes the .crate file from disk, the entry
  // becomes a dangling pointer — PostStart returns 410 Gone,
  // confusingly. This section sweeps those.
  std::cout << rang::style::bold << "Scanning for spec-registry orphans..."
            << rang::style::reset << std::endl;
  {
    try {
      auto entries = SpecRegistry::readAll();
      for (const auto &e : entries) {
        // 1.1.70: a warm-base entry (1.1.69) has no file — its target is
        // the template dataset. stat("") failed for every such entry, so
        // each `crate clean` deleted them all and `crate restart` of a
        // --warm-base container lost its record.
        bool present = false;
        if (!e.warmBase.empty()) {
          try {
            Util::execCommandGetOutput({CRATE_PATH_ZFS, "list", "-H", "-o", "name", e.warmBase},
                                       "check the warm-base dataset of a registry entry");
            present = true;
          } catch (...) {
            present = false;   // `zfs list` fails for a dataset that no longer exists
          }
        } else {
          struct stat sb;
          present = ::stat(e.cratePath.c_str(), &sb) == 0;
        }
        if (present) continue;
        const auto target = SpecRegistryPure::targetOf(e);
        const char *gone = e.warmBase.empty() ? "file" : "dataset";
        if (dryRun) {
          std::cout << "  [dry-run] would remove registry entry: "
                    << e.name << " -> " << target
                    << " (" << gone << " no longer exists)" << std::endl;
        } else {
          std::cout << "  removing registry entry: "
                    << e.name << " -> " << target << " (" << gone << " no longer exists)" << std::endl;
          try {
            SpecRegistry::remove(e.name);
            cleaned++;
          } catch (const std::exception &ex) {
            std::cerr << rang::fg::yellow
                      << "  warning: failed to remove registry entry "
                      << e.name << ": " << ex.what()
                      << rang::style::reset << std::endl;
          }
        }
      }
    } catch (const std::exception &e) {
      // readAll throws on parse errors / permission issues — log,
      // don't abort the rest of the cleanup.
      std::cerr << rang::fg::yellow
                << "  warning: spec-registry read failed: " << e.what()
                << " (skipping orphan sweep)"
                << rang::style::reset << std::endl;
    }
  }

  // 1.1.38: stale pf anchors. Every crate jail gets crate/<name>_pid<pid>;
  // until 1.1.38 the bridge/auto path never flushed it, and a SIGKILLed
  // run never gets to flush either. A dead anchor still carries SNAT +
  // rdr for an IP the lease file will hand to the next jail. Needs
  // /dev/pf (root); under rootless this step is skipped with a note.
  std::cout << std::endl << rang::style::bold
            << "Scanning for stale pf anchors (crate/*)..."
            << rang::style::reset << std::endl;
  if (!PfctlOps::present()) {
    // 1.1.82: was "pfctl: /dev/pf: No such file or directory ... run as root" — said to root
    std::cout << "  pf is not loaded — nothing to scan" << std::endl;
  } else {
    try {
      auto out = Util::execCommandGetOutput(
        {CRATE_PATH_PFCTL, "-a", "crate", "-s", "Anchors"}, "list crate pf anchors");
      std::set<std::string> runningNames;
      for (auto &j : JailQuery::getAllJails())
        runningNames.insert(j.name);
      for (const auto &name : AutoFwPure::parseCrateAnchorJailNames(out)) {
        if (runningNames.count(name)) continue;
        // 1.1.128: crated's isolation anchor crate/-iso-<iface> lives as
        // long as its interface (EpairIsolation)
        const std::string isoIface = AutoFwPure::isolationAnchorIface(name);
        if (!isoIface.empty() && ::if_nametoindex(isoIface.c_str()) != 0) continue;
        // 1.1.127: crated names a per-user jail's anchor <jail>_u<uid>
        // (FwLeasePure::jailAnchor); it lives as long as that jail does
        std::string tenantJail;
        unsigned long tenantUid = 0;
        if (FwLeasePure::tenantAnchor(name, tenantJail, tenantUid) && runningNames.count(tenantJail))
          continue;
        // 1.1.72: the anchor is crate/<name>_pid<N>, but a root-path jail
        // may be named by its jid in the kernel (up to 1.1.153 each was) —
        // the name test alone flushed the SNAT, rdr and firewall policy of
        // every running root jail.
        // The anchor lives as long as its `crate run` (pid N) does; a
        // reused pid only keeps a stale anchor a little longer.
        long pid = 0;
        if (RunPure::jailXnamePid(name, pid) && (::kill((pid_t)pid, 0) == 0 || errno == EPERM))
          continue;
        auto anchor = "crate/" + name;
        if (dryRun) {
          std::cout << "  [dry-run] would flush stale pf anchor: " << anchor << std::endl;
        } else {
          std::cout << "  flushing stale pf anchor: " << anchor << std::endl;
          PfctlOps::flushRules(anchor);   // warns on failure, never throws
          cleaned++;
        }
      }
    } catch (const std::exception &e) {
      std::cerr << rang::fg::yellow
                << "  skipping pf anchor sweep: " << e.what()
                << " (needs /dev/pf — run as root)"
                << rang::style::reset << std::endl;
    }
  }

  // 1.1.38: network-pool leases whose jail is gone. The lease key is the
  // jail directory basename ("jail-<name>-<hex>"), so a lease is live
  // exactly when a running jail's path ends in it. Release is a
  // RunAtEnd in `crate run`, so a SIGKILLed run (or a crash before the
  // handler was armed) kept its address out of the pool forever.
  std::cout << std::endl << rang::style::bold
            << "Scanning for orphaned network-pool leases..."
            << rang::style::reset << std::endl;
  {
    std::set<std::string> liveKeys;
    // 1.1.104: a `crate stack` member's lease ("stack.<id>.<member>") is
    // live while a container of that name runs (the jail directory names
    // it: "jail-<member>-<hex>")
    std::set<std::string> liveContainers;
    for (const auto &p : runningPaths) {
      liveKeys.insert(std::filesystem::path(p).filename().string());
      const auto c = RunPure::containerNameOfJail("", p);
      if (!c.empty()) liveContainers.insert(c);
    }
    auto sweep = [&](const char *label, auto readAll, auto releaseFor) {
      try {
        for (const auto &lease : readAll()) {
          if (liveKeys.count(lease.name)) continue;
          if (std::string member; StackPure::leaseMember(lease.name, member) && liveContainers.count(member))
            continue;
          if (dryRun) {
            std::cout << "  [dry-run] would release orphaned " << label
                      << " lease: " << lease.name << std::endl;
          } else {
            std::cout << "  releasing orphaned " << label << " lease: "
                      << lease.name << std::endl;
            try { releaseFor(lease.name); cleaned++; }
            catch (const std::exception &ex) {
              std::cerr << rang::fg::yellow << "  warning: " << ex.what()
                        << rang::style::reset << std::endl;
            }
          }
        }
      } catch (const std::exception &e) {
        std::cerr << rang::fg::yellow
                  << "  warning: " << label << " lease file unreadable: " << e.what()
                  << " (skipping)" << rang::style::reset << std::endl;
      }
    };
    sweep("IPv4", []{ return NetworkLease::readAll(); },
          [](const std::string &n){ NetworkLease::releaseFor(n); });
    sweep("IPv6", []{ return NetworkLease6::readAll(); },
          [](const std::string &n){ NetworkLease6::releaseFor(n); });
  }

  // Summary
  std::cout << std::endl;
  if (dryRun) {
    std::cout << rang::fg::yellow << "Dry run complete. No changes made."
              << rang::style::reset << std::endl;
  } else {
    std::cout << rang::fg::green << "Cleanup complete: " << cleaned
              << " item" << (cleaned != 1 ? "s" : "") << " removed."
              << rang::style::reset << std::endl;
  }

  return true;
}
