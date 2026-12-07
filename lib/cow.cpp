// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "cow.h"
#include "cow_pure.h"
#include "warm_run.h"
#include "pathnames.h"
#include "util.h"
#include "err.h"

#include <rang.hpp>

#include <sys/file.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

#include <iostream>

#define ERR(msg...) ERR2("cow", msg)

namespace Cow {

FileLock::FileLock(const std::string &path, bool wait) {
  int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0)
    ERR("cannot open the lock file " << path << ": " << strerror(errno))
  if (::flock(fd, LOCK_EX | (wait ? 0 : LOCK_NB)) != 0) {
    int e = errno;
    ::close(fd);
    if (!wait && e == EWOULDBLOCK)
      return;   // held() == false
    ERR("cannot lock " << path << ": " << strerror(e))
  }
  fd_ = fd;
}

FileLock::~FileLock() { release(); }

void FileLock::release() {
  if (fd_ >= 0) {
    ::close(fd_);   // drops the flock
    fd_ = -1;
  }
}

bool exists(const std::string &datasetOrSnapshot) {
  int st = Util::execCommandQuietStatus(CowPure::existsArgv(datasetOrSnapshot), "zfs list");
  return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

std::string sha256File(const std::string &path) {
  auto sha = CowPure::parseSha256(Util::execCommandGetOutput({CRATE_PATH_SHA256, "-q", path}, "sha256"));
  if (sha.empty())
    ERR("sha256 of " << path << ": unexpected output")
  return sha;
}

void ensureContainer(const std::string &root, const std::string &name) {
  const auto pool = CowPure::poolOf(root);
  const auto crateDs = pool + "/crate";
  if (!exists(crateDs))
    Util::execCommand(CowPure::createArgv(crateDs, {"-o", "canmount=off"}), "zfs create " + crateDs);
  if (!exists(root))
    Util::execCommand(CowPure::createArgv(root, {"-o", "mountpoint=none"}), "zfs create " + root);
  const auto nameDs = CowPure::nameDataset(root, name);
  if (!exists(nameDs))
    Util::execCommand(CowPure::createArgv(nameDs, {"-o", "mountpoint=none"}), "zfs create " + nameDs);
}

std::string ensureImage(const std::string &root, const std::string &name, const std::string &sha256,
                        const std::string &lockDir, const std::string &scratchMount,
                        const std::vector<std::string> &zfsOptions,
                        const std::function<void(const std::string &)> &extract,
                        const std::function<void(const std::string &)> &log) {
  const auto image = CowPure::imageDataset(root, name, sha256);
  const auto snap = CowPure::imageSnapshot(root, name, sha256);
  // one run makes the image; another run of the same archive waits for it
  FileLock lock(lockDir + "/.cow-" + name + ".image.lock", true);
  if (exists(snap)) {
    log("cow: image " + snap);
    return snap;
  }
  ensureContainer(root, name);
  if (exists(image)) {   // a run killed while extracting
    log("cow: replacing the incomplete image " + image);
    Util::execCommand({CRATE_PATH_ZFS, "destroy", "-r", image}, "zfs destroy -r " + image);
  }
  log("cow: extracting the archive into a new image " + image);
  std::vector<std::string> props{"-o", "canmount=noauto", "-o", "mountpoint=" + scratchMount};
  props.insert(props.end(), zfsOptions.begin(), zfsOptions.end());
  Util::execCommand(CowPure::createArgv(image, props), "zfs create " + image);
  bool mounted = false;
  try {
    Util::execCommand(CowPure::mountArgv(image), "zfs mount " + image);
    mounted = true;
    extract(scratchMount);
    Util::execCommand(CowPure::unmountArgv(image, false), "zfs unmount " + image);
    mounted = false;
    ::rmdir(scratchMount.c_str());
    Util::execCommand(CowPure::setArgv(image, "mountpoint=none"), "zfs set mountpoint");
    Util::execCommand(CowPure::snapshotArgv(snap), "zfs snapshot " + snap);
  } catch (...) {
    if (mounted)
      try { Util::execCommand(CowPure::unmountArgv(image, true), "zfs unmount -f"); } catch (...) {}
    try { Util::execCommand({CRATE_PATH_ZFS, "destroy", "-r", image}, "zfs destroy -r"); } catch (...) {}
    ::rmdir(scratchMount.c_str());
    throw;
  }
  // the images of earlier archives that nothing is cloned from any more
  try {
    auto listing = Util::execCommandGetOutput(CowPure::childrenArgv(CowPure::nameDataset(root, name)), "zfs list");
    for (const auto &old : CowPure::staleImages(listing, root, name, sha256)) {
      try {
        // a clone (a running ephemeral run, the persistent state) keeps it
        auto clones = Util::execCommandGetOutput({CRATE_PATH_ZFS, "get", "-H", "-o", "value", "clones",
                                                  old + "@img"}, "zfs get clones");
        while (!clones.empty() && (clones.back() == '\n' || clones.back() == ' ')) clones.pop_back();
        if (!clones.empty() && clones != "-")
          continue;
        Util::execCommand({CRATE_PATH_ZFS, "destroy", "-r", old}, "zfs destroy -r");
        log("cow: destroyed the image of an earlier archive, " + old);
      } catch (...) {}
    }
  } catch (...) {}
  return snap;
}

bool unmountState(const std::string &dataset, const std::string &mountpoint,
                  const std::function<void(const std::string &)> &log) {
  try {
    Util::execCommand(CowPure::unmountArgv(dataset, false), "zfs unmount");
  } catch (const std::exception &e) {
    if (!WarmRun::mayForceUnmount(mountpoint)) {
      std::cerr << rang::fg::yellow << "could not unmount the persistent state " << dataset << ": " << e.what()
                << rang::style::reset << std::endl;
      return false;
    }
    log(dataset + " is busy: the removed jail is still dying (its TCP connections linger) — forcing the unmount");
    try {
      Util::execCommand(CowPure::unmountArgv(dataset, true), "zfs unmount -f");
    } catch (const std::exception &e2) {
      std::cerr << rang::fg::yellow << "could not unmount the persistent state " << dataset << ": " << e2.what()
                << rang::style::reset << std::endl;
      return false;
    }
  }
  // the next run sets its own mountpoint; none until then
  try { Util::execCommand(CowPure::setArgv(dataset, "mountpoint=none"), "zfs set mountpoint"); } catch (...) {}
  return true;
}

}
